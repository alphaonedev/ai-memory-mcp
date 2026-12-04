// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ConsolidationPass` — `CompactionPass` impl for memory consolidation.
//!
//! A SAL-trait (`MemoryStore`) consolidator. Its clustering is **reconciled
//! to** `crate::autonomy::find_consolidation_clusters` (#1741/#1743): a
//! candidate pair merges iff it passes **BOTH a Jaccard pre-filter AND a
//! cosine gate** — and the cosine gate requires a stored embedding on each
//! side. Per #1774 (5-agent vote 4d3ea1c5) a row with no stored embedding does
//! NOT merge: a destructive consolidation merge is never decided on Jaccard
//! lexical overlap alone. The cosine gate reads each candidate's
//! **stored** vector via `MemoryStore::get_embedding` (NOT a live re-embed),
//! matching autonomy's `db::get_embedding` source exactly (#1743). Clustering
//! lives in [`ConsolidationClustering`](super::cluster::ConsolidationClustering);
//! the per-pair decision is the pure `super::cluster::pair_merges`, unit-tested
//! deterministically by injecting vectors. Thresholds/cap are pinned equal to
//! autonomy's `CONSOLIDATE_*` by the `constants_match_autonomy` test.
//!
//! Status: the LIVE consolidator (#1746 cutover). When `compaction.enabled`,
//! `curator::run_once` suppresses autonomy Pass-1 and runs this pass for real
//! (respecting `cfg.dry_run`), folding its counts into the cycle's autonomy
//! report. Prereqs landed: clustering parity (#1741), stored-embedding source
//! parity (#1743), operator-reversible rollback parity (#1745). Default
//! `compaction.enabled = false` → autonomy Pass-1 still does consolidation and
//! this pass is a no-op (production byte-unchanged).
//!
//! ## Hook events
//!
//! `ConsolidationPass::run` fires:
//!
//! * `HookEvent::PreCompaction` — Allow / Modify / Deny / AskUser before
//!   the cluster is processed.  Deny aborts the cluster (no summary, no
//!   persist, no verify).
//! * `HookEvent::OnCompactionRollback` — notify-only, and **NOT WIRED at
//!   v1.0.0**: this module has no fire site for it (claims audit,
//!   2026-08-22 — the only `HookEvent::OnCompactionRollback` reference here
//!   is in the `#[cfg(test)]` module). Operators detect a verify failure
//!   from the `COMPACTION_TRACE_TARGET` WARN line below instead. Wiring or
//!   removing the event is an OPEN disposition; see
//!   [`crate::hooks::HookEvent::OnCompactionRollback`]. The
//!   Stage-6 auto-rollback restores the pre-merge sources and removes the
//!   unverifiable summary (#664); on the verified happy path an
//!   operator-reversible `RollbackEntry::Consolidate` is persisted (#1745).
//!
//! **Rollback recovery scope (#1771).** "Operator-reversible" here means
//! the pre-merge memory ROWS are restored — NOT the merged sources'
//! `memory_links` edges or other `ON DELETE CASCADE` provenance, which
//! were cascade-reaped when the sources were deleted and are not captured
//! in `RollbackEntry::Consolidate`. A rollback therefore returns the text
//! but leaves the merged sources' relationship graph destroyed, until the
//! #1771 archive-link-preservation structural fix lands.
//!
//! ## Visibility contract (R7)
//!
//! All items are at most `pub(crate)`.  No bare `pub` items.

#[cfg(any(feature = "sal", test))]
use crate::models::ConfidenceSource;
#[cfg(feature = "sal")]
use anyhow::Result;

#[cfg(feature = "sal")]
use crate::autonomy::AutonomyLlm;
#[cfg(not(feature = "sal"))]
use crate::models::Tier;
#[cfg(feature = "sal")]
use crate::models::{Memory, Tier};
#[cfg(feature = "sal")]
use crate::store::{CallerContext, MemoryStore, StoreError};

#[cfg(feature = "sal")]
use super::cluster::ConsolidationClustering;
#[cfg(feature = "sal")]
use super::pipeline::MemoryId;

/// Curator-side consolidator agent id stamped on every consolidated
/// memory `ConsolidationPass` writes — kept consistent with the
/// `ReflectionPass` fall-back so a forensic walk of `metadata.agent_id`
/// finds curator-written rows under the same tag.
#[cfg(feature = "sal")]
const CONSOLIDATOR_AGENT_ID: &str = crate::identity::sentinels::AI_CURATOR;

/// `tracing` target for consolidation events — one named const so the string
/// is not a hardcoded literal duplicated across the pass + the store-backed
/// curator sweep (pm-v3.1 lint-gate).
#[cfg(feature = "sal")]
pub(crate) const COMPACTION_TRACE_TARGET: &str = "curator::compaction";

/// #3190 (data-integrity, GA-blocker) — stable, greppable prefix for the
/// FAIL-CLOSED sweep halt raised when a Stage-6 auto-rollback ITSELF fails.
///
/// Pre-fix the sweep treated a failed rollback as a per-cluster hiccup: it set
/// `restored = 0`, pushed a note into `report.errors`, and `continue`d — even
/// though the pre-merge sources had already been removed by `persist` and the
/// unverifiable summary was still live. That is a fail-OPEN continuation over a
/// data-loss-shaped state (an unverifiable summary served as truth while
/// sources are silently lost). Now a failed rollback returns this typed error
/// from [`ConsolidationPass::run`], HALTING the sweep loudly (North Star: fail
/// closed; never cause unintentional data loss). One named const so the
/// production halt and the regression assertion share a single spelling
/// (pm-v3.1 lint-gate).
#[cfg(feature = "sal")]
pub(crate) const ROLLBACK_FAILED_FAILCLOSED_SLUG: &str = "consolidation rollback FAILED — sweep halted fail-closed (sources may be un-restored; unverifiable summary retained for recovery)";

/// v1.0.0 #2893 / #2894 — the typed, greppable head of an INCOMPLETE
/// Stage-6 rollback: one or more originals could not come back (a different
/// id holds the `(title, namespace)` slot) or came back unreachable (its
/// lifecycle differs from the pre-merge snapshot). The summary is RETAINED
/// — it may hold the only surviving copy — and the error names every
/// original it could not restore with the id that holds its slot.
#[cfg(feature = "sal")]
pub(crate) const ROLLBACK_INCOMPLETE_SLUG: &str = "consolidation rollback INCOMPLETE — unverifiable summary RETAINED (an original could not be restored)";

/// #2637 — injection seam for the `PreCompaction` decision gate.
///
/// A `pre_compaction` hook gates the curator's autonomous, hard-DELETE
/// consolidation merge — the one destructive path NOT covered by the
/// caller-facing `PreConsolidate` consult (the MCP/HTTP `memory_consolidate`
/// handlers), which the background `ConsolidationPass` never routes through.
/// Production wires this to the process-global pre-event enforcement gate
/// (`crate::mcp::consult_pre_event_gate(HookEvent::PreCompaction, ..)`,
/// installed by the curator boot when `[hooks].enforce_mode != off` +
/// `pre_compaction` is a declared `required_event`). Tests inject a stub so a
/// `run()` abort-on-Deny assertion never touches the process-global `OnceLock`
/// (which cannot be reset and would contaminate sibling lib tests).
#[cfg(feature = "sal")]
pub(crate) type PreCompactionGate =
    std::sync::Arc<dyn Fn(&[String], &serde_json::Value) -> Result<(), String> + Send + Sync>;

/// The production `PreCompactionGate` — consult the process-global pre-event
/// enforcement gate. INERT (`Ok`) when no gate is installed (the default
/// enforce-off deployment), so the consult adds zero cost beyond one
/// `OnceLock` load and the merge proceeds byte-identically to pre-#2637.
#[cfg(feature = "sal")]
fn production_pre_compaction_gate() -> PreCompactionGate {
    std::sync::Arc::new(|namespaces: &[String], payload: &serde_json::Value| {
        crate::mcp::consult_pre_event_gate(
            crate::hooks::events::HookEvent::PreCompaction,
            namespaces.to_vec(),
            payload.clone(),
        )
    })
}

// ---------------------------------------------------------------------------
// ConsolidationPass
// ---------------------------------------------------------------------------

/// Compaction pass that consolidates near-duplicate memories into a single
/// canonical memory via LLM summarisation.
///
/// Implements [`CompactionPass`].  The LIVE consolidator (#1746) — wired into
/// the curator cycle by `crate::curator::run_consolidation_pass`, which runs it
/// for real when `compaction.enabled` (autonomy Pass-1 suppressed).
#[allow(dead_code)] // some accessors are exercised only by unit tests
#[cfg(feature = "sal")]
pub struct ConsolidationPass<'a> {
    /// SAL store handle for reads and writes. Works against the SQLite
    /// *or* Postgres adapter (issue #1548) — the pass is
    /// backend-agnostic; `persist` routes through
    /// [`MemoryStore::consolidate`] and `verify` through
    /// [`MemoryStore::get`].
    pub(crate) store: &'a dyn MemoryStore,
    /// Operator-class caller context — the consolidation pass is a
    /// background substrate-maintenance sweep, so it reads every row
    /// regardless of `metadata.scope` (`bypass_visibility`), matching
    /// the pre-#1548 raw-connection behaviour.
    pub(crate) ctx: CallerContext,
    /// LLM client for `summarize_memories`.
    pub(crate) llm: &'a dyn AutonomyLlm,
    /// Suppress all writes (simulate-only).
    pub(crate) dry_run: bool,
    /// Cosine gate threshold for [`ConsolidationClustering`] (#1750). Defaults
    /// to [`super::cluster::DEFAULT_COSINE_THRESHOLD`] (0.75); production threads
    /// the operator-resolved `[curator.compaction].cosine_threshold` via
    /// [`Self::with_cosine_threshold`]. Previously the clusterer hardcoded the
    /// default, making the config field dead (#1691-class) — this is the live
    /// consumer.
    pub(crate) cosine_threshold: f32,
    /// #2637 — the `PreCompaction` decision gate consulted per eligible cluster
    /// BEFORE the destructive merge. Defaults to [`production_pre_compaction_gate`]
    /// (the process-global enforce gate); tests override it via
    /// [`Self::with_pre_compaction_gate`].
    pub(crate) pre_compaction_gate: PreCompactionGate,
}

/// Structured outcome of one [`ConsolidationPass::run`] sweep.
///
/// Aggregated into the curator cycle's `CuratorReport`. Post-#1746 cutover the
/// pass runs live (`dry_run = cfg.dry_run`): `eligible_clusters` counts the
/// clusters acted on and `memories_consolidated` the sources folded in. On a
/// `--dry-run` cycle the sweep stops after eligibility, so `memories_consolidated`
/// stays 0 while `eligible_clusters` still reports what *would* consolidate.
#[cfg(feature = "sal")]
#[derive(Debug, Clone, Default)]
pub struct ConsolidationRunReport {
    /// Total clusters the clustering step formed (≥ 2 members each).
    pub clusters_formed: usize,
    /// Clusters that passed [`ConsolidationPass::eligible`] — the work the
    /// pass would (dry-run) or did (real) act on.
    pub eligible_clusters: usize,
    /// Source memories actually folded into a consolidated summary. Always
    /// 0 under `dry_run`.
    pub memories_consolidated: usize,
    /// Operator-reversible `RollbackEntry::Consolidate` rows persisted to
    /// `_curator/rollback` (#1745) — one per verified consolidation, so
    /// `ai-memory curator --rollback` can reverse a hard-DELETE merge, at
    /// parity with the autonomy Pass-1 path. Always 0 under `dry_run`.
    pub rollback_entries_written: usize,
    /// Clusters rolled back after a failed `verify` (Stage-6, #664): the
    /// pre-merge sources were restored and the unverifiable summary removed.
    pub rolled_back: usize,
    /// #2637 — eligible clusters the `PreCompaction` decision gate DENIED
    /// before any destructive op (no summarise, no persist; sources untouched).
    /// Non-zero only when an operator has enrolled a fail-closed `pre_compaction`
    /// hook (or declared it a `required_event` with none configured) and the
    /// curator boot installed the process-global enforce gate.
    pub clusters_denied_by_hook: usize,
    /// Per-cluster errors (summarise / persist / verify). Best-effort: one
    /// cluster failing does not abort the sweep.
    pub errors: Vec<String>,
}

// The LIVE consolidator (#1746): `run` is driven in production by
// `curator::run_consolidation_pass` when `compaction.enabled`. The `dead_code`
// allow remains because a few accessors are reached only from this file's unit
// tests, not the production path.
#[cfg(feature = "sal")]
#[allow(dead_code)]
impl<'a> ConsolidationPass<'a> {
    /// Create a new consolidation pass over `store` and `llm`.
    #[allow(dead_code)]
    #[must_use]
    pub fn new(store: &'a dyn MemoryStore, llm: &'a dyn AutonomyLlm, dry_run: bool) -> Self {
        Self {
            store,
            ctx: CallerContext::for_admin(CONSOLIDATOR_AGENT_ID),
            llm,
            dry_run,
            cosine_threshold: super::cluster::DEFAULT_COSINE_THRESHOLD,
            pre_compaction_gate: production_pre_compaction_gate(),
        }
    }

    /// #2637 — override the `PreCompaction` gate (test-only). Lets a unit test
    /// prove `run()` aborts the destructive merge on a Deny without installing
    /// the process-global `OnceLock` enforce gate (which cannot be reset and
    /// would leak into sibling lib tests).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_pre_compaction_gate(mut self, gate: PreCompactionGate) -> Self {
        self.pre_compaction_gate = gate;
        self
    }

    /// #1750 — thread the operator-resolved cosine gate threshold
    /// (`[curator.compaction].cosine_threshold`) into the clusterer. Production
    /// sites build the pass then call this with `cfg.compaction.cosine_threshold`;
    /// tests keep the default via [`Self::new`].
    #[must_use]
    pub(crate) fn with_cosine_threshold(mut self, cosine_threshold: f32) -> Self {
        self.cosine_threshold = cosine_threshold;
        self
    }

    fn name(&self) -> &str {
        "consolidation"
    }

    /// Partition `memories` into clusters via [`ConsolidationClustering`] —
    /// the reconciled Jaccard-pre-filter-AND-cosine-gate algorithm (#1741),
    /// matching `crate::autonomy::find_consolidation_clusters`. Reads each
    /// candidate's **stored** embedding via `MemoryStore::get_embedding`
    /// (#1743) — NOT a live re-embed — so the cosine gate uses the exact same
    /// vectors autonomy reads; per #1774 a row with no stored embedding does
    /// NOT merge (the cosine safety gate is mandatory for the destructive
    /// merge — no Jaccard-only fallback).
    ///
    /// Each cluster element is a `MemoryId` (the memory's `id` field).
    async fn cluster(&self, memories: &[Memory]) -> Vec<Vec<MemoryId>> {
        let mut embeddings: Vec<Option<Vec<f32>>> = Vec::with_capacity(memories.len());
        // v1.0.0 #2167 (#2181) — carry each row's `embedding_space`
        // provenance alongside its vector so a cross-space pair is never
        // clustered/merged as a near-duplicate.
        let mut spaces: Vec<Option<String>> = Vec::with_capacity(memories.len());
        for m in memories {
            // Best-effort: a fetch error degrades that row to "no embedding"
            // (which, per #1774, blocks the merge for its pairs), never aborts
            // the sweep.
            // ERRORS-19 — degrade a FAILED read to "no embedding" (which,
            // per #1774, blocks the merge for its pairs) but LOG it first:
            // the pre-fix `.ok().flatten()` made a failing store
            // indistinguishable from an un-embedded corpus, so repeated
            // cycles could do zero consolidation with no operator signal.
            let fetched = match self.store.get_embedding_with_space(&self.ctx, &m.id).await {
                Ok(found) => found,
                Err(e) => {
                    tracing::warn!(
                        target: COMPACTION_TRACE_TARGET,
                        pass = self.name(),
                        memory_id = %m.id,
                        error = %e,
                        "embedding read failed; treating as no-embedding (row will not merge)"
                    );
                    None
                }
            };
            let (emb, space) = match fetched {
                Some((v, s)) => (Some(v), s),
                None => (None, None),
            };
            embeddings.push(emb);
            spaces.push(space);
        }
        // #1750 — use the operator-resolved cosine gate (defaults to the
        // autonomy-matched 0.75); the Jaccard pre-filter + max_cluster_size keep
        // their defaults.
        ConsolidationClustering {
            cosine_threshold: f64::from(self.cosine_threshold),
            ..ConsolidationClustering::new()
        }
        .cluster_memories(memories, &embeddings, &spaces)
    }

    /// A cluster is eligible when it has ≥ 2 members, all share the same
    /// namespace, and none belong to a reserved (`_`-prefixed) namespace.
    fn eligible(&self, cluster: &[Memory]) -> bool {
        if cluster.len() < 2 {
            return false;
        }
        let ns = &cluster[0].namespace;
        if ns.starts_with('_') {
            return false;
        }
        // #8758 — one namespace, one owner, one scope arm.
        crate::partition::single_partition(cluster).is_some()
    }

    /// LLM-summarise the cluster and produce a consolidated [`Memory`].
    ///
    /// The consolidated title is prefixed with `[consolidated]` to avoid
    /// colliding with any source memory's `(title, namespace)` unique key.
    /// The namespace, tier (max of cluster), and priority (max of cluster)
    /// are inherited from the cluster.
    ///
    /// Does NOT touch the database.
    fn summarize(&self, cluster: &[Memory]) -> Result<Memory> {
        self.summarize_for(cluster, None)
    }

    /// [`Self::summarize`] with the NAMESPACE OWNER of the cluster (code M1):
    /// the owner hint is the owner, the consolidator id is only the writer.
    fn summarize_for(&self, cluster: &[Memory], ns_owner: Option<&str>) -> Result<Memory> {
        if cluster.is_empty() {
            anyhow::bail!("summarize called on empty cluster");
        }

        // #8443 — ground the roles: owner from the store, sources labelled.
        // The consolidation is written under the consolidator id (the author
        // of record); the owner hint is the namespace owner, never that id.
        let writer = self.ctx.agent_id.clone();
        let (owner, input) =
            crate::role_grounding::summary_inputs_with(cluster, ns_owner, Some(&writer));
        let summary_text = self
            .llm
            .summarize_memories_grounded(owner.as_deref(), &input)?;
        crate::validate::validate_content(&summary_text)?;

        let base_title = cluster
            .iter()
            .map(|m| m.title.as_str())
            .next()
            .unwrap_or("(consolidated)");
        let title = format!("[consolidated] {base_title}");

        let tier = cluster
            .iter()
            .map(|m| m.tier.clone())
            .max_by_key(tier_rank)
            .unwrap_or(Tier::Mid);

        let priority = cluster.iter().map(|m| m.priority).max().unwrap_or(5);

        let now = chrono::Utc::now().to_rfc3339();
        Ok(Memory {
            id: uuid::Uuid::new_v4().to_string(),
            tier,
            namespace: cluster[0].namespace.clone(),
            title,
            content: summary_text,
            tags: vec![],
            priority,
            confidence: 1.0,
            // #1746: stamp the SAME source as the autonomy Pass-1 path so the
            // consolidated row's `source` column is byte-identical across the
            // cutover (the SAL pass replaces autonomy Pass-1, not a new author).
            source: crate::autonomy::CURATOR_SOURCE_LABEL.to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: {
                // #8443 — the proposal carries the folded content principal.
                let mut metadata = serde_json::json!({});
                crate::role_grounding::stamp_folded_with(
                    &mut metadata,
                    cluster,
                    ns_owner,
                    Some(&writer),
                );
                metadata
            },
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
            cid: None,
            valid_from: None,
            valid_until: None,
        })
    }

    /// Persist the consolidated memory and hard-delete the sources.
    ///
    /// Delegates to [`MemoryStore::consolidate`] (same logic as the
    /// v0.6.x path) so the DB transaction and `derived_from` links are
    /// identical to the pre-refactor behaviour. The SQLite adapter routes
    /// this through `db::consolidate`; the Postgres adapter through its
    /// native sqlx `consolidate` (issue #1548).
    ///
    /// NOTE: `consolidate` itself does NOT write an operator-reversible
    /// rollback row — that is persisted separately by
    /// [`Self::persist_rollback`] on the happy path in [`Self::run`],
    /// mirroring how `autonomy::run_autonomy_passes` wraps its Pass-1
    /// `consolidate_cluster` with a `RollbackEntry` (#1745).
    ///
    /// Returns the **id of the newly-written consolidated memory** so the
    /// caller can hand it to [`Self::verify`] (the consolidate path mints
    /// its own id, distinct from `summary.id`). No-op returning an empty
    /// id when `self.dry_run = true` or `sources` is empty.
    ///
    /// Version-less: compiled ONLY for tests. Production consolidation must
    /// go through [`Self::persist_with_expected_versions`] so a source edited
    /// after it was summarized is refused (#4045, 5-agent vote 4d3ea1c5,
    /// memory 656eb5ff).
    #[cfg(test)]
    async fn persist(&self, summary: &Memory, sources: &[MemoryId]) -> Result<String> {
        if self.dry_run || sources.is_empty() {
            return Ok(String::new());
        }
        let new_id = self
            .store
            .consolidate(
                &self.ctx,
                sources,
                &summary.title,
                &summary.content,
                &summary.namespace,
                &summary.tier,
                &summary.source,
                CONSOLIDATOR_AGENT_ID,
            )
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        Ok(new_id)
    }

    /// Version-checked persist: `expected_versions` are the versions of
    /// `sources` (one-for-one) that the summary was computed from. The
    /// adapter compares them inside the write transaction before any mutation.
    async fn persist_with_expected_versions(
        &self,
        summary: &Memory,
        sources: &[MemoryId],
        expected_versions: &[i64],
    ) -> Result<String> {
        if self.dry_run || sources.is_empty() {
            return Ok(String::new());
        }
        let new_id = self
            .store
            .consolidate_with_expected_versions(
                &self.ctx,
                sources,
                &summary.title,
                &summary.content,
                &summary.namespace,
                &summary.tier,
                &summary.source,
                CONSOLIDATOR_AGENT_ID,
                Some(expected_versions),
            )
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        Ok(new_id)
    }

    /// v1.0.0 #3692 — WRITE-AHEAD: persist the operator-reversible
    /// `RollbackEntry::Consolidate` snapshot to `_curator/rollback` (#1745)
    /// BEFORE the destructive merge, tagged pending with an empty summary id,
    /// and return the row's id. Backend-agnostic (the row shape is
    /// [`crate::autonomy::build_write_ahead_memory`], written through
    /// [`MemoryStore::store`]). Pre-#3692 the entry was written AFTER
    /// `consolidate` + `verify`, best-effort: with tombstoning off the sources
    /// were already hard-deleted, so a crash or a failed write in that window
    /// left the only exact copy of each original in this stack frame.
    async fn persist_rollback_write_ahead(&self, originals: &[Memory]) -> Result<String> {
        let mem = crate::autonomy::build_write_ahead_memory(originals)?;
        self.store
            .store(&self.ctx, &mem)
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        Ok(mem.id)
    }

    /// #3692 — commit the write-ahead row once the merge verified: the
    /// summary id is filled in and the pending mark cleared. Same row, same
    /// id; only content + metadata change.
    async fn commit_rollback_entry(
        &self,
        entry_id: &str,
        originals: &[Memory],
        result_id: &str,
    ) -> Result<()> {
        let (content, metadata) = crate::autonomy::commit_write_ahead_patch(originals, result_id)?;
        self.store
            .update(
                &self.ctx,
                entry_id,
                crate::store::UpdatePatch {
                    content: Some(content),
                    metadata: Some(metadata),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| anyhow::anyhow!(e))
    }

    /// #3692 — remove a pending write-ahead row whose merge never landed
    /// (persist failed atomically) or was fully reversed (Stage-6 rollback
    /// restored every original). Best-effort by design: a leftover pending
    /// row is an honest over-retention an operator can see, never a loss.
    ///
    /// Returns `true` only when the row was actually removed, so a caller can
    /// keep `rollback_entries_written` equal to the entries that still exist.
    #[must_use = "the caller must keep rollback_entries_written equal to the rows that still exist"]
    async fn discard_pending_rollback_entry(&self, entry_id: &str) -> bool {
        if let Err(e) = self.store.delete(&self.ctx, entry_id).await {
            tracing::warn!(
                target: COMPACTION_TRACE_TARGET,
                pass = self.name(),
                entry_id,
                error = %e,
                "#3692: pending rollback row could not be removed (harmless over-retention)"
            );
            return false;
        }
        true
    }

    /// Verify the consolidated summary is readable from the store.
    ///
    /// Returns `Err` on failure; the caller ([`Self::run`]) translates that
    /// into the Stage-6 auto-rollback (#664) — `verify` itself does not mutate.
    async fn verify(&self, summary_id: MemoryId) -> Result<()> {
        match self.store.get(&self.ctx, &summary_id).await {
            Ok(_) => Ok(()),
            Err(StoreError::NotFound { .. }) => anyhow::bail!(
                "verify: consolidated summary {} not found in DB",
                summary_id
            ),
            Err(e) => Err(anyhow::anyhow!(e)),
        }
    }

    /// Drive the full six-step compaction lifecycle over `candidates`:
    /// `cluster` → resolve members → `eligible` → `summarize` → `persist`
    /// → `verify`. Returns a [`ConsolidationRunReport`]; ordinary per-cluster
    /// failures (summarise / persist / a verify that rolls back cleanly) are
    /// recorded in `report.errors` and never abort the sweep. The ONE
    /// exception is a Stage-6 rollback that itself fails — see below.
    ///
    /// **Dry-run (`self.dry_run`, a `--dry-run` curator cycle):** the sweep
    /// stops after `eligible` — it counts what it *would* consolidate
    /// (`eligible_clusters`) without any LLM summarise, DB write, or verify.
    ///
    /// **Real mode (#1746 — the live consolidator):** summarise → persist →
    /// verify → persist operator-reversible rollback (#1745). On a `verify`
    /// failure the Stage-6 auto-rollback (#664) restores the sources, removes
    /// the unverifiable summary, and the sweep continues (no rollback entry
    /// is left for that cluster). Note the notify-only
    /// `OnCompactionRollback` hook event is NOT fired — it has no fire site
    /// at v1.0.0; the clean-rollback failure is reported via the WARN line only.
    ///
    /// **FAIL-CLOSED on a failed rollback (#3190, data-integrity GA-blocker):**
    /// if the Stage-6 auto-rollback ITSELF returns `Err`, the sources are not
    /// known to be restored and the unverifiable summary is still live.
    /// [`Self::run`] does NOT continue past that data-loss-shaped state: it
    /// returns `Err` prefixed with [`ROLLBACK_FAILED_FAILCLOSED_SLUG`],
    /// halting the sweep, and deliberately RETAINS the unverifiable summary
    /// (it may be the only surviving copy of a source that failed to restore;
    /// see the inline rationale). North Star: fail closed, never cause
    /// unintentional data loss.
    /// Run the consolidation pass over `candidates`.
    ///
    /// # Errors
    ///
    /// Returns an error if a fatal sweep precondition fails.
    pub async fn run(&self, candidates: &[Memory]) -> Result<ConsolidationRunReport> {
        let mut report = ConsolidationRunReport::default();

        let clusters = self.cluster(candidates).await;
        report.clusters_formed = clusters.len();

        // id -> &Memory lookup so cluster member-ids resolve back to rows.
        let index: std::collections::HashMap<&str, &Memory> =
            candidates.iter().map(|m| (m.id.as_str(), m)).collect();

        for cluster_ids in clusters {
            let members: Vec<Memory> = cluster_ids
                .iter()
                .filter_map(|id| index.get(id.as_str()).copied().cloned())
                .collect();
            // A member that isn't in the candidate batch means the cluster
            // is stale; skip rather than consolidate a partial cluster.
            if members.len() != cluster_ids.len() {
                continue;
            }
            if !self.eligible(&members) {
                continue;
            }
            report.eligible_clusters += 1;

            // Shadow stops here: count eligibility, do not mutate.
            if self.dry_run {
                continue;
            }

            // #2637 — the `PreCompaction` decision gate fires HERE, before the
            // destructive hard-DELETE merge (summarise → persist → verify). A
            // Deny — or a fail-closed required-hook error/timeout surfaced as a
            // stringified 503 — ABORTS this cluster: no summarise, no persist,
            // sources untouched. `eligible()` guarantees every member shares one
            // non-reserved namespace, so `members[0].namespace` scopes the gate.
            // INERT (Allow) unless the operator enrolled a `pre_compaction` hook
            // and the curator boot installed the process-global enforce gate.
            let ns_scope = vec![members[0].namespace.clone()];
            let gate_payload = serde_json::json!({
                "pass": self.name(),
                "candidate_ids": cluster_ids,
                "namespaces": ns_scope,
            });
            if let Err(reason) = (self.pre_compaction_gate)(&ns_scope, &gate_payload) {
                report.clusters_denied_by_hook += 1;
                tracing::warn!(
                    target: COMPACTION_TRACE_TARGET,
                    pass = self.name(),
                    cluster_size = members.len(),
                    reason = %reason,
                    "pre_compaction hook DENIED the cluster — destructive merge aborted (#2637)"
                );
                continue;
            }

            let ns_owner = crate::role_grounding::substrate_owner_hint(
                crate::role_grounding::namespace_owner_via_store(
                    self.store,
                    &self.ctx,
                    &members[0].namespace,
                )
                .await,
                &members[0].namespace,
            );
            let summary = match self.summarize_for(&members, ns_owner.as_deref()) {
                Ok(s) => s,
                Err(e) => {
                    report
                        .errors
                        .push(format!("{}: summarize failed: {e}", self.name()));
                    continue;
                }
            };
            // #3692 — WRITE-AHEAD. The exact originals reach the rollback log
            // before `persist` deletes or tombstones a single one of them; a
            // write-ahead that fails aborts the cluster with nothing touched.
            let entry_id = match self.persist_rollback_write_ahead(&members).await {
                Ok(id) => {
                    report.rollback_entries_written += 1;
                    id
                }
                Err(e) => {
                    report.errors.push(format!(
                        "{}: {}: {e}",
                        self.name(),
                        crate::autonomy::ROLLBACK_WRITE_AHEAD_FAILED
                    ));
                    continue;
                }
            };
            let versions: Vec<i64> = members.iter().map(|memory| memory.version).collect();
            let new_id = match self
                .persist_with_expected_versions(&summary, &cluster_ids, &versions)
                .await
            {
                Ok(id) => id,
                Err(e) => {
                    // The merge failed atomically: nothing was deleted, the
                    // pending row has nothing to reverse.
                    // #4350 — the entry is no longer written once discarded;
                    // a failed discard leaves it, so the counter stays honest.
                    if self.discard_pending_rollback_entry(&entry_id).await {
                        report.rollback_entries_written =
                            report.rollback_entries_written.saturating_sub(1);
                    }
                    report
                        .errors
                        .push(format!("{}: persist failed: {e}", self.name()));
                    continue;
                }
            };
            if let Err(e) = self.verify(new_id.clone()).await {
                // Stage-6 rollback (#664): the consolidate already removed the
                // source rows and wrote an unverifiable summary. Restore the
                // cluster from the in-memory pre-merge snapshots and remove the
                // bad summary. NOTE: the notify-only `OnCompactionRollback`
                // hook event is NOT fired here — it has no fire site at
                // v1.0.0 (claims audit 2026-08-22). The operator-visible
                // signals are the WARN below AND `report.errors` (the
                // verify-failed string is pushed onto the pass report).
                match self.rollback_consolidation(&members, &new_id).await {
                    Ok(restored) => {
                        // Every original is back and reachable: the pending
                        // write-ahead row has nothing left to reverse.
                        // #4350 — the counter follows the row: decrement only
                        // when the discard really removed it (a failed delete
                        // leaves the row, so it is still "written").
                        if self.discard_pending_rollback_entry(&entry_id).await {
                            report.rollback_entries_written =
                                report.rollback_entries_written.saturating_sub(1);
                        }
                        if restored > 0 {
                            report.rolled_back += 1;
                        }
                        tracing::warn!(
                            target: COMPACTION_TRACE_TARGET,
                            pass = self.name(),
                            summary_id = %new_id,
                            restored,
                            error = %e,
                            "consolidation verify failed — rolled back (Stage-6, #664)"
                        );
                        report.errors.push(format!(
                            "{}: verify failed (rolled back {restored}): {e}",
                            self.name()
                        ));
                        continue;
                    }
                    Err(re) => {
                        // #3692 — the pending write-ahead row is KEPT: it holds
                        // the exact originals a later `curator --rollback`
                        // needs. #2893 — an INCOMPLETE rollback (a slot taken
                        // by another id, or a restored row that is not the
                        // pre-merge row) arrives here too, naming what it could
                        // not restore; the summary below is retained for it.
                        //
                        // #3190 FAIL-CLOSED (data-integrity, GA-blocker). The
                        // Stage-6 auto-rollback itself failed, so the pre-merge
                        // sources are NOT known to be restored (some may already
                        // have been hard-DELETEd by `persist`) and the
                        // unverifiable summary is still live. The pre-fix code
                        // `continue`d here — a fail-OPEN continuation that serves
                        // an unverifiable summary as truth while sources are
                        // silently lost. Two invariants now hold (North Star:
                        // fail closed; never cause unintentional data loss):
                        //
                        //   1. HALT the sweep loudly — return a typed, greppable
                        //      error instead of proceeding to the next cluster.
                        //      The caller (`curator::run_consolidation_pass`)
                        //      surfaces it as a hard cycle error, not a buried
                        //      WARN.
                        //   2. DELIBERATELY do NOT delete the unverifiable
                        //      summary. `rollback_consolidation` restores sources
                        //      FIRST and only then deletes the summary, so a
                        //      failure leaves the summary as potentially the ONLY
                        //      surviving representation of any source that did not
                        //      restore. `db::delete` is a HARD row delete;
                        //      removing it here could destroy that last copy.
                        //      Retaining it keeps the merged content recoverable
                        //      (operator `curator --rollback` / manual repair).
                        tracing::error!(
                            target: COMPACTION_TRACE_TARGET,
                            pass = self.name(),
                            summary_id = %new_id,
                            verify_error = %e,
                            rollback_error = %re,
                            slug = ROLLBACK_FAILED_FAILCLOSED_SLUG,
                            "consolidation rollback FAILED — sweep halted fail-closed; unverifiable summary RETAINED for recovery"
                        );
                        return Err(anyhow::anyhow!(
                            "{slug}: pass={pass}: summary_id={new_id}: verify_error={e}: rollback_error={re}",
                            slug = ROLLBACK_FAILED_FAILCLOSED_SLUG,
                            pass = self.name(),
                        ));
                    }
                }
            }

            // Happy path — the consolidation verified and sticks. Commit the
            // write-ahead row (#3692): the summary id lands and the pending
            // mark clears, so `curator --rollback` reverses the merge exactly
            // (#1745, autonomy Pass-1 parity). A failed commit leaves the
            // PENDING row — it still holds the originals and still reverses —
            // and is reported; the verified consolidation is not un-counted.
            if let Err(e) = self
                .commit_rollback_entry(&entry_id, &members, &new_id)
                .await
            {
                report.errors.push(format!(
                    "{}: rollback-log commit failed (consolidation kept; pending entry \
                     {entry_id} still holds the originals): {e}",
                    self.name()
                ));
            }
            report.memories_consolidated += members.len();
        }

        Ok(report)
    }

    /// Stage-6 rollback (#664): restore a consolidated cluster after a failed
    /// `verify`. Re-inserts the pre-merge `originals` (snapshots already in
    /// memory; the restore write preserves their ids) THEN deletes the
    /// unverifiable `result_id` — restore-FIRST so a crash mid-rollback leaves
    /// a recoverable over-retention (both live), never data loss. Each original
    /// is restored via the ATOMIC restore-safe CAS
    /// [`crate::store::MemoryStore::restore_or_conflict`] (#2887): a
    /// *different* id owning its `(title, namespace)` slot is refused
    /// (`StoreError::Conflict`) and never clobbered.
    ///
    /// **#2893 / #2894 — the delete is conditional on EVERY original being
    /// back AND reachable.** A refused restore (the slot is someone else's
    /// row) or a restored row whose lifecycle is not the pre-merge snapshot's
    /// (present in the table, hidden from recall) makes the rollback
    /// INCOMPLETE: the summary — which may hold the only surviving copy of
    /// that original's text — is RETAINED and the call returns `Err` headed
    /// [`ROLLBACK_INCOMPLETE_SLUG`], naming each original and the id that
    /// holds its slot. Pre-#2893 a `Conflict` was skipped with a WARN and the
    /// summary deleted anyway: the recovery path was the step that destroyed
    /// the data, and a green test required it.
    ///
    /// Backend-agnostic — uses only the existing `restore_or_conflict` /
    /// `get` / `delete` trait ops. Returns the number of originals restored.
    async fn rollback_consolidation(&self, originals: &[Memory], result_id: &str) -> Result<usize> {
        let mut restored = 0usize;
        let mut unrestored: Vec<String> = Vec::new();
        for m in originals {
            match self.store.restore_or_conflict(&self.ctx, m).await {
                Ok(_) => {}
                Err(StoreError::Conflict { id: occupant }) => {
                    tracing::warn!(
                        target: COMPACTION_TRACE_TARGET,
                        title = %m.title,
                        namespace = %m.namespace,
                        occupant = %occupant,
                        original = %m.id,
                        "rollback: (title, namespace) slot taken by a different id — original NOT restored; summary will be retained (#2893)"
                    );
                    unrestored.push(format!(
                        "original {} (namespace {:?}): slot held by {}",
                        m.id, m.namespace, occupant
                    ));
                    continue;
                }
                Err(e) => return Err(anyhow::anyhow!(e)),
            }
            // #2894 — reachability, not presence: the row is restored only
            // when it is back in the state the caller could reach it in
            // before the merge (post == pre). A row that is present but
            // still tombstoned has not been restored.
            match self.store.get(&self.ctx, &m.id).await {
                Ok(back) if back.lifecycle_state == m.lifecycle_state => restored += 1,
                Ok(back) => unrestored.push(format!(
                    "original {} (namespace {:?}): restored row is {} but the pre-merge row was {} (unreachable)",
                    m.id,
                    m.namespace,
                    back.lifecycle_state.as_str(),
                    m.lifecycle_state.as_str()
                )),
                // The read path hides a tombstoned / quarantined row as
                // NotFound: present in the table, unreachable — not restored.
                Err(StoreError::NotFound { .. }) => unrestored.push(format!(
                    "original {} (namespace {:?}): not reachable after the restore write \
                     (pre-merge row was {}; the row is present but hidden, #2894)",
                    m.id,
                    m.namespace,
                    m.lifecycle_state.as_str()
                )),
                Err(e) => return Err(anyhow::anyhow!(e)),
            }
        }
        if !unrestored.is_empty() {
            return Err(anyhow::anyhow!(
                "{ROLLBACK_INCOMPLETE_SLUG}: summary {result_id} kept; {} of {} originals not restored: {}",
                unrestored.len(),
                originals.len(),
                unrestored.join("; ")
            ));
        }
        // Remove the unverifiable summary only after EVERY original is back
        // and reachable.
        self.store
            .delete(&self.ctx, result_id)
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        Ok(restored)
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

#[cfg_attr(not(feature = "sal"), allow(dead_code))]
fn tier_rank(t: &Tier) -> u8 {
    match t {
        Tier::Short => 0,
        Tier::Mid => 1,
        Tier::Long => 2,
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hooks::events::HookEvent;
    use crate::models::{Memory, Tier};

    fn make_memory(id: &str, ns: &str, content: &str) -> Memory {
        let now = chrono::Utc::now().to_rfc3339();
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: id.to_string(),
            tier: Tier::Long,
            namespace: ns.to_string(),
            title: format!("title-{id}"),
            content: content.to_string(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({}),
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
        }
    }

    // ---- eligible -----------------------------------------------------------

    #[test]
    fn eligible_rejects_single_member_cluster() {
        let m = make_memory("a", "ns", "content");
        // We can't instantiate ConsolidationPass without a real connection,
        // so we test eligible() directly via a thin helper that mirrors the
        // impl — tests the logic, not the struct.
        let cluster = vec![m];
        // mirror of eligible()
        let result = cluster.len() >= 2
            && !cluster[0].namespace.starts_with('_')
            && cluster
                .iter()
                .all(|m2| m2.namespace == cluster[0].namespace);
        assert!(!result, "singleton cluster must not be eligible");
    }

    #[test]
    fn eligible_rejects_reserved_namespace() {
        let m1 = make_memory("a", "_curator", "content a");
        let m2 = make_memory("b", "_curator", "content b");
        let cluster = vec![m1, m2];
        let result = cluster.len() >= 2
            && !cluster[0].namespace.starts_with('_')
            && cluster
                .iter()
                .all(|m2| m2.namespace == cluster[0].namespace);
        assert!(!result, "reserved namespace must not be eligible");
    }

    #[test]
    fn eligible_rejects_mixed_namespace_cluster() {
        let m1 = make_memory("a", "ns1", "content a");
        let m2 = make_memory("b", "ns2", "content b");
        let cluster = vec![m1, m2];
        // Mixed namespaces → not all equal to cluster[0]
        let result = cluster.len() >= 2
            && !cluster[0].namespace.starts_with('_')
            && cluster
                .iter()
                .all(|m2| m2.namespace == cluster[0].namespace);
        assert!(!result, "mixed-namespace cluster must not be eligible");
    }

    // ---- hook event constants -----------------------------------------------
    //
    // #2637 — the pre-#2637 `#[cfg(test)]` stubs `fire_pre_compaction_hook`
    // (returned a hardcoded `true`) + `is_pre_compaction` are GONE: they
    // advertised a gate that never fired in production. The `PreCompaction`
    // classification is pinned by `tests/hook_pipeline_exhaustiveness.rs` and
    // `tests/curator/compaction_test.rs`; the LIVE gate is exercised by
    // `run_pre_compaction_deny_aborts_the_merge_2637` below.

    #[test]
    fn on_compaction_rollback_is_not_pre_event() {
        // on_compaction_rollback is notify-only, not a decision-class event.
        assert!(!crate::hooks::decision::is_pre_event(
            HookEvent::OnCompactionRollback
        ));
    }

    // ---- tier_rank ----------------------------------------------------------

    #[test]
    fn tier_rank_ordering() {
        assert!(tier_rank(&Tier::Short) < tier_rank(&Tier::Mid));
        assert!(tier_rank(&Tier::Mid) < tier_rank(&Tier::Long));
    }

    // ---- ConsolidationPass full trait coverage ------------------------------
    //
    // Issue #1548 — `ConsolidationPass` now operates over the SAL
    // `MemoryStore` trait (`sal`-gated), so this block is too.
    #[cfg(feature = "sal")]
    mod sal_pass_tests {
        use super::*;
        use crate::autonomy::AutonomyLlm;

        use anyhow::Result;
        use std::sync::Mutex;

        /// Deterministic LLM stub mirroring `ReflectionPass::tests::StubLlm`.
        struct StubLlm {
            summary: String,
            calls: Mutex<Vec<String>>,
        }

        impl StubLlm {
            fn new(summary: &str) -> Self {
                Self {
                    summary: summary.to_string(),
                    calls: Mutex::new(Vec::new()),
                }
            }
        }

        impl AutonomyLlm for StubLlm {
            fn auto_tag(&self, _title: &str, _content: &str) -> Result<Vec<String>> {
                Ok(vec![])
            }
            fn detect_contradiction(&self, _a: &str, _b: &str) -> Result<bool> {
                Ok(false)
            }
            fn summarize_memories(&self, memories: &[(String, String)]) -> Result<String> {
                self.calls
                    .lock()
                    .unwrap()
                    .push(format!("summarize:{}", memories.len()));
                Ok(self.summary.clone())
            }
        }

        /// Open a fresh `SqliteStore` at a path beneath a TempDir; the
        /// TempDir is returned so the caller keeps it alive for the test.
        ///
        /// Issue #1548 — `ConsolidationPass` now operates over the SAL
        /// `MemoryStore` trait, so tests pass `&store`. Seeding + assertions
        /// still go through the `crate::db::*` free functions over a raw
        /// connection at the same backing file (`conn_of`).
        use crate::store::sqlite::SqliteStore;

        fn open_db() -> (SqliteStore, tempfile::TempDir) {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("test.db");
            let store = SqliteStore::open(&path).expect("SqliteStore::open");
            (store, dir)
        }

        /// Open a raw `rusqlite::Connection` at the store's backing file for
        /// seeding + assertions via the legacy `crate::db::*` free functions.
        fn conn_of(store: &SqliteStore) -> rusqlite::Connection {
            crate::db::open(store.path()).expect("db::open at store path")
        }

        fn make_memory_full(
            id: &str,
            ns: &str,
            title: &str,
            content: &str,
            tier: Tier,
            priority: i32,
        ) -> Memory {
            let now = chrono::Utc::now().to_rfc3339();
            Memory {
                cid: None,
                valid_from: None,
                valid_until: None,
                id: id.to_string(),
                tier,
                namespace: ns.to_string(),
                title: title.to_string(),
                content: content.to_string(),
                tags: vec![],
                priority,
                confidence: 1.0,
                source: "test".to_string(),
                access_count: 0,
                created_at: now.clone(),
                updated_at: now,
                last_accessed_at: None,
                expires_at: None,
                metadata: serde_json::json!({}),
                reflection_depth: 0,
                memory_kind: crate::models::MemoryKind::Observation,
                entity_id: None,
                persona_version: None,
                citations: Vec::new(),
                source_uri: None,
                source_span: None,
                confidence_source: ConfidenceSource::CallerProvided,
                confidence_signals: None,
                confidence_decayed_at: None,
                version: 1,
                lifecycle_state: crate::models::LifecycleState::Open,
            }
        }

        #[test]
        fn pass_name_is_consolidation() {
            let (store, _dir) = open_db();
            let llm = StubLlm::new("S");
            let pass = ConsolidationPass::new(&store, &llm, false);
            assert_eq!(pass.name(), "consolidation");
        }

        #[tokio::test]
        async fn cluster_without_stored_embeddings_does_not_merge_1774() {
            // #1774 — candidates not stored → get_embedding returns None on
            // both sides → no cosine value → NO merge, even for identical
            // (high-Jaccard) content. A destructive merge is never decided on
            // Jaccard lexical overlap alone.
            let (store, _dir) = open_db();
            let llm = StubLlm::new("S");
            let pass = ConsolidationPass::new(&store, &llm, false);
            let m1 = make_memory_full(
                "a",
                "ns",
                "t1",
                "kubernetes rolling canary deploy strategy",
                Tier::Mid,
                5,
            );
            let m2 = make_memory_full(
                "b",
                "ns",
                "t2",
                "kubernetes rolling canary deploy strategy",
                Tier::Mid,
                5,
            );
            let clusters = pass.cluster(&[m1, m2]).await;
            assert!(
                clusters.is_empty(),
                "un-embedded pairs must not merge on Jaccard alone; got {clusters:?}"
            );
        }

        #[tokio::test]
        async fn cluster_empty_returns_no_groups() {
            let (store, _dir) = open_db();
            let llm = StubLlm::new("S");
            let pass = ConsolidationPass::new(&store, &llm, false);
            let clusters = pass.cluster(&[]).await;
            assert!(clusters.is_empty());
        }

        #[test]
        fn eligible_accepts_valid_cluster() {
            let (store, _dir) = open_db();
            let llm = StubLlm::new("S");
            let pass = ConsolidationPass::new(&store, &llm, false);
            let m1 = make_memory_full("a", "ns", "t1", "c1", Tier::Long, 5);
            let m2 = make_memory_full("b", "ns", "t2", "c2", Tier::Long, 5);
            assert!(pass.eligible(&[m1, m2]));
        }

        #[test]
        fn eligible_rejects_singleton_via_pass() {
            let (store, _dir) = open_db();
            let llm = StubLlm::new("S");
            let pass = ConsolidationPass::new(&store, &llm, false);
            let m = make_memory_full("a", "ns", "t", "c", Tier::Long, 5);
            assert!(!pass.eligible(&[m]));
        }

        #[test]
        fn eligible_rejects_reserved_namespace_via_pass() {
            let (store, _dir) = open_db();
            let llm = StubLlm::new("S");
            let pass = ConsolidationPass::new(&store, &llm, false);
            let m1 = make_memory_full("a", "_curator", "t", "c", Tier::Long, 5);
            let m2 = make_memory_full("b", "_curator", "t", "c", Tier::Long, 5);
            assert!(!pass.eligible(&[m1, m2]));
        }

        #[test]
        fn eligible_rejects_mixed_ns_via_pass() {
            let (store, _dir) = open_db();
            let llm = StubLlm::new("S");
            let pass = ConsolidationPass::new(&store, &llm, false);
            let m1 = make_memory_full("a", "ns1", "t", "c", Tier::Long, 5);
            let m2 = make_memory_full("b", "ns2", "t", "c", Tier::Long, 5);
            assert!(!pass.eligible(&[m1, m2]));
        }

        #[test]
        fn summarize_returns_consolidated_memory() {
            let (store, _dir) = open_db();
            let llm = StubLlm::new("synthesised summary");
            let pass = ConsolidationPass::new(&store, &llm, false);
            let m1 = make_memory_full("a", "ns", "First", "c1", Tier::Mid, 3);
            let m2 = make_memory_full("b", "ns", "Second", "c2", Tier::Long, 7);
            let summary = pass.summarize(&[m1, m2]).unwrap();
            assert!(summary.title.starts_with("[consolidated]"));
            assert_eq!(summary.namespace, "ns");
            assert_eq!(summary.content, "synthesised summary");
            assert_eq!(summary.tier, Tier::Long); // max
            assert_eq!(summary.priority, 7); // max
            // #1746: source held byte-stable with the autonomy path across cutover.
            assert_eq!(summary.source, crate::autonomy::CURATOR_SOURCE_LABEL);
        }

        #[test]
        fn summarize_empty_cluster_errors() {
            let (store, _dir) = open_db();
            let llm = StubLlm::new("S");
            let pass = ConsolidationPass::new(&store, &llm, false);
            let err = pass.summarize(&[]).unwrap_err().to_string();
            assert!(err.contains("empty cluster"));
        }

        #[tokio::test]
        async fn persist_dry_run_is_noop() {
            let (store, _dir) = open_db();
            let llm = StubLlm::new("S");
            let pass = ConsolidationPass::new(&store, &llm, true /* dry_run */);
            let summary = make_memory_full("s", "ns", "t", "c", Tier::Mid, 5);
            // dry_run=true → persist short-circuits regardless of sources.
            pass.persist(&summary, &["x".to_string(), "y".to_string()])
                .await
                .unwrap();
        }

        #[tokio::test]
        async fn persist_empty_sources_is_noop() {
            let (store, _dir) = open_db();
            let llm = StubLlm::new("S");
            let pass = ConsolidationPass::new(&store, &llm, false);
            let summary = make_memory_full("s", "ns", "t", "c", Tier::Mid, 5);
            pass.persist(&summary, &[]).await.unwrap();
        }

        #[tokio::test]
        async fn persist_writes_consolidated_memory() {
            let (store, _dir) = open_db();
            let conn = conn_of(&store);
            let llm = StubLlm::new("synth");
            let pass = ConsolidationPass::new(&store, &llm, false);
            // Insert two source memories.
            let m1 = make_memory_full(
                &uuid::Uuid::new_v4().to_string(),
                "ns",
                "t1",
                "Some keyword content alpha",
                Tier::Mid,
                5,
            );
            let m2 = make_memory_full(
                &uuid::Uuid::new_v4().to_string(),
                "ns",
                "t2",
                "Some keyword content beta",
                Tier::Mid,
                5,
            );
            let id1 = crate::db::insert(&conn, &m1).unwrap();
            let id2 = crate::db::insert(&conn, &m2).unwrap();
            let summary = make_memory_full(
                "s",
                "ns",
                "[consolidated] title",
                "consolidated body",
                Tier::Long,
                5,
            );
            pass.persist(&summary, &[id1, id2]).await.unwrap();
            // Verify the consolidated row is queryable in the namespace.
            let by_title = crate::db::list(
                &conn,
                Some("ns"),
                None,
                16,
                0,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
            let titles: Vec<&str> = by_title.iter().map(|m| m.title.as_str()).collect();
            assert!(titles.iter().any(|t| t.contains("[consolidated]")));
        }

        #[tokio::test]
        async fn verify_missing_id_returns_error() {
            let (store, _dir) = open_db();
            let llm = StubLlm::new("S");
            let pass = ConsolidationPass::new(&store, &llm, false);
            let err = pass
                .verify("no-such-id".to_string())
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("not found in DB"));
        }

        #[tokio::test]
        async fn verify_existing_id_ok() {
            let (store, _dir) = open_db();
            let conn = conn_of(&store);
            let llm = StubLlm::new("S");
            let pass = ConsolidationPass::new(&store, &llm, false);
            let m = make_memory_full(
                &uuid::Uuid::new_v4().to_string(),
                "ns",
                "t",
                "c",
                Tier::Mid,
                5,
            );
            let id = crate::db::insert(&conn, &m).unwrap();
            pass.verify(id).await.unwrap();
        }

        #[test]
        fn stub_llm_auto_tag_and_contradiction_paths() {
            // Exercises StubLlm::auto_tag + detect_contradiction methods.
            let stub = StubLlm::new("S");
            assert!(stub.auto_tag("t", "c").unwrap().is_empty());
            assert!(!stub.detect_contradiction("a", "b").unwrap());
        }

        #[tokio::test]
        async fn cluster_reads_stored_embeddings_and_applies_cosine_gate() {
            // Proves the get_embedding wiring end-to-end (deterministic, no live
            // Embedder): two same-content (high-Jaccard) memories stored with
            // ORTHOGONAL embeddings (cos=0 < 0.75) must NOT merge. If the pass
            // failed to fetch the stored vectors it would fall to Jaccard-only
            // and WRONGLY merge them — so an empty result confirms cluster()
            // reads the stored vectors and the cosine gate fires.
            let (store, _dir) = open_db();
            let conn = conn_of(&store);
            let llm = StubLlm::new("S");
            let dup = "kubernetes rolling canary deploy strategy notes";
            let m1 = make_memory_full(
                &uuid::Uuid::new_v4().to_string(),
                "ns",
                "t1",
                dup,
                Tier::Mid,
                5,
            );
            let m2 = make_memory_full(
                &uuid::Uuid::new_v4().to_string(),
                "ns",
                "t2",
                dup,
                Tier::Mid,
                5,
            );
            crate::db::insert(&conn, &m1).unwrap();
            crate::db::set_embedding(
                &conn,
                &m1.id,
                &[1.0, 0.0],
                &crate::embeddings::embedding_space_fingerprint("test-space"),
            )
            .unwrap();
            crate::db::insert(&conn, &m2).unwrap();
            crate::db::set_embedding(
                &conn,
                &m2.id,
                &[0.0, 1.0],
                &crate::embeddings::embedding_space_fingerprint("test-space"),
            )
            .unwrap();

            let pass = ConsolidationPass::new(&store, &llm, false);
            let clusters = pass.cluster(&[m1, m2]).await;
            assert!(
                clusters.is_empty(),
                "orthogonal stored vectors must block the cosine gate (no merge); \
                 got {clusters:?} — get_embedding wiring may be broken"
            );

            // Sanity: the SAL get_embedding round-trips the stored vector.
            let v = store
                .get_embedding(&pass.ctx, &candidates_first_id(&conn))
                .await
                .unwrap();
            assert!(v.is_some(), "get_embedding must read back a stored vector");
        }

        /// First memory id in `ns` (helper for the get_embedding round-trip).
        fn candidates_first_id(conn: &rusqlite::Connection) -> String {
            crate::db::list(
                conn,
                Some("ns"),
                None,
                1,
                0,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap()
            .first()
            .map(|m| m.id.clone())
            .expect("at least one row")
        }

        #[tokio::test]
        async fn persist_propagates_db_consolidate_failure() {
            // Drives the `?` propagation. Pass non-existent source ids and an
            // empty title — consolidate will fail on the missing source rows.
            let (store, _dir) = open_db();
            let llm = StubLlm::new("S");
            let pass = ConsolidationPass::new(&store, &llm, false);
            let summary = make_memory_full("s", "ns", "[consolidated] x", "c", Tier::Mid, 5);
            // Non-existent source IDs → consolidate should error.
            let res = pass
                .persist(
                    &summary,
                    &["nope-id-1".to_string(), "nope-id-2".to_string()],
                )
                .await;
            assert!(
                res.is_err(),
                "expected consolidate to fail on missing sources"
            );
        }

        // ---- run() orchestration (#1738 slice-1) ----------------------------

        /// Seed two near-duplicate memories (high Jaccard overlap, same ns,
        /// no embedder → Jaccard clustering) and return their live ids +
        /// in-memory `Memory` rows for use as `run` candidates.
        fn seed_two_dupes(conn: &rusqlite::Connection) -> Vec<Memory> {
            let m1 = make_memory_full(
                &uuid::Uuid::new_v4().to_string(),
                "ns",
                "t1",
                "kubernetes rolling canary deploy strategy notes",
                Tier::Mid,
                5,
            );
            let m2 = make_memory_full(
                &uuid::Uuid::new_v4().to_string(),
                "ns",
                "t2",
                "kubernetes rolling canary deploy strategy notes",
                Tier::Mid,
                5,
            );
            crate::db::insert(conn, &m1).unwrap();
            crate::db::insert(conn, &m2).unwrap();
            // #1774 — both sides need a stored embedding to clear the cosine
            // gate; attach aligned vectors (cosine = 1.0) so the dup pair
            // clusters (the un-embedded path no longer merges).
            crate::db::set_embedding(
                conn,
                &m1.id,
                &[1.0, 0.0],
                &crate::embeddings::embedding_space_fingerprint("test-space"),
            )
            .unwrap();
            crate::db::set_embedding(
                conn,
                &m2.id,
                &[1.0, 0.0],
                &crate::embeddings::embedding_space_fingerprint("test-space"),
            )
            .unwrap();
            vec![m1, m2]
        }

        #[tokio::test]
        async fn run_dry_run_counts_eligible_without_writing() {
            let (store, _dir) = open_db();
            let conn = conn_of(&store);
            let candidates = seed_two_dupes(&conn);
            let llm = StubLlm::new("synth");
            let pass = ConsolidationPass::new(&store, &llm, true /* dry_run */);

            let out = pass.run(&candidates).await.unwrap();
            assert!(out.clusters_formed >= 1, "should form ≥1 cluster");
            assert!(out.eligible_clusters >= 1, "the dup cluster is eligible");
            assert_eq!(out.memories_consolidated, 0, "dry-run must not consolidate");
            // No LLM summarise happened in dry-run.
            assert!(
                llm.calls.lock().unwrap().is_empty(),
                "dry-run skips summarize"
            );
            // No `[consolidated]` row was written; both sources still live.
            let rows = crate::db::list(
                &conn,
                Some("ns"),
                None,
                16,
                0,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
            assert!(
                !rows.iter().any(|m| m.title.starts_with("[consolidated]")),
                "dry-run must not write a consolidated row"
            );
            assert_eq!(rows.len(), 2, "both source rows remain");
        }

        struct SummaryEdit<'a> {
            store: &'a dyn MemoryStore,
            id: String,
        }

        impl AutonomyLlm for SummaryEdit<'_> {
            fn auto_tag(&self, _: &str, _: &str) -> Result<Vec<String>> {
                Ok(vec![])
            }
            fn detect_contradiction(&self, _: &str, _: &str) -> Result<bool> {
                Ok(false)
            }
            fn summarize_memories(&self, _: &[(String, String)]) -> Result<String> {
                crate::llm::block_on_local_bounded(
                    std::time::Duration::from_secs(15),
                    || async {
                        self.store
                            .update(
                                &CallerContext::for_admin(CONSOLIDATOR_AGENT_ID),
                                &self.id,
                                crate::store::UpdatePatch {
                                    content: Some("distinctive committed v2".to_string()),
                                    ..Default::default()
                                },
                            )
                            .await
                    },
                )??;
                Ok("summary of v1 only".to_string())
            }
        }

        async fn issue_4045_4046_matrix(store: &dyn MemoryStore, edit: bool, summary: &str) {
            let ctx = CallerContext::for_admin(CONSOLIDATOR_AGENT_ID);
            let namespace = uuid::Uuid::new_v4().to_string();
            let mut candidates = Vec::new();
            for title in ["first", "second"] {
                let memory = make_memory_full(
                    &uuid::Uuid::new_v4().to_string(),
                    &namespace,
                    title,
                    "kubernetes rolling canary deploy strategy notes",
                    Tier::Mid,
                    5,
                );
                let vector = vec![1.0; 384];
                store.store(&ctx, &memory).await.unwrap();
                store
                    .update_embedding(
                        &ctx,
                        &memory.id,
                        Some(&vector),
                        &crate::embeddings::embedding_space_fingerprint("test-space"),
                    )
                    .await
                    .unwrap();
                candidates.push(store.get(&ctx, &memory.id).await.unwrap());
            }
            let editor = SummaryEdit {
                store,
                id: candidates[0].id.clone(),
            };
            let stub = StubLlm::new(summary);
            let llm: &dyn AutonomyLlm = if edit { &editor } else { &stub };
            let report = ConsolidationPass::new(store, llm, false)
                .run(&candidates)
                .await
                .unwrap();
            assert_eq!(report.eligible_clusters, 1);
            if edit || summary.trim().is_empty() {
                assert_eq!(
                    report.memories_consolidated, 0,
                    "invalid or stale summary must be refused"
                );
                assert!(!report.errors.is_empty());
                let mut filter = crate::store::Filter::new();
                filter.namespace = Some(namespace.clone());
                // Ask for one extra row so an unexpected summary is observable.
                filter.limit = candidates.len() + 1;
                assert_eq!(
                    store.list(&ctx, &filter).await.unwrap().len(),
                    2,
                    "refused consolidation must not commit a summary"
                );
                // #4350 — a refused consolidation (empty summary OR a stale
                // source) leaves no rollback entry, so none may be reported.
                assert_eq!(report.rollback_entries_written, 0);
                for (index, source) in candidates.iter().enumerate() {
                    let row = store.get(&ctx, &source.id).await.unwrap();
                    let expected = if edit && index == 0 {
                        "distinctive committed v2"
                    } else {
                        &source.content
                    };
                    assert_eq!(row.content, expected);
                    assert_eq!(row.lifecycle_state, source.lifecycle_state);
                }
            } else {
                assert_eq!(report.memories_consolidated, 2);
                assert!(report.errors.is_empty(), "{:?}", report.errors);
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn issue_4045_4046_sqlite_disposition_matrix() {
            let flags = crate::test_support::LineageDagIsolation::new();
            for tombstone in [false, true] {
                flags.set_lineage_dag(tombstone);
                flags.set_consolidate_tombstone_sources(tombstone);
                for (edit, summary) in [
                    (true, "summary"),
                    (false, ""),
                    (false, " \n\t"),
                    (false, "valid summary"),
                ] {
                    let (store, _dir) = open_db();
                    issue_4045_4046_matrix(&store, edit, summary).await;
                }
            }
        }

        #[cfg(feature = "sal-postgres")]
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn issue_4045_4046_postgres_disposition_matrix() {
            let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
                return;
            };
            let store = crate::store::postgres::PostgresStore::connect(&url)
                .await
                .unwrap();
            let flags = crate::test_support::LineageDagIsolation::new();
            for tombstone in [false, true] {
                flags.set_lineage_dag(tombstone);
                flags.set_consolidate_tombstone_sources(tombstone);
                for (edit, summary) in [
                    (true, "summary"),
                    (false, ""),
                    (false, " \n\t"),
                    (false, "valid summary"),
                ] {
                    issue_4045_4046_matrix(&store, edit, summary).await;
                }
            }
        }

        #[tokio::test]
        async fn issue_4046_empty_summary_preserves_sources() {
            for summary in ["", " \n\t"] {
                let (store, _dir) = open_db();
                let conn = conn_of(&store);
                let candidates = seed_two_dupes(&conn);
                let llm = StubLlm::new(summary);
                let report = ConsolidationPass::new(&store, &llm, false)
                    .run(&candidates)
                    .await
                    .unwrap();
                assert_eq!(report.memories_consolidated, 0);
                assert_eq!(report.rollback_entries_written, 0);
                assert!(!report.errors.is_empty());
                for source in candidates {
                    let actual = crate::db::get(&conn, &source.id).unwrap().unwrap();
                    assert_eq!(actual.content, source.content);
                    assert_eq!(actual.lifecycle_state, source.lifecycle_state);
                }
                let count: i64 = conn
                    .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(count, 2);
            }
        }

        // ---- #4350 failed-discard branch, both arms, both backends ----

        /// Store wrapper that injects the three faults the counter depends on:
        /// the version-checked persist, the summary read-back (`verify`), and
        /// the delete of the pending write-ahead row (every row stored
        /// through the wrapper while the pass runs IS a write-ahead row).
        struct FaultStore<'a> {
            inner: &'a dyn MemoryStore,
            fail_persist: bool,
            fail_verify: bool,
            fail_discard: bool,
            summary_id: Mutex<Option<String>>,
            stored: Mutex<Vec<String>>,
        }

        fn injected(what: &str) -> StoreError {
            StoreError::Backend(crate::store::BoxBackendError::new(format!(
                "injected {what} failure (#4350)"
            )))
        }

        #[async_trait::async_trait]
        impl MemoryStore for FaultStore<'_> {
            async fn read_atom_columns(
                &self,
                _ctx: &crate::store::CallerContext,
                _ids: &[String],
            ) -> crate::store::StoreResult<Vec<crate::portability::dto::AtomColumnsDto>>
            {
                Err(crate::store::StoreError::UnsupportedCapability {
                    capability: "READ_ATOM_COLUMNS".to_string(),
                })
            }

            async fn apply_atom_columns(
                &self,
                _ctx: &crate::store::CallerContext,
                _entries: &[crate::portability::dto::AtomColumnsDto],
            ) -> crate::store::StoreResult<crate::portability::atom_columns::AtomColumnsApplied>
            {
                Err(crate::store::StoreError::UnsupportedCapability {
                    capability: "APPLY_ATOM_COLUMNS".to_string(),
                })
            }

            async fn import_rows(
                &self,
                _ctx: &crate::store::CallerContext,
                _req: crate::store::AdminImportRequest,
            ) -> crate::store::StoreResult<crate::store::AdminImportOutcome> {
                Err(crate::store::StoreError::UnsupportedCapability {
                    capability: "IMPORT_ROWS".to_string(),
                })
            }

            fn capabilities(&self) -> crate::store::Capabilities {
                self.inner.capabilities()
            }
            async fn store(
                &self,
                ctx: &CallerContext,
                memory: &Memory,
            ) -> crate::store::StoreResult<String> {
                let id = self.inner.store(ctx, memory).await?;
                self.stored.lock().unwrap().push(id.clone());
                Ok(id)
            }
            async fn get(
                &self,
                ctx: &CallerContext,
                id: &str,
            ) -> crate::store::StoreResult<Memory> {
                if self.fail_verify && self.summary_id.lock().unwrap().as_deref() == Some(id) {
                    return Err(StoreError::NotFound { id: id.to_string() });
                }
                self.inner.get(ctx, id).await
            }
            async fn update(
                &self,
                ctx: &CallerContext,
                id: &str,
                patch: crate::store::UpdatePatch,
            ) -> crate::store::StoreResult<()> {
                self.inner.update(ctx, id, patch).await
            }
            async fn delete(&self, ctx: &CallerContext, id: &str) -> crate::store::StoreResult<()> {
                if self.fail_discard && self.stored.lock().unwrap().iter().any(|s| s == id) {
                    return Err(injected("discard"));
                }
                self.inner.delete(ctx, id).await
            }
            async fn list(
                &self,
                ctx: &CallerContext,
                filter: &crate::store::Filter,
            ) -> crate::store::StoreResult<Vec<Memory>> {
                self.inner.list(ctx, filter).await
            }
            async fn search(
                &self,
                ctx: &CallerContext,
                query: &str,
                filter: &crate::store::Filter,
            ) -> crate::store::StoreResult<Vec<Memory>> {
                self.inner.search(ctx, query, filter).await
            }
            async fn verify(
                &self,
                ctx: &CallerContext,
                id: &str,
            ) -> crate::store::StoreResult<crate::store::VerifyReport> {
                self.inner.verify(ctx, id).await
            }
            async fn link(
                &self,
                ctx: &CallerContext,
                link: &crate::models::MemoryLink,
            ) -> crate::store::StoreResult<()> {
                self.inner.link(ctx, link).await
            }
            async fn restore_link(
                &self,
                ctx: &CallerContext,
                link: &crate::models::MemoryLink,
                gates: crate::portability::link_restore::LinkRestoreGates,
                tally: &mut crate::portability::link_restore::LinkAdmission,
                warnings: &mut Vec<String>,
            ) -> crate::store::StoreResult<crate::portability::link_restore::LinkRestoreOutcome>
            {
                self.inner
                    .restore_link(ctx, link, gates, tally, warnings)
                    .await
            }
            async fn list_links(
                &self,
                namespace: Option<&str>,
            ) -> crate::store::StoreResult<Vec<crate::models::MemoryLink>> {
                self.inner.list_links(namespace).await
            }
            async fn register_agent(
                &self,
                ctx: &CallerContext,
                agent: &crate::models::AgentRegistration,
            ) -> crate::store::StoreResult<()> {
                self.inner.register_agent(ctx, agent).await
            }
            async fn get_embedding_with_space(
                &self,
                ctx: &CallerContext,
                id: &str,
            ) -> crate::store::StoreResult<Option<(Vec<f32>, Option<String>)>> {
                self.inner.get_embedding_with_space(ctx, id).await
            }
            async fn consolidate(
                &self,
                ctx: &CallerContext,
                ids: &[String],
                title: &str,
                summary: &str,
                namespace: &str,
                tier: &Tier,
                source: &str,
                consolidator_agent_id: &str,
            ) -> crate::store::StoreResult<String> {
                self.inner
                    .consolidate(
                        ctx,
                        ids,
                        title,
                        summary,
                        namespace,
                        tier,
                        source,
                        consolidator_agent_id,
                    )
                    .await
            }
            async fn consolidate_with_expected_versions(
                &self,
                ctx: &CallerContext,
                ids: &[String],
                title: &str,
                summary: &str,
                namespace: &str,
                tier: &Tier,
                source: &str,
                consolidator_agent_id: &str,
                expected_versions: Option<&[i64]>,
            ) -> crate::store::StoreResult<String> {
                if self.fail_persist {
                    return Err(injected("persist"));
                }
                let id = self
                    .inner
                    .consolidate_with_expected_versions(
                        ctx,
                        ids,
                        title,
                        summary,
                        namespace,
                        tier,
                        source,
                        consolidator_agent_id,
                        expected_versions,
                    )
                    .await?;
                *self.summary_id.lock().unwrap() = Some(id.clone());
                Ok(id)
            }
            async fn restore_or_conflict(
                &self,
                ctx: &CallerContext,
                memory: &Memory,
            ) -> crate::store::StoreResult<String> {
                self.inner.restore_or_conflict(ctx, memory).await
            }
        }

        /// Run one pass over a fresh pair under the given faults. Returns
        /// `(rollback_entries_written, write-ahead rows still present, errors)`.
        async fn fault_run(
            store: &dyn MemoryStore,
            fail_persist: bool,
            fail_verify: bool,
            fail_discard: bool,
        ) -> (usize, usize, Vec<String>) {
            let ctx = CallerContext::for_admin(CONSOLIDATOR_AGENT_ID);
            let namespace = uuid::Uuid::new_v4().to_string();
            let mut candidates = Vec::new();
            for title in ["first", "second"] {
                let memory = make_memory_full(
                    &uuid::Uuid::new_v4().to_string(),
                    &namespace,
                    title,
                    "kubernetes rolling canary deploy strategy notes",
                    Tier::Mid,
                    5,
                );
                store.store(&ctx, &memory).await.unwrap();
                store
                    .update_embedding(
                        &ctx,
                        &memory.id,
                        Some(&vec![1.0; 384]),
                        &crate::embeddings::embedding_space_fingerprint("test-space"),
                    )
                    .await
                    .unwrap();
                candidates.push(store.get(&ctx, &memory.id).await.unwrap());
            }
            let fault = FaultStore {
                inner: store,
                fail_persist,
                fail_verify,
                fail_discard,
                summary_id: Mutex::new(None),
                stored: Mutex::new(Vec::new()),
            };
            let llm = StubLlm::new("synthesized summary");
            let report = ConsolidationPass::new(&fault, &llm, false)
                .run(&candidates)
                .await
                .unwrap();
            let stored = fault.stored.lock().unwrap().clone();
            let mut present = 0;
            for id in &stored {
                if store.get(&ctx, id).await.is_ok() {
                    present += 1;
                }
            }
            (report.rollback_entries_written, present, report.errors)
        }

        async fn issue_4350_discard_matrix(store: &dyn MemoryStore) {
            let _dag = crate::test_support::no_lineage_dag_guard();
            // (persist fails, verify fails, discard fails, expected err text)
            let cases = [
                (true, false, false, "persist failed"), // A
                (true, false, true, "persist failed"),  // B
                (false, true, false, "verify failed"),  // C
                (false, true, true, "verify failed"),   // D
            ];
            for (persist, verify, discard, needle) in cases {
                let (counter, rows, errors) = fault_run(store, persist, verify, discard).await;
                let label = format!("persist={persist} verify={verify} discard={discard}");
                assert!(
                    errors.iter().any(|e| e.contains(needle)),
                    "{label}: {errors:?}"
                );
                // The counter must equal the write-ahead rows that still exist.
                assert_eq!(counter, rows, "{label}: counter vs surviving rows");
                assert_eq!(
                    rows,
                    usize::from(discard),
                    "{label}: a failed discard leaves the row"
                );
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn issue_4350_sqlite_failed_discard_keeps_counter_honest() {
            let (store, _dir) = open_db();
            issue_4350_discard_matrix(&store).await;
        }

        /// Skips only when the URL is unset; a SET but unreachable URL FAILS
        /// (the connect `unwrap`), never silently passes.
        #[cfg(feature = "sal-postgres")]
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn issue_4350_postgres_failed_discard_keeps_counter_honest() {
            let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
                return;
            };
            let store = crate::store::postgres::PostgresStore::connect(&url)
                .await
                .unwrap();
            issue_4350_discard_matrix(&store).await;
        }

        #[tokio::test]
        async fn run_real_mode_consolidates_cluster() {
            // #3577 reader guard: this test consolidates under the DEFAULT
            // flags (hard-delete, no lineage DAG); a sibling seeder (the #2894
            // tombstone-mode pin, the consolidate_federation seeders) must not
            // flip the process-global flag mid-body.
            let _dag = crate::test_support::no_lineage_dag_guard();
            let (store, _dir) = open_db();
            let conn = conn_of(&store);
            let candidates = seed_two_dupes(&conn);
            let llm = StubLlm::new("synthesised consolidation");
            let pass = ConsolidationPass::new(&store, &llm, false /* real */);

            let out = pass.run(&candidates).await.unwrap();
            assert!(out.clusters_formed >= 1);
            assert!(out.eligible_clusters >= 1);
            assert_eq!(out.memories_consolidated, 2, "both sources folded in");
            assert!(
                out.errors.is_empty(),
                "no per-cluster errors: {:?}",
                out.errors
            );
            // The `[consolidated]` row landed and the sources were soft-deleted.
            let rows = crate::db::list(
                &conn,
                Some("ns"),
                None,
                16,
                0,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
            assert!(
                rows.iter().any(|m| m.title.starts_with("[consolidated]")),
                "a consolidated row must exist"
            );
        }

        /// #8443 code M1 probe: records what the grounded summariser is handed.
        struct GroundingProbe {
            seen: Mutex<Vec<(Option<String>, Vec<(String, String)>)>>,
        }

        impl AutonomyLlm for GroundingProbe {
            fn auto_tag(&self, _title: &str, _content: &str) -> Result<Vec<String>> {
                Ok(vec![])
            }
            fn detect_contradiction(&self, _a: &str, _b: &str) -> Result<bool> {
                Ok(false)
            }
            fn summarize_memories(&self, _memories: &[(String, String)]) -> Result<String> {
                Ok("probe summary".to_string())
            }
            fn summarize_memories_grounded(
                &self,
                owner: Option<&str>,
                memories: &[(String, String)],
            ) -> Result<String> {
                self.seen
                    .lock()
                    .unwrap()
                    .push((owner.map(str::to_string), memories.to_vec()));
                Ok("probe summary".to_string())
            }
        }

        /// Seed one authored source per entry of `authors` (aligned embeddings
        /// so the pair clusters) and declare `owner` the namespace owner.
        async fn seed_authored_cluster(
            store: &SqliteStore,
            conn: &rusqlite::Connection,
            authors: &[&str],
            owner: &str,
        ) -> Vec<Memory> {
            let mut out = Vec::new();
            for (i, author) in authors.iter().enumerate() {
                let mut m = make_memory_full(
                    &uuid::Uuid::new_v4().to_string(),
                    "ns",
                    &format!("t{i}"),
                    "kubernetes rolling canary deploy strategy notes",
                    Tier::Mid,
                    5,
                );
                m.metadata = serde_json::json!({ "agent_id": author });
                crate::db::insert(conn, &m).unwrap();
                crate::db::set_embedding(
                    conn,
                    &m.id,
                    &[1.0, 0.0],
                    &crate::embeddings::embedding_space_fingerprint("test-space"),
                )
                .unwrap();
                out.push(m);
            }
            let mut std_mem = make_memory_full(
                &uuid::Uuid::new_v4().to_string(),
                "ns",
                "namespace standard",
                "the standard of this namespace",
                Tier::Long,
                5,
            );
            std_mem.metadata = serde_json::json!({ "agent_id": owner });
            crate::db::insert(conn, &std_mem).unwrap();
            store
                .set_namespace_standard(
                    &CallerContext::for_admin("ai:curator"),
                    "ns",
                    &std_mem.id,
                    None,
                )
                .await
                .unwrap();
            out
        }

        /// The stored `content_principal` of the `[consolidated]` row in `ns`.
        fn consolidated_principal(conn: &rusqlite::Connection) -> Option<String> {
            let rows = crate::db::list(
                conn,
                Some("ns"),
                None,
                16,
                0,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
            let row = rows
                .iter()
                .find(|m| m.title.starts_with("[consolidated]"))
                .expect("a consolidated row exists");
            crate::role_grounding::content_principal(&row.metadata).map(str::to_string)
        }

        fn probe() -> GroundingProbe {
            GroundingProbe {
                seen: Mutex::new(Vec::new()),
            }
        }

        #[tokio::test]
        async fn run_owner_authored_cluster_carries_no_principal_8443() {
            // Code M1 lens probe: the curator writes the consolidation under
            // its own id, but the namespace owner's own rows stay owner content.
            let _dag = crate::test_support::no_lineage_dag_guard();
            let (store, _dir) = open_db();
            let conn = conn_of(&store);
            let cands =
                seed_authored_cluster(&store, &conn, &["ai:owner", "ai:owner"], "ai:owner").await;
            let llm = probe();
            let pass = ConsolidationPass::new(&store, &llm, false);
            let out = pass.run(&cands).await.unwrap();
            assert_eq!(out.memories_consolidated, 2, "{:?}", out.errors);
            let seen = llm.seen.lock().unwrap();
            let (owner, items) = seen.first().expect("summariser ran");
            assert_eq!(owner.as_deref(), Some("ai:owner"));
            assert!(
                items.iter().all(|(_, c)| !c.contains("source principal")),
                "owner content must not be labelled foreign: {items:?}"
            );
            drop(seen);
            assert_eq!(consolidated_principal(&conn), None);
        }

        #[tokio::test]
        async fn run_foreign_and_mixed_clusters_keep_their_principal_8443() {
            let _dag = crate::test_support::no_lineage_dag_guard();
            let (store, _dir) = open_db();
            let conn = conn_of(&store);
            let cands =
                seed_authored_cluster(&store, &conn, &["ai:eve", "ai:eve"], "ai:owner").await;
            let llm = probe();
            let pass = ConsolidationPass::new(&store, &llm, false);
            pass.run(&cands).await.unwrap();
            assert_eq!(consolidated_principal(&conn).as_deref(), Some("ai:eve"));

            let (store, _dir) = open_db();
            let conn = conn_of(&store);
            let cands =
                seed_authored_cluster(&store, &conn, &["ai:owner", "ai:eve"], "ai:owner").await;
            let llm = probe();
            let pass = ConsolidationPass::new(&store, &llm, false);
            let out = pass.run(&cands).await.unwrap();
            // #8758: cross-owner clusters are partitioned and never merged.
            assert_eq!(out.memories_consolidated, 0);
            let rows = crate::db::list(
                &conn,
                Some("ns"),
                None,
                16,
                0,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
            assert!(
                !rows.iter().any(|m| m.title.starts_with("[consolidated]")),
                "cross-owner cluster must not consolidate (#8758)"
            );
        }

        #[tokio::test]
        async fn run_pre_compaction_deny_aborts_the_merge_2637() {
            // #2637 (R-203) — the `PreCompaction` decision gate must fire BEFORE
            // the curator's autonomous hard-DELETE merge, and a Deny must ABORT
            // the cluster: no summarise (llm untouched), no persist (both source
            // rows survive), no `[consolidated]` row. Injecting the gate stub —
            // rather than the process-global `OnceLock` — keeps this test from
            // contaminating sibling lib tests (the gate cannot be reset).
            //
            // At the parent commit (no consult wired into `run()`) this FAILS:
            // the merge proceeds, `memories_consolidated == 2`, a `[consolidated]`
            // row lands, and the llm summariser IS called.
            let (store, _dir) = open_db();
            let conn = conn_of(&store);
            let candidates = seed_two_dupes(&conn);
            let llm = StubLlm::new("must-not-be-summarised");

            // A fail-closed `pre_compaction` gate: it records that it fired and
            // refuses (mirrors a required-but-absent hook → stringified 503 Deny).
            let fired = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let fired_probe = std::sync::Arc::clone(&fired);
            let deny_gate: PreCompactionGate =
                std::sync::Arc::new(move |namespaces: &[String], _payload: &serde_json::Value| {
                    fired_probe.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    // The gate is scoped to the cluster's substrate-resolved
                    // namespace, never a caller-supplied key.
                    assert_eq!(namespaces, ["ns"], "gate scoped to the cluster ns");
                    Err("refused by hooks.enforce gate (code 503): \
                         pre_compaction REQUIRED but NO enabled hook"
                        .to_string())
                });

            let pass = ConsolidationPass::new(&store, &llm, false /* real */)
                .with_pre_compaction_gate(deny_gate);

            let out = pass.run(&candidates).await.unwrap();

            // The gate fired for the one eligible cluster and denied it.
            assert_eq!(
                fired.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "PreCompaction gate must be consulted once for the eligible cluster"
            );
            assert_eq!(out.eligible_clusters, 1, "the dup pair is eligible");
            assert_eq!(
                out.clusters_denied_by_hook, 1,
                "the denied cluster is counted"
            );
            assert_eq!(
                out.memories_consolidated, 0,
                "a Deny must abort the destructive merge"
            );
            assert_eq!(
                out.rollback_entries_written, 0,
                "no rollback entry for an aborted merge"
            );
            assert!(
                out.errors.is_empty(),
                "a clean Deny is not a per-cluster error: {:?}",
                out.errors
            );

            // The summariser was never reached — the gate short-circuited first.
            assert!(
                llm.calls.lock().unwrap().is_empty(),
                "Deny must short-circuit BEFORE summarize"
            );

            // Both source rows survive; no `[consolidated]` row was written.
            let rows = crate::db::list(
                &conn,
                Some("ns"),
                None,
                16,
                0,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
            assert_eq!(rows.len(), 2, "both sources survive the aborted merge");
            assert!(
                !rows.iter().any(|m| m.title.starts_with("[consolidated]")),
                "no consolidated row on a denied cluster"
            );
        }

        #[tokio::test]
        async fn run_real_mode_persists_reversible_rollback_entry() {
            // #3577 reader guard: this test consolidates under the DEFAULT
            // flags (hard-delete, no lineage DAG); a sibling seeder (the #2894
            // tombstone-mode pin, the consolidate_federation seeders) must not
            // flip the process-global flag mid-body.
            let _dag = crate::test_support::no_lineage_dag_guard();
            // #1745 — real-mode consolidation must leave an operator-reversible
            // RollbackEntry::Consolidate in _curator/rollback so
            // `curator --rollback` can undo the hard-DELETE merge, at parity
            // with the autonomy Pass-1 path.
            let (store, _dir) = open_db();
            let conn = conn_of(&store);
            let candidates = seed_two_dupes(&conn);
            let llm = StubLlm::new("synthesised consolidation");
            let pass = ConsolidationPass::new(&store, &llm, false /* real */);

            let out = pass.run(&candidates).await.unwrap();
            assert_eq!(out.memories_consolidated, 2);
            assert_eq!(
                out.rollback_entries_written, 1,
                "one reversible rollback entry per verified consolidation"
            );

            // A _curator/rollback row landed, tagged as a consolidate entry.
            let log = crate::db::list(
                &conn,
                Some("_curator/rollback"),
                None,
                16,
                0,
                None,
                None,
                None,
                None,
                None,
                None, // #1834 valid_at (no as-of)
            )
            .unwrap();
            assert_eq!(log.len(), 1, "exactly one rollback entry written");
            assert!(log[0].content.contains("consolidate"));

            // Round-trip: the entry deserialises and reverses via the SAME
            // operator path — originals restored, consolidated summary removed —
            // proving end-to-end `--rollback` parity, not just a written row.
            let entry: crate::autonomy::RollbackEntry =
                serde_json::from_str(&log[0].content).unwrap();
            let applied = crate::autonomy::reverse_rollback_entry(&conn, &entry).unwrap();
            assert!(applied, "reverse applied");
            for m in &candidates {
                assert!(
                    crate::db::get(&conn, &m.id).unwrap().is_some(),
                    "{} restored by --rollback",
                    m.id
                );
            }
            let rows = crate::db::list(
                &conn,
                Some("ns"),
                None,
                16,
                0,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
            assert!(
                !rows.iter().any(|m| m.title.starts_with("[consolidated]")),
                "consolidated summary removed by rollback"
            );
        }

        #[tokio::test]
        async fn clustering_membership_parity_with_autonomy() {
            // #1746 equivalence gate: the SAL ConsolidationPass clustering must
            // produce the SAME cluster membership as the live
            // autonomy::find_consolidation_clusters on an identical corpus —
            // multi-namespace + STORED embeddings so the cosine-AND-jaccard path
            // (not just the jaccard fallback) is exercised. Compared as
            // sets-of-id-sets because HashMap namespace-iteration order is
            // non-deterministic (positional compare would flake).
            use std::collections::BTreeSet;
            let (store, _dir) = open_db();
            let conn = conn_of(&store);

            let dup_a = "kubernetes rolling canary deploy strategy notes";
            let dup_b = "postgres vacuum autovacuum tuning bloat thresholds detail";
            let a1 = make_memory_full(
                &uuid::Uuid::new_v4().to_string(),
                "a",
                "t1",
                dup_a,
                Tier::Mid,
                5,
            );
            let a2 = make_memory_full(
                &uuid::Uuid::new_v4().to_string(),
                "a",
                "t2",
                dup_a,
                Tier::Mid,
                5,
            );
            let b1 = make_memory_full(
                &uuid::Uuid::new_v4().to_string(),
                "b",
                "t1",
                dup_b,
                Tier::Mid,
                5,
            );
            let b2 = make_memory_full(
                &uuid::Uuid::new_v4().to_string(),
                "b",
                "t2",
                dup_b,
                Tier::Mid,
                5,
            );
            for m in [&a1, &a2, &b1, &b2] {
                crate::db::insert(&conn, m).unwrap();
            }
            // Aligned embeddings within each namespace → cosine gate passes.
            crate::db::set_embedding(
                &conn,
                &a1.id,
                &[1.0, 0.0],
                &crate::embeddings::embedding_space_fingerprint("test-space"),
            )
            .unwrap();
            crate::db::set_embedding(
                &conn,
                &a2.id,
                &[1.0, 0.0],
                &crate::embeddings::embedding_space_fingerprint("test-space"),
            )
            .unwrap();
            crate::db::set_embedding(
                &conn,
                &b1.id,
                &[0.0, 1.0],
                &crate::embeddings::embedding_space_fingerprint("test-space"),
            )
            .unwrap();
            crate::db::set_embedding(
                &conn,
                &b2.id,
                &[0.0, 1.0],
                &crate::embeddings::embedding_space_fingerprint("test-space"),
            )
            .unwrap();

            let cands = vec![a1, a2, b1, b2];

            // Autonomy side (sync) → set of id-sets.
            let autonomy_sets: BTreeSet<BTreeSet<String>> =
                crate::autonomy::find_consolidation_clusters(&conn, &cands)
                    .iter()
                    .map(|c| c.iter().map(|m| m.id.clone()).collect())
                    .collect();

            // SAL side (async) → set of id-sets.
            let llm = StubLlm::new("S");
            let pass = ConsolidationPass::new(&store, &llm, true);
            let sal_sets: BTreeSet<BTreeSet<String>> = pass
                .cluster(&cands)
                .await
                .iter()
                .map(|c| c.iter().cloned().collect())
                .collect();

            assert_eq!(
                autonomy_sets, sal_sets,
                "SAL clustering membership must match autonomy::find_consolidation_clusters"
            );
            // Sanity: each namespace formed its own 2-member cluster.
            assert_eq!(autonomy_sets.len(), 2, "two namespaces → two clusters");
            assert!(autonomy_sets.iter().all(|s| s.len() == 2));
        }

        // ---- Stage-6 rollback (#664, slice-2) -------------------------------

        #[tokio::test]
        async fn rollback_consolidation_restores_originals_and_deletes_result() {
            // #3577 reader guard: this test consolidates under the DEFAULT
            // flags (hard-delete, no lineage DAG); a sibling seeder (the #2894
            // tombstone-mode pin, the consolidate_federation seeders) must not
            // flip the process-global flag mid-body.
            let _dag = crate::test_support::no_lineage_dag_guard();
            let (store, _dir) = open_db();
            let conn = conn_of(&store);
            let candidates = seed_two_dupes(&conn);
            let llm = StubLlm::new("synth");
            let pass = ConsolidationPass::new(&store, &llm, false);

            // Consolidate for real: sources removed, result minted.
            let summary = pass.summarize(&candidates).unwrap();
            let ids: Vec<String> = candidates.iter().map(|m| m.id.clone()).collect();
            let result_id = pass.persist(&summary, &ids).await.unwrap();
            assert!(crate::db::get(&conn, &result_id).unwrap().is_some());
            for m in &candidates {
                assert!(
                    crate::db::get(&conn, &m.id).unwrap().is_none(),
                    "source merged away"
                );
            }

            // Roll back: originals restored (same ids), result removed.
            let restored = pass
                .rollback_consolidation(&candidates, &result_id)
                .await
                .unwrap();
            assert_eq!(restored, 2);
            for m in &candidates {
                assert!(
                    crate::db::get(&conn, &m.id).unwrap().is_some(),
                    "{} restored",
                    m.id
                );
            }
            assert!(
                crate::db::get(&conn, &result_id).unwrap().is_none(),
                "unverifiable summary removed"
            );
        }

        /// The `(id, archive_reason)` rows of `namespace`'s archive, sorted.
        async fn archive_rows_9178(
            store: &dyn MemoryStore,
            namespace: &str,
        ) -> Vec<(String, String)> {
            let rows = store.list_archived(Some(namespace), 100, 0).await.unwrap();
            let mut out: Vec<(String, String)> = rows
                .iter()
                .map(|r| {
                    let field = |k: &str| r[k].as_str().unwrap_or_default().to_string();
                    (field("id"), field("archive_reason"))
                })
                .collect();
            out.sort();
            out
        }

        /// #9178 E — consolidate archives every source (#9018), so a Stage-6
        /// rollback that restores the originals must remove their
        /// `consolidate` archive rows in the restore transaction: a live row
        /// never also has a consolidate archive row (a later `archive
        /// restore` would otherwise collide with the live id).
        async fn rollback_clears_consolidate_archive_9178(store: &dyn MemoryStore) {
            let _dag = crate::test_support::no_lineage_dag_guard();
            let ctx = CallerContext::for_admin(CONSOLIDATOR_AGENT_ID);
            let namespace = uuid::Uuid::new_v4().to_string();
            let mut candidates = Vec::new();
            for title in ["first", "second"] {
                let memory = make_memory_full(
                    &uuid::Uuid::new_v4().to_string(),
                    &namespace,
                    title,
                    "kubernetes rolling canary deploy strategy notes",
                    Tier::Mid,
                    5,
                );
                store.store(&ctx, &memory).await.unwrap();
                candidates.push(store.get(&ctx, &memory.id).await.unwrap());
            }
            let llm = StubLlm::new("synth");
            let pass = ConsolidationPass::new(store, &llm, false);
            let summary = pass.summarize(&candidates).unwrap();
            let ids: Vec<String> = candidates.iter().map(|m| m.id.clone()).collect();
            let result_id = pass.persist(&summary, &ids).await.unwrap();
            let consolidate = crate::models::field_names::ARCHIVE_REASON_CONSOLIDATE;
            let mut expected: Vec<(String, String)> = ids
                .iter()
                .map(|id| (id.clone(), consolidate.to_string()))
                .collect();
            expected.sort();
            assert_eq!(archive_rows_9178(store, &namespace).await, expected);

            let restored = pass
                .rollback_consolidation(&candidates, &result_id)
                .await
                .unwrap();
            assert_eq!(restored, 2);
            assert_eq!(
                archive_rows_9178(store, &namespace).await,
                Vec::<(String, String)>::new(),
                "restored originals keep no consolidate archive row"
            );
            for m in &candidates {
                assert_eq!(store.get(&ctx, &m.id).await.unwrap().content, m.content);
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn rollback_clears_consolidate_archive_9178_sqlite() {
            let (store, _dir) = open_db();
            rollback_clears_consolidate_archive_9178(&store).await;
        }

        /// Skips only when the URL is unset; a SET but unreachable URL FAILS.
        #[cfg(feature = "sal-postgres")]
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn rollback_clears_consolidate_archive_9178_postgres() {
            let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
                return;
            };
            let store = crate::store::postgres::PostgresStore::connect(&url)
                .await
                .unwrap();
            rollback_clears_consolidate_archive_9178(&store).await;
        }

        /// #9178 B — the curator compaction persist runs the archive-first
        /// consolidate (#9018) on every backend: after `persist`, no source
        /// is live and each has exactly one `consolidate` archive row that
        /// holds its full text (the content is in one place, never zero).
        async fn compaction_persist_archives_sources_9178(store: &dyn MemoryStore) {
            let _dag = crate::test_support::no_lineage_dag_guard();
            let ctx = CallerContext::for_admin(CONSOLIDATOR_AGENT_ID);
            let namespace = uuid::Uuid::new_v4().to_string();
            let mut candidates = Vec::new();
            for title in ["alpha", "beta"] {
                let memory = make_memory_full(
                    &uuid::Uuid::new_v4().to_string(),
                    &namespace,
                    title,
                    "postgres archive-first compaction source text",
                    Tier::Mid,
                    5,
                );
                store.store(&ctx, &memory).await.unwrap();
                candidates.push(store.get(&ctx, &memory.id).await.unwrap());
            }
            let llm = StubLlm::new("synth");
            let pass = ConsolidationPass::new(store, &llm, false);
            let summary = pass.summarize(&candidates).unwrap();
            let ids: Vec<String> = candidates.iter().map(|m| m.id.clone()).collect();
            pass.persist(&summary, &ids).await.unwrap();

            let consolidate = crate::models::field_names::ARCHIVE_REASON_CONSOLIDATE;
            let rows = store.list_archived(Some(&namespace), 100, 0).await.unwrap();
            let mut archived: Vec<(String, String, String)> = rows
                .iter()
                .map(|r| {
                    let field = |k: &str| r[k].as_str().unwrap_or_default().to_string();
                    (field("id"), field("archive_reason"), field("content"))
                })
                .collect();
            archived.sort();
            let mut expected: Vec<(String, String, String)> = candidates
                .iter()
                .map(|m| (m.id.clone(), consolidate.to_string(), m.content.clone()))
                .collect();
            expected.sort();
            assert_eq!(archived, expected, "every source archived with its text");
            for m in &candidates {
                assert!(
                    store.get(&ctx, &m.id).await.is_err(),
                    "{} is no longer live after the archive-first consolidate",
                    m.id
                );
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn compaction_persist_archives_sources_9178_sqlite() {
            let (store, _dir) = open_db();
            compaction_persist_archives_sources_9178(&store).await;
        }

        /// Skips only when the URL is unset; a SET but unreachable URL FAILS.
        #[cfg(feature = "sal-postgres")]
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn compaction_persist_archives_sources_9178_postgres() {
            let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
                return;
            };
            let store = crate::store::postgres::PostgresStore::connect(&url)
                .await
                .unwrap();
            compaction_persist_archives_sources_9178(&store).await;
        }

        /// #2893 — the same scenario the pre-fix pin set up (a NEW memory
        /// squats one original's `(title, namespace)` slot before the Stage-6
        /// rollback), with the expectations inverted: the rollback is
        /// INCOMPLETE and says so, naming the original and the squatter; the
        /// summary — the only remaining copy of the collided original's text —
        /// SURVIVES; the un-collided original is back; the squatter is never
        /// clobbered. Before this fix the test required the summary to be
        /// deleted with the original unrestored: content in zero places.
        #[tokio::test]
        async fn rollback_consolidation_skips_collided_slot() {
            // #3577 reader guard: this test consolidates under the DEFAULT
            // flags (hard-delete, no lineage DAG); a sibling seeder (the #2894
            // tombstone-mode pin, the consolidate_federation seeders) must not
            // flip the process-global flag mid-body.
            let _dag = crate::test_support::no_lineage_dag_guard();
            let (store, _dir) = open_db();
            let conn = conn_of(&store);
            let candidates = seed_two_dupes(&conn);
            let llm = StubLlm::new("synth");
            let pass = ConsolidationPass::new(&store, &llm, false);

            let summary = pass.summarize(&candidates).unwrap();
            let ids: Vec<String> = candidates.iter().map(|m| m.id.clone()).collect();
            let result_id = pass.persist(&summary, &ids).await.unwrap();

            // A NEW memory squats the first original's (title, namespace) slot.
            let squatter = make_memory_full(
                &uuid::Uuid::new_v4().to_string(),
                "ns",
                &candidates[0].title,
                "squatter content",
                Tier::Mid,
                5,
            );
            crate::db::insert(&conn, &squatter).unwrap();

            // Roll back: the collided original cannot come back, so the
            // rollback is INCOMPLETE — an Err that names it — and the summary
            // is retained.
            let err = pass
                .rollback_consolidation(&candidates, &result_id)
                .await
                .expect_err("#2893: an incomplete rollback must fail loudly")
                .to_string();
            assert!(err.starts_with(ROLLBACK_INCOMPLETE_SLUG), "{err}");
            assert!(err.contains(&candidates[0].id), "names the original: {err}");
            assert!(
                err.contains(&squatter.id),
                "names the id holding its slot: {err}"
            );
            assert!(err.contains("1 of 2 originals not restored"), "{err}");
            assert!(
                crate::db::get(&conn, &candidates[0].id).unwrap().is_none(),
                "collided original was NOT restored (its slot is someone else's)"
            );
            assert!(
                crate::db::get(&conn, &candidates[1].id).unwrap().is_some(),
                "un-collided original restored"
            );
            assert_eq!(
                crate::db::get(&conn, &squatter.id)
                    .unwrap()
                    .unwrap()
                    .content,
                "squatter content",
                "squatter not clobbered"
            );
            assert!(
                crate::db::get(&conn, &result_id).unwrap().is_some(),
                "#2893: the summary SURVIVES — it holds the collided original's merged text"
            );

            // Control: with the squatter gone the same rollback completes —
            // every original back, the summary removed.
            crate::db::delete(&conn, &squatter.id).unwrap();
            let restored = pass
                .rollback_consolidation(&candidates, &result_id)
                .await
                .expect("no collision: the rollback completes");
            assert_eq!(restored, 2);
            assert!(crate::db::get(&conn, &candidates[0].id).unwrap().is_some());
            assert!(crate::db::get(&conn, &result_id).unwrap().is_none());
        }

        /// #2894 - REQUIREMENT: with tombstoning ON, `consolidate`
        /// leaves each source present and HIDDEN, but the Stage-6 rollback
        /// RESTORES them to reachability: the same-id restore re-opens each
        /// tombstoned source to its pre-merge (visible) lifecycle via the ONE
        /// re-open predicate (`LifecycleState::restore_reopens_row`, rendered
        /// into the restore arm by `models::restore_reopen_lifecycle_assignment`
        /// on both adapters), so every original counts as restored, the
        /// unverifiable summary is DELETED, and the read path shows the
        /// originals again.
        ///
        /// Converted from CHARACTERISATION by #2894 (the Unit-2 cell pinned
        /// the still-hidden outcome as the open state: rollback INCOMPLETE,
        /// summary retained). The rollback's honesty rule (#2893) is
        /// unchanged - a row the caller cannot reach still fails the
        /// rollback - but a re-opened row IS reachable, so the rollback now
        /// completes.
        #[tokio::test]
        async fn issue_2894_rollback_of_tombstoned_sources_is_incomplete_and_keeps_the_summary() {
            let dag = crate::test_support::LineageDagIsolation::new();
            dag.set_lineage_dag(true);
            dag.set_consolidate_tombstone_sources(true);
            assert!(crate::config::consolidate_tombstone_sources_enabled());

            let (store, _dir) = open_db();
            let conn = conn_of(&store);
            let candidates = seed_two_dupes(&conn);
            let llm = StubLlm::new("synth");
            let pass = ConsolidationPass::new(&store, &llm, false);
            let read_path = |conn: &rusqlite::Connection| -> Vec<String> {
                let mut ids: Vec<String> = crate::db::list(
                    conn,
                    Some("ns"),
                    None,
                    16,
                    0,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .unwrap()
                .into_iter()
                .map(|m| m.id)
                .collect();
                ids.sort();
                ids
            };
            let state_of = |conn: &rusqlite::Connection, id: &str| -> String {
                conn.query_row(
                    "SELECT lifecycle_state FROM memories WHERE id = ?1",
                    [id],
                    |r| r.get(0),
                )
                .unwrap()
            };
            let mut pre: Vec<String> = candidates.iter().map(|m| m.id.clone()).collect();
            pre.sort();
            assert_eq!(
                read_path(&conn),
                pre,
                "before the merge: both sources reachable"
            );

            let summary = pass.summarize(&candidates).unwrap();
            let ids: Vec<String> = candidates.iter().map(|m| m.id.clone()).collect();
            let result_id = pass.persist(&summary, &ids).await.unwrap();
            // Tombstoned: present in the table, absent from the read path.
            for m in &candidates {
                assert!(crate::db::get(&conn, &m.id).unwrap().is_none(), "hidden");
                assert_eq!(state_of(&conn, &m.id), "tombstoned");
            }
            assert_eq!(read_path(&conn), vec![result_id.clone()]);

            // The rollback: every restore write lands (same-id CAS) AND
            // re-opens its row, so every original is reachable afterwards -
            // the rollback COMPLETES and the summary is deleted.
            let restored = pass
                .rollback_consolidation(&candidates, &result_id)
                .await
                .expect("#2894: a rollback that re-opens every source completes");
            assert_eq!(restored, 2, "both originals restored AND reachable");
            // post == pre (pre-merge): open, reachable on the read path.
            for m in &candidates {
                assert_eq!(
                    state_of(&conn, &m.id),
                    m.lifecycle_state.as_str(),
                    "the restore re-opens the row to the pre-merge lifecycle"
                );
                assert_eq!(
                    crate::db::get(&conn, &m.id)
                        .unwrap()
                        .expect("reachable")
                        .content,
                    m.content,
                    "the restored original carries the pre-merge text"
                );
            }
            assert!(
                crate::db::get(&conn, &result_id).unwrap().is_none(),
                "the unverifiable summary is deleted once every original is back"
            );
            assert_eq!(
                read_path(&conn),
                pre,
                "the read path shows the originals again"
            );
            // No dangling bookkeeping: the summary's derived_from edges die
            // with it, and no atom_of pointer names the removed summary.
            let dangling: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM memory_links WHERE source_id = ?1 OR target_id = ?1",
                    [&result_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(dangling, 0, "no links survive the deleted summary");
            let atoms_pointing_at_summary: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM memories WHERE atom_of = ?1",
                    [&result_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                atoms_pointing_at_summary, 0,
                "no atom_of pointer dangles at the removed summary"
            );
            drop(dag);
        }

        /// #3692 — the SAL pass writes the rollback row BEFORE the merge and
        /// commits it after: on the happy path exactly one committed row
        /// remains (with the summary id); on a Stage-6 rollback that
        /// completes, the pending row is removed; on a rollback that FAILS,
        /// the pending row stays and still holds the exact originals.
        #[tokio::test]
        async fn issue_3692_write_ahead_row_outlives_a_failed_rollback() {
            // #3577 reader guard: this test consolidates under the DEFAULT
            // flags (hard-delete, no lineage DAG); a sibling seeder (the #2894
            // tombstone-mode pin, the consolidate_federation seeders) must not
            // flip the process-global flag mid-body.
            let _dag = crate::test_support::no_lineage_dag_guard();
            let (store, _dir) = open_db();
            let conn = conn_of(&store);
            let candidates = seed_two_dupes(&conn);
            let llm = StubLlm::new("synth");
            let fail_store = RollbackFailStore {
                inner: store,
                fail_verify: std::sync::atomic::AtomicBool::new(true),
                fail_restore: std::sync::atomic::AtomicBool::new(true),
            };
            let pass = ConsolidationPass::new(&fail_store, &llm, false);
            let err = pass
                .run(&candidates)
                .await
                .expect_err("#3190: a failed rollback halts the sweep")
                .to_string();
            assert!(err.starts_with(ROLLBACK_FAILED_FAILCLOSED_SLUG), "{err}");
            // The pending write-ahead row is the ONLY exact copy of the
            // sources now (they were hard-deleted by the merge): it must be
            // there, pending, and reversible.
            let log = crate::db::list(
                &conn,
                Some("_curator/rollback"),
                None,
                16,
                0,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
            assert_eq!(
                log.len(),
                1,
                "the pending write-ahead row survives a failed rollback"
            );
            assert_eq!(
                log[0].metadata[crate::autonomy::ROLLBACK_PENDING_KEY],
                serde_json::Value::Bool(true)
            );
            let entry: crate::autonomy::RollbackEntry =
                serde_json::from_str(&log[0].content).unwrap();
            let crate::autonomy::RollbackEntry::Consolidate {
                originals,
                result_id,
            } = &entry
            else {
                panic!("consolidate entry");
            };
            assert!(result_id.is_empty(), "never committed");
            assert_eq!(originals.len(), 2);
            for m in &candidates {
                assert!(
                    originals
                        .iter()
                        .any(|o| o.id == m.id && o.content == m.content),
                    "exact original {} is in the pending row",
                    m.id
                );
            }
            // The operator path reverses it: originals back at their own ids.
            crate::autonomy::reverse_rollback_entry(&conn, &entry).unwrap();
            for m in &candidates {
                assert_eq!(
                    crate::db::get(&conn, &m.id)
                        .unwrap()
                        .expect("restored")
                        .content,
                    m.content
                );
            }
        }

        // ---- #3190 fail-closed on a failed rollback -------------------------

        /// #3190 test double — wraps a real `SqliteStore`, delegating every op
        /// EXCEPT the two failure injections the fail-closed halt needs:
        ///   * `fail_verify` → `get` returns `NotFound`, so
        ///     [`ConsolidationPass::verify`] fails and `run` enters the Stage-6
        ///     auto-rollback branch;
        ///   * `fail_restore` → `restore_or_conflict` returns a non-`Conflict`
        ///     backend error, so `rollback_consolidation` itself returns `Err`
        ///     (the data-loss-shaped state #3190 must fail closed on).
        ///
        /// Clustering (`get_embedding_with_space`) and the destructive merge
        /// (`consolidate`) delegate to the inner store so the pass reaches the
        /// rollback branch against real data.
        struct RollbackFailStore {
            inner: SqliteStore,
            fail_verify: std::sync::atomic::AtomicBool,
            fail_restore: std::sync::atomic::AtomicBool,
        }

        #[async_trait::async_trait]
        impl MemoryStore for RollbackFailStore {
            async fn read_atom_columns(
                &self,
                _ctx: &crate::store::CallerContext,
                _ids: &[String],
            ) -> crate::store::StoreResult<Vec<crate::portability::dto::AtomColumnsDto>>
            {
                Err(crate::store::StoreError::UnsupportedCapability {
                    capability: "READ_ATOM_COLUMNS".to_string(),
                })
            }

            async fn apply_atom_columns(
                &self,
                _ctx: &crate::store::CallerContext,
                _entries: &[crate::portability::dto::AtomColumnsDto],
            ) -> crate::store::StoreResult<crate::portability::atom_columns::AtomColumnsApplied>
            {
                Err(crate::store::StoreError::UnsupportedCapability {
                    capability: "APPLY_ATOM_COLUMNS".to_string(),
                })
            }

            async fn import_rows(
                &self,
                _ctx: &crate::store::CallerContext,
                _req: crate::store::AdminImportRequest,
            ) -> crate::store::StoreResult<crate::store::AdminImportOutcome> {
                Err(crate::store::StoreError::UnsupportedCapability {
                    capability: "IMPORT_ROWS".to_string(),
                })
            }

            fn capabilities(&self) -> crate::store::Capabilities {
                self.inner.capabilities()
            }
            async fn store(
                &self,
                ctx: &CallerContext,
                memory: &Memory,
            ) -> crate::store::StoreResult<String> {
                self.inner.store(ctx, memory).await
            }
            async fn get(
                &self,
                ctx: &CallerContext,
                id: &str,
            ) -> crate::store::StoreResult<Memory> {
                if self.fail_verify.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(StoreError::NotFound { id: id.to_string() });
                }
                self.inner.get(ctx, id).await
            }
            async fn update(
                &self,
                ctx: &CallerContext,
                id: &str,
                patch: crate::store::UpdatePatch,
            ) -> crate::store::StoreResult<()> {
                self.inner.update(ctx, id, patch).await
            }
            async fn delete(&self, ctx: &CallerContext, id: &str) -> crate::store::StoreResult<()> {
                self.inner.delete(ctx, id).await
            }
            async fn list(
                &self,
                ctx: &CallerContext,
                filter: &crate::store::Filter,
            ) -> crate::store::StoreResult<Vec<Memory>> {
                self.inner.list(ctx, filter).await
            }
            async fn search(
                &self,
                ctx: &CallerContext,
                query: &str,
                filter: &crate::store::Filter,
            ) -> crate::store::StoreResult<Vec<Memory>> {
                self.inner.search(ctx, query, filter).await
            }
            async fn verify(
                &self,
                ctx: &CallerContext,
                id: &str,
            ) -> crate::store::StoreResult<crate::store::VerifyReport> {
                self.inner.verify(ctx, id).await
            }
            async fn link(
                &self,
                ctx: &CallerContext,
                link: &crate::models::MemoryLink,
            ) -> crate::store::StoreResult<()> {
                self.inner.link(ctx, link).await
            }
            async fn restore_link(
                &self,
                ctx: &CallerContext,
                link: &crate::models::MemoryLink,
                gates: crate::portability::link_restore::LinkRestoreGates,
                tally: &mut crate::portability::link_restore::LinkAdmission,
                warnings: &mut Vec<String>,
            ) -> crate::store::StoreResult<crate::portability::link_restore::LinkRestoreOutcome>
            {
                self.inner
                    .restore_link(ctx, link, gates, tally, warnings)
                    .await
            }
            async fn list_links(
                &self,
                namespace: Option<&str>,
            ) -> crate::store::StoreResult<Vec<crate::models::MemoryLink>> {
                self.inner.list_links(namespace).await
            }
            async fn register_agent(
                &self,
                ctx: &CallerContext,
                agent: &crate::models::AgentRegistration,
            ) -> crate::store::StoreResult<()> {
                self.inner.register_agent(ctx, agent).await
            }
            async fn get_embedding_with_space(
                &self,
                ctx: &CallerContext,
                id: &str,
            ) -> crate::store::StoreResult<Option<(Vec<f32>, Option<String>)>> {
                self.inner.get_embedding_with_space(ctx, id).await
            }
            async fn consolidate(
                &self,
                ctx: &CallerContext,
                ids: &[String],
                title: &str,
                summary: &str,
                namespace: &str,
                tier: &Tier,
                source: &str,
                consolidator_agent_id: &str,
            ) -> crate::store::StoreResult<String> {
                self.inner
                    .consolidate(
                        ctx,
                        ids,
                        title,
                        summary,
                        namespace,
                        tier,
                        source,
                        consolidator_agent_id,
                    )
                    .await
            }
            async fn consolidate_with_expected_versions(
                &self,
                ctx: &CallerContext,
                ids: &[String],
                title: &str,
                summary: &str,
                namespace: &str,
                tier: &Tier,
                source: &str,
                consolidator_agent_id: &str,
                expected_versions: Option<&[i64]>,
            ) -> crate::store::StoreResult<String> {
                self.inner
                    .consolidate_with_expected_versions(
                        ctx,
                        ids,
                        title,
                        summary,
                        namespace,
                        tier,
                        source,
                        consolidator_agent_id,
                        expected_versions,
                    )
                    .await
            }
            async fn restore_or_conflict(
                &self,
                ctx: &CallerContext,
                memory: &Memory,
            ) -> crate::store::StoreResult<String> {
                if self.fail_restore.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(StoreError::Backend(crate::store::BoxBackendError::new(
                        "injected rollback restore failure (#3190 fail-closed test)",
                    )));
                }
                self.inner.restore_or_conflict(ctx, memory).await
            }
        }

        #[tokio::test]
        async fn rollback_failure_halts_sweep_fail_closed_and_retains_summary_3190() {
            // #3577 reader guard: this test consolidates under the DEFAULT
            // flags (hard-delete, no lineage DAG); a sibling seeder (the #2894
            // tombstone-mode pin, the consolidate_federation seeders) must not
            // flip the process-global flag mid-body.
            let _dag = crate::test_support::no_lineage_dag_guard();
            // #3190 (data-integrity, GA-blocker): when a Stage-6 auto-rollback
            // ITSELF fails, the sweep must FAIL CLOSED — halt loudly rather than
            // `continue` past an unverifiable-summary-served-as-truth /
            // sources-silently-lost state, and RETAIN the summary (it may be the
            // only surviving copy of a source that did not restore).
            //
            // At the parent commit this FAILS: `run` swallowed the rollback
            // error and returned `Ok`, continuing the sweep.
            let (store, _dir) = open_db();
            let conn = conn_of(&store);
            let candidates = seed_two_dupes(&conn);
            let llm = StubLlm::new("synth");

            let fail_store = RollbackFailStore {
                inner: store,
                fail_verify: std::sync::atomic::AtomicBool::new(true),
                fail_restore: std::sync::atomic::AtomicBool::new(true),
            };
            let pass = ConsolidationPass::new(&fail_store, &llm, false /* real */);

            let result = pass.run(&candidates).await;

            // FAIL-CLOSED: the sweep HALTS with a typed, greppable error rather
            // than continuing past the data-loss-shaped state.
            let err = result.expect_err("a failed rollback must abort the sweep fail-closed");
            let msg = format!("{err:#}");
            assert!(
                msg.contains(super::super::ROLLBACK_FAILED_FAILCLOSED_SLUG),
                "halt error must carry the fail-closed slug, got: {msg}"
            );

            // NO DATA LOSS: the unverifiable summary is RETAINED. A naive
            // delete-the-summary fail-closed would have destroyed the only
            // surviving copy of any source that did not restore; the
            // [consolidated] row must still be present in the backing DB.
            let rows = crate::db::list(
                &conn,
                Some("ns"),
                None,
                16,
                0,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
            assert!(
                rows.iter().any(|m| m.title.starts_with("[consolidated]")),
                "the unverifiable summary must be retained for recovery, titles: {:?}",
                rows.iter().map(|m| m.title.clone()).collect::<Vec<_>>()
            );
        }
    } // mod sal_pass_tests
}
