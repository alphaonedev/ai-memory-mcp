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
pub trait PreCompactionGate: Send + Sync {
    /// Return `Ok(())` to allow the destructive merge or `Err(reason)` to abort it.
    fn check(&self, namespaces: &[String], payload: &serde_json::Value) -> Result<(), String>;
}

#[cfg(feature = "sal")]
impl<F> PreCompactionGate for F
where
    F: Fn(&[String], &serde_json::Value) -> Result<(), String> + Send + Sync,
{
    fn check(&self, namespaces: &[String], payload: &serde_json::Value) -> Result<(), String> {
        self(namespaces, payload)
    }
}

/// Default inert [`PreCompactionGate`] used when L5 does not inject the MCP
/// enforcement gate (keeps `curator` L4 free of upward `mcp` L5 references).
#[cfg(feature = "sal")]
pub struct AllowAllPreCompactionGate;

#[cfg(feature = "sal")]
impl PreCompactionGate for AllowAllPreCompactionGate {
    fn check(&self, _namespaces: &[String], _payload: &serde_json::Value) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(feature = "sal")]
pub(crate) fn default_pre_compaction_gate() -> std::sync::Arc<dyn PreCompactionGate> {
    std::sync::Arc::new(AllowAllPreCompactionGate)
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
    pub(crate) pre_compaction_gate: std::sync::Arc<dyn PreCompactionGate>,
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
            pre_compaction_gate: default_pre_compaction_gate(),
        }
    }

    /// #2637 — override the `PreCompaction` gate (test-only). Lets a unit test
    /// Inject a custom [`PreCompactionGate`] implementation (used by L5
    /// production callers to wire `McpPreCompactionGate` and by tests to
    /// assert abort-on-Deny without touching the process-global `OnceLock`).
    #[must_use]
    pub(crate) fn with_pre_compaction_gate(
        mut self,
        gate: std::sync::Arc<dyn PreCompactionGate>,
    ) -> Self {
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
            if let Err(reason) = self.pre_compaction_gate.check(&ns_scope, &gate_payload) {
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
mod compaction_tests;
