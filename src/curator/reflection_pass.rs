// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Reflection-pass curator mode — v0.7.0 Layer 2 Task L2-1 (issue #666).
//!
//! Implements `ReflectionPass`, a `CompactionPass` that clusters
//! Observation memories by recall co-occurrence + namespace + temporal
//! proximity, asks an LLM to summarise the pattern, and persists the
//! summary as a typed Reflection memory via the substrate
//! [`crate::storage::reflect_with_hooks`] path — so every reflection
//! lands with a `reflects_on` edge to every source, the
//! `metadata.reflection_metadata` block stamped, and (via the
//! atomic-write contract) inside a single `BEGIN IMMEDIATE` /
//! `COMMIT` transaction.
//!
//! # Why a fresh `CompactionPass` (and not the v0.6.x consolidate path)
//!
//! Consolidation collapses near-duplicate memories into a single
//! canonical body, soft-deleting the originals. **Reflection is
//! additive** — the sources remain readable, and the new memory is a
//! typed `Reflection` carrying provenance edges back. That difference
//! shows up in three places in the impl:
//!
//! 1. `persist()` writes via [`crate::storage::reflect()`], not via
//!    `db::consolidate`. The substrate handles the depth cap, the
//!    `reflects_on` link insert, and the atomic boundary.
//! 2. `eligible()` requires every cluster member to be
//!    [`crate::models::MemoryKind::Observation`]. Reflections never
//!    fold into a parent reflection in this pass (the L2-1 acceptance
//!    is one level of reflection at a time; multi-level chains form
//!    naturally across passes if `max_depth >= 2`).
//! 3. `cluster()` uses a hybrid signal — Jaccard pre-filter +
//!    optional cosine — but constrains pairs to memories that have
//!    been recalled together (`access_count >= 1`) within a sliding
//!    7-day window. This is the "recall co-occurrence" proxy
//!    documented in #666: we cannot directly observe recall
//!    co-occurrence without a recall-event log (out of scope here),
//!    so we use the substrate-visible signals — `access_count`,
//!    `last_accessed_at`, `created_at` proximity — that approximate
//!    it within the bounds of one SQLite read.
//!
//! # Visibility contract (R7)
//!
//! All items are at most `pub(crate)`. The only externally-visible
//! re-export is the [`ReflectionPassConfig`] struct that the CLI
//! flag wiring (see `src/cli/curator.rs`) consumes, plus
//! `run_reflection_pass` which the CLI's `--reflect` mode invokes.

// The pass internals run only through the SAL-gated curator path; in a
// non-sal build only the config/report structs are live, so relax the
// dead-code / unused-import lints there only (sal builds enforce fully).
#![cfg_attr(not(feature = "sal"), allow(dead_code, unused_imports))]

mod clustering;
mod config;
#[cfg(feature = "sal")]
mod store_ops;
#[cfg(feature = "sal")]
mod synthesis;

#[cfg(feature = "sal")]
use anyhow::Context;
use anyhow::Result;
use chrono::Utc;

#[cfg(feature = "sal")]
use crate::autonomy::AutonomyLlm;
#[cfg(feature = "sal")]
use crate::identity::keypair::AgentKeypair;
use crate::models::Memory;
#[cfg(feature = "sal")]
use crate::storage::reflect::{ReflectError, ReflectInput};
#[cfg(feature = "sal")]
use crate::store::{CallerContext, MemoryStore};

#[cfg(feature = "sal")]
use super::pipeline::MemoryId;

pub use config::{
    DryRunProposal, REFLECTION_VISIBILITY_TRACE_TARGET, ReflectionPassConfig, ReflectionPassReport,
    VISIBILITY_SKIPPED_LOG, visibility_skipped_count,
};
// Preserve crate-level re-export paths for all constants originally in this module.
#[allow(unused_imports)]
pub(crate) use config::{
    MAX_CLUSTER_SIZE, MIN_CLUSTER_SIZE, MIN_RECALL_COUNT, REFLECTION_JACCARD_THRESHOLD,
    TEMPORAL_WINDOW_DAYS,
};

#[cfg(test)]
pub(crate) use clustering::temporal_window_seconds;
#[cfg(feature = "sal")]
use clustering::{cluster_observations, is_cluster_eligible};
#[cfg(test)]
use clustering::{
    is_clusterable_observation, jaccard_similarity, pair_co_occurs, parse_rfc3339, tier_rank,
};
#[cfg(feature = "sal")]
use store_ops::{store_get_opt, store_list_namespace, verify_recent, verify_reflection_links};
#[cfg(feature = "sal")]
use synthesis::synthesize_proposal;

/// #8850 — the curator's READ context: the curator identity as an ordinary
/// agent, with no visibility bypass.
///
/// Before #8850 the pass read with `for_admin` (bypass) and stamped every
/// reflection `collective`, so a `private` or `team` observation reached
/// every agent in the deployment as reflection content. The pass now reads
/// only what the curator identity itself may read: collective rows, rows in
/// a team / unit / org subtree the curator belongs to, and the curator's own
/// private rows. A row outside that set never reaches the LLM. This is fail
/// closed: a deployment that wants a namespace reflected makes the rows
/// readable to the curator, it does not get a bypass.
#[cfg(feature = "sal")]
fn curator_read_context(agent_id: &str) -> CallerContext {
    CallerContext::for_agent(agent_id)
}

/// The curator's WRITE context, used only for the substrate
/// [`MemoryStore::reflect`] call. The write is a substrate-maintenance
/// operation attributed to the curator; every source it cites was first
/// re-read through [`curator_read_context`] in
/// [`ReflectionPass::persist`], and the reflection carries the narrowest
/// scope of those sources, so the bypass here never widens what a reader
/// can see.
///
/// #9185 (L-F, I-3): `as_agent` names the principal the sources were read
/// as. Both backends treat an admin context that carries `as_agent` as a
/// DERIVED write and re-verify every source inside the reflect transaction
/// (readable by that principal, same namespace, stamped scope equal to the
/// narrowest fresh scope), so a source narrowed or moved between `persist`'s
/// re-read and the write refuses the reflection.
#[cfg(feature = "sal")]
fn curator_write_context(agent_id: &str) -> CallerContext {
    CallerContext {
        as_agent: Some(agent_id.to_string()),
        ..CallerContext::for_admin(agent_id)
    }
}

// ---------------------------------------------------------------------------
// ReflectionPass — SAL-backed reflection synthesis (issue #1548)
// ---------------------------------------------------------------------------

/// Compaction pass that synthesises typed `Reflection` memories from
/// clusters of co-occurring Observations.
///
/// Operates over the SAL [`MemoryStore`] trait (issue #1548) so it runs
/// against the SQLite *or* Postgres adapter; gated on the `sal` feature
/// (the trait itself is `sal`-gated). Invoked from BOTH the curator's
/// `--reflect` CLI mode AND the `--store-url --daemon` upkeep sweep — both
/// call [`run_reflection_pass`], so the pass runs identically on a one-shot
/// CLI invocation and on each daemon cycle. It is NOT yet wired into the
/// (non-`--store-url`) autonomy loop's per-cycle sweep (that's a v0.7.1+
/// pivot once the operator has run the pass manually and vetted the
/// proposed reflections).
#[cfg(feature = "sal")]
pub(crate) struct ReflectionPass<'a> {
    /// SAL store handle. Reads through [`MemoryStore::list`] /
    /// [`MemoryStore::get_links_for_anchor`]; writes through
    /// [`MemoryStore::reflect`]. Works against the SQLite *or* Postgres
    /// adapter (issue #1548) — the pass is backend-agnostic.
    pub(crate) store: &'a dyn MemoryStore,
    /// Read context (see [`curator_read_context`]): the curator identity
    /// with no visibility bypass. Every list / get / verify read uses it.
    pub(crate) ctx: CallerContext,
    /// Write context (see [`curator_write_context`]), used only by the
    /// substrate `reflect` call in [`ReflectionPass::persist`].
    pub(crate) write_ctx: CallerContext,
    /// LLM trait object. Tests inject a deterministic stub; production
    /// passes an `&OllamaClient` (which implements [`AutonomyLlm`]).
    pub(crate) llm: &'a dyn AutonomyLlm,
    /// Curator's signing keypair. Stamped into the reflection's
    /// `metadata.agent_id` so every `reflects_on` edge is attributable
    /// to the same Ed25519 identity. `None` only in tests that exercise
    /// the no-keypair fallback; production callers must pass `Some(_)`.
    pub(crate) keypair: Option<&'a AgentKeypair>,
    /// Curator-side cap on proposed reflection depth. Belt-and-braces
    /// guard on top of the substrate's per-namespace
    /// `max_reflection_depth` policy: even when the substrate would
    /// allow the write, the curator refuses if `max_depth` is set
    /// and the proposed depth exceeds it. `None` defers entirely to
    /// substrate policy.
    pub(crate) max_depth: Option<u32>,
    /// Suppress every DB write. When `true`, `persist()` returns
    /// `Ok(())` without calling [`crate::storage::reflect_with_hooks`] and the
    /// reflection memory is reported as a proposal in the
    /// [`ReflectionPassReport`].
    pub(crate) dry_run: bool,
}

#[cfg(feature = "sal")]
impl<'a> ReflectionPass<'a> {
    /// Construct a `ReflectionPass`. `keypair` is the curator's
    /// signing identity — used for `metadata.agent_id` and for
    /// `verify()`'s signature-trace check. `max_depth` is the optional
    /// curator-side ceiling; `dry_run` suppresses writes.
    pub(crate) fn new(
        store: &'a dyn MemoryStore,
        llm: &'a dyn AutonomyLlm,
        keypair: Option<&'a AgentKeypair>,
        max_depth: Option<u32>,
        dry_run: bool,
    ) -> Self {
        let agent_id = keypair.map_or_else(
            || crate::identity::sentinels::AI_CURATOR.to_string(),
            |k| k.agent_id.clone(),
        );
        Self {
            store,
            ctx: curator_read_context(&agent_id),
            write_ctx: curator_write_context(&agent_id),
            llm,
            keypair,
            max_depth,
            dry_run,
        }
    }

    /// Resolve the agent id stamped on every reflection this pass
    /// writes. Falls back to `"ai:curator"` when the curator was
    /// started without a keypair — the same fall-back the autonomy
    /// `consolidate` path uses, kept consistent so a forensic walk of
    /// `metadata.agent_id` finds curator-written rows under either
    /// tag.
    fn agent_id(&self) -> String {
        self.keypair.map_or_else(
            || crate::identity::sentinels::AI_CURATOR.to_string(),
            |k| k.agent_id.clone(),
        )
    }

    /// Human-readable pass name used in log messages and reports.
    /// Currently exercised by the unit tests; the daemon log lines use
    /// the report fields directly.
    #[allow(dead_code)]
    fn name(&self) -> &str {
        "reflection"
    }

    /// Partition `memories` into clusters of co-occurring Observations.
    fn cluster(&self, memories: &[Memory]) -> Vec<Vec<MemoryId>> {
        cluster_observations(memories)
    }

    /// Secondary eligibility gate.
    fn eligible(&self, cluster: &[Memory]) -> bool {
        is_cluster_eligible(cluster)
    }

    /// LLM-summarise the cluster into a single proposed Reflection
    /// memory. Does NOT touch the database — the returned `Memory`
    /// is a *proposal* that `persist()` (or the dry-run reporter)
    /// consumes.
    #[cfg(test)]
    fn summarize(&self, cluster: &[Memory]) -> Result<Memory> {
        self.summarize_for(cluster, None)
    }

    /// `Self::summarize` with the NAMESPACE OWNER of the cluster (code M1):
    /// the owner hint is the owner, the curator id is only the writer.
    fn summarize_for(&self, cluster: &[Memory], ns_owner: Option<&str>) -> Result<Memory> {
        let writer = self.agent_id();
        synthesize_proposal(self.llm, &writer, cluster, ns_owner)
    }

    /// Persist `summary` plus a `reflects_on` link to each id in
    /// `sources`, via the substrate [`MemoryStore::reflect`] path.
    ///
    /// The substrate enforces (a) input validation, (b) depth-cap
    /// refusal with audit row, (c) transactional atomicity (all
    /// `reflects_on` links land or none do), (d) no-cycle guarantee
    /// inherited from L1-2's `reflects_on` invariant. The SQLite adapter
    /// routes this through `storage::reflect_with_hooks`; the Postgres
    /// adapter through its native sqlx `reflect` — both honour the same
    /// [`ReflectInput`] contract (issue #1548).
    ///
    /// No-op when `self.dry_run = true`.
    async fn persist(&self, summary: &Memory, sources: &[MemoryId]) -> Result<()> {
        if self.dry_run || sources.is_empty() {
            return Ok(());
        }

        // #8850 — re-read every source through the curator's READ context
        // just before the write. A source that is gone, or that the curator
        // may no longer read, refuses the reflection with an exact error
        // rather than citing a row the curator cannot see. The reflection's
        // scope is recomputed from these fresh reads, so a source narrowed
        // after `summarize` narrows the reflection too.
        let mut fresh: Vec<Memory> = Vec::with_capacity(sources.len());
        for id in sources {
            match store_get_opt(self.store, &self.ctx, id).await? {
                // #9185 (L-F) — the namespace is pinned too: a source moved to
                // another namespace since `summarize` refuses the reflection.
                Some(m) if m.namespace != summary.namespace => anyhow::bail!(
                    "ReflectionPass::persist: source {id} is in namespace '{}', not '{}'; \
                     the reflection is not written",
                    m.namespace,
                    summary.namespace
                ),
                Some(m) => fresh.push(m),
                None => anyhow::bail!(
                    "ReflectionPass::persist: source {id} is not readable by curator {}; \
                     the reflection is not written",
                    self.ctx.agent_id
                ),
            }
        }

        // Curator-side max-depth guard. The substrate enforces the
        // namespace policy cap on top — this is the operator-supplied
        // belt-and-braces. We need to know the proposed depth before
        // calling reflect(); pre-compute it the same way the substrate
        // does (max source depth + 1) so the curator can refuse
        // *before* burning an LLM round-trip in the next cycle.
        if let Some(cap) = self.max_depth {
            let max_src_depth = fresh.iter().map(|m| m.reflection_depth).max().unwrap_or(0);
            let new_depth =
                u32::try_from(max_src_depth.max(0).saturating_add(1)).unwrap_or(u32::MAX);
            if new_depth > cap {
                anyhow::bail!(
                    "ReflectionPass::persist: proposed depth {new_depth} exceeds \
                     curator --max-depth {cap}"
                );
            }
        }

        let mut metadata = summary.metadata.clone();
        let scope = crate::visibility::narrowest_scope(&fresh);
        match metadata.as_object_mut() {
            Some(obj) => {
                obj.insert(
                    crate::META_KEY_SCOPE.to_string(),
                    serde_json::Value::String(scope.as_str().to_string()),
                );
            }
            None => {
                metadata = serde_json::json!({ (crate::META_KEY_SCOPE): scope.as_str() });
            }
        }

        let input = ReflectInput {
            source_ids: sources.to_vec(),
            title: summary.title.clone(),
            content: summary.content.clone(),
            namespace: Some(summary.namespace.clone()),
            tier: summary.tier.clone(),
            tags: summary.tags.clone(),
            priority: summary.priority,
            confidence: summary.confidence,
            source: summary.source.clone(),
            agent_id: self.agent_id(),
            metadata,
        };

        // Issue #815 — thread the curator's signing keypair into the
        // reflect call so the substrate's signed-link path produces
        // `attest_level='self_signed'` rows for every `reflects_on` edge
        // this pass writes. The SAL `reflect(ctx, input, signing_key)`
        // surface folds the keypair into the adapter's hook bundle (the
        // SQLite adapter sets `ReflectHooks::active_keypair`; Postgres
        // signs natively), so the wire shape is byte-identical across
        // backends.
        match self
            .store
            .reflect(&self.write_ctx, &input, self.keypair)
            .await
        {
            Ok(_outcome) => Ok(()),
            Err(ReflectError::DepthExceeded {
                attempted,
                cap,
                namespace,
            }) => {
                anyhow::bail!(
                    "ReflectionPass::persist: substrate refused — proposed depth \
                     {attempted} exceeds namespace cap {cap} in '{namespace}'"
                )
            }
            Err(other) => Err(anyhow::anyhow!(other.to_string())),
        }
    }

    /// Verify that the persisted reflection identified by `summary_id`
    /// is readable, typed as Reflection, and that every `reflects_on`
    /// edge points at an existing source.
    ///
    /// **Signature trace.** We deliberately do NOT call into
    /// `identity::verify::verify_link` here — H2 link signing fills the
    /// `signature` BLOB column on outbound writes, and `db::create_link`
    /// (used by `storage::reflect`) goes through that path when the
    /// daemon's keypair is wired in. The verify check here confirms
    /// (a) the edge exists, (b) the target memory is alive, (c) the
    /// `relation` is exactly `reflects_on`. Cryptographic signature
    /// re-verification belongs at the federation `sync_push` boundary,
    /// not the curator's verify step (the curator wrote the row
    /// itself, so it trivially trusts its own signature).
    ///
    /// Exercised by the unit tests; the run driver uses the inlined
    /// [`verify_recent`] check on the live driver path.
    #[allow(dead_code)]
    async fn verify(&self, summary_id: MemoryId) -> Result<()> {
        verify_reflection_links(self.store, &self.ctx, summary_id).await
    }
}

// ---------------------------------------------------------------------------
// Driver (consumed by CLI --reflect)
// ---------------------------------------------------------------------------

/// Single-line `tracing::debug!` helper keeping #4605 llvm-cov line parity.
#[cfg(feature = "sal")]
fn log_ns_totals_err(error: &dyn std::fmt::Display) {
    const M: &str = "reflection pass: namespace totals unavailable; skipped-row count not logged";
    tracing::debug!(target: REFLECTION_VISIBILITY_TRACE_TARGET, %error, "{M}");
}

/// Single-line `tracing::info!` helper keeping #4605 llvm-cov & #8850 log parity.
#[cfg(feature = "sal")]
fn log_visibility_skipped(ns: &str, skipped: usize, visible: usize, curator: &str) {
    let m = format!(
        "namespace={ns} skipped={skipped} visible={visible} curator={curator} {VISIBILITY_SKIPPED_LOG}"
    );
    tracing::info!(target: REFLECTION_VISIBILITY_TRACE_TARGET, "{m}");
}

/// Drive a single reflection-pass invocation over `namespace` (when
/// `Some`) or every observable namespace (when `None`).
///
/// `enabled_check` is the operator-supplied predicate that consults
/// the per-namespace [`ReflectionPassConfig::enabled`] flag. When the
/// flag is `false` for a given namespace the pass skips it entirely
/// and records nothing in the report.
///
/// This is the CLI entry-point — `src/cli/curator.rs` calls into it
/// when the operator passes `--reflect`. The autonomy daemon's
/// per-cycle sweep does NOT call this today (manual-only for v0.7.0
/// per #666 acceptance).
#[cfg(feature = "sal")]
pub async fn run_reflection_pass(
    store: &dyn MemoryStore,
    llm: &dyn AutonomyLlm,
    keypair: Option<&AgentKeypair>,
    namespace: Option<&str>,
    max_depth: Option<u32>,
    dry_run: bool,
    enabled_check: impl Fn(&str) -> bool,
) -> Result<ReflectionPassReport> {
    let mut report = ReflectionPassReport {
        started_at: Utc::now().to_rfc3339(),
        dry_run,
        ..Default::default()
    };

    let pass = ReflectionPass::new(store, llm, keypair, max_depth, dry_run);

    let namespaces: Vec<String> = match namespace {
        Some(ns) => vec![ns.to_string()],
        None => {
            // Enumerate every namespace with at least one row, then
            // filter via the operator's enabled_check at the call site.
            let counts = store
                .list_namespaces()
                .await
                .map_err(|e| anyhow::anyhow!(e))
                .context("run_reflection_pass: list_namespaces failed")?;
            counts
                .into_iter()
                .map(|nc| nc.namespace)
                .filter(|ns| !ns.starts_with('_'))
                .collect()
        }
    };
    report.namespaces_visited = namespaces.len();

    // #9185 Y-9 — the curator reads as `for_agent`, so rows it may not read
    // never reach the pass. The unscoped per-namespace totals let the pass log
    // how many rows it could not see, so an empty result is observable. A
    // failed totals read only loses the count; the pass itself is unaffected.
    let namespace_totals: std::collections::HashMap<String, usize> =
        match store.list_namespaces().await {
            Ok(counts) => counts
                .into_iter()
                .map(|nc| (nc.namespace, nc.count))
                .collect(),
            Err(e) => {
                log_ns_totals_err(&e);
                std::collections::HashMap::new()
            }
        };

    for ns in &namespaces {
        if !enabled_check(ns) {
            continue;
        }

        // Pull candidate Observations from this namespace. Cap at
        // MAX_CLUSTER_SIZE * 16 so a runaway namespace doesn't OOM the
        // pass; the per-namespace load is bounded by the curator's
        // existing batch contract.
        let candidates = match store_list_namespace(
            store,
            &pass.ctx,
            ns.as_str(),
            MAX_CLUSTER_SIZE * 16,
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                report
                    .errors
                    .push(format!("namespace '{ns}': store.list failed: {e}"));
                continue;
            }
        };
        let scanned_here = candidates.len();
        report.observations_scanned += scanned_here;
        if let Some(skipped) = visibility_skipped_count(
            namespace_totals.get(ns.as_str()).copied(),
            scanned_here,
            MAX_CLUSTER_SIZE * 16,
        ) {
            log_visibility_skipped(
                ns.as_str(),
                skipped,
                scanned_here,
                pass.ctx.agent_id.as_str(),
            );
        }

        // Stage 1 — cluster.
        let clusters = pass.cluster(&candidates);
        report.clusters_formed += clusters.len();

        for cluster_ids in clusters {
            // Resolve cluster ids back to Memory for eligibility check.
            let mut cluster: Vec<Memory> = cluster_ids
                .iter()
                .filter_map(|id| candidates.iter().find(|m| &m.id == id).cloned())
                .collect();

            if !pass.eligible(&cluster) {
                continue;
            }
            report.clusters_eligible += 1;

            // Deterministic ordering so the produced reflection ids are
            // stable across re-runs on the same input (helps debugging).
            cluster.sort_by(|a, b| a.id.cmp(&b.id));

            let ns_owner = crate::role_grounding::substrate_owner_hint(
                crate::role_grounding::namespace_owner_via_store(store, &pass.ctx, ns.as_str())
                    .await,
                ns.as_str(),
            );
            let summary = match pass.summarize_for(&cluster, ns_owner.as_deref()) {
                Ok(s) => s,
                Err(e) => {
                    report
                        .errors
                        .push(format!("namespace '{ns}': summarize failed: {e}"));
                    continue;
                }
            };

            let source_ids: Vec<String> = cluster.iter().map(|m| m.id.clone()).collect();

            if dry_run {
                report.dry_run_proposals.push(DryRunProposal {
                    namespace: ns.clone(),
                    proposed_title: summary.title.clone(),
                    source_ids: source_ids.clone(),
                });
                continue;
            }

            match pass.persist(&summary, &source_ids).await {
                Ok(()) => {
                    report.reflections_persisted += 1;
                    // Best-effort verify on the most recent reflection
                    // in this namespace. We re-derive the id by listing
                    // the namespace and finding the freshest Reflection
                    // whose `reflects_on` ids match our cluster.
                    if let Err(e) = verify_recent(store, &pass.ctx, ns, &source_ids).await {
                        report
                            .errors
                            .push(format!("namespace '{ns}': verify failed: {e}"));
                    }
                }
                Err(e) => {
                    let msg = e.to_string();
                    if msg.contains("exceeds") && msg.contains("depth") {
                        report.depth_refusals += 1;
                    } else {
                        report
                            .errors
                            .push(format!("namespace '{ns}': persist failed: {e}"));
                    }
                }
            }
        }
    }

    report.completed_at = Utc::now().to_rfc3339();
    Ok(report)
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

// The reflection-pass suite exercises the SAL-gated `ReflectionPass` over a
// `StubLlm: AutonomyLlm`; both are sal-only, so the whole module is gated
// (non-sal builds have no ReflectionPass to test).
#[cfg(all(test, feature = "sal"))]
#[path = "issue_8758_reflection_tests.rs"]
mod issue_8758_tests;

#[cfg(all(test, feature = "sal"))]
mod tests_core;

#[cfg(all(test, feature = "sal"))]
mod tests_pass;
