// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Read-only introspection, health, duplicate detection, and knowledge-graph query surface of [`super::MemoryStore`].

#![allow(clippy::doc_lazy_continuation)]

use crate::models::{AgentRegistration, Memory};
use crate::{CallerContext, KgInvalidateRow, KgQueryRow, KgTimelineRow, StoreError, StoreResult};

#[async_trait::async_trait]
pub trait MemoryStoreIntrospectionKg: Send + Sync {
    // ==================================================================
    // v0.7.0 ARCH-2 followup (FX-C2-batch3) — read-only trait
    // completions. Each closes a "Missing-trait" handler reach so the
    // SAL becomes the canonical read surface for these probes.
    // Defaults return `UnsupportedCapability` so adapters that don't
    // implement the probe fail loudly rather than silently returning
    // empty results.
    // ==================================================================

    /// Enumerate live (non-expired) namespaces with their memory counts.
    /// Closes `db::list_namespaces` (handler reach at `power.rs:411`).
    ///
    /// Ordering: descending by count, then ascending by name for stable
    /// tie-breaking. The result excludes namespaces whose entire content
    /// has expired but does NOT cascade through TTL semantics for
    /// individual rows (callers requesting that should use `list` with a
    /// namespace filter).
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn list_namespaces(&self) -> StoreResult<Vec<crate::models::NamespaceCount>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_NAMESPACES".to_string(),
        })
    }

    /// `#8259` — Inspect the stored corpus embedding dimension (`None` when
    /// no embedded rows exist yet). Used by `/api/v1/capabilities` to expose
    /// additive `embedding.dimension_stored`.
    async fn stored_embedding_dim(&self) -> StoreResult<Option<i32>> {
        Ok(None)
    }

    /// Hierarchical namespace taxonomy. Closes `db::get_taxonomy`
    /// (handler reach at `power.rs:620`).
    ///
    /// `namespace_prefix` filters the tree root; `max_depth` caps how
    /// many `/`-separated segments are surfaced below the prefix;
    /// `limit` caps the number of `(namespace, count)` rows walked.
    /// Adapters MUST clamp `max_depth` and `limit` to safe bounds so
    /// pathological callers cannot exhaust memory.
    ///
    /// Returned [`Taxonomy::total_count`] reflects the FULL prefix
    /// total (not the truncated walk) and [`Taxonomy::truncated`] is
    /// set when `limit` dropped rows so callers can warn the user.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn get_taxonomy(
        &self,
        _namespace_prefix: Option<&str>,
        _max_depth: usize,
        _limit: usize,
    ) -> StoreResult<crate::models::Taxonomy> {
        Err(StoreError::UnsupportedCapability {
            capability: "GET_TAXONOMY".to_string(),
        })
    }

    /// Enumerate registered agents in the `_agents` namespace. Closes
    /// `db::list_agents` (handler reaches at `subscriptions.rs:454`,
    /// `admin.rs:280`).
    ///
    /// Ordering: ascending by `registered_at` so audit consumers can
    /// observe stable enrollment chronology. Each [`AgentRegistration`]
    /// projects `agent_id`, `agent_type`, `capabilities`,
    /// `registered_at`, `last_seen_at` parsed out of the underlying
    /// memory row's metadata blob.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error or
    /// when metadata fails to parse as JSON.
    async fn list_agents(&self) -> StoreResult<Vec<AgentRegistration>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_AGENTS".to_string(),
        })
    }

    /// Enumerate pending governance actions with optional status
    /// filter. Closes `db::list_pending_actions` (handler reaches at
    /// `governance.rs:130`, `approvals.rs:277` indirectly).
    ///
    /// `status` filters by the exact status string (`"pending"`,
    /// `"approved"`, `"rejected"`, `"expired"`). `None` returns every
    /// row regardless of status. `limit` caps row count; callers MUST
    /// pass a positive value (zero behaves as "no rows" by SQL
    /// convention).
    ///
    /// Ordering: descending by `requested_at` so the freshest entries
    /// surface first, matching the legacy `db::list_pending_actions`
    /// shape.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn list_pending_actions(
        &self,
        _status: Option<&str>,
        _limit: usize,
    ) -> StoreResult<Vec<crate::models::PendingAction>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_PENDING_ACTIONS".to_string(),
        })
    }

    /// Resolve a knowledge-graph entity by alias (case-sensitive
    /// match). Closes `db::entity_get_by_alias` (handler reach at
    /// `kg.rs:468`).
    ///
    /// `namespace`, when set, restricts the alias resolution to a
    /// specific tenant. When `None`, the most-recently-created
    /// matching entity wins (deterministic disambiguation if the same
    /// alias was registered in multiple namespaces).
    ///
    /// Returns `Ok(None)` if no entity claims this alias; returns the
    /// full alias set for the resolved entity otherwise.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn entity_get_by_alias(
        &self,
        _alias: &str,
        _namespace: Option<&str>,
    ) -> StoreResult<Option<crate::models::EntityRecord>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ENTITY_GET_BY_ALIAS".to_string(),
        })
    }

    /// LIVENESS check — the underlying store is reachable and its
    /// full-text index (or postgres equivalent) answers.
    /// Closes `db::health_check` (handler reach in `transport.rs::health`).
    ///
    /// Returns `Ok(true)` on success.
    ///
    /// **v1.0.0 #2579 — this contract CHANGED.** It previously read
    /// "implementations SHOULD perform a cheap write-side probe (e.g.
    /// SQLite FTS integrity-check)". That advice was wrong twice over: the
    /// FTS5 `'integrity-check'` command is not cheap (it re-tokenizes the
    /// whole corpus — O(corpus), measured 22-30 us/row) and not a probe
    /// (SQLite prepares it as a WRITER, so it holds the WAL write lock for
    /// its whole duration). Following it put O(corpus) work on the endpoint
    /// orchestrators scrape on a fixed interval, which kills HEALTHY pods
    /// once the probe exceeds its timeout.
    ///
    /// Implementations MUST now keep this method O(1) in corpus size and
    /// MUST NOT take a write lock. Verifying that a derived index AGREES
    /// with its content is a MAINTENANCE operation: on sqlite it runs on
    /// the paced [`crate::background::fts_integrity`] cadence and `/health`
    /// renders the cached verdict; a cached failure still answers `503`, so
    /// the fail-closed posture is preserved, not dropped.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store is unreachable or
    /// the FTS / index probe fails.
    async fn health_check(&self) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "HEALTH_CHECK".to_string(),
        })
    }

    /// Aggregate database statistics — total rows, per-tier counts,
    /// per-namespace counts, expiring-soon count, link count, on-disk
    /// size, dim violations, HNSW evictions. Closes `db::stats`
    /// (handler reaches at `transport.rs:876`, `admin.rs:505`).
    ///
    /// Adapters SHOULD populate every field they can; missing fields
    /// (e.g. `db_size_bytes` on Postgres where path-based sizing isn't
    /// meaningful) default to zero so the response shape stays
    /// constant across backends.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn stats(&self) -> StoreResult<crate::models::Stats> {
        Err(StoreError::UnsupportedCapability {
            capability: "STATS".to_string(),
        })
    }

    /// Resolve a memory id by `(title, namespace)` — used by the
    /// `on_conflict=error` path during `memory_store` to surface a
    /// `409 CONFLICT` envelope citing the colliding row's id. Closes
    /// `db::find_by_title_namespace` (handler reach at
    /// `create.rs:187`).
    ///
    /// Returns `Ok(None)` when no live row matches the tuple.
    ///
    /// #3696 — `viewer` is the caller's READ-visibility identity (the value
    /// the read lanes resolve; `None` = single-tenant trust-all): the probe
    /// answers only with an occupant the viewer may read on BOTH axes
    /// (`crate::visibility::title_slot_admission`), so the `409` it feeds
    /// never names another agent's `scope=private` row or a hidden one.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn find_by_title_namespace(
        &self,
        _title: &str,
        _namespace: &str,
        _viewer: Option<&str>,
    ) -> StoreResult<Option<String>> {
        Err(StoreError::UnsupportedCapability {
            capability: "FIND_BY_TITLE_NAMESPACE".to_string(),
        })
    }

    /// Pick a title that does not collide with an existing
    /// `(title, namespace)` row by appending `(2)`, `(3)`, ... up to
    /// the substrate's hard cap. Used by `on_conflict='version'`.
    /// Closes `db::next_versioned_title` (handler reach at
    /// `create.rs:210`).
    ///
    /// Returns the original title when no row claims it; otherwise
    /// the first available `"<base> (N)"` suffix. Errors with the
    /// substrate's `UniqueConflict` envelope when the cap is exhausted.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on store errors; `UniqueConflict` when the
    /// substrate cap is exhausted.
    async fn next_versioned_title(
        &self,
        _base_title: &str,
        _namespace: &str,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "NEXT_VERSIONED_TITLE".to_string(),
        })
    }

    /// Detect potential contradictions: memories in the same
    /// namespace with FTS-similar titles. Closes
    /// `db::find_contradictions` (handler reach at `create.rs:1025`).
    ///
    /// Returns up to 5 candidates ranked by FTS score (no embedding
    /// pass). Used by the autonomous-hooks fan-out to seed the
    /// contradiction-detection LLM with deterministic candidates
    /// before pricing the cosine pass.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn find_contradictions(
        &self,
        _title: &str,
        _namespace: &str,
    ) -> StoreResult<Vec<Memory>> {
        Err(StoreError::UnsupportedCapability {
            capability: "FIND_CONTRADICTIONS".to_string(),
        })
    }

    /// Mark a KG link as superseded by setting its `valid_until`
    /// column. Closes `db::invalidate_link` (handler reach at
    /// `kg.rs:932`); the Postgres branch routes through the inherent
    /// `PostgresStore::kg_invalidate` method which preserves the
    /// AGE↔CTE dual-path discipline.
    ///
    /// Returns a [`KgInvalidateRow`] carrying `found = false` when the
    /// `(source_id, target_id, relation)` triple does not match an
    /// existing link, matching the SQLite-side `Ok(None)` contract
    /// projected into the SAL row shape.
    ///
    /// Idempotent: calling repeatedly overwrites the prior
    /// `valid_until` (the prior value is returned in
    /// `previous_valid_until` so callers can detect the overwrite).
    ///
    /// `actor` is the ACTING principal, stamped as the `agent_id` of the
    /// `memory_link.invalidated` audit leaf both adapters append when they
    /// clear a signed row's signing surface (#3203). Pre-#3203 that leaf was
    /// attributed to the edge's ORIGINAL attester, so an audit replay named
    /// the peer that signed the edge as the actor of an invalidation it never
    /// performed. Pass the authenticated caller; `None` records the `system`
    /// sentinel for a substrate path that has no principal — never another
    /// principal's identity.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn invalidate_link(
        &self,
        _source_id: &str,
        _target_id: &str,
        _relation: &str,
        _valid_until: Option<&str>,
        _actor: Option<&str>,
    ) -> StoreResult<KgInvalidateRow> {
        Err(StoreError::UnsupportedCapability {
            capability: "INVALIDATE_LINK".to_string(),
        })
    }

    /// Content-hash + embedding-cosine duplicate detector. Closes
    /// `db::check_duplicate_with_text` (handler reach at
    /// `power.rs:825`).
    ///
    /// Phase 1 SHA-256-matches the canonical `title content` text
    /// against every live, namespace-matching candidate; an exact
    /// match short-circuits at `similarity=1.0`. Phase 2 falls
    /// through to the embedding-based nearest-neighbor scan so
    /// near-but-not-exact hits still surface a closest-existing
    /// signal.
    ///
    /// `query_text` MUST be the exact string used to produce
    /// `query_embedding` (typically `crate::embeddings::embedding_document(title, content)`).
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn check_duplicate_with_text(
        &self,
        _query_embedding: &[f32],
        _query_text: &str,
        _namespace: Option<&str>,
        _threshold: f32,
    ) -> StoreResult<crate::models::DuplicateCheck> {
        Err(StoreError::UnsupportedCapability {
            capability: "CHECK_DUPLICATE_WITH_TEXT".to_string(),
        })
    }

    /// v0.7.0 ARCH-2 FX-C2-batch5 — outbound knowledge-graph traversal.
    /// Closes the missing-trait reach at `kg.rs:1359`.
    ///
    /// Returns up to `limit` reachable nodes from `source_id`, walking
    /// the link graph up to `max_depth` hops. `include_invalidated`
    /// lifts the default `valid_until` filter so callers can see the
    /// full historical edge graph (S45's `as_of=past` semantics). The
    /// Postgres adapter resolves AGE vs the CTE fallback at adapter
    /// connect time; SQLite uses the recursive CTE in
    /// `db::kg_query`.
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` when `max_depth` is zero or exceeds the
    /// adapter's supported ceiling. Returns `Backend` for storage errors.
    async fn kg_query(
        &self,
        _source_id: &str,
        _max_depth: usize,
        _include_invalidated: bool,
    ) -> StoreResult<Vec<KgQueryRow>> {
        Err(StoreError::UnsupportedCapability {
            capability: "KG_QUERY".to_string(),
        })
    }

    /// v0.9.0 G13-mem (#1859) — the lineage ANCESTORS of `id`: the older
    /// memories `id` was derived from, transitively, by walking the
    /// provenance edge set P = {`derived_from`, `reflects_on`,
    /// `derives_from`} source -> target up to `max_depth`. Tombstoned
    /// ancestors ARE included (a conserved lineage is the point).
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on storage errors; `InvalidInput` for
    /// `max_depth` outside the supported range.
    async fn lineage_ancestors(
        &self,
        _id: &str,
        _max_depth: usize,
    ) -> StoreResult<Vec<crate::models::LineageNode>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LINEAGE_ANCESTORS".to_string(),
        })
    }

    /// v0.9.0 G13-mem (#1859) — the lineage DESCENDANTS of `id`: the exact
    /// reverse of [`Self::lineage_ancestors`], walking P edges target ->
    /// source to reach the newer memories derived FROM `id`.
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on storage errors; `InvalidInput` for
    /// `max_depth` outside the supported range.
    async fn lineage_descendants(
        &self,
        _id: &str,
        _max_depth: usize,
    ) -> StoreResult<Vec<crate::models::LineageNode>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LINEAGE_DESCENDANTS".to_string(),
        })
    }

    /// v0.7.0 ARCH-2 FX-C2-batch5 — knowledge-graph timeline scan.
    /// Closes the missing-trait reach at `kg.rs:735`.
    ///
    /// Returns outbound link assertions from `source_id` ordered by
    /// `valid_from` ASC (most recent → oldest scan via tie-broken
    /// `created_at`). `since` / `until` constrain the window;
    /// `limit` caps row count. Adapters MUST drop rows whose
    /// `valid_from` is NULL — the timeline is anchored on the
    /// authoritative validity timestamp.
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Backend` for storage errors.
    async fn kg_timeline(
        &self,
        _source_id: &str,
        _since: Option<&str>,
        _until: Option<&str>,
        _limit: Option<usize>,
    ) -> StoreResult<Vec<KgTimelineRow>> {
        Err(StoreError::UnsupportedCapability {
            capability: "KG_TIMELINE".to_string(),
        })
    }

    /// v0.7.0 ARCH-2 FX-C2-batch5 — register a knowledge-graph entity.
    /// Closes the missing-trait reach at `kg.rs:311` (drift — postgres
    /// adapter previously bypassed the trait via a bespoke handler-side
    /// store + alias-union walk).
    ///
    /// Idempotent on `(canonical_name, namespace)`: on first call
    /// inserts an entity-tagged Memory row; on subsequent calls unions
    /// the new aliases into the existing row's
    /// `metadata.aliases` array. Returns the resolved
    /// [`crate::models::EntityRegistration`] so callers can surface
    /// `entity_id` + the post-union alias set + the `created` flag.
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Conflict` (mapped to 409) when a non-entity memory
    /// already claims the `(canonical_name, namespace)` tuple.
    /// Returns `Backend` for storage errors.
    async fn entity_register(
        &self,
        _ctx: &CallerContext,
        _canonical_name: &str,
        _namespace: &str,
        _aliases: &[String],
        _extra_metadata: &serde_json::Value,
        _agent_id: Option<&str>,
    ) -> StoreResult<crate::models::EntityRegistration> {
        Err(StoreError::UnsupportedCapability {
            capability: "ENTITY_REGISTER".to_string(),
        })
    }

    /// Per-namespace live memory counts for taxonomy projection (`#10830` `ARCH-05`).
    async fn taxonomy_namespaces(&self, _prefix: Option<&str>) -> StoreResult<Vec<(String, i64)>> {
        Err(StoreError::UnsupportedCapability {
            capability: "TAXONOMY_NAMESPACES".to_string(),
        })
    }

    /// Conservation-grade contradiction update (`#10646` / `#10830` `ARCH-05`).
    async fn conserve_contradiction(
        &self,
        _loser_id: &str,
        _winner_id: &str,
        _confidence: Option<f64>,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "CONSERVE_CONTRADICTION".to_string(),
        })
    }

    /// Execute an admin/namespace/lineage cost query (`#3323` / `#10830` `ARCH-05`).
    async fn cost_execute_query(
        &self,
        _query: &crate::cost::CostQuery,
    ) -> StoreResult<crate::cost::CostReport> {
        Err(StoreError::UnsupportedCapability {
            capability: "COST_QUERY".to_string(),
        })
    }

    /// Compute a lineage cost rollup starting from `root_id` (`#3323` / `#10830` `ARCH-05`).
    async fn cost_lineage_rollup(
        &self,
        _root_id: &str,
        _max_depth: usize,
    ) -> StoreResult<crate::cost::CostRollup> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_COST_LINEAGE_ROLLUP.to_string(),
        })
    }

    /// Return lineage descendant ids reachable from `root_id` within `max_depth`
    /// (`#3323` / `#10830` `ARCH-05`).
    async fn cost_lineage_descendant_ids(
        &self,
        _root_id: &str,
        _max_depth: usize,
    ) -> StoreResult<Vec<String>> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_COST_LINEAGE_ROLLUP.to_string(),
        })
    }

    /// Compute a lineage cost rollup restricted to visible `node_ids`
    /// (`#3323` / `#10830` `ARCH-05`).
    async fn cost_lineage_nodes_rollup(
        &self,
        _root_id: &str,
        _node_ids: &[&str],
    ) -> StoreResult<crate::cost::CostRollup> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_COST_LINEAGE_ROLLUP.to_string(),
        })
    }

    /// Refresh Prometheus cost gauges from this store (`#3323` / `#10830` `ARCH-05`).
    async fn refresh_cost_metrics(
        &self,
        _metrics: &crate::metrics::Metrics,
        _now_unix: i64,
    ) -> StoreResult<()> {
        Ok(())
    }

    /// `#10839` — Fetch active `supersedes` (`superseded_by`) and `contradicts`
    /// (`contradicted_by`) summary annotations for a batch of recalled memory
    /// IDs in a single batched query (zero N+1).
    async fn batch_recall_correction_annotations(
        &self,
        _ctx: &CallerContext,
        _ids: &[&str],
        _namespace: Option<&str>,
        _as_agent: Option<&str>,
    ) -> StoreResult<std::collections::HashMap<String, crate::models::RecallAnnotations>> {
        Ok(std::collections::HashMap::new())
    }

    /// `#10839` — Close a superseded target claim (`valid_until` +
    /// `lifecycle_state = 'abandoned'`) when `memory_link(relation = "supersedes",
    /// auto_close_superseded = true)` is requested by an authorized caller.
    async fn close_superseded_memory(
        &self,
        _ctx: &CallerContext,
        _target_id: &str,
        _closed_at: &str,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "CLOSE_SUPERSEDED_MEMORY".to_string(),
        })
    }

    /// `#10839` — Query retracted or superseded claims matching `context` /
    /// `namespace` for `memory_recall(retracted_only = true)`.
    async fn recall_retracted_or_superseded(
        &self,
        _ctx: &CallerContext,
        _context: &str,
        _namespace: Option<&str>,
        _limit: usize,
        _as_agent: Option<&str>,
    ) -> StoreResult<Vec<(Memory, f64)>> {
        Err(StoreError::UnsupportedCapability {
            capability: "RECALL_RETRACTED".to_string(),
        })
    }
}

const CAP_COST_LINEAGE_ROLLUP: &str = "COST_LINEAGE_ROLLUP";
