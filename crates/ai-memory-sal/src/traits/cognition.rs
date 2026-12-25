// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Hybrid recall, lifecycle forget/consolidate, reflection, transcript, and pathfinding surface of [`super::MemoryStore`].

#![allow(clippy::doc_lazy_continuation)]

use super::core::MemoryStoreCore;
use crate::models::{Memory, Tier};
use crate::{
    CallerContext, Filter, InvalidationDependent, OutboundReflectsOn, ReflectionExportBundle,
    ReplayTranscriptEntry, StoreError, StoreResult, VerifyFilter, VerifyLinkReport,
};

#[async_trait::async_trait]
pub trait MemoryStoreCognition: MemoryStoreCore {
    // ==================================================================
    // v0.7.0 Wave-3 Continuation 2 — full hybrid recall pipeline
    // (Phase 10).
    //
    // The recall pipeline blends FTS keyword scoring with semantic
    // (embedding cosine) similarity, then applies adaptive blending
    // (semantic weight varies by content length: 0.50 for short
    // content ≤500 chars, 0.15 for long content ≥5000 chars, lerp in
    // between). Each candidate gets a 6-factor blended score, then
    // recall is pure (#1953): the survivors are recorded in the
    // `recall_observations` ledger and the fold job later applies
    // access_count++ and the TTL floor-extend (no tier promotion or
    // priority ladder since v1.0.0 Boids item 1).
    //
    // Both adapters implement; sqlite delegates to db::recall_hybrid,
    // postgres synthesises the same 6-factor blend over pgvector +
    // tsvector + ts_rank.
    // ==================================================================

    /// Run a hybrid (FTS + semantic) recall against the store. Returns
    /// up to `limit` `(Memory, score)` pairs, ranked descending by
    /// blended score. The `query_embedding` is the caller-supplied
    /// embedding for `query`; adapters that lack a native vector index
    /// MAY ignore it and fall back to keyword-only.
    ///
    /// Default implementation: keyword fallback through `search`. This
    /// preserves wire-shape parity for adapters that haven't yet wired
    /// the full pipeline.
    ///
    /// # Errors
    ///
    /// Returns `Backend` for storage-level errors. `InvalidInput` when
    /// `since` / `until` fail to parse.
    async fn recall_hybrid(
        &self,
        ctx: &CallerContext,
        query: &str,
        _query_embedding: Option<&[f32]>,
        filter: &Filter,
    ) -> StoreResult<Vec<(Memory, f64)>> {
        // Default: degrade to keyword-only via the existing `search`
        // method. Synthetic descending score so wire shape parity for
        // clients that sort/limit by score.
        let mems = self.search(ctx, query, filter).await?;
        let scored = mems
            .into_iter()
            .enumerate()
            .map(|(i, m)| {
                #[allow(clippy::cast_precision_loss)]
                let synthetic = 1.0 - (i as f64) * 0.01;
                (m, synthetic)
            })
            .collect();
        Ok(scored)
    }

    /// Touch the supplied memory ids: increment `access_count`,
    /// extend TTL (1h short / 1d mid by default — adapters honor the
    /// resolved TTL config) as a floor. Since v1.0.0 Boids item 1
    /// (vote 4d3ea1c5) touch neither promotes a tier nor bumps priority.
    ///
    /// Idempotent on a per-id basis; missing ids are silently skipped.
    /// Default returns `Ok(())` — adapters that wire touch ops override.
    ///
    /// v0.9.0 P0-1 (#1869) — this is the EXPLICIT touch verb and stays
    /// ungated. v1.0.0 (#1953): the recall paths no longer call it at
    /// all — recall is unconditionally pure now that the deprecated
    /// `AI_MEMORY_RECALL_TOUCH_SYNC` legacy flag was removed. The
    /// pure-default access signal flows through the
    /// `recall_observations` ledger and [`Self::fold_recall_accesses`].
    async fn touch_after_recall(&self, _ids: &[String]) -> StoreResult<()> {
        Ok(())
    }

    /// v0.9.0 P0-1 (#1869) — FOLD maintenance verb: batch-apply the
    /// recall-access ladders from unfolded `recall_observations` ledger
    /// rows, marking them folded once applied: access_count bump capped
    /// at 1M, `last_accessed_at`, per-tier TTL floor-extend anchored on
    /// `observed_at`, and — when `AI_MEMORY_CONFIDENCE_DECAY=1` — the
    /// confidence-decay stamp. v1.0.0 Boids item 1 (5-agent vote
    /// 4d3ea1c5) removed the mid→long promotion, the promotion
    /// `updated_at` rewrite and the priority decade ladder: recall
    /// popularity no longer rewrites a row's tier, recency or priority
    /// (`memory_promote` is the sole tier-raising verb). Idempotent: a
    /// second fold over the same ledger is a no-op.
    ///
    /// Returns the number of distinct memories folded.
    ///
    /// Default is a no-op returning `Ok(0)` — third-party adapters
    /// that do not implement the fold freeze their access counts
    /// (documented deferral; the ledger pruner's age-capped safety
    /// valve keeps the table bounded either way).
    async fn fold_recall_accesses(&self) -> StoreResult<usize> {
        Ok(0)
    }

    // ==================================================================
    // v0.7.0 Wave-3 Continuation 3 — lifecycle write paths
    // (Phase 13/14/16/17/18/19).
    //
    // These trait methods cover the remaining sqlite-only HTTP endpoints
    // so postgres-backed daemons can serve them without falling through
    // to the 501 envelope. Default implementations return
    // `UnsupportedCapability`; both adapters override.
    // ==================================================================

    /// Forget memories matching a (namespace, pattern, tier) filter.
    /// Returns the count deleted. When `archive` is true, matching rows
    /// are inserted into the archive table with `archive_reason='forget'`
    /// before deletion. At least one of namespace/pattern/tier must be
    /// non-None — adapters return `InvalidInput` otherwise.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn forget(
        &self,
        _ctx: &CallerContext,
        _namespace: Option<&str>,
        _pattern: Option<&str>,
        _tier: Option<&Tier>,
        _archive: bool,
    ) -> StoreResult<usize> {
        Err(StoreError::UnsupportedCapability {
            capability: "FORGET".to_string(),
        })
    }

    /// #1849 (CWE-862) — DISTINCT namespaces of the FULL forget match set
    /// for `pattern`/`tier`, with NO LIMIT (the `namespace = None` admin path
    /// omits the namespace predicate). Backend-blind feed for the HTTP
    /// `forget_memories` cross-namespace governance gate: it must see EVERY
    /// touched namespace — including a governed one whose rows sort past the
    /// #1602 preview cap (the load-bearing 5-agent-vote objection, 4d3ea1c5),
    /// so the gate can never silently leak a delete-governed namespace.
    ///
    /// Default returns `UnsupportedCapability` so a stub adapter fails loudly
    /// rather than returning an empty set that would silently disable the gate.
    async fn forget_distinct_namespaces(
        &self,
        _pattern: Option<&str>,
        _tier: Option<&Tier>,
    ) -> StoreResult<Vec<String>> {
        Err(StoreError::UnsupportedCapability {
            capability: "FORGET_DISTINCT_NAMESPACES".to_string(),
        })
    }

    /// Consolidate a set of memory ids into a single new memory. Returns
    /// the new memory's id. Adapters MUST:
    /// 1. Verify all source ids exist (else `NotFound`).
    /// 2. Merge tags (de-duplicated, sorted) + metadata (skipping
    ///    `agent_id` to avoid forgery).
    /// 3. Take `max(priority)` across sources; `sum(access_count)`.
    /// 4. Stamp `consolidator_agent_id` as the new `metadata.agent_id`.
    /// 5. Preserve original authors in `metadata.consolidated_from_agents`.
    /// 6. Record source ids in `metadata.derived_from`.
    /// 7. Delete the source rows.
    ///
    /// #2121 — covenant clause 1: adapters MUST key the substrate
    /// `metadata.why_trace` stamp on `ctx.bypass_visibility` (authenticated
    /// internal origin — the curator `ConsolidationPass` runs `for_admin`),
    /// never stamp unconditionally: `memory_consolidate` is tenant-callable
    /// and the summary is verbatim caller content. A tenant consolidate
    /// whose merged metadata carries no why_trace is REFUSED under
    /// `AI_MEMORY_REQUIRE_WHY_TRACE=1`.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn consolidate(
        &self,
        _ctx: &CallerContext,
        _ids: &[String],
        _title: &str,
        _summary: &str,
        _namespace: &str,
        _tier: &Tier,
        _source: &str,
        _consolidator_agent_id: &str,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: crate::revisions::RecordKind::Consolidate
                .as_str()
                .to_string(),
        })
    }

    /// Consolidate with source versions aligned one-for-one with `ids`.
    /// Adapters compare them inside the write transaction before any mutation;
    /// PostgreSQL locks all sources in stable id order until commit.
    /// `None` retains the ordinary consolidation contract.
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
    ) -> StoreResult<String> {
        if expected_versions.is_some() {
            return Err(StoreError::UnsupportedCapability {
                capability: "version-checked consolidation".to_string(),
            });
        }
        self.consolidate(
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

    /// #2860 (federation data-integrity, 5-agent vote `4d3ea1c5`) — replace a
    /// single row's `metadata` JSON in place. Used ONLY by the federated
    /// consolidate finalize on the postgres branch (the sqlite branch calls the
    /// `db::set_row_metadata` free function directly on its open connection) to
    /// stamp the substrate `write_signature` + `attest_level=agent_attested` +
    /// `consolidator_tenant`/`summary_source` provenance onto a freshly-minted
    /// consolidated row so the STORED origin row byte-matches the broadcast copy.
    /// Deliberately does NOT touch `updated_at`/`version` — see the sqlite
    /// twin's doc. Default returns `UnsupportedCapability`.
    /// #10410 (Option B, R-1..R-5) — explicit operator/admin verb to raise a
    /// lowered link's `attest_level` atomically with a `link.attest_raised`
    /// signed-event row. Default returns `UnsupportedCapability`.
    async fn raise_link_attestation(
        &self,
        _ctx: &CallerContext,
        _req: &crate::sal_attest::RaiseLinkAttestRequest,
    ) -> StoreResult<crate::sal_attest::RaiseLinkAttestOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "LINK_RAISE_ATTEST".to_string(),
        })
    }

    async fn set_row_metadata(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _metadata_json: &str,
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "SET_ROW_METADATA".to_string(),
        })
    }

    /// Recursive-learning primitive (#655 Task 4/8): mint a reflection
    /// memory over `input.source_ids`, computing
    /// `reflection_depth = max(source depths) + 1`, refusing with
    /// `ReflectionDepthExceeded` when the proposed depth exceeds the
    /// namespace `effective_max_reflection_depth` (and appending the
    /// `reflection.depth_exceeded` row to the tamper-evident
    /// `signed_events` chain), then persisting the new memory plus one
    /// `reflects_on` edge per source in a single atomic transaction.
    /// When `signing_key` is `Some`, each `reflects_on` edge is signed
    /// (Ed25519) so it lands `attest_level='self_signed'` (#815).
    ///
    /// Mirrors the sqlite `storage::reflect_with_hooks` contract.
    /// Returns the rich [`crate::storage::reflect::ReflectError`] (not
    /// `StoreError`) so callers can render the stable
    /// `REFLECTION_DEPTH_EXCEEDED` / `CALLER_DEPTH_MISMATCH` /
    /// `REFLECTION_HOOK_VETO` wire slugs uniformly across backends via
    /// `crate::mcp::map_reflect_error_to_wire_string`.
    ///
    /// Default returns a backend-unsupported `ReflectError::Database`
    /// (only `SqliteStore` + `PostgresStore` override this in
    /// production).
    async fn reflect(
        &self,
        _ctx: &CallerContext,
        _input: &crate::sal_reflect::ReflectInput,
        _signing_key: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> Result<crate::sal_reflect::ReflectOutcome, crate::sal_reflect::ReflectError> {
        Err(crate::sal_reflect::ReflectError::Database(
            "reflect is not supported on this storage backend".to_string(),
        ))
    }

    /// Recursive-learning provenance (L2-2): walk a reflection memory's
    /// origin metadata, returning the `ReflectionOrigin` record
    /// (peer-origin, signing agent, original depth, local cap at
    /// arrival, is-reflection flag) or `None` when the id is unknown.
    /// Read-only. Default returns `UnsupportedCapability`.
    async fn get_reflection_origin(
        &self,
        _id: &str,
    ) -> StoreResult<Option<crate::ReflectionOrigin>> {
        Err(StoreError::UnsupportedCapability {
            capability: "REFLECTION_ORIGIN".to_string(),
        })
    }

    /// Recall-consumption ledger read (Provenance Gap 3): list
    /// `recall_observations` rows filtered by recall id / consumed flag
    /// / time window, capped at `limit`. Read-only. Default returns
    /// `UnsupportedCapability`.
    async fn list_recall_observations(
        &self,
        _scope: crate::sal_signals::ObservationScope<'_>,
        _recall_id: Option<&str>,
        _consumed: Option<bool>,
        _since: Option<&str>,
        _until: Option<&str>,
        _limit: usize,
    ) -> StoreResult<Vec<crate::sal_signals::Observation>> {
        Err(StoreError::UnsupportedCapability {
            capability: "RECALL_OBSERVATIONS".to_string(),
        })
    }

    /// #1705 (v0.8.0) — recall-observation ledger WRITE, promoted to the
    /// SAL so postgres-backed daemons populate the ledger (pre-#1705 the
    /// write side was sqlite-only free-fns, so a postgres daemon never
    /// recorded recalls). `candidates` = `(memory_id, retriever, rank,
    /// score)`. Returns rows inserted. Default `Ok(0)` so a non-ledger /
    /// in-memory adapter round-trips cleanly.
    /// `agent_id` + `namespace` (v58) stamp the recalling identity so the
    /// consume flip can reject cross-agent `recall_id` replay.
    async fn record_recall_observation(
        &self,
        _recall_id: &str,
        _candidates: &[(String, String, i64, f64)],
        _agent_id: Option<&str>,
        _namespace: Option<&str>,
    ) -> StoreResult<usize> {
        Ok(0)
    }

    /// #1705 — flip the `consumed` flag for every cited memory under a
    /// recall id (the downstream-usage signal). Idempotent (only flips
    /// rows still `consumed = 0`). `consuming_agent` enforces the
    /// cross-agent replay guard: a row only flips when its stored
    /// `agent_id` is NULL or equals `consuming_agent`. Returns rows
    /// flipped. Default `Ok(0)`.
    async fn mark_recall_consumed(
        &self,
        _recall_id: &str,
        _cited_memory_ids: &[String],
        _consumed_by: &str,
        _consuming_agent: Option<&str>,
    ) -> StoreResult<usize> {
        Ok(0)
    }

    /// #1705 — TTL prune of the `recall_observations` ledger (postgres
    /// twin of `crate::observations::gc::prune`). Deletes rows older than
    /// `ttl_days`. Returns rows pruned. Default `Ok(0)`.
    async fn recall_observation_gc(&self, _ttl_days: i64) -> StoreResult<usize> {
        Ok(0)
    }

    /// Verify a single link by `(source_id, target_id?)` or by
    /// `link_id`. Returns the resolved [`VerifyLinkReport`] including
    /// `verified`, `attest_level`, `signature_present`, and
    /// `observed_by`. Returns [`StoreError::NotFound`] when the filter
    /// resolves no row, and [`StoreError::InvalidInput`] when the
    /// filter does not specify either a `source_id` or a `link_id`.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn verify_link(&self, _filter: VerifyFilter) -> StoreResult<VerifyLinkReport> {
        Err(StoreError::UnsupportedCapability {
            capability: "VERIFY_LINK".to_string(),
        })
    }

    /// #3064 lane L-PGP family F3 — the Form-5 calibration sweep
    /// (`memory_calibrate_confidence`).
    ///
    /// Reads `confidence_shadow_observations` over the trailing `days`
    /// window and returns the per-(namespace, source) baselines. `now` is a
    /// parameter, not a clock read, so the window boundary is deterministic
    /// and both adapters compute the SAME `since` cutoff.
    ///
    /// The sweep is READ-ONLY over the report's inputs; the one write any
    /// adapter may perform is the `recall_outcome` backfill from the
    /// `recall_observations` ledger, which is a maintenance enrichment of
    /// `consumption_utility` / `consume_access_divergence` and is skipped —
    /// never forced — when it cannot run (absent ledger, or a stopped record
    /// plane on the postgres adapter). The baselines themselves never depend
    /// on it, so a skipped backfill DEGRADES the report's optional evidence
    /// fields to `None` and never yields a wrong number.
    ///
    /// # Caller gate (v1.0.0 #3507 — CLOSED on both adapters)
    ///
    /// The #3064 port shipped with NO caller gate on either adapter, because
    /// the sqlite sweep it was lifted from had none: the aggregation spanned
    /// every namespace and the baselines disclosed per-namespace names plus
    /// aggregate confidence statistics to any caller that reached the route.
    /// #3507 closes that on BOTH adapters together, through `ctx`:
    ///
    /// * `ctx.bypass_visibility` (the admin / operator posture the HTTP
    ///   admin allow-list admits, `CallerContext::for_admin_checked`) keeps
    ///   the GLOBAL aggregate, byte-identical to the pre-#3507 report;
    /// * every other context is CALLER-SCOPED to
    ///   [`CallerContext::effective_principal`] — the sweep joins `memories`
    ///   and applies the store's own visibility predicate (#1921 subtree
    ///   scopes, #1720 owner-keyed private), the #3348 substrate exclusion
    ///   and the fail-closed lifecycle allow-list, so a baseline can only
    ///   name a namespace the caller can read;
    /// * an UNUSABLE principal (empty / shape-invalid / a synthetic
    ///   `anonymous:` sentinel) is REFUSED with
    ///   [`StoreError::InvalidInput`] rather than silently widened — the
    ///   fail-closed direction, since "no caller" must never mean "every
    ///   row".
    ///
    /// Both adapters derive the audience through the SAME
    /// [`CallerContext::calibration_audience`] helper, so a future edit
    /// cannot gate one backend and leave the other open — the cross-backend
    /// divergence this method exists to prevent.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidInput`] when `days` is outside `0..=36500` (the
    /// bounded-window refusal) or the caller cannot be resolved, or a
    /// backend error. Default returns `UnsupportedCapability`.
    async fn calibrate_confidence_report(
        &self,
        _ctx: &CallerContext,
        _days: i64,
        _now: chrono::DateTime<chrono::Utc>,
    ) -> StoreResult<crate::sal_signals::CalibrationReport> {
        Err(StoreError::UnsupportedCapability {
            capability: "CALIBRATE_CONFIDENCE".to_string(),
        })
    }

    /// #3064 batch B — inbound `reflects_on` dependents of `memory_id`
    /// (MCP `memory_dependents_of_invalidated` direct list). Read-only.
    /// Default returns `UnsupportedCapability`.
    async fn list_dependents_of_invalidated(
        &self,
        _memory_id: &str,
    ) -> StoreResult<Vec<InvalidationDependent>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_DEPENDENTS_OF_INVALIDATED".to_string(),
        })
    }

    /// #3064 batch C — outbound `reflects_on` edges from `memory_id`
    /// (MCP `memory_export_reflection` provenance list). Read-only.
    /// Default returns `UnsupportedCapability`.
    async fn list_outbound_reflects_on(
        &self,
        _memory_id: &str,
    ) -> StoreResult<Vec<OutboundReflectsOn>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_OUTBOUND_REFLECTS_ON".to_string(),
        })
    }

    /// #10142 — load a reflection and its outbound `reflects_on` edges inside
    /// ONE consistent read snapshot, refusing any visible sealed reflection or
    /// sealed `reflects_on` source with [`StoreError::SealedExportRefused`]
    /// BEFORE any at-rest decryption, and hiding invisible rows (plain or
    /// sealed) as [`StoreError::NotFound`] (no sealed-or-not oracle).
    /// Default returns `UnsupportedCapability` (fail closed).
    async fn load_reflection_for_export(
        &self,
        _ctx: &CallerContext,
        _memory_id: &str,
    ) -> StoreResult<ReflectionExportBundle> {
        Err(StoreError::UnsupportedCapability {
            capability: "LOAD_REFLECTION_FOR_EXPORT".to_string(),
        })
    }

    /// #3064 batch D — I4 transcript-union walk (`memory_replay`).
    /// Read-only. Default returns `UnsupportedCapability`.
    async fn replay_transcript_union(
        &self,
        _memory_id: &str,
        _depth: Option<u32>,
    ) -> StoreResult<Vec<ReplayTranscriptEntry>> {
        Err(StoreError::UnsupportedCapability {
            capability: "REPLAY_TRANSCRIPT_UNION".to_string(),
        })
    }

    /// #3064 batch D — decompress one `memory_transcripts` blob.
    /// Read-only. Default returns `UnsupportedCapability`.
    async fn fetch_transcript_content(&self, _transcript_id: &str) -> StoreResult<Option<String>> {
        Err(StoreError::UnsupportedCapability {
            capability: "FETCH_TRANSCRIPT_CONTENT".to_string(),
        })
    }

    /// #3064 batch D — persist a zstd-3 transcript blob. Default
    /// returns `UnsupportedCapability`.
    async fn store_transcript(
        &self,
        _namespace: &str,
        _content: &str,
    ) -> StoreResult<crate::Transcript> {
        Err(StoreError::UnsupportedCapability {
            capability: "STORE_TRANSCRIPT".to_string(),
        })
    }

    /// #3064 batch D — I2 `memory_transcript_links` edge. Default
    /// returns `UnsupportedCapability`.
    async fn link_memory_transcript(
        &self,
        _memory_id: &str,
        _transcript_id: &str,
        _span_start: Option<i64>,
        _span_end: Option<i64>,
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "LINK_MEMORY_TRANSCRIPT".to_string(),
        })
    }

    /// v0.7 J7 / Continuation 6 — enumerate up to `max_results` paths
    /// between two memories, bounded by `max_depth`. Mirrors the
    /// adapter-specific `find_paths` call but lifted to the trait
    /// surface so handlers can stay backend-blind.
    ///
    /// #910 (SAL-level enforcement, 2026-05-19): the `ctx` argument
    /// supplies the calling principal so adapters can drop any path
    /// whose node set traverses a scope=private memory the caller
    /// does not own. The fail-closed posture matches the canonical
    /// `is_visible_to_caller` contract — if the predicate cannot
    /// resolve a node, that path is dropped (defense in depth against
    /// race conditions between traversal and fetch).
    ///
    /// Default returns `UnsupportedCapability`.
    async fn find_paths(
        &self,
        _ctx: &CallerContext,
        _source_id: &str,
        _target_id: &str,
        _max_depth: Option<usize>,
        _max_results: Option<usize>,
    ) -> StoreResult<Vec<Vec<String>>> {
        Err(StoreError::UnsupportedCapability {
            capability: "FIND_PATHS".to_string(),
        })
    }

    /// #10830 (`NHI-P1-4`) — read the latest lifecycle-visible, caller-visible
    /// `MemoryKind::Persona` row for `(entity_id, namespace)`.
    async fn get_latest_persona_memory(
        &self,
        _ctx: &CallerContext,
        _entity_id: &str,
        _namespace: &str,
    ) -> StoreResult<Option<Memory>> {
        Err(unsupported_persona_sal())
    }

    /// #10830 (`NHI-P1-4`) — resolve the next monotonic `persona_version` for
    /// `(entity_id, namespace)`.
    async fn next_persona_version(
        &self,
        _ctx: &CallerContext,
        _entity_id: &str,
        _namespace: &str,
    ) -> StoreResult<i32> {
        Err(unsupported_persona_sal())
    }

    /// #10830 (`NHI-P1-4` + `NHI-P1-8`) — load up to `limit` visible,
    /// non-contradicted reflections referencing `entity_id` (optionally scoped
    /// to `namespace`), prioritized by `agent_attested`, `established`,
    /// `priority DESC`, `created_at DESC`, and filtered by caller visibility.
    async fn load_reflections_for_entity(
        &self,
        _ctx: &CallerContext,
        _entity_id: &str,
        _namespace: Option<&str>,
        _limit: usize,
        _reader: Option<&str>,
    ) -> StoreResult<Vec<Memory>> {
        Err(unsupported_persona_sal())
    }

    /// #10830 (`NHI-P1-4`) — persist a synthesized `MemoryKind::Persona` row,
    /// its `derived_from` links, and its `persona_generated` `signed_events`
    /// row atomically inside ONE database transaction.
    #[allow(clippy::too_many_arguments)]
    async fn persist_persona_atomic(
        &self,
        _ctx: &CallerContext,
        _persona_mem: &Memory,
        _source_ids: &[String],
        _agent_id: &str,
        _signature: Option<&[u8]>,
        _attest_level: &str,
        _signer: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<String> {
        Err(unsupported_persona_sal())
    }
}

fn unsupported_persona_sal() -> StoreError {
    StoreError::UnsupportedCapability {
        capability: "PERSONA_SAL".to_string(),
    }
}
