// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use serde::Serialize;

/// v0.6.3.1 (P3): per-request observability for the recall pipeline.
///
/// Surfaces *which* recall path actually ran, *which* reranker was active,
/// the candidate pool sizes coming out of FTS and HNSW (before fusion), and
/// the blend weight applied to the semantic component. Always present in
/// `memory_recall` responses; older clients ignore unknown fields per the
/// JSON-RPC convention.
///
/// Closes G2/G8/G11 from the v0.6.3 audit by making every silent-degrade
/// path observable at request time. The capabilities surface (P1) reports
/// the same state at startup; this struct is the per-call mirror.
#[derive(Debug, Clone, Serialize)]
pub struct RecallMeta {
    /// Which recall path executed.
    /// - `"hybrid"` — embedder + FTS, blended (G11 happy path).
    /// - `"keyword_only"` — embedder unavailable or query-embed failed,
    ///   keyword-only recall served (G11 silent-degrade now visible).
    pub recall_mode: String,
    /// Which reranker scored the final ordering.
    /// - `"neural"` — BERT cross-encoder (autonomous tier, model loaded).
    /// - `"lexical"` — operator opted for the lexical variant, or the
    ///   tier never asked for a neural cross-encoder.
    /// - `"degraded_lexical"` — v0.7.0 R3-S2 — a configured neural
    ///   cross-encoder failed to initialise or errored mid-flight and
    ///   the runtime fell back. Distinct from `"lexical"` so clients
    ///   can detect the silent downgrade *in band* (previously this
    ///   was only a `tracing::warn!` event, which the G8 closure
    ///   claim overstated as "fail loud").
    /// - `"none"` — reranking disabled at this tier.
    pub reranker_used: String,
    /// Candidate-pool sizes coming out of each retrieval stage *before*
    /// fusion. Useful for spotting empty-FTS or empty-HNSW degradations.
    pub candidate_counts: CandidateCounts,
    /// Semantic blend weight applied during fusion. `0.0` for
    /// `keyword_only` mode; otherwise the average semantic weight across
    /// the returned candidates (varies 0.50→0.15 with content length).
    pub blend_weight: f64,
    /// v1.0.0 F-L8a (#2167 follow-up) — rows WITHHELD from SEMANTIC
    /// scoring this query because their stored vector could not be
    /// safely compared against the live query vector: a foreign VERIFIED
    /// space, an UNVERIFIED (`embedding_space IS NULL`) space, or a
    /// dimensionality mismatch. Such rows stay KEYWORD-recallable
    /// (degraded, never invisible) — their semantic cosine was forced to
    /// `0.0` and excluded from the ranking. The correctness danger is
    /// already CLOSED (a foreign/unverified vector is never scored); this
    /// block is the missing IN-BAND signal that `mode:"hybrid"` served
    /// fewer semantically-scored rows than the corpus holds. A JSON-only
    /// MCP-stdio NHI has no `/metrics`, so the daemon's tracing WARN is
    /// invisible to it — this block is the only introspectable channel.
    /// `mode` is UNCHANGED (still `"hybrid"`); this is additive.
    pub semantic_withheld: SemanticWithheld,
}

/// v0.6.3.1 (P3): retrieval-stage candidate counts feeding `RecallMeta`.
#[derive(Debug, Clone, Serialize)]
pub struct CandidateCounts {
    /// Number of candidates retrieved by FTS5 keyword scoring.
    pub fts: usize,
    /// Number of candidates retrieved by HNSW (or linear-scan fallback)
    /// semantic search. `0` in keyword-only mode.
    pub hnsw: usize,
}

/// v1.0.0 F-L8a (#2167 follow-up) — per-query breakdown of rows withheld
/// from SEMANTIC scoring, populated from the ALREADY-computed
/// [`RecallTelemetry`] counters (never recomputed). See
/// [`RecallMeta::semantic_withheld`].
///
/// **Honesty contract (North Star: DEGRADE, never report a WRONG value).**
/// `measured` distinguishes a path that COUNTS per-query exclusions from
/// one that does not:
/// - On a MEASURED recall path (the sqlite MCP / HTTP / CLI recall funnels
///   that thread [`RecallTelemetry`]) `measured` is `true` and the three
///   cause counters + `total` are present — an explicit `0` here is a
///   TRUTHFUL "nothing withheld".
/// - On an UNMEASURED path (the postgres SAL `recall_hybrid`, which
///   excludes foreign-space rows in SQL via `AND embedding_space = $fp`
///   but never counts them) `measured` is `false` and the numeric fields
///   are OMITTED rather than fabricated as `0` — emitting `0` where rows
///   were excluded uncounted would be a wrong result on the wire, the
///   exact failure this signal exists to prevent. Postgres per-query
///   counting is tracked as a follow-up.
#[derive(Debug, Clone, Serialize)]
pub struct SemanticWithheld {
    /// `true` when this recall path counts per-query exclusions and the
    /// numeric fields below are authoritative; `false` on a backend that
    /// excludes foreign-space rows without counting them (postgres SAL),
    /// where the numeric fields are absent.
    pub measured: bool,
    /// #2167 — rows VERIFIED in a DIFFERENT embedding space than the
    /// active embedder's fingerprint (a same-dim model swap the dim gate
    /// cannot catch). Absent on an unmeasured path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space_mismatch: Option<usize>,
    /// #2167 — rows with NO provenance token (`embedding_space IS NULL`)
    /// or an ANN hit whose row-side vector could not be re-verified.
    /// Absent on an unmeasured path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unverified_space: Option<usize>,
    /// v0.7.0 H7 — rows whose stored embedding dimensionality disagreed
    /// with the active embedder model. Absent on an unmeasured path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dim_mismatch: Option<usize>,
    /// Convenience sum of the three causes above. Absent on an unmeasured
    /// path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<usize>,
}

impl SemanticWithheld {
    /// Build the MEASURED block from the already-computed recall
    /// telemetry counters. Used by every sqlite recall funnel (MCP / HTTP
    /// / CLI); a keyword-only recall passes a zeroed [`RecallTelemetry`],
    /// which is a truthful "no semantic scoring ran, nothing withheld".
    #[must_use]
    pub fn measured(telemetry: &RecallTelemetry) -> Self {
        let total = telemetry.embedding_space_mismatch
            + telemetry.embedding_unverified_space
            + telemetry.embedding_dim_mismatch;
        Self {
            measured: true,
            space_mismatch: Some(telemetry.embedding_space_mismatch),
            unverified_space: Some(telemetry.embedding_unverified_space),
            dim_mismatch: Some(telemetry.embedding_dim_mismatch),
            total: Some(total),
        }
    }

    /// Build the UNMEASURED block for a backend that excludes foreign-space
    /// rows without counting them (the postgres SAL recall path). The
    /// numeric fields are omitted so a consumer never mistakes an
    /// uncounted exclusion for a measured zero.
    #[must_use]
    pub fn unmeasured() -> Self {
        Self {
            measured: false,
            space_mismatch: None,
            unverified_space: None,
            dim_mismatch: None,
            total: None,
        }
    }
}

/// v0.6.3.1 (P3): internal telemetry returned alongside recall results.
///
/// Plumbed from `db::recall_hybrid_with_telemetry` /
/// `db::recall_with_telemetry` up to `mcp::handle_recall`, which uses it
/// to populate `RecallMeta`. Not serialized — `RecallMeta` is the public
/// shape.
#[derive(Debug, Clone, Default)]
pub struct RecallTelemetry {
    /// Candidates returned by the FTS5 stage before fusion.
    pub fts_candidates: usize,
    /// Candidates returned by the HNSW (or linear-scan fallback) stage
    /// before fusion. `0` for keyword-only recall.
    pub hnsw_candidates: usize,
    /// Average semantic blend weight applied across the returned set.
    /// `0.0` for keyword-only recall.
    pub blend_weight_avg: f64,
    /// v0.7.0 H7 — count of stored embeddings whose dimensionality
    /// disagreed with the active embedder model during this recall, so
    /// their semantic signal was forced to `0.0` and excluded from the
    /// ranking. `0` in steady state; non-zero means the embedder model
    /// changed and the affected rows need re-embedding. The recall path
    /// also emits one aggregated `warn!` per query when this is non-zero.
    pub embedding_dim_mismatch: usize,
    /// v1.0.0 #2167 — count of stored embeddings VERIFIED in a DIFFERENT
    /// embedding space than the active embedder's fingerprint during this
    /// recall (a same-dim model swap the dim gate cannot catch). Excluded
    /// from semantic scoring (kept keyword-recallable). `0` in the
    /// homogeneous steady state; non-zero means a foreign-space corpus
    /// that `ai-memory reembed` heals.
    pub embedding_space_mismatch: usize,
    /// v1.0.0 #2167 — count of stored embeddings with NO provenance token
    /// (`embedding_space IS NULL` post-adoption, or an ANN hit whose
    /// row-side vector could not be re-verified) excluded from semantic
    /// scoring this recall. `0` after a clean boot adoption (§5).
    pub embedding_unverified_space: usize,
}

#[derive(Debug, Serialize)]
pub struct Stats {
    /// RAW physical row count (`COUNT(*)`), INCLUDING rows that are
    /// expired-awaiting-GC and lifecycle-hidden (tombstoned/quarantined).
    /// v1.0.0 #2334 (FBL-15): documented as the physical count; agents
    /// reconciling against boot's `total_memories` (a LIVE count) should
    /// read [`Stats::live`] instead — the two surfaces previously
    /// disagreed silently on the expiry axis.
    pub total: usize,
    /// v1.0.0 #2334 (FBL-15) — LIVE row count: non-expired
    /// (`expires_at IS NULL OR expires_at > now`) AND lifecycle-visible
    /// (the fail-closed [`crate::models::memory::lifecycle_visible_clause`] allow-list) — the
    /// same definition the boot inventory and `export_all` use. Additive
    /// wire field.
    #[serde(default)]
    pub live: usize,
    /// v1.0.0 #2334 (FBL-15) — rows past their `expires_at` still awaiting
    /// the next GC tick (up to 30 min in daemon topologies; indefinitely
    /// in CLI-only topologies between manual `ai-memory gc` runs). The
    /// expiry-axis remainder that made `total` and boot's live count
    /// diverge. Additive wire field.
    #[serde(default)]
    pub expired_pending_gc: usize,
    /// v1.0.0 #3345 — how many of [`Stats::total`] are SUBSTRATE-namespace
    /// rows (`_curator/*`, `_messages/*`, `_agents`, … — the closed
    /// [`crate::visibility::SUBSTRATE_NAMESPACE_PREFIXES`] /
    /// [`crate::visibility::SUBSTRATE_NAMESPACES_EXACT`] set): substrate
    /// bookkeeping ABOUT the store rather than knowledge IN it.
    ///
    /// The reported defect was that an operator could not tell 512 real
    /// memories from 25,671 rows, 24,930 of which were curator self-reports.
    /// This field is ADDITIVE and `total` deliberately keeps its documented
    /// #2334 meaning — the RAW physical count. Redefining `total` to exclude
    /// these rows would re-open exactly the reconciliation defect #2334 closed
    /// (two surfaces silently disagreeing about what "total" counts), so the
    /// operator-legible number is `total - substrate`, which the CLI prints
    /// and any dashboard can derive. Additive wire field.
    #[serde(default)]
    pub substrate: usize,
    pub by_tier: Vec<TierCount>,
    pub by_namespace: Vec<NamespaceCount>,
    pub expiring_soon: usize,
    pub links_count: usize,
    pub db_size_bytes: u64,
    /// v0.6.3.1 P2 (G4) — count of rows whose stored `embedding_dim`
    /// disagrees with the BLOB length (or whose column is missing while
    /// a BLOB exists). 0 on a fresh database; non-zero indicates legacy
    /// rows the operator should re-embed. Consumed by the P7 doctor.
    #[serde(default)]
    pub dim_violations: u64,
    /// v0.6.3.1 (P3, G2): cumulative HNSW oldest-eviction count since this
    /// process started. Non-zero indicates the in-memory vector index has
    /// hit its `MAX_ENTRIES` cap and silently dropped older embeddings —
    /// recall quality may have degraded for evicted ids. Process-local
    /// (not persisted) because the index itself is process-local.
    #[serde(default)]
    pub index_evictions_total: u64,
    /// v1.0.0 #4024 (5-agent vote 4d3ea1c5, decision f41cf98b) — row count of
    /// `action_transition_nonces`, the durable federated-transition operation
    /// identities. The table is never pruned below the replay window (pruning
    /// would reopen #1805), so its growth is reported here and in
    /// `ai-memory doctor`. Additive wire field, both backends.
    #[serde(default)]
    pub action_transition_nonces: usize,
}

#[derive(Debug, Serialize)]
pub struct TierCount {
    pub tier: String,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NamespaceCount {
    pub namespace: String,
    pub count: usize,
}
