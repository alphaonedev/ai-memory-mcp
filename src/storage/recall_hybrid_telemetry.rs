// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// #871 stage 4 — adaptive blend + decay.
///
/// Per-row: normalises `fts_score` by `max_fts_score`, lerp-derives
/// `semantic_weight` from content length (0.50 ≤500 chars → 0.15
/// ≥5000 chars; embeddings lose information on long text, FTS stays
/// precise), and multiplies by the per-tier exponential decay from
/// `scoring`. Returns the ranked (sort by blended score, truncated
/// to `limit`) result list AND the captured per-candidate
/// `semantic_weight` vector for telemetry.
fn blend_and_rank(
    scored: HashMap<String, (Memory, f64, f64)>,
    max_fts_score: f64,
    scoring: &crate::config::ResolvedScoring,
    limit: usize,
) -> (Vec<(Memory, f64)>, Vec<f64>) {
    let now_utc = Utc::now();
    let mut weights: Vec<f64> = Vec::new();
    let mut results: Vec<(Memory, f64)> = scored
        .into_values()
        .map(|(mem, fts_score, cosine)| {
            let norm_fts = if max_fts_score > 0.0 {
                fts_score / max_fts_score
            } else {
                0.0
            };
            // B4 (R2-LOW) — clamp to i32::MAX instead of panicking when
            // a memory's content is >2GB. The lerp below treats anything
            // ≥5000 chars as the long-tail bucket regardless, so the
            // clamp does not change scoring; it only closes a panic
            // window a hostile import could otherwise reach.
            let content_len = f64::from(i32::try_from(mem.content.len()).unwrap_or(i32::MAX));
            let semantic_weight = if content_len <= 500.0 {
                0.50
            } else if content_len >= 5000.0 {
                0.15
            } else {
                0.50 - 0.35 * ((content_len - 500.0) / 4500.0)
            };
            weights.push(semantic_weight);
            let blended = semantic_weight * cosine + (1.0 - semantic_weight) * norm_fts;
            let age_days = chrono::DateTime::parse_from_rfc3339(&mem.created_at)
                .ok()
                .map_or(0.0, |ts| {
                    let secs = (now_utc - ts.with_timezone(&Utc)).num_seconds();
                    #[allow(clippy::cast_precision_loss)]
                    {
                        secs as f64 / crate::SECS_PER_DAY as f64
                    }
                });
            let decay = scoring.decay_multiplier(&mem.tier, age_days);
            // v1.0.0 #2338 (FBL-33) — the promised G7 soft down-weight on
            // the HYBRID lane, applied to the FUSED score so BOTH the
            // keyword and semantic components are penalized (an SQL-side
            // fts_score penalty alone would leave the loser fully ranked
            // through the cosine half). Reversible: the G7 rollback clears
            // the marker and full rank returns.
            let penalty = soft_loser_penalty(&mem.metadata);
            (mem, blended * decay * penalty)
        })
        .collect();
    // v0.9.0 P0-1 (#1869) — determinism. `scored` is a `HashMap`, so
    // `into_values()` yields candidates in per-instance random-seed
    // order (`coll-map-choice`: HashMap is unordered). A score-only
    // stable sort therefore preserves that random order for tied
    // blended scores, so two recalls over an IDENTICAL corpus can
    // return the same set in a different order — the drift the pure-
    // recall stability kill-test (recall_purity_p01) caught on the
    // macOS runner. The unique-`id` secondary key makes the ranking a
    // total order independent of iteration seed and platform.
    results.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.id.cmp(&b.0.id))
    });
    results.truncate(limit);
    (results, weights)
}

/// #871 stage 5 — post-fusion ops: proximity boost (when hierarchy
/// expansion is active) and token-budget application. v1.0.0 (#1953):
/// the batched `touch_many` write that used to bump `access_count` +
/// slide the per-tier expiry here was removed along with the
/// deprecated `AI_MEMORY_RECALL_TOUCH_SYNC` legacy flag — recall now
/// unconditionally performs ZERO writes here; [`fold_recall_accesses`]
/// applies the ladders from the `recall_observations` ledger instead.
pub(super) fn apply_recall_post_ops(
    // v1.0.0 (#1953): `conn`/`short_extend`/`mid_extend` were only
    // consumed by the removed sync-touch `touch_many` call. Kept as
    // parameters (every call site still threads them through) so this
    // stays a purely additive, non-breaking removal.
    _conn: &Connection,
    results: Vec<(Memory, f64)>,
    hierarchy_active: bool,
    namespace: Option<&str>,
    budget_tokens: Option<usize>,
    _short_extend: i64,
    _mid_extend: i64,
) -> (Vec<(Memory, f64)>, BudgetOutcome) {
    let boosted = if let (true, Some(anchor)) = (hierarchy_active, namespace) {
        apply_proximity_boost(results, anchor)
    } else {
        results
    };
    apply_token_budget(boosted, budget_tokens)
}

/// #871 stage 6 — telemetry assembly. Aggregates the per-stage
/// candidate counters and the mean `semantic_weight` across the
/// returned set (NOT the full candidate pool — operators care about
/// what made it out).
fn assemble_recall_telemetry(
    fts_candidates: usize,
    hnsw_candidates: usize,
    blend_weights: &[f64],
    embedding_dim_mismatch: usize,
    embedding_space_mismatch: usize,
    embedding_unverified_space: usize,
) -> crate::models::RecallTelemetry {
    let blend_weight_avg = if blend_weights.is_empty() {
        0.0
    } else {
        #[allow(clippy::cast_precision_loss)]
        let n = blend_weights.len() as f64;
        blend_weights.iter().sum::<f64>() / n
    };
    crate::models::RecallTelemetry {
        fts_candidates,
        hnsw_candidates,
        blend_weight_avg,
        embedding_dim_mismatch,
        embedding_space_mismatch,
        embedding_unverified_space,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn recall_hybrid_with_telemetry(
    conn: &Connection,
    context: &str,
    query_embedding: &[f32],
    namespace: Option<&str>,
    limit: usize,
    tags_filter: Option<&str>,
    since: Option<&str>,
    until: Option<&str>,
    vector_index: Option<&dyn crate::hnsw::VectorSearchIndex>,
    short_extend: i64,
    mid_extend: i64,
    as_agent: Option<&str>,
    budget_tokens: Option<usize>,
    scoring: &crate::config::ResolvedScoring,
    // v0.7.0 WT-1-E — see [`recall_with_telemetry`] for the
    // archived-source exclusion contract.
    include_archived: bool,
    // v0.7.0 Form 4 / Cluster-A PERF-3 — see [`recall`] for the
    // contract. Pushed into both the FTS and semantic branch SQL so
    // both pools are constrained by the partial
    // `idx_memories_source_uri` index, not the post-fetch Rust filter.
    source_uri_prefix: Option<&str>,
    // v0.8.0 #1720 A3 — read-path visibility caller. See [`recall`].
    caller: Option<&str>,
    // v1.0.0 #2167 §3 — active embedder space fingerprint. See [`recall`].
    active_space: Option<&str>,
    // v1.0.0 #1834 — claim-bitemporal AS-OF instant. See [`recall`].
    valid_at: Option<&str>,
) -> Result<(
    Vec<(Memory, f64)>,
    BudgetOutcome,
    crate::models::RecallTelemetry,
)> {
    recall_hybrid_with_telemetry_inner(
        conn,
        context,
        query_embedding,
        namespace,
        limit,
        tags_filter,
        since,
        until,
        vector_index,
        None,
        short_extend,
        mid_extend,
        as_agent,
        budget_tokens,
        scoring,
        include_archived,
        source_uri_prefix,
        caller,
        active_space,
        valid_at,
    )
}

/// FX-4 / PERF-2 (2026-05-26) — variant of
/// [`recall_hybrid_with_telemetry`] that accepts a pre-computed slice
/// of HNSW hits in place of the in-pipeline `idx.search()` call. The
/// HTTP recall handler runs the ANN walk OUTSIDE the DB mutex (the
/// HNSW index lives behind its own `vector_index` mutex; the DB lock
/// is not required for the search) and passes the result here so the
/// DB-mutex hold window covers only the FTS5 query + the batched
/// `get_many` fetch + the touch ops. Concurrent recalls overlap
/// their CPU-bound ANN walks instead of serialising behind the
/// single shared connection.
///
/// Semantics-preserving by construction: the precomputed hits feed
/// the same per-hit `cosine > 0.2` gate + `get_many` round-trip
/// inside [`semantic_phase`] that the legacy single-call path uses.
/// Existing callers (MCP / CLI / SAL) continue to call
/// [`recall_hybrid_with_telemetry`] and pay the search cost inside
/// the lock; only the HTTP handler swaps in the new path.
#[allow(clippy::too_many_arguments)]
pub fn recall_hybrid_with_telemetry_precomputed_hnsw(
    conn: &Connection,
    context: &str,
    query_embedding: &[f32],
    namespace: Option<&str>,
    limit: usize,
    tags_filter: Option<&str>,
    since: Option<&str>,
    until: Option<&str>,
    precomputed_hnsw_hits: &[crate::hnsw::VectorHit],
    short_extend: i64,
    mid_extend: i64,
    as_agent: Option<&str>,
    budget_tokens: Option<usize>,
    scoring: &crate::config::ResolvedScoring,
    include_archived: bool,
    source_uri_prefix: Option<&str>,
    // v0.8.0 #1720 A3 — read-path visibility caller. See [`recall`].
    caller: Option<&str>,
    // v1.0.0 #2167 §3 — active embedder space fingerprint. See [`recall`].
    active_space: Option<&str>,
    // v1.0.0 #1834 — claim-bitemporal AS-OF instant. See [`recall`].
    valid_at: Option<&str>,
) -> Result<(
    Vec<(Memory, f64)>,
    BudgetOutcome,
    crate::models::RecallTelemetry,
)> {
    recall_hybrid_with_telemetry_inner(
        conn,
        context,
        query_embedding,
        namespace,
        limit,
        tags_filter,
        since,
        until,
        None,
        Some(precomputed_hnsw_hits),
        short_extend,
        mid_extend,
        as_agent,
        budget_tokens,
        scoring,
        include_archived,
        source_uri_prefix,
        caller,
        active_space,
        valid_at,
    )
}

/// Inner dispatch shared by [`recall_hybrid_with_telemetry`] (legacy,
/// runs `idx.search()` inside the DB-lock window) and
/// [`recall_hybrid_with_telemetry_precomputed_hnsw`] (FX-4 / PERF-2,
/// caller pre-ran the ANN walk outside the DB lock). Exactly one of
/// `vector_index` / `precomputed_hnsw_hits` is `Some` on any given
/// call; the inner is private so the variant choice cannot drift.
#[allow(clippy::too_many_arguments)]
fn recall_hybrid_with_telemetry_inner(
    conn: &Connection,
    context: &str,
    query_embedding: &[f32],
    namespace: Option<&str>,
    limit: usize,
    tags_filter: Option<&str>,
    since: Option<&str>,
    until: Option<&str>,
    vector_index: Option<&dyn crate::hnsw::VectorSearchIndex>,
    precomputed_hnsw_hits: Option<&[crate::hnsw::VectorHit]>,
    short_extend: i64,
    mid_extend: i64,
    as_agent: Option<&str>,
    budget_tokens: Option<usize>,
    scoring: &crate::config::ResolvedScoring,
    include_archived: bool,
    source_uri_prefix: Option<&str>,
    // v0.8.0 #1720 A3 — read-path visibility caller. See [`recall`].
    caller: Option<&str>,
    // v1.0.0 #2167 §3 — the live embedder's space fingerprint (`Some` for
    // a semantic recall, `None` for keyword-only / no embedder). Gates the
    // FTS + semantic branches through `cosine_similarity_space_checked`.
    active_space: Option<&str>,
    // v1.0.0 #1834 — claim-bitemporal AS-OF instant. See [`recall`].
    valid_at: Option<&str>,
) -> Result<(
    Vec<(Memory, f64)>,
    BudgetOutcome,
    crate::models::RecallTelemetry,
)> {
    // Stage 1 — query preparation (FTS sanitisation, namespace
    // hierarchy expansion, visibility prefixes, SQL fragments).
    let prep = prepare_hybrid_query(
        context,
        namespace,
        as_agent,
        include_archived,
        source_uri_prefix,
        caller,
    );

    // Pre-ship 3x7 (#1834) — canonicalize the AS-OF instant ONCE for the
    // whole hybrid pipeline (FTS ?13 + semantic linear-scan ?11 SQL binds
    // AND the HNSW Rust re-filter below) so the lexicographic TEXT/byte
    // comparisons are exactly instant comparisons against the canonical
    // stored bounds. Unparseable input keeps its bytes (surface validation
    // already rejected it with a 400/typed error).
    let valid_at_canon = crate::validate::canonical_valid_time_opt(valid_at);
    let valid_at = valid_at_canon.as_deref();

    // Stage 2 — FTS5 keyword phase.
    let fts_results = fts_keyword_phase(conn, &prep, tags_filter, since, until, valid_at, limit)?;

    // Fusion pool (id → (memory, fts_score, cosine_score)). FTS rows
    // land first so their inline-fetched embedding-cosine wins; the
    // semantic phase only inserts ids it hasn't seen.
    //
    // PERF-6 (med/low review batch) — pre-size the map so we avoid the
    // 4-realloc growth path (4 → 8 → 16 → 32) on every recall. Upper
    // bound is fts_results.len() (already in scope) + the upcoming
    // semantic phase's `ann_limit = max(limit*5, 50)`; the slight
    // over-allocation is dwarfed by the saved zeroing + rehashing cost
    // at default `limit=10` where the natural growth path would have
    // run through ~3 reallocations.
    let scored_cap = fts_results
        .len()
        .saturating_add(limit.saturating_mul(5).max(50));
    let mut scored: HashMap<String, (Memory, f64, f64)> = HashMap::with_capacity(scored_cap);
    let mut max_fts_score: f64 = 1.0;
    let mut fts_candidates_count: usize = 0;
    // v0.7.0 H7 — accumulates stored embeddings whose dimensionality
    // disagrees with the active model's `query_embedding` across BOTH the
    // FTS branch (here) and the semantic linear-scan branch (below).
    let mut dim_mismatch_count: usize = 0;
    // v1.0.0 #2167 §3.2 — space-provenance counters, accumulated across
    // the FTS branch (here) + the semantic phase (below) exactly like
    // `dim_mismatch_count`.
    let mut space_mismatch_count: usize = 0;
    let mut unverified_space_count: usize = 0;
    for (mem, fts_score, embedding_bytes, embedding_space) in fts_results {
        if fts_score > max_fts_score {
            max_fts_score = fts_score;
        }
        // Cluster-F PERF-2 — cosine from the inline-fetched embedding
        // bytes. Malformed BLOBs degrade to cosine=0 + warn-log so a
        // single corrupt row does not poison the whole recall.
        let cosine = match embedding_bytes {
            Some(bytes) if !bytes.is_empty() => {
                match crate::embeddings::decode_embedding_blob(&bytes) {
                    // v1.0.0 #2167 §3.2 site 1 — the FTS branch is the
                    // degraded-not-invisible guarantee: a space/dim-excluded
                    // row keeps its FTS keyword score and stays recallable,
                    // its semantic cosine forced to 0.0 + counted. Never a
                    // `continue` (that would make the row invisible).
                    Ok(emb) => {
                        let comparison = if let Some(active) = active_space {
                            crate::embeddings::Embedder::cosine_similarity_space_checked(
                                query_embedding,
                                &emb,
                                active,
                                embedding_space.as_deref(),
                            )
                        } else {
                            crate::embeddings::Embedder::cosine_similarity_checked(
                                query_embedding,
                                &emb,
                            )
                        };
                        match comparison {
                            crate::embeddings::CosineComparison::Comparable(c) => f64::from(c),
                            crate::embeddings::CosineComparison::DimensionMismatch { .. } => {
                                // v0.7.0 H7 — embedder-model switch: count the
                                // stale-dimension row instead of letting it score
                                // a silent 0.0. FTS keyword score still applies.
                                dim_mismatch_count += 1;
                                0.0
                            }
                            crate::embeddings::CosineComparison::SpaceMismatch { .. } => {
                                space_mismatch_count += 1;
                                0.0
                            }
                            crate::embeddings::CosineComparison::UnverifiedSpace => {
                                unverified_space_count += 1;
                                0.0
                            }
                        }
                    }
                    Err(_) => {
                        tracing::warn!(
                            memory_id = %mem.id,
                            "skipping malformed embedding BLOB during hybrid recall (FTS branch)"
                        );
                        0.0
                    }
                }
            }
            _ => 0.0,
        };
        scored.insert(mem.id.clone(), (mem, fts_score, cosine));
        fts_candidates_count += 1;
    }

    // Stage 3 — semantic phase (HNSW when available, linear-scan
    // fallback). When `precomputed_hnsw_hits` is supplied the search
    // step is skipped (already paid outside the DB lock); otherwise
    // the in-pipeline `idx.search()` runs as before.
    let hnsw_candidates_count = semantic_phase(
        conn,
        &prep,
        query_embedding,
        vector_index,
        precomputed_hnsw_hits,
        namespace,
        tags_filter,
        since,
        until,
        valid_at,
        limit,
        include_archived,
        source_uri_prefix,
        &mut scored,
        &mut dim_mismatch_count,
        active_space,
        &mut space_mismatch_count,
        &mut unverified_space_count,
    )?;

    // v0.7.0 H7 — de-silence embedder-model switches. A non-zero count means
    // stored embeddings were produced by a different model (different
    // dimensionality) than the active embedder, so their semantic signal was
    // forced to 0.0 for this query. One aggregated warn per recall (not per
    // row) tells the operator the affected rows need re-embedding.
    if dim_mismatch_count > 0 {
        tracing::warn!(
            dim_mismatch_count,
            active_query_dim = query_embedding.len(),
            "recall skipped {dim_mismatch_count} stored embedding(s) with mismatched \
             dimensionality — the embedder model appears to have changed; re-embed the \
             affected memories to restore their semantic recall signal"
        );
    }
    // v1.0.0 #2167 §3.2 site 4 — de-silence embedding-SPACE mismatches
    // (a same-dim model swap the dim gate cannot catch) + unverified
    // (NULL-provenance) rows. One aggregated WARN per recall naming the
    // active fingerprint + the heal commands (M-LOG-STRUCTURED).
    if space_mismatch_count > 0 || unverified_space_count > 0 {
        tracing::warn!(
            space_mismatch_count,
            unverified_space_count,
            active_space = active_space.unwrap_or("<none>"),
            "recall excluded {space_mismatch_count} foreign-space + {unverified_space_count} \
             unverified stored embedding(s) from semantic scoring (they remain \
             keyword-recallable) — run `ai-memory reembed` to re-derive them under the active \
             embedding space, or `ai-memory reembed --stamp-only` to attest matching-dim rows"
        );
    }

    // Stage 4 — adaptive blend + per-tier decay.
    let (results, blend_weights) = blend_and_rank(scored, max_fts_score, scoring, limit);

    // Stage 5 — proximity boost + token budget + batched touch.
    let (budgeted, outcome) = apply_recall_post_ops(
        conn,
        results,
        prep.hierarchy_active,
        namespace,
        budget_tokens,
        short_extend,
        mid_extend,
    );

    // Stage 6 — telemetry assembly.
    let telemetry = assemble_recall_telemetry(
        fts_candidates_count,
        hnsw_candidates_count,
        &blend_weights,
        dim_mismatch_count,
        space_mismatch_count,
        unverified_space_count,
    );

    Ok((budgeted, outcome, telemetry))
}
