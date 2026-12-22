// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

// ---------------------------------------------------------------------------
// #871 — `recall_hybrid_with_telemetry` stage helpers.
//
// Behaviour is byte-for-byte preserved: the same SQL runs and the
// same fusion produces the same blended scores. (v0.9.0 P0-1 #1869:
// the stage-5 `touch_many` mutation is now legacy-flag-gated — the
// pure default mutates nothing; see `apply_recall_post_ops`.)
// ---------------------------------------------------------------------------

/// Result of [`prepare_hybrid_query`] — the pre-computed SQL
/// fragments + bind params the FTS and semantic phases need.
pub(super) struct HybridPrep<'a> {
    pub(super) fts_query: String,
    pub(super) now: String,
    pub(super) prefixes: VisibilityPrefixes,
    // v0.8.0 #1720 A3 — read-path visibility caller (the agent's
    // `metadata.agent_id`). Threaded into BOTH the SQL
    // `visibility_clause` caller bind (FTS + linear-scan branches) and
    // the Rust `is_visible` HNSW branch so the owner-keyed private arm
    // gates on ownership. Owned `Option<String>` (not a borrow) so the
    // prep struct outlives the caller arg across the phase calls.
    pub(super) caller: Option<String>,
    pub(super) fts_hierarchy_fragment: String,
    pub(super) sem_hierarchy_fragment: String,
    pub(super) effective_namespace: Option<&'a str>,
    pub(super) hierarchy_active: bool,
    pub(super) fts_archived_fragment: &'static str,
    sem_archived_fragment: &'static str,
    fts_source_uri_fragment: &'static str,
    sem_source_uri_fragment: &'static str,
    source_uri_like_param: Option<String>,
}

/// #871 stage 1 — query preparation. Sanitises the FTS5 expression,
/// resolves namespace hierarchy expansion (`Task 1.12`), computes
/// visibility prefixes for the `?8..?11` (FTS) / `?6..?9` (semantic)
/// bind slots, and stamps the archived-source / source-URI-prefix
/// SQL fragments.
///
/// The `'now'` timestamp is captured here so all subsequent stages
/// see the same monotonic instant.
pub(super) fn prepare_hybrid_query<'a>(
    context: &str,
    namespace: Option<&'a str>,
    as_agent: Option<&str>,
    include_archived: bool,
    source_uri_prefix: Option<&str>,
    // v0.8.0 #1720 A3 — read-path visibility caller. See [`HybridPrep`].
    caller: Option<&str>,
) -> HybridPrep<'a> {
    let now = crate::eval_clock::now().to_rfc3339();
    let fts_query = sanitize_fts_query(context, true);
    let prefixes = compute_visibility_prefixes(as_agent);
    let (fts_hierarchy_in, hierarchy_active) = hierarchy_in_clause(namespace);
    let fts_hierarchy_fragment = fts_hierarchy_in.unwrap_or_default();
    let sem_hierarchy_fragment = if hierarchy_active {
        if let Some(ns) = namespace {
            let ancestors = crate::models::namespace_ancestors(ns);
            let quoted: Vec<String> = ancestors
                .iter()
                .map(|a| format!("'{}'", a.replace('\'', "''")))
                .collect();
            format!("AND memories.namespace IN ({})", quoted.join(","))
        } else {
            String::new()
        }
    } else {
        String::new()
    };
    let effective_namespace = if hierarchy_active { None } else { namespace };
    let fts_archived_fragment = archived_source_clause(include_archived, "m");
    let sem_archived_fragment = archived_source_clause(include_archived, "memories");
    let source_uri_like_param: Option<String> = match source_uri_prefix {
        Some(prefix) if !prefix.is_empty() => Some(format!("{}%", escape_like_pattern(prefix))),
        _ => None,
    };
    // #1720 A3 — source_uri renumbered up one on both branches because
    // the caller placeholder binds right after the visibility prefixes:
    // FTS ?12 → ?13 (vis ?8..?11, caller ?12); semantic ?10 → ?11
    // (vis ?6..?9, caller ?10).
    // v1.0.0 #1834 — the claim-bitemporal AS-OF param binds at a FIXED slot
    // right after `caller` (FTS ?13, semantic ?11) so its fragment is a
    // constant string on BOTH the uri-present and uri-absent branches; the
    // optional source_uri param therefore moves up one more slot (FTS
    // ?13 → ?14, semantic ?11 → ?12) when present.
    let fts_source_uri_fragment = if source_uri_like_param.is_some() {
        "AND m.source_uri LIKE ?14 ESCAPE '\\'"
    } else {
        ""
    };
    let sem_source_uri_fragment = if source_uri_like_param.is_some() {
        "AND memories.source_uri LIKE ?12 ESCAPE '\\'"
    } else {
        ""
    };
    HybridPrep {
        fts_query,
        now,
        prefixes,
        caller: caller.map(String::from),
        fts_hierarchy_fragment,
        sem_hierarchy_fragment,
        effective_namespace,
        hierarchy_active,
        fts_archived_fragment,
        sem_archived_fragment,
        fts_source_uri_fragment,
        sem_source_uri_fragment,
        source_uri_like_param,
    }
}

/// #871 stage 2 — FTS5 keyword phase. Builds + executes the FTS SQL
/// with the per-row `fts_score` projection, returns the raw
/// `(Memory, fts_score, embedding_bytes)` tuples for the fusion
/// stage. The embedding bytes are pulled inline from the same
/// SELECT (Cluster-F PERF-2) so the fusion stage can compute cosine
/// without an N+1 round-trip.
pub(super) fn fts_keyword_phase(
    conn: &Connection,
    prep: &HybridPrep<'_>,
    tags_filter: Option<&str>,
    since: Option<&str>,
    until: Option<&str>,
    // v1.0.0 #1834 — claim-bitemporal AS-OF instant (RFC3339) bound at the
    // fixed ?13 slot; `None` passes every row (the `?13 IS NULL OR …` guard).
    valid_at: Option<&str>,
    limit: usize,
) -> Result<Vec<(Memory, f64, Option<Vec<u8>>, Option<String>)>> {
    // #1909 — same unclamped public `limit`; guard the multiply against
    // overflow (panic in overflow-checks builds, silent wrap in release).
    let fts_limit = limit.saturating_mul(3).max(30);
    // #10730 (PERF-1) sibling: late materialization avoids copying wide columns
    // + `m.embedding` BLOBs into the top-K FTS5 temp sorter for non-winning rows.
    let fts_sql = format!(
        "SELECT {cols}, m.embedding, m.{emb_space_col}, top.fts_score AS fts_score
         FROM (
             SELECT m.rowid AS rowid,
                    (fts.rank * -1) + (m.priority * 0.5) + (MIN(m.access_count, {cap}) * 0.1)
                    + ({EFFECTIVE_CONFIDENCE_SQL} * 2.0)
                    + (CASE m.tier WHEN 'long' THEN 3.0 WHEN 'mid' THEN 1.0 ELSE 0.0 END)
                    + (1.0 / (1.0 + (julianday('now') - julianday(m.updated_at)) * 0.1))
                    AS fts_score
             FROM memories_fts fts
             JOIN memories m ON m.rowid = fts.rowid
             WHERE memories_fts MATCH ?1
               AND (?2 IS NULL OR m.namespace = ?2)
               {fts_hierarchy_fragment}
               AND (m.expires_at IS NULL OR m.expires_at > ?3)
               AND (?4 IS NULL OR EXISTS (SELECT 1 FROM json_each(m.tags) WHERE json_each.value = ?4))
               {created_at_window}
               {fts_archived_fragment}
               {fts_source_uri_fragment}
               {fts_valid_at_fragment}
               {vis}
               {lifecycle_vis}
             ORDER BY fts_score DESC
             LIMIT ?7
         ) top
         JOIN memories m ON m.rowid = top.rowid
         ORDER BY top.fts_score DESC",
        // #3404 — the ONE canonical row projection (aliased); `embedding`
        // + `embedding_space` append after it and are read by name.
        cols = memory_row_columns("m."),
        emb_space_col = field_names::EMBEDDING_SPACE,
        fts_hierarchy_fragment = prep.fts_hierarchy_fragment,
        // #3279 — instant-based `created_at` since/until window (?5/?6).
        created_at_window = created_at_instant_window("m.", 5, 6),
        fts_archived_fragment = prep.fts_archived_fragment,
        fts_source_uri_fragment = prep.fts_source_uri_fragment,
        // v1.0.0 #1834 — claim-bitemporal AS-OF at the fixed ?13 slot (binds
        // right after `caller` ?12). Half-open [valid_from, valid_until)
        // END-EXCLUSIVE per SQL:2011; NULL bounds = unbounded; `?13 IS NULL`
        // (no as-of) admits every row.
        fts_valid_at_fragment = "AND (?13 IS NULL OR ((m.valid_from IS NULL OR m.valid_from <= ?13) \
             AND (m.valid_until IS NULL OR m.valid_until > ?13)))",
        vis = visibility_clause(crate::visibility::SqlParamStyle::Sqlite, 8, 12, "m"),
        // v1.0.0 R19/A3 (#1948) — fail-closed lifecycle allow-list on the
        // hybrid-recall FTS branch.
        lifecycle_vis = crate::models::lifecycle_visible_clause("m"),
        cap = crate::models::ACCESS_SCORE_CAP,
    );
    // #3279 — canonicalize the since/until bounds; the SQL `strftime`
    // normalizes the stored column and the bound identically, so byte
    // order equals instant order (postgres `timestamptz` parity).
    let since = crate::validate::canonical_valid_time_opt(since);
    let until = crate::validate::canonical_valid_time_opt(until);
    // #1579 B6 — recall’s FTS branch is the hottest read statement;
    // prepare_cached amortises re-parsing across recalls (shape cardinality
    // is small: the optional fragments expand to a handful of variants).
    let mut fts_stmt = conn.prepare_cached(&fts_sql)?;
    let fts_row_handler = |row: &rusqlite::Row<'_>| -> rusqlite::Result<
        Option<(Memory, f64, Option<Vec<u8>>, Option<String>)>,
    > {
        // v1.0.0 #2383 (N1) — see `row_handler` above: skip, don't deny.
        let Some(mem) = row_to_memory_scan(row)? else {
            return Ok(None);
        };
        let fts_score: f64 = row.get("fts_score")?;
        // #3404 — by-name reads: the canonical projection owns every
        // `Memory` column and the extras append after it, so no
        // positional index can drift when the list changes.
        let embedding_bytes: Option<Vec<u8>> = row.get("embedding")?;
        let embedding_space: Option<String> = row.get(field_names::EMBEDDING_SPACE)?;
        Ok(Some((mem, fts_score, embedding_bytes, embedding_space)))
    };
    let (vis_p, vis_t, vis_u, vis_o) = prep.prefixes.clone();
    let caller = prep.caller.as_deref();
    let rows: Vec<(Memory, f64, Option<Vec<u8>>, Option<String>)> =
        if let Some(ref uri_param) = prep.source_uri_like_param {
            fts_stmt
                .query_map(
                    params![
                        prep.fts_query,
                        prep.effective_namespace,
                        prep.now,
                        tags_filter,
                        since,
                        until,
                        fts_limit,
                        vis_p,
                        vis_t,
                        vis_u,
                        vis_o,
                        caller,    // ?12
                        valid_at,  // ?13 (#1834)
                        uri_param, // ?14
                    ],
                    fts_row_handler,
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .into_iter()
                .flatten()
                .collect()
        } else {
            fts_stmt
                .query_map(
                    params![
                        prep.fts_query,
                        prep.effective_namespace,
                        prep.now,
                        tags_filter,
                        since,
                        until,
                        fts_limit,
                        vis_p,
                        vis_t,
                        vis_u,
                        vis_o,
                        caller,   // ?12
                        valid_at, // ?13 (#1834)
                    ],
                    fts_row_handler,
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .into_iter()
                .flatten()
                .collect()
        };
    Ok(rows)
}

/// v0.9 #1005 (§5.2) — the in-scope embedded-row id set for a
/// namespace-filtered recall: the ids the ANN allowlist walk may
/// return. Mirrors the [`semantic_phase`] namespace post-filter
/// semantics exactly — a hierarchical query namespace (`a/b/c`)
/// admits rows whose namespace is any of its ancestors
/// (`crate::models::namespace_ancestors`, the Task 1.12 contract); a
/// flat namespace admits only exact matches. Only rows WITH an
/// embedding are listed (the vector index cannot hold others).
///
/// Called once per allowlist-enabled recall
/// ([`crate::hnsw::ENV_VECTOR_NS_ALLOWLIST`]); flag-off recalls never
/// reach this query (zero-cost inert default).
///
/// # Errors
/// Propagates the underlying SQL error.
pub fn vector_recall_allowlist_ids(conn: &Connection, namespace: &str) -> Result<Vec<String>> {
    let sql = if namespace.contains('/') {
        // Hierarchy expansion — same interpolated-IN + quote-doubling
        // idiom as `hierarchy_in_clause` (inputs are
        // `validate_namespace`-approved; doubling is defensive).
        let ancestors = crate::models::namespace_ancestors(namespace);
        let quoted: Vec<String> = ancestors
            .iter()
            .map(|a| format!("'{}'", a.replace('\'', "''")))
            .collect();
        format!(
            "SELECT id FROM memories WHERE embedding IS NOT NULL AND namespace IN ({})",
            quoted.join(",")
        )
    } else {
        "SELECT id FROM memories WHERE embedding IS NOT NULL AND namespace = ?1".to_string()
    };
    let mut stmt = conn.prepare_cached(&sql)?;
    fn id_col(row: &rusqlite::Row<'_>) -> rusqlite::Result<String> {
        row.get(0)
    }
    let collected: rusqlite::Result<Vec<String>> = if namespace.contains('/') {
        stmt.query_map([], id_col)?.collect()
    } else {
        stmt.query_map(params![namespace], id_col)?.collect()
    };
    collected.map_err(Into::into)
}

/// #871 stage 3 — semantic phase. Two paths share the same `scored`
/// HashMap mutation contract:
///
///   - HNSW path (when a `vector_index` is supplied): runs an ANN
///     search bounded at `5×limit`, gates each hit at `cosine > 0.2`,
///     and re-applies the FTS WHERE-clause filters in Rust because
///     the HNSW index returns raw vector neighbours (no SQL
///     visibility / archived-source / source-URI-prefix filter has
///     run).
///   - Linear-scan fallback (HNSW absent): runs the semantic SQL,
///     decodes embedding BLOBs, applies the same `cosine > 0.2`
///     gate, and inserts surviving rows into `scored`.
///
/// Returns the running `hnsw_candidates_count` for telemetry. Rows
/// already present in `scored` (i.e. FTS-side hits) are skipped so
/// the FTS embedding-based cosine wins (consistent with the
/// pre-refactor behaviour).
#[allow(clippy::too_many_arguments)]
pub(super) fn semantic_phase(
    conn: &Connection,
    prep: &HybridPrep<'_>,
    query_embedding: &[f32],
    vector_index: Option<&dyn crate::hnsw::VectorSearchIndex>,
    // FX-4 / PERF-2 (2026-05-26) — when supplied, the HNSW search
    // has already been executed OUTSIDE the DB lock by the caller
    // (HTTP recall handler) and the hits are passed in here. The
    // function uses these directly instead of re-running
    // `idx.search()`, which keeps the CPU-bound ANN walk off the
    // DB-mutex hold window so concurrent recalls do not serialise
    // behind one another. When both `vector_index` and
    // `precomputed_hnsw_hits` are supplied, the precomputed slice
    // wins — callers that already paid the search cost outside the
    // lock must not pay it again inside. Existing callers (MCP /
    // CLI / SAL) pass `None` and keep the legacy single-call
    // behaviour where `semantic_phase` runs the search itself.
    precomputed_hnsw_hits: Option<&[crate::hnsw::VectorHit]>,
    namespace: Option<&str>,
    tags_filter: Option<&str>,
    since: Option<&str>,
    until: Option<&str>,
    // v1.0.0 #1834 — claim-bitemporal AS-OF instant (RFC3339). Applied in
    // SQL on the linear-scan branch (fixed ?11 slot) and in Rust on the
    // HNSW branch (which carries no SQL WHERE), mirroring since/until.
    valid_at: Option<&str>,
    limit: usize,
    include_archived: bool,
    source_uri_prefix: Option<&str>,
    scored: &mut HashMap<String, (Memory, f64, f64)>,
    // v0.7.0 H7 — bumped once per stored embedding whose dimensionality
    // disagrees with `query_embedding` (embedder-model switch). Accumulated
    // across the whole recall and surfaced via telemetry + an aggregated warn.
    dim_mismatch_count: &mut usize,
    // v1.0.0 #2167 §3 — the active embedder's space fingerprint. `Some(fp)`
    // gates every stored vector through `cosine_similarity_space_checked`;
    // `None` (no live embedder / keyword-only) skips the space axis (the dim
    // gate still applies) — semantic scoring is moot without an active space.
    active_space: Option<&str>,
    // v1.0.0 #2167 §3.2 — bumped when a stored vector is VERIFIED in a
    // different space than the active one (excluded from semantic scoring).
    space_mismatch_count: &mut usize,
    // v1.0.0 #2167 §3.2 — bumped when a stored vector has NO provenance
    // token (NULL post-adoption), or (HNSW site) its row-side vector cannot
    // be re-verified. Excluded from semantic scoring.
    unverified_space_count: &mut usize,
) -> Result<usize> {
    let mut hnsw_candidates_count: usize = 0;
    let now = prep.now.as_str();
    // FX-4 / PERF-2 — when `precomputed_hnsw_hits` is supplied OR a
    // `vector_index` is supplied, run the HNSW-hit ingestion path.
    // The precomputed path skips the `idx.search()` call (already
    // paid outside the lock); the legacy path runs the search
    // inline.
    if precomputed_hnsw_hits.is_some() || vector_index.is_some() {
        let owned_hits;
        let hits: &[crate::hnsw::VectorHit] = if let Some(pre) = precomputed_hnsw_hits {
            pre
        } else {
            // #1909 — `limit` reaches here unclamped from the public
            // `db::recall_hybrid` / `MemoryStore::recall_hybrid` boundary, so
            // guard the multiply exactly as the sibling site at mod.rs:~12926
            // (`limit.saturating_mul(5).max(50)`): unchecked `limit * 5`
            // panics under overflow-checks and silently wraps in release.
            let ann_limit = limit.saturating_mul(5).max(50);
            // v0.9 #1005 (§5.2) — opt-in namespace allowlist. When
            // AI_MEMORY_VECTOR_NAMESPACE_ALLOWLIST is truthy AND this
            // recall is namespace-filtered, the ANN walk consumes the
            // nearest-first iterator lazily until `ann_limit`
            // IN-NAMESPACE hits (or exhaustion) instead of letting the
            // global cutoff fill with out-of-namespace neighbors that
            // the post-filter below would discard — the small-namespace
            // starvation hazard. Flag unset / no namespace: `None`,
            // byte-identical legacy search.
            let allowlist_ids: Option<Vec<String>> = match namespace {
                Some(ns) if crate::hnsw::vector_ns_allowlist_enabled() => {
                    Some(vector_recall_allowlist_ids(conn, ns)?)
                }
                _ => None,
            };
            owned_hits = vector_index
                .expect("vector_index set in legacy branch")
                .search(query_embedding, ann_limit, allowlist_ids.as_deref());
            owned_hits.as_slice()
        };
        // v0.7.0 #981 — pre-#981 this branch called `get(conn, &hit.id)`
        // per hit, producing 50-250 round-trips per recall on a warm
        // index. The fix collects the ids that pass the
        // `cosine > 0.2` + not-yet-scored cosine gate, batches the
        // SELECT via `get_many`, and re-applies the row-side filter
        // ladder against the fetched map. Net effect: one SELECT
        // instead of N, no behavioural drift on the per-row filters
        // because they're applied identically against `&mem`. See
        // `tests/recall_semantic_batch_fetch_981.rs` for the pin.
        let mut needed_ids: Vec<String> = Vec::with_capacity(hits.len());
        let mut hit_meta: Vec<(String, f64)> = Vec::with_capacity(hits.len());
        for hit in hits {
            if scored.contains_key(&hit.id) {
                continue;
            }
            let cosine = f64::from(1.0 - hit.distance);
            // v0.6.2 (S18 iteration): cosine gate relaxed 0.3 → 0.2 —
            // see the matching comment in the linear-scan branch below.
            if cosine > crate::RECALL_COSINE_GATE {
                needed_ids.push(hit.id.clone());
                hit_meta.push((hit.id.clone(), cosine));
            }
        }
        let fetched = get_many(conn, &needed_ids)?;
        // #1910 — batch the #1692 checked-cosine recompute's embedding reads
        // into ONE `SELECT id, embedding ... IN (…)` (mirrors the `get_many`
        // above) instead of a per-hit `get_embedding` round-trip inside this
        // DB-lock loop, preserving the #981 single-round-trip-per-recall
        // property for warm-index recalls.
        let stored_embeddings = get_embeddings_many(conn, &needed_ids)?;
        for (id, cosine) in hit_meta {
            let Some(mem) = fetched.get(&id) else {
                continue;
            };
            // #1692 — the HNSW distance was computed by `cosine_distance` over
            // the stored vector, which silently TRUNCATES when the query/stored
            // dims differ (after an embedder swap): a wrong-but-finite cosine
            // that the >0.2 gate lets through, ranking garbage while
            // `dim_mismatch_count` stays 0. Recompute against the stored
            // embedding (the same #1584-guarded path the FTS + linear-scan
            // branches use) and count + skip instead of trusting `hit.distance`.
            //
            // v1.0.0 #2167 §3.2 site 3 + §3.3 layer 3 (defensive post-filter):
            // when an active space is known, gate every ANN hit row-side
            // through `cosine_similarity_space_checked` — even a vector that
            // somehow entered the graph in a foreign space can never be scored
            // or returned. `_ = cosine;` — the HNSW distance-derived cosine is
            // NEVER trusted; the row-side recompute is authoritative.
            let _ = cosine;
            let Some((stored, stored_space)) = stored_embeddings.get(&id) else {
                // #1692 residual (§3.2 site 3): the row is absent from the
                // batch (vector deleted since the index was built, or an
                // undecodable blob). An index hit whose row-side vector cannot
                // be re-verified is an unverifiable comparison — exactly what
                // the invariant forbids. DELETE the pre-#2167 fall-back to
                // `hit.distance`; exclude + count instead.
                *unverified_space_count += 1;
                continue;
            };
            let comparison = if let Some(active) = active_space {
                crate::embeddings::Embedder::cosine_similarity_space_checked(
                    query_embedding,
                    stored,
                    active,
                    stored_space.as_deref(),
                )
            } else {
                crate::embeddings::Embedder::cosine_similarity_checked(query_embedding, stored)
            };
            let cosine = match comparison {
                crate::embeddings::CosineComparison::Comparable(c) => f64::from(c),
                crate::embeddings::CosineComparison::DimensionMismatch { .. } => {
                    *dim_mismatch_count += 1;
                    continue;
                }
                crate::embeddings::CosineComparison::SpaceMismatch { .. } => {
                    *space_mismatch_count += 1;
                    continue;
                }
                crate::embeddings::CosineComparison::UnverifiedSpace => {
                    *unverified_space_count += 1;
                    continue;
                }
            };
            if let Some(ns) = namespace {
                if prep.hierarchy_active {
                    let ancestors = crate::models::namespace_ancestors(ns);
                    if !ancestors.iter().any(|a| a == &mem.namespace) {
                        continue;
                    }
                } else if mem.namespace != ns {
                    continue;
                }
            }
            if let Some(exp) = &mem.expires_at
                && exp.as_str() <= now
            {
                continue;
            }
            if let Some(tf) = tags_filter
                && !mem.tags.iter().any(|t| t == tf)
            {
                continue;
            }
            if let Some(s) = since
                && mem.created_at.as_str() < s
            {
                continue;
            }
            if let Some(u) = until
                && mem.created_at.as_str() > u
            {
                continue;
            }
            // v1.0.0 #1834 — claim-bitemporal AS-OF re-filter. The HNSW branch
            // loads candidates via `get_many` (no SQL WHERE), so the half-open
            // [valid_from, valid_until) END-EXCLUSIVE window is applied in Rust
            // here, mirroring the FTS/linear-scan SQL predicate. Exclude a row
            // whose validity has not started (`valid_from > as-of`) or has
            // already ended (`valid_until <= as-of`); NULL bounds = unbounded.
            if let Some(v) = valid_at {
                if mem.valid_from.as_deref().is_some_and(|f| f > v)
                    || mem.valid_until.as_deref().is_some_and(|u| u <= v)
                {
                    continue;
                }
            }
            if !is_visible(mem, &prep.prefixes, prep.caller.as_deref()) {
                continue;
            }
            // v1.0.0 R19/A3 (#1948) — fail-closed lifecycle allow-list mirror.
            // The HNSW branch loads candidates via `get_many` (bypassing the
            // SQL WHERE the FTS/linear-scan branches carry), so the exclusion
            // is applied in Rust here. Hides Tombstoned/Quarantined + any
            // unknown state, matching `lifecycle_visible_clause`.
            if !mem.lifecycle_state.is_recall_visible() {
                continue;
            }
            if !include_archived && is_archived_source(mem) {
                continue;
            }
            if let Some(prefix) = source_uri_prefix
                && !prefix.is_empty()
                && !mem
                    .source_uri
                    .as_deref()
                    .is_some_and(|u| u.starts_with(prefix))
            {
                continue;
            }
            // Clone is unavoidable here — `scored` owns the Memory
            // for the final cross-phase merge, and `fetched` may be
            // re-read for downstream phases.
            scored.insert(mem.id.clone(), (mem.clone(), 0.0, cosine));
            hnsw_candidates_count += 1;
        }
        return Ok(hnsw_candidates_count);
    }

    // Fallback: linear scan over all embeddings.
    let sem_sql = format!(
        // #3404 — the ONE canonical row projection (unqualified);
        // `embedding` + `embedding_space` append after it and are read
        // by name, so no positional index can drift when the list grows.
        "SELECT {cols}, embedding, {emb_space_col}
         FROM memories
         WHERE embedding IS NOT NULL
           AND (?1 IS NULL OR namespace = ?1)
           {sem_hierarchy_fragment}
           AND (expires_at IS NULL OR expires_at > ?2)
           AND (?3 IS NULL OR EXISTS (SELECT 1 FROM json_each(memories.tags) WHERE json_each.value = ?3))
           {created_at_window}
           {sem_archived_fragment}
           {sem_source_uri_fragment}
           {sem_valid_at_fragment}
           {vis}
           {lifecycle_vis}",
        // #3404 — the ONE canonical row projection (unqualified).
        cols = memory_row_columns(""),
        emb_space_col = field_names::EMBEDDING_SPACE,
        sem_hierarchy_fragment = prep.sem_hierarchy_fragment,
        // #3279 — instant-based `created_at` since/until window (?4/?5).
        created_at_window = created_at_instant_window("", 4, 5),
        sem_archived_fragment = prep.sem_archived_fragment,
        sem_source_uri_fragment = prep.sem_source_uri_fragment,
        // v1.0.0 #1834 — claim-bitemporal AS-OF at the fixed ?11 slot (binds
        // right after `caller` ?10). Half-open [valid_from, valid_until)
        // END-EXCLUSIVE; NULL bounds = unbounded; `?11 IS NULL` admits all.
        sem_valid_at_fragment =
            "AND (?11 IS NULL OR ((valid_from IS NULL OR valid_from <= ?11) \
             AND (valid_until IS NULL OR valid_until > ?11)))",
        vis = visibility_clause(crate::visibility::SqlParamStyle::Sqlite, 6, 10, "memories"),
        // v1.0.0 R19/A3 (#1948) — fail-closed lifecycle allow-list on the
        // semantic linear-scan branch (unqualified `memories` columns).
        lifecycle_vis = crate::models::lifecycle_visible_clause("memories"),
    );
    // #3279 — canonicalize the since/until bounds so the SQL `strftime`
    // comparison is exactly instant comparison (postgres `timestamptz`
    // parity); the stored column is normalized by the same `strftime`.
    let since = crate::validate::canonical_valid_time_opt(since);
    let until = crate::validate::canonical_valid_time_opt(until);
    // #1579 B6 — same prepare_cached treatment as the FTS branch above.
    let mut sem_stmt = conn.prepare_cached(&sem_sql)?;
    let sem_row_handler = |row: &rusqlite::Row<'_>| -> rusqlite::Result<
        Option<(Memory, Option<Vec<u8>>, Option<String>)>,
    > {
        // v1.0.0 #2383 (N1) — see `row_handler` above: skip, don't deny.
        let Some(mem) = row_to_memory_scan(row)? else {
            return Ok(None);
        };
        // #3404 — by-name reads (see the FTS branch above).
        let emb_bytes: Option<Vec<u8>> = row.get("embedding")?;
        let emb_space: Option<String> = row.get(field_names::EMBEDDING_SPACE)?;
        Ok(Some((mem, emb_bytes, emb_space)))
    };
    let (vis_p, vis_t, vis_u, vis_o) = prep.prefixes.clone();
    let caller = prep.caller.as_deref();
    let sem_results: Vec<(Memory, Option<Vec<u8>>, Option<String>)> =
        if let Some(ref uri_param) = prep.source_uri_like_param {
            sem_stmt
                .query_map(
                    params![
                        prep.effective_namespace,
                        prep.now,
                        tags_filter,
                        since,
                        until,
                        vis_p,
                        vis_t,
                        vis_u,
                        vis_o,
                        caller,    // ?10
                        valid_at,  // ?11 (#1834)
                        uri_param, // ?12
                    ],
                    sem_row_handler,
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .into_iter()
                .flatten()
                .collect()
        } else {
            sem_stmt
                .query_map(
                    params![
                        prep.effective_namespace,
                        prep.now,
                        tags_filter,
                        since,
                        until,
                        vis_p,
                        vis_t,
                        vis_u,
                        vis_o,
                        caller,   // ?10
                        valid_at, // ?11 (#1834)
                    ],
                    sem_row_handler,
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .into_iter()
                .flatten()
                .collect()
        };
    for (mem, emb_bytes, emb_space) in sem_results {
        if scored.contains_key(&mem.id) {
            continue;
        }
        if let Some(bytes) = emb_bytes
            && !bytes.is_empty()
        {
            // v0.6.3.1 P2 — tolerate legacy + headed payloads; skip
            // (with telemetry) on malformed BLOBs so a single corrupt
            // row can't poison the whole semantic stage.
            let Ok(emb) = crate::embeddings::decode_embedding_blob(&bytes) else {
                tracing::warn!(
                    memory_id = %mem.id,
                    "skipping malformed embedding BLOB during semantic recall"
                );
                continue;
            };
            // v1.0.0 #2167 §3.2 site 2 — space→dim→score gate on the
            // linear-scan branch. A foreign / unverified vector is skipped
            // + counted (never scored); it stays keyword-recallable via the
            // FTS branch.
            let comparison = if let Some(active) = active_space {
                crate::embeddings::Embedder::cosine_similarity_space_checked(
                    query_embedding,
                    &emb,
                    active,
                    emb_space.as_deref(),
                )
            } else {
                crate::embeddings::Embedder::cosine_similarity_checked(query_embedding, &emb)
            };
            let cosine = match comparison {
                crate::embeddings::CosineComparison::Comparable(c) => f64::from(c),
                crate::embeddings::CosineComparison::DimensionMismatch { .. } => {
                    // v0.7.0 H7 — stored embedding came from a different
                    // embedder model; counted (not silently dropped) so the
                    // aggregated warn + telemetry can flag the model switch.
                    *dim_mismatch_count += 1;
                    continue;
                }
                crate::embeddings::CosineComparison::SpaceMismatch { .. } => {
                    *space_mismatch_count += 1;
                    continue;
                }
                crate::embeddings::CosineComparison::UnverifiedSpace => {
                    *unverified_space_count += 1;
                    continue;
                }
            };
            if cosine > crate::RECALL_COSINE_GATE {
                scored.insert(mem.id.clone(), (mem, 0.0, cosine));
                hnsw_candidates_count += 1;
            }
        }
    }
    Ok(hnsw_candidates_count)
}
