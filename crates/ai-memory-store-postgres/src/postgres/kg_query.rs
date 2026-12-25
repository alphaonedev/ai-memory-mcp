// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Maximum traversal depth supported by [`PostgresStore::kg_query`].
///
/// Mirrors `crate::db::KG_QUERY_MAX_SUPPORTED_DEPTH` (the SQLite path)
/// so the published depth budget is the same on every backend. Pinned
/// here rather than re-imported because `crate::db` is a SQLite-only
/// module that doesn't compile under the `sal-postgres` test surface
/// when sqlite features are disabled.
pub(super) const KG_QUERY_MAX_SUPPORTED_DEPTH: usize = 5;

/// Common pre-flight check shared by both `kg_query` branches. Pulled
/// out so the dispatcher's contract — "0 and >5 always error before we
/// touch the wire" — survives a future refactor that splits the
/// branches into separate modules.
pub(super) fn validate_depth(max_depth: usize) -> StoreResult<()> {
    if max_depth == 0 {
        return Err(StoreError::InvalidInput {
            detail: ai_memory_core::errors::msg::MAX_DEPTH_MIN.to_string(),
        });
    }
    if max_depth > KG_QUERY_MAX_SUPPORTED_DEPTH {
        return Err(StoreError::InvalidInput {
            detail: format!(
                "max_depth={max_depth} exceeds supported depth={KG_QUERY_MAX_SUPPORTED_DEPTH}"
            ),
        });
    }
    Ok(())
}

/// v1.0.0 batch-2 cross-backend parity — postgres mirror of the sqlite
/// `kg_query` default row cap (`crate::storage::KG_QUERY_DEFAULT_LIMIT`). The
/// sqlite SAL adapter always passes `limit = None`, so 200 is the row count
/// BOTH backends return for the same traversal.
pub(super) const KG_QUERY_DEFAULT_LIMIT_SAL: usize = 200;

/// v1.0.0 batch-2 cross-backend parity — postgres mirror of the sqlite
/// `kg_query` hard ceiling (`crate::storage::KG_QUERY_MAX_LIMIT`).
pub(super) const KG_QUERY_MAX_LIMIT_SAL: usize = 1000;

/// v1.0.0 batch-2 cross-backend parity — resolve the `kg_query` result-row cap.
///
/// The sqlite SSOT (`crate::storage::kg_query`) defaults an absent limit to
/// [`KG_QUERY_DEFAULT_LIMIT_SAL`] and clamps to
/// `[1, KG_QUERY_MAX_LIMIT_SAL]`; both postgres traversal branches carried NO
/// row cap at all, so a dense graph could materialize every simple path up to
/// depth 5 (combinatorial) into memory and onto the wire, AND returned a
/// different result set than sqlite for an identical call. DEGRADE (fewer
/// rows, deterministic order), never CORRUPT: both postgres branches order by
/// `(depth, target_id, relation, path)` in byte order before truncating, so
/// the capped page is a stable prefix of the full result. SQLite truncates
/// after its own temporal key plus the same tie-break (#3893), so the row
/// COUNT matches and the order is per backend.
pub(super) fn kg_query_row_cap(limit: Option<usize>) -> usize {
    limit
        .unwrap_or(KG_QUERY_DEFAULT_LIMIT_SAL)
        .clamp(1, KG_QUERY_MAX_LIMIT_SAL)
}

impl PostgresStore {
    /// Outbound knowledge-graph traversal — v0.7 Track J dispatcher.
    ///
    /// Routes on the [`KgBackend`] resolved at [`Self::connect`] time
    /// (J1 substrate). When AGE is installed the traversal runs as a
    /// Cypher `MATCH ... -[r*1..N]-> ...` query (untyped so it walks all
    /// [`crate::models::MemoryLinkRelation`] variants, #2792) through the
    /// `memory_graph` projection; otherwise we fall back to a recursive
    /// CTE over the `memory_links` table that mirrors the SQLite shape.
    ///
    /// Both branches return rows in the same [`KgQueryRow`] shape so
    /// the upper-layer `memory_kg_query` handler can stay backend-blind.
    ///
    /// `max_depth` is clamped at [`KG_QUERY_MAX_SUPPORTED_DEPTH`] to
    /// match the SQLite implementation's published budget; passing a
    /// larger value yields an explicit error rather than a silent
    /// truncation, so callers learn they hit the ceiling.
    ///
    /// # Errors
    ///
    /// Returns `StoreError::InvalidInput` when `max_depth` is zero or
    /// exceeds the supported ceiling, and `StoreError::BackendUnavailable`
    /// when the underlying SQL or Cypher query fails.
    pub async fn kg_query(
        &self,
        source_id: &str,
        max_depth: usize,
    ) -> StoreResult<Vec<KgQueryRow>> {
        // v0.7.0 Wave-3 Continuation 5 — see `kg_query_with_history`
        // for the AGE-vs-CTE rationale. This entry point hides the
        // `include_invalidated` knob (defaults to false / "current
        // view") for callers that don't care about the historical
        // posture; S82 + parity tests use this wider-scoped variant.
        self.kg_query_with_history(source_id, max_depth, false)
            .await
    }

    /// #3424 — fill the five DISPLAY fields on a traversal result set, in ONE
    /// place, for BOTH postgres traversal paths.
    ///
    /// `POST /api/v1/kg/query` documents a nine-field row shape. The sqlite
    /// lane projected all nine from `models::KgQueryNode`; the postgres lane
    /// projected four, because [`KgQueryRow`] carried only four and the data
    /// never reached the handler. Rather than teach the AGE Cypher projection
    /// and the relational CTE each to carry the extra columns — two
    /// hand-maintained projections is exactly what let the wire shapes drift in
    /// the first place — both paths return the traversal skeleton and this one
    /// step hydrates it. Whatever the traversal, the wire shape is identical by
    /// construction.
    ///
    /// Two bounded lookups over the capped rows: target ids via `ANY`, and
    /// exact `(source_id, target_id, relation)` edge keys via `UNNEST`:
    ///
    /// * `memories` → `title` / `target_namespace` for each target;
    /// * `memory_links` → `valid_from` / `valid_until` / `observed_by` for the
    ///   LAST hop of each row's path (`…->src->target`), which is the edge whose
    ///   attribution the wire shape describes.
    ///
    /// A target whose row or edge cannot be resolved keeps the empty/`None`
    /// default rather than inventing a value — degrade, never fabricate.
    ///
    /// # Errors
    ///
    /// Propagates the lookup failure; a traversal that cannot be hydrated is
    /// reported rather than returned with silently missing fields.
    pub(super) async fn hydrate_kg_query_rows(&self, rows: &mut [KgQueryRow]) -> StoreResult<()> {
        self.hydrate_kg_query_rows_with_targets(rows, None).await
    }

    pub(super) async fn hydrate_kg_query_rows_with_targets(
        &self,
        rows: &mut [KgQueryRow],
        prefetched_targets: Option<&std::collections::HashMap<String, (String, String)>>,
    ) -> StoreResult<()> {
        if rows.is_empty() {
            return Ok(());
        }
        // -- targets: title + namespace (#10732: reuse pre-fetched map when
        //    the AGE lifecycle filter already loaded `(id, title, namespace)`) --
        let owned_targets: Option<std::collections::HashMap<String, (String, String)>> =
            if prefetched_targets.is_some() {
                None
            } else {
                let target_ids: Vec<String> = {
                    let mut v: Vec<String> = rows.iter().map(|r| r.target_id.clone()).collect();
                    v.sort_unstable();
                    v.dedup();
                    v
                };
                let target_rows: Vec<(String, String, String)> =
                    sqlx::query_as("SELECT id, title, namespace FROM memories WHERE id = ANY($1)")
                        .bind(&target_ids)
                        .fetch_all(&self.pool)
                        .await
                        .map_err(|e| to_store_err("hydrate kg_query targets (#3424)", e))?;
                Some(
                    target_rows
                        .into_iter()
                        .map(|(id, title, ns)| (id, (title, ns)))
                        .collect(),
                )
            };
        let targets = prefetched_targets
            .or(owned_targets.as_ref())
            .expect("targets map initialized");

        // -- last hop: the edge whose attribution the row describes ---------
        // `path` is the `a->b->c` chain the traversal built, so the last edge
        // is (second-to-last, last). A depth-1 row's chain is `src->target`.
        let last_hops: Vec<(String, String, String)> = rows
            .iter()
            .filter_map(|r| {
                let mut it = r.path.rsplit("->");
                let target = it.next()?;
                let source = it.next()?;
                Some((source.to_string(), target.to_string(), r.relation.clone()))
            })
            .collect();
        let hop_sources: Vec<String> = last_hops.iter().map(|(s, _, _)| s.clone()).collect();
        let hop_targets: Vec<String> = last_hops.iter().map(|(_, t, _)| t.clone()).collect();
        let hop_relations: Vec<String> = last_hops.iter().map(|(_, _, r)| r.clone()).collect();
        // `memory_links.valid_from` / `valid_until` are TIMESTAMPTZ, not TEXT:
        // decode them as `DateTime<Utc>` and render with `to_rfc3339()`, the
        // same projection `kg_timeline_cte` uses. Decoding straight into
        // `Option<String>` fails the WHOLE query, which is how the first cut of
        // this helper broke `age_cte_equivalence` — a reminder that a hydration
        // step must not be able to take the traversal down with it.
        let edge_recs = sqlx::query(
            "SELECT l.source_id, l.target_id, l.relation, l.valid_from, l.valid_until, l.observed_by \
             FROM memory_links l \
             JOIN UNNEST($1::text[], $2::text[], $3::text[]) AS h(source_id, target_id, relation) \
             USING (source_id, target_id, relation)",
        )
        .bind(&hop_sources)
        .bind(&hop_targets)
        .bind(&hop_relations)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("hydrate kg_query edges (#3424)", e))?;
        let mut edges: std::collections::HashMap<
            (String, String, String),
            (Option<String>, Option<String>, Option<String>),
        > = std::collections::HashMap::new();
        for r in &edge_recs {
            let src: String = r
                .try_get("source_id")
                .map_err(|e| to_store_err("read edge source_id (#3424)", e))?;
            let tgt: String = r
                .try_get("target_id")
                .map_err(|e| to_store_err("read edge target_id (#3424)", e))?;
            let relation: String = r
                .try_get("relation")
                .map_err(|e| to_store_err("read edge relation (#3424)", e))?;
            let vf: Option<DateTime<Utc>> = r
                .try_get(field_names::VALID_FROM)
                .map_err(|e| to_store_err("read edge valid_from (#3424)", e))?;
            let vu: Option<DateTime<Utc>> = r
                .try_get(field_names::VALID_UNTIL)
                .map_err(|e| to_store_err("read edge valid_until (#3424)", e))?;
            let ob: Option<String> = r
                .try_get(field_names::OBSERVED_BY)
                .map_err(|e| to_store_err("read edge observed_by (#3424)", e))?;
            edges.insert(
                (src, tgt, relation),
                (
                    vf.map(|t| t.to_rfc3339()),
                    vu.map(ai_memory_core::models::sal_pure::render_valid_until_stamp),
                    ob,
                ),
            );
        }

        for row in rows.iter_mut() {
            if let Some((title, ns)) = targets.get(&row.target_id) {
                row.title.clone_from(title);
                row.target_namespace.clone_from(ns);
            }
            let mut it = row.path.rsplit("->");
            if let (Some(target), Some(source)) = (it.next(), it.next())
                && let Some((vf, vu, ob)) =
                    edges.get(&(source.to_string(), target.to_string(), row.relation.clone()))
            {
                row.valid_from.clone_from(vf);
                row.valid_until.clone_from(vu);
                row.observed_by.clone_from(ob);
            }
        }
        Ok(())
    }

    /// Outbound traversal with explicit historical-view toggle.
    /// `include_invalidated=true` lifts the
    /// `valid_until IS NULL OR valid_until > NOW()` filter so callers
    /// can read the full historical edge graph (S45's `as_of=past`
    /// semantics through `memory_kg_query`).
    pub async fn kg_query_with_history(
        &self,
        source_id: &str,
        max_depth: usize,
        include_invalidated: bool,
    ) -> StoreResult<Vec<KgQueryRow>> {
        // v0.7.0 S6-M3 — AGE Cypher dispatcher. Routes on the
        // `kg_backend` resolved at `connect()` time (J1 substrate
        // probe). The AGE path delivers the ~30% speed-up advertised
        // in ROADMAP §7.4.4; the CTE path is the universal fallback
        // for vanilla Postgres deployments. Dual-path test discipline
        // (#648) requires identical KgQueryRow outputs from both
        // branches — `tests/postgres_kg_age_cte_parity.rs` pins that
        // contract.
        //
        // `include_invalidated=true` lifts the historical filter; the
        // Cypher branch doesn't expose that switch yet (#681) so we
        // fall back to the CTE for historical queries even when AGE
        // is available. AGE's coverage is the "current view" hot
        // path — historical traversal is a smaller niche and lives on
        // the CTE.
        // v0.7.0 fold-A2A1.3 (#700) — runtime AGE→CTE graceful
        // fallback. Boot-time `detect_kg_backend` is already graceful
        // for the missing-extension case, but a `LOAD 'age'` /
        // `cypher()` call can still fail at request time (DROP
        // EXTENSION between boot and now, projection missing, role
        // permissions on `ag_catalog`, transient pool error). Rather
        // than propagate `BackendUnavailable` to the four KG MCP
        // handlers — which historically materialised as a hard 503 on
        // `kg_query` / `kg_timeline` / `kg_invalidate` /
        // `find_paths` — we catch the AGE-side failure, log a
        // structured warning, and re-issue via the relational CTE so
        // operators see a degraded but functional KG surface. Each
        // request retries AGE first; we don't latch the backend
        // permanently in case the operator restores AGE behind us.
        match self.kg_backend {
            KgBackend::Age if !include_invalidated => {
                match self.kg_query_cypher(source_id, max_depth).await {
                    Ok(rows) => Ok(rows),
                    Err(err) if is_age_runtime_failure(&err) => {
                        warn_age_fallback("kg_query", source_id, &err);
                        self.kg_query_cte_filtered(source_id, max_depth, include_invalidated)
                            .await
                    }
                    Err(err) => Err(err),
                }
            }
            _ => {
                self.kg_query_cte_filtered(source_id, max_depth, include_invalidated)
                    .await
            }
        }
    }

    /// Cypher (Apache AGE) implementation of `kg_query`.
    ///
    /// Wraps a `MATCH (a)-[r*1..N]->(b)` traversal in the
    /// `cypher('memory_graph', ...)` set-returning function. The pattern is
    /// UNTYPED (#2792) so it walks every [`crate::models::MemoryLinkRelation`]
    /// edge the SQLite CTE would (AGE's parser rejects a type ALTERNATION);
    /// the per-edge membership guard `age_edge_is_memory_link_relation` keeps
    /// the result set CHECK-constraint-equivalent to `memory_links`. Parameter
    /// passing uses AGE's `$vars` syntax through a JSON-encoded second
    /// argument so the start id is bound — never interpolated — to
    /// keep the surface free of injection hazards.
    ///
    /// The graph projection (`memory_graph`) and the per-relation
    /// edge labels are conventions established by the J1 schema-prep
    /// scripts. When the projection is absent the underlying call
    /// surfaces as `BackendUnavailable` so the test harness can
    /// distinguish "AGE present, graph missing" from a real bug.
    ///
    /// # Errors
    ///
    /// Returns `StoreError::InvalidInput` for an out-of-range
    /// `max_depth`, and `StoreError::BackendUnavailable` for any sqlx
    /// or AGE error.
    pub async fn kg_query_cypher(
        &self,
        source_id: &str,
        max_depth: usize,
    ) -> StoreResult<Vec<KgQueryRow>> {
        validate_depth(max_depth)?;

        let cypher = build_kg_query_current_view_cypher(max_depth);
        let now_stamp = Utc::now().to_rfc3339();
        let params = age_params_jsonb(&[("start_id", source_id)]);
        let age_row_limit =
            i64::try_from(ai_memory_core::models::vocab::FIND_PATHS_MAX_PREFIXES.saturating_add(1))
                .unwrap_or(i64::MAX);
        let sql = format!(
            "SELECT target_id, path_nodes, path_edges \
             FROM cypher('{}', $$ {cypher} $$, $1) AS \
             (target_id agtype, path_nodes agtype, path_edges agtype) \
             LIMIT $2",
            self.age_graph_name
        );

        // #10732 — `after_connect` already ran tolerated `LOAD 'age'` and
        // appended `ag_catalog` at the end of `search_path`, so steady-state
        // read-only traversals execute directly on `&self.pool` with NO
        // transaction and NO savepoint. Keep `.persistent(false)` (#1482) so
        // dynamic-depth Cypher queries never pollute the per-connection named
        // prepared-statement cache.
        let rows = if self.age_session_ready {
            sqlx::query(&sql)
                .bind(Agtype(params))
                .bind(age_row_limit)
                .persistent(false)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| to_store_err("cypher kg_query", e))?
        } else {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err(CTX_BEGIN_AGE_TX, e))?;
            load_age_tolerated(&mut tx).await?;
            sqlx::query(SQL_SET_AGE_SEARCH_PATH)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err(CTX_SET_SEARCH_PATH, e))?;
            let rows = sqlx::query(&sql)
                .bind(Agtype(params))
                .bind(age_row_limit)
                .persistent(false)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| to_store_err("cypher kg_query", e))?;
            tx.commit()
                .await
                .map_err(|e| to_store_err(CTX_COMMIT_AGE_TX, e))?;
            rows
        };
        if rows.len() > ai_memory_core::models::vocab::FIND_PATHS_MAX_PREFIXES {
            return Err(StoreError::TraversalBudgetExceeded {
                detail: ai_memory_core::models::sal_pure::find_paths_budget_exceeded_message(),
            });
        }

        // #2511 — decode, then apply Rust-side the three traversal
        // semantics AGE's parser cannot express, so the AGE branch stays
        // row-for-row equivalent to `kg_query_cte_filtered` (the #648
        // parity contract) now that it ACTUALLY executes:
        //
        //   1. the #1689 per-edge temporal-validity guard
        //      (`age_path_edges_all_current`);
        //   2. node-uniqueness / cycle rejection — the CTE's
        //      `NOT (ml.target_id = ANY(t.nodes))` arm. Cypher's
        //      variable-length pattern only guarantees RELATIONSHIP
        //      isomorphism, so `a->b->a` would otherwise surface as a
        //      depth-2 hit on AGE and not on the CTE;
        //   3. `relation` (`age_last_edge_relation`, the `last(r).relation`
        //      twin), `depth` (the relationship count, since `length(r)`
        //      is rejected over a list), and the path string rebuilt from
        //      `nodes(p)` because `reduce` is unparseable on AGE — the
        //      same `->` join, so byte-identical to the CTE's
        //      `array_to_string(nodes, '->')`.
        //
        // The #1948 lifecycle allow-list is applied after this, in one
        // round-trip against `memories` (the relational source of truth).
        let mut decoded: Vec<KgQueryRow> = Vec::with_capacity(rows.len());
        for r in &rows {
            // AGE returns `agtype`; every cell goes through
            // `age_cell_text` (the [`Agtype`] wrapper) and scalars are
            // then trimmed of AGE's quoting (`"id"` -> `id`). See
            // `age_cell_text` for why `try_get::<String, _>` is wrong.
            let target_id = age_cell_text_required(r, "target_id", READ_TARGET_ID)?;

            let edges_raw = age_cell_text_required(r, AGE_COL_PATH_EDGES, READ_PATH_EDGES)?;
            let edges = age_decode_entity_list(AGE_COL_PATH_EDGES, &edges_raw)?;
            // #2792 — the untyped `-[r*1..N]->` pattern
            // (`build_kg_query_current_view_cypher`) matches EVERY edge type in
            // `memory_graph`; keep the AGE branch row-for-row equivalent to the
            // SQLite CTE's CHECK-constrained `memory_links` relation set by
            // dropping any path that hops through a non-`MemoryLinkRelation`
            // edge (fail-closed — a stray projection edge must never surface a
            // target the CTE could never return).
            if !edges.iter().all(age_edge_is_memory_link_relation) {
                continue;
            }
            if !age_path_edges_all_current(&edges, &now_stamp) {
                continue;
            }
            if edges.is_empty() {
                // A `*1..N` pattern cannot match a zero-length path; an
                // empty edge list means the payload contract changed.
                return Err(StoreError::IntegrityFailed {
                    detail: "AGE kg_query path carried no relationships".to_string(),
                });
            }

            let nodes_raw = age_cell_text_required(r, AGE_COL_PATH_NODES, "read path_nodes")?;
            let node_ids = age_vertex_ids(&age_decode_entity_list(AGE_COL_PATH_NODES, &nodes_raw)?);
            if node_ids.is_empty() {
                return Err(StoreError::IntegrityFailed {
                    detail: "AGE kg_query path has no extractable node ids".to_string(),
                });
            }
            let unique: std::collections::BTreeSet<&String> = node_ids.iter().collect();
            if unique.len() != node_ids.len() {
                // Cycle: the CTE's node-uniqueness arm rejects this path.
                continue;
            }

            decoded.push(KgQueryRow {
                target_id: strip_agtype_quotes(&target_id).to_string(),
                relation: age_last_edge_relation(&edges),
                depth: edges.len(),
                path: node_ids.join("->"),
                // #3424 — left empty here and filled by the ONE shared
                // hydration step below, so the AGE and
                // CTE paths cannot project different wire shapes.
                title: String::new(),
                target_namespace: String::new(),
                valid_from: None,
                valid_until: None,
                observed_by: None,
            });
        }

        // v1.0.0 R19/A3 (#1948) — fail-CLOSED lifecycle allow-list, and
        // the require-target-exists convergence with SQLite. The CTE
        // branch enforces both via its `EXISTS (SELECT 1 FROM memories …
        // lifecycle_visible_clause)` tail; the AGE projection carries no
        // lifecycle state, so the AGE branch has to re-derive it from the
        // relational source of truth. Pre-#2511 this divergence was
        // unobservable (the AGE branch never returned a row); making the
        // branch actually execute WITHOUT this filter would have widened
        // KG visibility to tombstoned/erased targets on every AGE
        // deployment.
        if decoded.is_empty() {
            return Ok(decoded);
        }
        // #10830 (`STD2-P0-2`) — apply the IDENTICAL shortest-hop `visited` +
        // per-depth `(target_id, relation)` canonical-path deduplication as
        // `kg_query_cte_filtered` so `kg_query_cypher` and `kg_query_cte` stay
        // row-for-row equivalent (including diamonds, parallel edges, and
        // hidden intermediate pass-through).
        decoded = deduplicate_kg_rows_shortest_hop_bfs(source_id, max_depth, decoded)?;
        if decoded.is_empty() {
            return Ok(decoded);
        }
        let candidate_ids: Vec<String> = decoded
            .iter()
            .map(|r| r.target_id.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        // #10732 — fuse the #1948 lifecycle filter and the #3424 target
        // `(title, namespace)` hydration into ONE `memories` query.
        let visible_sql = format!(
            "SELECT id, title, namespace FROM memories WHERE id = ANY($1) {}",
            ai_memory_core::models::lifecycle_visible_clause("memories")
        );
        let visible_rows: Vec<(String, String, String)> = sqlx::query_as(&visible_sql)
            .bind(&candidate_ids)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("kg_query AGE lifecycle filter", e))?;
        let visible_targets: std::collections::HashMap<String, (String, String)> = visible_rows
            .into_iter()
            .map(|(id, title, ns)| (id, (title, ns)))
            .collect();
        decoded.retain(|r| visible_targets.contains_key(&r.target_id));
        decoded.sort_by(|a, b| {
            a.depth
                .cmp(&b.depth)
                .then_with(|| a.target_id.cmp(&b.target_id))
                .then_with(|| a.relation.cmp(&b.relation))
                .then_with(|| a.path.cmp(&b.path))
        });
        decoded.truncate(kg_query_row_cap(None));
        self.hydrate_kg_query_rows_with_targets(&mut decoded, Some(&visible_targets))
            .await?;
        Ok(decoded)
    }

    /// Recursive-CTE fallback for `kg_query` on Postgres.
    ///
    /// Mirrors the traversal semantics of the SQLite recursive-CTE in
    /// `db::kg_query` so deployments running vanilla Postgres (no AGE
    /// extension) reach the same rows; the ORDER of the page is per backend
    /// (here `depth, target_id, relation, path` in byte order; SQLite orders
    /// by its temporal key first, #3893). Returns the shared [`KgQueryRow`] shape —
    /// the dispatcher in [`Self::kg_query`] doesn't have to care which
    /// branch ran.
    ///
    /// # Errors
    ///
    /// `StoreError::InvalidInput` for an out-of-range `max_depth`;
    /// `StoreError::BackendUnavailable` for any sqlx error.
    pub async fn kg_query_cte(
        &self,
        source_id: &str,
        max_depth: usize,
    ) -> StoreResult<Vec<KgQueryRow>> {
        // Default current-view posture mirrors `db::kg_query` —
        // invalidated edges hidden. Callers that need the historical
        // view go through `kg_query_with_history` /
        // `kg_query_cte_filtered`.
        self.kg_query_cte_filtered(source_id, max_depth, false)
            .await
    }

    /// Recursive-CTE traversal with explicit historical-view toggle.
    /// `include_invalidated=true` lifts the
    /// `valid_until IS NULL OR valid_until > NOW()` filter on both
    /// the CTE seed AND step rows.
    pub async fn kg_query_cte_filtered(
        &self,
        source_id: &str,
        max_depth: usize,
        include_invalidated: bool,
    ) -> StoreResult<Vec<KgQueryRow>> {
        validate_depth(max_depth)?;

        let snapshot_now = chrono::Utc::now();
        let valid_filter = if include_invalidated {
            "TRUE"
        } else {
            "(ml.valid_until IS NULL OR ml.valid_until > $2)"
        };
        // #10830 (STD2-P0-2) — bounded O(V + E) level-by-level BFS replacing
        // the exponential `UNION ALL` recursive CTE (exact parity with SQLite
        // `db::kg_query`). Caps discovered nodes at `LINEAGE_MAX_NODES` and
        // emitted rows at `FIND_PATHS_MAX_PREFIXES` (failing closed with
        // `StoreError::TraversalBudgetExceeded`), with an explicit SQL `LIMIT`
        // so a dense 1-hop star never materializes unboundedly.
        let step_limit_param = if include_invalidated { "$2" } else { "$3" };
        let step_limit =
            i64::try_from(ai_memory_core::models::vocab::FIND_PATHS_MAX_PREFIXES.saturating_add(1))
                .unwrap_or(i64::MAX);
        let sql = format!(
            "SELECT ml.source_id, ml.target_id, ml.relation, \
                    EXISTS (SELECT 1 FROM memories m WHERE m.id = ml.target_id {lifecycle_vis}) AS target_visible \
             FROM memory_links ml \
             WHERE ml.source_id = ANY($1::text[]) \
               AND {valid_filter} \
             ORDER BY ml.target_id COLLATE \"C\" ASC, ml.relation COLLATE \"C\" ASC \
             LIMIT {step_limit_param}",
            lifecycle_vis = ai_memory_core::models::lifecycle_visible_clause("m"),
        );

        let row_cap = kg_query_row_cap(None);
        let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
        visited.insert(source_id.to_string());
        let mut frontier: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        frontier.insert(source_id.to_string(), source_id.to_string());
        let mut rows: Vec<KgQueryRow> = Vec::new();

        for depth in 1..=max_depth {
            if frontier.is_empty() {
                break;
            }
            let frontier_ids: Vec<String> = frontier.keys().cloned().collect();
            let raw_rows = if include_invalidated {
                sqlx::query(&sql)
                    .bind(&frontier_ids)
                    .bind(step_limit)
                    .fetch_all(&self.pool)
                    .await
                    .map_err(|e| to_store_err("bfs kg_query", e))?
            } else {
                sqlx::query(&sql)
                    .bind(&frontier_ids)
                    .bind(snapshot_now)
                    .bind(step_limit)
                    .fetch_all(&self.pool)
                    .await
                    .map_err(|e| to_store_err("bfs kg_query", e))?
            };
            if raw_rows.len() > ai_memory_core::models::vocab::FIND_PATHS_MAX_PREFIXES {
                return Err(StoreError::TraversalBudgetExceeded {
                    detail: ai_memory_core::models::sal_pure::find_paths_budget_exceeded_message(),
                });
            }

            let mut next_frontier: std::collections::BTreeMap<String, String> =
                std::collections::BTreeMap::new();
            let mut level_rows: std::collections::HashMap<(String, String), KgQueryRow> =
                std::collections::HashMap::new();

            for r in &raw_rows {
                let edge_src: String = r
                    .try_get::<String, _>("source_id")
                    .map_err(|e| to_store_err("read source_id", e))?;
                let target_id: String = r
                    .try_get::<String, _>("target_id")
                    .map_err(|e| to_store_err(READ_TARGET_ID, e))?;
                let relation: String = r
                    .try_get::<String, _>("relation")
                    .map_err(|e| to_store_err(READ_RELATION, e))?;
                let target_visible: bool = r
                    .try_get::<bool, _>("target_visible")
                    .map_err(|e| to_store_err("read target_visible", e))?;

                if depth > 1 && visited.contains(&target_id) {
                    continue;
                }
                let Some(parent_path) = frontier.get(&edge_src) else {
                    continue;
                };
                let candidate_path = format!("{parent_path}->{target_id}");

                let is_new_next = if visited.contains(&target_id) {
                    false
                } else {
                    match next_frontier.get_mut(&target_id) {
                        Some(existing_path) => {
                            if candidate_path < *existing_path {
                                *existing_path = candidate_path.clone();
                            }
                            false
                        }
                        None => {
                            next_frontier.insert(target_id.clone(), candidate_path.clone());
                            true
                        }
                    }
                };
                if is_new_next
                    && visited
                        .len()
                        .saturating_add(next_frontier.len())
                        .saturating_sub(1)
                        > ai_memory_core::models::vocab::LINEAGE_MAX_NODES
                {
                    return Err(StoreError::TraversalBudgetExceeded {
                        detail:
                            ai_memory_core::models::sal_pure::find_paths_budget_exceeded_message(),
                    });
                }

                if target_visible {
                    let key = (target_id.clone(), relation.clone());
                    let entry = KgQueryRow {
                        target_id,
                        relation,
                        depth,
                        path: candidate_path,
                        title: String::new(),
                        target_namespace: String::new(),
                        valid_from: None,
                        valid_until: None,
                        observed_by: None,
                    };
                    match level_rows.get_mut(&key) {
                        Some(existing) => {
                            if entry.path < existing.path {
                                *existing = entry;
                            }
                        }
                        None => {
                            if rows.len().saturating_add(level_rows.len())
                                >= ai_memory_core::models::vocab::FIND_PATHS_MAX_PREFIXES
                            {
                                return Err(StoreError::TraversalBudgetExceeded {
                                    detail: ai_memory_core::models::sal_pure::find_paths_budget_exceeded_message(),
                                });
                            }
                            level_rows.insert(key, entry);
                        }
                    }
                }
            }

            for id in next_frontier.keys() {
                visited.insert(id.clone());
            }
            rows.extend(level_rows.into_values());
            frontier = next_frontier;
        }

        rows.sort_by(|a, b| {
            a.depth
                .cmp(&b.depth)
                .then_with(|| a.target_id.cmp(&b.target_id))
                .then_with(|| a.relation.cmp(&b.relation))
                .then_with(|| a.path.cmp(&b.path))
        });
        rows.truncate(row_cap);
        // #3424 — hydrate inside the traversal, so a DIRECT `kg_query_cte`
        // caller gets the same fully-populated row the public dispatcher
        // returns. `age_cte_equivalence` compares exactly those two, and the
        // invariant it pins is worth keeping: no partially-populated
        // `KgQueryRow` leaves this adapter.
        self.hydrate_kg_query_rows(&mut rows).await?;
        Ok(rows)
    }
}

/// `#10830` (`STD2-P0-2`) — apply the identical shortest-hop `visited` +
/// per-depth `(target_id, relation)` canonical-path deduplication used by
/// `kg_query_cte_filtered` onto decoded AGE paths so `kg_query_cypher` and
/// `kg_query_cte` return row-for-row identical results.
fn deduplicate_kg_rows_shortest_hop_bfs(
    source_id: &str,
    max_depth: usize,
    decoded: Vec<KgQueryRow>,
) -> StoreResult<Vec<KgQueryRow>> {
    let mut by_depth: Vec<Vec<KgQueryRow>> = vec![Vec::new(); max_depth.saturating_add(1)];
    for row in decoded {
        if row.depth >= 1 && row.depth <= max_depth {
            by_depth[row.depth].push(row);
        }
    }

    let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
    visited.insert(source_id.to_string());
    let mut frontier: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    frontier.insert(source_id.to_string(), source_id.to_string());
    let mut out: Vec<KgQueryRow> = Vec::new();

    for level in by_depth.into_iter().skip(1) {
        if frontier.is_empty() {
            break;
        }
        let mut next_frontier: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        let mut level_rows: std::collections::HashMap<(String, String), KgQueryRow> =
            std::collections::HashMap::new();

        for row in level {
            if row.depth > 1 && visited.contains(&row.target_id) {
                continue;
            }
            let Some((parent_prefix, _last)) = row.path.rsplit_once("->") else {
                continue;
            };
            let parent_id = parent_prefix
                .rsplit_once("->")
                .map_or(parent_prefix, |(_, id)| id);
            let Some(canonical_parent_path) = frontier.get(parent_id) else {
                continue;
            };
            if parent_prefix != canonical_parent_path {
                continue;
            }

            let is_new_next = if visited.contains(&row.target_id) {
                false
            } else {
                match next_frontier.get_mut(&row.target_id) {
                    Some(existing_path) => {
                        if row.path < *existing_path {
                            *existing_path = row.path.clone();
                        }
                        false
                    }
                    None => {
                        next_frontier.insert(row.target_id.clone(), row.path.clone());
                        true
                    }
                }
            };
            if is_new_next
                && visited
                    .len()
                    .saturating_add(next_frontier.len())
                    .saturating_sub(1)
                    > ai_memory_core::models::vocab::LINEAGE_MAX_NODES
            {
                return Err(StoreError::TraversalBudgetExceeded {
                    detail: ai_memory_core::models::sal_pure::find_paths_budget_exceeded_message(),
                });
            }

            let key = (row.target_id.clone(), row.relation.clone());
            match level_rows.get_mut(&key) {
                Some(existing) => {
                    if row.path < existing.path {
                        *existing = row;
                    }
                }
                None => {
                    if out.len().saturating_add(level_rows.len())
                        >= ai_memory_core::models::vocab::FIND_PATHS_MAX_PREFIXES
                    {
                        return Err(StoreError::TraversalBudgetExceeded {
                            detail:
                                ai_memory_core::models::sal_pure::find_paths_budget_exceeded_message(
                                ),
                        });
                    }
                    level_rows.insert(key, row);
                }
            }
        }

        for id in next_frontier.keys() {
            visited.insert(id.clone());
        }
        out.extend(level_rows.into_values());
        frontier = next_frontier;
    }

    Ok(out)
}
