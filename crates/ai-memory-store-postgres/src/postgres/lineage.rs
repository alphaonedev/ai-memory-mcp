// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.9.0 G13-mem (#1859) — the postgres lineage walk: the recursive-CTE
//! builder, the Apache AGE Cypher walk with its relational cid fill, the
//! backend dispatcher, and the #3041 cycle check that guards a lineage edge
//! write — plus the two helpers only they use.
//!
//! Moved here VERBATIM from `src/store/postgres.rs` at v1.0.0 #3614 (rule l:
//! moved code is not added code). The #3614 change — a #1948 QUARANTINED
//! node never renders on either walk, through the ONE
//! [`crate::models::quarantine_hidden_clause`] both backends share — would
//! otherwise have crossed the `qual_10_module_size_ceiling` that file sat
//! one line under, and a ceiling bump to fit 21 lines ships a defect as a
//! ceiling (rule f). The wiring mirrors `postgres/parity_3064.rs`: an
//! `impl PostgresStore` block whose methods the trait arms in `postgres.rs`
//! forward to.

use super::{
    AGE_COL_PATH_EDGES, Agtype, CTX_BEGIN_AGE_TX, CTX_COMMIT_AGE_TX, CTX_SET_SEARCH_PATH,
    KgBackend, PostgresStore, READ_PATH_EDGES, READ_RELATION, READ_RELATION_COL,
    SQL_SET_AGE_SEARCH_PATH, StoreError, StoreResult, age_cell_text_required,
    age_decode_entity_list, age_last_edge_relation, age_params_jsonb, is_age_runtime_failure,
    load_age_tolerated, strip_agtype_quotes, to_store_err, warn_age_fallback,
};

impl PostgresStore {
    /// v0.9.0 G13-mem (#1859) — recursive-CTE lineage walk over the
    /// provenance subset P = {`derived_from`, `reflects_on`,
    /// `derives_from`} (postgres twin of `db::lineage_ancestors` /
    /// `db::lineage_descendants`). `ancestors=true` walks source ->
    /// target (older provenance); `false` walks target -> source (newer
    /// derivatives). Resolves each node's cid from the edge's stored
    /// `*_cid` mirror with a LEFT JOIN fallback to `memories.cid`;
    /// deliberately does NOT filter a Tombstoned node — a Tombstoned
    /// ancestor is the whole point of a conserved lineage — while a #1948
    /// QUARANTINED node is never rendered (#3614, the one
    /// [`crate::models::quarantine_hidden_clause`] both backends share;
    /// the walk still passes through it).
    ///
    /// # Errors
    ///
    /// `StoreError::InvalidInput` for `max_depth` outside
    /// `[1, LINEAGE_MAX_DEPTH]`; `BackendUnavailable` for sqlx errors.
    pub async fn lineage_cte(
        &self,
        root_id: &str,
        max_depth: usize,
        ancestors: bool,
    ) -> StoreResult<Vec<ai_memory_core::models::LineageNode>> {
        validate_lineage_depth(max_depth)?;
        let p_in_list = lineage_relation_in_list();
        let (anchor_col, node_col, edge_cid_col) = if ancestors {
            ("source_id", "target_id", "target_cid")
        } else {
            ("target_id", "source_id", "source_cid")
        };

        // #10830 (STD2-P0-2) — bounded O(V + E) level-by-level BFS replacing
        // the exponential `UNION ALL` recursive CTE (exact parity with SQLite
        // `lineage_traverse`). Caps total discovered nodes at
        // `LINEAGE_MAX_NODES` (failing closed with `TraversalBudgetExceeded`)
        // and preserves `#3614` quarantined-node pass-through.
        let quarantined_slug = ai_memory_core::models::LifecycleState::Quarantined.as_str();
        let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
        visited.insert(root_id.to_string());
        let mut frontier: Vec<String> = vec![root_id.to_string()];
        let mut nodes: Vec<ai_memory_core::models::LineageNode> = Vec::new();
        let step_limit =
            i64::try_from(ai_memory_core::models::vocab::LINEAGE_MAX_NODES.saturating_add(2))
                .unwrap_or(i64::MAX);
        let sql = format!(
            "SELECT ml.{node_col} AS node_id, \
                    COALESCE(ml.{edge_cid_col}, m.cid) AS cid, \
                    ml.relation AS relation, \
                    COALESCE(m.lifecycle_state, '') AS lifecycle_state \
             FROM memory_links ml \
             LEFT JOIN memories m ON m.id = ml.{node_col} \
             WHERE ml.{anchor_col} = ANY($1::text[]) AND ml.relation IN ({p_in_list}) \
             ORDER BY ml.{node_col} COLLATE \"C\" ASC, ml.relation COLLATE \"C\" ASC \
             LIMIT $2"
        );

        for depth in 1..=max_depth {
            if frontier.is_empty() {
                break;
            }
            let rows = sqlx::query(&sql)
                .bind(&frontier)
                .bind(step_limit)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| to_store_err("bfs lineage", e))?;
            if rows.len() > ai_memory_core::models::vocab::LINEAGE_MAX_NODES.saturating_add(1) {
                return Err(StoreError::TraversalBudgetExceeded {
                    detail: ai_memory_core::models::sal_pure::find_paths_budget_exceeded_message(),
                });
            }
            let mut next_frontier: Vec<String> = Vec::new();
            for r in &rows {
                use sqlx::Row;
                let node_id: String = r
                    .try_get::<String, _>("node_id")
                    .map_err(|e| to_store_err("read node_id", e))?;
                if !visited.insert(node_id.clone()) {
                    continue;
                }
                if visited.len().saturating_sub(1)
                    > ai_memory_core::models::vocab::LINEAGE_MAX_NODES
                {
                    return Err(StoreError::TraversalBudgetExceeded {
                        detail:
                            ai_memory_core::models::sal_pure::find_paths_budget_exceeded_message(),
                    });
                }
                let cid: Option<String> = r
                    .try_get::<Option<String>, _>("cid")
                    .map_err(|e| to_store_err("read cid", e))?;
                let relation: String = r
                    .try_get::<String, _>(READ_RELATION_COL)
                    .map_err(|e| to_store_err(READ_RELATION, e))?;
                let lifecycle_state: String = r
                    .try_get::<String, _>(ai_memory_core::models::field_names::LIFECYCLE_STATE)
                    .map_err(|e| to_store_err("read lifecycle_state", e))?;
                next_frontier.push(node_id.clone());
                if lifecycle_state != quarantined_slug {
                    nodes.push(ai_memory_core::models::LineageNode {
                        id: node_id,
                        cid,
                        relation,
                        depth,
                    });
                }
            }
            frontier = next_frontier;
        }

        nodes.sort_by(|a, b| a.depth.cmp(&b.depth).then_with(|| a.id.cmp(&b.id)));
        Ok(nodes)
    }

    /// #3041 pg-twin — would adding the lineage edge `source_id` ->
    /// `target_id` (child -> parent) close a cycle in the provenance graph
    /// P = {`derived_from`, `reflects_on`, `derives_from`}? Returns `true`
    /// (REFUSE) iff `source_id` is ALREADY a lineage ancestor of `target_id`
    /// — i.e. a path `target -> … -> source` over P edges already exists — so
    /// the new edge would complete `source -> target -> … -> source`.
    ///
    /// This is the postgres structural twin of the sqlite
    /// `db::lineage_would_close_cycle`, backing the EQUAL-instant arm of
    /// [`Self::validate_link_pre_create_pg`] Pass 0. Before #3041 that pass
    /// used a bare `target_at > source_at`, which on an EXACT tie was `false`
    /// and ADMITTED the edge with NO structural check — while Pass 1 (the
    /// `reflects_on` cycle gate) runs only for `reflects_on`, so
    /// `derived_from` / `derives_from` equal-instant edges had NO backstop and
    /// a 2-cycle (that sqlite structurally refuses) could form on postgres.
    ///
    /// COMPLETENESS + fail-CLOSED (parity with sqlite): the recursive-CTE walk
    /// runs to [`crate::storage::LINEAGE_CYCLE_CHECK_MAX_DEPTH`] (far above the
    /// read budget, so a pathologically deep equal-instant clique is still
    /// resolved) and the `path` visited-set guarantees termination. Any sqlx
    /// error OR a ceiling-truncated walk (which could hide a deeper cycle)
    /// returns `true`: admitting a cycle-forming edge would corrupt the
    /// single-node acyclicity invariant, whereas refusing merely reduces
    /// function (North Star: degrade, never corrupt). The walk is purely
    /// STRUCTURAL (follows edge ids, never re-compares `created_at`).
    pub(super) async fn lineage_would_close_cycle_pg(
        &self,
        source_id: &str,
        target_id: &str,
    ) -> bool {
        let Ok(mut conn) = self.pool.acquire().await else {
            tracing::warn!(
                "lineage cycle-check acquire failed; refusing edge {source_id} -> {target_id}"
            );
            return true;
        };
        Self::lineage_would_close_cycle_pg_on(&mut conn, source_id, target_id).await
    }

    /// Transaction-bound twin of [`Self::lineage_would_close_cycle_pg`]
    /// (`DATA-P0-3` / `#10830`): runs the cycle walk on the caller's held
    /// connection `&mut *conn` so `validate_link_pre_create_pg` never borrows
    /// a second connection from `self.pool` while holding a transaction.
    pub(super) async fn lineage_would_close_cycle_pg_on(
        conn: &mut sqlx::PgConnection,
        source_id: &str,
        target_id: &str,
    ) -> bool {
        let p_in_list = lineage_relation_in_list();
        let ceiling = ai_memory_core::models::vocab::LINEAGE_CYCLE_CHECK_MAX_DEPTH;
        // #10830 (STD2-P0-2) — bounded O(V + E) level-by-level BFS replacing
        // the exponential `UNION ALL` recursive CTE (exact parity with SQLite
        // `lineage_ancestor_reachable`). Fails CLOSED on hit, depth truncation,
        // `LINEAGE_MAX_NODES` budget overflow, or sqlx error.
        let step_limit =
            i64::try_from(ai_memory_core::models::vocab::LINEAGE_MAX_NODES.saturating_add(2))
                .unwrap_or(i64::MAX);
        let sql = format!(
            "SELECT DISTINCT ml.target_id \
             FROM memory_links ml \
             WHERE ml.source_id = ANY($1::text[]) AND ml.relation IN ({p_in_list}) \
             LIMIT $2"
        );
        let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
        visited.insert(target_id.to_string());
        let mut frontier: Vec<String> = vec![target_id.to_string()];

        for depth in 1..=ceiling {
            if frontier.is_empty() {
                return false;
            }
            let targets: Vec<String> = match sqlx::query_scalar(&sql)
                .bind(&frontier)
                .bind(step_limit)
                .fetch_all(&mut *conn)
                .await
            {
                Ok(rows) => rows,
                Err(e) => {
                    tracing::warn!(
                        "lineage cycle-check walk failed; refusing edge \
                         {source_id} -> {target_id}: {e}"
                    );
                    return true;
                }
            };
            let hit_limit =
                targets.len() > ai_memory_core::models::vocab::LINEAGE_MAX_NODES.saturating_add(1);
            let mut next_frontier: Vec<String> = Vec::new();
            for next_id in targets {
                if next_id == source_id {
                    return true;
                }
                if visited.insert(next_id.clone()) {
                    if visited.len() > ai_memory_core::models::vocab::LINEAGE_MAX_NODES {
                        return true;
                    }
                    next_frontier.push(next_id);
                }
            }
            if hit_limit {
                return true;
            }
            if next_frontier.is_empty() {
                return false;
            }
            if depth >= ceiling {
                return true;
            }
            frontier = next_frontier;
        }
        false
    }

    /// v0.9.0 G13-mem (#1859) — Cypher (Apache AGE) lineage walk over the
    /// `memory_graph` projection. COND 5: the relation is peeled from the
    /// path's RELATIONSHIPS (`last(r).relation`, the `kg_query_cypher`
    /// shape — an edge property, never `nodes(p)`), and cids live on the
    /// RELATIONAL side, so after the graph walk the node ids are JOINed
    /// back to `memories` for the cid fill — keeping the
    /// `{id, cid, relation, depth}` wire shape byte-compatible with the
    /// CTE branch. Duplicate multi-path hits collapse to the minimum
    /// depth per node (the CTE's DISTINCT ON twin).
    ///
    /// # Errors
    ///
    /// `StoreError::InvalidInput` for an out-of-range `max_depth`;
    /// `BackendUnavailable` for any sqlx or AGE error (the dispatcher
    /// falls back to [`Self::lineage_cte`] on the latter).
    pub async fn lineage_cypher(
        &self,
        root_id: &str,
        max_depth: usize,
        ancestors: bool,
    ) -> StoreResult<Vec<ai_memory_core::models::LineageNode>> {
        validate_lineage_depth(max_depth)?;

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

        // #2511 — the pattern is UNTYPED (`-[r*1..N]->`) and the
        // provenance-subset P filter is applied Rust-side per edge.
        //
        // Pre-#2511 this built a relationship-type ALTERNATION
        // (`-[r:derived_from|reflects_on|derives_from*1..N]->`), which
        // Apache AGE's cypher parser does not implement AT ALL —
        // `ERROR: syntax error at or near "|"`, with or without a
        // variable-length quantifier, verified live on AGE 1.7.0. Together
        // with `length(r)` (which parses but raises `length() argument must
        // resolve to a scalar` at RUNTIME on a var-length pattern's
        // relationship list) that made the whole statement unusable, so
        // `lineage` on AGE has always fallen through to `lineage_cte`.
        //
        // The Rust-side P filter is STRICTER than a per-hop label match has
        // to be, and deliberately so: EVERY edge on the path must be in P,
        // mirroring `lineage_cte`'s `relation IN (...)` on both the seed and
        // the recursive step. An untyped traversal would otherwise surface a
        // path that hops through a `related_to` edge, which the CTE can
        // never return — a wrong result, not merely a different one.
        //
        // `max_depth` is clamped upstream (no injection surface); the start
        // id binds through AGE's `$vars` JSON.
        let pattern = if ancestors {
            format!("(a)-[r*1..{max_depth}]->(b)")
        } else {
            format!("(a)<-[r*1..{max_depth}]-(b)")
        };
        let cypher = format!(
            "MATCH p = {pattern} WHERE a.id = $start_id \
             RETURN b.id AS node_id, relationships(p) AS path_edges"
        );
        // #2511 — bare `agtype`-typed `$1` Param, not an inlined
        // `'{…}'::agtype` literal (which AGE's analyzer rejects). See
        // [`Agtype`].
        let params = age_params_jsonb(&[("start_id", root_id)]);
        let sql = format!(
            "SELECT node_id, path_edges FROM cypher('memory_graph', $$ {cypher} $$, \
             $1) AS (node_id agtype, path_edges agtype)"
        );

        // #1482 — per-call-unique cypher text (label alternation +
        // interpolated depth); run unnamed.
        let rows = sqlx::query(&sql)
            .bind(Agtype(params))
            .persistent(false)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| to_store_err("cypher lineage", e))?;
        tx.commit()
            .await
            .map_err(|e| to_store_err(CTX_COMMIT_AGE_TX, e))?;

        // Decode agtype cells + collapse multi-path duplicates to the
        // minimum depth per node.
        let mut best: std::collections::BTreeMap<String, (String, usize)> =
            std::collections::BTreeMap::new();
        for r in &rows {
            // #2511 — agtype cells, not `String` cells (see `age_cell_text_opt`).
            let node_id = age_cell_text_required(r, "node_id", "read node_id")?;
            let edges_raw = age_cell_text_required(r, AGE_COL_PATH_EDGES, READ_PATH_EDGES)?;
            let edges = age_decode_entity_list(AGE_COL_PATH_EDGES, &edges_raw)?;
            if edges.is_empty() {
                // A `*1..N` pattern cannot match a zero-length path.
                return Err(StoreError::IntegrityFailed {
                    detail: "AGE lineage path carried no relationships".to_string(),
                });
            }
            // #2511 — the provenance-subset P filter AGE's parser cannot
            // express as a label alternation. EVERY edge must be in P, so a
            // path that hops through a non-lineage relation is dropped
            // exactly as `lineage_cte` drops it.
            if !edges.iter().all(age_edge_is_lineage_relation) {
                continue;
            }
            let depth = edges.len();
            let node_id = strip_agtype_quotes(&node_id).to_string();
            let relation = age_last_edge_relation(&edges);
            match best.get(&node_id) {
                Some((_, d)) if *d <= depth => {}
                _ => {
                    best.insert(node_id, (relation, depth));
                }
            }
        }

        // COND 5(c) — cid fill from the relational source of truth.
        // #3614 (transitive arm) — the same query names the QUARANTINED
        // nodes: the graph knows nothing of lifecycle, so the relational row
        // is the ONE predicate here too (`quarantine_hidden_clause`, applied
        // in SQL exactly as the CTE arms apply it), and those ids are dropped
        // before the render.
        let node_ids: Vec<String> = best.keys().cloned().collect();
        let mut cids: std::collections::BTreeMap<String, Option<String>> =
            std::collections::BTreeMap::new();
        let mut quarantined: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        if !node_ids.is_empty() {
            let rows: Vec<(String, Option<String>)> =
                sqlx::query_as("SELECT id, cid FROM memories WHERE id = ANY($1)")
                    .bind(&node_ids)
                    .fetch_all(&self.pool)
                    .await
                    .map_err(|e| to_store_err("lineage cid fill", e))?;
            cids.extend(rows);
            let hidden_sql = format!(
                "SELECT id FROM memories WHERE id = ANY($1) AND NOT (1 = 1 {})",
                ai_memory_core::models::quarantine_hidden_clause("")
            );
            let hidden: Vec<(String,)> = sqlx::query_as(&hidden_sql)
                .bind(&node_ids)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| to_store_err("lineage quarantine filter", e))?;
            quarantined.extend(hidden.into_iter().map(|(id,)| id));
        }

        let mut out: Vec<ai_memory_core::models::LineageNode> = best
            .into_iter()
            .filter(|(id, _)| !quarantined.contains(id))
            .map(
                |(id, (relation, depth))| ai_memory_core::models::LineageNode {
                    cid: cids.get(&id).cloned().flatten(),
                    id,
                    relation,
                    depth,
                },
            )
            .collect();
        out.sort_by(|a, b| a.depth.cmp(&b.depth).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    /// v0.9.0 G13-mem (#1859) — backend dispatcher for a lineage walk.
    /// COND 5(a): mirrors `find_paths`'s FULL dispatch — under
    /// `KgBackend::Age` with `age_projection_mode() == Deferred` the walk
    /// routes to the always-current relational CTE (a just-written edge
    /// sits in `kg_projection_outbox`, and a healthy-but-stale AGE would
    /// return a successful-EMPTY ancestry the runtime-failure fallback
    /// cannot catch — breaking read-your-own-write on the
    /// store -> reflect -> consolidate acceptance path). Sync-mode AGE
    /// keeps the Cypher fast path with the graceful CTE fallback.
    pub async fn lineage_traverse(
        &self,
        root_id: &str,
        max_depth: usize,
        ancestors: bool,
    ) -> StoreResult<Vec<ai_memory_core::models::LineageNode>> {
        match self.kg_backend {
            KgBackend::Age => {
                if matches!(
                    ai_memory_security::config::age_projection_mode(),
                    ai_memory_security::config::AgeProjectionMode::Deferred
                ) {
                    return self.lineage_cte(root_id, max_depth, ancestors).await;
                }
                match self.lineage_cypher(root_id, max_depth, ancestors).await {
                    Ok(rows) => Ok(rows),
                    Err(err) if is_age_runtime_failure(&err) => {
                        warn_age_fallback("lineage", root_id, &err);
                        self.lineage_cte(root_id, max_depth, ancestors).await
                    }
                    Err(err) => Err(err),
                }
            }
            KgBackend::Cte => self.lineage_cte(root_id, max_depth, ancestors).await,
        }
    }

    /// #10646 (G-08) — deep, cycle-safe, bounded level-by-level relational BFS
    /// downstream lineage walk on PostgreSQL (up to
    /// [`crate::storage::LINEAGE_MAX_SUPPORTED_DEPTH`] = 256 hops, bounded by
    /// [`crate::storage::LINEAGE_MAX_NODES`]). Reads the relational source of
    /// truth directly (#3946), preserves `#3614` quarantined-node pass-through,
    /// reports exact `truncated` + `max_depth_reached`, and optionally traces
    /// indirect recall-mediated consumers via `recall_observations`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidInput`] for `max_depth` outside
    /// `1..=LINEAGE_MAX_SUPPORTED_DEPTH`, or propagates SQL query errors.
    #[allow(clippy::cast_precision_loss)]
    pub async fn lineage_descendants_deep_pg(
        &self,
        root_id: &str,
        max_depth: usize,
        include_recall_consumers: bool,
        recall_window_secs: i64,
    ) -> StoreResult<ai_memory_sal::sal_types::DeepLineageWalk> {
        use std::collections::HashSet;

        use ai_memory_core::models::vocab::{
            LINEAGE_MAX_NODES, PROVENANCE_EXPLICIT_LINK, PROVENANCE_RECALL_CONSUMER,
        };
        use ai_memory_sal::sal_types::{DeepLineageNode, DeepLineageWalk};

        validate_deep_lineage_depth_pg(max_depth)?;
        let p_in_list = lineage_relation_in_list();
        let explicit_sql = format!(
            "SELECT ml.source_id, COALESCE(ml.source_cid, m.cid), ml.relation, \
                    COALESCE(m.lifecycle_state, '') \
             FROM memory_links ml \
             LEFT JOIN memories m ON m.id = ml.source_id \
             WHERE ml.target_id = ANY($1) AND ml.relation IN ({p_in_list}) \
             ORDER BY ml.source_id ASC"
        );
        let quarantined = ai_memory_core::models::LifecycleState::Quarantined.as_str();

        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(root_id.to_string());
        let mut frontier: Vec<String> = vec![root_id.to_string()];
        let mut depth: usize = 0;

        let mut nodes: Vec<DeepLineageNode> = Vec::new();
        let mut truncated = false;
        let mut max_depth_reached = 0usize;

        while !frontier.is_empty() {
            let explicit_rows: Vec<(String, Option<String>, String, String)> =
                sqlx::query_as(&explicit_sql)
                    .bind(&frontier)
                    .fetch_all(&self.pool)
                    .await
                    .map_err(|e| super::to_store_err("lineage_descendants_deep_pg explicit", e))?;

            let mut candidates: Vec<(String, Option<String>, String, &'static str, bool)> =
                explicit_rows
                    .into_iter()
                    .map(|(id, cid, relation, state)| {
                        let is_q = state == quarantined;
                        (id, cid, relation, PROVENANCE_EXPLICIT_LINK, is_q)
                    })
                    .collect();

            if include_recall_consumers {
                let consumed_rows: Vec<(String, Option<String>, String)> = sqlx::query_as(
                    "SELECT DISTINCT ro.consumed_by_memory_id, m.cid, \
                            COALESCE(m.lifecycle_state, '') \
                     FROM recall_observations ro \
                     LEFT JOIN memories m ON m.id = ro.consumed_by_memory_id \
                     WHERE ro.memory_id = ANY($1) \
                       AND ro.consumed_by_memory_id IS NOT NULL \
                       AND ro.consumed_by_memory_id <> ro.memory_id \
                     ORDER BY ro.consumed_by_memory_id ASC",
                )
                .bind(&frontier)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| super::to_store_err("lineage_descendants_deep_pg consumed", e))?;

                for (id, cid, state) in consumed_rows {
                    let is_q = state == quarantined;
                    candidates.push((
                        id,
                        cid,
                        PROVENANCE_RECALL_CONSUMER.to_string(),
                        PROVENANCE_RECALL_CONSUMER,
                        is_q,
                    ));
                }

                let window_f64 = recall_window_secs.max(0) as f64;
                let temporal_rows: Vec<(String, Option<String>, String)> = sqlx::query_as(
                    "SELECT DISTINCT m.id, m.cid, COALESCE(m.lifecycle_state, '') \
                     FROM recall_observations ro \
                     JOIN memories m \
                       ON jsonb_typeof(m.metadata) = 'object' \
                      AND m.metadata->>'agent_id' = ro.agent_id \
                     WHERE ro.memory_id = ANY($1) \
                       AND ro.agent_id IS NOT NULL AND ro.agent_id <> '' \
                       AND m.id <> ro.memory_id \
                       AND m.created_at >= ro.observed_at \
                       AND m.created_at <= ro.observed_at + make_interval(secs => $2) \
                     ORDER BY m.id ASC",
                )
                .bind(&frontier)
                .bind(window_f64)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| super::to_store_err("lineage_descendants_deep_pg temporal", e))?;

                for (id, cid, state) in temporal_rows {
                    let is_q = state == quarantined;
                    candidates.push((
                        id,
                        cid,
                        PROVENANCE_RECALL_CONSUMER.to_string(),
                        PROVENANCE_RECALL_CONSUMER,
                        is_q,
                    ));
                }
            }

            let mut next_frontier: Vec<String> = Vec::new();
            for (id, cid, relation, provenance_kind, is_q) in candidates {
                if visited.contains(&id) {
                    continue;
                }
                if depth >= max_depth {
                    truncated = true;
                    continue;
                }
                if nodes.len() >= LINEAGE_MAX_NODES {
                    truncated = true;
                    break;
                }
                let next_depth = depth + 1;
                visited.insert(id.clone());
                next_frontier.push(id.clone());
                if !is_q {
                    max_depth_reached = max_depth_reached.max(next_depth);
                    nodes.push(DeepLineageNode {
                        id,
                        cid,
                        relation,
                        depth: next_depth,
                        provenance_kind,
                    });
                }
            }

            if (truncated && nodes.len() >= LINEAGE_MAX_NODES) || depth >= max_depth {
                break;
            }
            frontier = next_frontier;
            depth += 1;
        }

        nodes.sort_by(|a, b| a.depth.cmp(&b.depth).then_with(|| a.id.cmp(&b.id)));
        Ok(DeepLineageWalk {
            nodes,
            truncated,
            max_depth_reached,
        })
    }
}

/// #10646 (G-08) — validate `max_depth` for a deep lineage walk
/// (`1..=LINEAGE_MAX_SUPPORTED_DEPTH`).
fn validate_deep_lineage_depth_pg(max_depth: usize) -> StoreResult<()> {
    if max_depth == 0 {
        return Err(StoreError::InvalidInput {
            detail: ai_memory_core::errors::msg::MAX_DEPTH_MIN.to_string(),
        });
    }
    let cap = ai_memory_core::models::vocab::LINEAGE_MAX_SUPPORTED_DEPTH;
    if max_depth > cap {
        return Err(StoreError::InvalidInput {
            detail: format!("max_depth={max_depth} exceeds supported depth={cap}"),
        });
    }
    Ok(())
}

/// v0.9.0 G13-mem (#1859) — validate a lineage-walk depth against the
/// shared [`crate::storage::LINEAGE_MAX_DEPTH`] budget (postgres twin of
/// the `db::lineage_traverse` gate, byte-identical error text).
fn validate_lineage_depth(max_depth: usize) -> StoreResult<()> {
    if max_depth == 0 {
        return Err(StoreError::InvalidInput {
            detail: ai_memory_core::errors::msg::MAX_DEPTH_MIN.to_string(),
        });
    }
    let cap = ai_memory_core::models::vocab::LINEAGE_MAX_DEPTH;
    if max_depth > cap {
        return Err(StoreError::InvalidInput {
            detail: format!("max_depth={max_depth} exceeds supported depth={cap}"),
        });
    }
    Ok(())
}

/// v0.9.0 G13-mem (#1859) — the SQL `IN (...)` literal list for the
/// lineage provenance set, built from the typed SSOT
/// (`MemoryLinkRelation::LINEAGE`) so no traversal re-spells the strings.
fn lineage_relation_in_list() -> String {
    ai_memory_core::models::MemoryLinkRelation::LINEAGE
        .iter()
        .map(|r| format!("'{}'", r.as_str()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// #2511 — is this decoded AGE edge one of the derivation-provenance
/// relations `MemoryLinkRelation::LINEAGE` (`P`)?
pub(super) fn age_edge_is_lineage_relation(edge: &serde_json::Value) -> bool {
    let name = edge
        .get(ai_memory_core::models::field_names::PROPERTIES)
        .and_then(|p| p.get("relation"))
        .and_then(|r| r.as_str())
        .or_else(|| edge.get("label").and_then(|l| l.as_str()));
    let Some(name) = name else {
        return false;
    };
    ai_memory_core::models::MemoryLinkRelation::LINEAGE
        .iter()
        .any(|r| r.as_str() == name)
}

impl PostgresStore {
    /// #10112 (C-F2 / R-13) / #10141 — whether the Postgres store carries any
    /// signed `row_attestations` cutover watermark on the supplied executor
    /// (allows checking inside an active `FOR UPDATE` transaction).
    pub(super) async fn pg_row_attestations_armed_on<'e, E>(&self, executor: E) -> StoreResult<bool>
    where
        E: sqlx::PgExecutor<'e>,
    {
        let _ = self;
        // Single query via `to_regclass` so we only consume the executor once.
        let armed: Option<(bool,)> = sqlx::query_as(
            "SELECT CASE WHEN to_regclass(format('%I.row_attestations', current_schema())) IS NULL \
             THEN FALSE \
             ELSE EXISTS (SELECT 1 FROM row_attestations WHERE op = 'cutover' AND signature IS NOT NULL) \
             END",
        )
        .fetch_optional(executor)
        .await
        .map_err(|e| super::to_store_err("pg_row_attestations_armed", e))?;
        Ok(armed.is_some_and(|(b,)| b))
    }

    pub(super) async fn pg_row_attestations_armed(&self) -> StoreResult<bool> {
        self.pg_row_attestations_armed_on(&self.pool).await
    }

    /// #10141 — Read `agent_lineage` rows on the supplied executor (allows
    /// running the chain-consistency head check inside an active `FOR UPDATE`
    /// transaction).
    pub(super) async fn read_lineage_on<'e, E>(
        executor: E,
        agent_id: &str,
    ) -> StoreResult<
        Vec<(
            ai_memory_security::identity::lineage::LineageRecord,
            Vec<u8>,
        )>,
    >
    where
        E: sqlx::PgExecutor<'e>,
    {
        use ai_memory_security::identity::lineage::{LineageReason, LineageRecord};
        let rows: Vec<(
            String,
            i64,
            String,
            String,
            String,
            Option<String>,
            String,
            Vec<u8>,
            Vec<u8>,
            Option<String>,
            Option<i64>,
            Option<Vec<u8>>,
            Option<i64>,
            i32,
        )> = sqlx::query_as(
            "SELECT agent_id, epoch, reason, predecessor_pubkey, successor_pubkey, \
                    recovery_pubkey, not_before, prev_record_hash, signature, \
                    custody_class, suspected_compromise_from_seq, \
                    guardian_set_id, recovery_threshold, suite_id \
             FROM agent_lineage WHERE agent_id = $1 ORDER BY epoch ASC",
        )
        .bind(agent_id)
        .fetch_all(executor)
        .await
        .map_err(|e| super::to_store_err("read_lineage", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for (
            aid,
            epoch,
            reason,
            pred,
            succ,
            recovery,
            not_before,
            prev_hash,
            sig,
            custody,
            from_seq,
            guardian_set_id,
            recovery_threshold,
            suite_id,
        ) in rows
        {
            let reason =
                LineageReason::from_str(&reason).ok_or_else(|| StoreError::IntegrityFailed {
                    detail: format!("unknown lineage reason '{reason}' for '{aid}'"),
                })?;
            let epoch = u64::try_from(epoch).map_err(|_| StoreError::IntegrityFailed {
                detail: format!("negative lineage epoch for '{aid}'"),
            })?;
            let suite_id = u64::try_from(suite_id).map_err(|_| StoreError::IntegrityFailed {
                detail: format!("negative lineage suite_id for '{aid}'"),
            })?;
            let custody_class = ai_memory_security::identity::lineage::CustodyClass::from_stored(
                custody.as_deref(),
            )
            .ok_or_else(|| StoreError::IntegrityFailed {
                detail: format!(
                    "unknown lineage custody_class '{}' for '{aid}'",
                    custody.as_deref().unwrap_or("")
                ),
            })?;
            out.push((
                LineageRecord {
                    agent_id: aid,
                    epoch,
                    reason,
                    predecessor_pubkey_b64: pred,
                    successor_pubkey_b64: succ,
                    recovery_pubkey_b64: recovery,
                    not_before,
                    prev_record_hash: prev_hash,
                    custody_class,
                    suspected_compromise_from_seq: from_seq.map(|s| u64::try_from(s).unwrap_or(0)),
                    guardian_set_id,
                    recovery_threshold: recovery_threshold.map(|m| u64::try_from(m).unwrap_or(0)),
                    suite_id,
                },
                sig,
            ));
        }
        Ok(out)
    }

    /// #10141 — Read `signed_events` lineage witness payload hashes on the
    /// supplied executor (allows running inside an active `FOR UPDATE` tx).
    pub(super) async fn lineage_witness_hashes_on<'e, E>(
        executor: E,
        agent_id: &str,
    ) -> StoreResult<Vec<Vec<u8>>>
    where
        E: sqlx::PgExecutor<'e>,
    {
        let [t_genesis, t_succession, t_recovery, t_revocation] =
            ai_memory_security::signed_events::IDENTITY_LINEAGE_EVENT_TYPES;
        let rows: Vec<(Vec<u8>,)> = sqlx::query_as(
            "SELECT payload_hash FROM signed_events \
             WHERE agent_id = $1 AND event_type IN ($2, $3, $4, $5) \
             ORDER BY COALESCE(sequence, 0) ASC",
        )
        .bind(agent_id)
        .bind(t_genesis)
        .bind(t_succession)
        .bind(t_recovery)
        .bind(t_revocation)
        .fetch_all(executor)
        .await
        .map_err(|e| super::to_store_err("lineage_witness_hashes", e))?;
        Ok(rows.into_iter().map(|(h,)| h).collect())
    }
}
