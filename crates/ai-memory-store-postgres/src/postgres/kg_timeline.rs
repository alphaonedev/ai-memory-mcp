// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Default cap on rows returned by [`PostgresStore::kg_timeline`] when
/// the caller does not specify one.
///
/// Mirrors `crate::db::KG_TIMELINE_DEFAULT_LIMIT` so the default page
/// size is identical on every backend. Pinned here rather than
/// re-imported because `crate::db` is a SQLite-only module that
/// doesn't compile under the `sal-postgres` test surface when sqlite
/// features are disabled.
pub(super) const KG_TIMELINE_DEFAULT_LIMIT_SAL: usize = 200;

/// Hard ceiling on rows returned by [`PostgresStore::kg_timeline`].
///
/// Mirrors `crate::db::KG_TIMELINE_MAX_LIMIT`.
pub(super) const KG_TIMELINE_MAX_LIMIT_SAL: usize = 1000;

/// #3810 F8 - total sort key of one AGE timeline row. Derived `Ord` compares
/// the fields in declaration order; the strings use byte order, matching the
/// CTE twin (`COLLATE "C"`) and sqlite (BINARY), never the database locale.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct TimelineSortKey {
    pub(super) valid_from: (bool, Option<DateTime<Utc>>),
    pub(super) created_at: (bool, Option<DateTime<Utc>>),
    pub(super) target_id: String,
    pub(super) relation: String,
}

/// One instant of a [`TimelineSortKey`]: an absent one sorts last (the CTE's
/// default `NULLS LAST`). Two spellings of one instant compare equal, exactly
/// as the CTE twin compares `TIMESTAMPTZ` values, so no raw-bytes sub-key.
pub(super) fn timeline_stamp_key(instant: Option<DateTime<Utc>>) -> (bool, Option<DateTime<Utc>>) {
    (instant.is_none(), instant)
}

/// Apply the published timeline page-size policy: default to
/// [`KG_TIMELINE_DEFAULT_LIMIT_SAL`] when the caller didn't pass a
/// limit, then clamp to the `[1, KG_TIMELINE_MAX_LIMIT_SAL]` band so a
/// crafted call cannot exhaust the connection pool with one giant
/// fetch. Pulled into a free function so both backend branches share
/// the same clamping contract.
pub(super) fn clamp_timeline_limit(limit: Option<usize>) -> usize {
    limit
        .unwrap_or(KG_TIMELINE_DEFAULT_LIMIT_SAL)
        .clamp(1, KG_TIMELINE_MAX_LIMIT_SAL)
}

impl PostgresStore {
    /// Ordered fact timeline for an entity — v0.7 Track J dispatcher.
    ///
    /// Routes on the [`KgBackend`] resolved at [`Self::connect`] time
    /// (J1 substrate). When AGE is installed the timeline is assembled
    /// via a Cypher `MATCH (a)-[r]->(b)` over the `memory_graph`
    /// projection, ordered by `r.valid_from ASC`; otherwise we fall
    /// back to a plain SQL scan over `memory_links` joined to
    /// `memories` that mirrors the SQLite shape in `db::kg_timeline`.
    ///
    /// Both branches return rows in the same [`KgTimelineRow`] shape
    /// so the upper-layer `memory_kg_timeline` handler can stay
    /// backend-blind, mirroring J2's pattern for `kg_query`.
    ///
    /// `since` and `until` are RFC3339 timestamps (inclusive) that
    /// filter on `valid_from`; `limit` is clamped to
    /// `[1, KG_TIMELINE_MAX_LIMIT_SAL]` and defaults to
    /// [`KG_TIMELINE_DEFAULT_LIMIT_SAL`] when omitted.
    ///
    /// Rows with NULL `valid_from` are excluded — a link without a
    /// valid-from anchor cannot be ordered on the timeline. This
    /// matches the SQLite contract documented on `db::kg_timeline`.
    ///
    /// # Errors
    ///
    /// Returns `StoreError::InvalidInput` for malformed timestamp
    /// inputs; `StoreError::BackendUnavailable` for any sqlx or AGE
    /// error.
    pub async fn kg_timeline(
        &self,
        source_id: &str,
        since: Option<&str>,
        until: Option<&str>,
        limit: Option<usize>,
    ) -> StoreResult<Vec<KgTimelineRow>> {
        // v0.7.0 S6-M3 — AGE Cypher dispatcher. Routes on the
        // resolved `kg_backend` so the AGE-installed deployments get
        // the property-graph-path speedup while vanilla Postgres
        // deployments keep the relational CTE. The dual-path
        // discipline (#648) holds for the timeline shape too —
        // `tests/postgres_kg_age_cte_parity.rs` exercises both.
        // v0.7.0 fold-A2A1.3 (#700) — runtime AGE→CTE graceful
        // fallback; see `kg_query_with_history` for rationale. Same
        // pattern applied to the timeline dispatcher so an
        // AGE-side cypher failure degrades to the relational walk
        // instead of surfacing as a 503 to the `memory_kg_timeline`
        // MCP handler.
        match self.kg_backend {
            KgBackend::Age => {
                match self
                    .kg_timeline_cypher(source_id, since, until, limit)
                    .await
                {
                    Ok(rows) => Ok(rows),
                    Err(err) if is_age_runtime_failure(&err) => {
                        warn_age_fallback(ai_memory_core::OP_KG_TIMELINE, source_id, &err);
                        self.kg_timeline_cte(source_id, since, until, limit).await
                    }
                    Err(err) => Err(err),
                }
            }
            KgBackend::Cte => self.kg_timeline_cte(source_id, since, until, limit).await,
        }
    }

    /// Cypher (Apache AGE) implementation of `kg_timeline`.
    ///
    /// Wraps a `MATCH (a)-[r]->(b)` traversal in the
    /// `cypher('memory_graph', ...)` set-returning function, ordered
    /// by `r.valid_from ASC` and tie-broken by `r.created_at ASC` to
    /// return link events for ALL `MemoryLinkRelation` variants at parity
    /// with the CTE (untyped, #2792 sibling — the pre-fix `-[r:related_to]->`
    /// silently omitted every non-`related_to` event); to
    /// match the SQLite implementation. The since/until filters are
    /// applied through Cypher's `WHERE` predicate; the start id is
    /// passed as an AGE `$vars` JSON parameter so the user-supplied
    /// value is never interpolated into the query body.
    ///
    /// Title and namespace are pulled by joining the AGE result back
    /// to the source-of-truth `memories` table — keeping the column
    /// snapshots in sync with the relational store and avoiding
    /// drift if the property-graph projection lags behind.
    ///
    /// # Errors
    ///
    /// `StoreError::BackendUnavailable` for any sqlx or AGE error.
    pub async fn kg_timeline_cypher(
        &self,
        source_id: &str,
        since: Option<&str>,
        until: Option<&str>,
        limit: Option<usize>,
    ) -> StoreResult<Vec<KgTimelineRow>> {
        let cap = clamp_timeline_limit(limit);

        // AGE requires `ag_catalog` on the search path and the
        // extension loaded into the session. Both are session-local
        // — sqlx hands each query a fresh connection from the pool
        // so we issue them as part of the same transaction to keep
        // them in scope. Same shape as `kg_query_cypher`.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err(CTX_BEGIN_AGE_TX, e))?;

        // #1640 — tolerated LOAD (see load_age_tolerated): a role-level
        // LOAD refusal must not fail the query on fleets where
        // shared_preload_libraries provides the library.
        load_age_tolerated(&mut tx).await?;
        sqlx::query(SQL_SET_AGE_SEARCH_PATH)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err(CTX_SET_SEARCH_PATH, e))?;

        // Build the WHERE predicate dynamically. `since`/`until` are
        // pre-validated RFC3339 strings at the upper layer (the MCP
        // handler runs `validate_expires_at_format`), but we still
        // pass them through as bound `$since`/`$until` AGE vars so
        // they're never interpolated into the Cypher body.
        let mut where_clauses: Vec<&str> = vec!["a.id = $start_id", "r.valid_from IS NOT NULL"];
        if since.is_some() {
            where_clauses.push("r.valid_from >= $since");
        }
        if until.is_some() {
            where_clauses.push("r.valid_from <= $until");
        }
        let where_sql = where_clauses.join(" AND ");

        // #2792 sibling — UNTYPED pattern (`-[r]->`), NOT the pre-fix
        // `-[r:related_to]->`. The SQLite CTE twin (`db::kg_timeline`) reads
        // `memory_links` with NO relation filter, so it returns link events
        // for ALL nine `MemoryLinkRelation` variants; the hardcoded
        // `related_to` LABEL silently omitted every `supersedes` /
        // `contradicts` / … event from the AGE timeline. AGE's parser rejects
        // a relationship-type ALTERNATION, and each row already projects
        // `r.relation`, so untyped + the fail-closed per-row membership guard
        // in the decode loop below holds parity with the CTE. The existing
        // `r.valid_from IS NOT NULL` predicate additionally scopes to
        // memory-link edges (`project_link_into_age` always SETs it).
        let cypher = format!(
            "MATCH (a)-[r]->(b) \
             WHERE {where_sql} \
             RETURN a.id AS source_id, \
                    b.id AS target_id, \
                    r.relation AS relation, \
                    r.valid_from AS valid_from, \
                    r.valid_until AS valid_until, \
                    r.observed_by AS observed_by"
        );
        // #3810 F8 - no ORDER BY / LIMIT inside cypher: AGE sorts agtype
        // strings by the database locale, the CTE twin and sqlite sort by
        // bytes. #3810 F11 - the fetch is still bounded: the outer SQL below
        // orders on the CTE twin's key (`valid_from` instant, the relational
        // `created_at`, then `target_id` / `relation` `COLLATE "C"`) and
        // applies `LIMIT cap`, so at most `cap` rows leave the query layer and
        // the survivors are the twin's. The Rust sort after it only fixes the
        // final order. decision: outer SQL ORDER BY ... COLLATE "C" LIMIT over
        // an unbounded fetch because kg_query at the :11743 sort fetches whole
        // (a traversal) and has no cap to push down, while the CTE twin at
        // kg_timeline_cte already orders and caps in SQL.
        // #3810 F12 - AGE edges carry no `created_at` (project_link_into_age
        // SETs only valid_from / valid_until), so the tie-break stamp is joined
        // from `memory_links` on (source, target, relation), the primary key
        // the CTE twin reads it from. decision: memory_links join over a new
        // AGE edge property because that keeps the stored graph shape
        // unchanged and project_link_into_age projects no other column.
        // Bound caveat: ids / relations are compared in agtype text form, so an
        // id holding a quote or backslash orders by its escaped spelling in the
        // pre-cap fetch (uuid-shaped ids never do).

        // #2511 — bind the params dict as a bare `agtype`-typed `$1`
        // Param (see [`Agtype`]); the pre-#2511 inlined
        // `'{…}'::agtype` literal is rejected by AGE's analyzer, which
        // silently degraded every AGE-routed `kg_timeline` to the CTE.
        let mut pairs: Vec<(&str, &str)> = vec![("start_id", source_id)];
        if let Some(s) = since {
            pairs.push(("since", s));
        }
        if let Some(u) = until {
            pairs.push(("until", u));
        }
        let params = age_params_jsonb(&pairs);
        let cap_i64 = i64::try_from(cap).unwrap_or(i64::MAX);
        let src_lifecycle_vis = ai_memory_core::models::lifecycle_visible_clause("s");
        let tgt_lifecycle_vis = ai_memory_core::models::lifecycle_visible_clause("t");
        let sql = format!(
            "SELECT c.target_id, c.relation, c.valid_from, c.valid_until, c.observed_by, \
                    ml.created_at AS link_created_at \
             FROM cypher('memory_graph', $$ {cypher} $$, $1) AS \
             c(source_id agtype, target_id agtype, relation agtype, valid_from agtype, \
               valid_until agtype, observed_by agtype) \
             JOIN memories s \
               ON s.id = btrim(c.source_id::text, '\"') \
             JOIN memories t \
               ON t.id = btrim(c.target_id::text, '\"') \
             LEFT JOIN memory_links ml \
               ON ml.source_id = btrim(c.source_id::text, '\"') \
              AND ml.target_id = btrim(c.target_id::text, '\"') \
              AND ml.relation = btrim(c.relation::text, '\"') \
             WHERE 1 = 1 {src_lifecycle_vis} {tgt_lifecycle_vis} \
             ORDER BY btrim(c.valid_from::text, '\"')::timestamptz ASC, \
                      ml.created_at ASC, \
                      btrim(c.target_id::text, '\"') COLLATE \"C\" ASC, \
                      btrim(c.relation::text, '\"') COLLATE \"C\" ASC \
             LIMIT $2"
        );

        // #1482 — per-call-unique cypher text (since/until predicate +
        // cap); run unnamed so it never enters the prepared-statement
        // cache and evicts reusable hot statements.
        let rows = sqlx::query(&sql)
            .bind(Agtype(params))
            .bind(cap_i64)
            .persistent(false)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| to_store_err("cypher kg_timeline", e))?;

        // Decode the agtype payloads into raw Rust strings/options
        // first; we'll backfill `title` + `target_namespace` from
        // the `memories` table inside the same transaction. Pulling
        // the display fields from the relational store avoids a
        // class of drift bugs where the AGE projection lags behind
        // a `memories` rename.
        let mut keyed: Vec<(TimelineSortKey, KgTimelineRow)> = Vec::with_capacity(rows.len());
        for r in &rows {
            // #2511 — every agtype cell reads through `age_cell_text_*`
            // (see that helper: a `String` decode of AGE's BINARY wire
            // form keeps the leading `0x01` version byte, AND an absent
            // property arrives as SQL NULL rather than agtype `null`).
            //
            // `valid_until` / `observed_by` are OPTIONAL on the projected
            // edge — `project_link_into_age` SETs each only when non-NULL
            // (#2377 FIX #9), precisely so a never-invalidated edge keeps
            // the `valid_until IS NULL` fast path. Reading them as
            // REQUIRED made every timeline row over an ordinary edge raise
            // `UnexpectedNull` → `BackendUnavailable` → silent CTE
            // fallback, which is the same vacuity class #2511 exists to
            // kill. The `agtype_optional_string` pass still runs for the
            // case where AGE hands back a literal `null` scalar.
            let target_id_raw = age_cell_text_required(r, "target_id", READ_TARGET_ID)?;
            let relation_raw = age_cell_text_required(r, "relation", READ_RELATION)?;
            let valid_from_raw =
                age_cell_text_required(r, field_names::VALID_FROM, READ_VALID_FROM)?;
            let valid_until_raw = age_cell_text_opt(r, field_names::VALID_UNTIL, READ_VALID_UNTIL)?;
            let observed_by_raw = age_cell_text_opt(r, field_names::OBSERVED_BY, READ_OBSERVED_BY)?;
            let link_created_at: Option<DateTime<Utc>> = r
                .try_get::<Option<DateTime<Utc>>, _>("link_created_at")
                .map_err(|e| to_store_err(READ_CREATED_AT, e))?;

            let relation = strip_agtype_quotes(&relation_raw).to_string();
            // #2792 sibling — fail-CLOSED membership guard: the untyped
            // `-[r]->` pattern above matches EVERY edge type in `memory_graph`,
            // so drop any event whose relation is not one of the nine
            // CHECK-constrained `MemoryLinkRelation` variants the CTE twin
            // could return (a stray projection edge must never surface a
            // timeline event the relational store would not).
            if ai_memory_core::models::MemoryLinkRelation::from_str(&relation).is_none() {
                continue;
            }

            let valid_from = strip_agtype_quotes(&valid_from_raw).to_string();
            let key = TimelineSortKey {
                valid_from: timeline_stamp_key(
                    DateTime::parse_from_rfc3339(&valid_from)
                        .ok()
                        .map(|t| t.with_timezone(&Utc)),
                ),
                created_at: timeline_stamp_key(link_created_at),
                target_id: strip_agtype_quotes(&target_id_raw).to_string(),
                relation: relation.clone(),
            };
            keyed.push((
                key,
                KgTimelineRow {
                    target_id: strip_agtype_quotes(&target_id_raw).to_string(),
                    relation,
                    valid_from,
                    // SQL NULL (absent property) and the agtype scalar `null`
                    // both collapse to `None` — the wire shape the CTE twin
                    // returns for a never-invalidated / unobserved edge.
                    // #3809 - canonical `Z` stamp, the byte-identical twin of the
                    // CTE render; an AGE edge written with `+00:00` converges here.
                    valid_until: valid_until_raw
                        .as_deref()
                        .and_then(agtype_optional_string)
                        .map(|raw| {
                            ai_memory_core::models::sal_pure::canonicalize_valid_until_stamp(Some(
                                &raw,
                            ))
                        }),
                    observed_by: observed_by_raw.as_deref().and_then(agtype_optional_string),
                    // Filled in below by the `memories` join.
                    title: String::new(),
                    target_namespace: String::new(),
                },
            ));
        }

        // #3810 F8 - final byte-order total key (`valid_from`, relational
        // `created_at`, then `target_id`, `relation` via `String::cmp`). The
        // SQL above already chose the survivors on the same key as the CTE
        // twin (`COLLATE "C"`) and sqlite (BINARY); this sort fixes the order
        // and the truncate is a belt-and-braces cap.
        keyed.sort_by(|a, b| a.0.cmp(&b.0));
        keyed.truncate(cap);
        let mut decoded: Vec<KgTimelineRow> = keyed.into_iter().map(|(_, row)| row).collect();

        // Backfill title + namespace in a single round-trip by
        // pulling the unique target ids and joining server-side.
        // Empty result set short-circuits without hitting Postgres.
        if !decoded.is_empty() {
            let ids: Vec<String> = {
                let mut seen: std::collections::BTreeSet<String> =
                    std::collections::BTreeSet::new();
                for row in &decoded {
                    seen.insert(row.target_id.clone());
                }
                seen.into_iter().collect()
            };

            let display_sql = format!(
                "SELECT m.id, m.title, m.namespace FROM memories m \
                 WHERE m.id = ANY($1) {lifecycle_vis}",
                lifecycle_vis = ai_memory_core::models::lifecycle_visible_clause("m"),
            );
            let display_rows = sqlx::query(&display_sql)
                .bind(&ids)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| to_store_err("fetch timeline display fields", e))?;

            let mut display: std::collections::HashMap<String, (String, String)> =
                std::collections::HashMap::with_capacity(display_rows.len());
            for r in &display_rows {
                let id: String = r
                    .try_get::<String, _>("id")
                    .map_err(|e| to_store_err("read id", e))?;
                let title: String = r
                    .try_get::<String, _>("title")
                    .map_err(|e| to_store_err(READ_TITLE, e))?;
                let namespace: String = r
                    .try_get::<String, _>("namespace")
                    .map_err(|e| to_store_err(READ_NAMESPACE, e))?;
                display.insert(id, (title, namespace));
            }

            // STD2-P1-4 (#10830) — fail closed: drop any row whose target is
            // absent or no longer recall-visible.
            decoded.retain_mut(|row| {
                if let Some((title, ns)) = display.get(&row.target_id) {
                    row.title.clone_from(title);
                    row.target_namespace.clone_from(ns);
                    true
                } else {
                    false
                }
            });
        }

        tx.commit()
            .await
            .map_err(|e| to_store_err(CTX_COMMIT_AGE_TX, e))?;

        Ok(decoded)
    }

    /// SQL fallback for `kg_timeline` on Postgres.
    ///
    /// Mirrors the SQLite query in `db::kg_timeline` so deployments
    /// running vanilla Postgres (no AGE extension) still get the
    /// same temporal ordering and filter semantics. Returns the
    /// shared [`KgTimelineRow`] shape so the dispatcher in
    /// [`Self::kg_timeline`] doesn't have to care which branch ran.
    ///
    /// # Errors
    ///
    /// `StoreError::BackendUnavailable` for any sqlx error.
    pub async fn kg_timeline_cte(
        &self,
        source_id: &str,
        since: Option<&str>,
        until: Option<&str>,
        limit: Option<usize>,
    ) -> StoreResult<Vec<KgTimelineRow>> {
        let cap = clamp_timeline_limit(limit);
        let cap_i64 = i64::try_from(cap).unwrap_or(i64::MAX);

        // Compose the predicate dynamically for `since` / `until`.
        // Bind values are appended in the same order so the `$N`
        // placeholders line up. We rely on TIMESTAMPTZ casting to
        // parse the RFC3339 inputs; malformed values surface as a
        // `BackendUnavailable` from sqlx (the upper-layer handler
        // pre-validates so this is a defense-in-depth path).
        let src_lifecycle_vis = ai_memory_core::models::lifecycle_visible_clause("s");
        let tgt_lifecycle_vis = ai_memory_core::models::lifecycle_visible_clause("m");
        let mut sql = format!(
            "SELECT ml.target_id, ml.relation, ml.valid_from, ml.valid_until,
                    ml.observed_by, m.title, m.namespace, ml.created_at
             FROM memory_links ml
             JOIN memories s ON s.id = ml.source_id
             JOIN memories m ON m.id = ml.target_id
             WHERE ml.source_id = $1
               AND ml.valid_from IS NOT NULL
               {src_lifecycle_vis}
               {tgt_lifecycle_vis}"
        );
        let mut next_placeholder = 2usize;
        if since.is_some() {
            sql.push_str(&format!(
                " AND ml.valid_from >= ${next_placeholder}::TIMESTAMPTZ"
            ));
            next_placeholder += 1;
        }
        if until.is_some() {
            sql.push_str(&format!(
                " AND ml.valid_from <= ${next_placeholder}::TIMESTAMPTZ"
            ));
            next_placeholder += 1;
        }
        sql.push_str(&format!(
            " ORDER BY ml.valid_from ASC, ml.created_at ASC, ml.target_id COLLATE \"C\" ASC, ml.relation COLLATE \"C\" ASC LIMIT ${next_placeholder}"
        ));

        let mut q = sqlx::query(&sql).bind(source_id);
        if let Some(s) = since {
            q = q.bind(s);
        }
        if let Some(u) = until {
            q = q.bind(u);
        }
        q = q.bind(cap_i64);

        let rows = q
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("cte kg_timeline", e))?;

        rows.iter()
            .map(|r| {
                let target_id: String = r
                    .try_get::<String, _>("target_id")
                    .map_err(|e| to_store_err(READ_TARGET_ID, e))?;
                let relation: String = r
                    .try_get::<String, _>("relation")
                    .map_err(|e| to_store_err(READ_RELATION, e))?;
                let valid_from: DateTime<Utc> = r
                    .try_get::<DateTime<Utc>, _>(field_names::VALID_FROM)
                    .map_err(|e| to_store_err(READ_VALID_FROM, e))?;
                let valid_until: Option<DateTime<Utc>> = r
                    .try_get::<Option<DateTime<Utc>>, _>(field_names::VALID_UNTIL)
                    .map_err(|e| to_store_err(READ_VALID_UNTIL, e))?;
                let observed_by: Option<String> = r
                    .try_get::<Option<String>, _>(field_names::OBSERVED_BY)
                    .map_err(|e| to_store_err(READ_OBSERVED_BY, e))?;
                let title: String = r
                    .try_get::<String, _>("title")
                    .map_err(|e| to_store_err(READ_TITLE, e))?;
                let target_namespace: String = r
                    .try_get::<String, _>("namespace")
                    .map_err(|e| to_store_err(READ_NAMESPACE, e))?;
                Ok(KgTimelineRow {
                    target_id,
                    relation,
                    valid_from: valid_from.to_rfc3339(),
                    valid_until: valid_until
                        .map(ai_memory_core::models::sal_pure::render_valid_until_stamp),
                    observed_by,
                    title,
                    target_namespace,
                })
            })
            .collect()
    }

    /// FX-C2-batch5 — knowledge-graph timeline scan via the SAL trait.
    /// Inlines the AGE↔CTE dispatch from the inherent
    /// `kg_timeline` so the trait method can land in this impl block
    /// without a name-collision against the inherent helper (the
    /// inherent stays in `impl PostgresStore` for external test
    /// callers that bind to the concrete type).
    pub(super) async fn kg_timeline_inner(
        &self,
        source_id: &str,
        since: Option<&str>,
        until: Option<&str>,
        limit: Option<usize>,
    ) -> StoreResult<Vec<ai_memory_sal::KgTimelineRow>> {
        match self.kg_backend {
            KgBackend::Age => {
                match self
                    .kg_timeline_cypher(source_id, since, until, limit)
                    .await
                {
                    Ok(rows) => Ok(rows),
                    Err(err) if is_age_runtime_failure(&err) => {
                        warn_age_fallback(ai_memory_core::OP_KG_TIMELINE, source_id, &err);
                        self.kg_timeline_cte(source_id, since, until, limit).await
                    }
                    Err(err) => Err(err),
                }
            }
            KgBackend::Cte => self.kg_timeline_cte(source_id, since, until, limit).await,
        }
    }
}
