// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

// ----------------------------------------------------------------------
// v0.7.0 Wave-3 Continuation — postgres-only helpers used by HTTP
// handlers when `app.storage_backend == Postgres`. These intentionally
// do NOT live on the `MemoryStore` trait yet — the trait surface is
// stabilising; the helpers below cover archive read paths that will
// eventually move onto the trait once the SQLite adapter has parity.
// ----------------------------------------------------------------------

/// Project the Postgres `archived_memories` table into the JSON wire
/// shape produced by the SQLite `db::list_archived` for HTTP parity.
/// Takes an `Arc<dyn MemoryStore>` rather than a concrete pool so the
/// caller can pass the daemon's `app.store` handle directly.
///
/// # Errors
///
/// Returns [`StoreError::BackendUnavailable`] when the underlying
/// adapter is not a [`PostgresStore`] or when the SQL query fails.
pub async fn list_archived_via_store(
    store: &std::sync::Arc<dyn MemoryStore>,
    namespace: Option<&str>,
    limit: usize,
    offset: usize,
) -> StoreResult<Vec<serde_json::Value>> {
    store.list_archived(namespace, limit, offset).await
}

/// Outbound multi-hop knowledge-graph traversal via the SAL trait (`#10830` `ARCH-05`).
///
/// # Errors
///
/// Propagates [`MemoryStoreIntrospectionKg::kg_query`] errors.
pub async fn kg_query_via_store(
    store: &std::sync::Arc<dyn MemoryStore>,
    source_id: &str,
    max_depth: usize,
    include_invalidated: bool,
) -> StoreResult<Vec<ai_memory_sal::KgQueryRow>> {
    store
        .kg_query(source_id, max_depth, include_invalidated)
        .await
}

/// Knowledge-graph timeline scan via the SAL trait (`#10830` `ARCH-05`).
///
/// # Errors
///
/// Propagates [`MemoryStoreIntrospectionKg::kg_timeline`] errors.
pub async fn kg_timeline_via_store(
    store: &std::sync::Arc<dyn MemoryStore>,
    source_id: &str,
    since: Option<&str>,
    until: Option<&str>,
    limit: Option<usize>,
) -> StoreResult<Vec<ai_memory_sal::KgTimelineRow>> {
    store.kg_timeline(source_id, since, until, limit).await
}

/// Knowledge-graph link supersession via the SAL trait (`#10830` `ARCH-05`).
///
/// # Errors
///
/// Propagates [`MemoryStoreIntrospectionKg::invalidate_link`] errors.
pub async fn kg_invalidate_via_store(
    store: &std::sync::Arc<dyn MemoryStore>,
    source_id: &str,
    target_id: &str,
    relation: &str,
    valid_until: Option<&str>,
    actor: Option<&str>,
) -> StoreResult<ai_memory_sal::KgInvalidateRow> {
    store
        .invalidate_link(source_id, target_id, relation, valid_until, actor)
        .await
}

/// Project `archived_memories` aggregate stats via the SAL trait (`#10830` `ARCH-05`).
///
/// # Errors
///
/// Propagates [`MemoryStoreArchivePortability::archive_stats`] errors.
pub async fn archive_stats_via_store(
    store: &std::sync::Arc<dyn MemoryStore>,
) -> StoreResult<serde_json::Value> {
    store.archive_stats().await
}

/// Taxonomy namespace counts via the SAL trait (`#10830` `ARCH-05`).
///
/// # Errors
///
/// Propagates [`MemoryStoreIntrospectionKg::taxonomy_namespaces`] errors.
pub async fn taxonomy_namespaces_via_store(
    store: &std::sync::Arc<dyn MemoryStore>,
    prefix: Option<&str>,
) -> StoreResult<Vec<(String, i64)>> {
    store.taxonomy_namespaces(prefix).await
}

/// List pending governance actions via the SAL trait (`#10830` `ARCH-05`).
///
/// # Errors
///
/// Propagates [`MemoryStoreGovernance::list_pending_actions_filtered`] errors.
pub async fn list_pending_actions_via_store(
    store: &std::sync::Arc<dyn MemoryStore>,
    status: Option<&str>,
    namespace: Option<&str>,
    limit: usize,
) -> StoreResult<Vec<serde_json::Value>> {
    store
        .list_pending_actions_filtered(status, namespace, limit)
        .await
}

impl PostgresStore {
    /// #1412/#1628 caller-owns mutation gate shared by the tenant-facing
    /// write paths (trait `update` / `delete`, `update_with_expected_version`,
    /// `archive_by_ids`). Threat model: cross-tenant write hijack on
    /// postgres-backed daemons. Admin paths skip via `ctx.bypass_visibility`;
    /// tenant-facing handlers MUST NOT pass a bypass context.
    ///
    /// `action` names the refused operation in the `PermissionDenied`
    /// envelope; `unstamped_reason` is the wire-pinned refusal text for
    /// legacy rows carrying no `metadata.agent_id` stamp
    /// ([`REASON_UNSTAMPED_TENANT_WRITE`] / [`REASON_UNSTAMPED_TENANT_DELETE`]
    /// / [`REASON_UNSTAMPED_TENANT_ARCHIVE`]).
    ///
    /// #3953 — an AUTHORITATIVE gate MUST pass the write transaction
    /// (`&mut *tx`): the probe's `FOR UPDATE` then holds the row until that
    /// transaction ends, so the owner it saw is the owner at write time and a
    /// concurrent re-own either commits first (the probe re-reads it and
    /// refuses with the same envelope as any owner mismatch) or waits for
    /// the write. A pool handle is autocommit — the lock is released before
    /// the write — so a pool call is at most an advisory early refusal
    /// (`delete`'s inbox-routing admission), never the gate of record.
    pub(super) async fn assert_caller_owns_for_mutation_on<'e, E>(
        executor: E,
        ctx: &CallerContext,
        id: &str,
        action: &str,
        unstamped_reason: &str,
        allow_inbox: bool,
    ) -> StoreResult<()>
    where
        E: sqlx::Executor<'e, Database = sqlx::Postgres>,
    {
        if ctx.bypass_visibility {
            return Ok(());
        }
        // ERRORS-01: probe failure is Result, never unwrap. CONCURRENCY-20:
        // sqlx executor, no std Mutex held across await.
        let row: Option<(Option<String>, Option<String>, Option<String>)> =
            sqlx::query_as(Self::SQL_SELECT_OWNER_AGENT_ID_BY_ID)
                .bind(id)
                .fetch_optional(executor)
                .await
                .map_err(|e| to_store_err(&format!("{action}: pre-fetch owner"), e))?;
        let Some((owner_type, owner, inbox)) = row else {
            return Err(StoreError::NotFound { id: id.to_string() });
        };
        // #3124 — the ONE definition: `jsonb_typeof` separates an unstamped
        // row from a malformed (non-string) stamp, which `->>` would render
        // as text and let a caller of the same spelling match.
        let stamp = ai_memory_security::identity::owner_stamp::OwnerStamp::of_pg(
            owner_type.as_deref(),
            owner.as_deref(),
        );
        let inbox_target = inbox.unwrap_or_default();
        let caller = ctx.effective_principal();
        if stamp.is_unstamped() {
            // Unstamped: REFUSED on these #1412/#1628 funnels in BOTH
            // `AI_MEMORY_UNSTAMPED_MUTATION` postures — `warn` never loosens a
            // funnel that already refused (#3124 R1). Inbox-target does not
            // override — a missing owner stamp is not an addressed inbox row.
            return Err(StoreError::PermissionDenied {
                action: action.to_string(),
                target: id.to_string(),
                reason: unstamped_reason.to_string(),
            });
        }
        if stamp.is_owned_by(caller)
            || (allow_inbox && !inbox_target.is_empty() && inbox_target == caller)
        {
            return Ok(());
        }
        // #3426 — the refusal reason is the bare SSOT message; see the
        // sqlite twin. The owning agent id goes only to the structured
        // AUTHZ trace, never into the `PermissionDenied` reason that
        // `store_err_to_response` renders into the 403 body.
        let existing_owner = stamp.owner_for_display();
        tracing::warn!(
            target: ai_memory_core::models::layer_consts::AUTHZ_TRACE_TARGET,
            "sal owner-gate refusal on {action}: caller {caller} != owner {existing_owner} (id={id})"
        );
        Err(StoreError::PermissionDenied {
            action: action.to_string(),
            target: id.to_string(),
            reason: ai_memory_core::errors::msg::CALLER_DOES_NOT_OWN_MEMORY.to_string(),
        })
    }

    /// v1.0.0 #3599/#3601 — UNFILTERED single-row read for AUTHZ decisions:
    /// the postgres twin of [`crate::storage::get_any`] (#3270).
    ///
    /// Applies neither lifecycle fold (`Quarantined`/`Tombstoned`/`Contaminated`)
    /// nor caller visibility fold: returns the raw row or `Ok(None)` if absent.
    /// Read gates (`handlers::route_1111::pg_row_readable`) run their own scope
    /// predicate so they stay lifecycle-neutral. Postgres contamination writers:
    /// `#3324` (`link_signed`), `stamp_contaminated_descendants_pg`,
    /// `kg_invalidate --cascade`, `swarm_rewind_pg`, and federation (#3925).
    /// Authz-precondition read ONLY — never caller-facing content (#3270).
    ///
    /// # Errors
    ///
    /// `StoreError::BackendUnavailable` on SQL failure; mapper errors propagate.
    pub async fn get_any(&self, id: &str) -> StoreResult<Option<Memory>> {
        let row = sqlx::query(&SQL_SELECT_MEMORY_ROW_BY_ID)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("select by id (unfiltered)", e))?;
        row.as_ref().map(Self::row_to_memory).transpose()
    }

    /// #8741 round 1 (F8 / sec-F3) — the committed `namespace_meta` row as
    /// the federation `NamespaceMeta` effect carries it (Postgres twin of
    /// [`crate::storage::get_namespace_meta_entry`]): the stored
    /// `updated_at`, never a value made up by the caller. `Ok(None)` when no
    /// row binds a standard (absent or severed).
    ///
    /// # Errors
    ///
    /// `StoreError::BackendUnavailable` on SQL failure.
    pub async fn get_namespace_meta_entry(
        &self,
        namespace: &str,
    ) -> StoreResult<Option<ai_memory_core::models::NamespaceMetaEntry>> {
        let row: Option<(Option<String>, Option<String>, DateTime<Utc>)> = sqlx::query_as(
            "SELECT standard_id, parent_namespace, updated_at FROM namespace_meta \
             WHERE namespace = $1",
        )
        .bind(namespace)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| to_store_err("get_namespace_meta_entry", e))?;
        Ok(row.and_then(|(standard_id, parent_namespace, updated_at)| {
            standard_id.map(|standard_id| ai_memory_core::models::NamespaceMetaEntry {
                namespace: namespace.to_string(),
                standard_id,
                parent_namespace,
                updated_at: updated_at.to_rfc3339(),
            })
        }))
    }

    /// v0.7.0 Provenance Gap 6 (issue #889) — keyword search with
    /// optional reciprocal `source_uri` filter. Postgres twin of
    /// [`crate::storage::search_with_source_uri`].
    ///
    /// When `source_uri` is `Some(uri)`, the full-text search is
    /// post-filtered to memories whose `source_uri` column equals the
    /// supplied value verbatim. The partial `idx_memories_source_uri`
    /// index (created at v37) covers the lookup, keeping it O(log N)
    /// over the URI-keyed subspace.
    ///
    /// Returns up to `limit` matches ordered descending by a blended
    /// score (text-rank + priority + recency).
    ///
    /// # Visibility (#3110)
    /// `ctx` drives the SAL #910 visibility gate, exactly as the pg
    /// `search` trait method and the sqlite twin enforce it: a
    /// `scope=private` row is returned only when the caller owns it
    /// (`metadata.agent_id == ctx.effective_principal()`) or is its
    /// addressed inbox recipient (`metadata.target_agent_id`), and
    /// `team` / `unit` / `org` rows only within the caller's namespace
    /// subtree. A context with `bypass_visibility` (admin / migrate /
    /// federation catch-up / GC only) sees every row.
    ///
    /// The authority for that contract is the in-process
    /// `crate::visibility::is_visible_to_caller` re-filter, NOT the SQL
    /// predicate — the SQL arm is a coarse private-row pre-filter and is
    /// wider than the predicate for non-private scopes.
    ///
    /// # Filter parity (v1.0.0 batch-2)
    /// `filter.tags_any` and `filter.agent_id` are honoured, exactly as the
    /// sqlite twin (`crate::storage::search_with_source_uri`) and the pg
    /// `search` trait method honour them. Pre-fix this method bound only
    /// `namespace/tier/since/until/source_uri/limit` and SILENTLY IGNORED both
    /// — the same defect class `search` records as fixed there only ("Prior
    /// implementation ignored `tags_any` and `agent_id` so identical calls
    /// returned different result sets on the two adapters"). Because the
    /// narrowing was dropped BEFORE `LIMIT`, a caller asking for
    /// `tags_any = ["x"]` got a page of rows that mostly do not carry the tag
    /// — wrong results, not merely extra ones.
    ///
    /// # SSOT (#3185 / #3127)
    /// This is the ONE postgres keyword-search implementation. Trait
    /// [`MemoryStoreCore::search`] is a thin wrapper (HTTP / MCP production
    /// callers land here). `source_uri` is taken from the explicit
    /// argument, falling back to [`Filter::source_uri`], so a Filter
    /// built by the HTTP compose path cannot silently drop the URI
    /// axis. `filter.since` / `filter.until` bind `created_at` (the
    /// pre-fix trait `search` dropped them — fail-open widening).
    /// Ranking is the 6-factor blend the trait method used to own,
    /// multiplied by the G7 soft-loser factor this method already
    /// applied — union of the two lanes, never a silent default
    /// change on an unfiltered call (`source_uri`/`since`/`until`
    /// default `None`).
    pub async fn search_with_source_uri(
        &self,
        ctx: &CallerContext,
        query: &str,
        filter: &Filter,
        source_uri: Option<&str>,
    ) -> StoreResult<Vec<Memory>> {
        self.search_with_source_uri_perf(ctx, query, filter, source_uri)
            .await
    }

    /// v0.7.0 Provenance Gap 6 (issue #889) — list every memory
    /// carrying the supplied `source_uri`. Postgres twin of
    /// [`crate::storage::list_by_source_uri`].
    ///
    /// Bypasses the FTS layer so callers that want the full reciprocal
    /// set ("every memory from this document") don't need to type a
    /// query. Hits the partial `idx_memories_source_uri` index
    /// directly. Pure read.
    pub async fn list_by_source_uri(
        &self,
        source_uri: &str,
        namespace: Option<&str>,
        limit: Option<usize>,
    ) -> StoreResult<Vec<Memory>> {
        let cap_usize = limit
            .unwrap_or(ai_memory_core::models::vocab::LIST_DEFAULT_CAP)
            .min(ai_memory_core::models::vocab::LIST_MAX_LIMIT);
        let cap: i64 = i64::try_from(cap_usize).unwrap_or(DEFAULT_LIST_CAP_I64);
        let rows = sqlx::query(&format!(
            "SELECT m.* FROM memories m
              WHERE m.source_uri = $1
                AND ($2::text IS NULL OR m.namespace = $2)
                {lifecycle_vis}
              ORDER BY m.created_at ASC
              LIMIT $3",
            // v1.0.0 R19/A3 (#1948) — fail-closed lifecycle allow-list.
            lifecycle_vis = ai_memory_core::models::lifecycle_visible_clause("m"),
        ))
        .bind(source_uri)
        .bind(namespace)
        .bind(cap)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("list_by_source_uri", e))?;

        // #2383 (N1) — discovery scan: skip undecryptable rows, never deny the batch.
        Ok(rows
            .iter()
            .map(Self::row_to_memory_scan)
            .collect::<StoreResult<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect())
    }

    pub(super) async fn get_inner(&self, ctx: &CallerContext, id: &str) -> StoreResult<Memory> {
        let row = sqlx::query(&SQL_SELECT_MEMORY_ROW_BY_ID)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("select by id", e))?;
        Self::finish_get_row(row, ctx, id)
    }

    /// Transaction-bound twin of [`Self::get_inner`] (`DATA-P0-3` / `#10830`):
    /// reads on `&mut *conn` so callers holding an open transaction never
    /// borrow a second connection from `self.pool`.
    pub(super) async fn get_inner_on(
        &self,
        conn: &mut sqlx::PgConnection,
        ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Memory> {
        let row = sqlx::query(&SQL_SELECT_MEMORY_ROW_BY_ID)
            .bind(id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| to_store_err("select by id", e))?;
        Self::finish_get_row(row, ctx, id)
    }

    fn finish_get_row(
        row: Option<sqlx::postgres::PgRow>,
        ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Memory> {
        match row {
            Some(r) => {
                let mem = Self::row_to_memory(&r)?;
                // Ordinary read lane (#2402): fold non-visible lifecycle
                // states (quarantined / tombstoned) into NotFound so
                // existence does not leak. Shared SQL stays unfiltered
                // so update()'s pre-read can still see those rows.
                // #910 SAL-level scope=private gate — fold permission
                // denials into NotFound so the trait does not leak
                // existence to callers that lack read permission.
                // Admin/migrate paths set `bypass_visibility`.
                if mem.lifecycle_state.is_recall_visible()
                    && (ctx.bypass_visibility
                        || ai_memory_core::visibility::is_readable_on_query(
                            &mem,
                            Some(ctx.effective_principal()),
                            Some(mem.namespace.as_str()),
                        ))
                {
                    Ok(mem)
                } else {
                    Err(StoreError::NotFound { id: id.to_string() })
                }
            }
            None => Err(StoreError::NotFound { id: id.to_string() }),
        }
    }

    pub(super) async fn list_inner(
        &self,
        ctx: &CallerContext,
        filter: &Filter,
    ) -> StoreResult<Vec<Memory>> {
        // v1.0.0 #3174 — the tenant page cap still applies, but it is no
        // longer applied in SILENCE (see `clamp_caller_limit`). This was the
        // funnel the admin export and the entity-register scan both lost data
        // through.
        let limit: i64 = crate::postgres_parity::clamp_caller_limit(
            LIST_SURFACE,
            filter.limit,
            LIST_FALLBACK_LIMIT_I64,
        );
        // #910 SAL-level scope=private gate — push the visibility
        // predicate into SQL so the row filter runs server-side and
        // the result-set size scales with what the caller can see,
        // not what exists. `metadata->>'scope'` defaults to 'private'
        // when missing (matches the CLAUDE.md NHI contract +
        // SQLite's COALESCE-to-'private' generated column).
        //
        // Admin/migrate paths set `bypass_visibility`; we pass NULL
        // as the visibility-bypass sentinel which short-circuits the
        // `(scope <> 'private' OR agent_id = caller)` test via the
        // leading `$7 IS NULL` clause.
        let caller = ctx.effective_principal();
        let caller_opt: Option<&str> = if ctx.bypass_visibility {
            None
        } else {
            Some(caller)
        };
        // #1030 (HIGH, 2026-05-21) — honor `filter.agent_id` on the
        // postgres list path. Pre-#1030 the trait's `Filter.agent_id`
        // was bound to no SQL parameter — `/api/v1/memories?agent_id=alice`
        // returned every agent's rows on postgres while sqlite filtered
        // correctly (a privacy/NHI leak + permission-by-side-effect
        // divergence between the two backends). The new $7 binding
        // matches sqlite's `db::list` shape.
        // #1473 — make the namespace filter sargable. The OR-NULL
        // optional-filter idiom `($1 IS NULL OR namespace = $1)` is
        // non-sargable under sqlx's generic prepared-statement plan:
        // the planner can't prove at plan time that `$1` is non-null,
        // so it emits a Seq Scan even when the caller passes an explicit
        // namespace — a full-table scan on every namespace-filtered
        // read. When a namespace IS supplied we emit the bare equality
        // `namespace = $1`, which the planner turns into an `Index Cond`
        // on `memories_namespace_idx`. Exact-match semantics are
        // preserved — this is equality, NOT the prefix byte-range band
        // `list_by_namespace_prefix` uses. When namespace is absent we
        // keep the OR-NULL no-op form: an unfiltered list has no index
        // to use, so the scan is unavoidable and correct.
        let ns_predicate = if filter
            .namespace
            .as_deref()
            .is_some_and(|ns| ns.starts_with(ai_memory_core::INBOX_NAMESPACE_PREFIX))
        {
            NS_FILTER_INBOX_ALIASES
        } else if filter.namespace.is_some() {
            NS_FILTER_SARGABLE
        } else {
            NS_FILTER_OPTIONAL
        };
        // v1.0.0 #2580 + v1.1.0 #10817 — conditional SQL predicates for
        // `review_due_before` (partial index `idx_memories_review_due_at`
        // requires bare `review_due_at IS NOT NULL AND review_due_at <= $N`
        // with NO `$N::text IS NULL OR ...` wrapper) and exact top-level
        // metadata string-equality pushdown (`metadata @> jsonb_build_object(...)`
        // over `memories_metadata_gin`). Both axes are emitted ONLY when set,
        // so `$1..=$9` stay fixed and optional parameters are numbered cleanly
        // starting at `$10`.
        let review_due_bind = filter.review_due_before.as_deref().map(|raw| {
            ai_memory_core::models::review_due::validate_review_due_at(raw)
                .unwrap_or_else(|_| raw.to_string())
        });
        let metadata_eq_binds = filter
            .metadata_eq
            .as_ref()
            .map(|m| (m.key.clone(), m.value.clone()));
        let (review_due_predicate, metadata_eq_predicate) =
            build_list_optional_predicates(review_due_bind.is_some(), metadata_eq_binds.is_some());
        // #1876 — thread the `Filter` OFFSET so the postgres adapter pages
        // identically to sqlite (SAL parity — both clamp LIMIT to
        // LIST_MAX_LIMIT and page PAST the first window via OFFSET). The
        // `ORDER BY ... id COLLATE "C" ASC` tiebreak (#2602) makes offset
        // paging skip/dup-free over a static source. Always bound as `$9`
        // (never conditional) so the placeholder number is stable regardless
        // of the optional predicates above.
        let offset: i64 = i64::try_from(filter.offset).unwrap_or(i64::MAX);
        // v1.0.0 #2602 — `id ASC` is the FINAL total-order tiebreak, IDENTICAL
        // to the sqlite twin (`storage::build_list_query`) + the
        // `memory_load_family` loader: `(priority, updated_at)` ties are common,
        // so without it which rows page vs fall off under LIMIT was
        // plan-/backend-dependent. `id` is `TEXT PRIMARY KEY` on postgres (NOT
        // `uuid`), and ids are NOT guaranteed to be canonical lowercase UUIDs —
        // `portability::import` preserves corpus ids verbatim and federation
        // receive applies a peer's `mem.id` verbatim with no UUID-format
        // validation, so e.g. `mem-a` vs `MEM-B` can appear. Postgres' default
        // (non-"C") collation orders such strings DIFFERENTLY from sqlite's
        // BINARY comparison, which would silently reintroduce cross-backend
        // ordering drift on the very tiebreak meant to close it (#1724
        // collation-byte-range lesson). `COLLATE "C"` pins the postgres sort to
        // byte order, identical to sqlite BINARY, on BOTH backends.
        let list_sql = format!(
            "SELECT {cols} FROM memories
             WHERE {ns_predicate}
               AND ($2::text IS NULL OR tier = $2)
               AND (expires_at IS NULL OR expires_at > NOW())
               AND ($3::timestamptz IS NULL OR created_at >= $3)
               AND ($4::timestamptz IS NULL OR created_at <= $4)
               AND (
                   $6::text IS NULL
                   OR COALESCE(metadata->>'scope', 'private') <> 'private'
                   OR metadata->>'agent_id' = $6
                   OR metadata->>'target_agent_id' = $6
                   OR (namespace = '_messages/' || $6
                       AND metadata->>'recipient_agent_id' = $6
                       AND NOT (metadata ? 'target_agent_id'))
               )
               AND ($7::text IS NULL OR metadata->>'agent_id' = $7)
               AND (
                   $8::text IS NULL
                   OR ((valid_from IS NULL OR valid_from <= $8)
                       AND (valid_until IS NULL OR valid_until > $8))
               )
               {review_due_predicate}
               {metadata_eq_predicate}
               {lifecycle_vis}
             ORDER BY priority DESC, updated_at DESC, id COLLATE \"C\" ASC
             LIMIT $5 OFFSET $9",
            // v1.0.0 R19/A3 (#1948) — fail-closed lifecycle allow-list. Also
            // covers the export egress: `export_memories` delegates to `list`.
            // v1.0.0 #2585 — explicit projection (see MEMORY_READ_COLUMNS).
            cols = MEMORY_READ_COLUMNS,
            lifecycle_vis = ai_memory_core::models::lifecycle_visible_clause(""),
        );
        // Bind optional `$10..` parameters ONLY for the predicates spliced above;
        // sqlx rejects a bind count that does not match the statement's placeholders.
        let rows = sqlx::query(&list_sql)
            .bind(filter.namespace.as_ref())
            .bind(filter.tier.as_ref().map(Tier::as_str))
            .bind(filter.since)
            .bind(filter.until)
            .bind(limit)
            .bind(caller_opt)
            .bind(filter.agent_id.as_ref())
            // v1.0.0 #1834 — claim-bitemporal AS-OF ($8); TEXT RFC3339, half-open
            // [valid_from, valid_until) END-EXCLUSIVE; NULL bounds = unbounded.
            // Canonical fixed-UTC rendering (pre-ship 3x7) so the ::text
            // comparison is exactly instant comparison.
            .bind(ai_memory_core::validate::canonical_valid_time_opt(
                filter.valid_at.as_deref(),
            ))
            // #1876 — OFFSET ($9), always bound so the placeholder number is
            // fixed; optional `review_due_before` and `metadata_eq` follow at
            // `$10` / `$10..=$11` / `$10..=$12` matching `build_list_optional_predicates`.
            .bind(offset);
        let rows = match review_due_bind {
            Some(due) => rows.bind(due),
            None => rows,
        };
        let rows = match metadata_eq_binds {
            Some((k, v)) => rows.bind(k).bind(v),
            None => rows,
        };
        let rows = rows
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("list", e))?;

        // Belt-and-suspenders: re-apply the predicate in-process so a
        // hypothetical SQL drift between the WHERE clause above and
        // the canonical Rust predicate cannot widen the visibility
        // window. Costs O(returned-rows); negligible.
        // #2383 (N1) — discovery scan: skip undecryptable rows, never deny the batch.
        let mems: Vec<Memory> = rows
            .iter()
            .map(Self::row_to_memory_scan)
            .collect::<StoreResult<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect();
        if ctx.bypass_visibility {
            return Ok(mems);
        }
        Ok(mems
            .into_iter()
            .filter(|m| {
                ai_memory_core::visibility::is_readable_on_query(
                    m,
                    Some(caller),
                    Some(m.namespace.as_str()),
                )
            })
            .collect())
    }

    pub(super) async fn list_by_namespace_prefix_inner(
        &self,
        ctx: &CallerContext,
        prefix: &str,
        limit: usize,
    ) -> StoreResult<Vec<Memory>> {
        // #9605 — enforce the SAL visibility gate on every non-admin caller
        // (parity with `SqliteStore::list_by_namespace_prefix` and
        // `PostgresStore::list`). Page in fixed chunks with deterministic
        // byte-order tiebreak (`id COLLATE "C" ASC`) until `limit` VISIBLE
        // rows are collected or the prefix range is exhausted, so invisible
        // rows owned by other principals never cause under-fill.
        const PAGE: i64 = 256;
        // PERF-07 — narrowing/widening conversions go through `TryFrom`,
        // never `as` (the file's own dominant idiom). A `usize` that cannot
        // be represented as `i64` saturates to the SAL page cap, which is
        // exactly what the old `.clamp(1, STORE_LIST_MAX_LIMIT_SAL)` produced
        // for any such value — semantics identical, silent-truncation class
        // removed.
        let max_sal = usize::try_from(STORE_LIST_MAX_LIMIT_SAL).unwrap_or(usize::MAX);
        let target_limit = limit.clamp(1, max_sal);
        let caller = ctx.effective_principal();
        // Sargable BYTE-range prefix scan on the `namespace`
        // text_pattern_ops btree (`idx_memories_namespace_path`).
        //
        // `prefix_upper_bound` computes the upper bound by BYTE arithmetic, so
        // the comparison MUST be byte-ordered. `memories.namespace` has no
        // `COLLATE "C"`, so plain `>=`/`<` use the DB default collation —
        // `en_US.utf8` (glibc linguistic) on stock postgres — which is NOT
        // byte order and silently DROPS valid children (e.g. a '9'-terminated
        // prefix excludes `<prefix>/alpha`; see #1724). We therefore use the
        // byte-comparison operators `~>=~` / `~<~` (collation-independent,
        // sargable on the text_pattern_ops index); the in-process re-filter
        // below is belt-and-suspenders.
        let upper = prefix_upper_bound(prefix);
        let mut out: Vec<Memory> = Vec::new();
        let mut offset: i64 = 0;

        loop {
            let rows = match upper {
                Some(ref upper) => {
                    sqlx::query(&format!(
                        "SELECT {cols} FROM memories
                         WHERE namespace ~>=~ $1 AND namespace ~<~ $2
                           {lifecycle_vis}
                         ORDER BY namespace USING ~<~, id COLLATE \"C\" ASC
                         LIMIT $3 OFFSET $4",
                        // v1.0.0 R19/A3 (#1948) — fail-closed lifecycle allow-list.
                        // v1.0.0 #2585 — explicit projection (see MEMORY_READ_COLUMNS).
                        cols = MEMORY_READ_COLUMNS,
                        lifecycle_vis = ai_memory_core::models::lifecycle_visible_clause(""),
                    ))
                    .bind(prefix)
                    .bind(upper)
                    .bind(PAGE)
                    .bind(offset)
                    .fetch_all(&self.pool)
                    .await
                }
                None => {
                    sqlx::query(&format!(
                        "SELECT {cols} FROM memories
                         WHERE namespace ~>=~ $1
                           {lifecycle_vis}
                         ORDER BY namespace USING ~<~, id COLLATE \"C\" ASC
                         LIMIT $2 OFFSET $3",
                        // v1.0.0 R19/A3 (#1948) — fail-closed lifecycle allow-list.
                        // v1.0.0 #2585 — explicit projection (see MEMORY_READ_COLUMNS).
                        cols = MEMORY_READ_COLUMNS,
                        lifecycle_vis = ai_memory_core::models::lifecycle_visible_clause(""),
                    ))
                    .bind(prefix)
                    .bind(PAGE)
                    .bind(offset)
                    .fetch_all(&self.pool)
                    .await
                }
            }
            .map_err(|e| to_store_err("list_by_namespace_prefix", e))?;

            let page_len = rows.len();
            // Belt-and-suspenders: re-apply the prefix + visibility predicates
            // in-process so byte-range drift or scope widening is impossible.
            // #2383 (N1) — discovery scan: skip undecryptable rows, never deny the batch.
            for row in &rows {
                let Some(m) = Self::row_to_memory_scan(row)? else {
                    continue;
                };
                if !m.namespace.starts_with(prefix) {
                    continue;
                }
                let req_ns =
                    ai_memory_core::visibility::substrate_prefix_admits_row(prefix, &m.namespace)
                        .then_some(m.namespace.as_str());
                if !ctx.bypass_visibility
                    && !ai_memory_core::visibility::is_readable_on_query(&m, Some(caller), req_ns)
                {
                    continue;
                }
                out.push(m);
                if out.len() >= target_limit {
                    return Ok(out);
                }
            }
            if i64::try_from(page_len).unwrap_or(i64::MAX) < PAGE {
                return Ok(out);
            }
            offset = offset.saturating_add(PAGE);
        }
    }

    pub(super) async fn verify_inner(
        &self,
        ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<VerifyReport> {
        // Minimal verify: confirm the row is readable and the tier +
        // timestamps parse. Integrity signatures land with the
        // provenance work on the Postgres track next sprint.
        let mem = self.get(ctx, id).await?;
        // #1624 — shared finding-checks (`store::integrity_findings`);
        // a malformed created_at is now a FINDING (parity with sqlite)
        // instead of a postgres-only IntegrityFailed hard error.
        let findings = ai_memory_sal::integrity_findings(&mem);
        // v0.9.0 G8 (#1825) — when the row carries a `cid`, load its
        // storage-internal `cid_genesis` pre-image and verify the BLAKE3
        // address (partial-corruption detection). `None` when unstamped or
        // when the pre-image was erased on forget (T7).
        let genesis: Option<Vec<u8>> = sqlx::query_scalar::<_, Option<Vec<u8>>>(
            "SELECT cid_genesis FROM memories WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("verify read cid_genesis", e))?;
        let (cid_ok, cid_mismatch) =
            ai_memory_sal::cid_verify_fields(mem.cid.as_deref(), genesis.as_deref());
        Ok(VerifyReport {
            memory_id: id.to_string(),
            integrity_ok: findings.is_empty(),
            findings,
            // v0.6.0 does NOT perform signature verification; real
            // cryptographic verify lands with Task 1.4. See #302.
            signature_verified: false,
            cid_ok,
            cid_mismatch,
        })
    }

    /// Aggregate `archived_memories` rows into the same JSON shape
    /// `db::archive_stats` returns for SQLite.
    /// v0.7.0 Wave-3 Continuation 4 (Bucket E / S44) — list every
    /// `(namespace, count)` pair across the live `memories` projection,
    /// optionally filtered to a prefix subtree. Returns the densest
    /// namespaces first; the caller is responsible for limit-trimming.
    ///
    /// Used by [`taxonomy_namespaces_via_store`] to power the
    /// hierarchical `GET /api/v1/taxonomy` walk on a postgres-backed
    /// daemon. The trait-level `list` cannot do this because it caps
    /// at 1000 rows and only matches namespaces exactly; the taxonomy
    /// walk needs prefix-match + dense-aggregate semantics that map
    /// cleanly onto a single `GROUP BY namespace` SQL query.
    pub async fn taxonomy_namespaces(
        &self,
        prefix: Option<&str>,
    ) -> StoreResult<Vec<(String, i64)>> {
        use sqlx::Row;
        let rows = if let Some(p) = prefix {
            // Match the subtree exactly OR any descendant via `<prefix>/...`.
            // The `LIKE` clause uses ESCAPE '\\' so a literal `_` or `%` in
            // the supplied prefix doesn't widen the match. Both conditions
            // are joined under a single OR for the dense-aggregate result.
            let escaped = p
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            let descendant = format!("{escaped}/%");
            sqlx::query(
                "SELECT namespace, COUNT(*) AS cnt
                 FROM memories
                 WHERE (expires_at IS NULL OR expires_at > NOW())
                   AND (namespace = $1 OR namespace LIKE $2 ESCAPE '\\')
                 GROUP BY namespace
                 ORDER BY cnt DESC, namespace ASC",
            )
            .bind(p)
            .bind(descendant)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("taxonomy_namespaces prefix", e))?
        } else {
            sqlx::query(
                "SELECT namespace, COUNT(*) AS cnt
                 FROM memories
                 WHERE (expires_at IS NULL OR expires_at > NOW())
                 GROUP BY namespace
                 ORDER BY cnt DESC, namespace ASC",
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("taxonomy_namespaces all", e))?
        };
        let mut out: Vec<(String, i64)> = Vec::with_capacity(rows.len());
        for r in rows {
            let ns: String = r.try_get("namespace").unwrap_or_default();
            let cnt: i64 = r.try_get("cnt").unwrap_or(0);
            out.push((ns, cnt));
        }
        Ok(out)
    }
}

/// Build the conditional SQL predicates for `list_inner` starting at `$10`,
/// keeping `review_due_at` sargable for PostgreSQL's partial index
/// `idx_memories_review_due_at` (no `$N::text IS NULL OR ...` wrapper) and
/// numbering `metadata_eq` placeholders consecutively without gaps.
fn build_list_optional_predicates(
    has_review_due_before: bool,
    has_metadata_eq: bool,
) -> (String, String) {
    let mut next_param = 10_usize;
    let review_due_predicate = if has_review_due_before {
        let p = next_param;
        next_param += 1;
        format!("AND review_due_at IS NOT NULL AND review_due_at <= ${p}")
    } else {
        String::new()
    };
    let metadata_eq_predicate = if has_metadata_eq {
        let p_key = next_param;
        let p_val = next_param + 1;
        format!("AND metadata @> jsonb_build_object(${p_key}::text, ${p_val}::text)")
    } else {
        String::new()
    };
    (review_due_predicate, metadata_eq_predicate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_optional_predicates_keep_review_due_partial_index_sargable() {
        // Neither optional axis set -> empty SQL predicates (9 fixed binds).
        let (rd, meq) = build_list_optional_predicates(false, false);
        assert!(rd.is_empty());
        assert!(meq.is_empty());

        // Only review_due_before -> bare partial-index predicate at $10 (no OR / IS NULL).
        let (rd, meq) = build_list_optional_predicates(true, false);
        assert_eq!(rd, "AND review_due_at IS NOT NULL AND review_due_at <= $10");
        assert!(!rd.contains("IS NULL"));
        assert!(!rd.contains(" OR "));
        assert!(meq.is_empty());

        // Only metadata_eq -> $10/$11.
        let (rd, meq) = build_list_optional_predicates(false, true);
        assert!(rd.is_empty());
        assert_eq!(
            meq,
            "AND metadata @> jsonb_build_object($10::text, $11::text)"
        );

        // Both set -> review_due_before at $10, metadata_eq shifted to $11/$12.
        let (rd, meq) = build_list_optional_predicates(true, true);
        assert_eq!(rd, "AND review_due_at IS NOT NULL AND review_due_at <= $10");
        assert_eq!(
            meq,
            "AND metadata @> jsonb_build_object($11::text, $12::text)"
        );
    }
}
