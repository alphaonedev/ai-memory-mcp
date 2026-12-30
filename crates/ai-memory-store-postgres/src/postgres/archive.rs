// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// v1.0.0 #2887 — RESTORE-SAFE atomic re-store for the reversible rollback
    /// paths (autonomy `reverse_rollback_entry_store`, curator
    /// `rollback_consolidation`). Since #2894 a restore onto a consolidation
    /// tombstone re-opens the row to the snapshot's visible lifecycle (the ONE
    /// re-open predicate, shared with sqlite), so the restored original is
    /// recallable. Delegates to the shared
    /// [`Self::store_with_embedding_inner`] with `embedding = None` under the
    /// [`crate::storage::InsertConflictArm::RestoreSameId`] CAS, so a same-id
    /// restore merges and a DIFFERENT-id owner of `(title, namespace)` is refused
    /// with [`StoreError::Conflict`] WITHOUT clobbering the foreign row.
    ///
    /// **NOT the id-keyed `archive_restore` path.** The rollback restore is
    /// exactly the `store()`-shaped write these callers do today — an upsert on
    /// the `(title, namespace)` UNIQUE key, NOT an `ON CONFLICT (id)` archive
    /// re-hydrate. Routing it through the embed funnel with `embedding = None` is
    /// byte-equivalent to today's `store()`-based rollback restore: `store()`
    /// writes no embedding either, and the DO UPDATE arm's
    /// `embedding = COALESCE(EXCLUDED.embedding, memories.embedding)` keeps the
    /// existing vector when `EXCLUDED.embedding` is NULL — the backfill sweep
    /// regenerates any embedding from the durable text. No vector is dropped
    /// relative to the pre-#2887 path.
    pub(super) async fn restore_or_conflict_inner(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
    ) -> StoreResult<String> {
        self.store_with_embedding_inner(
            ctx,
            memory,
            None,
            None,
            ai_memory_sal::sal_types::InsertConflictArm::RestoreSameId,
            None,
        )
        .await
    }

    /// #4447 — `archives[]` with the in-transaction peer-scope re-check.
    pub(super) async fn apply_remote_archive_authorized_inner(
        &self,
        ctx: &CallerContext,
        id: &str,
        authorize_stored: ai_memory_sal::sal_types::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        self.gate_record_stop().await?;
        self.apply_remote_archive_pg_with(ctx, id, Some(authorize_stored))
            .await
    }

    // v0.7.0 Wave-3 Continuation 3 — lifecycle write paths on postgres.

    pub(super) async fn forget_inner(
        &self,
        ctx: &CallerContext,
        namespace: Option<&str>,
        pattern: Option<&str>,
        tier: Option<&Tier>,
        archive: bool,
    ) -> StoreResult<usize> {
        self.forget_returning_ids(ctx, namespace, pattern, tier, archive)
            .await
            .map(|ids| ids.len())
    }

    pub(super) async fn forget_distinct_namespaces_inner(
        &self,
        pattern: Option<&str>,
        tier: Option<&Tier>,
    ) -> StoreResult<Vec<String>> {
        // #1849 (CWE-862) — DISTINCT namespaces of the forget match set,
        // NON-owner-scoped (admin path). Mirrors the [`forget`] DELETE
        // predicate EXACTLY (#2312: the same token-AND
        // `tsv @@ plainto_tsquery` match + tier filter) but omits the
        // namespace predicate (this is only consulted on a
        // `namespace = None` cross-namespace forget) and SELECTs DISTINCT
        // namespace with NO LIMIT — so the HTTP gate sees every governed
        // namespace, including any whose rows would sort past the #1602
        // preview cap. 5-agent vote 4d3ea1c5.
        let tier_str = tier.map(|t| t.as_str().to_string());
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT DISTINCT namespace FROM memories
             WHERE ($1::text IS NULL OR tier = $1)
               AND ($2::text IS NULL
                    OR tsv @@ plainto_tsquery('english', $2))",
        )
        .bind(tier_str.as_deref())
        .bind(pattern)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("forget_distinct_namespaces", e))?;
        Ok(rows.into_iter().map(|(ns,)| ns).collect())
    }

    pub(super) async fn archive_purge_inner(
        &self,
        ctx: &CallerContext,
        older_than: ai_memory_core::validate::RetentionDays,
    ) -> StoreResult<usize> {
        // #9945 — the body (and the #936 owner gate) lives in
        // `postgres/archive_purge_9945.rs`.
        self.archive_purge_bounded(
            ctx,
            ai_memory_core::validate::ArchivePurgeBound::OlderThan(older_than),
        )
        .await
    }

    /// FX-C2-batch5 — list archived memories via the SAL trait.
    /// Delegates to the inherent `list_archived_pg` (renamed from
    /// `list_archived` so the trait method can land in the
    /// `impl MemoryStore for PostgresStore` block without a name
    /// collision). External callers that previously reached for the
    /// inherent through `list_archived_via_store` continue to work
    /// because the helper now calls `list_archived_pg` under the hood.
    pub(super) async fn list_archived_inner(
        &self,
        namespace: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> StoreResult<Vec<serde_json::Value>> {
        self.list_archived_pg(namespace, limit, offset).await
    }
    /// Project the `archived_memories` table into the same wire shape
    /// `db::list_archived` produces for SQLite. Tags are stored as a
    /// JSONB array and remain a structured JSON array on the wire.
    ///
    /// ARCH-2 FX-C2-batch5 (2026-05-27): renamed from `list_archived`
    /// to `list_archived_pg` so the SAL trait method
    /// `MemoryStore::list_archived` can land on the trait impl block
    /// without a name collision. The trait impl delegates to this
    /// inherent helper.
    pub(super) async fn list_archived_pg(
        &self,
        namespace: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> StoreResult<Vec<serde_json::Value>> {
        // v1.0.0 #3174 (fold-in) — a silent clamp here is worse than on the
        // live surfaces: `list_archived` is what an operator reads to decide
        // whether an archived row still exists before purging. It now WARNs
        // when it truncates (this path pages via `offset`, so the caller has a
        // real way to get the rest).
        let limit_i: i64 = crate::postgres_parity::clamp_caller_limit(
            LIST_ARCHIVED_SURFACE,
            limit,
            ARCHIVED_LIST_FALLBACK_I64,
        );
        let offset_i: i64 = i64::try_from(offset).unwrap_or(i64::MAX);
        // v1.0.0 #2578 — sargable namespace split, the #1473 treatment `list`
        // already had. The OR-NULL optional-filter idiom
        // `($1 IS NULL OR namespace = $1)` is NON-SARGABLE: the planner
        // cannot prove `$1` is non-null at plan time, so under the GENERIC
        // plan sqlx's prepared statements settle into it keeps walking
        // `archived_memories_archived_at_idx` backwards and filtering, and
        // the new v88 `idx_archived_ns_archived_at` composite is never used
        // at all. Measured on a 200k-row archive with realistic
        // multi-tenant skew (one tenant archived long ago, one archiving
        // now), forced generic plan, namespace-scoped LIMIT 20:
        //
        //   OR-NULL   47.912 ms  (Index Scan Backward, Rows Removed by
        //                         Filter: 180,000)
        //   sargable   0.062 ms  (Index Scan using idx_archived_ns_archived_at,
        //                         Index Cond: namespace = $1)      -> 772x
        //
        // Exact-match semantics are unchanged — this is the same equality,
        // just not hidden behind an OR the planner must treat as opaque.
        // The `None` arm keeps the no-op form: an unfiltered archive list
        // has no namespace to seek on and `archived_memories_archived_at_idx`
        // already serves it sort-free.
        let ns_predicate =
            if namespace.is_some_and(|ns| ns.starts_with(ai_memory_core::INBOX_NAMESPACE_PREFIX)) {
                NS_FILTER_INBOX_ALIASES
            } else if namespace.is_some() {
                ARCHIVED_NS_FILTER_SARGABLE
            } else {
                ARCHIVED_NS_FILTER_OPTIONAL
            };
        let rows = sqlx::query(&format!(
            "SELECT id, tier, namespace, title, content, tags, priority, confidence, \
             source, access_count, created_at, updated_at, last_accessed_at, \
             expires_at, archived_at, archive_reason, metadata, \
             reflection_depth, memory_kind, entity_id, persona_version, \
             citations, source_uri, source_span, confidence_source, \
             confidence_signals, confidence_decayed_at, version, \
             atomised_into, atom_of, mentioned_entity_id \
             FROM archived_memories \
             WHERE {ns_predicate} \
             ORDER BY archived_at DESC \
             LIMIT $2 OFFSET $3"
        ))
        .bind(namespace)
        .bind(limit_i)
        .bind(offset_i)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("list archived memories", e))?;

        // v0.7.0 #1080 (SR-2 #3, MEDIUM) — propagate row-decode
        // errors instead of substituting silent defaults. Pre-#1080
        // every column decode used `.unwrap_or(default)` /
        // `.unwrap_or_else(|_| <fake>)`, which on any sqlx decode
        // failure (schema drift, NULL where NOT NULL was expected,
        // JSONB shape drift) silently minted fake column values and
        // serialised them into the audit-trail-facing payload. The
        // SQLite-side `list_archived` propagates via `?` — the
        // postgres adapter must match. NOT NULL columns
        // (id/tier/namespace/title/content/tags/priority/
        // confidence/source/access_count/created_at/updated_at/
        // archived_at/archive_reason/metadata) hard-propagate;
        // genuinely-nullable columns (last_accessed_at, expires_at)
        // decode as Option<T>.
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            use sqlx::Row;
            let tags_jsonb: serde_json::Value = row
                .try_get("tags")
                .map_err(|e| to_store_err("list_archived tags decode", e))?;
            let metadata: serde_json::Value = row
                .try_get("metadata")
                .map_err(|e| to_store_err("list_archived metadata decode", e))?;
            let last_accessed_at: Option<DateTime<Utc>> = row
                .try_get(field_names::LAST_ACCESSED_AT)
                .map_err(|e| to_store_err("list_archived last_accessed_at decode", e))?;
            let expires_at: Option<DateTime<Utc>> = row
                .try_get(field_names::EXPIRES_AT)
                .map_err(|e| to_store_err("list_archived expires_at decode", e))?;
            let archived_at: DateTime<Utc> = row
                .try_get(field_names::ARCHIVED_AT)
                .map_err(|e| to_store_err("list_archived archived_at decode", e))?;
            let created_at: DateTime<Utc> = row
                .try_get(field_names::CREATED_AT)
                .map_err(|e| to_store_err("list_archived created_at decode", e))?;
            let updated_at: DateTime<Utc> = row
                .try_get(field_names::UPDATED_AT)
                .map_err(|e| to_store_err("list_archived updated_at decode", e))?;
            let id: String = row
                .try_get("id")
                .map_err(|e| to_store_err("list_archived id decode", e))?;
            let tier: String = row
                .try_get("tier")
                .map_err(|e| to_store_err("list_archived tier decode", e))?;
            let namespace: String = row
                .try_get("namespace")
                .map_err(|e| to_store_err("list_archived namespace decode", e))?;
            let title: String = row
                .try_get("title")
                .map_err(|e| to_store_err("list_archived title decode", e))?;
            let content: String = row
                .try_get("content")
                .map_err(|e| to_store_err("list_archived content decode", e))?;
            let priority: i32 = row
                .try_get("priority")
                .map_err(|e| to_store_err("list_archived priority decode", e))?;
            let confidence: f64 = row
                .try_get(field_names::CONFIDENCE)
                .map_err(|e| to_store_err("list_archived confidence decode", e))?;
            let source: String = row
                .try_get("source")
                .map_err(|e| to_store_err("list_archived source decode", e))?;
            let access_count: i64 = row
                .try_get(field_names::ACCESS_COUNT)
                .map_err(|e| to_store_err("list_archived access_count decode", e))?;
            let archive_reason: String = row
                .try_get(field_names::ARCHIVE_REASON)
                .map_err(|e| to_store_err("list_archived archive_reason decode", e))?;
            // #1637 — the v49 columns (in the table since #1025; restore
            // was lossless but the LISTING projection hid them). All
            // nullable per the v49 additive migration; decode failures
            // hard-propagate per the #1080 posture.
            let reflection_depth: Option<i32> = row
                .try_get(field_names::REFLECTION_DEPTH)
                .map_err(|e| to_store_err("list_archived reflection_depth decode", e))?;
            let memory_kind: Option<String> = row
                .try_get(field_names::MEMORY_KIND)
                .map_err(|e| to_store_err("list_archived memory_kind decode", e))?;
            let entity_id: Option<String> = row
                .try_get("entity_id")
                .map_err(|e| to_store_err("list_archived entity_id decode", e))?;
            let persona_version: Option<i32> = row
                .try_get(field_names::PERSONA_VERSION)
                .map_err(|e| to_store_err("list_archived persona_version decode", e))?;
            let citations: Option<String> = row
                .try_get("citations")
                .map_err(|e| to_store_err("list_archived citations decode", e))?;
            let source_uri: Option<String> = row
                .try_get(field_names::SOURCE_URI)
                .map_err(|e| to_store_err("list_archived source_uri decode", e))?;
            let source_span: Option<String> = row
                .try_get(field_names::SOURCE_SPAN)
                .map_err(|e| to_store_err("list_archived source_span decode", e))?;
            let confidence_source: Option<String> = row
                .try_get(field_names::CONFIDENCE_SOURCE)
                .map_err(|e| to_store_err("list_archived confidence_source decode", e))?;
            let confidence_signals: Option<String> =
                row.try_get(field_names::CONFIDENCE_SIGNALS)
                    .map_err(|e| to_store_err("list_archived confidence_signals decode", e))?;
            let confidence_decayed_at: Option<String> = row
                .try_get(field_names::CONFIDENCE_DECAYED_AT)
                .map_err(|e| to_store_err("list_archived confidence_decayed_at decode", e))?;
            let version: Option<i64> = row
                .try_get("version")
                .map_err(|e| to_store_err("list_archived version decode", e))?;
            let atomised_into: Option<i32> = row
                .try_get(field_names::ATOMISED_INTO)
                .map_err(|e| to_store_err("list_archived atomised_into decode", e))?;
            let atom_of: Option<String> = row
                .try_get(field_names::ATOM_OF)
                .map_err(|e| to_store_err("list_archived atom_of decode", e))?;
            let mentioned_entity_id: Option<String> = row
                .try_get(field_names::MENTIONED_ENTITY_ID)
                .map_err(|e| to_store_err("list_archived mentioned_entity_id decode", e))?;
            out.push(serde_json::json!({
                "id": id,
                "tier": tier,
                "namespace": namespace,
                "title": title,
                "content": content,
                "tags": tags_jsonb,
                "priority": priority,
                (field_names::CONFIDENCE): confidence,
                "source": source,
                (field_names::ACCESS_COUNT): access_count,
                (field_names::CREATED_AT): created_at.to_rfc3339(),
                (field_names::UPDATED_AT): updated_at.to_rfc3339(),
                (field_names::LAST_ACCESSED_AT): last_accessed_at.map(|d| d.to_rfc3339()),
                (field_names::EXPIRES_AT): expires_at.map(|d| d.to_rfc3339()),
                (field_names::ARCHIVED_AT): archived_at.to_rfc3339(),
                (field_names::ARCHIVE_REASON): archive_reason,
                "metadata": metadata,
                (field_names::REFLECTION_DEPTH): reflection_depth.unwrap_or(0),
                (field_names::MEMORY_KIND): memory_kind,
                "entity_id": entity_id,
                (field_names::PERSONA_VERSION): persona_version,
                "citations": citations
                    .and_then(|c| serde_json::from_str::<serde_json::Value>(&c).ok())
                    .unwrap_or_else(|| serde_json::json!([])),
                (field_names::SOURCE_URI): source_uri,
                (field_names::SOURCE_SPAN): source_span
                    .and_then(|c| serde_json::from_str::<serde_json::Value>(&c).ok()),
                (field_names::CONFIDENCE_SOURCE): confidence_source,
                (field_names::CONFIDENCE_SIGNALS): confidence_signals
                    .and_then(|c| serde_json::from_str::<serde_json::Value>(&c).ok()),
                (field_names::CONFIDENCE_DECAYED_AT): confidence_decayed_at,
                "version": version.unwrap_or(1),
                (field_names::ATOMISED_INTO): atomised_into,
                (field_names::ATOM_OF): atom_of,
                (field_names::MENTIONED_ENTITY_ID): mentioned_entity_id,
            }));
        }
        Ok(out)
    }

    pub(super) async fn archive_stats_pg(&self) -> StoreResult<serde_json::Value> {
        use sqlx::Row;
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM archived_memories")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| to_store_err("archive stats total", e))?;

        let by_namespace_rows = sqlx::query(
            "SELECT namespace, COUNT(*) AS cnt FROM archived_memories \
             GROUP BY namespace ORDER BY cnt DESC, namespace ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("archive stats by_namespace", e))?;
        let mut by_namespace = Vec::with_capacity(by_namespace_rows.len());
        for r in by_namespace_rows {
            let ns: String = r.try_get("namespace").unwrap_or_default();
            let cnt: i64 = r.try_get("cnt").unwrap_or(0);
            by_namespace.push(serde_json::json!({
                "namespace": ns,
                "count": cnt,
            }));
        }

        Ok(serde_json::json!({
            "archived_total": total,
            (field_names::BY_NAMESPACE): by_namespace,
        }))
    }
}
