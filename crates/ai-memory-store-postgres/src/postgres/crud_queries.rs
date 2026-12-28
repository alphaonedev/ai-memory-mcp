// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use ai_memory_core::models::federation_store_dto::{
    ReflectionOrigin, reflection_origin_from_memory,
};

impl PostgresStore {
    pub(super) async fn write_durability_inner(
        &self,
    ) -> StoreResult<ai_memory_core::write_receipt::WriteDurability> {
        let cached = self
            .write_durability_cache
            .get_or_try_init(|| async {
                let (fsync, synchronous_commit): (String, String) = sqlx::query_as(
                    "SELECT current_setting('fsync'), current_setting('synchronous_commit')",
                )
                .fetch_one(&self.pool)
                .await
                .map_err(|error| to_store_err("read PostgreSQL commit durability", error))?;
                ai_memory_core::write_receipt::WriteDurability::postgres(
                    &fsync,
                    &synchronous_commit,
                )
                .map_err(|error| {
                    StoreError::Backend(ai_memory_sal::BoxBackendError::new(error.to_string()))
                })
            })
            .await?;
        Ok(cached.clone())
    }

    /// #4208 — evidence-bound route-OUT (see the trait doc).
    pub(super) async fn dequarantine_verified_inner(
        &self,
        id: &str,
        verified_inbound: &ai_memory_core::models::Memory,
    ) -> StoreResult<bool> {
        // Record-plane mutation: gated here too (#3175 parity scan).
        self.gate_record_stop().await?;
        self.dequarantine_verified_in_tx(id, verified_inbound).await
    }

    /// v1.0.0 #2402 — the AUDITED operator release (postgres twin). ONE
    /// transaction carries the guarded `UPDATE` out of `quarantined` and the
    /// `memory.dequarantined` chain row, so this backend cannot silently ship
    /// the state change without the audit — the #1552 SAL-port-fanout failure
    /// mode this method is explicitly written against.
    ///
    /// Boids item 3 R2.5 (#3266): a CONTAMINATED row is released too — the
    /// path is chosen by the state observed under `SELECT ... FOR UPDATE`,
    /// never by the caller (sqlite `operator_dequarantine` twin); see
    /// [`PostgresStore::release_contaminated_pg`].
    pub(super) async fn operator_dequarantine_inner(
        &self,
        ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<bool> {
        self.gate_record_stop().await?;
        self.operator_dequarantine_pg(ctx, id, None).await
    }

    pub(super) async fn decontaminate_subtree_inner(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        dry_run: bool,
        operator_key: Option<&ai_memory_sal::sal_quarantine::OperatorDecontaminateKey>,
    ) -> StoreResult<ai_memory_sal::sal_quarantine::SubtreeDecontaminateReport> {
        if !dry_run {
            self.gate_record_stop().await?;
        }
        self.decontaminate_subtree_pg(ctx, root_id, max_depth, dry_run, operator_key)
            .await
    }

    /// v1.0.0 #2402 — operator quarantine listing (postgres twin of
    /// [`crate::storage::list_quarantined`]). Identifying metadata only; the
    /// `content` column is deliberately not projected (it may be an at-rest
    /// seal sentinel, and a quarantined row is untrusted input).
    pub(super) async fn list_quarantined_inner(
        &self,
        namespace: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<ai_memory_core::models::QuarantinedMemory>> {
        self.list_quarantined_in_pg(namespace, None, limit).await
    }

    /// v0.7.0.1 S75 — read `MAX(version)` from the live `schema_version`
    /// table so the `/api/v1/capabilities.db_schema_version` field
    /// reflects the actual applied migration ladder rather than a
    /// hard-coded constant. Returns `0` when the table is empty (a
    /// fresh schema-init that didn't stamp any rows yet); callers
    /// that need "unknown" semantics MUST treat `0` as such. The query
    /// is a single scalar lookup so the lock window stays sub-
    /// millisecond — capability polling is fine to do per-request.
    pub(super) async fn schema_version_inner(&self) -> StoreResult<i64> {
        let v: Option<i32> = sqlx::query_scalar("SELECT MAX(version) FROM schema_version")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| to_store_err("read schema_version max", e))?;
        Ok(i64::from(v.unwrap_or(0)))
    }

    // ----- v0.7.0 Wave-3 Continuation 2 — federation surface ---------
    //
    // The Postgres path mirrors the sqlite `db::memories_updated_since`
    // + `db::insert_if_newer` contracts so the wire shape is byte-
    // identical regardless of which backend a peer runs on. Tier never
    // downgrades; `metadata.agent_id` is preserved across upsert.
    //
    // #2303 — this is the federation SEND/catch-up read path. It routes
    // every row through `Self::row_to_memory`, whose decrypt-on-envelope-
    // presence branch is load-bearing here: a sealed row must reach the
    // wire as decrypted plaintext, never the `content=""` sentinel — see
    // the `#2303` note on `row_to_memory` for the full failure mode.

    pub(super) async fn list_memories_updated_since_inner(
        &self,
        since: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<Memory>> {
        // #2718 / CB-14 / F7 — delegate to the counted variant (single
        // source of the SQL + the #2303 decrypt-on-send + #2585 explicit
        // projection) and drop the raw count.
        Ok(self
            .list_memories_updated_since_counted(since, limit)
            .await?
            .0)
    }

    /// #2488 — scalar namespace projection over the SAME
    /// `SQL_SELECT_NS_VERSION_BY_ID` shape `apply_remote_deletion` already uses
    /// internally, replacing the `SELECT *` + fail-closed-decrypt round trip the
    /// `get`-composing trait default would take. See the trait doc for the cost
    /// and erasure-denial rationale. No visibility predicate by design: the gate
    /// must observe the TRUE stored namespace, including `scope=private` rows
    /// owned by another agent.
    pub(super) async fn namespace_by_id_inner(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<String>> {
        let row = sqlx::query_as::<_, (String, i64)>(SQL_SELECT_NS_VERSION_BY_ID)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("namespace_by_id", e))?;
        Ok(row.map(|(ns, _ver)| ns))
    }

    pub(super) async fn recover_rebind_inner(
        &self,
        _ctx: &CallerContext,
        _anchor_dir: &std::path::Path,
        _req: &ai_memory_sal::sal_attest::RecoveryRequest<'_>,
        _arm: ai_memory_sal::sal_attest::RecoveryArm<'_>,
    ) -> StoreResult<ai_memory_sal::sal_attest::RecoveryOutcome> {
        self.gate_record_stop().await?;
        Err(StoreError::UnsupportedCapability {
            capability: ai_memory_sal::sal_attest::REFUSE_PG_RECOVERY_ARMED_UNSUPPORTED.to_string(),
        })
    }

    pub(super) async fn load_reflection_for_export_inner(
        &self,
        ctx: &CallerContext,
        memory_id: &str,
    ) -> StoreResult<ai_memory_sal::ReflectionExportBundle> {
        crate::postgres_parity::load_reflection_for_export(
            &self.pool,
            ctx,
            memory_id,
            Self::row_to_memory,
        )
        .await
    }

    pub(super) async fn consolidate_inner(
        &self,
        ctx: &CallerContext,
        ids: &[String],
        title: &str,
        summary: &str,
        namespace: &str,
        tier: &Tier,
        source: &str,
        consolidator_agent_id: &str,
    ) -> StoreResult<String> {
        self.consolidate_with_expected_versions(
            ctx,
            ids,
            title,
            summary,
            namespace,
            tier,
            source,
            consolidator_agent_id,
            None,
        )
        .await
    }

    /// #2860 (federation data-integrity, 5-agent vote `4d3ea1c5`) — postgres
    /// twin of `db::set_row_metadata` / `SqliteStore::set_row_metadata`.
    /// Replace one row's `metadata` jsonb in place (no `updated_at`/`version`
    /// bump) so the federated-consolidate finalize can stamp the substrate
    /// `write_signature` + provenance onto the freshly-minted row identically
    /// on both backends. `metadata` is `jsonb NOT NULL` with a
    /// `jsonb_typeof = 'object'` CHECK, so the input is cast `$1::jsonb`.
    pub(super) async fn set_row_metadata_inner(
        &self,
        _ctx: &CallerContext,
        id: &str,
        metadata_json: &str,
    ) -> StoreResult<()> {
        self.gate_record_stop().await?;
        if let Some(rt) = self.row_attest_runtime() {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("set_row_metadata begin", e))?;
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let old_mem = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                &[id],
            )
            .await?;
            let n = sqlx::query("UPDATE memories SET metadata = $1::jsonb WHERE id = $2")
                .bind(metadata_json)
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("set_row_metadata", e))?
                .rows_affected();
            if n > 0 {
                row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                    &rt,
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_MEMORIES,
                    old_mem,
                    &[id],
                )
                .await?;
            }
            tx.commit()
                .await
                .map_err(|e| to_store_err("set_row_metadata commit", e))?;
            return Ok(());
        }
        sqlx::query("UPDATE memories SET metadata = $1::jsonb WHERE id = $2")
            .bind(metadata_json)
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| to_store_err("set_row_metadata", e))?;
        Ok(())
    }

    pub(super) async fn reflect_inner(
        &self,
        ctx: &CallerContext,
        input: &ai_memory_sal::sal_reflect::ReflectInput,
        signing_key: Option<&ai_memory_security::identity::keypair::AgentKeypair>,
    ) -> Result<ai_memory_sal::sal_reflect::ReflectOutcome, ai_memory_sal::sal_reflect::ReflectError>
    {
        // Delegate to the fully-implemented inherent native-sqlx port
        // (validation → source load → depth → governance cap →
        // depth-exceeded signed_events audit → atomic memory + signed
        // reflects_on links). `signing_key` threads through to
        // `create_link_signed` so the edges land `self_signed`.
        let mut hooks = ai_memory_sal::sal_reflect::ReflectHooks::empty();
        hooks.active_keypair = signing_key;
        // #3014 — a TENANT reflect crosses the attestation posture like `store`
        // (postgres twin of the MCP `handle_reflect` gate). No caller signature
        // → refused under global-strict; else the reflection metadata is stamped
        // `attest_level="claimed"`. The curator reflection pass runs
        // `bypass_visibility` (for_admin) and is exempt.
        if !ctx.bypass_visibility {
            let mut stamped = input.clone();
            ai_memory_security::identity::attest::gate_unsigned_surface_attestation(
                &mut stamped.metadata,
            )
            .map_err(|e| ai_memory_sal::sal_reflect::ReflectError::Validation(e.to_string()))?;
            return self.reflect_with_hooks(ctx, &stamped, &hooks).await;
        }
        self.reflect_with_hooks(ctx, input, &hooks).await
    }

    pub(super) async fn get_reflection_origin_inner(
        &self,
        id: &str,
    ) -> StoreResult<Option<ReflectionOrigin>> {
        // Parity with the sqlite path: `reflection_origin` derives the
        // record from an UNSCOPED row fetch (it returns only provenance
        // metadata — peer-origin, signing agent, depth — never content),
        // so fetch the raw row directly rather than through the
        // visibility-gated `get`.
        let row = sqlx::query(&SQL_SELECT_MEMORY_ROW_BY_ID)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("select for reflection_origin", e))?;
        match row {
            Some(r) => {
                let mem = Self::row_to_memory(&r)?;
                Ok(Some(reflection_origin_from_memory(&mem)))
            }
            None => Ok(None),
        }
    }

    pub(super) async fn reown_inner(
        &self,
        ctx: &CallerContext,
        namespace: Option<&str>,
        to_id: &str,
        select: ai_memory_sal::sal_types::ReownSelect,
        dry_run: bool,
    ) -> StoreResult<ai_memory_sal::sal_types::ReownReport> {
        // #3124 R4 — gate taken HERE and in the submodule (the #3175 B8 parity
        // scan reads this file; the B7 scan reads the write site). The body
        // lives in `postgres/reown_3124.rs` (qual_10 budget).
        if !dry_run {
            self.gate_record_stop().await?;
        }
        self.reown_pg(ctx, namespace, to_id, select, dry_run).await
    }

    pub(super) async fn swarm_rewind_inner(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        dry_run: bool,
    ) -> StoreResult<ai_memory_sal::sal_types::SwarmRewindReport> {
        // Boids item 3 (#3266) — gate taken HERE and in the submodule (B7/B8).
        if !dry_run {
            self.gate_record_stop().await?;
        }
        self.swarm_rewind_pg(
            ctx,
            root_id,
            max_depth,
            target_kind,
            freeze_routine_ids,
            dry_run,
        )
        .await
    }

    pub(super) async fn swarm_rewind_with_auto_freeze_inner(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        auto_freeze_routines: bool,
        dry_run: bool,
    ) -> StoreResult<ai_memory_sal::sal_types::SwarmRewindReport> {
        if !dry_run {
            self.gate_record_stop().await?;
        }
        self.swarm_rewind_pg_with_auto_freeze(
            ctx,
            root_id,
            max_depth,
            target_kind,
            freeze_routine_ids,
            auto_freeze_routines,
            dry_run,
        )
        .await
    }

    pub(super) async fn stamp_contaminated_descendants_inner(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
    ) -> StoreResult<ai_memory_sal::sal_types::ContaminationStampReport> {
        self.gate_record_stop().await?;
        self.stamp_contaminated_descendants_for_ctx_pg(ctx, root_id, max_depth)
            .await
    }

    pub(super) async fn swarm_rewind_with_options_inner(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        dry_run: bool,
        options: &ai_memory_sal::sal_types::SwarmRewindOptions,
    ) -> StoreResult<ai_memory_sal::sal_types::SwarmRewindReport> {
        if !dry_run {
            self.gate_record_stop().await?;
        }
        self.swarm_rewind_pg_with_options(
            ctx,
            root_id,
            max_depth,
            target_kind,
            freeze_routine_ids,
            dry_run,
            options,
        )
        .await
    }

    pub(super) async fn export_memories_inner(&self) -> StoreResult<Vec<Memory>> {
        // v1.0.0 #3174 [data-loss, BLOCKING] — a DEDICATED uncapped
        // keyset-paged reader, NOT `list`.
        //
        // Pre-#3174 this built `Filter { limit: 100_000, .. }` and delegated
        // to `self.list`, whose FIRST statement is
        // `filter.limit.clamp(1, crate::storage::LIST_MAX_LIMIT)` with
        // `LIST_MAX_LIMIT = 1000`. The oversized limit was silently clamped —
        // no error, no warning, no truncation flag — so
        // `GET /api/v1/admin/export` on a postgres corpus of N > 1000 rows
        // emitted a bundle marked COMPLETE carrying at most 1000 of them,
        // while `export_links` (uncapped) carried the FULL edge set: the
        // restored corpus had dangling edges and, far worse, the operator's
        // backup silently was not a backup. The sqlite reference
        // (`crate::storage::export_all`) has always been uncapped.
        //
        // `LIST_MAX_LIMIT` is deliberately NOT raised — it is the tenant-facing
        // page cap and raising it would widen every tenant read. Instead the
        // export gets its own reader that pages by an `(created_at, id)` keyset
        // cursor until the corpus is exhausted; see
        // [`crate::store::postgres_parity::export_memories_keyset`] for the
        // predicate parity (expiry + the #1948 lifecycle allow-list) and why
        // keyset rather than OFFSET.
        //
        // #955 SECURITY-medium (Track A QC sweep, 2026-05-20) — the reader
        // applies NO scope=private visibility filter, preserving the
        // `for_admin` contract this path has always held: the only HTTP entry
        // (`handlers::admin::export_memories`) is admin-gated via
        // `require_admin`, and the export must return the FULL corpus rather
        // than silently dropping any row whose `metadata.agent_id` differs.
        crate::postgres_parity::export_memories_keyset(&self.pool, Self::row_to_memory_scan).await
    }

    pub(super) async fn export_memories_page_inner(
        &self,
        cursor: Option<&ai_memory_security::export_paging::ExportCursor>,
        limit: usize,
        as_of: DateTime<Utc>,
        namespace: Option<&str>,
    ) -> StoreResult<ai_memory_security::export_paging::ExportMemoriesPage> {
        crate::postgres_export_page::export_memories_page(
            &self.pool,
            cursor,
            limit,
            as_of,
            namespace,
            Self::row_to_memory_scan,
        )
        .await
    }

    pub(super) async fn a2a_task_transition_inner(
        &self,
        agent_id: &str,
        id: &str,
        from_states: &[&str],
        to_state: &str,
        update: &ai_memory_sal::sal_a2a::A2aTaskUpdate,
    ) -> StoreResult<bool> {
        self.gate_record_stop().await?;
        self.a2a_task_transition_pg(agent_id, id, from_states, to_state, update)
            .await
    }

    // v0.7.0 Wave-3 Continuation 3 (Phase 20) — full governance pipeline
    // on postgres: namespace inheritance walk, governance policy
    // resolution, multi-vote consensus state machine.

    pub(super) async fn build_namespace_chain_inner(
        &self,
        namespace: &str,
    ) -> StoreResult<Vec<String>> {
        // #2542 (review Finding 4) — the TRAIT method is the LOOKUP chain: it
        // follows every `parent_namespace` link, matching `SqliteStore`'s lookup
        // contract, so a display/resolution consumer gets a consistent chain on
        // both backends. Governance layering uses the entitled-parents-only view
        // via `pg_namespace_chain(.., governance = true)` (see
        // `resolve_governance_policy`), never this method.
        pg_namespace_chain(&self.pool, namespace, false).await
    }

    /// #3064 lane L-PGP family F3 — forwards to the `parity_3064` submodule
    /// (postgres.rs is at its qual_10 module-size budget, so the SQL lives
    /// beside its siblings there rather than behind a private ceiling bump).
    pub(super) async fn calibrate_confidence_report_inner(
        &self,
        ctx: &CallerContext,
        days: i64,
        now: chrono::DateTime<chrono::Utc>,
    ) -> StoreResult<ai_memory_sal::sal_signals::CalibrationReport> {
        self.calibrate_confidence_report_pg(ctx, days, now).await
    }

    // ----- v0.7.0 ARCH-2 followup (FX-C2-batch3) read-only impls --------
    //
    // sqlx-native equivalents of the legacy `db::*` free-functions.
    // Wire shape pinned byte-for-byte against the SQLite adapter by the
    // `sqlite_postgres_parity_*` tests in this file (gated on
    // `AI_MEMORY_TEST_POSTGRES_URL`).

    pub(super) async fn list_namespaces_inner(
        &self,
    ) -> StoreResult<Vec<ai_memory_core::models::NamespaceCount>> {
        let now_dt = Utc::now();
        let rows = sqlx::query(
            "SELECT namespace, COUNT(*)::BIGINT AS c FROM memories
             WHERE expires_at IS NULL OR expires_at > $1
             GROUP BY namespace
             ORDER BY c DESC, namespace ASC",
        )
        .bind(now_dt)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("list_namespaces", e))?;

        rows.iter()
            .map(|r| {
                let namespace: String = r
                    .try_get::<String, _>("namespace")
                    .map_err(|e| to_store_err(READ_NAMESPACE, e))?;
                let c: i64 = r
                    .try_get::<i64, _>("c")
                    .map_err(|e| to_store_err("read count", e))?;
                Ok(ai_memory_core::models::NamespaceCount {
                    namespace,
                    count: usize::try_from(c).unwrap_or(0),
                })
            })
            .collect()
    }

    pub(super) async fn get_taxonomy_inner(
        &self,
        namespace_prefix: Option<&str>,
        max_depth: usize,
        limit: usize,
    ) -> StoreResult<ai_memory_core::models::Taxonomy> {
        // Mirror the SQLite adapter's clamp semantics so callers see the
        // same `truncated` behavior across backends — one shared knob,
        // not a local re-declaration that can drift.
        let effective_limit = limit.min(ai_memory_core::models::vocab::TAXONOMY_MAX_LIMIT);
        let effective_depth = max_depth.min(ai_memory_core::models::MAX_NAMESPACE_DEPTH);
        let prefix = namespace_prefix.unwrap_or("");
        // #1531 L5 — escape LIKE metacharacters in the descendant
        // pattern (mirrors `taxonomy_namespaces` above and the sqlite
        // `get_taxonomy` twin) so a prefix containing a literal `%` /
        // `_` cannot over-match unrelated subtrees.
        let descendant_pattern = format!(
            "{}/%",
            prefix
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );
        let now_dt = Utc::now();

        // Total count is computed independently of the row-walk so the
        // caller-observable `total_count` stays honest under truncation.
        let total_count: i64 = if prefix.is_empty() {
            sqlx::query_scalar(
                "SELECT COUNT(*)::BIGINT FROM memories
                 WHERE expires_at IS NULL OR expires_at > $1",
            )
            .bind(now_dt)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| to_store_err("get_taxonomy total", e))?
        } else {
            sqlx::query_scalar(
                "SELECT COUNT(*)::BIGINT FROM memories
                 WHERE (expires_at IS NULL OR expires_at > $1)
                   AND (namespace = $2 OR namespace LIKE $3 ESCAPE '\\')",
            )
            .bind(now_dt)
            .bind(prefix)
            .bind(&descendant_pattern)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| to_store_err("get_taxonomy prefix total", e))?
        };

        let limit_i64: i64 = i64::try_from(effective_limit).unwrap_or(i64::MAX);
        let groups: Vec<(String, i64)> = if prefix.is_empty() {
            sqlx::query_as(
                "SELECT namespace, COUNT(*)::BIGINT FROM memories
                 WHERE expires_at IS NULL OR expires_at > $1
                 GROUP BY namespace
                 ORDER BY COUNT(*) DESC, namespace ASC
                 LIMIT $2",
            )
            .bind(now_dt)
            .bind(limit_i64)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("get_taxonomy groups", e))?
        } else {
            sqlx::query_as(
                "SELECT namespace, COUNT(*)::BIGINT FROM memories
                 WHERE (expires_at IS NULL OR expires_at > $1)
                   AND (namespace = $2 OR namespace LIKE $3 ESCAPE '\\')
                 GROUP BY namespace
                 ORDER BY COUNT(*) DESC, namespace ASC
                 LIMIT $4",
            )
            .bind(now_dt)
            .bind(prefix)
            .bind(&descendant_pattern)
            .bind(limit_i64)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("get_taxonomy prefix groups", e))?
        };

        // Re-use the SQLite adapter's tree-folding logic; it operates
        // purely on the `(namespace, count)` rows so it's backend-blind.
        // Truncation flag mirrors SQLite: walked sum < total iff the
        // LIMIT chopped some rows out.
        let total_usize = usize::try_from(total_count).unwrap_or(0);
        let group_rows: Vec<(String, usize)> = groups
            .into_iter()
            .map(|(ns, c)| (ns, usize::try_from(c).unwrap_or(0)))
            .collect();
        let walked_count: usize = group_rows.iter().map(|(_, c)| *c).sum();
        let truncated = walked_count < total_usize;
        // `effective_limit` is referenced here for symmetry with the
        // SQLite path's clamp; the actual SQL `LIMIT` already enforces
        // it. Bind to `_` to keep clippy from flagging the unused
        // local while preserving the doc-binding for future debugging.
        let _ = effective_limit;
        Ok(ai_memory_core::models::sal_pure::fold_taxonomy_groups(
            prefix,
            effective_depth,
            total_usize,
            truncated,
            group_rows,
        ))
    }

    /// v1.0.0 #2617 — O(1) liveness probe, per the trait MUST ("keep this
    /// method O(1) in corpus size and MUST NOT take a write lock").
    ///
    /// This used to run `SELECT COUNT(*)::BIGINT FROM memories` first and
    /// DISCARD the result (`let _`), described in-comment as "a cheap SELECT
    /// against the memories table". Postgres plans it as an Index Only Scan
    /// over EVERY row — measured 1.135 ms vs 0.152 ms for `SELECT 1` on a
    /// 10,724-row corpus, i.e. ~88% of the probe's database time, growing
    /// linearly. `/health` is scraped on a fixed orchestrator interval and is
    /// exempt from admission control, so at corpus scale the probe crosses
    /// the Kubernetes default `timeoutSeconds: 1` and kills HEALTHY pods —
    /// the exact failure mode #2579 closed on the sqlite twin. The count
    /// proved nothing the `SELECT 1` round-trip does not already prove
    /// (connection-pool + network liveness); its entire contribution was
    /// cost.
    ///
    /// The `EXISTS` probe keeps a real touch of the `memories` relation
    /// (so a dropped / unreadable table still fails the probe) while
    /// remaining O(1): the planner short-circuits on the first row.
    pub(super) async fn health_check_inner(&self) -> StoreResult<bool> {
        // Touches the memories relation without scanning it: `LIMIT 1`
        // inside EXISTS stops at the first row (and answers `false`
        // immediately on an empty corpus), so cost is constant in rows.
        let _: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM memories LIMIT 1)")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| to_store_err("health_check probe", e))?;
        let one: i32 = sqlx::query_scalar("SELECT 1")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| to_store_err("health_check ping", e))?;
        Ok(one == 1)
    }

    pub(super) async fn stats_inner(&self) -> StoreResult<ai_memory_core::models::Stats> {
        // Mirrors the SQLite adapter's `db::stats` shape; postgres has
        // no on-disk file path so `db_size_bytes` reports the size of
        // the `memories` table via pg_total_relation_size — best-effort
        // (returns 0 if the function call errors so stats stays callable
        // for least-privileged Postgres users).
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*)::BIGINT FROM memories")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| to_store_err("stats total", e))?;
        let total_usize = usize::try_from(total).unwrap_or(0);

        // v1.0.0 #3345 — substrate-bookkeeping share of `total`, from the SAME
        // visibility SSOT expression the sqlite twin counts with.
        let substrate: i64 = sqlx::query_scalar(&format!(
            "SELECT COUNT(*)::BIGINT FROM memories WHERE {}",
            *ai_memory_core::visibility::SQL_IS_SUBSTRATE
        ))
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("stats substrate", e))?;

        let tier_rows = sqlx::query(
            "SELECT tier, COUNT(*)::BIGINT AS c FROM memories
             GROUP BY tier ORDER BY c DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("stats by_tier", e))?;
        let by_tier: Vec<ai_memory_core::models::TierCount> = tier_rows
            .iter()
            .map(|r| {
                let tier: String = r
                    .try_get::<String, _>("tier")
                    .map_err(|e| to_store_err("read tier", e))?;
                let c: i64 = r
                    .try_get::<i64, _>("c")
                    .map_err(|e| to_store_err("read tier count", e))?;
                Ok(ai_memory_core::models::TierCount {
                    tier,
                    count: usize::try_from(c).unwrap_or(0),
                })
            })
            .collect::<StoreResult<Vec<_>>>()?;

        let ns_rows = sqlx::query(
            "SELECT namespace, COUNT(*)::BIGINT AS c FROM memories
             GROUP BY namespace ORDER BY c DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("stats by_namespace", e))?;
        let by_namespace: Vec<ai_memory_core::models::NamespaceCount> = ns_rows
            .iter()
            .map(|r| {
                let namespace: String = r
                    .try_get::<String, _>("namespace")
                    .map_err(|e| to_store_err(READ_NAMESPACE, e))?;
                let c: i64 = r
                    .try_get::<i64, _>("c")
                    .map_err(|e| to_store_err("read namespace count", e))?;
                Ok(ai_memory_core::models::NamespaceCount {
                    namespace,
                    count: usize::try_from(c).unwrap_or(0),
                })
            })
            .collect::<StoreResult<Vec<_>>>()?;

        let now_dt = Utc::now();
        let one_hour = now_dt + chrono::Duration::hours(1);
        let expiring_soon: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM memories
             WHERE expires_at IS NOT NULL AND expires_at > $1 AND expires_at <= $2",
        )
        .bind(now_dt)
        .bind(one_hour)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("stats expiring_soon", e))?;

        let links_count: i64 = sqlx::query_scalar("SELECT COUNT(*)::BIGINT FROM memory_links")
            .fetch_one(&self.pool)
            .await
            .unwrap_or(0);

        // Best-effort table size — least-privileged Postgres users may
        // lack EXECUTE on pg_total_relation_size; tolerate failure so
        // the stats endpoint stays callable.
        let db_size_bytes: i64 =
            sqlx::query_scalar("SELECT COALESCE(pg_total_relation_size('memories'), 0)::BIGINT")
                .fetch_one(&self.pool)
                .await
                .unwrap_or(0);

        // v1.0.0 #2334 (FBL-15) — LIVE count (non-expired + lifecycle-
        // visible, the boot/export definition) and the expired-awaiting-GC
        // remainder, mirroring the sqlite `db::stats` twin so the expiry
        // axis reconciles identically on both backends.
        let live: i64 = sqlx::query_scalar(&format!(
            "SELECT COUNT(*)::BIGINT FROM memories \
             WHERE (expires_at IS NULL OR expires_at > $1) {}",
            ai_memory_core::models::lifecycle_visible_clause("")
        ))
        .bind(now_dt)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("stats live", e))?;
        let expired_pending_gc: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM memories \
             WHERE expires_at IS NOT NULL AND expires_at <= $1",
        )
        .bind(now_dt)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("stats expired_pending_gc", e))?;

        Ok(ai_memory_core::models::Stats {
            total: total_usize,
            live: usize::try_from(live).unwrap_or(0),
            expired_pending_gc: usize::try_from(expired_pending_gc).unwrap_or(0),
            substrate: usize::try_from(substrate).unwrap_or(0),
            by_tier,
            by_namespace,
            expiring_soon: usize::try_from(expiring_soon).unwrap_or(0),
            links_count: usize::try_from(links_count).unwrap_or(0),
            db_size_bytes: u64::try_from(db_size_bytes).unwrap_or(0),
            // Dim violations + HNSW evictions are sqlite-only concepts;
            // postgres uses pgvector indexes which don't expose either.
            dim_violations: 0,
            index_evictions_total: 0,
            action_transition_nonces: self.count_transition_nonces().await?,
        })
    }

    pub(super) async fn find_by_title_namespace_inner(
        &self,
        title: &str,
        namespace: &str,
        viewer: Option<&str>,
    ) -> StoreResult<Option<String>> {
        // Mirror SQLite's `db::find_by_title_namespace`: the occupant the
        // `viewer` may READ on both axes (#3690 / #3695 / #3696), through THE
        // ONE admission predicate; "no such row" → `Ok(None)`, not an error.
        Ok(pg_title_slot_holder(&self.pool, title, namespace, viewer)
            .await
            .map_err(|e| to_store_err("find_by_title_namespace", e))?
            .filter(|h| h.admission == ai_memory_core::models::TitleSlotAdmission::Occupied)
            .map(|h| h.id))
    }
}
