// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// v1.0.0 #2167 §5 pg twin — one-time boot ADOPTION of legacy
    /// NULL-space rows on a postgres-backed corpus. The exact twin of the
    /// sqlite [`crate::storage::adopt_legacy_embedding_space`]; without it a
    /// postgres fleet upgraded to v84 would PERMANENTLY exclude its entire
    /// pre-existing embedded corpus from semantic recall (every legacy row
    /// is `embedding_space NULL`, which the S4 recall predicate `AND
    /// embedding_space = $fp` drops) with no heal and no operator signal.
    ///
    /// Stamps `embedding_space = active_fp` onto every embedded row that
    /// carries NO provenance yet (`embedding_space IS NULL`) AND whose
    /// dimensionality matches the active embedder, on both `memories` and
    /// `archived_memories`. Returns the number of `memories` rows stamped.
    ///
    /// **The §5 guards are preserved EXACTLY (a weakened guard = silent
    /// adoption of a foreign vector = corruption):**
    /// - **[G1]** the caller (`embedding_space_boot_maintenance`) invokes
    ///   this ONLY when [`crate::hnsw::strict_embed_model_match_enabled`] is
    ///   OFF — a strict operator demands explicit `reembed --stamp-only`
    ///   attestation, so auto-adoption never runs.
    /// - **[G2]** if ANY embedded row already carries a NON-NULL
    ///   `embedding_space` that differs from `active_fp`, the corpus has
    ///   demonstrated multi-space history and this REFUSES (returns
    ///   `Ok(0)`, stamps nothing) — those NULL rows stay excluded until
    ///   `reembed` (which re-derives them from the durable text).
    ///
    /// **Dim gate — `vector_dims(embedding)`, NOT the `embedding_dim`
    /// column.** pgvector stores every vector in the column's declared
    /// dimension, and legacy rows may carry a NULL `embedding_dim` scalar
    /// even with a valid vector — gating on that nullable column would
    /// WRONGLY exclude legacy rows from the no-nuke stamp (the exact defect
    /// #2179 describes). `vector_dims(embedding)` reads the authoritative
    /// per-row dimensionality, so a genuine same-dim swap-back corpus is
    /// still [G2]-protected while a homogeneous legacy corpus is fully
    /// adopted.
    ///
    /// Monotone (NULL→fp only, never overwrites a stamp), idempotent
    /// (post-adoption `{embedding NOT NULL, space NULL}` shrinks toward
    /// empty), best-effort at the call site.
    ///
    /// # Errors
    ///
    /// Bubbles the sqlx error from the [G2] guard probe or either UPDATE.
    pub async fn adopt_legacy_embedding_space(
        &self,
        active_fp: &str,
        active_dim: usize,
    ) -> StoreResult<usize> {
        self.gate_record_stop().await?;
        // [G2] — refuse if any embedded row already carries a DIFFERENT
        // stamp (a corpus with demonstrated multi-space history never
        // auto-adopts; its NULL rows stay excluded until explicit
        // attestation). Byte-for-byte the sqlite [G2] EXISTS probe.
        let mismatched: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM memories \
             WHERE embedding_space IS NOT NULL AND embedding_space != '' \
               AND embedding_space != $1)",
        )
        .bind(active_fp)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("adopt_legacy_embedding_space g2 probe", e))?;
        if mismatched {
            tracing::warn!(
                active_space = %active_fp,
                "embedding-space adoption REFUSED (pg): corpus has demonstrated multi-space \
                 history ([G2]). NULL-space rows self-heal on the serve-boot backfill (re-derived \
                 from durable text); heal the FOREIGN-stamped rows with the opt-in \
                 AI_MEMORY_PG_HEAL_FOREIGN_SPACE=1 knob (the `ai-memory reembed` CLI is sqlite-only)"
            );
            return Ok(0);
        }
        let dim_i32 = i32::try_from(active_dim).unwrap_or(i32::MAX);
        // Stamp NULL→fp for dim-matching embedded rows on BOTH tables. The
        // archived twin keeps archive→restore round-trips in-space lossless.
        // (`embedding_space` is not an attested column, so arming the tx GUC
        // lets the per-row guard pass cleanly without altering row digests.)
        let stamped = if self.row_attest_runtime().is_some() {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("adopt_legacy_embedding_space begin", e))?;
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let n = sqlx::query(&format!(
                "UPDATE memories SET embedding_space = $1 \
                     WHERE embedding IS NOT NULL \
                       AND {} \
                       AND vector_dims(embedding) = $2",
                ai_memory_sal::sal_sql_consts::SQL_FRAGMENT_EMBEDDING_SPACE_UNATTRIBUTED
            ))
            .bind(active_fp)
            .bind(dim_i32)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("adopt_legacy_embedding_space memories", e))?
            .rows_affected();
            let _archived = sqlx::query(&format!(
                "UPDATE archived_memories SET embedding_space = $1 \
                     WHERE embedding IS NOT NULL \
                       AND {} \
                       AND vector_dims(embedding) = $2",
                ai_memory_sal::sal_sql_consts::SQL_FRAGMENT_EMBEDDING_SPACE_UNATTRIBUTED
            ))
            .bind(active_fp)
            .bind(dim_i32)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("adopt_legacy_embedding_space archived", e))?;
            tx.commit()
                .await
                .map_err(|e| to_store_err("adopt_legacy_embedding_space commit", e))?;
            n
        } else {
            let n = sqlx::query(&format!(
                "UPDATE memories SET embedding_space = $1 \
                     WHERE embedding IS NOT NULL \
                       AND {} \
                       AND vector_dims(embedding) = $2",
                ai_memory_sal::sal_sql_consts::SQL_FRAGMENT_EMBEDDING_SPACE_UNATTRIBUTED
            ))
            .bind(active_fp)
            .bind(dim_i32)
            .execute(&self.pool)
            .await
            .map_err(|e| to_store_err("adopt_legacy_embedding_space memories", e))?
            .rows_affected();
            let _archived = sqlx::query(&format!(
                "UPDATE archived_memories SET embedding_space = $1 \
                     WHERE embedding IS NOT NULL \
                       AND {} \
                       AND vector_dims(embedding) = $2",
                ai_memory_sal::sal_sql_consts::SQL_FRAGMENT_EMBEDDING_SPACE_UNATTRIBUTED
            ))
            .bind(active_fp)
            .bind(dim_i32)
            .execute(&self.pool)
            .await
            .map_err(|e| to_store_err("adopt_legacy_embedding_space archived", e))?;
            n
        };
        let stamped = usize::try_from(stamped).unwrap_or(usize::MAX);
        if stamped > 0 {
            tracing::warn!(
                adopted_rows = stamped,
                space = %active_fp,
                "embedding-space adoption (pg) stamped {stamped} legacy NULL-space row(s) with \
                 the active fingerprint (§5 one-time boot adoption)"
            );
        } else {
            tracing::info!(
                space = %active_fp,
                "embedding-space adoption (pg) ran: no legacy NULL-space dim-matching rows to stamp"
            );
        }
        Ok(stamped)
    }

    /// v1.0.0 #2167 §6 pg twin — distinct embedding-space census over the
    /// embedded `memories` corpus (mirrors the sqlite
    /// [`crate::storage::distinct_embedding_spaces`]). Returns `(space,
    /// count)` pairs (NULL space = legacy/unverified) ordered NULL-first.
    ///
    /// # Errors
    ///
    /// Bubbles the sqlx error from the aggregate query.
    pub async fn distinct_embedding_spaces(&self) -> StoreResult<Vec<(Option<String>, u64)>> {
        let rows = sqlx::query(
            "SELECT embedding_space, COUNT(*) AS c FROM memories \
             WHERE embedding IS NOT NULL \
             GROUP BY embedding_space \
             ORDER BY embedding_space IS NOT NULL, embedding_space",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("distinct_embedding_spaces", e))?;
        rows.iter()
            .map(|r| {
                let space: Option<String> = r
                    .try_get("embedding_space")
                    .map_err(|e| to_store_err("read census space", e))?;
                let count: i64 = r
                    .try_get("c")
                    .map_err(|e| to_store_err("read census count", e))?;
                Ok((space, u64::try_from(count).unwrap_or(0)))
            })
            .collect()
    }

    /// v1.0.0 #2167 §5 + §6 pg twin — the shared boot maintenance run at the
    /// pg-backed `serve` boot site (the postgres equivalent of the sqlite
    /// [`crate::storage::embedding_space_boot_maintenance`]). Runs
    /// adopt→census in the load-bearing order; best-effort + idempotent (it
    /// swallows errors into a WARN — a transient DB fault degrades to a
    /// skipped heal, never an abort; recall then treats NULL/foreign rows as
    /// excluded, which is safe + degraded).
    /// 1. **§5 adoption** — unless strict mode
    ///    ([`crate::hnsw::strict_embed_model_match_enabled`], [G1]) is on,
    ///    stamp legacy NULL-space dim-matching rows with `active_fp` (the
    ///    [G2]-guarded [`Self::adopt_legacy_embedding_space`]).
    /// 2. **§6 census** — diff [`Self::distinct_embedding_spaces`] against
    ///    `active_fp`; emit ONE loud WARN naming the per-space counts + the
    ///    heal command when any non-active / NULL space carries rows, so a
    ///    postgres fleet upgrade is NEVER a silent semantic-recall outage.
    pub async fn embedding_space_boot_maintenance(&self, active_fp: &str, active_dim: usize) {
        // §5 adoption — [G1] strict off.
        if ai_memory_core::models::embedding_contract::strict_embed_model_match_enabled() {
            tracing::info!(
                active_space = %active_fp,
                "#2167 (pg): strict embed-model-match mode ON — skipping legacy NULL-space \
                 adoption ([G1]). On postgres, NULL-space rows still self-heal via the serve-boot \
                 backfill (re-derived from durable text); heal FOREIGN-stamped rows with the \
                 opt-in AI_MEMORY_PG_HEAL_FOREIGN_SPACE=1 knob (the `ai-memory reembed` CLI is \
                 sqlite-only)"
            );
        } else if let Err(e) = self
            .adopt_legacy_embedding_space(active_fp, active_dim)
            .await
        {
            tracing::warn!(
                err = %e,
                "#2167 (pg): embedding-space boot adoption failed (best-effort); legacy \
                 NULL-space rows stay excluded from semantic recall until reembed"
            );
        }
        // §6 census — loud WARN on any heterogeneity.
        match self.distinct_embedding_spaces().await {
            Ok(census) => {
                let mut reembed_pending: u64 = 0;
                let mut foreign_or_null: Vec<String> = Vec::new();
                for (space, count) in &census {
                    let is_active = space.as_deref() == Some(active_fp);
                    if !is_active {
                        reembed_pending = reembed_pending.saturating_add(*count);
                        let label = space.as_deref().unwrap_or("<null/unverified>");
                        foreign_or_null.push(format!("{label}={count}"));
                    }
                }
                if reembed_pending > 0 {
                    // v1.0.0 #2183 — HONEST heal guidance: `ai-memory reembed`
                    // is sqlite-only and does NOT operate on a postgres corpus,
                    // so it is NOT named here. NULL-space rows self-heal via the
                    // serve-boot backfill (which re-derives them from durable
                    // text and stamps the active space). FOREIGN-stamped rows
                    // (a same-dim model swap) heal via the opt-in, paced
                    // `AI_MEMORY_PG_HEAL_FOREIGN_SPACE=1` knob, which widens the
                    // same backfill sweep to re-derive them too.
                    tracing::warn!(
                        active_space = %active_fp,
                        reembed_pending,
                        census = %foreign_or_null.join(", "),
                        "#2167 embedding-space census (pg): {reembed_pending} embedded row(s) are \
                         NOT in the active space [{}] — they are excluded from semantic scoring \
                         (still keyword-recallable). NULL-space rows self-heal on the serve-boot \
                         backfill (re-derived from durable text). To heal FOREIGN-stamped rows \
                         (after a same-dim model swap), set AI_MEMORY_PG_HEAL_FOREIGN_SPACE=1 so \
                         the paced backfill sweep re-derives them too (the `ai-memory reembed` CLI \
                         is sqlite-only and does NOT run on postgres)",
                        foreign_or_null.join(", ")
                    );
                }
            }
            Err(e) => {
                tracing::warn!(err = %e, "#2167 (pg): embedding-space boot census query failed");
            }
        }
    }

    /// v1.0.0 (#3172) — postgres twin of
    /// [`crate::storage::schema_integrity::enforce_lineage_watermarks`]. The
    /// SCHEMA-masks-DATA-LOSS gate for APPEND-ONLY bootstrap relations
    /// (`agent_lineage`): postgres replays `INIT_SCHEMA`'s `CREATE TABLE IF NOT
    /// EXISTS` on EVERY connect, so a DROPPED lineage relation is silently
    /// re-created EMPTY exactly as on sqlite. Runs AFTER the bootstrap DDL +
    /// ladder on every non-hatched connect, under the bootstrap advisory lock
    /// (so concurrent daemons cannot race the mark), reusing the SAME pure
    /// classifier + refusal message so both backends fail closed identically.
    ///
    /// A live count below a previously-recorded mark is unambiguous append-only
    /// loss → refuse (fail closed by default);
    /// `AI_MEMORY_ALLOW_LINEAGE_REGRESSION` is the explicit-intent override that
    /// acknowledges the loss, resets the mark, and proceeds. `to_regclass` NULL
    /// (relation absent) reads as 0 live rows — the empty-recreate outcome —
    /// never coerced from a failed read.
    ///
    /// # Errors
    ///
    /// Returns `StoreError::IntegrityFailed` on a detected regression without
    /// the override, or `StoreError::BackendUnavailable` on any probe / count /
    /// read / write failure (fail closed — unreadable is never coerced to 0).
    pub(super) async fn enforce_lineage_watermarks(&self) -> StoreResult<()> {
        use ai_memory_sal::sal_schema::{
            WATERMARKED_RELATIONS, WatermarkVerdict, classify_watermark, lineage_loss_message,
        };
        for relation in WATERMARKED_RELATIONS {
            let regclass: Option<String> = sqlx::query_scalar("SELECT to_regclass($1)::text")
                .bind(relation.name)
                .fetch_one(&self.pool)
                .await
                .map_err(|e| to_store_err("probe watermarked relation presence", e))?;
            // The relation name is a compile-time SSOT const, never caller
            // input; postgres cannot bind an identifier, so interpolation here
            // is not an injection surface.
            let current: i64 = if regclass.is_some() {
                sqlx::query_scalar(&format!("SELECT COUNT(*)::bigint FROM {}", relation.name))
                    .fetch_one(&self.pool)
                    .await
                    .map_err(|e| to_store_err("count watermarked relation rows", e))?
            } else {
                0
            };
            let stored: Option<i64> = sqlx::query_scalar(
                "SELECT high_water FROM lineage_integrity_watermark WHERE relation = $1",
            )
            .bind(relation.name)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("read lineage high-water mark", e))?;
            match classify_watermark(stored, current) {
                WatermarkVerdict::Regressed {
                    high_water,
                    current,
                } => {
                    let acknowledged = ai_memory_security::config::allow_lineage_regression();
                    tracing::warn!(
                        target: TRACE_TARGET,
                        relation = relation.name,
                        high_water,
                        current,
                        acknowledged,
                        override_env = ai_memory_security::config::ENV_ALLOW_LINEAGE_REGRESSION,
                        "APPEND-ONLY RELATION REGRESSED — schema-masked data loss on postgres: \
                         the bootstrap DDL re-created this relation with FEWER rows than were \
                         previously observed. Silent identity-lineage loss unless restored from \
                         backup. Set the `override_env` knob to 1 to acknowledge and proceed \
                         (resets the mark)."
                    );
                    if acknowledged {
                        self.record_lineage_watermark_pg(relation.name, current)
                            .await?;
                    } else {
                        return Err(StoreError::IntegrityFailed {
                            detail: lineage_loss_message(
                                relation.name,
                                relation.integrity_note,
                                high_water,
                                current,
                            ),
                        });
                    }
                }
                WatermarkVerdict::Intact {
                    advance_to: Some(n),
                } => self.record_lineage_watermark_pg(relation.name, n).await?,
                WatermarkVerdict::Intact { advance_to: None } => {}
            }
        }
        Ok(())
    }

    /// Upsert a lineage high-water mark (advance on growth, or reset under an
    /// acknowledged regression). See [`Self::enforce_lineage_watermarks`].
    pub(super) async fn record_lineage_watermark_pg(
        &self,
        relation: &str,
        value: i64,
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO lineage_integrity_watermark (relation, high_water, observed_at) \
             VALUES ($1, $2, NOW()) \
             ON CONFLICT (relation) DO UPDATE SET high_water = EXCLUDED.high_water, \
                                                  observed_at = EXCLUDED.observed_at",
        )
        .bind(relation)
        .bind(value)
        .execute(&self.pool)
        .await
        .map_err(|e| to_store_err("record lineage high-water mark", e))?;
        Ok(())
    }

    /// `#10830` (`STD5-P1-1`) — PostgreSQL twin of `#3113`
    /// `migration_require_core_tables`: verify that every core relation exists
    /// after migration, failing closed when `migration_require_core_tables()`
    /// is armed (`asi-hard`) and any core relation is absent.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::IntegrityFailed`] when required core tables are
    /// missing and `migration_require_core_tables()` is true, or
    /// [`StoreError::BackendUnavailable`] on probe failure.
    pub async fn enforce_core_tables_if_required(&self) -> StoreResult<()> {
        let mut missing: Vec<&str> = Vec::new();
        for table in ai_memory_sal::sal_schema::PG_CORE_TABLES {
            let present: Option<String> = sqlx::query_scalar("SELECT to_regclass($1)::text")
                .bind(*table)
                .fetch_one(&self.pool)
                .await
                .map_err(|e| to_store_err("probe core table presence", e))?;
            if present.is_none() {
                missing.push(table);
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        let detail = format!(
            "postgres core relation integrity failure (#3113 / #10830 STD5-P1-1): missing core \
             table(s): {}",
            missing.join(", ")
        );
        if ai_memory_security::config::migration_require_core_tables() {
            return Err(StoreError::IntegrityFailed { detail });
        }
        tracing::warn!(target: TRACE_TARGET, "{detail}");
        Ok(())
    }

    /// `#10830` (`STD5-P1-1`) — PostgreSQL twin of `#1946`
    /// `enforce_rollback_check_at_open`: reads the surviving `signed_events`
    /// head sequence and genesis `db_id` from PostgreSQL and applies the
    /// open-time rollback-evidence disposition (`AI_MEMORY_REQUIRE_ROLLBACK_CHECK=1`
    /// refuses connect on rollback evidence or missing off-table anchor).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::IntegrityFailed`] when require-mode refuses open.
    pub async fn enforce_rollback_check_at_open(&self) -> StoreResult<()> {
        let db_head: i64 =
            sqlx::query_scalar("SELECT COALESCE(MAX(sequence), 0)::bigint FROM signed_events")
                .fetch_one(&self.pool)
                .await
                .unwrap_or(0);
        let genesis: Option<(String, String, Vec<u8>)> =
            sqlx::query_as(ai_memory_security::signed_events::GENESIS_ROW_SQL)
                .fetch_optional(&self.pool)
                .await
                .ok()
                .flatten();
        let db_id = genesis.map(|(gid, gagent, gpayload)| {
            ai_memory_security::signed_events::db_id_from_genesis_parts(&gid, &gagent, &gpayload)
        });
        let verdict = ai_memory_security::governance::audit::compute_rollback_verdict_for_report(
            db_head,
            db_id.as_deref(),
        );
        ai_memory_security::governance::audit::apply_rollback_disposition_at_open(&verdict).map_err(
            |e| StoreError::IntegrityFailed {
                detail: format!("{e:#}"),
            },
        )
    }

    /// `#10830` (`STD5-P1-1`) — PostgreSQL twin of SEC-2
    /// `require_operator_pubkey` + `#3430` inert-rules boot audit. Inspects
    /// PostgreSQL `governance_rules` (when the relation exists on this PG
    /// database) rather than the empty local SQLite sidecar.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::IntegrityFailed`] when SEC-2 fail-closed refuses
    /// startup because enabled rules exist without a resolved operator pubkey.
    pub async fn audit_governance_rules_posture(
        &self,
        require_operator_pubkey: bool,
    ) -> StoreResult<()> {
        let has_table: Option<String> =
            sqlx::query_scalar("SELECT to_regclass('governance_rules')::text")
                .fetch_one(&self.pool)
                .await
                .map_err(|e| to_store_err("probe governance_rules relation", e))?;
        if has_table.is_none() {
            return Ok(());
        }
        let enabled_rule_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM governance_rules WHERE enabled::text IN ('1', 'true', 't')",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("count enabled governance_rules", e))?;
        let enabled_usize = usize::try_from(enabled_rule_count).unwrap_or(0);
        let operator_pubkey =
            ai_memory_security::governance::rules_store::resolve_operator_pubkey();
        let pubkey_resolved = operator_pubkey.is_some();
        if enabled_usize > 0 && !pubkey_resolved {
            ai_memory_security::governance::rules_store::log_missing_operator_pubkey_once(
                enabled_rule_count,
            );
            if require_operator_pubkey || ai_memory_security::security_profile::is_asi_hard() {
                return Err(StoreError::IntegrityFailed {
                    detail: format!(
                        "SEC-2 fail-closed (postgres): `[governance] require_operator_pubkey = true` \
                         is active and PostgreSQL `governance_rules` contains {enabled_usize} \
                         enabled row(s) with no resolved operator pubkey (#10830 STD5-P1-1)"
                    ),
                });
            }
        }
        if enabled_usize > 0 && pubkey_resolved {
            type GovernanceRuleRow = (
                String,
                String,
                String,
                String,
                String,
                Option<String>,
                String,
                i64,
                bool,
                Option<Vec<u8>>,
                Option<String>,
                bool,
            );
            let rows: Vec<GovernanceRuleRow> = sqlx::query_as(
                "SELECT id, kind, matcher, severity, reason, namespace, \
                        created_by, created_at, \
                        (enabled::text IN ('1', 'true', 't')) AS enabled_bool, \
                        signature, attest_level, \
                        (COALESCE(pinned::text, '0') IN ('1', 'true', 't')) AS pinned_bool \
                 FROM governance_rules \
                 WHERE enabled::text IN ('1', 'true', 't')",
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("list enabled governance_rules", e))?;
            let mut inert: Vec<String> = Vec::new();
            for (
                id,
                kind,
                matcher,
                severity,
                reason,
                namespace,
                created_by,
                created_at,
                enabled,
                signature,
                attest_level,
                pinned,
            ) in rows
            {
                let rule = ai_memory_security::governance::rules_store::Rule {
                    id: id.clone(),
                    kind,
                    matcher,
                    severity,
                    reason,
                    namespace: namespace.unwrap_or_default(),
                    created_by,
                    created_at,
                    enabled,
                    signature,
                    attest_level: attest_level.unwrap_or_default(),
                    pinned,
                };
                let state = ai_memory_security::governance::rules_store::enforcement_state(
                    &rule,
                    operator_pubkey.as_ref(),
                );
                if !state.is_enforced() {
                    inert.push(format!("{id}({})", state.as_str()));
                }
            }
            if !inert.is_empty() {
                let inert_rules = inert.join(",");
                const M_PG_INERT: &str = "L1-6 #3430 (postgres): enabled governance rule(s) are DROPPED by the load gate and enforce nothing (#10830 STD5-P1-1)";
                tracing::warn!(%inert_rules, enabled_rule_count = enabled_usize, "{M_PG_INERT}");
            }
        }
        Ok(())
    }
}
