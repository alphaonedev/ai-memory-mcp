// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// v1.0.0 #3401 — schema v98: alias legacy live and archived
    /// `_messages/<agent>` rows to the canonical `_inbox/<agent>` namespace.
    /// The view preserves every signed byte and follows imports and restores.
    /// v100 (#3690 / #3695 / #3699) — the `(title, namespace)` slot belongs to
    /// LIVE rows only: the unique index is rebuilt PARTIAL, excluding
    /// `tombstoned`, under the same name inside the migration transaction.
    /// Every `ON CONFLICT (title, namespace)` target in this adapter spells
    /// `models::TITLE_SLOT_INDEX_PREDICATE` so it keeps matching this index.
    pub(super) async fn migrate_v100(&self) -> StoreResult<()> {
        debug_assert!(
            MIGRATION_V100_TITLE_SLOT_LIVE_ROWS
                .contains(ai_memory_core::models::TITLE_SLOT_INDEX_PREDICATE),
            "#3690: the v100 DDL doc twin must carry the ONE index predicate"
        );
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v100 title-slot migration tx", e))?;

        sqlx::raw_sql(MIGRATION_V100_TITLE_SLOT_LIVE_ROWS)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v100 title-slot migration", e))?;

        record_schema_version(&mut tx, 100).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v100 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v100 applied (#3690: the (title, namespace) unique index \
             is partial — tombstoned rows no longer hold a title slot)"
        );
        Ok(())
    }

    /// v101 (#8444) - durable `a2a_tasks` table for the Agent2Agent standard
    /// binding (additive, idempotent, NoLoss).
    pub(super) async fn migrate_v101(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v101 a2a-tasks migration tx", e))?;

        sqlx::raw_sql(MIGRATION_V101_A2A_TASKS)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v101 a2a-tasks migration", e))?;

        record_schema_version(&mut tx, 101).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v101 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v101 applied (#8444: a2a_tasks - durable Task rows \
             for the Agent2Agent standard binding)"
        );
        Ok(())
    }

    /// v102 (#8341) - SQLite-only FTS projection guard (doc twin:
    /// `migrations/postgres/0059_v102_fts_projection_guard_noop.sql`). The
    /// postgres v97 projection is a BEFORE trigger and its full-text index is
    /// the stored generated `tsv`, so there is no index to fall out of step;
    /// this arm stamps the literal version only (v56 precedent).
    pub(super) async fn migrate_v102(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v102 tx", e))?;
        record_schema_version(&mut tx, 102).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v102 migration", e))?;
        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v102 applied (#8341: FTS projection guard is sqlite-only; no-op postgres DDL)"
        );
        Ok(())
    }

    /// v103 (#4371) — clamp `version` counters a peer pinned above the
    /// replicated ceiling before the #4218 bound, in one transaction with the
    /// stamp. Data-only, idempotent; twin of the sqlite `migrate_v103`.
    pub(super) async fn migrate_v103(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v103 version-repair migration tx", e))?;
        let (memories, archived) = version_repair_4371::repair_poisoned_versions(&mut tx).await?;
        record_schema_version(&mut tx, 103).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v103 migration", e))?;
        tracing::info!(
            target: TRACE_TARGET,
            memories,
            archived,
            "schema migration v103 applied (#4371: version counters above the replicated ceiling clamped)"
        );
        Ok(())
    }

    /// v104 (#10040) - the additive `row_attestations` side table (schema
    /// parity with sqlite v104; idempotent DDL, NoLoss: no existing table or
    /// row is touched). The store-identity row and the signed cutover
    /// watermarks are written by the postgres row-attestation funnel when it
    /// arms (#10040 C-9 lane); until then the completeness verifier reports
    /// the missing identity as a defect, never as verified.
    pub(super) async fn migrate_v104(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v104 row-attestations migration tx", e))?;
        sqlx::raw_sql(MIGRATION_V104_ROW_ATTESTATIONS)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v104 row-attestations migration", e))?;
        record_schema_version(&mut tx, 104).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v104 migration", e))?;
        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v104 applied (#10040: row_attestations side table)"
        );
        Ok(())
    }

    /// v105 (#4024): additive `action_transition_nonces` — the durable
    /// operation identity of a federated action transition, written by
    /// `action_transition_cas_once` in the CAS transaction. Stamps literal 105.
    pub(super) async fn migrate_v105(&self) -> StoreResult<()> {
        debug_assert!(
            MIGRATION_V105_ACTION_TRANSITION_NONCES
                .contains("CREATE TABLE IF NOT EXISTS action_transition_nonces"),
            "#4024: the v105 DDL doc twin must create the identity table"
        );
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v105 action-transition-nonces migration tx", e))?;
        sqlx::raw_sql(MIGRATION_V105_ACTION_TRANSITION_NONCES)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v105 action-transition-nonces migration", e))?;
        record_schema_version(&mut tx, 105).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v105 migration", e))?;
        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v105 applied (#4024: federated transition identity is \
             recorded atomically with the CAS)"
        );
        Ok(())
    }

    /// v106 (#8487) — the `notify_dedup` table for the optional sender
    /// idempotency key on `memory_notify`; additive, stamped literally.
    pub(super) async fn migrate_v106(&self) -> StoreResult<()> {
        debug_assert!(
            MIGRATION_V106_NOTIFY_DEDUP.contains("PRIMARY KEY (sender, target, key)"),
            "#8487: the v106 DDL doc twin must key the table on (sender, target, key)"
        );
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v106 notify-dedup migration tx", e))?;
        sqlx::raw_sql(MIGRATION_V106_NOTIFY_DEDUP)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v106 notify-dedup migration", e))?;
        record_schema_version(&mut tx, 106).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v106 migration", e))?;
        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v106 applied (#8487: notify_dedup for the sender idempotency key)"
        );
        Ok(())
    }

    /// v107 (#9082) - the serving-assigned change sequence. One transaction:
    /// column and backfill (the part of the file above
    /// `MIGRATION_V102_ONCE_MARKER`), then counter, UNIQUE index, placeholder
    /// sequence and the triggers. Re-runnable (#9176 F1): the column add and
    /// the backfill run only while `memories.sync_seq` is absent, the twin of
    /// the sqlite `pragma_table_info` probe, so a ladder re-run never
    /// re-numbers an assigned value; the tail is idempotent on its own.
    pub(super) async fn migrate_v107(&self) -> StoreResult<()> {
        let marker = ai_memory_sal::sal_sql_consts::MIGRATION_V102_ONCE_MARKER;
        let (once, always) = MIGRATION_V107_SYNC_SEQ.split_once(marker).ok_or_else(|| {
            StoreError::IntegrityFailed {
                detail: format!("v107 migration file lost its {marker} marker"),
            }
        })?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v107 sync-seq migration tx", e))?;

        let has_column: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.columns \
               WHERE table_schema = current_schema() AND table_name = 'memories' \
                 AND column_name = 'sync_seq')",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| to_store_err("probe memories.sync_seq", e))?;
        if !has_column {
            sqlx::raw_sql(once)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("apply v107 sync_seq column and backfill", e))?;
        }
        sqlx::raw_sql(always)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v107 sync-seq migration", e))?;

        record_schema_version(&mut tx, 107).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v107 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v107 applied (#9082: memories.sync_seq - the serving-assigned \
             change sequence /sync/since walks by)"
        );
        Ok(())
    }

    pub(super) async fn migrate_v108(&self) -> StoreResult<()> {
        merge_barrier_9147::migrate_v108(&self.pool).await
    }

    pub(super) async fn migrate_v109(&self) -> StoreResult<()> {
        pending_decision_sig_8542::migrate_v109(&self.pool).await
    }

    pub(super) async fn migrate_v110(&self) -> StoreResult<()> {
        continuity_core_v110::migrate_v110(&self.pool).await
    }

    pub(super) async fn migrate_v111(&self) -> StoreResult<()> {
        a2a_delivery_events::migrate_v111(&self.pool).await
    }

    pub(super) async fn migrate_v112(&self) -> StoreResult<()> {
        cv_b2_b5_b6::migrate_v112(&self.pool).await
    }

    pub(super) async fn migrate_v113(&self) -> StoreResult<()> {
        cv_b2_b5_b6::migrate_v113(&self.pool).await
    }
}
