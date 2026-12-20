// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// v92 (#2555, v1.0.0) — BOUND schema_version with the
    /// `version <= MAX_SCHEMA_VERSION` upper CHECK so an unconstrained fleet
    /// kill-switch write (`INSERT INTO schema_version VALUES (2147483647)`) by
    /// any co-tenant with DML on this SHARED cluster is rejected at the
    /// boundary. The postgres twin of the sqlite v92 rebuild.
    ///
    /// Mirrors [`Self::migrate_v30`]: probe `pg_constraint` first (a fresh
    /// schema inherits the constraint inline from `postgres_schema.sql`), then
    /// `ALTER TABLE ... ADD CONSTRAINT`. Postgres validates existing rows on
    /// ADD CONSTRAINT, so a pre-flight refuses with a clear error rather than a
    /// half-applied migration if any row is already out of band — though a
    /// poisoned cluster never reaches here (the bootstrap guard refuses it
    /// before the ladder runs), so in practice every existing row is `<= tip`.
    pub(super) async fn migrate_v92(&self) -> StoreResult<()> {
        let max = crate::models::vocab::MAX_SCHEMA_VERSION;
        debug_assert!(
            MIGRATION_V92_SCHEMA_BOUND.contains("schema_version_bounded"),
            "#2555: the v92 DDL doc twin must ship with the binary"
        );
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v92 schema_version-bound ddl tx", e))?;

        let exists: Option<(String,)> = sqlx::query_as(
            "SELECT conname FROM pg_constraint
              WHERE conname = 'schema_version_bounded'
                AND conrelid = 'schema_version'::regclass",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| to_store_err("probe schema_version_bounded", e))?;

        if exists.is_none() {
            let bad_count: i64 = sqlx::query_scalar(&format!(
                "SELECT COUNT(*) FROM schema_version WHERE version > {max}"
            ))
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| to_store_err("count out-of-band schema_version rows", e))?;

            if bad_count > 0 {
                return Err(StoreError::IntegrityFailed {
                    detail: format!(
                        "v92 migration aborted: {bad_count} schema_version row(s) exceed the \
                         ceiling v{max}; restamp the ledger \
                         (DELETE the out-of-band rows) before re-running"
                    ),
                });
            }

            sqlx::raw_sql(MIGRATION_V92_SCHEMA_BOUND)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("add schema_version_bounded check", e))?;
        }

        // #3323 — settled arm: stamp the LITERAL 92, not CURRENT_SCHEMA_VERSION
        // (now 93). See the v91 stamp note for the crash-consistency rationale.
        record_schema_version(&mut tx, 92).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v92 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v92 applied (#2555: schema_version CHECK (version <= {max}) — the unconstrained-integer fleet kill-switch is now \
             rejected at the boundary)"
        );
        Ok(())
    }

    /// v93 (#3323, v1.0.0) — PER-LINEAGE + PER-NAMESPACE TOKEN/COST
    /// ACCOUNTING. Additive standalone advisory `token_cost_counters`
    /// relation (`CREATE TABLE IF NOT EXISTS`), the postgres twin of the
    /// SQLite v93 arm. Idempotent: a fresh cluster inherits the table inline
    /// from `postgres_schema.sql`, so the DDL is a no-op there; an existing
    /// cluster gains it here. NO rewrite, no reindex. Settled (non-tip)
    /// arm — stamps the LITERAL 93, NOT [`CURRENT_SCHEMA_VERSION`] (now 94):
    /// v93 is no longer the ladder tip, so stamping the constant here would
    /// record 94 and strand a crash-interrupted node past the v94 arm (see
    /// the stamp note below). This table holds NO durable memory truth
    /// (advisory, disposable derived data — North Star), so unlike the
    /// integrity-critical arms this one needs no pre-flight/guard.
    pub(super) async fn migrate_v93(&self) -> StoreResult<()> {
        debug_assert!(
            crate::cost::postgres::MIGRATION_V93_POSTGRES.contains("token_cost_counters"),
            "#3323: the v93 DDL doc twin must ship with the binary"
        );
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v93 token-cost-counters ddl tx", e))?;

        sqlx::raw_sql(crate::cost::postgres::MIGRATION_V93_POSTGRES)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v93 token-cost-counters ddl", e))?;

        // #3324 — settled arm: stamp the LITERAL 93, not CURRENT_SCHEMA_VERSION
        // (now 94) — crash-consistency: a crash between the v93 and v94 commits
        // must not strand the node stamped-past-v94 with the v94 arm unrun.
        // (#3323 added this arm as the tip stamping the constant, which was 93;
        // #3324 bumped CURRENT_SCHEMA_VERSION to 94 and added migrate_v94 but
        // left this line reading the constant, so it silently stamped 94.)
        record_schema_version(&mut tx, 93).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v93 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v93 applied (#3323: token_cost_counters — per-lineage + \
             per-namespace token/cost accounting, advisory)"
        );
        Ok(())
    }

    /// v1.0.0 #2385 — schema v90: ARCHIVE CID PARITY.
    ///
    /// Adds the v74 (#1825) genesis content-id pair (`cid` TEXT,
    /// `cid_genesis` BYTEA) to `archived_memories`. Pre-v90 the archive
    /// mirror had no cid columns, so all seven archive `INSERT ... SELECT`
    /// funnels DROPPED the address and [`Self::archive_restore`] RE-MINTED it
    /// from six reconstructed inputs (`agent_id` / `namespace` / `title` /
    /// `memory_kind` / `created_at` / decrypted plaintext). A re-mint
    /// reproduces the original address only if ALL SIX are byte-identical at
    /// restore time; a rewritten `metadata.agent_id`, or a decrypt failure
    /// whose `unwrap_or` falls back to the ciphertext placeholder, silently
    /// re-addressed the durable row and dangled every `memory_links.source_cid`
    /// / `target_cid` mirror resolving to it — the v74 genesis-identity
    /// contract violated with no write intent and no error.
    ///
    /// Purely additive and `IF NOT EXISTS`-guarded, so it is idempotent and
    /// takes no more than a catalogue-update lock (no table rewrite, unlike
    /// the v57/v89 STORED-generated adds). It BACKFILLS NOTHING: a pre-v90
    /// archived row's genesis address cannot be proven from the archive alone,
    /// so those rows keep NULL and the restore path keeps the legacy re-mint
    /// fallback for exactly them. Inventing an address we cannot prove would
    /// be the corruption this arm exists to stop.
    ///
    /// # Errors
    ///
    /// Propagates the transaction / DDL / version-stamp failure; the caller
    /// stays at v89 and retries on the next boot (fail closed).
    pub(super) async fn migrate_v90(&self) -> StoreResult<()> {
        debug_assert!(
            MIGRATION_V90_ARCHIVED_CID.contains(TABLE_ARCHIVED_MEMORIES),
            "#2385: the v90 DDL doc twin must ship with the binary"
        );
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v90 archived-cid ddl tx", e))?;

        sqlx::raw_sql(MIGRATION_V90_ARCHIVED_CID)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v90 archived-cid ddl", e))?;

        // Settled arm — stamp the LITERAL 90, not CURRENT_SCHEMA_VERSION
        // (the #2218 convention: only the current tip stays symbolic).
        record_schema_version(&mut tx, 90).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v90 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v90 applied (#2385: archived_memories.cid / \
             cid_genesis — archive->restore now CARRIES the v74 genesis \
             content-id instead of re-minting it)"
        );
        Ok(())
    }

    /// v91 (#3250, v1.0.0) — ARCHIVE-LINK CID PARITY. Additive
    /// `source_cid` / `target_cid` TEXT on `archived_memory_links` so the
    /// snapshot CARRIES the v75 lineage-DAG pins and restore re-inserts
    /// them instead of NULL. Tip arm — stamps [`CURRENT_SCHEMA_VERSION`].
    pub(super) async fn migrate_v91(&self) -> StoreResult<()> {
        debug_assert!(
            MIGRATION_V91_ARCHIVED_LINKS_CID
                .contains(crate::store::sal_sql_consts::TABLE_ARCHIVED_MEMORY_LINKS),
            "#3250: the v91 DDL doc twin must ship with the binary"
        );
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v91 archived-links-cid ddl tx", e))?;

        sqlx::raw_sql(MIGRATION_V91_ARCHIVED_LINKS_CID)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v91 archived-links-cid ddl", e))?;

        // #3323 — settled arm: stamp the LITERAL arm version, not
        // CURRENT_SCHEMA_VERSION. With v93 added above, a bare
        // CURRENT_SCHEMA_VERSION here would stamp 93 after applying only v91's
        // DDL, and a crash before v92/v93 would strand the schema claiming a
        // tip it does not have (the sqlite settled-arm convention).
        record_schema_version(&mut tx, 91).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v91 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v91 applied (#3250: archived_memory_links.source_cid / \
             target_cid — archive->restore now CARRIES the v75 lineage-DAG pins)"
        );
        Ok(())
    }

    /// v1.0.0 #3324 (#3266 MVG) — schema v94: additive
    /// `idx_memories_lifecycle_state` supporting the system-only (hidden)
    /// lifecycle-state listings (`list_quarantined`, operator/curator review of
    /// contaminated / tombstoned / quarantined rows), the postgres twin of the
    /// sqlite v94 arm. Slots after #3323's settled v93 token-cost migration.
    /// Ships with the new `contaminated` auto-propagated invalidation-taint
    /// vocabulary — which is itself migration-free (no CHECK enumerates the
    /// states, and the fail-closed `lifecycle_visible_clause` allow-list is
    /// shared verbatim by both backends, so `contaminated` is hidden
    /// identically with no schema change). `CREATE INDEX IF NOT EXISTS` is
    /// idempotent and additive. Settled arm — stamps the LITERAL 94, NOT
    /// [`CURRENT_SCHEMA_VERSION`] (now 95): a crash between the v94 and v95
    /// commits must not strand the node stamped-past-v95 with the v95 arm
    /// unrun (#3324 crash-consistency lesson).
    pub(super) async fn migrate_v94(&self) -> StoreResult<()> {
        debug_assert!(
            MIGRATION_V94_LIFECYCLE_STATE_INDEX.contains("idx_memories_lifecycle_state"),
            "#3324: the v94 DDL doc twin must ship with the binary"
        );
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v94 lifecycle-state-index ddl tx", e))?;

        sqlx::raw_sql(MIGRATION_V94_LIFECYCLE_STATE_INDEX)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v94 lifecycle-state-index ddl", e))?;

        // #3419 — settled arm: stamp the LITERAL 94, not CURRENT_SCHEMA_VERSION
        // (now 96) — crash-consistency: a crash between the v94 and v95 commits
        // must not strand the node stamped-past-v95 with the v95 arm unrun.
        // (Same lockstep the #3324 comment on `migrate_v93` records.)
        record_schema_version(&mut tx, 94).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v94 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v94 applied (#3324: idx_memories_lifecycle_state — \
             backs the system-only hidden-state listings shipped with the new \
             `contaminated` auto-propagated invalidation-taint lifecycle state)"
        );
        Ok(())
    }

    /// v1.0.0 #3419 — schema v95: the additive `attested_write_ledger` table,
    /// the postgres twin of the sqlite v95 arm.
    ///
    /// One row per caller-presented Ed25519 write envelope this node has
    /// already accepted, keyed on the SHA-256
    /// `(agent_id, created_at, signature)` fingerprint as the PRIMARY KEY — so
    /// the admit-once decision IS the uniqueness constraint and two concurrent
    /// submissions of the same captured body can never both be admitted.
    /// Retention is exactly the ±`ATTEST_CREATED_AT_SKEW_SECS` replay window
    /// the freshness gate already enforces, pruned on every admission, so the
    /// table is bounded by the attested-write RATE and never by history.
    ///
    /// `CREATE TABLE IF NOT EXISTS` + `CREATE INDEX IF NOT EXISTS` — additive,
    /// idempotent, no backfill, no existing row read or rewritten. Settled arm
    /// since #3464 took v97 — stamps the LITERAL 95.
    pub(super) async fn migrate_v95(&self) -> StoreResult<()> {
        debug_assert!(
            MIGRATION_V95_ATTESTED_WRITE_LEDGER
                .contains(crate::migrate::TABLE_ATTESTED_WRITE_LEDGER),
            "#3419: the v95 DDL doc twin must ship with the binary"
        );
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v95 attested-write-ledger ddl tx", e))?;

        sqlx::raw_sql(MIGRATION_V95_ATTESTED_WRITE_LEDGER)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v95 attested-write-ledger ddl", e))?;

        // #3464 — settled arm: stamp the LITERAL 95, not CURRENT_SCHEMA_VERSION
        // (now 97). A bare CURRENT_SCHEMA_VERSION here would stamp 97 after
        // applying only v95's DDL, and a crash before the v97 commit would
        // strand the node claiming a tip it does not have, with `migrate_v97`
        // skipped forever (the same lockstep #3419 recorded on `migrate_v94`).
        record_schema_version(&mut tx, 95).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v95 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v95 applied (#3419: attested_write_ledger — the durable \
             admit-once replay guard for caller-presented Ed25519 write signatures on \
             the direct store surfaces)"
        );
        Ok(())
    }

    /// v1.0.0 #3344 — schema v96: durable `embed_skip` cache so boot and
    /// the live embedding-backfill worker remember undecryptable / oversize
    /// rows (keyed by id + encryption-key fingerprint) instead of
    /// re-reading and re-WARNing them every pass. Additive
    /// `CREATE TABLE IF NOT EXISTS` + clear trigger; a fresh cluster
    /// inherits the table from `postgres_schema.sql`. Settled arm — stamps
    /// literal 96. Slots after #3419's settled v95.
    pub(super) async fn migrate_v96(&self) -> StoreResult<()> {
        debug_assert!(
            crate::store::sal_sql_consts::MIGRATION_V96_POSTGRES.contains("embed_skip"),
            "#3344: the v96 DDL doc twin must ship with the binary"
        );
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v96 embed-skip ddl tx", e))?;

        sqlx::raw_sql(crate::store::sal_sql_consts::MIGRATION_V96_POSTGRES)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v96 embed-skip ddl", e))?;

        // #3344 follow-up (Fable hotfix): a settled arm stamps its LITERAL
        // version, never `CURRENT_SCHEMA_VERSION` — otherwise a node that
        // crashes between the v96 and v97 commits restarts stamped 97 with
        // `migrate_v97` never run (the same rule every arm above follows).
        record_schema_version(&mut tx, 96).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v96 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v96 applied (#3344: embed_skip — durable skip \
             cache for unembeddable rows; restore the key to heal)"
        );
        Ok(())
    }

    pub(super) async fn migrate_v98(&self) -> StoreResult<()> {
        debug_assert!(
            MIGRATION_V98_CANONICAL_INBOX_NAMESPACE.contains("archived_memories"),
            "#3401: the v98 DDL doc twin must migrate archived inbox rows"
        );
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v98 canonical-inbox migration tx", e))?;

        sqlx::raw_sql(MIGRATION_V98_CANONICAL_INBOX_NAMESPACE)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v98 canonical-inbox migration", e))?;

        record_schema_version(&mut tx, 98).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v98 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v98 applied (#3401: `_messages/<agent>` rows aliased \
             to canonical `_inbox/<agent>` in live and archived storage)"
        );
        Ok(())
    }

    /// v1.0.0 #3655 — schema v99: the `sync_peer_contact` parity mirror
    /// (durable per-peer contact, stored apart from the data watermark). The
    /// sync daemon and its `sync_state` live on the sqlite file, so this
    /// table holds no rows on a postgres deployment; it exists so the two
    /// ladders stay at schema parity. CURRENT_SCHEMA_VERSION stays pinned in
    /// lockstep.
    pub(super) async fn migrate_v99(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v99 sync-peer-contact migration tx", e))?;
        sqlx::raw_sql(MIGRATION_V99_SYNC_PEER_CONTACT)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v99 sync-peer-contact migration", e))?;
        record_schema_version(&mut tx, 99).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v99 migration", e))?;
        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v99 applied (#3655: sync_peer_contact parity mirror)"
        );
        Ok(())
    }

    /// Schema v97: lock, canonically backfill append-only key history, install
    /// its authoritative projection trigger, and stamp literal 97.
    pub(super) async fn migrate_v97(&self) -> StoreResult<()> {
        for pin in [
            "CREATE TABLE IF NOT EXISTS agent_pubkey_history",
            "agent_pubkey_history_authoritative_v97",
            "idx_agent_pubkey_history_key_once",
            "LOCK TABLE memories IN SHARE ROW EXCLUSIVE MODE",
            "title = 'agent:' || (metadata->>'agent_id')",
        ] {
            debug_assert!(
                MIGRATION_V97_AGENT_PUBKEY_HISTORY.contains(pin),
                "missing v97 pin: {pin}"
            );
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v97 agent-pubkey-history ddl tx", e))?;

        sqlx::raw_sql(MIGRATION_V97_AGENT_PUBKEY_HISTORY)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v97 agent-pubkey-history ddl", e))?;

        // LITERAL 97 — see the doc comment above and the structural pin in
        // `tests/pg_migration_arm_literal_stamp_3464.rs`.
        record_schema_version(&mut tx, 97).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v97 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v97 applied (#3464: agent_pubkey_history — rebinding an \
             agent key no longer destroys the anchor its already-signed agent_attested \
             rows are verified against)"
        );
        Ok(())
    }
}
