// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// v30 — `memories_metadata_is_object` CHECK constraint (M15).
    ///
    /// The `scope_idx` and `agent_id_idx` generated columns project from
    /// `metadata` via `->>`; that operator silently returns NULL for
    /// any non-object JSONB (array, scalar, or NULL), which masks
    /// governance/scope-routing misconfiguration as "no scope" rows.
    /// The CHECK constraint closes that gap so a malformed metadata
    /// payload is rejected at the write boundary.
    ///
    /// Idempotent: ADD CONSTRAINT IF NOT EXISTS would be cleaner but
    /// Postgres < 14 doesn't grok that syntax; we probe pg_constraint
    /// first and add only on miss. A pre-flight scan refuses to add the
    /// constraint when existing rows would violate it so the operator
    /// gets a clear error rather than a half-applied migration.
    pub(super) async fn migrate_v30(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v30 tx", e))?;

        // Probe whether the constraint already exists (fresh-schema
        // installs inherit it inline from postgres_schema.sql).
        let exists: Option<(String,)> = sqlx::query_as(
            "SELECT conname FROM pg_constraint
              WHERE conname = 'memories_metadata_is_object'
                AND conrelid = 'memories'::regclass",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| to_store_err("probe memories_metadata_is_object", e))?;

        if exists.is_none() {
            // Pre-flight: reject the migration if any row would violate
            // the invariant. v0.6.x writes always stamp metadata as an
            // object so this should always be 0 in practice.
            let bad_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM memories \
                 WHERE jsonb_typeof(metadata) IS DISTINCT FROM 'object'",
            )
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| to_store_err("count non-object metadata rows", e))?;

            if bad_count > 0 {
                return Err(StoreError::IntegrityFailed {
                    detail: format!(
                        "v30 migration aborted: {bad_count} memories have non-object metadata; \
                         repair them before re-running"
                    ),
                });
            }

            sqlx::query(
                "ALTER TABLE memories \
                 ADD CONSTRAINT memories_metadata_is_object \
                 CHECK (jsonb_typeof(metadata) = 'object') NOT VALID",
            )
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("add memories_metadata_is_object constraint", e))?;

            sqlx::query("ALTER TABLE memories VALIDATE CONSTRAINT memories_metadata_is_object")
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("validate memories_metadata_is_object constraint", e))?;
        }

        record_schema_version(&mut tx, 30).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v30 migration", e))?;

        const M_MIG_01: &str = "schema migration v30 applied (memories_metadata_is_object CHECK)";
        tracing::info!(target: TRACE_TARGET, "{M_MIG_01}");
        Ok(())
    }

    /// v31 — `memories.reflection_depth INTEGER NOT NULL DEFAULT 0`
    /// (v0.7.0 Task 1/8, recursive learning).
    ///
    /// Adds the column that tracks each memory's depth in the substrate-
    /// native reflection recursion tree (`0` for caller-minted rows,
    /// positive for synthesised reflections). Mirrors the SQLite v29
    /// migration in `src/db.rs`.
    ///
    /// Idempotent via `ADD COLUMN IF NOT EXISTS` (Postgres 14+) — fresh
    /// schemas pick the column up inline from `postgres_schema.sql`, so
    /// a fresh install never runs this step. The migration body is
    /// pulled from `migrations/postgres/0013_v0700_reflection_depth.sql`
    /// at compile time via `include_str!` so the SQL stays operator-
    /// inspectable alongside the rest of the per-version migration
    /// scripts.
    pub(super) async fn migrate_v31(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v31 tx", e))?;

        sqlx::raw_sql(MIGRATION_V31_REFLECTION_DEPTH)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v31 reflection_depth", e))?;

        record_schema_version(&mut tx, 31).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v31 migration", e))?;

        const M_MIG_02: &str = "schema migration v31 applied (memories.reflection_depth column)";
        tracing::info!(target: TRACE_TARGET, "{M_MIG_02}");
        Ok(())
    }

    /// v32 — SQL-side CHECK constraint on `memory_links.relation`
    /// (v0.7.0 v0.7.1-fold, #687/#688).
    ///
    /// Mirrors SQLite schema v33. Postgres's `ALTER TABLE ADD
    /// CONSTRAINT` supports CHECK clauses directly, so this is a
    /// one-statement DDL gated behind a `pg_constraint` probe for
    /// idempotency. Fresh installs inherit the constraint inline from
    /// `postgres_schema.sql`; this migration only fires on a pre-v32
    /// Postgres deployment that already has `memory_links` rows in it.
    ///
    /// The migration body lives in
    /// `migrations/postgres/0014_v07_memory_links_relation_check.sql`
    /// so operators can inspect / replay the DDL outside the daemon.
    pub(super) async fn migrate_v32(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v32 tx", e))?;

        sqlx::raw_sql(MIGRATION_V32_LINK_RELATION_CHECK)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v32 memory_links.relation CHECK", e))?;

        record_schema_version(&mut tx, 32).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v32 migration", e))?;

        const M_MIG_03: &str =
            "schema migration v32 applied (memory_links.relation CHECK constraint)";
        tracing::info!(target: TRACE_TARGET, "{M_MIG_03}");
        Ok(())
    }

    /// v33 — `signed_events.prev_hash` + `signed_events.sequence`
    /// (v0.7.0 V-4 closeout, #698).
    ///
    /// Adds the cross-row hash chain columns + UNIQUE INDEX on
    /// `sequence`, then backfills `prev_hash` and `sequence` on
    /// pre-existing rows using the application-layer canonical-bytes
    /// encoding from `signed_events::canonical_chain_bytes`.
    /// Mirrors SQLite schema v34.
    ///
    /// Idempotent via `ADD COLUMN IF NOT EXISTS` (Postgres 14+) +
    /// `WHERE sequence IS NULL` on the backfill loop. Re-running on
    /// an already-backfilled DB is a no-op. Fresh installs inherit
    /// the columns inline from `postgres_schema.sql`, so this step
    /// only fires on pre-v33 Postgres deployments that already have
    /// `signed_events` rows.
    pub(super) async fn migrate_v33(&self) -> StoreResult<()> {
        use ai_memory_security::signed_events::{ZERO_HASH, canonical_chain_bytes};
        use sha2::{Digest, Sha256};

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v33 tx", e))?;

        // Add columns + UNIQUE INDEX (idempotent).
        sqlx::raw_sql(MIGRATION_V33_SIGNED_EVENTS_CHAIN)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v33 signed_events chain", e))?;

        // Backfill prev_hash + sequence on rows that still have NULL
        // sequence, ordered by the natural insertion order (the
        // `ctid` row id is reliable here because we only do INSERTs
        // on this table — no UPDATE has moved rows around). We
        // stream rows server-side so the backfill scales even on
        // large pre-existing audit tables.
        let rows: Vec<(
            String,
            String,
            String,
            Vec<u8>,
            Option<Vec<u8>>,
            String,
            chrono::DateTime<chrono::Utc>,
        )> = sqlx::query_as(
            "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, \
                        timestamp \
                 FROM signed_events \
                 WHERE sequence IS NULL \
                 ORDER BY ctid ASC",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| to_store_err("v33 backfill: select pending", e))?;

        if !rows.is_empty() {
            let mut next_seq: i64 =
                sqlx::query_scalar("SELECT COALESCE(MAX(sequence), 0) FROM signed_events")
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("v33 backfill: read max sequence", e))?;

            let mut prev_hash: [u8; 32] = ZERO_HASH;
            for (id, agent_id, event_type, payload_hash, signature, attest_level, ts_dt) in rows {
                next_seq += 1;
                let event = ai_memory_security::signed_events::SignedEvent {
                    id: id.clone(),
                    agent_id,
                    event_type,
                    payload_hash,
                    signature,
                    attest_level,
                    timestamp: ts_dt.to_rfc3339(),
                    prev_hash: Vec::new(),
                    sequence: next_seq,
                    // v73: v33 backfill predates the cause_hash column.
                    cause_hash: None,
                    key_id: None,
                    suite_id: 0,
                };
                sqlx::query("UPDATE signed_events SET prev_hash = $1, sequence = $2 WHERE id = $3")
                    .bind(prev_hash.to_vec())
                    .bind(next_seq)
                    .bind(&id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("v33 backfill: UPDATE row", e))?;
                let canon = canonical_chain_bytes(&event);
                let mut hasher = Sha256::new();
                hasher.update(&canon);
                prev_hash.copy_from_slice(&hasher.finalize());
            }
        }

        record_schema_version(&mut tx, 33).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v33 migration", e))?;

        const M_MIG_04: &str =
            "schema migration v33 applied (signed_events prev_hash + sequence chain)";
        tracing::info!(target: TRACE_TARGET, "{M_MIG_04}");
        Ok(())
    }

    /// v34 — context-offload substrate primitive (QW-3).
    ///
    /// Creates the `offloaded_blobs` table backing
    /// `src/offload/mod.rs`. Mirrors SQLite schema v35. Pure
    /// idempotent CREATE TABLE / CREATE INDEX — no application-side
    /// backfill.
    ///
    /// #1690 (verified non-gap): this table is created for schema
    /// PARITY only and carries NO live rows on a postgres-backed
    /// deployment. `ContextOffloader` (`src/offload/mod.rs`) is bound to
    /// a rusqlite `Connection` and is reachable solely from the MCP
    /// `memory_offload` / `memory_deref` tools — which are structurally
    /// sqlite-only (#1675/n24) — with NO HTTP route and NO `MemoryStore`
    /// trait method. So offload blobs only ever land in the sqlite
    /// connection, where `crate::offload::sweep_expired` (wired into the
    /// `serve` bootstrap via `background::offload_ttl_sweep`) prunes
    /// them. There is therefore no postgres offload data to sweep and no
    /// postgres SAL offload-sweep method is needed; if a future HTTP/SAL
    /// offload write path lands, it must add one here.
    pub(super) async fn migrate_v34(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v34 tx", e))?;

        sqlx::raw_sql(MIGRATION_V34_OFFLOADED_BLOBS)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v34 offloaded_blobs", e))?;

        record_schema_version(&mut tx, 34).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v34 migration", e))?;

        const M_MIG_05: &str =
            "schema migration v34 applied (offloaded_blobs context-offload substrate)";
        tracing::info!(target: TRACE_TARGET, "{M_MIG_05}");
        Ok(())
    }

    /// v35 — substrate-level atomisation foundation (v0.7.0 WT-1-A).
    ///
    /// Adds two nullable columns to `memories`:
    ///
    /// - `atomised_into INTEGER` — NULL on legacy rows; positive integer
    ///   on rows that have been atomised by the WT-1-B pass.
    /// - `atom_of TEXT REFERENCES memories(id)` — for atom rows, points
    ///   back to the parent memory; NULL on non-atom rows.
    ///
    /// Also extends the `memory_links.relation` closed-taxonomy CHECK
    /// constraint with the new `derives_from` variant (atomisation
    /// provenance edges atom -> parent). Mirrors SQLite schema v36
    /// (`migrations/sqlite/0030_v07_atomisation.sql`).
    ///
    /// Postgres-native `ADD COLUMN IF NOT EXISTS` + `DO $$ ... $$`
    /// block in the SQL file keeps this fully idempotent. Fresh
    /// installs inherit the columns + extended CHECK inline from
    /// `postgres_schema.sql`; this migration only fires on a
    /// pre-v35 Postgres deployment with pre-existing `memories` /
    /// `memory_links` rows.
    pub(super) async fn migrate_v35(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v35 tx", e))?;

        sqlx::raw_sql(MIGRATION_V35_ATOMISATION)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v35 atomisation", e))?;

        record_schema_version(&mut tx, 35).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v35 migration", e))?;

        const M_MIG_06: &str = "schema migration v35 applied (memories.atomised_into + atom_of columns; memory_links.relation CHECK extended with derives_from)";
        tracing::info!(target: TRACE_TARGET, "{M_MIG_06}");
        Ok(())
    }

    /// v36 — Persona-as-artifact substrate primitive (QW-2).
    ///
    /// Adds the `memories.entity_id` + `memories.persona_version`
    /// columns plus the partial index `idx_personas_by_entity`
    /// covering Persona-kind rows. Mirrors SQLite schema v37. Pure
    /// idempotent ADD COLUMN IF NOT EXISTS + CREATE INDEX IF NOT
    /// EXISTS — no application-side backfill (non-Persona rows
    /// keep their NULL payloads).
    pub(super) async fn migrate_v36(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v36 tx", e))?;

        sqlx::raw_sql(MIGRATION_V36_PERSONA)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v36 persona", e))?;

        record_schema_version(&mut tx, 36).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v36 migration", e))?;

        const M_MIG_07: &str =
            "schema migration v36 applied (persona-as-artifact entity_id + persona_version)";
        tracing::info!(target: TRACE_TARGET, "{M_MIG_07}");
        Ok(())
    }

    /// v37 — Form 4 fact-provenance closeout (issue #757).
    ///
    /// Adds the `memories.citations` (JSON array of Citation objects,
    /// default `[]`), `memories.source_uri` (first-class URI-form
    /// pointer), and `memories.source_span` (JSON byte-range into
    /// the parent source body) columns plus the partial index
    /// `idx_memories_source_uri` covering the `--source-uri-prefix`
    /// recall filter. Mirrors SQLite schema v38. Pure additive
    /// ADD COLUMN IF NOT EXISTS + CREATE INDEX IF NOT EXISTS — no
    /// application-side backfill (legacy rows take the SQL DEFAULT
    /// for citations and NULL for the URI/span columns).
    pub(super) async fn migrate_v37(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v37 tx", e))?;

        sqlx::raw_sql(MIGRATION_V37_FORM4_PROVENANCE)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v37 form4 provenance", e))?;

        record_schema_version(&mut tx, 37).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v37 migration", e))?;

        const M_MIG_08: &str = "schema migration v37 applied (form4 fact-provenance citations + source_uri + source_span)";
        tracing::info!(target: TRACE_TARGET, "{M_MIG_08}");
        Ok(())
    }

    /// v38 — Form 5 auto-confidence + shadow-mode + calibration tooling
    /// closeout (issue #758).
    ///
    /// Adds three columns on `memories` (`confidence_source TEXT NOT NULL
    /// DEFAULT 'caller_provided'`, `confidence_signals TEXT NULL`,
    /// `confidence_decayed_at TEXT NULL`) plus the
    /// `confidence_shadow_observations` table backing per-recall shadow-
    /// mode telemetry. Mirrors SQLite schema v39. Pure additive ADD
    /// COLUMN IF NOT EXISTS + CREATE TABLE IF NOT EXISTS — no
    /// application-side backfill (legacy rows take the SQL DEFAULT for
    /// `confidence_source` and NULL for the signals/decay columns).
    pub(super) async fn migrate_v38(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v38 tx", e))?;

        sqlx::raw_sql(MIGRATION_V38_FORM5_CONFIDENCE)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v38 form5 confidence", e))?;

        record_schema_version(&mut tx, 38).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v38 migration", e))?;

        const M_MIG_09: &str =
            "schema migration v38 applied (form5 auto-confidence + shadow-mode + calibration)";
        tracing::info!(target: TRACE_TARGET, "{M_MIG_09}");
        Ok(())
    }

    /// v39 — Cluster-C SEC-3 closeout (issue #767): `signed_events_dlq`
    /// table backing the deferred-audit drainer's dead-letter-queue
    /// path.
    ///
    /// Pure additive CREATE TABLE IF NOT EXISTS + indexes — fully
    /// idempotent on re-run. Mirrors SQLite schema v40. No backfill
    /// (the DLQ starts empty on every existing deployment).
    pub(super) async fn migrate_v39(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v39 tx", e))?;

        sqlx::raw_sql(MIGRATION_V39_SIGNED_EVENTS_DLQ)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v39 signed_events_dlq", e))?;

        record_schema_version(&mut tx, 39).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v39 migration", e))?;

        const M_MIG_10: &str = "schema migration v39 applied (signed_events_dlq dead-letter queue)";
        tracing::info!(target: TRACE_TARGET, "{M_MIG_10}");
        Ok(())
    }

    /// v40 — Cluster G shadow-mode retention + denormalised `source`
    /// column + compound `(namespace, source, observed_at)` index
    /// supporting the calibration scan (issue #767, PERF-4 + PERF-12).
    ///
    /// Adds a `source TEXT NOT NULL DEFAULT 'unknown'` column on
    /// `confidence_shadow_observations`, backfills from the joined
    /// `memories.source` row, and creates the compound index. The SQL
    /// batch is fully idempotent (ADD COLUMN IF NOT EXISTS + UPDATE
    /// guarded by `WHERE source = 'unknown'` + CREATE INDEX IF NOT
    /// EXISTS) so a partial-failure replay is safe.
    pub(super) async fn migrate_v40(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v40 tx", e))?;

        sqlx::raw_sql(MIGRATION_V40_SHADOW_RETENTION)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v40 shadow retention", e))?;

        record_schema_version(&mut tx, 40).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v40 migration", e))?;

        const M_MIG_11: &str = "schema migration v40 applied (cluster-G shadow retention + denormalised source + compound index)";
        tracing::info!(target: TRACE_TARGET, "{M_MIG_11}");
        Ok(())
    }

    /// v41 — polish PERF-8 (issue #781) auto-persona indexed entity-id
    /// column replacing the SQLite content-LIKE full-table scan.
    ///
    /// Adds `memories.mentioned_entity_id TEXT` + partial index
    /// `WHERE mentioned_entity_id IS NOT NULL`. Backfill (extracting
    /// the entity descriptor from `metadata.entity_id` or a
    /// `[entity:X]` title marker on pre-existing reflection rows) is
    /// folded into the SQL batch. Pure additive ADD COLUMN IF NOT
    /// EXISTS + UPDATE + CREATE INDEX IF NOT EXISTS — idempotent.
    ///
    /// Schema parity only — the auto-persona executor is SQLite-only
    /// (`PersonaGenerator` + `hooks::post_reflect::auto_persona` thread
    /// a `rusqlite::Connection`). A future PG-native implementation
    /// reads from this same indexed column without a second migration.
    pub(super) async fn migrate_v41(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v41 tx", e))?;

        sqlx::raw_sql(MIGRATION_V41_AUTO_PERSONA_ENTITY_ID)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v41 auto_persona entity-id", e))?;

        record_schema_version(&mut tx, 41).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v41 migration", e))?;

        const M_MIG_12: &str = "schema migration v41 applied (PERF-8 auto_persona mentioned_entity_id + partial index)";
        tracing::info!(target: TRACE_TARGET, "{M_MIG_12}");
        Ok(())
    }

    /// v0.7.0 Provenance Gap 1 (issue #884) — adds `memories.version`
    /// optimistic-concurrency counter. Mirrors SQLite schema v45.
    pub(super) async fn migrate_v42(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v42 tx", e))?;

        sqlx::raw_sql(MIGRATION_V42_MEMORY_VERSION)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v42 memory_version", e))?;

        record_schema_version(&mut tx, 42).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v42 migration", e))?;

        const M_MIG_13: &str = "schema migration v42 applied (Provenance Gap 1: memories.version)";
        tracing::info!(target: TRACE_TARGET, "{M_MIG_13}");
        Ok(())
    }

    /// v29 connect-time no-op pass.
    ///
    /// The actual `vector(N)` column conversion is destructive (rows
    /// have their embedding NULLed, HNSW indexes are dropped + recreated)
    /// and therefore MUST be operator-initiated rather than firing
    /// implicitly on daemon startup. The connect-time pass here just
    /// records that we've reached v29 once the bookkeeping is in place;
    /// the explicit conversion lives at
    /// [`Self::migrate_embedding_dim_for`].
    pub(super) async fn migrate_v29_stamp(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v29 stamp tx", e))?;

        record_schema_version(&mut tx, 29).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v29 stamp", e))?;

        const M_MIG_14: &str = "schema migration v29 stamped (operator-initiated vector(N) conversion available via ai-memory schema-init --embedding-dim)";
        tracing::info!(target: TRACE_TARGET, "{M_MIG_14}");
        Ok(())
    }

    /// v27 — A2A correlation IDs + DLQ.
    ///
    /// Mirrors `migrations/sqlite/0021_v07_a2a_correlation.sql`. Brings
    /// up `subscription_events` (per-delivery audit log keyed on
    /// UUIDv7 correlation_id) and `subscription_dlq` (failures past
    /// the three-attempt retry ladder). On Postgres these tables use
    /// BIGSERIAL primary keys; the Rust callers see monotonically-
    /// increasing i64 values matching SQLite's autoincrement.
    pub(super) async fn migrate_v27(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v27 tx", e))?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS subscription_events (
                id              BIGSERIAL PRIMARY KEY,
                subscription_id TEXT NOT NULL,
                correlation_id  TEXT NOT NULL DEFAULT '',
                event_type      TEXT NOT NULL,
                payload         JSONB NOT NULL,
                delivered_at    TIMESTAMPTZ NOT NULL,
                delivery_status TEXT NOT NULL DEFAULT 'pending'
            )",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("create subscription_events table", e))?;

        // Defensive ALTER TABLE for deployments that hand-rolled a
        // `subscription_events` table before K6 (mirrors the inline
        // column add in crate::storage::migrations::migrate v27 block).
        add_column_if_missing(
            &mut tx,
            "subscription_events",
            "correlation_id",
            "ALTER TABLE subscription_events ADD COLUMN correlation_id TEXT NOT NULL DEFAULT ''",
        )
        .await?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_subscription_events_correlation
             ON subscription_events (correlation_id)",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("create idx_subscription_events_correlation", e))?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_subscription_events_subscription
             ON subscription_events (subscription_id, delivered_at)",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("create idx_subscription_events_subscription", e))?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS subscription_dlq (
                id               BIGSERIAL PRIMARY KEY,
                subscription_id  TEXT NOT NULL,
                correlation_id   TEXT NOT NULL,
                event_type       TEXT NOT NULL,
                payload          JSONB NOT NULL,
                retry_count      INTEGER NOT NULL,
                last_error       TEXT NOT NULL,
                first_failed_at  TIMESTAMPTZ NOT NULL,
                last_failed_at   TIMESTAMPTZ NOT NULL
            )",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("create subscription_dlq table", e))?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_subscription_dlq_subscription
             ON subscription_dlq (subscription_id, last_failed_at)",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("create idx_subscription_dlq_subscription", e))?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_subscription_dlq_correlation
             ON subscription_dlq (correlation_id)",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("create idx_subscription_dlq_correlation", e))?;

        record_schema_version(&mut tx, 27).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v27 migration", e))?;

        tracing::info!(target: TRACE_TARGET, "schema migration v27 applied");
        Ok(())
    }

    /// v28 — Per-agent quotas (`agent_quotas`).
    ///
    /// Mirrors `migrations/sqlite/0022_v07_agent_quotas.sql`. Idempotent
    /// CREATE TABLE IF NOT EXISTS + index. Compiled defaults match the
    /// SQLite path: 1000 memories/day, 100 MiB storage cap, 5000
    /// links/day. Daily counters reset at UTC midnight via the K8
    /// sweep loop (currently SQLite-bound; SAL wiring in a future wave).
    pub(super) async fn migrate_v28(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v28 tx", e))?;

        sqlx::query(&format!(
            "CREATE TABLE IF NOT EXISTS agent_quotas (
                agent_id                TEXT PRIMARY KEY,
                max_memories_per_day    BIGINT  NOT NULL DEFAULT {memories},
                max_storage_bytes       BIGINT  NOT NULL DEFAULT {storage},
                max_links_per_day       BIGINT  NOT NULL DEFAULT {links},
                current_memories_today  BIGINT  NOT NULL DEFAULT 0,
                current_storage_bytes   BIGINT  NOT NULL DEFAULT 0,
                current_links_today     BIGINT  NOT NULL DEFAULT 0,
                day_started_at          TIMESTAMPTZ NOT NULL,
                created_at              TIMESTAMPTZ NOT NULL,
                updated_at              TIMESTAMPTZ NOT NULL
            )",
            memories = ai_memory_security::quotas::DEFAULT_MAX_MEMORIES_PER_DAY,
            storage = ai_memory_security::quotas::DEFAULT_MAX_STORAGE_BYTES,
            links = ai_memory_security::quotas::DEFAULT_MAX_LINKS_PER_DAY,
        ))
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("create agent_quotas table", e))?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_agent_quotas_agent_id
             ON agent_quotas (agent_id)",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("create idx_agent_quotas_agent_id", e))?;

        record_schema_version(&mut tx, 28).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v28 migration", e))?;

        tracing::info!(target: TRACE_TARGET, "schema migration v28 applied");
        Ok(())
    }
}
