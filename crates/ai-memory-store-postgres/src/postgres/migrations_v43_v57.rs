// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// v0.7.0 Provenance Gap 2 (issue #885) — re-asserts
    /// `memories.source_uri` column + partial index for legacy upgrade
    /// paths and backfills the column from metadata/citations. Mirrors
    /// SQLite schema v46.
    pub(super) async fn migrate_v43(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v43 tx", e))?;

        sqlx::raw_sql(MIGRATION_V43_SOURCE_URI_UPGRADE)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v43 source_uri upgrade", e))?;

        record_schema_version(&mut tx, 43).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v43 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v43 applied (Provenance Gap 2: source_uri upgrade + backfill)"
        );
        Ok(())
    }

    /// v0.7.0 Gap 3 (issue #886) — recall_observations ledger table.
    /// Mirrors SQLite schema v47.
    pub(super) async fn migrate_v44(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v44 tx", e))?;

        sqlx::raw_sql(MIGRATION_V44_RECALL_OBSERVATIONS)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v44 recall_observations", e))?;

        record_schema_version(&mut tx, 44).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v44 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v44 applied (Gap 3: recall_observations ledger)"
        );
        Ok(())
    }

    /// v0.7.0 Provenance Gap 5 (issue #888) — Gap-5 append-and-archive
    /// support indexes.
    pub(super) async fn migrate_v45(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v45 tx", e))?;

        sqlx::raw_sql(MIGRATION_V45_EDIT_SOURCE_ARCHIVE)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v45 edit_source archive", e))?;

        record_schema_version(&mut tx, 45).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v45 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v45 applied (Provenance Gap 5: archive_reason indexes)"
        );
        Ok(())
    }

    /// v0.7.0 issue #860 — defensive `ADD COLUMN IF NOT EXISTS` on the
    /// four temporal-validity + attestation columns on `memory_links`.
    pub(super) async fn migrate_v46(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v46 tx", e))?;

        sqlx::raw_sql(MIGRATION_V46_LINKS_TEMPORAL_COLUMNS)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v46 links temporal columns", e))?;

        record_schema_version(&mut tx, 46).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v46 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v46 applied (#860: memory_links temporal + attest columns)"
        );
        Ok(())
    }

    /// v47 — Apply the orphaned persona-signing-atomicity CHECK constraint
    /// on `memory_links` (#902). Sqlite parity is migration
    /// `0037_v07_persona_signing_atomicity.sql`. The SQL backfills phantom
    /// rows to `attest_level='unsigned'` BEFORE adding the CHECK so legacy
    /// DBs don't trip constraint creation.
    pub(super) async fn migrate_v47(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v47 tx", e))?;

        sqlx::raw_sql(MIGRATION_V47_PERSONA_SIGNING_ATOMICITY)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v47 persona signing atomicity", e))?;

        record_schema_version(&mut tx, 47).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v47 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v47 applied (#902: memory_links attest+signature atomic CHECK)"
        );
        Ok(())
    }

    /// v48 — Federation push DLQ table (Track D #933).
    ///
    /// Adds `federation_push_dlq` (id BIGSERIAL, memory_id TEXT, peer_id
    /// TEXT, payload_json JSONB, attempt_count INTEGER, last_error TEXT,
    /// failed_at TIMESTAMPTZ, replayed_at TIMESTAMPTZ NULL) plus three
    /// indexes (pending-rows-by-failed_at, per-peer pending, partial
    /// unique on `(memory_id, peer_id) WHERE replayed_at IS NULL`).
    /// Pure additive CREATE TABLE IF NOT EXISTS — fully idempotent.
    /// Mirrors SQLite schema v48 / `migrations/sqlite/0041_v07_federation_push_dlq.sql`.
    pub(super) async fn migrate_v48(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v48 tx", e))?;

        sqlx::raw_sql(MIGRATION_V48_FEDERATION_PUSH_DLQ)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v48 federation push DLQ", e))?;

        record_schema_version(&mut tx, 48).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v48 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v48 applied (#933: federation_push_dlq table)"
        );
        Ok(())
    }

    /// v49 — #1025 (CRITICAL, 2026-05-21): archived_memories full
    /// v0.7.0 column carry. Pre-#1025 archive→restore round-trips
    /// silently erased 14 v0.7.0 fields. Pure additive ALTER TABLE
    /// ADD COLUMN IF NOT EXISTS — fully idempotent + replay-safe.
    /// Columns nullable so already-archived legacy rows stay valid.
    pub(super) async fn migrate_v49(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v49 tx", e))?;

        sqlx::raw_sql(
            "ALTER TABLE archived_memories
                ADD COLUMN IF NOT EXISTS reflection_depth INTEGER,
                ADD COLUMN IF NOT EXISTS atomised_into INTEGER,
                ADD COLUMN IF NOT EXISTS atom_of TEXT,
                ADD COLUMN IF NOT EXISTS memory_kind TEXT,
                ADD COLUMN IF NOT EXISTS entity_id TEXT,
                ADD COLUMN IF NOT EXISTS persona_version INTEGER,
                ADD COLUMN IF NOT EXISTS citations TEXT,
                ADD COLUMN IF NOT EXISTS source_uri TEXT,
                ADD COLUMN IF NOT EXISTS source_span TEXT,
                ADD COLUMN IF NOT EXISTS confidence_source TEXT,
                ADD COLUMN IF NOT EXISTS confidence_signals TEXT,
                ADD COLUMN IF NOT EXISTS confidence_decayed_at TEXT,
                ADD COLUMN IF NOT EXISTS mentioned_entity_id TEXT,
                ADD COLUMN IF NOT EXISTS version BIGINT",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("apply v49 archived_memories column extension", e))?;

        record_schema_version(&mut tx, 49).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v49 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v49 applied (#1025: archived_memories full v0.7.0 column carry)"
        );
        Ok(())
    }

    /// v50 — #1156 (2026-05-23): per-namespace K8 quota dimension
    /// extension. Extends the `agent_quotas` PRIMARY KEY from
    /// `(agent_id)` to `(agent_id, namespace)` so per-namespace
    /// allotments hold even when a single agent operates across many
    /// namespaces. Pre-v50 rows backfill to the `_global` namespace
    /// sentinel so historical accounting is preserved verbatim;
    /// callers that don't supply a namespace continue to land on
    /// `_global`, preserving pre-#1156 byte-for-byte behaviour at
    /// the public-API boundary.
    ///
    /// Postgres allows altering an existing PRIMARY KEY in place
    /// (unlike SQLite), so the migration is a straight `ADD COLUMN`
    /// + `DROP CONSTRAINT` + `ADD CONSTRAINT` sequence guarded by
    /// `IF NOT EXISTS` / `IF EXISTS` clauses for idempotency. The
    /// supporting `idx_agent_quotas_namespace` index lights up the
    /// per-namespace query path used by the new MCP tool / HTTP
    /// route surface.
    ///
    /// NSA CSI MCP mapping: recommendation (c) — defense-in-depth
    /// blast-radius controls on a compromised or misbehaving agent.
    pub(super) async fn migrate_v50(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v50 tx", e))?;

        // 1. Add the `namespace` column with the `_global` sentinel
        //    default so pre-existing rows backfill in one statement.
        //    `NOT NULL DEFAULT '_global'` is safe because the column
        //    is new — every existing row gets the default during the
        //    ALTER.
        sqlx::raw_sql(
            "ALTER TABLE agent_quotas
                ADD COLUMN IF NOT EXISTS namespace TEXT NOT NULL DEFAULT '_global'",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("apply v50 add namespace column", e))?;

        // 2. Swap the PRIMARY KEY: drop the old `(agent_id)` PK and
        //    add the compound `(agent_id, namespace)` PK. Postgres
        //    auto-names the original PK `agent_quotas_pkey`. Wrap in
        //    a DO block so the migration is idempotent on replay.
        sqlx::raw_sql(
            "DO $$
             BEGIN
                 IF EXISTS (
                     SELECT 1 FROM pg_constraint
                     WHERE conname = 'agent_quotas_pkey'
                       AND conrelid = 'agent_quotas'::regclass
                       AND pg_get_constraintdef(oid) NOT LIKE '%namespace%'
                 ) THEN
                     ALTER TABLE agent_quotas DROP CONSTRAINT agent_quotas_pkey;
                     ALTER TABLE agent_quotas
                         ADD CONSTRAINT agent_quotas_pkey
                         PRIMARY KEY (agent_id, namespace);
                 END IF;
             END $$",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("apply v50 swap PK to (agent_id, namespace)", e))?;

        // 3. Index the per-namespace query path (the new MCP tool's
        //    `namespace` arg + the HTTP route's `?namespace=` query).
        sqlx::raw_sql(
            "CREATE INDEX IF NOT EXISTS idx_agent_quotas_namespace
                ON agent_quotas (namespace, agent_id)",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("create idx_agent_quotas_namespace", e))?;

        record_schema_version(&mut tx, 50).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v50 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v50 applied (#1156: agent_quotas per-namespace dimension)"
        );
        Ok(())
    }

    /// v51 (#1255, MED, 2026-05-25) — federation_nonce_cache parity.
    ///
    /// The `FederationNonceCache` is a daemon-process primitive that
    /// persists to the sqlite ai-memory.db regardless of which
    /// backend powers the memory store. Postgres-backed daemons keep
    /// their nonce cache in the sqlite file alongside other
    /// daemon-local state (`audit/`, keys, etc.), so this migration
    /// is intentionally a no-op DDL stub — it only records the
    /// version reach so the postgres ladder stays in lockstep with
    /// the sqlite ladder.
    ///
    /// #9192 superseded this: a postgres-backed daemon now claims
    /// federation nonces in the postgres `federation_nonce_claims`
    /// table (v103, [`PostgresStore::migrate_v103`]); this arm stays a
    /// version stamp so the ladder is unchanged.
    pub(super) async fn migrate_v51(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v51 tx", e))?;

        record_schema_version(&mut tx, 51).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v51 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v51 applied (#1255: federation_nonce_cache lives in sqlite; no-op postgres DDL)"
        );
        Ok(())
    }

    /// v52 (#1389) — `transcript_line_dedup` table backing the
    /// sha256-keyed idempotency layer for the four-layer capture
    /// architecture (L2 recover-on-boot + L3 substrate watcher +
    /// L4 `memory_capture_turn` MCP tool). Postgres twin of the
    /// SQLite migration at `migrations/sqlite/0044_v52_transcript_line_dedup.sql`.
    ///
    /// Schema parity with SQLite:
    /// - `sha256 BYTEA NOT NULL PRIMARY KEY` — canonical dedup key.
    /// - `memory_id TEXT NOT NULL` — created memory's id; not
    ///   FK-constrained because the recovery paths cross adapters
    ///   and the archive sweep may move the memory.
    /// - `host_kind TEXT NOT NULL` — `claude-code` / `codex` /
    ///   `gemini` / `auto`.
    /// - `transcript_path TEXT` — file path for L2/L3; NULL for L4.
    /// - `host_session_id TEXT`, `host_turn_index BIGINT` — L4
    ///   request envelope fields; NULL for L2/L3.
    /// - `recovered_at BIGINT NOT NULL` — unix epoch ms.
    ///
    /// Indexes mirror the SQLite migration: a partial index over
    /// `(host_session_id, host_turn_index)` for the L4 fast-path
    /// dedup lookup, and a `(recovered_at, host_kind)` index for
    /// operator audit-by-time queries.
    ///
    /// Pure additive — `CREATE TABLE IF NOT EXISTS` + two indexes
    /// — idempotent across re-applies.
    pub(super) async fn migrate_v52(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v52 tx", e))?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS transcript_line_dedup (\
             sha256          BYTEA NOT NULL PRIMARY KEY,\
             memory_id       TEXT NOT NULL,\
             host_kind       TEXT NOT NULL,\
             transcript_path TEXT,\
             host_session_id TEXT,\
             host_turn_index BIGINT,\
             recovered_at    BIGINT NOT NULL\
             )",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("create transcript_line_dedup", e))?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_transcript_line_dedup_host_turn \
             ON transcript_line_dedup(host_session_id, host_turn_index) \
             WHERE host_session_id IS NOT NULL",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("create idx_transcript_line_dedup_host_turn", e))?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_transcript_line_dedup_recovered_at \
             ON transcript_line_dedup(recovered_at, host_kind)",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("create idx_transcript_line_dedup_recovered_at", e))?;

        record_schema_version(&mut tx, 52).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v52 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v52 applied (#1389: transcript_line_dedup table + indexes for layered-capture idempotency)"
        );
        Ok(())
    }

    /// v53 (R5.F5.2, #1418) — postgres no-op twin of the SQLite
    /// `memories_au` FTS5 trigger column-scoping fix.
    ///
    /// The SQLite ladder narrows the `memories_au` `AFTER UPDATE`
    /// FTS5 sync trigger to the three FTS-mirrored columns
    /// (`title`, `content`, `tags`) so hot-path UPDATEs against
    /// non-FTS columns (`embedding`, `access_count`,
    /// `last_accessed_at`, `confidence_decayed_at`, `version`) no
    /// longer pay 2 unnecessary FTS5 row ops per UPDATE.
    ///
    /// **Why this is a no-op on postgres.** The postgres backend
    /// has no equivalent FTS5 trigger — the SAL adapter uses
    /// pgvector for embeddings + tsvector primitives for full-text
    /// search, with no `AFTER UPDATE` sync trigger on the
    /// `memories` table that mirrors the SQLite `memories_au`
    /// shape. The postgres write path either writes directly to
    /// the indexed tsvector column inline or relies on the
    /// generated-column mechanism, neither of which carries the
    /// "fire on every column" failure mode this fix closes.
    ///
    /// The SQLite/postgres `CURRENT_SCHEMA_VERSION` is pinned in
    /// lockstep so a single logical schema number tracks both
    /// adapters (per the existing v51 federation_nonce_cache
    /// precedent — that migration was sqlite-only too, with the
    /// postgres twin being a version-stamp). This function
    /// records the version-reach via `record_schema_version(53)`
    /// inside a transaction and returns.
    pub(super) async fn migrate_v53(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v53 tx", e))?;

        record_schema_version(&mut tx, 53).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v53 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v53 applied (#1418: memories_au column-scope is sqlite-only; no-op postgres DDL)"
        );
        Ok(())
    }

    /// v54 (#1466) — backfill tier-default expiry on legacy immortal
    /// rows. Postgres twin of the SQLite v54 backfill: before the
    /// write-path chokepoint fix, every internally-minted mid/short
    /// memory persisted with `expires_at: None` landed with a NULL
    /// expiry that the TTL sweep can never reap. Stamp those rows with
    /// `created_at + tier-default TTL` so they age out on the next sweep.
    ///
    /// The interval is derived from `Tier::default_ttl_secs()` — the
    /// SAME SSOT the write path uses — and bound as a parameter, so the
    /// backfill carries no hardcoded interval literal and can never
    /// drift from the canonical per-tier TTL. `long` rows have no TTL
    /// (`default_ttl_secs() == None`) and are left NULL. Idempotent:
    /// only NULL-expiry rows are touched, so a re-run finds none.
    pub(super) async fn migrate_v54(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v54 tx", e))?;

        for tier in [Tier::Mid, Tier::Short, Tier::Long] {
            if let Some(ttl_secs) = tier.default_ttl_secs() {
                sqlx::query(
                    "UPDATE memories \
                        SET expires_at = created_at + ($1 || ' seconds')::interval \
                      WHERE expires_at IS NULL AND tier = $2",
                )
                .bind(ttl_secs.to_string())
                .bind(tier.as_str())
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("v54 backfill expires_at", e))?;
            }
        }

        record_schema_version(&mut tx, 54).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v54 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v54 applied (#1466: backfilled tier-default expiry on NULL-expiry mid/short rows)"
        );
        Ok(())
    }

    /// v55 (#1476, perf) — postgres no-op twin of the SQLite
    /// federation-catchup `updated_at` index migration.
    ///
    /// The real fix for `list_memories_updated_since` is the sargable
    /// rewrite of its predicate (the former `($1 IS NULL OR updated_at >
    /// $1)` OR-NULL branch is split into a None path with no predicate
    /// and a Some path with the bare range bound `updated_at > $1`). On
    /// postgres that rewrite is sufficient on its own because the
    /// bootstrap schema **already** ships an index on `updated_at` —
    /// `memories_updated_at_idx ON memories (updated_at DESC)`
    /// (`src/store/postgres_schema.sql`). A btree is bidirectional, so
    /// that DESC index serves `WHERE updated_at > $1 ORDER BY updated_at
    /// ASC LIMIT` via an **Index Scan Backward** with a true
    /// `Index Cond: updated_at > $1` — verified on a 200k-row probe
    /// (`EXPLAIN GENERIC_PLAN`, full-scan cost 2396, identical to a
    /// dedicated ASC index). Adding a second ASC index here would be
    /// redundant write-amplification on the hot write path, so the
    /// postgres twin is a version-stamp only (the v51 / v53 precedent).
    ///
    /// The SQLite backend has no pre-existing `updated_at` index, so its
    /// v55 arm DOES create one
    /// (`migrations/sqlite/0046_v55_idx_memories_updated_at.sql`); the
    /// `CURRENT_SCHEMA_VERSION` stays pinned in lockstep so a single
    /// logical schema number tracks both adapters.
    pub(super) async fn migrate_v55(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v55 tx", e))?;

        record_schema_version(&mut tx, 55).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v55 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v55 applied (#1476: sargable federation-catchup rewrite; existing memories_updated_at_idx DESC serves the range scan — no new postgres index)"
        );
        Ok(())
    }

    /// v56 (#1579 A2 + B6d) — composite list / archive ordering
    /// indexes. SQLite-only DDL
    /// (`migrations/sqlite/0047_v56_list_composite_indexes.sql`) paired
    /// with the sargable `storage::list` rewrite; the #1579 A2 finding
    /// was measured on the sqlite adapter and the postgres list path
    /// (its own SQL builder over `memories_priority_idx` /
    /// `memories_updated_at_idx`) is owned by the postgres workstream.
    /// The postgres twin is therefore a version-stamp only, per the
    /// v51 / v53 / v55 precedent, keeping the SQLite/postgres
    /// `CURRENT_SCHEMA_VERSION` pinned in lockstep so a single logical
    /// schema number tracks both adapters.
    pub(super) async fn migrate_v56(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v56 tx", e))?;

        // Stamp the LITERAL arm version, not CURRENT_SCHEMA_VERSION —
        // post-merge (train #1579 batch-2) CURRENT is 57, and stamping
        // it here would record 57 without ever running the v57 arm on
        // a ladder replay entering below 56 (the same replay-hazard
        // class the v55 literal-stamp fix closed).
        record_schema_version(&mut tx, 56).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v56 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v56 applied (#1579: composite list/archive indexes are sqlite-only; no-op postgres DDL)"
        );
        Ok(())
    }

    /// v57 (#1579 B2, perf) — stored generated tsvector column for the
    /// full-text search + recall surfaces.
    ///
    /// Pre-v57 the recall/search/contradiction queries ranked with
    /// `ts_rank(to_tsvector('english', title || ' ' || content), …)`:
    /// the GIN **expression** index (`memories_content_fts`) only ever
    /// served the `@@` match — `ts_rank` re-parsed and re-stemmed the
    /// full document text PER MATCHED ROW (~305 of 306 ms at 8k fleet
    /// rows in the P3 perf audit; ~4 s extrapolated at 100k rows).
    ///
    /// v57 adds `tsv tsvector GENERATED ALWAYS AS (...) STORED`,
    /// GIN-indexes the COLUMN (`memories_tsv_gin`), and the query
    /// shapes read `tsv` for both match and rank, so the tsvector is
    /// computed once per WRITE instead of once per matched row per
    /// read. The now-unreferenced expression index is dropped (pure
    /// write amplification otherwise); fresh bootstraps no longer
    /// create it (`src/store/postgres_schema.sql` carries the column
    /// inline; this arm attaches the index per the #797 convention —
    /// indexes on ALTER-added columns live in the migration arm, which
    /// fresh installs also execute because they enter the ladder at
    /// version 0).
    ///
    /// **Operational note (fleet apply):** `ADD COLUMN ... GENERATED
    /// ALWAYS AS ... STORED` takes an ACCESS EXCLUSIVE lock and
    /// rewrites the table to backfill the column. At the fleet's ~8k
    /// rows this is sub-second; plan a maintenance window before
    /// running it against multi-million-row deployments.
    ///
    /// **v1.0.0 #2614 — this arm is BLOCKING DDL and no longer runs on a
    /// pooled connection.** Pre-fix it used `self.pool.begin()`, which retains
    /// the `after_connect` `lock_timeout = 5 s`; a SINGLE ordinary in-flight
    /// writer therefore aborted the `ALTER` with `canceling statement due to
    /// lock timeout`, rolled the tx back, left the version unstamped, and made
    /// `connect()` return `Err` — the daemon could not boot, identically on
    /// every retry, and that is concurrency-driven rather than size-driven. It
    /// now goes through [`Self::run_blocking_ddl_arm`]: dedicated connection,
    /// explicit bounded `lock_timeout`, retry with backoff, pre-flight size
    /// INFO, and a CLEAR REFUSAL naming the operator's moves if the lock never
    /// comes free. The disposition stays fail-CLOSED — a `GENERATED STORED`
    /// column is not disposable derived data the way the v88 indexes are.
    ///
    /// SQLite twin is a version-stamp no-op (FTS5 already materialises
    /// the index text in the `memories_fts` virtual table — there is
    /// nothing to precompute), the inverse of the v55 arm.
    pub(super) async fn migrate_v57(&self) -> StoreResult<()> {
        self.run_blocking_ddl_arm(
            57,
            "v57 (#1579 B2 stored generated tsv column)",
            TABLE_MEMORIES,
            &[
                "ALTER TABLE memories ADD COLUMN IF NOT EXISTS tsv tsvector \
                 GENERATED ALWAYS AS (to_tsvector('english', \
                 coalesce(title, '') || ' ' || coalesce(content, ''))) STORED",
                "CREATE INDEX IF NOT EXISTS memories_tsv_gin ON memories USING gin (tsv)",
                // The legacy EXPRESSION index served only the `@@` match and no
                // query references the expression any more — keeping it would
                // be pure write amplification on every memories INSERT/UPDATE.
                "DROP INDEX IF EXISTS memories_content_fts",
            ],
        )
        .await?;
        // The stamp is the LITERAL arm version, not CURRENT_SCHEMA_VERSION — a
        // mid-ladder crash after the commit must resume at v58, not skip to the
        // head (same crash-safety invariant as the v61/v62 arms) — and it rides
        // INSIDE the helper's DDL transaction, so a lock abort can never leave
        // the column half-added with the version already recorded.
        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v57 applied (#1579 B2: stored generated tsv column + memories_tsv_gin; dropped expression index memories_content_fts)"
        );
        Ok(())
    }
}
