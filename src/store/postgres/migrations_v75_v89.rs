// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// v0.9.0 G13-mem (#1859) — additive lineage-DAG content-id mirror on
    /// `memory_links` (postgres twin of the sqlite v75 arm). Single
    /// idempotent `ADD COLUMN IF NOT EXISTS` batch + the target-cid index;
    /// no backfill (legacy edges keep NULL cids and the query layer LEFT
    /// JOINs `memories.cid`).
    ///
    /// # Errors
    ///
    /// Returns `Backend` on a DDL / stamp failure.
    pub(super) async fn migrate_v75(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v75 ddl tx", e))?;
        sqlx::raw_sql(MIGRATION_V75_MEMORY_LINKS_LINEAGE_CID)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v75 memory_links lineage cid", e))?;
        // v75 is no longer the ladder head (v76 is); stamp the literal
        // so the same-run v76 arm advances past it (the v74 precedent).
        record_schema_version(&mut tx, 75).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v75 ddl", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v75 applied (#1859: memory_links.source_cid / \
             target_cid — additive lineage-DAG content-id mirror)"
        );
        Ok(())
    }

    /// v0.9.0 G13 (#1828) — identity-lineage succession chain: create
    /// the `agent_lineage` table (postgres twin of the sqlite v76 arm).
    /// Single idempotent `CREATE TABLE IF NOT EXISTS` batch; the
    /// composite PK `(agent_id, epoch)` is both the C5
    /// anti-equivocation constraint and the covering index for the
    /// epoch-ordered `read_lineage` scan.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on a DDL / stamp failure.
    pub(super) async fn migrate_v76(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v76 ddl tx", e))?;
        sqlx::raw_sql(MIGRATION_V76_AGENT_LINEAGE)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v76 agent_lineage", e))?;
        // v76 is no longer the ladder head (v77 is); stamp the literal
        // so the same-run v77 arm advances past it (the v75 precedent).
        record_schema_version(&mut tx, 76).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v76 ddl", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v76 applied (#1828: agent_lineage — identity-lineage \
             succession chain, rotation-survival core)"
        );
        Ok(())
    }

    /// v0.9.0 P0-1 (#1869) — recall purity: add the `folded` fold-state
    /// column + partial unfolded index to `recall_observations`
    /// (postgres twin of the sqlite v77 arm) and BACKFILL every
    /// pre-existing row to `folded = TRUE` — those rows were recorded
    /// in the sync-touch era and their accesses were already applied at
    /// recall time; folding them would double-count. The backfill is
    /// probe-guarded (fires only when the column was just added) so an
    /// idempotent replay can never re-mark rows the fold has not yet
    /// consumed.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on a DDL / backfill / stamp failure.
    pub(super) async fn migrate_v77(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v77 ddl tx", e))?;
        // Probe BEFORE the DDL: does the column already exist?
        let column_present: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM information_schema.columns
             WHERE table_name = 'recall_observations' AND column_name = 'folded'",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| to_store_err("probe v77 folded column", e))?;
        sqlx::raw_sql(MIGRATION_V77_RECALL_OBSERVATIONS_FOLDED)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v77 recall_observations folded", e))?;
        if column_present.is_none() {
            // Column was just added — every existing row predates the
            // fold ledger discipline and was sync-touched at recall
            // time. Mark folded so the fold never double-counts.
            sqlx::query("UPDATE recall_observations SET folded = TRUE")
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("backfill v77 folded = TRUE", e))?;
        }
        // v77 is no longer the ladder head (v78 is); stamp the literal so
        // the same-run v78 arm advances past it (the v75/v76 precedent).
        record_schema_version(&mut tx, 77).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v77 ddl", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v77 applied (#1869: recall_observations.folded — \
             recall-purity fold ledger state)"
        );
        Ok(())
    }

    /// v0.9.0 §25.3 S1 (D3-012, #1870) — model attestation substrate:
    /// create the `model_attestations` TOFU table + ladder-owned family
    /// index (postgres twin of the sqlite v78 arm). Pure additive,
    /// replay-safe DDL (CREATE TABLE / CREATE INDEX IF NOT EXISTS) in a
    /// single transaction. v78 is no longer the ladder head (v79 is), so
    /// it stamps the LITERAL 78 — the same-run v79 arm advances past it
    /// (the v76/v77 precedent).
    ///
    /// # Errors
    ///
    /// Returns `Backend` on a DDL / stamp failure.
    pub(super) async fn migrate_v78(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v78 ddl tx", e))?;
        sqlx::raw_sql(MIGRATION_V78_MODEL_ATTESTATIONS)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v78 model_attestations", e))?;
        // v78 is no longer the ladder head (v79 is); stamp the literal so
        // the same-run v79 arm advances past it (the v76/v77 precedent).
        record_schema_version(&mut tx, 78).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v78 ddl", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v78 applied (#1870: model_attestations — \
             loader/operator model-family attestation substrate)"
        );
        Ok(())
    }

    /// v1.0.0 crypto-core stage 2 (#1942/#1941/#1945/#1834) — the
    /// coordinated additive migration (postgres twin of the sqlite v79
    /// arm): the epistemic-typing `memories.kind_provenance` column
    /// (#1945), the #1834 claim-bitemporal `memories.valid_from` +
    /// `valid_until` columns, and the `agent_subkey_certs` SubkeyCert
    /// table + lookup index (spec §2.3). Postgres supports `ADD COLUMN IF
    /// NOT EXISTS`, so this is one idempotent, replay-safe DDL batch (the
    /// v74 precedent — no probe needed). Purely additive, no full-table
    /// rebuild → no trigger recreation (the v63/v65 lesson does not
    /// arise). Stamps `CURRENT_SCHEMA_VERSION` as the new ladder head.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on a DDL / stamp failure.
    pub(super) async fn migrate_v79(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v79 ddl tx", e))?;
        sqlx::raw_sql(MIGRATION_V79_CRYPTO_CORE)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v79 crypto-core", e))?;
        // Stamp the LITERAL arm version, not CURRENT_SCHEMA_VERSION — v80
        // now sits at the ladder head, so v79 must record exactly 79.
        record_schema_version(&mut tx, 79).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v79 ddl", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v79 applied (#1942/#1941/#1945/#1834: \
             crypto-core stage 2 — kind_provenance + claim-bitemporal \
             valid_from/valid_until + agent_subkey_certs)"
        );
        Ok(())
    }

    /// v80 (#1949, v1.0.0 R13) — custody-class + signed revocation on the
    /// `agent_lineage` chain (postgres twin of the sqlite v80 arm). Adds
    /// `custody_class` + `suspected_compromise_from_seq` and widens the
    /// `reason` CHECK to admit 'revocation'. Purely additive (no rewrite).
    /// Stamps `CURRENT_SCHEMA_VERSION` as the new ladder head.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on a DDL / stamp failure.
    pub(super) async fn migrate_v80(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v80 ddl tx", e))?;
        sqlx::raw_sql(MIGRATION_V80_LINEAGE_CUSTODY_REVOCATION)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v80 lineage custody+revocation", e))?;
        record_schema_version(&mut tx, 80).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v80 ddl", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v80 applied (#1949: agent_lineage custody_class + \
             suspected_compromise_from_seq + revocation reason)"
        );
        Ok(())
    }

    /// v81 (#1831 G17) — M-of-N threshold key recovery (postgres twin of the
    /// sqlite v81 arm). Adds the two additive recovery-only columns
    /// `guardian_set_id` (BYTEA) + `recovery_threshold` (BIGINT) — the
    /// committed trust anchor a persisted recovery is re-verified against.
    /// Purely additive (no CHECK change, no rewrite). Stamps
    /// `CURRENT_SCHEMA_VERSION` as the new ladder head.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on a DDL / stamp failure.
    pub(super) async fn migrate_v81(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v81 ddl tx", e))?;
        sqlx::raw_sql(MIGRATION_V81_LINEAGE_RECOVERY_QUORUM)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v81 lineage recovery quorum", e))?;
        // Stamp the LITERAL arm version, not CURRENT_SCHEMA_VERSION — v82
        // now sits at the ladder head, so v81 must record exactly 81.
        record_schema_version(&mut tx, 81).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v81 ddl", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v81 applied (#1831 G17: agent_lineage guardian_set_id + \
             recovery_threshold)"
        );
        Ok(())
    }

    /// v82 (#2024, v1.0.0) — operator-authorized skill retire/unretire
    /// lifecycle. The `skills` table is SQLite-only (the L1-5 Agent
    /// Skills substrate never landed on the postgres backend), so there
    /// is nothing to apply here — this arm is a version-stamp no-op
    /// (the v51 / v55 / v65 / v66 / v69 precedent), keeping
    /// `CURRENT_SCHEMA_VERSION` in lockstep so `postgres_schema_parity`
    /// stays green. Stamps `CURRENT_SCHEMA_VERSION` as the new ladder
    /// head.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on a stamp failure.
    pub(super) async fn migrate_v82(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v82 tx", e))?;

        record_schema_version(&mut tx, 82).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v82 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v82 applied (#2024: skill retire/unretire columns \
             are sqlite-only; postgres ships no skills table — version-stamp no-op)"
        );
        Ok(())
    }

    /// v83 (#2044, v1.0.0) — per-agent api-key principal binding (H1 IDOR + M1
    /// admin spoof). Additive `CREATE TABLE IF NOT EXISTS agent_api_keys` +
    /// index (postgres twin of the sqlite v83 arm). Idempotent — a fresh
    /// install already ships the table via `postgres_schema.sql`; this arm
    /// covers upgrades. `token_sha256` is the lowercase hex SHA-256 of the
    /// per-agent api-key token; the raw token is never stored.
    pub(super) async fn migrate_v83(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v83 tx", e))?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS agent_api_keys (
                 token_sha256 TEXT PRIMARY KEY,
                 agent_id     TEXT NOT NULL,
                 bound_at     TEXT NOT NULL
             )",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("v83 create agent_api_keys", e))?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_agent_api_keys_agent ON agent_api_keys(agent_id)",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("v83 index agent_api_keys", e))?;

        // Stamp the LITERAL arm version, not CURRENT_SCHEMA_VERSION — v84
        // now sits at the ladder head, so v83 must record exactly 83.
        record_schema_version(&mut tx, 83).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v83 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v83 applied (#2044: agent_api_keys per-agent \
             principal-binding table)"
        );
        Ok(())
    }

    /// v84 (#2167, v1.0.0) — embedding vector-space provenance. Adds the
    /// per-row `embedding_space TEXT` column (NULL = legacy/unverified) to
    /// `memories` + `archived_memories` + the ladder-owned partial index, so
    /// the recall SQL predicate `AND embedding_space = $fp` can never score a
    /// vector from a different embedding space. Purely additive
    /// (`ADD COLUMN IF NOT EXISTS`), no rewrite.
    pub(super) async fn migrate_v84(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v84 ddl tx", e))?;
        sqlx::raw_sql(MIGRATION_V84_EMBEDDING_SPACE)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v84 embedding-space", e))?;
        // Stamp the LITERAL arm version, not CURRENT_SCHEMA_VERSION — v85 now
        // sits at the ladder head, so v84 must record exactly 84.
        record_schema_version(&mut tx, 84).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v84 migration", e))?;
        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v84 applied (#2167: embedding_space provenance \
             column on memories + archived_memories)"
        );
        Ok(())
    }

    /// v85 (#2035, v1.0.0) — archive→restore lossless round-trip for the
    /// #1834 claim-bitemporal VALID-time. Adds `valid_from` + `valid_until`
    /// (RFC3339 TEXT) to `archived_memories` so a memory archived (GC
    /// eviction / explicit `forget` / in_place_edit snapshot) and later
    /// restored no longer DROPS the claim-validity interval (both columns
    /// already live on `memories` since v79). Purely additive
    /// (`ADD COLUMN IF NOT EXISTS`), no rewrite. Mirrors the v49/#1025
    /// archive-column-parity precedent.
    pub(super) async fn migrate_v85(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v85 ddl tx", e))?;
        sqlx::raw_sql(MIGRATION_V85_ARCHIVED_VALID_TIME)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v85 archived valid-time", e))?;
        // Stamp the LITERAL arm version, not CURRENT_SCHEMA_VERSION — v86 now
        // sits at the ladder head, so v85 must record exactly 85.
        record_schema_version(&mut tx, 85).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v85 migration", e))?;
        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v85 applied (#2035: valid_from/valid_until \
             claim-bitemporal columns on archived_memories)"
        );
        Ok(())
    }

    /// v86 (#1834 pre-ship 3x7, v1.0.0) — normalize legacy claim-bitemporal
    /// VALID-time renderings on `memories` + `archived_memories` to the ONE
    /// canonical fixed-UTC form (`validate::canonicalize_valid_time`,
    /// `YYYY-MM-DDTHH:MM:SS.ffffffZ`). The #1834 predicates compare these
    /// TEXT columns via `::text` binds, so `Z` vs `+00:00` renderings of
    /// the SAME instant (or a non-UTC offset) ordered WRONGLY as bytes.
    /// Rust-side per-row re-render (postgres twin of the sqlite
    /// `normalize_valid_time_rows` arm): instant-preserving, idempotent
    /// (canonical values re-render to themselves and are skipped), and
    /// fail-safe (an unparseable value keeps its exact bytes — the
    /// migration never destroys a value). These columns are UNSIGNED
    /// metadata (not in the SignableWrite v2 envelope / cid genesis), so
    /// no signature breaks. Doc twin:
    /// migrations/postgres/0043_v86_valid_time_canonicalize.sql.
    pub(super) async fn migrate_v86(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v86 normalize tx", e))?;
        for table_sql in [
            (
                "SELECT id, valid_from, valid_until FROM memories \
                 WHERE valid_from IS NOT NULL OR valid_until IS NOT NULL",
                "UPDATE memories SET valid_from = $1, valid_until = $2 WHERE id = $3",
            ),
            (
                "SELECT id, valid_from, valid_until FROM archived_memories \
                 WHERE valid_from IS NOT NULL OR valid_until IS NOT NULL",
                "UPDATE archived_memories SET valid_from = $1, valid_until = $2 \
                 WHERE id = $3",
            ),
        ] {
            let (select_sql, update_sql) = table_sql;
            let rows: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(select_sql)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| to_store_err("v86 select valid-time rows", e))?;
            for (id, vf, vu) in rows {
                let vf_canon = crate::validate::canonical_valid_time_opt(vf.as_deref());
                let vu_canon = crate::validate::canonical_valid_time_opt(vu.as_deref());
                if vf_canon != vf || vu_canon != vu {
                    sqlx::query(update_sql)
                        .bind(vf_canon)
                        .bind(vu_canon)
                        .bind(&id)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| to_store_err("v86 normalize valid-time row", e))?;
                }
            }
        }
        record_schema_version(&mut tx, 86).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v86 migration", e))?;
        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v86 applied (#1834 pre-ship 3x7: claim \
             valid-time renderings canonicalized to fixed UTC)"
        );
        Ok(())
    }

    pub(super) async fn migrate_v87(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v87 ddl tx", e))?;
        sqlx::raw_sql(MIGRATION_V87_ARCHIVED_KIND_PROVENANCE)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v87 archived kind_provenance ddl", e))?;
        // #2578 — stamp the LITERAL arm version, not CURRENT_SCHEMA_VERSION.
        // v87 is a SETTLED arm now that v88 is the tip (the #2218
        // literalize-on-settle convention); stamping the const here would
        // record 88 without ever running the v88 arm on a ladder replay that
        // enters below 87 — the same replay hazard the v55 / v56 literal
        // stamps already close.
        record_schema_version(&mut tx, 87).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v87 migration", e))?;
        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v87 applied (#2333 FBL-03: archived_memories.\
             kind_provenance archive-column parity)"
        );
        Ok(())
    }

    /// v1.0.0 #2578 — schema v88: the v56 composite list/archive ordering
    /// indexes, finally on postgres.
    ///
    /// v56 (#1579 A2 + B6d) shipped `idx_memories_list_order`,
    /// `idx_memories_ns_list_order` and `idx_archived_ns_archived_at` to
    /// SQLite and left `migrate_v56()` a postgres version-stamp no-op, so a
    /// namespace-scoped `list` on postgres has been O(namespace size) —
    /// reading every row in the namespace and sorting it — for the whole
    /// v56..v87 range. Measured on the live tier (8,724 rows, 7,855 in one
    /// namespace): namespace-scoped `LIMIT 10` 9.688 ms -> 0.072 ms with the
    /// sort node gone entirely; `LIMIT 1000` 27.799 -> 1.220 ms; unscoped
    /// `LIMIT 10` 0.641 -> 0.059 ms.
    ///
    /// The DDL runs through [`Self::ensure_list_order_indexes`] — OUTSIDE any
    /// transaction, `CONCURRENTLY`, with the pool timeouts cleared, and
    /// FAIL-OPEN. See that method and
    /// `migrations/postgres/0045_v88_list_composite_indexes.sql` for why a
    /// plain in-transaction `CREATE INDEX` here is a fleet-wide boot brick
    /// (empirically: `canceling statement due to lock timeout` after 5.002 s
    /// against a table with ONE ordinary uncommitted writer).
    pub(super) async fn migrate_v88(&self) -> StoreResult<()> {
        debug_assert!(
            !MIGRATION_V88_LIST_COMPOSITE_INDEXES.is_empty(),
            "#2578: the v88 DDL doc twin must ship with the binary"
        );
        let built = self.ensure_list_order_indexes().await;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v88 stamp tx", e))?;
        // #2392 — stamp the LITERAL arm version, not CURRENT_SCHEMA_VERSION.
        // v88 is a SETTLED arm now that v89 is the tip (the #2218/#2578
        // literalize-on-settle convention); stamping the const here would
        // record 89 without ever running the v89 arm on a ladder replay that
        // enters below 88 — the same replay hazard the v55 / v56 / v87 literal
        // stamps already close.
        record_schema_version(&mut tx, 88).await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v88 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            indexes_valid = built.valid,
            indexes_total = LIST_ORDER_INDEXES.len(),
            "schema migration v88 applied (#2578: v56 composite list/archive \
             ordering indexes on postgres)"
        );
        Ok(())
    }

    /// v89 (#2392, v1.0.0) — fold `tags` into the stored generated `tsv`
    /// tsvector so the postgres FTS surface indexes `title + content + tags`,
    /// mirroring the SQLite `memories_fts(title, content, tags)` scope.
    ///
    /// # The defect
    ///
    /// The v57 (#1579 B2) generated column was
    /// `to_tsvector('english', coalesce(title,'') || ' ' || coalesce(content,''))`
    /// — it OMITS `tags`. SQLite's FTS5 virtual table has always indexed
    /// `(title, content, tags)`, so the SAME wire query (a `q` / `context`
    /// search / recall / contradiction whose only hit is a tag word) returned
    /// rows on SQLite but ZERO on postgres — a silent cross-backend row-set
    /// divergence on the enterprise (postgres) tier. Every read path already
    /// reads the `tsv` COLUMN for both the `@@` match and `ts_rank` (v57), so
    /// redefining the column fixes recall / search / contradiction / list
    /// uniformly with no query-shape change.
    ///
    /// # Why DROP + ADD (not ALTER)
    ///
    /// PG16 has no `ALTER TABLE ... ALTER COLUMN ... SET EXPRESSION`
    /// (PG17+), so a generated-column expression change is a `DROP COLUMN`
    /// + `ADD COLUMN`. `DROP COLUMN tsv` cascades away the dependent
    /// `memories_tsv_gin` GIN index (no `CASCADE` keyword needed), so the arm
    /// recreates it. `DROP COLUMN IF EXISTS` is load-bearing for the ladder
    /// replay harness (`tests/postgres_ladder_replay.rs`), which strips the
    /// v57 `tsv` column when synthesizing a legacy shape below v89 — a bare
    /// `DROP COLUMN tsv` would then error `column "tsv" does not exist`.
    ///
    /// # The tags fold
    ///
    /// `tags` is `JSONB` and a postgres GENERATED column bars set-returning
    /// functions / subqueries / aggregates, so `jsonb_array_elements_text`
    /// is unavailable there. The generated-column-LEGAL fold is
    /// `coalesce(tags::text, '')`: the `jsonb -> text` cast is an immutable,
    /// deterministic I/O coercion, and the JSON brackets / quotes / commas
    /// are text-search separators (they produce no lexemes), so the array
    /// elements tokenize into the tsvector exactly as the title / content
    /// words do — under the SAME `'english'` config already applied to
    /// title + content (a tag stemming/stopword nuance that is a pre-existing
    /// property of the postgres FTS surface, not introduced here).
    ///
    /// # Operational note (fleet apply)
    ///
    /// `ADD COLUMN ... GENERATED ALWAYS AS ... STORED` takes an ACCESS
    /// EXCLUSIVE lock and rewrites the table to backfill the column (the
    /// same posture as the v57 add). At the fleet's ~8k rows this is
    /// sub-second; plan a maintenance window before running it against
    /// multi-million-row deployments. Unlike the v88 index build, a
    /// STORED-generated rewrite CANNOT be done `CONCURRENTLY`, so the exclusive
    /// lock is the accepted posture (worst case at v88 is the pre-fix
    /// behaviour = fewer tag results = DEGRADE, never a wrong result — the
    /// durable title/content/tags TEXT is untouched and `tsv` is regenerated
    /// from it).
    ///
    /// **v1.0.0 #2614 — the arm no longer runs on a POOLED connection.** It
    /// used to, DELIBERATELY, so that under lock contention it would fail
    /// CLOSED rather than wait unbounded — but the pooled connection carries
    /// `lock_timeout = 5 s` from `after_connect`, so "fail closed" in practice
    /// meant a daemon that could not boot at all for as long as ANY ordinary
    /// writer was active, with only `canceling statement due to lock timeout`
    /// to go on. [`Self::run_blocking_ddl_arm`] keeps the fail-CLOSED
    /// disposition and the bounded wait (both of which were right) and adds
    /// what was missing: a dedicated connection, an EXPLICIT lock budget
    /// instead of the request-path default, retry with backoff across a
    /// writer's commit, pre-flight size observability, and a refusal that names
    /// the cause and the fix.
    ///
    /// SQLite twin is a version-stamp no-op (FTS5 already indexes tags).
    pub(super) async fn migrate_v89(&self) -> StoreResult<()> {
        debug_assert!(
            !MIGRATION_V89_TSV_INCLUDE_TAGS.is_empty(),
            "#2392: the v89 DDL doc twin must ship with the binary"
        );
        // SETTLED arm — v90 (#2385) took the tip, so v89 is LITERALIZED into
        // the monotonic literal lane (the #2218 convention). #2614 routes the
        // blocking tsv rewrite through run_blocking_ddl_arm (dedicated conn,
        // explicit lock budget, retry) instead of a pooled 5s lock_timeout.
        self.run_blocking_ddl_arm(
            89,
            "v89 (#2392 tsv-include-tags rewrite)",
            TABLE_MEMORIES,
            &[MIGRATION_V89_TSV_INCLUDE_TAGS],
        )
        .await?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v89 applied (#2392: fold tags into the stored \
             generated tsv tsvector + reindex memories_tsv_gin; cross-backend \
             FTS parity with sqlite memories_fts(title, content, tags))"
        );
        Ok(())
    }
}
