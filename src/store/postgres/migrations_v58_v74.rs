// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// v58 (#1705, v0.8.0) — recall_observations identity binding.
    /// Adds the additive nullable `agent_id` + `namespace` columns (+
    /// their indexes) the ledger SAL-parity work stamps so the consume
    /// flip can reject cross-agent recall_id replay and derived utility
    /// is per-(memory, namespace) scoped. Postgres twin of
    /// `migrations/sqlite/0048_v58_recall_observations_identity.sql`.
    /// Pure additive `ADD COLUMN IF NOT EXISTS` — idempotent + replay-safe
    /// (fresh schemas carry the columns inline in `postgres_schema.sql`).
    pub(super) async fn migrate_v58(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v58 tx", e))?;

        sqlx::query("ALTER TABLE recall_observations ADD COLUMN IF NOT EXISTS agent_id TEXT")
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("v58 add recall_observations.agent_id", e))?;

        sqlx::query("ALTER TABLE recall_observations ADD COLUMN IF NOT EXISTS namespace TEXT")
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("v58 add recall_observations.namespace", e))?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_recall_observations_agent_id \
             ON recall_observations(agent_id)",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("v58 create idx_recall_observations_agent_id", e))?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_recall_observations_namespace \
             ON recall_observations(namespace)",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("v58 create idx_recall_observations_namespace", e))?;

        // Literal arm version (crash-safety) — see the v57 arm note.
        record_schema_version(&mut tx, 58).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v58 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v58 applied (#1705: recall_observations agent_id + namespace identity columns)"
        );
        Ok(())
    }

    /// v59 (#1709, v0.8.0 Pillar 1) — distributed coordination substrate
    /// foundation: additive `actions` / `action_edges` / `leases` tables
    /// (state machine + typed dependency DAG + lease/heartbeat). Postgres
    /// twin of `migrations/sqlite/0049_v59_action_substrate.sql`. Pure
    /// `CREATE TABLE/INDEX IF NOT EXISTS` — idempotent + replay-safe (fresh
    /// schemas carry these inline in `postgres_schema.sql`).
    pub(super) async fn migrate_v59(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v59 tx", e))?;

        for stmt in [
            "CREATE TABLE IF NOT EXISTS actions (
                id           TEXT        NOT NULL PRIMARY KEY,
                namespace    TEXT        NOT NULL,
                kind         TEXT        NOT NULL,
                state        TEXT        NOT NULL DEFAULT 'pending',
                title        TEXT        NOT NULL DEFAULT '',
                payload      TEXT        NOT NULL DEFAULT '{}',
                priority     BIGINT      NOT NULL DEFAULT 5,
                agent_id     TEXT,
                claimed_by   TEXT,
                vector_clock TEXT        NOT NULL DEFAULT '{}',
                metadata     TEXT        NOT NULL DEFAULT '{}',
                created_at   BIGINT      NOT NULL,
                updated_at   BIGINT      NOT NULL
            )",
            "CREATE INDEX IF NOT EXISTS idx_actions_ns_state ON actions(namespace, state)",
            "CREATE INDEX IF NOT EXISTS idx_actions_state_priority ON actions(state, priority DESC)",
            "CREATE TABLE IF NOT EXISTS action_edges (
                from_action TEXT   NOT NULL REFERENCES actions(id) ON DELETE CASCADE,
                to_action   TEXT   NOT NULL REFERENCES actions(id) ON DELETE CASCADE,
                edge_type   TEXT   NOT NULL,
                created_at  BIGINT NOT NULL,
                PRIMARY KEY (from_action, to_action, edge_type)
            )",
            "CREATE INDEX IF NOT EXISTS idx_action_edges_to ON action_edges(to_action)",
            "CREATE TABLE IF NOT EXISTS leases (
                action_id    TEXT   NOT NULL PRIMARY KEY REFERENCES actions(id) ON DELETE CASCADE,
                holder       TEXT   NOT NULL,
                acquired_at  BIGINT NOT NULL,
                expires_at   BIGINT NOT NULL,
                heartbeat_at BIGINT NOT NULL
            )",
            "CREATE INDEX IF NOT EXISTS idx_leases_expires ON leases(expires_at)",
        ] {
            sqlx::query(stmt)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("v59 action-substrate DDL", e))?;
        }

        // Literal arm version (crash-safety) — see the v57 arm note.
        record_schema_version(&mut tx, 59).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v59 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v59 applied (#1709 Pillar 1: actions + action_edges + leases coordination substrate)"
        );
        Ok(())
    }

    /// v60 (#1709, v0.8.0 Pillar 1) — signed-signals storage foundation:
    /// additive `signals` table (typed, Ed25519-signed inter-agent messages).
    /// Postgres twin of `migrations/sqlite/0050_v60_signed_signals.sql`. Pure
    /// `CREATE TABLE/INDEX IF NOT EXISTS` — idempotent + replay-safe (fresh
    /// schemas carry the table inline in `postgres_schema.sql`). Epoch columns
    /// are `BIGINT`, the Ed25519 `signature` / `sender_pubkey` columns are
    /// `BYTEA`, and `reference_ids` is renamed from the ROADMAP's `references`
    /// (a SQL reserved word).
    pub(super) async fn migrate_v60(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v60 tx", e))?;

        for stmt in [
            "CREATE TABLE IF NOT EXISTS signals (
                id              TEXT NOT NULL PRIMARY KEY,
                namespace       TEXT NOT NULL,
                from_agent      TEXT NOT NULL,
                to_agent        TEXT,
                subject         TEXT NOT NULL,
                body            TEXT NOT NULL,
                signal_type     TEXT NOT NULL,
                in_reply_to     TEXT REFERENCES signals(id),
                correlation_id  TEXT,
                reference_ids   TEXT   NOT NULL DEFAULT '[]',
                created_at      BIGINT NOT NULL,
                expires_at      BIGINT,
                delivered_at    BIGINT,
                read_at         BIGINT,
                acknowledged_at BIGINT,
                signature       BYTEA  NOT NULL,
                sender_pubkey   BYTEA  NOT NULL
            )",
            "CREATE INDEX IF NOT EXISTS idx_signals_namespace ON signals(namespace, created_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_signals_to_agent ON signals(to_agent, created_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_signals_correlation ON signals(correlation_id)",
        ] {
            sqlx::query(stmt)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("v60 signed-signals DDL", e))?;
        }

        // Literal arm version (crash-safety) — see the v57 arm note.
        record_schema_version(&mut tx, 60).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v60 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v60 applied (#1709 Pillar 1: signals signed-signal storage foundation)"
        );
        Ok(())
    }

    pub(super) async fn migrate_v61(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v61 tx", e))?;

        for stmt in [
            "CREATE TABLE IF NOT EXISTS checkpoints (
                id              TEXT NOT NULL PRIMARY KEY,
                namespace       TEXT NOT NULL,
                title           TEXT NOT NULL,
                condition_type  TEXT NOT NULL,
                condition       TEXT   NOT NULL DEFAULT '{}',
                state           TEXT NOT NULL,
                created_by      TEXT NOT NULL,
                resolved_by     TEXT,
                resolution      TEXT,
                resolution_note TEXT,
                signature       BYTEA,
                resolver_pubkey BYTEA,
                created_at      BIGINT NOT NULL,
                deadline_at     BIGINT,
                resolved_at     BIGINT,
                metadata        TEXT   NOT NULL DEFAULT '{}'
            )",
            "CREATE INDEX IF NOT EXISTS idx_checkpoints_ns_state ON checkpoints(namespace, state, created_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_checkpoints_condition_type ON checkpoints(condition_type)",
            "CREATE INDEX IF NOT EXISTS idx_checkpoints_deadline ON checkpoints(deadline_at)",
        ] {
            sqlx::query(stmt)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("v61 attested-checkpoints DDL", e))?;
        }

        // Stamp the LITERAL arm version, not CURRENT_SCHEMA_VERSION — v61
        // is no longer the schema tip (v63 typed-cognition relations).
        // Mirrors the v35 precedent so a v60 DB migrating up records
        // 61/62/63 in sequence rather than jumping straight to the tip.
        record_schema_version(&mut tx, 61).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v61 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v61 applied (#1709 Pillar 1: checkpoints attested-checkpoint storage foundation)"
        );
        Ok(())
    }

    /// v0.8.0 Pillar 1 (#1709) — routines storage foundation: additive
    /// `routines` / `routine_runs` tables (parameterised action+edge
    /// templates that can be frozen into an immutable, regulatory-hold
    /// form, and their per-argument-binding materialisations). Postgres
    /// twin of `migrations/sqlite/0052_v62_routines.sql`. Pure
    /// `CREATE TABLE/INDEX IF NOT EXISTS` — idempotent + replay-safe (fresh
    /// schemas carry the tables inline in `postgres_schema.sql`). Epoch
    /// columns are `BIGINT`, the Ed25519 freeze-attestation `signature` /
    /// `signer_pubkey` columns are `BYTEA` (nullable — populated only once a
    /// routine is frozen), and `routine_runs.routine_id` carries the
    /// documented FK back to `routines(id)`.
    pub(super) async fn migrate_v62(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v62 tx", e))?;

        for stmt in [
            "CREATE TABLE IF NOT EXISTS routines (
                id            TEXT NOT NULL PRIMARY KEY,
                namespace     TEXT NOT NULL,
                name          TEXT NOT NULL,
                template      TEXT NOT NULL,
                parameters    TEXT   NOT NULL DEFAULT '[]',
                state         TEXT NOT NULL,
                created_by    TEXT NOT NULL,
                created_at    BIGINT NOT NULL,
                frozen_at     BIGINT,
                signature     BYTEA,
                signer_pubkey BYTEA,
                metadata      TEXT   NOT NULL DEFAULT '{}'
            )",
            "CREATE INDEX IF NOT EXISTS idx_routines_ns_state ON routines(namespace, state, created_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_routines_name ON routines(name)",
            "CREATE TABLE IF NOT EXISTS routine_runs (
                id                 TEXT NOT NULL PRIMARY KEY,
                routine_id         TEXT NOT NULL REFERENCES routines(id),
                namespace          TEXT NOT NULL,
                arguments          TEXT   NOT NULL DEFAULT '{}',
                state              TEXT NOT NULL,
                created_action_ids TEXT   NOT NULL DEFAULT '[]',
                started_at         BIGINT NOT NULL,
                finished_at        BIGINT,
                error              TEXT,
                metadata           TEXT   NOT NULL DEFAULT '{}'
            )",
            "CREATE INDEX IF NOT EXISTS idx_routine_runs_routine ON routine_runs(routine_id, started_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_routine_runs_ns_state ON routine_runs(namespace, state)",
        ] {
            sqlx::query(stmt)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("v62 routines DDL", e))?;
        }

        // Stamp the LITERAL arm version, not CURRENT_SCHEMA_VERSION — v62
        // is no longer the schema tip (v63 typed-cognition relations).
        record_schema_version(&mut tx, 62).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v62 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v62 applied (#1709 Pillar 1: routines/routine_runs storage foundation)"
        );
        Ok(())
    }

    /// v0.8.0 Pillar 2 (#1709) — typed-cognition relation taxonomy
    /// extension. Extends the closed `memory_links.relation` CHECK with
    /// `decomposes_into` / `depends_on` / `advances` so the
    /// Goal/Plan/Step `MemoryKind` vocabulary can be wired into a typed
    /// plan graph (6 -> 9 relations). Postgres twin of the SQLite
    /// `0053_v63_memory_links_typed_cognition_relations.sql`
    /// full-table-rebuild; postgres uses the native
    /// `ALTER TABLE ... DROP CONSTRAINT ... ADD CONSTRAINT ...` rather
    /// than a rebuild (mirrors the v35 `derives_from` CHECK-extend).
    /// Idempotent: re-running `DROP CONSTRAINT IF EXISTS` + re-`ADD`
    /// under the migration tx is replay-safe, and fresh installs carry
    /// the extended constraint inline from `postgres_schema.sql`. The
    /// 9-relation set MUST stay byte-identical to the SQLite CHECK,
    /// `postgres_schema.sql`, and `crate::validate::VALID_RELATIONS`.
    pub(super) async fn migrate_v63(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v63 tx", e))?;

        // Drop + re-add the closed-taxonomy CHECK under the pinned
        // `_wt1a` constraint name (unchanged since v35) with the
        // extended 9-relation set. `DROP CONSTRAINT IF EXISTS` keeps the
        // migration idempotent / replay-safe.
        for stmt in [
            "ALTER TABLE memory_links \
             DROP CONSTRAINT IF EXISTS memory_links_relation_check_wt1a",
            "ALTER TABLE memory_links \
             ADD CONSTRAINT memory_links_relation_check_wt1a \
             CHECK (relation IN ('related_to', 'supersedes', 'contradicts', \
                                 'derived_from', 'reflects_on', 'derives_from', \
                                 'decomposes_into', 'depends_on', 'advances'))",
        ] {
            sqlx::query(stmt)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("v63 memory_links relation CHECK extend", e))?;
        }

        // Literal arm version (crash-safety) — the terminal arm stamps its
        // own number too, so adding v64 needs no edit here (see v57 note).
        record_schema_version(&mut tx, 63).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v63 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v63 applied (#1709 Pillar 2: memory_links.relation CHECK \
             extended with decomposes_into / depends_on / advances)"
        );
        Ok(())
    }

    /// v64 — v0.8.0 Pillar 2 (#1709) typed-cognition `lifecycle_state`
    /// column on `memories` (+ the `archived_memories` mirror so
    /// archive → restore is lossless). Additive
    /// `TEXT NOT NULL DEFAULT 'open'`; Postgres `ADD COLUMN IF NOT EXISTS`
    /// keeps the migration idempotent / replay-safe.
    pub(super) async fn migrate_v64(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v64 tx", e))?;

        for stmt in [
            "ALTER TABLE memories \
             ADD COLUMN IF NOT EXISTS lifecycle_state TEXT NOT NULL DEFAULT 'open'",
            "ALTER TABLE archived_memories \
             ADD COLUMN IF NOT EXISTS lifecycle_state TEXT NOT NULL DEFAULT 'open'",
        ] {
            sqlx::query(stmt)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("v64 add lifecycle_state column", e))?;
        }

        // Literal arm version (crash-safety) — the postgres v57..v63 arms
        // stamp their own literal so a crash mid-ladder records the exact
        // applied tip; v64 keeps the invariant (record the LITERAL 64, NOT
        // CURRENT_SCHEMA_VERSION).
        record_schema_version(&mut tx, 64).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v64 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v64 applied (#1709 Pillar 2: memories.lifecycle_state \
             + archived_memories mirror)"
        );
        Ok(())
    }

    /// v65 — postgres version-stamp no-op (#1709).
    ///
    /// The v65 schema bump restores the sqlite memory_links
    /// `(attest_level, signature)` atomicity TRIGGERS that the v63
    /// sqlite full-table-rebuild dropped. Postgres enforces the same
    /// invariant through a real column CHECK constraint
    /// (#902 / `migrate_v47`), and the v63 postgres migration swapped
    /// only the relation CHECK in place — it never touched the
    /// signature constraint. So there is nothing to apply on postgres;
    /// this arm exists purely to keep `CURRENT_SCHEMA_VERSION` in
    /// lockstep with sqlite (the v51 / v55 / v56 version-stamp-no-op
    /// precedent). Records the LITERAL 65 (crash-safety invariant).
    pub(super) async fn migrate_v65(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v65 tx", e))?;

        record_schema_version(&mut tx, 65).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v65 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v65 applied (#1709: sqlite-only memory_links \
             signature-trigger restore; postgres signature CHECK already intact — \
             version-stamp no-op)"
        );
        Ok(())
    }

    /// v66 — §22 PE-5 (#697): the sqlite `governance_rules.severity`
    /// CHECK gains the `escalate` value (for the `Decision::Escalate`
    /// verdict). The postgres bootstrap schema ships NO
    /// `governance_rules` table (the agent-action governance engine is
    /// sqlite-only), so there is no constraint to ALTER — this arm is a
    /// version-stamp no-op (the v51 / v53 / v55 / v56 / v65 precedent).
    /// Stamps the LITERAL 66 (crash-safety: a crash mid-ladder records
    /// the exact applied tip, NOT `CURRENT_SCHEMA_VERSION`).
    pub(super) async fn migrate_v66(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v66 tx", e))?;

        record_schema_version(&mut tx, 66).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v66 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v66 applied (#697 §22 PE-5: governance_rules.severity \
             escalate CHECK is sqlite-only; postgres ships no governance_rules table — \
             version-stamp no-op)"
        );
        Ok(())
    }

    /// v67 — #1720 A1 (v0.8.0 Workstream-A): index
    /// `metadata.target_agent_id` for the A2 owner-keyed `private`
    /// visibility clause (`agent_id_idx = ?caller OR
    /// target_agent_id_idx = ?caller`). The postgres twin of the sqlite
    /// v67 arm; mirrors the `agent_id_idx` generated-column precedent
    /// (`metadata ->> 'agent_id'`, postgres_schema.sql:93) swapping the
    /// key to `target_agent_id`. Postgres has no VIRTUAL generated
    /// columns, so this is a STORED generated column (the
    /// scope_idx / agent_id_idx convention). Pure additive
    /// `ADD COLUMN IF NOT EXISTS` (Postgres 14+) + `CREATE INDEX IF NOT
    /// EXISTS` — idempotent + replay-safe (fresh schemas carry both
    /// inline in postgres_schema.sql). This unit ONLY adds the column +
    /// index; the visibility-predicate change itself is A2 (separate).
    /// Stamps the LITERAL 67 (crash-safety: a crash mid-ladder records
    /// the exact applied tip, NOT `CURRENT_SCHEMA_VERSION`).
    pub(super) async fn migrate_v67(&self) -> StoreResult<()> {
        // v1.0.0 #2614 — BLOCKING DDL. `ADD COLUMN ... GENERATED ALWAYS AS
        // ... STORED` must compute and store the value for every existing row,
        // so postgres REWRITES the table under ACCESS EXCLUSIVE — exactly the
        // v57 class, not the metadata-only `ADD COLUMN <nullable, no default>`
        // this arm's own prose calls "pure additive". #2614's audit-every-arm
        // clause named v57 and v89; this is the third, and it was still on the
        // pooled path (`lock_timeout = 5 s` from `after_connect`), so one
        // ordinary in-flight writer could brick a boot here identically.
        // Routed through the same dedicated-connection helper; the stamp is
        // the LITERAL 67 (crash-safety) and rides INSIDE the helper's
        // transaction with the DDL.
        self.run_blocking_ddl_arm(
            67,
            "v67 (#1720 A1 target_agent_id_idx stored generated column)",
            TABLE_MEMORIES,
            &[
                "ALTER TABLE memories ADD COLUMN IF NOT EXISTS target_agent_id_idx \
                 TEXT GENERATED ALWAYS AS (metadata ->> 'target_agent_id') STORED",
                "CREATE INDEX IF NOT EXISTS idx_memories_target_agent_id \
                 ON memories (target_agent_id_idx)",
            ],
        )
        .await?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v67 applied (#1720 A1: memories.target_agent_id_idx \
             STORED generated column + idx_memories_target_agent_id)"
        );
        Ok(())
    }

    /// v68 — #228 / #1728 (v0.8.0 encryption wire-up, Commit A) — add the
    /// `encrypted_envelope` BYTEA column to `memories` (the postgres twin
    /// of the sqlite v44 column — the #228 primitive landed it on sqlite
    /// ONLY) AND mirror it onto `archived_memories` so archiving an
    /// encrypted memory carries the ciphertext envelope into the archive
    /// and archive → restore round-trips it losslessly (the v49
    /// lossless-archive precedent). Additive + nullable: NULL on every row
    /// until encryption is wired into the write paths (Commit B), so this
    /// is behaviorally inert today. `ADD COLUMN ... BYTEA` (nullable, no
    /// default) is a metadata-only operation on postgres — no table
    /// rewrite. Idempotent via `IF NOT EXISTS` (fresh schemas inherit the
    /// column inline from `postgres_schema.sql`).
    pub(super) async fn migrate_v68(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v68 tx", e))?;

        sqlx::query("ALTER TABLE memories ADD COLUMN IF NOT EXISTS encrypted_envelope BYTEA")
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("v68 add memories.encrypted_envelope", e))?;

        sqlx::query(
            "ALTER TABLE archived_memories ADD COLUMN IF NOT EXISTS encrypted_envelope BYTEA",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("v68 add archived_memories.encrypted_envelope", e))?;

        // Literal arm version (crash-safety) — see the v57 arm note.
        record_schema_version(&mut tx, 68).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v68 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v68 applied (#228/#1728: encrypted_envelope BYTEA on \
             memories + archived_memories — at-rest encryption column parity + archive carry)"
        );
        Ok(())
    }

    /// v69 (#1735, Pillar-4 4.C) — `kg_projection_outbox` table backing the
    /// staggered AGE cold-path. When `AI_MEMORY_AGE_PROJECTION_MODE=deferred`,
    /// `link_internal` enqueues a pending-projection row here in the SAME tx
    /// as the relational `memory_links` INSERT (instead of running the
    /// synchronous inline AGE MERGE), and the cold drainer worker projects
    /// pending rows into `memory_graph` out-of-band. Postgres-only — AGE is
    /// postgres-only; SQLite's `migrate` stamps v69 as a no-op (no graph
    /// backend, find_paths always reads the relational recursive-CTE).
    ///
    /// `projected_at IS NULL` marks a pending row (mirrors
    /// `federation_push_dlq.replayed_at`); quarantine is by `attempt_count`
    /// threshold in the drainer's take-query, not a separate column.
    pub(super) async fn migrate_v69(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v69 tx", e))?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS kg_projection_outbox ( \
                 id            BIGSERIAL PRIMARY KEY, \
                 source_id     TEXT NOT NULL, \
                 target_id     TEXT NOT NULL, \
                 relation      TEXT NOT NULL, \
                 attempt_count INTEGER NOT NULL DEFAULT 0, \
                 last_error    TEXT NULL, \
                 created_at    TIMESTAMPTZ NOT NULL DEFAULT now(), \
                 projected_at  TIMESTAMPTZ NULL \
             )",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("v69 create kg_projection_outbox", e))?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_kg_projection_outbox_pending \
                 ON kg_projection_outbox(created_at) WHERE projected_at IS NULL",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("v69 index kg_projection_outbox pending", e))?;

        // Literal arm version (crash-safety) — see the v57 arm note.
        record_schema_version(&mut tx, 69).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v69 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v69 applied (#1735 Pillar-4 4.C: kg_projection_outbox — \
             staggered AGE cold-path projection queue)"
        );
        Ok(())
    }

    /// v70 (#1771, 5-agent vote 4d3ea1c5) — `archived_memory_links`
    /// edge-preservation snapshot table. archive-then-delete copies only
    /// the memory ROW into `archived_memories`; the same-tx cascade
    /// `DELETE FROM memories` reaps the row's `memory_links` (FK
    /// `ON DELETE CASCADE`), so `restore_archived` brought the row back
    /// with an empty edge graph. This table is the snapshot destination.
    ///
    /// **Postgres scope at v70:** the table + schema bump only — the
    /// snapshot-before-delete + restore-re-insert wiring landed on SQLite
    /// first, with postgres a tracked follow-up. #2318 truth-fix: that
    /// follow-up SHIPPED — `PostgresStore::forget` and `archive_by_ids`
    /// snapshot, and `archive_restore` re-inserts every preserved edge
    /// whose endpoints still exist (pinned by
    /// `archive_restore_preserves_links_pg_1771`). The identical stale
    /// "tracked POSTGRES follow-up" sentence was corrected in the sqlite
    /// twin at #2318 but MISSED here, so this doc kept claiming a gap that
    /// had been closed for two releases. #3161 completes the set: the
    /// `update_with_archive_on_supersede`, `run_gc` and `size_gc` funnels
    /// snapshot too, so EVERY postgres archive-then-delete path preserves
    /// the edge graph.
    ///
    /// Additive `CREATE TABLE IF NOT EXISTS` (the v59/v60/v69 precedent) —
    /// no rewrite of an existing table, replay-safe. Mirrors `memory_links`
    /// columns but carries NO `REFERENCES memories(id)` FK (archive table,
    /// like `archived_memories`) plus an `archived_at` stamp.
    pub(super) async fn migrate_v70(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v70 tx", e))?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS archived_memory_links ( \
                 source_id    TEXT NOT NULL, \
                 target_id    TEXT NOT NULL, \
                 relation     TEXT NOT NULL DEFAULT 'related_to', \
                 created_at   TIMESTAMPTZ NOT NULL, \
                 valid_from   TIMESTAMPTZ, \
                 valid_until  TIMESTAMPTZ, \
                 observed_by  TEXT, \
                 signature    BYTEA, \
                 attest_level TEXT, \
                 archived_at  TIMESTAMPTZ NOT NULL DEFAULT now(), \
                 PRIMARY KEY (source_id, target_id, relation) \
             )",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("v70 create archived_memory_links", e))?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS archived_memory_links_source_idx \
                 ON archived_memory_links(source_id)",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("v70 index archived_memory_links source", e))?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS archived_memory_links_target_idx \
                 ON archived_memory_links(target_id)",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("v70 index archived_memory_links target", e))?;

        // Literal arm version (crash-safety) — see the v57 arm note.
        record_schema_version(&mut tx, 70).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v70 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v70 applied (#1771: archived_memory_links — \
             archive-link edge-preservation snapshot table)"
        );
        Ok(())
    }

    /// v71 (#1821 / W2.3 / gap G30, 5-agent vote 4d3ea1c5) — the signed
    /// FORGET-tombstone table (postgres mirror of the sqlite v71 arm). The
    /// federation receive funnel checks it before accepting an inbound write
    /// so a forgotten row cannot be resurrected via LWW. Identity + time +
    /// signature only — NO content fingerprint (that would re-leak the erased
    /// row). Pure additive `CREATE TABLE IF NOT EXISTS`.
    pub(super) async fn migrate_v71(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v71 tx", e))?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS forget_tombstones ( \
                 memory_id    TEXT PRIMARY KEY, \
                 namespace    TEXT NOT NULL, \
                 forgotten_at TEXT NOT NULL, \
                 agent_id     TEXT, \
                 signature    BYTEA \
             )",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("v71 create forget_tombstones", e))?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS forget_tombstones_namespace_idx \
                 ON forget_tombstones(namespace)",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("v71 index forget_tombstones", e))?;

        record_schema_version(&mut tx, 71).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v71 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v71 applied (#1821: forget_tombstones — signed \
             FORGET-tombstone resurrection guard)"
        );
        Ok(())
    }

    /// v72 (#1823 / v0.9.0 G6, append-only spine step 1) — the signed
    /// identity-only `memory_revisions` revision ledger (postgres mirror of
    /// the sqlite v72 arm). The (step 2+) append-only write paths route one
    /// signed leaf here per supersede / tombstone / forget / archive /
    /// expire / evict / consolidate transition via
    /// [`pg_append_revision_leaf_in_tx`]. Identity + time + signature only —
    /// NO content fingerprint (that would re-leak an erased row). `prev_hash`
    /// + `sequence` mirror `signed_events` for a verifiable hash chain. Pure
    /// additive `CREATE TABLE IF NOT EXISTS`.
    pub(super) async fn migrate_v72(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v72 tx", e))?;

        sqlx::raw_sql(MIGRATION_V72_MEMORY_REVISIONS)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("v72 create memory_revisions", e))?;

        record_schema_version(&mut tx, 72).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v72 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v72 applied (#1823: memory_revisions — signed \
             identity-only append-only revision ledger)"
        );
        Ok(())
    }

    /// v73 (#1822, v0.9.0 G5a) — audit cause-binding: add the additive
    /// nullable `signed_events.cause_hash` column. Idempotent
    /// `ADD COLUMN IF NOT EXISTS` — fresh installs already carry the
    /// column from `postgres_schema.sql`, and there is NO backfill
    /// (pre-v73 rows keep `cause_hash NULL`, which contributes zero
    /// canonical bytes so their chain links verify unchanged).
    pub(super) async fn migrate_v73(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v73 tx", e))?;

        sqlx::raw_sql(MIGRATION_V73_SIGNED_EVENTS_CAUSE)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("apply v73 signed_events cause", e))?;

        record_schema_version(&mut tx, 73).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v73 migration", e))?;

        tracing::info!(
            target: TRACE_TARGET,
            "schema migration v73 applied (#1822: signed_events cause_hash — \
             audit cause-binding)"
        );
        Ok(())
    }

    /// v74 (#1825, v0.9.0 G8) — additive content-addressed BLAKE3
    /// content-id: add the `memories.cid` (TEXT) + `memories.cid_genesis`
    /// (BYTEA) columns + `idx_memories_cid`, then backfill `cid` for legacy
    /// genesis rows. Idempotent `ADD COLUMN IF NOT EXISTS` DDL; fresh
    /// installs already carry the columns from `postgres_schema.sql`.
    ///
    /// The backfill is chunked and runs in `version <= 1` genesis rows with
    /// no `in_place_edit` archive snapshot (mirrors the sqlite v74
    /// backfill); a row whose sealed content cannot be decrypted is SKIPPED
    /// (left NULL), never aborting the migration. `record_schema_version`
    /// runs ONLY after the sweep completes.
    pub(super) async fn migrate_v74(&self) -> StoreResult<()> {
        // 1. Additive DDL in its own tx.
        {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("begin v74 ddl tx", e))?;
            sqlx::raw_sql(MIGRATION_V74_MEMORIES_CID)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("apply v74 memories cid", e))?;
            tx.commit()
                .await
                .map_err(|e| to_store_err("commit v74 ddl", e))?;
        }

        // 2. Chunked backfill (tx-per-chunk). `set_embeddings_batch` shape.
        let stamped = self.backfill_memory_cids().await?;

        // 3. Stamp the schema version ONLY after the sweep.
        {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("begin v74 stamp tx", e))?;
            // v74 is no longer the ladder head (v75 is); stamp the literal
            // so the same-run v75 arm advances past it.
            record_schema_version(&mut tx, 74).await?;
            tx.commit()
                .await
                .map_err(|e| to_store_err("commit v74 stamp", e))?;
        }

        tracing::info!(
            target: TRACE_TARGET,
            stamped,
            "schema migration v74 applied (#1825: memories.cid / cid_genesis — \
             additive BLAKE3 content-id; backfilled {stamped} legacy genesis rows)"
        );
        Ok(())
    }
}
