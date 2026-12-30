// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// Run schema migrations on the connection. Called after bootstrap schema
    /// is loaded. Reads the current schema_version, then applies all pending
    /// migrations in a transaction per version step (matching SQLite behavior
    /// in crate::storage::migrations::migrate).
    ///
    /// # Errors
    ///
    /// Returns `StoreError::BackendUnavailable` if migration fails.
    #[cfg(test)]
    pub(super) async fn migrate(&self) -> StoreResult<()> {
        // v0.7.0 ship-hardening: serialize concurrent migrate() applies
        // across processes (and across in-process parallel connect()
        // calls) via a session-scoped advisory lock. Without it, racing
        // CREATE INDEX / ADD CONSTRAINT / ALTER TYPE DDL statements
        // collide and surface as `tuple concurrently updated`,
        // `pg_class_relname_nsp_index` duplicate key, or `constraint
        // already exists`. Empirically caught during the
        // 2026-05-19 LAN-parity audit (17 of 37 cargo SAL-postgres
        // failures were this race).
        //
        // The lock is acquired on a dedicated connection held for the
        // entire migration ladder. Other callers (other processes OR
        // in-process parallel connects) POLL for it (v1.0.0 #3519 — a
        // blocking `pg_advisory_lock` wait pins a snapshot and deadlocks
        // the holder's `CREATE INDEX CONCURRENTLY`; see
        // `acquire_migration_advisory_lock`), then re-read schema_version
        // inside migrate_locked() and skip via the early-return when
        // current_version >= CURRENT_SCHEMA_VERSION. The session-scoped
        // lock is released explicitly via pg_advisory_unlock_all() and
        // implicitly when the dedicated connection drops.
        let mut lock_conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| to_store_err("acquire migration lock connection", e))?;

        // QC P0: clear statement_timeout / lock_timeout on the lock
        // connection (per-session default is 30s from `after_connect`).
        // v1.0.0 #3519 — the wait is now a poll of short
        // `pg_try_advisory_lock` probes, each of which finishes far inside
        // 30 s, so the clearing no longer keeps the WAIT alive; it is kept to
        // hold the relaxed-GUC posture identical to the bootstrap twin (and
        // with it the #3074 close-instead-of-return).
        if let Err(e) =
            prepare_migration_lock_connection(&mut lock_conn, MIGRATION_LOCK_SITE_MIGRATE).await
        {
            release_migration_advisory_lock(lock_conn).await;
            return Err(e);
        }

        // Run the migration body, capturing the result so we can always
        // release the lock even on a per-migration failure.
        let mut result = self.migrate_locked_with_contention_retry().await;
        if result.is_ok() {
            // #9176 F6: under the same advisory lock, so two processes opening
            // one restored database mint one epoch, not two.
            result = self.bind_sync_seq_node_identity().await;
        }

        // Release ALL advisory locks held in this session and CLOSE the
        // timeout-relaxed connection rather than returning it to the pool with
        // `statement_timeout = 0` (see `release_migration_advisory_lock`).
        release_migration_advisory_lock(lock_conn).await;

        result
    }

    /// #9176 F6: bind the `/sync/since` seq epoch to this database instance.
    /// The identity is `system_identifier:timeline:database oid`; a restore
    /// into another cluster, a PITR (new timeline) or a clone into another
    /// database changes it, and the epoch is then re-minted so every puller
    /// walks this peer again from seq 0 instead of skipping the rows a
    /// lowered head re-assigns. A first bind (NULL) only records the value.
    ///
    /// Fails closed for data: an identity that cannot be read (a role without
    /// `pg_control_system`) logs a WARN and keeps the epoch, which is the
    /// pre-#9176 behaviour; it never blocks the open. Residual, documented in
    /// the migration: a same-database `pg_restore --clean` keeps all three
    /// parts; that restore re-mints when the operator sets `node_identity`
    /// to any other non-NULL value (for example `'restored'`) before the
    /// first reopen.
    pub(super) async fn bind_sync_seq_node_identity(&self) -> StoreResult<()> {
        let identity: Option<String> = match sqlx::query_scalar(
            "SELECT (SELECT system_identifier::text FROM pg_control_system()) \
                 || ':' || substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8) \
                 || ':' || (SELECT oid::text FROM pg_database \
                            WHERE datname = current_database())",
        )
        .fetch_one(&self.pool)
        .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "sync_seq: node identity unreadable; epoch kept");
                return Ok(());
            }
        };
        let Some(identity) = identity else {
            tracing::warn!("sync_seq: node identity unreadable; epoch kept");
            return Ok(());
        };
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin sync_seq identity tx", e))?;
        let stored: Option<Option<String>> = sqlx::query_scalar(
            "SELECT node_identity FROM sync_seq_counter WHERE id = 1 FOR UPDATE",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| to_store_err("read sync_seq node identity", e))?;
        match stored {
            // No counter row: nothing to bind (the walk fails closed on it).
            None => {}
            Some(Some(prev)) if prev == identity => {}
            Some(prev) => {
                let remint = prev.is_some();
                let sql = if remint {
                    "UPDATE sync_seq_counter SET node_identity = $1, \
                       epoch = replace(gen_random_uuid()::text, '-', '') WHERE id = 1"
                } else {
                    "UPDATE sync_seq_counter SET node_identity = $1 WHERE id = 1"
                };
                sqlx::query(sql)
                    .bind(&identity)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("bind sync_seq node identity", e))?;
                if remint {
                    tracing::warn!(
                        "sync_seq: database instance changed since the last open; \
                         seq epoch re-minted, pullers rewalk from 0"
                    );
                }
            }
        }
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit sync_seq identity tx", e))?;
        Ok(())
    }

    /// The actual migration ladder body. Held under the
    /// `MIGRATION_ADVISORY_LOCK_KEY` advisory lock acquired in
    /// [`Self::migrate`] — do not call directly from outside that
    /// wrapper without holding the lock, or the cross-process
    /// serialization invariant is lost.
    /// v1.0.0 #2614 — [`Self::migrate_locked`] plus a LADDER-level retry for
    /// the transient lock-contention class.
    ///
    /// Every arm that is not blocking DDL still runs on a POOLED connection
    /// carrying `after_connect`'s `lock_timeout = 5 s`, and even a
    /// metadata-only `ALTER TABLE` / `CREATE INDEX` needs a brief exclusive
    /// lock that an ordinary in-flight writer can hold off past 5 s. Pre-fix,
    /// losing that race propagated straight out of `connect()` and the daemon
    /// did not boot.
    ///
    /// Retrying the BODY (not the process) is safe and cheap: `migrate_locked`
    /// re-reads `schema_version` and skips every arm already applied, and each
    /// arm is independently idempotent by construction (`IF NOT EXISTS` DDL +
    /// a stamp under `ON CONFLICT DO NOTHING`). The budget is bounded —
    /// [`DDL_ARM_MAX_ATTEMPTS`] attempts on the same backoff schedule as a
    /// blocking arm — and exhausting it is a CLEAR REFUSAL, never an unbounded
    /// loop. A blocking arm that already spent its OWN budget is not retried
    /// again here (see [`DDL_BUDGET_EXHAUSTED_MARKER`]), so the two budgets ADD
    /// rather than multiply.
    ///
    /// # Both callers hold the advisory lock
    ///
    /// This MUST be called with `MIGRATION_ADVISORY_LOCK_KEY` already held, so
    /// no other daemon thunders in behind the retries. Both call sites do:
    /// [`Self::migrate`] takes it on its own dedicated connection, and
    /// `connect_*` holds the BOOTSTRAP advisory lock across the whole
    /// bootstrap + ladder.
    ///
    /// Calling it from `connect_*` is the point: `connect_*` invokes
    /// `migrate_locked` DIRECTLY (it must not re-acquire an advisory lock from
    /// a different session), so a retry that lived only inside
    /// [`Self::migrate`] would cover the `ai-memory migrate` CLI and MISS the
    /// boot path — which is the only path #2614 is actually about.
    ///
    /// # Errors
    ///
    /// The last attempt's [`StoreError`].
    pub(super) async fn migrate_locked_with_contention_retry(&self) -> StoreResult<()> {
        let mut result = self.migrate_locked().await;
        let mut attempt: u32 = 1;
        while attempt < DDL_ARM_MAX_ATTEMPTS
            && result
                .as_ref()
                .err()
                .is_some_and(is_lock_contention_store_err)
        {
            let backoff_ms = DDL_ARM_RETRY_BACKOFF_MS.saturating_mul(1_u64 << (attempt - 1));
            tracing::warn!(
                target: TRACE_TARGET,
                attempt,
                max_attempts = DDL_ARM_MAX_ATTEMPTS,
                backoff_ms,
                err = %result.as_ref().err().map_or_else(String::new, ToString::to_string),
                "#2614: a migrate arm lost a lock race to an in-flight writer; backing off \
                 and re-entering the ladder (already-applied arms are skipped)"
            );
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            attempt += 1;
            result = self.migrate_locked().await;
        }
        if let Err(e) = &result
            && is_lock_contention_store_err(e)
        {
            tracing::error!(
                target: TRACE_TARGET,
                attempts = attempt,
                err = %e,
                "#2614: REFUSING to boot — a schema migration could not acquire its table \
                 lock after {attempt} attempts. This is lock CONTENTION, not corruption: \
                 nothing was half-applied (each arm stamps its version inside the same \
                 transaction as its DDL), and the next start retries. Drain or terminate \
                 the blocking writer (`SELECT pid, query FROM pg_stat_activity WHERE \
                 state <> 'idle'`), or apply the arm by hand in a maintenance window."
            );
        }
        result
    }

    pub(super) async fn migrate_locked(&self) -> StoreResult<()> {
        // Read the current version from schema_version table — this is
        // re-read under the lock so racers that queued while another
        // process applied the ladder see the up-to-date value and
        // early-return.
        let current_version: Option<i32> =
            sqlx::query_scalar(ai_memory_sal::sal_sql_consts::SELECT_SCHEMA_VERSION_SQL)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| to_store_err(ai_memory_core::errors::msg::READ_SCHEMA_VERSION, e))?;

        let current_version = current_version.unwrap_or(0);

        // v1.0.0 #2564 — LOW-end guard, defense-in-depth behind the
        // pre-bootstrap gate in `connect_*` (the #2445 twin, one rung down).
        // `unwrap_or(0)` above is exactly the coercion the issue names: a
        // deleted / zeroed / negative stamp lands here as 0 and would replay
        // the whole ladder over live data. Refuse when the database is provably
        // not fresh; a negative stamp is illegal outright.
        if current_version < 1 {
            let impossible: bool = if current_version < 0 {
                true
            } else {
                schema_stamp_zero_is_impossible(&self.pool).await?
            };
            if impossible {
                ai_memory_sal::sal_schema::SchemaStamp::Zeroed(i64::from(current_version))
                    .operable_version(
                        ai_memory_sal::sal_schema::BACKEND_POSTGRES,
                        POSTGRES_STORE_LABEL,
                    )?;
            }
        }

        // STD2-P1-1 (#10830) — refuse a poisoned ledger inside `migrate_locked`
        // unconditionally (ignoring any schema-ahead override hatch),
        // defense-in-depth behind the pre-bootstrap connect gate.
        ai_memory_sal::sal_schema::assert_schema_not_poisoned(
            i64::from(current_version),
            ai_memory_sal::sal_schema::BACKEND_POSTGRES,
            POSTGRES_STORE_LABEL,
        )?;

        // v1.0.0 #2445 — DOWNGRADE guard, defense-in-depth behind the
        // pre-bootstrap gate in `connect_*`. `>` refuses (an older binary
        // writing a newer schema drops columns it does not know); `==` keeps
        // the historical no-op fast path byte-for-byte.
        if current_version > CURRENT_SCHEMA_VERSION {
            ai_memory_sal::sal_schema::evaluate_schema_guard(
                i64::from(current_version),
                i64::from(CURRENT_SCHEMA_VERSION),
                ai_memory_sal::sal_schema::BACKEND_POSTGRES,
                POSTGRES_STORE_LABEL,
            )?;
            // Hatched: leave the database exactly as found (see `connect_*`).
            return Ok(());
        }
        if current_version == CURRENT_SCHEMA_VERSION {
            self.ensure_w2e_schema_upgrades().await?;
            self.ensure_pqc_prep_schema_upgrades().await?;
            return Ok(());
        }

        // Apply each migration step in its own transaction for idempotence.
        // Versions 15→28 are stamped in order; each migrate_vN function is
        // independently idempotent (column-existence checks + IF NOT EXISTS
        // DDL) so re-running the migrator on a partially-stamped database
        // is safe.
        if current_version < 15 {
            self.migrate_v15().await?;
        }
        // v0.7.0 #1045 (Agent-3 #10) — v16 is intentionally skipped
        // on postgres. SQLite's v16 is `0016_v07_transcripts.sql`
        // (Form-5 conversation-transcript substrate). The postgres
        // adapter inlines the `transcripts` table directly into the
        // fresh-install schema at `src/store/postgres_schema.sql`
        // so an upgraded postgres install lands the table via the
        // schema-init path rather than an incremental ALTER ladder.
        // Skipping the v16 arm keeps the ladder numbering aligned
        // with sqlite (so `CURRENT_SCHEMA_VERSION = N` stays the
        // same value on both backends) without re-applying the
        // transcripts DDL on already-initialised postgres deployments.
        if current_version < 17 {
            self.migrate_v17().await?;
        }
        if current_version < 18 {
            self.migrate_v18().await?;
        }
        if current_version < 19 {
            self.migrate_v19().await?;
        }
        if current_version < 20 {
            self.migrate_v20().await?;
        }
        if current_version < 21 {
            self.migrate_v21().await?;
        }
        if current_version < 22 {
            self.migrate_v22().await?;
        }
        if current_version < 23 {
            self.migrate_v23().await?;
        }
        if current_version < 24 {
            self.migrate_v24().await?;
        }
        if current_version < 25 {
            self.migrate_v25().await?;
        }
        if current_version < 26 {
            self.migrate_v26().await?;
        }
        if current_version < 27 {
            self.migrate_v27().await?;
        }
        if current_version < 28 {
            self.migrate_v28().await?;
        }
        if current_version < 29 {
            // v29 connect-time pass: stamp the version once the
            // schema is conformant. The actual `vector(N)` conversion
            // is operator-initiated via `ai-memory schema-init
            // --embedding-dim <N>`; this no-op pass just records that
            // the daemon understands v29 semantics.
            self.migrate_v29_stamp().await?;
        }
        if current_version < 30 {
            self.migrate_v30().await?;
        }
        if current_version < 31 {
            self.migrate_v31().await?;
        }
        if current_version < 32 {
            self.migrate_v32().await?;
        }
        if current_version < 33 {
            self.migrate_v33().await?;
        }
        if current_version < 34 {
            self.migrate_v34().await?;
        }
        if current_version < 35 {
            self.migrate_v35().await?;
        }
        if current_version < 36 {
            self.migrate_v36().await?;
        }
        if current_version < 37 {
            self.migrate_v37().await?;
        }
        if current_version < 38 {
            self.migrate_v38().await?;
        }
        if current_version < 39 {
            self.migrate_v39().await?;
        }
        if current_version < 40 {
            self.migrate_v40().await?;
        }
        if current_version < 41 {
            self.migrate_v41().await?;
        }
        if current_version < 42 {
            self.migrate_v42().await?;
        }
        if current_version < 43 {
            self.migrate_v43().await?;
        }
        if current_version < 44 {
            self.migrate_v44().await?;
        }
        if current_version < 45 {
            self.migrate_v45().await?;
        }
        if current_version < 46 {
            self.migrate_v46().await?;
        }
        if current_version < 47 {
            self.migrate_v47().await?;
        }
        if current_version < 48 {
            self.migrate_v48().await?;
        }
        if current_version < 49 {
            self.migrate_v49().await?;
        }
        if current_version < 50 {
            self.migrate_v50().await?;
        }
        if current_version < 51 {
            self.migrate_v51().await?;
        }
        if current_version < 52 {
            self.migrate_v52().await?;
        }
        if current_version < 53 {
            self.migrate_v53().await?;
        }
        if current_version < 54 {
            self.migrate_v54().await?;
        }
        if current_version < 55 {
            self.migrate_v55().await?;
        }
        if current_version < 56 {
            self.migrate_v56().await?;
        }
        if current_version < 57 {
            self.migrate_v57().await?;
        }
        if current_version < 58 {
            self.migrate_v58().await?;
        }
        if current_version < 59 {
            self.migrate_v59().await?;
        }
        if current_version < 60 {
            self.migrate_v60().await?;
        }
        if current_version < 61 {
            self.migrate_v61().await?;
        }
        if current_version < 62 {
            self.migrate_v62().await?;
        }
        if current_version < 63 {
            self.migrate_v63().await?;
        }
        if current_version < 64 {
            self.migrate_v64().await?;
        }
        if current_version < 65 {
            self.migrate_v65().await?;
        }
        if current_version < 66 {
            self.migrate_v66().await?;
        }
        if current_version < 67 {
            self.migrate_v67().await?;
        }
        if current_version < 68 {
            self.migrate_v68().await?;
        }
        if current_version < 69 {
            self.migrate_v69().await?;
        }
        if current_version < 70 {
            self.migrate_v70().await?;
        }
        if current_version < 71 {
            self.migrate_v71().await?;
        }
        if current_version < 72 {
            self.migrate_v72().await?;
        }
        if current_version < 73 {
            self.migrate_v73().await?;
        }
        if current_version < 74 {
            self.migrate_v74().await?;
        }
        if current_version < 75 {
            self.migrate_v75().await?;
        }
        if current_version < 76 {
            self.migrate_v76().await?;
        }
        if current_version < 77 {
            self.migrate_v77().await?;
        }
        if current_version < 78 {
            self.migrate_v78().await?;
        }
        if current_version < 79 {
            self.migrate_v79().await?;
        }
        if current_version < 80 {
            self.migrate_v80().await?;
        }
        if current_version < 81 {
            self.migrate_v81().await?;
        }
        if current_version < 82 {
            self.migrate_v82().await?;
        }
        if current_version < 83 {
            self.migrate_v83().await?;
        }
        if current_version < 84 {
            self.migrate_v84().await?;
        }
        if current_version < 85 {
            self.migrate_v85().await?;
        }
        if current_version < 86 {
            self.migrate_v86().await?;
        }
        if current_version < 87 {
            self.migrate_v87().await?;
        }
        if current_version < 88 {
            self.migrate_v88().await?;
        }
        if current_version < 89 {
            self.migrate_v89().await?;
        }
        if current_version < 90 {
            self.migrate_v90().await?;
        }
        if current_version < 91 {
            self.migrate_v91().await?;
        }
        if current_version < 92 {
            self.migrate_v92().await?;
        }
        if current_version < 93 {
            self.migrate_v93().await?;
        }
        if current_version < 94 {
            self.migrate_v94().await?;
        }
        if current_version < 95 {
            self.migrate_v95().await?;
        }
        if current_version < 96 {
            self.migrate_v96().await?;
        }
        if current_version < 97 {
            self.migrate_v97().await?;
        }
        if current_version < 98 {
            self.migrate_v98().await?;
        }
        if current_version < 99 {
            self.migrate_v99().await?;
        }
        if current_version < 100 {
            self.migrate_v100().await?;
        }
        if current_version < 101 {
            self.migrate_v101().await?;
        }
        if current_version < 102 {
            self.migrate_v102().await?;
        }
        if current_version < 103 {
            self.migrate_v103().await?;
        }
        if current_version < 104 {
            self.migrate_v104().await?;
        }
        if current_version < 105 {
            self.migrate_v105().await?;
        }
        if current_version < 106 {
            self.migrate_v106().await?;
        }
        if current_version < 107 {
            self.migrate_v107().await?;
        }
        if current_version < 108 {
            self.migrate_v108().await?;
        }
        if current_version < 109 {
            self.migrate_v109().await?;
        }
        if current_version < 110 {
            self.migrate_v110().await?;
        }
        if current_version < 111 {
            self.migrate_v111().await?;
        }
        if current_version < 112 {
            self.migrate_v112().await?;
        }
        if current_version < CURRENT_SCHEMA_VERSION {
            self.migrate_v113().await?;
        }

        self.ensure_w2e_schema_upgrades().await?;
        self.ensure_pqc_prep_schema_upgrades().await?;
        Ok(())
    }

    /// #10830 (`S3-NHI-P1-4` + `NHI-P1-5`) — idempotent post-ladder schema
    /// upgrades for `signed_events.key_id` and `offloaded_blobs` composite PK
    /// `(agent_id, namespace, ref_id)`. Cheap catalog probes skip DDL when
    /// already applied so steady-state opens take no exclusive table locks.
    async fn ensure_w2e_schema_upgrades(&self) -> StoreResult<()> {
        let has_key_id: bool = sqlx::query_scalar(
            "SELECT EXISTS ( \
                 SELECT 1 FROM information_schema.columns \
                 WHERE table_schema = current_schema() \
                   AND table_name = 'signed_events' \
                   AND column_name = 'key_id' \
             )",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("probe signed_events.key_id", e))?;
        if !has_key_id {
            sqlx::query("ALTER TABLE signed_events ADD COLUMN IF NOT EXISTS key_id TEXT")
                .execute(&self.pool)
                .await
                .map_err(|e| to_store_err("add signed_events.key_id", e))?;
        }

        let offload_pk_cols: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) \
             FROM pg_index i \
             JOIN pg_class c ON c.oid = i.indrelid \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = current_schema() \
               AND c.relname = 'offloaded_blobs' \
               AND i.indisprimary \
               AND array_length(i.indkey, 1) = 3",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("probe offloaded_blobs composite pk", e))?;
        if offload_pk_cols == 0 {
            let offload_exists: bool = sqlx::query_scalar(
                "SELECT EXISTS ( \
                     SELECT 1 FROM information_schema.tables \
                     WHERE table_schema = current_schema() \
                       AND table_name = 'offloaded_blobs' \
                 )",
            )
            .fetch_one(&self.pool)
            .await
            .map_err(|e| to_store_err("probe offloaded_blobs exists", e))?;
            if offload_exists {
                let mut tx = self
                    .pool
                    .begin()
                    .await
                    .map_err(|e| to_store_err("begin offloaded_blobs pk upgrade", e))?;
                sqlx::query(
                    "ALTER TABLE offloaded_blobs DROP CONSTRAINT IF EXISTS offloaded_blobs_pkey",
                )
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("drop offloaded_blobs_pkey", e))?;
                sqlx::query(
                    "ALTER TABLE offloaded_blobs \
                     ADD CONSTRAINT offloaded_blobs_pkey PRIMARY KEY (agent_id, namespace, ref_id)",
                )
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("add offloaded_blobs composite pk", e))?;
                sqlx::query(
                    "CREATE INDEX IF NOT EXISTS idx_offloaded_blobs_ref_id \
                     ON offloaded_blobs(ref_id)",
                )
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("create idx_offloaded_blobs_ref_id", e))?;
                tx.commit()
                    .await
                    .map_err(|e| to_store_err("commit offloaded_blobs pk upgrade", e))?;
            }
        }
        Ok(())
    }

    /// `#10521` (`PQC-P1-1` + `PQC-P1-3`) — idempotent post-ladder schema
    /// upgrades adding `suite_id INTEGER NOT NULL DEFAULT 0` and lifting the
    /// fixed 43-char Ed25519 CHECK constraint on `agent_pubkey_history` and
    /// `agent_pubkey_challenges` to suite-aware canonical length checks, plus
    /// additive `suite_id` on `signed_events` and `agent_lineage`.
    async fn ensure_pqc_prep_schema_upgrades(&self) -> StoreResult<()> {
        let missing_pkh_suite: bool = sqlx::query_scalar(
            "SELECT EXISTS ( \
                 SELECT 1 FROM information_schema.tables \
                 WHERE table_schema = current_schema() AND table_name = 'agent_pubkey_history' \
             ) AND NOT EXISTS ( \
                 SELECT 1 FROM information_schema.columns \
                 WHERE table_schema = current_schema() \
                   AND table_name = 'agent_pubkey_history' \
                   AND column_name = 'suite_id' \
             )",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("probe agent_pubkey_history.suite_id", e))?;
        if missing_pkh_suite {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("begin agent_pubkey_history pqc upgrade", e))?;
            sqlx::query(
                "ALTER TABLE agent_pubkey_history \
                 ADD COLUMN IF NOT EXISTS suite_id INTEGER NOT NULL DEFAULT 0 \
                 CHECK (suite_id >= 0)",
            )
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("add agent_pubkey_history.suite_id", e))?;
            sqlx::query(
                "ALTER TABLE agent_pubkey_history \
                 DROP CONSTRAINT IF EXISTS agent_pubkey_history_pubkey_canonical",
            )
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("drop old agent_pubkey_history check", e))?;
            sqlx::query(
                "ALTER TABLE agent_pubkey_history \
                 ADD CONSTRAINT agent_pubkey_history_pubkey_canonical CHECK ( \
                     pubkey_b64 ~ '^[A-Za-z0-9_-]+$' \
                     AND ( \
                         (suite_id = 0 AND length(pubkey_b64) = 43 AND right(pubkey_b64, 1) IN \
                             ('A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8')) \
                         OR (suite_id = 1 AND length(pubkey_b64) = 2603 AND right(pubkey_b64, 1) IN \
                             ('A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8')) \
                         OR (suite_id = 2 AND length(pubkey_b64) = 2646 AND right(pubkey_b64, 1) IN \
                             ('A', 'Q', 'g', 'w')) \
                         OR (suite_id > 2 AND length(pubkey_b64) BETWEEN 43 AND 8192) \
                     ) \
                 )",
            )
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("add suite-aware agent_pubkey_history check", e))?;
            tx.commit()
                .await
                .map_err(|e| to_store_err("commit agent_pubkey_history pqc upgrade", e))?;
        }

        let missing_pkc_suite: bool = sqlx::query_scalar(
            "SELECT EXISTS ( \
                 SELECT 1 FROM information_schema.tables \
                 WHERE table_schema = current_schema() AND table_name = 'agent_pubkey_challenges' \
             ) AND NOT EXISTS ( \
                 SELECT 1 FROM information_schema.columns \
                 WHERE table_schema = current_schema() \
                   AND table_name = 'agent_pubkey_challenges' \
                   AND column_name = 'suite_id' \
             )",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("probe agent_pubkey_challenges.suite_id", e))?;
        if missing_pkc_suite {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("begin agent_pubkey_challenges pqc upgrade", e))?;
            sqlx::query(
                "ALTER TABLE agent_pubkey_challenges \
                 ADD COLUMN IF NOT EXISTS suite_id INTEGER NOT NULL DEFAULT 0 \
                 CHECK (suite_id >= 0)",
            )
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("add agent_pubkey_challenges.suite_id", e))?;
            sqlx::query(
                "ALTER TABLE agent_pubkey_challenges \
                 DROP CONSTRAINT IF EXISTS agent_pubkey_challenges_pubkey_b64_check",
            )
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("drop legacy agent_pubkey_challenges check", e))?;
            sqlx::query(
                "ALTER TABLE agent_pubkey_challenges \
                 DROP CONSTRAINT IF EXISTS agent_pubkey_challenges_pubkey_canonical",
            )
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("drop agent_pubkey_challenges canonical check", e))?;
            sqlx::query(
                "ALTER TABLE agent_pubkey_challenges \
                 ADD CONSTRAINT agent_pubkey_challenges_pubkey_canonical CHECK ( \
                     pubkey_b64 ~ '^[A-Za-z0-9_-]+$' \
                     AND ( \
                         (suite_id = 0 AND length(pubkey_b64) = 43 AND right(pubkey_b64, 1) IN \
                             ('A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8')) \
                         OR (suite_id = 1 AND length(pubkey_b64) = 2603 AND right(pubkey_b64, 1) IN \
                             ('A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8')) \
                         OR (suite_id = 2 AND length(pubkey_b64) = 2646 AND right(pubkey_b64, 1) IN \
                             ('A', 'Q', 'g', 'w')) \
                         OR (suite_id > 2 AND length(pubkey_b64) BETWEEN 43 AND 8192) \
                     ) \
                 )",
            )
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("add suite-aware agent_pubkey_challenges check", e))?;
            tx.commit()
                .await
                .map_err(|e| to_store_err("commit agent_pubkey_challenges pqc upgrade", e))?;
        }

        let missing_se_suite: bool = sqlx::query_scalar(
            "SELECT EXISTS ( \
                 SELECT 1 FROM information_schema.tables \
                 WHERE table_schema = current_schema() AND table_name = 'signed_events' \
             ) AND NOT EXISTS ( \
                 SELECT 1 FROM information_schema.columns \
                 WHERE table_schema = current_schema() \
                   AND table_name = 'signed_events' \
                   AND column_name = 'suite_id' \
             )",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("probe signed_events.suite_id", e))?;
        if missing_se_suite {
            sqlx::query(
                "ALTER TABLE signed_events ADD COLUMN IF NOT EXISTS suite_id INTEGER NOT NULL DEFAULT 0",
            )
            .execute(&self.pool)
            .await
            .map_err(|e| to_store_err("add signed_events.suite_id", e))?;
        }

        let missing_lin_suite: bool = sqlx::query_scalar(
            "SELECT EXISTS ( \
                 SELECT 1 FROM information_schema.tables \
                 WHERE table_schema = current_schema() AND table_name = 'agent_lineage' \
             ) AND NOT EXISTS ( \
                 SELECT 1 FROM information_schema.columns \
                 WHERE table_schema = current_schema() \
                   AND table_name = 'agent_lineage' \
                   AND column_name = 'suite_id' \
             )",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("probe agent_lineage.suite_id", e))?;
        if missing_lin_suite {
            sqlx::query(
                "ALTER TABLE agent_lineage ADD COLUMN IF NOT EXISTS suite_id INTEGER NOT NULL DEFAULT 0",
            )
            .execute(&self.pool)
            .await
            .map_err(|e| to_store_err("add agent_lineage.suite_id", e))?;
        }
        Ok(())
    }
}
