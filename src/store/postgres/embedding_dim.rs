// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// v1.0.0 #2614 — pre-flight observability for one blocking-DDL arm.
    ///
    /// Emits ONE INFO naming `pg_class.reltuples`, the on-disk size, the
    /// projected rewrite duration and the bounded budget, BEFORE the arm takes
    /// its `ACCESS EXCLUSIVE` lock — so a fleet upgrade is auditable instead of
    /// a silent multi-minute gap, and an operator reading journald knows
    /// whether this node is about to rewrite 8 k rows or 300 M.
    ///
    /// The projection is derived from the ONE measurement this repository
    /// actually holds — #2614's reproduction on the certified tier, where the
    /// 30 s `statement_timeout` alone aborted the build at ~17 M rows, i.e.
    /// [`DDL_REWRITE_ROWS_PER_SEC`]. It is an ORDER-OF-MAGNITUDE aid, not a
    /// guarantee, and says so in the log line; a fabricated precise ETA would
    /// be worse than none.
    ///
    /// Best-effort and infallible by construction: a failed catalog probe
    /// must never be the reason a migration does not run, so a probe error
    /// degrades to a DEBUG and the arm proceeds.
    pub(super) async fn log_ddl_preflight(&self, arm_version: i32, label: &str, table: &str) {
        let probe: Result<Option<(f32, i64)>, sqlx::Error> = sqlx::query_as(
            "SELECT c.reltuples, pg_total_relation_size(c.oid)::bigint \
               FROM pg_class c WHERE c.relname = $1 AND c.relkind = 'r'",
        )
        .bind(table)
        .fetch_optional(&self.pool)
        .await;
        let Ok(Some((reltuples, bytes))) = probe else {
            tracing::debug!(
                target: TRACE_TARGET,
                arm = label,
                table,
                "#2614: pre-flight catalog probe unavailable; proceeding with the \
                 blocking-DDL arm without a size estimate"
            );
            return;
        };
        // `reltuples` is -1 on a never-analyzed relation and can be stale;
        // clamp to 0 so the projection is never negative.
        let rows = f64::from(reltuples).max(0.0);
        tracing::info!(
            target: TRACE_TARGET,
            arm = label,
            schema_version = arm_version,
            table,
            estimated_rows = rows,
            table_bytes = bytes,
            projected_secs = rows / DDL_REWRITE_ROWS_PER_SEC,
            lock_timeout_ms = DDL_LOCK_TIMEOUT_MS,
            statement_timeout_ms = DDL_STATEMENT_TIMEOUT_MS,
            "#2614: about to run a BLOCKING DDL migrate arm (rewrites `{table}` under \
             ACCESS EXCLUSIVE). `projected_secs` is an order-of-magnitude estimate from \
             pg_class.reltuples, not a guarantee. Writers to `{table}` block for the \
             duration; the arm refuses (and this node does not boot) rather than \
             half-applying if it cannot get the lock."
        );
    }

    /// v1.0.0 #2614 — run one BLOCKING-DDL migrate arm on a DEDICATED
    /// connection under an EXPLICIT, documented `lock_timeout`, with bounded
    /// retry/backoff and a CLEAR REFUSAL as the terminal failure mode.
    ///
    /// # The defect this closes
    ///
    /// `PgPoolOptions::after_connect` sets `lock_timeout = 5 s`
    /// ([`DEFAULT_LOCK_TIMEOUT_SECS`]) on EVERY pooled connection, and
    /// `connect_*` clears it ONLY on the dedicated advisory-lock connection —
    /// never on the connection an arm's `self.pool.begin()` hands out. Blocking
    /// DDL needs a table lock; ANY ordinary in-flight writer holds it off. The
    /// statement then aborts with `canceling statement due to lock timeout`,
    /// the tx rolls back, the version is NOT stamped, `migrate_locked` returns
    /// `Err`, and `connect()` propagates it with `?` — the daemon cannot boot,
    /// identically on every retry, for as long as any writer is active. That
    /// is concurrency-driven, NOT size-driven: it fires on an 8 k-row table as
    /// readily as a 3-billion-row one (reproduced on the live tier at
    /// 5.002 s with a single uncommitted `INSERT` open).
    ///
    /// # The shape
    ///
    /// 1. **Pre-flight** ([`Self::log_ddl_preflight`]) — one INFO with the row
    ///    estimate and the projected duration before anything locks.
    /// 2. **Dedicated connection** — so the relaxed GUCs cannot leak to an
    ///    unrelated caller, and the arm is never inside anyone else's
    ///    transaction. Closed via [`close_timeout_relaxed_conn`] (#3074) rather
    ///    than returned to the pool outside the `after_connect` envelope.
    /// 3. **Explicit bounded timeouts** — [`DDL_LOCK_TIMEOUT_MS`] /
    ///    [`DDL_STATEMENT_TIMEOUT_MS`]. Neither is cleared to `0`: an unbounded
    ///    wait hangs `connect()` past a supervisor start deadline, which turns
    ///    clean waiters into a genuine restart loop.
    /// 4. **Retry with backoff** on the transient lock-contention SQLSTATEs
    ///    only ([`DDL_RETRYABLE_SQLSTATES`]) — a permanent error (syntax,
    ///    constraint, disk) fails on the FIRST attempt rather than burning the
    ///    budget.
    /// 5. **Fail CLOSED, loudly.** The DDL and the `schema_version` stamp share
    ///    ONE transaction, so a refusal leaves the ladder exactly where it was
    ///    — never half-applied. The terminal error names the arm, the table,
    ///    the budget that was exhausted, and the two operator moves (drain the
    ///    writer, or apply the DDL by hand in a window), instead of the opaque
    ///    `canceling statement due to lock timeout` an operator sees today.
    ///
    /// # Which arms use this, and why the rest do not
    ///
    /// #2614's audit-every-arm clause resolves to exactly the arms that add a
    /// `GENERATED ALWAYS AS ... STORED` column. Postgres must COMPUTE and
    /// STORE that value for every existing row, so it rewrites the table under
    /// `ACCESS EXCLUSIVE` for a duration proportional to the corpus — unlike a
    /// plain nullable `ADD COLUMN` with no default, which has been
    /// metadata-only since PG11. Enumerated by grepping the ladder for
    /// `GENERATED ALWAYS AS`, there are THREE:
    ///
    /// * [`Self::migrate_v57`] — `memories.tsv` + its GIN index.
    /// * [`Self::migrate_v67`] — `memories.target_agent_id_idx` + its btree.
    ///   The issue's own list named only v57 and v89; this one described
    ///   itself as "pure additive" and was the residual.
    /// * [`Self::migrate_v89`] — the v57 column re-expressed (`DROP COLUMN` +
    ///   `ADD COLUMN`, PG16 has no `ALTER COLUMN ... SET EXPRESSION`), plus
    ///   the dependent GIN index.
    ///
    /// Every other arm on the ladder is a metadata-only `ADD COLUMN` /
    /// `CREATE TABLE IF NOT EXISTS` / `CREATE INDEX` / version stamp, which
    /// takes its lock briefly; those keep the pooled path and are covered by
    /// the LADDER-level retry in [`Self::migrate`], so a metadata-only arm
    /// that loses a 5 s lock race is retried rather than bricking the boot.
    /// The v88 index build is a third disposition again — `CONCURRENTLY` +
    /// fail-OPEN, because an index is derived, disposable data
    /// ([`Self::ensure_list_order_indexes`]). A `GENERATED STORED` column is
    /// NOT disposable, so this path fails CLOSED.
    ///
    /// # Deliberately NOT covered
    ///
    /// [`Self::convert_embedding_dim`]'s `ALTER TABLE ... ALTER COLUMN
    /// embedding TYPE vector(N)` is also a full rewrite on a pooled
    /// connection, and it is left alone ON PURPOSE: it is
    /// OPERATOR-INITIATED (`ai-memory schema-init --embedding-dim`), not a
    /// boot-path arm, so losing a lock race there fails one CLI invocation
    /// that the operator can simply re-run — it cannot brick a daemon's boot,
    /// which is the failure class #2614 is about. Named here rather than left
    /// implicit so the audit's boundary is explicit instead of looking like an
    /// omission.
    ///
    /// # Errors
    ///
    /// [`StoreError::BackendUnavailable`] carrying the refusal detail, or the
    /// underlying sqlx error for a permanent (non-contention) failure.
    pub(super) async fn run_blocking_ddl_arm(
        &self,
        arm_version: i32,
        label: &str,
        table: &str,
        stmts: &[&str],
    ) -> StoreResult<()> {
        self.log_ddl_preflight(arm_version, label, table).await;

        let mut attempt: u32 = 1;
        loop {
            let mut conn = self
                .pool
                .acquire()
                .await
                .map_err(|e| to_store_err("acquire blocking-DDL migrate connection", e))?;

            // Explicit, DOCUMENTED per-session budget (see the const docs).
            // Two separate executes: sqlx's prepared protocol rejects
            // multi-statement SQL (the :1094 precedent).
            let mut relax_err = None;
            for stmt in [
                format!("SET lock_timeout = {DDL_LOCK_TIMEOUT_MS}"),
                format!("SET statement_timeout = {DDL_STATEMENT_TIMEOUT_MS}"),
            ] {
                if let Err(e) = sqlx::query(&stmt).execute(&mut *conn).await {
                    relax_err = Some(to_store_err(
                        "relax timeouts on the blocking-DDL migrate connection",
                        e,
                    ));
                    break;
                }
            }
            if let Some(e) = relax_err {
                // The first `SET` may already have landed; CLOSE rather than
                // return a half-relaxed connection to the pool (#3074).
                close_timeout_relaxed_conn(conn).await;
                return Err(e);
            }

            let started = std::time::Instant::now();
            let outcome = Self::apply_ddl_in_tx(&mut conn, arm_version, stmts).await;
            close_timeout_relaxed_conn(conn).await;

            let Err(e) = outcome else {
                tracing::info!(
                    target: TRACE_TARGET,
                    arm = label,
                    attempt,
                    elapsed_ms = started.elapsed().as_millis(),
                    "#2614: blocking-DDL migrate arm applied on a dedicated connection"
                );
                return Ok(());
            };

            if !is_lock_contention_error(&e) {
                return Err(to_store_err(&format!("apply {label} blocking ddl"), e));
            }
            if attempt >= DDL_ARM_MAX_ATTEMPTS {
                return Err(StoreError::BackendUnavailable {
                    backend: crate::store::sal_schema::BACKEND_POSTGRES.to_string(),
                    sqlstate: None,
                    detail: format!(
                        "{DDL_BUDGET_EXHAUSTED_MARKER} REFUSING to boot: schema migration \
                         {label} could not acquire the \
                         ACCESS EXCLUSIVE lock on `{table}` after {DDL_ARM_MAX_ATTEMPTS} \
                         attempts at lock_timeout={DDL_LOCK_TIMEOUT_MS}ms (last error: {e}). \
                         This is lock CONTENTION, not corruption: an ordinary in-flight \
                         writer is holding the table. NOTHING was half-applied — the DDL \
                         and the schema_version stamp share one transaction, so the \
                         database is still at its previous version and this node will \
                         retry on the next start. To clear it: drain or terminate the \
                         blocking writer (`SELECT pid, query FROM pg_stat_activity WHERE \
                         state <> 'idle'`), or apply the arm by hand inside a maintenance \
                         window and let the ladder resume."
                    ),
                });
            }
            let backoff_ms = DDL_ARM_RETRY_BACKOFF_MS.saturating_mul(1_u64 << (attempt - 1));
            tracing::warn!(
                target: TRACE_TARGET,
                arm = label,
                table,
                attempt,
                max_attempts = DDL_ARM_MAX_ATTEMPTS,
                backoff_ms,
                err = %e,
                "#2614: blocking-DDL migrate arm lost the lock race to an in-flight \
                 writer; backing off and retrying (nothing was applied)"
            );
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            attempt += 1;
        }
    }

    /// v1.0.0 #2614 — apply one blocking-DDL arm's statements AND its
    /// `schema_version` stamp in ONE transaction on the caller's dedicated
    /// connection.
    ///
    /// Atomicity is the fail-closed half of the contract: a lock abort rolls
    /// back the DDL *and* leaves the version unstamped, so the ladder is never
    /// observed half-applied. Returns the raw [`sqlx::Error`] so the caller can
    /// classify it as transient contention or a permanent failure.
    pub(super) async fn apply_ddl_in_tx(
        conn: &mut sqlx::pool::PoolConnection<sqlx::Postgres>,
        arm_version: i32,
        stmts: &[&str],
    ) -> Result<(), sqlx::Error> {
        let mut tx = sqlx::Connection::begin(&mut **conn).await?;
        for stmt in stmts {
            sqlx::raw_sql(stmt).execute(&mut *tx).await?;
        }
        sqlx::query(SQL_INSERT_SCHEMA_VERSION)
            .bind(arm_version)
            .execute(&mut *tx)
            .await?;
        tx.commit().await
    }

    /// v1.0.0 #2578 — idempotently bring the three v88 composite ordering
    /// indexes to `indisvalid`, building any that are missing or invalid
    /// with `CREATE INDEX CONCURRENTLY`. Returns how many of the three are
    /// valid when it finishes.
    ///
    /// # Why CONCURRENTLY, on a dedicated connection, outside any tx
    ///
    /// Every pooled connection carries `statement_timeout` +
    /// `lock_timeout` from the `after_connect` hook
    /// ([`DEFAULT_STATEMENT_TIMEOUT_SECS`] / [`DEFAULT_LOCK_TIMEOUT_SECS`]);
    /// `connect_*` clears them ONLY on the dedicated advisory-lock
    /// connection, never on the connection a migrate arm's `pool.begin()`
    /// hands out. A plain `CREATE INDEX` wants a SHARE lock, which any
    /// ordinary in-flight writer blocks. Reproduced against the live tier
    /// with a single uncommitted `INSERT` open: `ERROR: canceling statement
    /// due to lock timeout` at 5.002 s — the arm's tx rolls back, the
    /// version is not stamped, `connect()` returns `Err`, and the daemon
    /// cannot boot, identically on every retry. That failure is
    /// concurrency-driven, NOT size-driven: it fires on a small table just
    /// as readily as a huge one. So the build must be CONCURRENTLY (which
    /// waits the writer out rather than aborting), on its own connection
    /// with `lock_timeout` cleared, and outside any transaction (postgres
    /// refuses CIC in a transaction block).
    ///
    /// `statement_timeout` is set to a bounded [`INDEX_BUILD_TIMEOUT_MS`]
    /// rather than cleared: an unbounded wait would hang `connect()` past
    /// any supervisor's start timeout, converting a clean wait into a
    /// crash-loop. A trip is a WARN + fail-open, and the next boot retries.
    ///
    /// # Fail-open, and why that is the North-Star reading
    ///
    /// These indexes are DERIVED, DISPOSABLE artifacts regenerable from the
    /// durable memory TEXT, and they are not UNIQUE — nothing about
    /// correctness rests on them. A build failure DEGRADES to exactly
    /// today's query plan. Refusing to boot the fleet over a missing
    /// performance index would trade total availability for zero integrity.
    /// So this WARNs and returns, and `migrate_v88` stamps regardless.
    ///
    /// Because the stamp means the arm never re-runs, `connect_*` calls this
    /// helper on EVERY connect (three catalog probes and a no-op once all
    /// three are valid) — otherwise a node that lost one build would stay
    /// silently un-indexed forever with no boot signal.
    ///
    /// # The `indisvalid` probe is load-bearing
    ///
    /// `CREATE INDEX CONCURRENTLY IF NOT EXISTS` silently NO-OPS over a
    /// leftover INVALID index (what a CIC that failed midway leaves behind).
    /// The planner ignores an invalid index for reads while postgres still
    /// maintains it on every write — pure write amplification, permanently.
    /// So the probe is on `pg_index.indisvalid`, never on mere existence,
    /// and an invalid leftover is dropped (also CONCURRENTLY) before
    /// rebuilding.
    pub(crate) async fn ensure_list_order_indexes(&self) -> ListOrderIndexStatus {
        let mut status = ListOrderIndexStatus::default();

        // Probe first, on ordinary pooled connections. When all three are
        // already valid (the overwhelmingly common case, every boot after
        // the first) this is the ONLY work done — three catalog lookups, no
        // dedicated connection, no DDL.
        let mut pending: Vec<(&ListOrderIndex, IndexState)> = Vec::new();
        for idx in LIST_ORDER_INDEXES {
            match self.index_is_valid(idx.name).await {
                Ok(IndexState::Valid) => status.valid += 1,
                Ok(state) => pending.push((idx, state)),
                Err(e) => {
                    status.probe_failed += 1;
                    tracing::warn!(
                        target: TRACE_TARGET,
                        index = idx.name,
                        err = %e,
                        "#2578: could not probe list-order index validity; leaving it \
                         alone this boot (reads fall back to the pre-v88 plan)"
                    );
                }
            }
        }
        if pending.is_empty() {
            return status;
        }

        // A build is genuinely needed. Take a DEDICATED connection so the
        // timeout changes cannot leak to an unrelated caller, and so the
        // CIC statements are never inside anyone else's transaction.
        let mut conn = match self.pool.acquire().await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    err = %e,
                    "#2578: could not acquire a connection to build the list-order \
                     indexes; reads fall back to the pre-v88 plan (retried next boot)"
                );
                return status;
            }
        };
        // `lock_timeout = 0`: CIC MUST be able to wait out an ordinary
        // in-flight writer — the pool default of 5s is exactly the boot
        // brick this method exists to avoid. `statement_timeout` is BOUNDED
        // rather than cleared so a pathological build cannot hang connect()
        // past a supervisor start timeout; a trip is a WARN + fail-open and
        // the next boot retries. Two separate executes: sqlx's prepared
        // protocol rejects multi-statement SQL (the :1094 precedent).
        for stmt in [
            SQL_CLEAR_LOCK_TIMEOUT,
            &format!("SET statement_timeout = {INDEX_BUILD_TIMEOUT_MS}"),
        ] {
            if let Err(e) = sqlx::query(stmt).execute(&mut *conn).await {
                tracing::warn!(
                    target: TRACE_TARGET,
                    err = %e,
                    "#2578: could not relax timeouts on the index-build connection; \
                     skipping the build (reads fall back to the pre-v88 plan)"
                );
                // v1.0.0 #3074 — the first `SET` may already have relaxed a
                // timeout on this connection; CLOSE it rather than returning it
                // to the pool half-relaxed (see `close_timeout_relaxed_conn`).
                close_timeout_relaxed_conn(conn).await;
                return status;
            }
        }

        for (idx, state) in pending {
            // An INVALID leftover must be dropped first: `CREATE INDEX
            // CONCURRENTLY IF NOT EXISTS` keys on the NAME and would
            // silently no-op over it, leaving an index the planner ignores
            // but postgres still maintains on every write.
            if state == IndexState::Invalid {
                tracing::warn!(
                    target: TRACE_TARGET,
                    index = idx.name,
                    "#2578: dropping an INVALID leftover index before rebuilding \
                     (a previous CONCURRENTLY build did not finish)"
                );
                if let Err(e) = sqlx::raw_sql(idx.drop_sql).execute(&mut *conn).await {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        index = idx.name,
                        err = %e,
                        "#2578: could not drop the invalid leftover index; skipping \
                         its rebuild this boot"
                    );
                    continue;
                }
            }
            let started = std::time::Instant::now();
            match sqlx::raw_sql(idx.create_sql).execute(&mut *conn).await {
                Ok(_) => {
                    status.valid += 1;
                    status.built += 1;
                    tracing::info!(
                        target: TRACE_TARGET,
                        index = idx.name,
                        elapsed_ms = started.elapsed().as_millis(),
                        "#2578: built list-order index CONCURRENTLY"
                    );
                }
                Err(e) => {
                    status.failed += 1;
                    tracing::warn!(
                        target: TRACE_TARGET,
                        index = idx.name,
                        elapsed_ms = started.elapsed().as_millis(),
                        err = %e,
                        "#2578: list-order index build FAILED — degrading to the \
                         pre-v88 query plan, NOT refusing the boot (the index is \
                         derived, disposable data). It is retried on every \
                         subsequent connect; to build it by hand, run: {}",
                        idx.create_sql
                    );
                }
            }
        }
        // v1.0.0 #3074 — this connection carries `lock_timeout = 0` +
        // a 900 s `statement_timeout`; CLOSE it so it does not re-enter the
        // pool outside the `after_connect` safety envelope (see
        // `close_timeout_relaxed_conn`).
        close_timeout_relaxed_conn(conn).await;
        status
    }

    /// v1.0.0 #2578 — `pg_index.indisvalid` probe for one index by name.
    pub(super) async fn index_is_valid(&self, name: &str) -> StoreResult<IndexState> {
        let row: Option<(bool,)> = sqlx::query_as(
            "SELECT i.indisvalid FROM pg_class c \
               JOIN pg_index i ON i.indexrelid = c.oid \
              WHERE c.relname = $1 AND c.relkind = 'i'",
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| to_store_err("probe index validity", e))?;
        Ok(match row {
            None => IndexState::Absent,
            Some((true,)) => IndexState::Valid,
            Some((false,)) => IndexState::Invalid,
        })
    }

    /// v0.9.0 G8 (#1825) T5 — backfill the additive `cid` / `cid_genesis`
    /// columns for legacy GENESIS rows during the v74 migration (postgres
    /// twin of `crate::storage::migrations::backfill_memory_cids`). Chunked
    /// with a transaction per chunk (the `set_embeddings_batch` shape).
    ///
    /// Scope mirrors the sqlite sweep EXACTLY:
    ///   * `cid IS NULL` — never re-stamp an already-addressed row.
    ///   * `version <= 1` — a row re-stored / edited to `version >= 2` no
    ///     longer holds its genesis content, so its live plaintext cannot
    ///     recover the genesis cid; those stay NULL intentionally.
    ///   * no `in_place_edit` archive snapshot — same reason.
    ///
    /// Each candidate is re-read through [`Self::row_to_memory`] for the
    /// PLAINTEXT content (decrypting a sealed row); a row that fails to load
    /// or decrypt is SKIPPED (left NULL), never aborting the sweep.
    /// `record_schema_version` is the CALLER's job (`migrate_v74`), NOT this
    /// method's. Returns the number of rows stamped.
    ///
    /// # Errors
    ///
    /// Propagates a genuine SQL failure (SELECT / UPDATE / tx) — NOT a
    /// per-row decrypt failure, which is swallowed as a skip.
    pub(super) async fn backfill_memory_cids(&self) -> StoreResult<usize> {
        self.gate_record_stop().await?;
        // Rows stamped per transaction (chunked, tx-per-chunk).
        const CHUNK: usize = 500;

        // Snapshot the candidate id set up-front; the per-row UPDATE below
        // re-checks `cid IS NULL` so a concurrent stamp can't double-write.
        let ids: Vec<String> = sqlx::query_scalar(
            "SELECT m.id FROM memories m \
             WHERE m.cid IS NULL AND m.version <= 1 \
               AND NOT EXISTS ( \
                   SELECT 1 FROM archived_memories a \
                   WHERE a.id = m.id AND a.archive_reason = 'in_place_edit')",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("backfill_memory_cids select", e))?;

        let mut stamped = 0usize;
        for chunk in ids.chunks(CHUNK) {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("begin backfill_memory_cids tx", e))?;
            for id in chunk {
                // Re-read + decrypt via `row_to_memory` on the SAME tx
                // connection; SKIP (leave NULL) on ANY load/decrypt failure —
                // a lost/rotated key must never abort the migration (T5).
                // v1.0.0 #2585 — this ONE call site deliberately keeps
                // `SELECT *` and must NOT be narrowed to
                // `MEMORY_READ_COLUMNS`. It runs INSIDE the v74 migrate arm,
                // i.e. MID-LADDER, where the table is at its v74 shape: the
                // v79 columns (`valid_from`, `valid_until`, `kind_provenance`)
                // and the v84 `embedding_space` DO NOT EXIST YET. Naming them
                // explicitly makes the backfill fail with `42703 column
                // "valid_from" does not exist`, which aborts `connect()` and
                // BRICKS every pre-v79 deployment's upgrade. Caught by
                // `tests/postgres_ladder_replay.rs` replaying a populated v67
                // database — the exact #2424 class that suite exists for.
                //
                // `SELECT *` is correct here precisely BECAUSE the row shape
                // is whatever this database has reached so far, and
                // `row_to_memory_with_policy`'s per-column `.unwrap_or(...)`
                // tolerance is designed for that partial shape. The projection
                // SSOT describes the TIP schema and is only valid on the read
                // paths that run after `migrate` completes.
                let row = sqlx::query(SQL_SELECT_MEMORY_ROW_STAR_MID_LADDER)
                    .bind(id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("backfill_memory_cids read row", e))?;
                let Some(row) = row else { continue };
                let Ok(mem) = Self::row_to_memory(&row) else {
                    continue;
                };
                let stamp = crate::identity::cid::stamp_memory_cid(&mem);
                sqlx::query(
                    "UPDATE memories SET cid = $1, cid_genesis = $2 \
                     WHERE id = $3 AND cid IS NULL",
                )
                .bind(&stamp.cid)
                .bind(&stamp.genesis)
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("backfill_memory_cids update", e))?;
                stamped += 1;
            }
            tx.commit()
                .await
                .map_err(|e| to_store_err("commit backfill_memory_cids tx", e))?;
        }
        Ok(stamped)
    }

    /// Read the current dimension of `memories.embedding`. Returns
    /// `None` when the column is missing (which should not happen
    /// post-bootstrap) or the type isn't `vector(N)`.
    ///
    /// pgvector encodes the declared dim in `pg_attribute.atttypmod`;
    /// the value matches what `format_type(atttypid, atttypmod)` would
    /// surface as `vector(N)`.
    ///
    /// # Errors
    ///
    /// Returns `StoreError::BackendUnavailable` if the catalog probe
    /// fails (connection issue, etc.).
    pub async fn current_embedding_dim(&self) -> StoreResult<Option<i32>> {
        let mut conn =
            self.pool.acquire().await.map_err(|e| {
                to_store_err("acquire connection to read memories.embedding dim", e)
            })?;
        current_embedding_dim_on(&mut conn).await
    }

    /// Stored embeddings (live plus archived) a `vector(N)` conversion
    /// would NULL. Read on the pool: callers use it to decide, and the
    /// conversion itself re-counts under its table lock
    /// ([`Self::migrate_embedding_dim_for`]).
    ///
    /// # Errors
    ///
    /// `StoreError::BackendUnavailable` when either count fails.
    pub async fn count_embeddings_at_risk(&self) -> StoreResult<i64> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| to_store_err("acquire connection to count stored embeddings", e))?;
        count_embeddings_at_risk_on(&mut conn).await
    }

    /// Operator-initiated `vector(N)` conversion. Destructive on the
    /// embedding column: rows have their `embedding` NULLed (vectors
    /// cannot be reprojected dim-to-dim), the HNSW indexes on both
    /// `memories.embedding` and `archived_memories.embedding` are
    /// dropped and recreated, and the column is `ALTER COLUMN ... TYPE
    /// vector(<target_dim>)`'d. The caller is responsible for
    /// re-running embeddings after the conversion.
    ///
    /// Idempotent: when the column is already `vector(target_dim)` the
    /// call is a no-op and returns `Ok(false)` (no change). On a real
    /// conversion it returns `Ok(true)`.
    ///
    /// The whole operation runs in a single transaction so a mid-way
    /// failure leaves the schema untouched.
    ///
    /// # Refuse-destructive-by-default (#1781, #9933)
    ///
    /// When the conversion is real (the live column dim differs from
    /// the requested dim) AND the corpus holds stored embeddings, the call
    /// REFUSES with [`EmbeddingDimMismatch`] (`StoreError::InvalidInput`,
    /// naming both dims, the source of the requested one, the count and the
    /// opt-in) unless `order` is a [`ForceReembedOrder`] that authorizes
    /// `intent` (#9952). Only the `schema-init` argv parser builds one, from
    /// `--embedding-dim <N> --force-reembed` together; no boot path holds
    /// one, and an order for another dim or a non-explicit intent is ignored.
    ///
    /// #9961 — a column whose dim already matches is detected on a pooled
    /// connection first and returns `Ok(false)` without the table lock, so a
    /// no-op call never queues behind a writer. Otherwise the dim is read
    /// again and the count runs INSIDE the conversion transaction after
    /// `LOCK TABLE memories, archived_memories IN ACCESS EXCLUSIVE MODE`
    /// (#9933), so a row embedded between a caller's decision and the
    /// conversion is counted and refused, never NULLed unseen.
    ///
    /// # Errors
    ///
    /// - `StoreError::InvalidInput` when the requested dim is not one of
    ///   the supported values (`SUPPORTED_EMBEDDING_DIMS`).
    /// - `StoreError::InvalidInput` (the [`EmbeddingDimMismatch`] text)
    ///   when stored embeddings exist and `order` does not authorize `intent`.
    /// - `StoreError::BackendUnavailable` on any SQL failure during
    ///   the conversion.
    pub async fn migrate_embedding_dim_for(
        &self,
        intent: EmbeddingDimIntent,
        order: Option<ForceReembedOrder>,
    ) -> StoreResult<bool> {
        self.gate_record_stop().await?;
        // #9952 — only the argv order for this explicit dim may NULL vectors.
        let force = order.is_some_and(|o| o.authorizes(intent));
        let target_dim = intent.dim();
        let target_i32 = i32::try_from(target_dim).map_err(|_| StoreError::InvalidInput {
            detail: format!("target_dim {target_dim} out of i32 range"),
        })?;
        if !SUPPORTED_EMBEDDING_DIMS.contains(&target_i32) {
            return Err(StoreError::InvalidInput {
                detail: format!(
                    "unsupported target embedding dim {target_dim}: expected one of {SUPPORTED_EMBEDDING_DIMS:?}"
                ),
            });
        }

        // #9961 — the no-op check needs no lock: a matching column returns
        // here without queueing behind writers. A differing one is re-read
        // under the lock below, so this read never authorizes a conversion.
        if intent.matches_live(self.current_embedding_dim().await?) {
            tracing::info!(
                target: TRACE_TARGET,
                dim = target_i32,
                "v29 embedding-dim migration: column already vector({target_i32}); no-op"
            );
            return Ok(false);
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin v29 conversion tx", e))?;

        // #9933 — check and use on the same object: take the lock the ALTER
        // below needs anyway BEFORE reading the dim and counting, so no
        // writer can embed a row between the refusal decision and the NULL.
        // Dropping `tx` on any early return rolls the lock back.
        sqlx::query("LOCK TABLE memories, archived_memories IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("lock memories + archived_memories for v29 conversion", e))?;

        let current = current_embedding_dim_on(&mut tx).await?;
        if intent.matches_live(current) {
            tracing::info!(
                target: TRACE_TARGET,
                dim = target_i32,
                "v29 embedding-dim migration: column already vector({target_i32}); no-op"
            );
            return Ok(false);
        }

        // #1781 — refuse-destructive-by-default, counted under the lock.
        let embeddings_at_risk = count_embeddings_at_risk_on(&mut tx).await?;
        if embeddings_at_risk > 0 && !force {
            return Err(EmbeddingDimMismatch::new(current, intent, embeddings_at_risk).into());
        }

        tracing::warn!(
            target: TRACE_TARGET,
            current = ?current,
            target = target_i32,
            embeddings_nulled = embeddings_at_risk,
            "{embeddings_at_risk} embeddings NULLed by vector({target_i32}) conversion — re-embed required (v29 embedding-dim migration: converting memories.embedding + archived_memories.embedding; operators MUST re-run embeddings after this conversion completes)"
        );

        // Drop the HNSW indexes that pin the column type. ALTER COLUMN
        // TYPE on a vector column fails while the HNSW index references
        // it; we drop here and recreate below. The named index from
        // postgres_schema.sql is `memories_embedding_hnsw`; the archive
        // table doesn't carry an HNSW index in the baseline schema but
        // we issue `IF EXISTS` to tolerate operator-added indexes too.
        sqlx::query("DROP INDEX IF EXISTS memories_embedding_hnsw")
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("drop memories_embedding_hnsw", e))?;
        sqlx::query("DROP INDEX IF EXISTS archived_memories_embedding_hnsw")
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("drop archived_memories_embedding_hnsw", e))?;

        // NULL existing embeddings. Cross-dim reprojection isn't
        // mathematically meaningful (a 384-d vector and a 768-d vector
        // from two different models live in different spaces); the
        // operator MUST re-embed after the migration. We don't TRUNCATE
        // because the memory rows themselves remain valid — only the
        // vector column is invalidated.
        // #2167 — the provenance stamp travels WITH the vector: clearing
        // the vector clears its `embedding_space` in the same statement, so
        // a dim migration never leaves an orphan stamp on a NULL-embedding
        // row (an orphan stamp would falsely trip the §5 [G2] adoption
        // guard and block the whole legacy corpus from being adopted).
        sqlx::query(
            "UPDATE memories SET embedding = NULL, embedding_space = NULL \
             WHERE embedding IS NOT NULL",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("null memories.embedding", e))?;
        sqlx::query(
            "UPDATE archived_memories SET embedding = NULL, embedding_space = NULL \
             WHERE embedding IS NOT NULL",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("null archived_memories.embedding", e))?;

        // #3491 — PostgreSQL refuses ALTER COLUMN TYPE while a trigger's
        // column-scoped UPDATE list names that column. v96's
        // `memories_embed_skip_clear` deliberately names `embedding`, so let
        // the NULL update above fire first (preserving its cache-invalidation
        // semantics), then remove it for the shortest possible DDL window.
        // The drop, ALTERs, and recreation all live in THIS transaction: a
        // failure at any later step rolls the trigger and column definitions
        // back atomically. The record-stop gate ran before this transaction,
        // exactly as it did before #3491.
        sqlx::query(crate::store::sal_sql_consts::POSTGRES_DROP_CLEAR_TRIGGER)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("drop v96 embedding-dependent trigger", e))?;

        // Alter the column types. pgvector's type allows ALTER COLUMN
        // TYPE between two `vector(N)` declarations even when rows are
        // present (because we just NULLed them above). The `USING NULL`
        // cast is required when there might be non-NULL rows; we add
        // it defensively even though the UPDATE above ensures none.
        let alter_memories = format!(
            "ALTER TABLE memories ALTER COLUMN embedding TYPE vector({target_dim}) USING NULL"
        );
        sqlx::query(&alter_memories)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("alter memories.embedding type", e))?;

        let alter_archived = format!(
            "ALTER TABLE archived_memories ALTER COLUMN embedding TYPE vector({target_dim}) USING NULL"
        );
        sqlx::query(&alter_archived)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("alter archived_memories.embedding type", e))?;

        // Restore the exact v96 trigger before the transaction becomes
        // visible. The trigger function itself is independent of the vector
        // type and remains installed throughout the conversion.
        sqlx::query(crate::store::sal_sql_consts::POSTGRES_CREATE_CLEAR_TRIGGER)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("recreate v96 embedding-dependent trigger", e))?;

        // Recreate the HNSW index on the live table. The archived
        // table is intentionally NOT given an HNSW index (matches the
        // baseline schema — archive recall is rare and a covering
        // index would bloat write-time cost).
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS memories_embedding_hnsw ON memories
             USING hnsw (embedding vector_cosine_ops)",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("recreate memories_embedding_hnsw", e))?;

        record_schema_version(&mut tx, 29).await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit v29 conversion", e))?;

        // #1881 — the `ALTER TABLE ... ALTER COLUMN embedding TYPE
        // vector(N)` above changes the RESULT TYPE of every prepared plan
        // that selects the embedding column (notably the `list` path's
        // `SELECT * FROM memories`). Any pooled connection that had already
        // cached such a plan now holds a stale one: re-executing it fails at
        // the server with `cached plan must not change result type`, which
        // surfaced on the live DO PG16 GA round as a transient
        // `503 postgres: list: ...` on `GET /api/v1/memories` that alternated
        // 200/503 across pool connections until they naturally recycled.
        // Evict every pooled connection's client+server statement cache here,
        // right after the DDL, so no connection can serve a stale plan. This
        // runs ONLY on the real-conversion path — the no-op (dim already
        // matches) and refuse-without-force paths return above, before the
        // ALTER, so the happy path pays nothing.
        self.discard_pool_cached_plans().await;

        tracing::warn!(
            target: TRACE_TARGET,
            target_dim = target_i32,
            "v29 embedding-dim migration committed; re-run embeddings (e.g. via memory_store with the matching embedder configured)"
        );

        Ok(true)
    }

    /// #1881 — evict the prepared-statement cache on every pooled connection
    /// after an embedding-column type `ALTER`, so no connection serves a plan
    /// whose result type (the `vector(N)` embedding column) changed underneath
    /// it. Uses sqlx's own [`sqlx::Connection::clear_cached_statements`], which
    /// drops the client-side handles and `DEALLOCATE`s them server-side.
    ///
    /// We check out EVERY open connection (via `acquire`, so a connection
    /// still settling back into the pool after this migrate's own queries is
    /// waited for rather than skipped — a plain `try_acquire` sweep misses it
    /// and leaves one connection serving a stale plan, which shows up as the
    /// classic "alternating 200/503 across pool connections" symptom). We hold
    /// them all simultaneously while clearing, so a just-cleared connection
    /// cannot be handed back out and re-grabbed in place of one we have not
    /// cleared yet. Connections opened after this returns are born fresh and
    /// prepare post-`ALTER` plans on first use. Called on the
    /// destructive-migrate path only (see [`Self::migrate_embedding_dim_for`]),
    /// which at daemon boot has no concurrent readers, so acquiring
    /// `pool.size()` connections deterministically reaches every open one
    /// without forcing new connections above the current open count.
    pub(super) async fn discard_pool_cached_plans(&self) {
        use sqlx::Connection as _;
        // `size()` counts every open connection (idle OR checked-out /
        // settling); clamp to the pool ceiling as a belt-and-suspenders
        // bound so we never spin trying to open beyond `max_connections`.
        let target = self
            .pool
            .size()
            .min(self.pool.options().get_max_connections());
        let mut held = Vec::new();
        for _ in 0..target {
            match self.pool.acquire().await {
                Ok(conn) => held.push(conn),
                Err(e) => {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        error = %e,
                        "issue #1881: could not acquire a pooled connection to clear its \
                         cached plans after the embedding-dim ALTER; some connections may \
                         briefly return `cached plan must not change result type` until they recycle"
                    );
                    break;
                }
            }
        }
        // Second pass: sweep any connection that became idle while we were
        // clearing (e.g. one that finished settling after the size() read).
        while let Some(conn) = self.pool.try_acquire() {
            held.push(conn);
        }
        for conn in &mut held {
            if let Err(e) = conn.clear_cached_statements().await {
                tracing::warn!(
                    target: TRACE_TARGET,
                    error = %e,
                    "issue #1881: clear_cached_statements failed on a pooled connection \
                     after the embedding-dim ALTER; that connection may briefly return \
                     `cached plan must not change result type` until it recycles"
                );
            }
        }
    }
}
