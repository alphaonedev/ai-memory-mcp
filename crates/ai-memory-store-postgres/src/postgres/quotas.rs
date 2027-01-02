// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// v0.7.0.1 G1 / v0.7.0 #1156 — increment
/// `agent_quotas.current_memories_today` and `current_storage_bytes`
/// inside an active transaction, auto-rolling the daily counters at
/// UTC midnight. Mirrors the SQLite parity laid out in
/// `quotas::check_and_record`'s memory-op branch.
///
/// Issued as a single statement so a concurrent writer cannot race
/// the counter — the underlying `INSERT ... ON CONFLICT DO UPDATE`
/// runs atomically against the `(agent_id, namespace)` PRIMARY KEY
/// (v50 PK extension; #1156). The day-rollover detection projects the
/// stored `day_started_at` against UTC `now` and resets
/// `current_memories_today` / `current_links_today` in the same
/// statement.
pub(super) async fn record_memory_quota_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    agent_id: &str,
    namespace: &str,
    bytes_added: i64,
    enforce_ceilings: bool,
) -> StoreResult<()> {
    record_memory_quota_batch_in_tx(tx, agent_id, namespace, 1, bytes_added, enforce_ceilings).await
}

/// #2311 — build the typed `QuotaExceeded` for a ceiling-guarded record
/// statement that affected 0 rows (the DO UPDATE guard refused the
/// increment). Re-reads the row IN THIS TX (same day-rolled projection as
/// `check_memory_quota`) so the error names the limit that actually
/// tripped with accurate current/max values.
pub(super) async fn quota_ceiling_exceeded_error(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    agent_id: &str,
    namespace: &str,
    memories_added: i64,
    now: chrono::DateTime<Utc>,
) -> StoreError {
    let row: Result<(i64, i64, i64, i64), sqlx::Error> = sqlx::query_as(
        "SELECT \
             CASE WHEN date_trunc('day', day_started_at) = date_trunc('day', $3) \
                  THEN current_memories_today ELSE 0 END, \
             max_memories_per_day, \
             current_storage_bytes, \
             max_storage_bytes \
         FROM agent_quotas WHERE agent_id = $1 AND namespace = $2",
    )
    .bind(agent_id)
    .bind(namespace)
    .bind(now)
    .fetch_one(&mut **tx)
    .await;
    match row {
        Ok((effective_memories, max_memories, current_bytes, max_bytes)) => {
            if effective_memories.saturating_add(memories_added) > max_memories {
                StoreError::QuotaExceeded {
                    agent_id: agent_id.to_string(),
                    namespace: namespace.to_string(),
                    limit: ai_memory_security::quotas::QuotaLimit::MemoriesPerDay
                        .as_str()
                        .to_string(),
                    current: effective_memories,
                    max: max_memories,
                }
            } else {
                StoreError::QuotaExceeded {
                    agent_id: agent_id.to_string(),
                    namespace: namespace.to_string(),
                    limit: ai_memory_security::quotas::QuotaLimit::StorageBytes
                        .as_str()
                        .to_string(),
                    current: current_bytes,
                    max: max_bytes,
                }
            }
        }
        Err(e) => to_store_err("re-read agent_quotas after ceiling refusal", e),
    }
}

/// #1481 — count-aware sibling of [`record_memory_quota_in_tx`] for the
/// batch path. Increments `current_memories_today` by `memories_added`
/// and `current_storage_bytes` by the pre-summed `bytes_added` in a
/// single statement, so an N-row bulk ingest by one `(agent, namespace)`
/// pair costs ONE quota round-trip instead of N. The day-rollover reset
/// logic is identical to the single-row form; only the increment width
/// differs (`+ $8` rather than the literal `+ 1`).
pub(super) async fn record_memory_quota_batch_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    agent_id: &str,
    namespace: &str,
    memories_added: i64,
    bytes_added: i64,
    enforce_ceilings: bool,
) -> StoreResult<()> {
    let now = Utc::now();
    // #2311 — close the check-then-record TOCTOU for TENANT callers.
    // `check_memory_quota` is a plain pooled read on a separate connection,
    // so N concurrent writes could all pass the check below cap and all
    // record (the exact race the sqlite `quotas::check_and_record` closes
    // with BEGIN IMMEDIATE, #628 H12). When `enforce_ceilings` the DO
    // UPDATE arm re-checks the day-rolled ceilings ATOMICALLY against the
    // row it is about to increment; a refused increment affects 0 rows and
    // maps to the typed `QuotaExceeded`, rolling the whole store tx back.
    // The fresh-INSERT arm is not guarded (INSERT always reports 1 row):
    // a first-ever write's ceiling is enforced by the pre-check — there is
    // no counter row to race on, and two concurrent first writes collide on
    // the PK so the loser lands on the guarded update arm.
    // `enforce_ceilings = false` keeps the record-only posture (admin /
    // curator / internal SAL writes — the surfaces sqlite neither charges
    // nor enforces) byte-identical to the pre-#2311 statement.
    let guard = if enforce_ceilings {
        "\n         WHERE (CASE
                 WHEN date_trunc('day', agent_quotas.day_started_at) = date_trunc('day', $7)
                     THEN agent_quotas.current_memories_today
                 ELSE 0
             END) + EXCLUDED.current_memories_today <= agent_quotas.max_memories_per_day
           AND agent_quotas.current_storage_bytes + EXCLUDED.current_storage_bytes
                   <= agent_quotas.max_storage_bytes"
    } else {
        ""
    };
    let res = sqlx::query(&format!(
        "INSERT INTO agent_quotas (
             agent_id, namespace,
             max_memories_per_day, max_storage_bytes, max_links_per_day,
             current_memories_today, current_storage_bytes, current_links_today,
             day_started_at, created_at, updated_at
         ) VALUES ($1, $2, $3, $4, $5, $8, $6, 0, $7, $7, $7)
         ON CONFLICT (agent_id, namespace) DO UPDATE SET
             current_memories_today = CASE
                 WHEN date_trunc('day', agent_quotas.day_started_at) = date_trunc('day', $7)
                     THEN agent_quotas.current_memories_today + $8
                 ELSE $8
             END,
             current_links_today = CASE
                 WHEN date_trunc('day', agent_quotas.day_started_at) = date_trunc('day', $7)
                     THEN agent_quotas.current_links_today
                 ELSE 0
             END,
             current_storage_bytes = agent_quotas.current_storage_bytes + EXCLUDED.current_storage_bytes,
             day_started_at = CASE
                 WHEN date_trunc('day', agent_quotas.day_started_at) = date_trunc('day', $7)
                     THEN agent_quotas.day_started_at
                 ELSE $7
             END,
             updated_at = $7{guard}"
    ))
    .bind(agent_id)
    .bind(namespace)
    .bind(quota_defaults().max_memories_per_day)
    .bind(quota_defaults().max_storage_bytes)
    .bind(quota_defaults().max_links_per_day)
    .bind(bytes_added)
    .bind(now)
    .bind(memories_added)
    .execute(&mut **tx)
    .await
    .map_err(|e| to_store_err("record agent_quotas batch memory increment", e))?;
    if enforce_ceilings && res.rows_affected() == 0 {
        return Err(
            quota_ceiling_exceeded_error(tx, agent_id, namespace, memories_added, now).await,
        );
    }
    Ok(())
}

impl PostgresStore {
    /// FBL-12 residual (#2378) — compensating refund for a
    /// `charge_update_growth` charge whose subsequent trait `update`
    /// failed (e.g. a `VersionConflict`), so a retry storm on a
    /// conflicting pg update cannot slowly inflate `current_storage_bytes`.
    /// Best-effort + saturating at zero, mirroring the sqlite
    /// `crate::quotas::refund_storage_only`.
    pub async fn refund_update_growth(&self, owner: &str, ns: &str, delta: i64) {
        if delta <= 0 || owner.is_empty() {
            return;
        }
        let now = Utc::now();
        if let Some(rt) = self.row_attest_runtime() {
            let res: StoreResult<()> = async {
                let mut tx = self
                    .pool
                    .begin()
                    .await
                    .map_err(|e| to_store_err("refund_update_growth begin", e))?;
                Self::mark_tx_row_attest_armed(&mut tx).await?;
                let old_q = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_AGENT_QUOTAS,
                    &[owner, ns],
                )
                .await?;
                let updated = sqlx::query(
                    "UPDATE agent_quotas
                        SET current_storage_bytes = GREATEST(current_storage_bytes - $1, 0),
                            updated_at = $2
                      WHERE agent_id = $3 AND namespace = $4",
                )
                .bind(delta)
                .bind(now)
                .bind(owner)
                .bind(ns)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("refund_update_growth", e))?
                .rows_affected();
                if updated > 0 {
                    row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                        &rt,
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_AGENT_QUOTAS,
                        old_q,
                        &[owner, ns],
                    )
                    .await?;
                }
                tx.commit()
                    .await
                    .map_err(|e| to_store_err("refund_update_growth commit", e))?;
                Ok(())
            }
            .await;
            if let Err(e) = res {
                tracing::warn!("charge_update_growth refund failed for agent {owner}: {e}");
            }
            return;
        }
        if let Err(e) = sqlx::query(
            "UPDATE agent_quotas
                SET current_storage_bytes = GREATEST(current_storage_bytes - $1, 0),
                    updated_at = $2
              WHERE agent_id = $3 AND namespace = $4",
        )
        .bind(delta)
        .bind(now)
        .bind(owner)
        .bind(ns)
        .execute(&self.pool)
        .await
        {
            tracing::warn!("charge_update_growth refund failed for agent {owner}: {e}");
        }
    }

    // -----------------------------------------------------------------
    // v0.7.0 Wave-3 Continuation 6 — quota + verify-link parity.
    // -----------------------------------------------------------------

    pub(super) async fn quota_status_inner(&self, agent_id: &str) -> StoreResult<QuotaStatus> {
        // v0.7.0 #1156 — aggregate rollup across every namespace the
        // agent has written into. Auto-inserts a `_global` row when
        // the agent has no rows at all (matches SQLite parity in
        // `quotas::get_aggregate_status`).
        // Wave-2 B7 — lazy INSERT is a record-plane write (ERRORS-09).
        // MCP `memory_quota_status` stays a read at dispatch; this SAL
        // gate fences the side-effect.
        self.gate_record_stop().await?;
        let now = Utc::now();
        if let Some(rt) = self.row_attest_runtime() {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("quota_status begin", e))?;
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let ins = sqlx::query(
                "INSERT INTO agent_quotas (
                    agent_id, namespace,
                    max_memories_per_day, max_storage_bytes, max_links_per_day,
                    current_memories_today, current_storage_bytes, current_links_today,
                    day_started_at, created_at, updated_at
                ) VALUES ($1, $2, $3, $4, $5, 0, 0, 0, $6, $6, $6)
                ON CONFLICT (agent_id, namespace) DO NOTHING",
            )
            .bind(agent_id)
            .bind(ai_memory_security::quotas::GLOBAL_NAMESPACE)
            .bind(quota_defaults().max_memories_per_day)
            .bind(quota_defaults().max_storage_bytes)
            .bind(quota_defaults().max_links_per_day)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("ensure aggregate _global agent_quotas row", e))?;
            if ins.rows_affected() > 0 {
                row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                    &rt,
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_AGENT_QUOTAS,
                    None,
                    &[agent_id, ai_memory_security::quotas::GLOBAL_NAMESPACE],
                )
                .await?;
            }
            tx.commit()
                .await
                .map_err(|e| to_store_err("quota_status commit", e))?;
        } else {
            sqlx::query(
                "INSERT INTO agent_quotas (
                    agent_id, namespace,
                    max_memories_per_day, max_storage_bytes, max_links_per_day,
                    current_memories_today, current_storage_bytes, current_links_today,
                    day_started_at, created_at, updated_at
                ) VALUES ($1, $2, $3, $4, $5, 0, 0, 0, $6, $6, $6)
                ON CONFLICT (agent_id, namespace) DO NOTHING",
            )
            .bind(agent_id)
            .bind(ai_memory_security::quotas::GLOBAL_NAMESPACE)
            .bind(quota_defaults().max_memories_per_day)
            .bind(quota_defaults().max_storage_bytes)
            .bind(quota_defaults().max_links_per_day)
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(|e| to_store_err("ensure aggregate _global agent_quotas row", e))?;
        }

        // Aggregate rollup: sum counters across every namespace.
        let row = sqlx::query(
            "SELECT
                $1::text AS agent_id,
                '_global'::text AS namespace,
                COALESCE(MAX(max_memories_per_day), 0) AS max_memories_per_day,
                COALESCE(MAX(max_storage_bytes), 0) AS max_storage_bytes,
                COALESCE(MAX(max_links_per_day), 0) AS max_links_per_day,
                COALESCE(SUM(current_memories_today), 0)::BIGINT AS current_memories_today,
                COALESCE(SUM(current_storage_bytes), 0)::BIGINT AS current_storage_bytes,
                COALESCE(SUM(current_links_today), 0)::BIGINT AS current_links_today,
                COALESCE(MIN(day_started_at), $2) AS day_started_at,
                COALESCE(MIN(created_at), $2) AS created_at,
                COALESCE(MAX(updated_at), $2) AS updated_at
             FROM agent_quotas WHERE agent_id = $1 AND namespace <> $3",
        )
        .bind(agent_id)
        .bind(now)
        .bind(ai_memory_security::quotas::NOTIFY_AGGREGATE_NAMESPACE)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("read aggregate agent_quotas row", e))?;

        row_to_quota_status(&row)
    }

    pub(super) async fn quota_status_ns_inner(
        &self,
        agent_id: &str,
        namespace: &str,
    ) -> StoreResult<QuotaStatus> {
        // v0.7.0 #1156 — per-(agent, namespace) single-row lookup.
        // Auto-inserts a default row when none exists.
        // Wave-2 B7 — lazy INSERT is a record-plane write (ERRORS-09).
        self.gate_record_stop().await?;
        let now = Utc::now();
        if let Some(rt) = self.row_attest_runtime() {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("quota_status_ns begin", e))?;
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let ins = sqlx::query(
                "INSERT INTO agent_quotas (
                    agent_id, namespace,
                    max_memories_per_day, max_storage_bytes, max_links_per_day,
                    current_memories_today, current_storage_bytes, current_links_today,
                    day_started_at, created_at, updated_at
                ) VALUES ($1, $2, $3, $4, $5, 0, 0, 0, $6, $6, $6)
                ON CONFLICT (agent_id, namespace) DO NOTHING",
            )
            .bind(agent_id)
            .bind(namespace)
            .bind(quota_defaults().max_memories_per_day)
            .bind(quota_defaults().max_storage_bytes)
            .bind(quota_defaults().max_links_per_day)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("ensure (agent, namespace) agent_quotas row", e))?;
            if ins.rows_affected() > 0 {
                row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                    &rt,
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_AGENT_QUOTAS,
                    None,
                    &[agent_id, namespace],
                )
                .await?;
            }
            tx.commit()
                .await
                .map_err(|e| to_store_err("quota_status_ns commit", e))?;
        } else {
            sqlx::query(
                "INSERT INTO agent_quotas (
                    agent_id, namespace,
                    max_memories_per_day, max_storage_bytes, max_links_per_day,
                    current_memories_today, current_storage_bytes, current_links_today,
                    day_started_at, created_at, updated_at
                ) VALUES ($1, $2, $3, $4, $5, 0, 0, 0, $6, $6, $6)
                ON CONFLICT (agent_id, namespace) DO NOTHING",
            )
            .bind(agent_id)
            .bind(namespace)
            .bind(quota_defaults().max_memories_per_day)
            .bind(quota_defaults().max_storage_bytes)
            .bind(quota_defaults().max_links_per_day)
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(|e| to_store_err("ensure (agent, namespace) agent_quotas row", e))?;
        }

        let row = sqlx::query(
            "SELECT agent_id, namespace,
                    max_memories_per_day, max_storage_bytes, max_links_per_day,
                    current_memories_today, current_storage_bytes, current_links_today,
                    day_started_at, created_at, updated_at
             FROM agent_quotas WHERE agent_id = $1 AND namespace = $2",
        )
        .bind(agent_id)
        .bind(namespace)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("read (agent, namespace) agent_quotas row", e))?;

        row_to_quota_status(&row)
    }

    pub(super) async fn check_memory_quota_inner(
        &self,
        ctx: &CallerContext,
        namespace: &str,
        additional_count: i64,
        additional_bytes: i64,
    ) -> StoreResult<()> {
        // #1795 (5-agent vote 4d3ea1c5) — the postgres tenant-handler quota
        // enforcement seam. store/store_batch/consolidate only RECORD usage;
        // this READ+compare runs in the 3 tenant handlers BEFORE the write.
        // The charged principal is the caller's agent_id (the same id the
        // record path stamps via resolve_quota_agent_id, since the tenant
        // handlers stamp metadata.agent_id = caller). Empty/anonymous is
        // uncharged, mirroring the sqlite handler's skip-on-empty.
        let agent_id = ctx.agent_id.as_str();
        if agent_id.is_empty() {
            return Ok(());
        }
        let now = Utc::now();
        // Day-rolled effective memory count: a stale-day row counts as 0,
        // reusing the SAME `date_trunc('day', day_started_at) =
        // date_trunc('day', $now)` idiom as `record_memory_quota_in_tx` (the
        // single write-path day-roll source of truth). Storage bytes are
        // cumulative (NOT day-rolled), matching the record fn.
        let row: Option<(i64, i64, i64, i64)> = sqlx::query_as(
            "SELECT \
                 CASE WHEN date_trunc('day', day_started_at) = date_trunc('day', $3) \
                      THEN current_memories_today ELSE 0 END, \
                 max_memories_per_day, \
                 current_storage_bytes, \
                 max_storage_bytes \
             FROM agent_quotas WHERE agent_id = $1 AND namespace = $2",
        )
        .bind(agent_id)
        .bind(namespace)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| to_store_err("check_memory_quota read agent_quotas", e))?;

        // No row yet (first write for this agent+ns) → effective 0 against the
        // compiled/operator defaults the record path would seed.
        let (effective_memories, max_memories, current_bytes, max_bytes) = row.unwrap_or((
            0,
            quota_defaults().max_memories_per_day,
            0,
            quota_defaults().max_storage_bytes,
        ));

        if !ai_memory_core::trust_kernel::replay_and_backoff::evaluate_quota_admission(
            effective_memories,
            additional_count,
            max_memories,
        ) {
            return Err(StoreError::QuotaExceeded {
                agent_id: agent_id.to_string(),
                namespace: namespace.to_string(),
                limit: ai_memory_security::quotas::QuotaLimit::MemoriesPerDay
                    .as_str()
                    .to_string(),
                current: effective_memories,
                max: max_memories,
            });
        }
        if !ai_memory_core::trust_kernel::replay_and_backoff::evaluate_quota_admission(
            current_bytes,
            additional_bytes,
            max_bytes,
        ) {
            return Err(StoreError::QuotaExceeded {
                agent_id: agent_id.to_string(),
                namespace: namespace.to_string(),
                limit: ai_memory_security::quotas::QuotaLimit::StorageBytes
                    .as_str()
                    .to_string(),
                current: current_bytes,
                max: max_bytes,
            });
        }
        Ok(())
    }

    /// FBL-12 residual (#2378) — charge the positive storage-byte GROWTH
    /// of an in-place `memory_update` against the row owner's per-namespace
    /// storage cap. Enforces the SAME `max_storage_bytes` ceiling the
    /// insert path charges, so the postgres `PUT /memories/{id}` surface
    /// can no longer grow a row past the cap uncharged (the pg residual of
    /// FBL-12; the sqlite branch already charged inline).
    ///
    /// TOCTOU-free: a contention-free `INSERT … ON CONFLICT DO NOTHING`
    /// ensures the `(agent, namespace)` row exists (mirroring the sqlite
    /// `ensure_row` called OUTSIDE the immediate txn in
    /// `check_and_record_storage_only`), then ONE conditional UPDATE does
    /// the check + increment as a single statement — composing with the
    /// #2311 single-statement conditional-record shape rather than
    /// re-introducing a check-then-act race. A growth that would breach the
    /// cap affects 0 rows and maps to the typed `QuotaExceeded`.
    pub(super) async fn charge_update_growth_inner(
        &self,
        _ctx: &CallerContext,
        owner: &str,
        ns: &str,
        old_bytes: i64,
        new_bytes: i64,
    ) -> StoreResult<i64> {
        self.gate_record_stop().await?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("charge growth begin", e))?;
        let delta = self
            .charge_storage_growth_in_transaction(&mut tx, owner, ns, old_bytes, new_bytes)
            .await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("charge growth commit", e))?;
        Ok(delta)
    }

    pub(super) async fn quota_status_list_inner(&self) -> StoreResult<Vec<QuotaStatus>> {
        let rows = sqlx::query(
            "SELECT agent_id, namespace,
                    max_memories_per_day, max_storage_bytes, max_links_per_day,
                    current_memories_today, current_storage_bytes, current_links_today,
                    day_started_at, created_at, updated_at
             FROM agent_quotas ORDER BY agent_id ASC, namespace ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("list agent_quotas rows", e))?;

        rows.iter().map(row_to_quota_status).collect()
    }

    pub(super) async fn quota_status_list_ns_inner(
        &self,
        namespace: &str,
    ) -> StoreResult<Vec<QuotaStatus>> {
        let rows = sqlx::query(
            "SELECT agent_id, namespace,
                    max_memories_per_day, max_storage_bytes, max_links_per_day,
                    current_memories_today, current_storage_bytes, current_links_today,
                    day_started_at, created_at, updated_at
             FROM agent_quotas
             WHERE namespace = $1
             ORDER BY agent_id ASC, namespace ASC",
        )
        .bind(namespace)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("list (namespace) agent_quotas rows", e))?;

        rows.iter().map(row_to_quota_status).collect()
    }
}
