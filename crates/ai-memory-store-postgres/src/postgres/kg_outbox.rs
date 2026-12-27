// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// #1735 (Pillar-4 4.C) — cold-path drainer for `kg_projection_outbox`.
    /// Reconciles up to `batch` pending rows (oldest first, under the attempt
    /// ceiling) against the AGE `memory_graph` out-of-band of the link-write
    /// hot path.
    ///
    /// Two item kinds share the queue (v1.0.0 batch-2):
    /// - a pending EDGE PROJECTION (`relation` is a real
    ///   [`crate::models::MemoryLinkRelation`]) — MERGEd into the graph, guarded
    ///   by the #1783 relational-existence re-check and the #2377 validity
    ///   re-read;
    /// - an UNPROJECTION marker ([`KG_UNPROJECT_MARKER_RELATION`]) — a
    ///   hard-deleted memory whose ghost `:Memory` node still needs detaching,
    ///   guarded by the mirror-image liveness re-check so a re-created id is
    ///   never detached.
    ///
    /// Each row is reconciled in its OWN tx: on success the AGE write +
    /// the `projected_at = now()` stamp commit atomically; on failure the tx
    /// rolls back and `attempt_count` is bumped (with `last_error`) in a
    /// separate statement, so a poison row is retried up to
    /// [`Self::MAX_AGE_PROJECTION_ATTEMPTS`] then quarantined (the take-query
    /// excludes `attempt_count >= MAX`, mirroring the federation push-DLQ).
    /// Returns the count successfully projected this pass. No-op on non-AGE
    /// backends (the outbox is only ever written when the AGE backend is
    /// active under deferred mode).
    pub async fn drain_kg_projection_outbox(&self, batch: i64) -> StoreResult<usize> {
        // #3883 follow-up — a record-stop must halt background AGE-projection
        // writes too: this fn holds inline `UPDATE kg_projection_outbox` SQL (the
        // A3 self-heal reset below, and a pre-existing pending-row UPDATE), so it
        // gates on the same idempotent read-probe as the `apply_remote_*` twins
        // BEFORE any write. gate_record_stop is a cheap read; a stop returns
        // early with the typed refusal rather than draining.
        self.gate_record_stop().await?;
        // #3883 A3 — self-heal orphan-quarantined rows. If the AGE graph
        // registry row is present again (an operator repaired the orphan), un-
        // quarantine the rows parked at attempt_count = MAX with the orphan
        // prefix so THIS pass reprojects them; a still-absent registry leaves
        // them quarantined (the probe returns false). Best-effort — a probe or
        // reset failure must NOT abort the drain. One cheap catalog count per
        // pass; the UPDATE matches nothing in steady state.
        if age_graph_registry_present_pool_for(&self.pool, &self.age_graph_name)
            .await
            .unwrap_or(false)
        {
            let _ = sqlx::query(
                "UPDATE kg_projection_outbox SET attempt_count = 0, last_error = NULL \
                 WHERE projected_at IS NULL AND attempt_count >= $1 AND last_error LIKE $2",
            )
            .bind(Self::MAX_AGE_PROJECTION_ATTEMPTS)
            .bind(format!("{AGE_GRAPH_ORPHAN_LAST_ERROR_PREFIX}%"))
            .execute(&self.pool)
            .await;
        }
        // #10830 (DATA-P1-2) — claim each pending row inside its own
        // transaction using `FOR UPDATE SKIP LOCKED` so concurrent multi-replica
        // drainers never race on or double-project the same outbox row. Track
        // `attempted_ids` across iterations so a failing row is retried once per
        // pass rather than burning all `MAX_AGE_PROJECTION_ATTEMPTS` in one call.
        let max_rows = usize::try_from(batch.max(0)).unwrap_or(0);
        let mut attempted_ids: Vec<i64> = Vec::with_capacity(max_rows.min(256));
        let mut projected = 0usize;
        for _ in 0..max_rows {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("begin kg_projection drain tx", e))?;
            let claimed: Option<(i64, i32, String, String, String)> = sqlx::query_as(
                "SELECT id, attempt_count, source_id, target_id, relation \
                 FROM kg_projection_outbox \
                 WHERE projected_at IS NULL AND attempt_count < $1 \
                   AND NOT (id = ANY($2::bigint[])) \
                 ORDER BY created_at, id \
                 LIMIT 1 \
                 FOR UPDATE SKIP LOCKED",
            )
            .bind(Self::MAX_AGE_PROJECTION_ATTEMPTS)
            .bind(&attempted_ids)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| to_store_err("select kg_projection_outbox pending", e))?;
            let Some((id, attempt_count, source_id, target_id, relation)) = claimed else {
                let _ = tx.rollback().await;
                break;
            };
            attempted_ids.push(id);
            // #1783 (5-agent vote 4d3ea1c5) — existence guard. The
            // relational `memory_links` row is the source of truth. If the
            // link was hard-deleted (its memory cascade-reaped it) between
            // enqueue and drain, projecting it now would RESURRECT the very
            // ghost `:Memory` node/edge the delete path's DETACH DELETE
            // removed. Re-check existence inside this per-row tx and, when
            // the link is gone, drop the orphaned outbox row WITHOUT
            // MERGEing — this is what makes deferred mode race-free against a
            // concurrent delete with no new schema/op column.
            // #2377 (FIX #9) — re-read the relational row's temporal-validity
            // in the SAME existence-check (`fetch_optional` doubles as the
            // #1783 existence guard: `None` => the link was deleted between
            // enqueue and drain). Threading `valid_from`/`valid_until` into
            // the projection makes a link BORN with `valid_until` set (or one
            // since-invalidated via the #2375 fall-through, which writes only
            // `memory_links`) land in AGE ALREADY-carrying its validity —
            // instead of a bare `{relation}` edge the current-view filter
            // serves as VALID forever. No `kg_projection_outbox` schema change.
            // v1.0.0 batch-2 — UNPROJECTION marker (see
            // [`KG_UNPROJECT_MARKER_RELATION`]): the relational memory was
            // hard-deleted but its AGE `:Memory` node could not be detached at
            // delete time. Reconcile it through the SAME per-row tx, attempt
            // ceiling and quarantine ladder as an edge projection.
            let outcome = if relation == KG_UNPROJECT_MARKER_RELATION {
                // Mirror image of the #1783 existence guard. The marker asserts
                // "no `memories` row with this id should have a graph node". If
                // a row with this id EXISTS again — the id was re-created after
                // the delete — detaching now would destroy a LIVE projection,
                // so DROP the marker instead of acting on it. Fail-safe by
                // construction: the reconciler can only ever remove a node
                // whose relational row is confirmed absent inside this tx.
                let live: Option<(String,)> = sqlx::query_as(SQL_SELECT_MEMORY_ID_BY_ID)
                    .bind(&source_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("kg unprojection marker liveness check", e))?;
                if live.is_some() {
                    sqlx::query(SQL_MARK_KG_OUTBOX_PROJECTED)
                        .bind(id)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| to_store_err("drop re-created kg unprojection marker", e))?;
                    tx.commit()
                        .await
                        .map_err(|e| to_store_err("commit drop kg unprojection marker", e))?;
                    continue;
                }
                // Call the INNER (propagating) detach, NOT the
                // `unproject_memory_from_age` wrapper: that wrapper deliberately
                // SWALLOWS an AGE runtime failure and returns `Ok(())` for the
                // hot delete path, which here would stamp the marker
                // `projected_at` while the ghost node is still attached — the
                // reconciler reporting work it did not do. Propagating instead
                // routes an AGE failure into this drainer's own retry /
                // attempt-bump / quarantine ladder, exactly as the projection
                // arm below does with `project_link_into_age`. The `Err` arm
                // rolls this tx back, so an aborted tx is not a problem.
                unproject_memory_from_age_inner_for(
                    &mut tx,
                    &source_id,
                    &self.age_graph_name,
                    self.age_session_ready,
                )
                .await
            } else {
                let existing: Option<(Option<DateTime<Utc>>, Option<DateTime<Utc>>)> =
                    sqlx::query_as(
                        "SELECT valid_from, valid_until FROM memory_links \
                     WHERE source_id = $1 AND target_id = $2 AND relation = $3",
                    )
                    .bind(&source_id)
                    .bind(&target_id)
                    .bind(&relation)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("kg_projection_outbox existence check", e))?;
                let Some((valid_from, valid_until)) = existing else {
                    sqlx::query(SQL_MARK_KG_OUTBOX_PROJECTED)
                        .bind(id)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| {
                            to_store_err("drop deleted-link kg_projection_outbox row", e)
                        })?;
                    tx.commit()
                        .await
                        .map_err(|e| to_store_err("commit drop deleted-link outbox row", e))?;
                    continue;
                };
                perf_10730_10732::project_link_into_age_cached_for(
                    &mut tx,
                    &self.age_graph_name,
                    &source_id,
                    &target_id,
                    &relation,
                    valid_from,
                    valid_until,
                    self.age_session_ready,
                    Some(&self.age_graph_ensured),
                )
                .await
            };
            match outcome {
                Ok(()) => {
                    sqlx::query(SQL_MARK_KG_OUTBOX_PROJECTED)
                        .bind(id)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| to_store_err("mark kg_projection_outbox projected", e))?;
                    tx.commit()
                        .await
                        .map_err(|e| to_store_err("commit kg_projection drain tx", e))?;
                    projected += 1;
                }
                Err(e) => {
                    // Roll back the failed projection, then record the attempt
                    // in a fresh statement so the bump survives (drives the row
                    // toward quarantine after MAX attempts).
                    let _ = tx.rollback().await;
                    let err_text = e.to_string();
                    if let Err(e2) = sqlx::query(
                        "UPDATE kg_projection_outbox \
                         SET attempt_count = attempt_count + 1, last_error = $2 WHERE id = $1",
                    )
                    .bind(id)
                    .bind(&err_text)
                    .execute(&self.pool)
                    .await
                    {
                        const M_KG_01: &str =
                            "kg_projection_outbox: failed to record drain attempt bump";
                        tracing::warn!(target: TRACE_TARGET_KG, outbox_id = id, err = %e2, "{M_KG_01}");
                    }
                    let metrics = ai_memory_security::metrics::registry();
                    metrics.age_projection_failed_total.inc();
                    // This failure pushes attempt_count to attempt_count+1; if
                    // that reaches the ceiling the row is now quarantined
                    // (future take-queries exclude attempt_count >= MAX).
                    if attempt_count + 1 >= Self::MAX_AGE_PROJECTION_ATTEMPTS {
                        metrics.age_projection_quarantined_total.inc();
                        tracing::error!(target: TRACE_TARGET_KG, outbox_id = id, source_id = %source_id, target_id = %target_id, relation = %relation, attempts = attempt_count + 1, "kg_projection_outbox: row QUARANTINED after {} failed AGE reconciliation attempts — the relational store and the AGE graph remain divergent for this item (a pending edge projection, or an `__ai_memory_unproject__` marker whose ghost node is still attached) until repaired/re-enqueued. Readers fall back to the relational CTE while AGE is unhealthy. Operator action required.", Self::MAX_AGE_PROJECTION_ATTEMPTS);
                    } else {
                        const M_KG_03: &str = "kg_projection_outbox: AGE reconciliation attempt failed; will retry until quarantine";
                        tracing::warn!(target: TRACE_TARGET_KG, outbox_id = id, source_id = %source_id, target_id = %target_id, relation = %relation, err = %err_text, "{M_KG_03}");
                    }
                }
            }
        }

        // #10830 (PERF-P1-5) — bounded pruning of old completed and stale
        // quarantined rows so `kg_projection_outbox` cannot grow unboundedly
        // over multi-week runs. Best-effort: never aborts the drain pass.
        if let Err(e) = self
            .prune_kg_projection_outbox(
                KG_OUTBOX_PROJECTED_RETENTION_DAYS,
                KG_OUTBOX_QUARANTINED_RETENTION_DAYS,
                KG_OUTBOX_PRUNE_BATCH,
            )
            .await
        {
            const M_KG_PRUNE: &str = "kg_projection_outbox: bounded prune failed (non-fatal)";
            tracing::warn!(target: TRACE_TARGET_KG, err = %e, "{M_KG_PRUNE}");
        }

        // Refresh the pending-depth gauge so operators see relational↔graph
        // drift even between failures. Best-effort: a count failure must not
        // abort the drain pass.
        if let Ok((pending,)) = sqlx::query_as::<_, (i64,)>(
            "SELECT count(*) FROM kg_projection_outbox WHERE projected_at IS NULL",
        )
        .fetch_one(&self.pool)
        .await
        {
            ai_memory_security::metrics::registry()
                .age_projection_pending_depth
                .set(pending);
        }

        Ok(projected)
    }

    /// #10830 (`PERF-P1-5`) — bounded prune of `kg_projection_outbox`.
    ///
    /// Deletes at most `limit` rows per call that are either:
    /// - completed (`projected_at IS NOT NULL`) older than `projected_retention_days`, or
    /// - quarantined (`projected_at IS NULL AND attempt_count >= MAX_AGE_PROJECTION_ATTEMPTS`)
    ///   older than `quarantined_retention_days`.
    ///
    /// Non-positive `limit` is a clean no-op (`Ok(0)`). Gated on `gate_record_stop`.
    pub async fn prune_kg_projection_outbox(
        &self,
        projected_retention_days: i32,
        quarantined_retention_days: i32,
        limit: i64,
    ) -> StoreResult<u64> {
        const KG_OUTBOX_MAX_RETENTION_DAYS: i32 = 36_500;
        self.gate_record_stop().await?;
        if limit <= 0 {
            return Ok(0);
        }
        let proj_days = projected_retention_days.clamp(0, KG_OUTBOX_MAX_RETENTION_DAYS);
        let quar_days = quarantined_retention_days.clamp(0, KG_OUTBOX_MAX_RETENTION_DAYS);
        let deleted = sqlx::query(
            "DELETE FROM kg_projection_outbox \
             WHERE id IN ( \
                 SELECT id FROM kg_projection_outbox \
                 WHERE (projected_at IS NOT NULL \
                        AND projected_at < now() - make_interval(days => $1)) \
                    OR (projected_at IS NULL \
                        AND attempt_count >= $2 \
                        AND created_at < now() - make_interval(days => $3)) \
                 ORDER BY id \
                 LIMIT $4 \
                 FOR UPDATE SKIP LOCKED \
             )",
        )
        .bind(proj_days)
        .bind(Self::MAX_AGE_PROJECTION_ATTEMPTS)
        .bind(quar_days)
        .bind(limit)
        .execute(&self.pool)
        .await
        .map_err(|e| to_store_err("prune kg_projection_outbox", e))?
        .rows_affected();
        Ok(deleted)
    }

    /// #1783 (5-agent vote 4d3ea1c5) — best-effort AGE unprojection for
    /// hard-deleted memory ids on the POOL-DIRECT delete paths (`delete`,
    /// `apply_remote_deletion`) that run without a surrounding tx. Opens a
    /// short own tx, issues the per-id `DETACH DELETE`, and commits; any
    /// failure is logged and swallowed so the already-committed relational
    /// delete is never undone. No-op on the CTE backend (nothing is
    /// projected). The non-atomicity is a crash-only residual — a crash
    /// between the relational delete and this call re-orphans the node, the
    /// exact LOW-severity defect this closes for the common path; the
    /// tx-scoped delete paths (forget/consolidate/run_gc/size_gc) ride
    /// their existing tx and clean the projection atomically.
    pub(super) async fn unproject_memory_ids_best_effort(&self, ids: &[&str]) {
        if ids.is_empty() || !matches!(self.kg_backend, KgBackend::Age) {
            return;
        }
        let mut tx = match self.pool.begin().await {
            Ok(tx) => tx,
            Err(e) => {
                const M_KG_04: &str = "AGE unprojection deferred (begin tx failed) on hard-delete — recording every id for reconciliation";
                tracing::warn!(target: TRACE_TARGET_KG, err = %to_store_err("begin unproject tx", e), "{M_KG_04}");
                self.record_unreconciled_unprojections(ids).await;
                return;
            }
        };
        let mut failed: Vec<&str> = Vec::new();
        for id in ids {
            if let Err(e) = unproject_memory_from_age_for(
                &mut tx,
                id,
                &self.age_graph_name,
                self.age_session_ready,
            )
            .await
            {
                const M_KG_05: &str =
                    "AGE unprojection error on hard-delete (recording for reconciliation)";
                tracing::warn!(target: TRACE_TARGET_KG, memory_id = %id, err = %e, "{M_KG_05}");
                failed.push(id);
            }
        }
        if let Err(e) = tx.commit().await {
            const M_KG_06: &str = "AGE unprojection commit failed on hard-delete — recording every id for reconciliation";
            tracing::warn!(target: TRACE_TARGET_KG, err = %to_store_err("commit unproject tx", e), "{M_KG_06}");
            // The commit failed, so NOTHING in this tx applied — every id is
            // still unreconciled, not only the ones that errored inline.
            self.record_unreconciled_unprojections(ids).await;
            return;
        }
        if !failed.is_empty() {
            self.record_unreconciled_unprojections(&failed).await;
        }
    }

    /// v1.0.0 batch-2 TEST SEAM — drive
    /// [`Self::record_unreconciled_unprojections`] from the live-tier parity
    /// suite (`tests/pg_parity_batch_2.rs`).
    ///
    /// In production the recording path is reached ONLY when an AGE runtime
    /// failure prevents an unprojection. A test cannot induce that on a SHARED
    /// live tier without revoking the role's AGE access, which would break
    /// every concurrent test on that tier. This wrapper lets the suite
    /// reproduce the exact post-failure state — relational row deleted, ghost
    /// `:Memory` node still attached — and then assert the real recording and
    /// drain-reconciliation behaviour end to end.
    ///
    /// `#[doc(hidden)]` + the `_for_test` suffix follow the crate's established
    /// test-seam convention (see
    /// `crate::config::override_active_permissions_mode_for_test`): production
    /// code must NEVER call this; it only forwards.
    #[doc(hidden)]
    pub async fn record_unreconciled_unprojections_for_test(&self, ids: &[&str]) {
        self.record_unreconciled_unprojections(ids).await;
    }

    /// v1.0.0 batch-2 (cross-backend parity, AGE projection fail-open) —
    /// durably RECORD memory ids whose AGE `:Memory` node could not be detached
    /// after the relational row was hard-deleted, so the drift is reconcilable
    /// instead of a log line that scrolls away.
    ///
    /// Pre-fix every failure arm of [`Self::unproject_memory_ids_best_effort`]
    /// swallowed the error: the relational delete had already committed, so the
    /// orphaned AGE node became a PERMANENT ghost in sync mode — `kg_query` /
    /// `kg_timeline` would serve an edge to a memory that no longer exists once
    /// AGE recovered, with zero client-visible signal and no self-heal.
    ///
    /// Recording reuses `kg_projection_outbox` with the reserved
    /// [`KG_UNPROJECT_MARKER_RELATION`] (no schema change), so the existing
    /// drainer, attempt/quarantine ceiling and pending-depth gauge cover it.
    /// The write is pool-direct (the caller's tx may already be gone or
    /// unusable) and idempotent.
    ///
    /// This is the terminal cleanup path, so it CANNOT propagate (OWNERSHIP-25:
    /// best-effort cleanup never panics and never undoes the committed delete).
    /// If even the record fails we escalate to `error!` and bump
    /// `age_projection_failed_total` — the loudest signal available here.
    pub(super) async fn record_unreconciled_unprojections(&self, ids: &[&str]) {
        for id in ids {
            match sqlx::query(SQL_ENQUEUE_KG_UNPROJECTION)
                .bind(id)
                .bind(KG_UNPROJECT_MARKER_RELATION)
                .execute(&self.pool)
                .await
            {
                Ok(_) => {
                    ai_memory_security::metrics::registry()
                        .age_projection_failed_total
                        .inc();
                    const M_KG_07: &str = "AGE unprojection RECORDED as unreconciled in kg_projection_outbox — the relational row is deleted; its graph node is detached on the next drain pass";
                    tracing::warn!(target: TRACE_TARGET_KG, memory_id = %id, "{M_KG_07}");
                }
                Err(e) => {
                    ai_memory_security::metrics::registry()
                        .age_projection_failed_total
                        .inc();
                    const M_KG_08: &str = "AGE unprojection could NOT be applied OR recorded — the relational row is deleted but a ghost :Memory node may remain in the AGE graph. kg_query/kg_timeline readers fall back to the relational CTE while AGE is unhealthy, but a recovered AGE will serve the ghost until the graph is rebuilt. Operator action required.";
                    tracing::error!(target: TRACE_TARGET_KG, memory_id = %id, err = %to_store_err("record unreconciled kg unprojection", e), "{M_KG_08}");
                }
            }
        }
    }

    /// #1735 (Pillar-4 4.C) — spawn the cold-path AGE-projection drainer.
    /// Drains once immediately at boot (crash-recovery: pick up any
    /// `kg_projection_outbox` rows a previous process left pending between
    /// the relational commit and the projection), then drains every
    /// `interval`. Supervised by construction: every drain step returns a
    /// `Result` that is logged and swallowed, so a transient AGE/DB error
    /// never panics the task or aborts the loop.
    ///
    /// v1.0.0 batch-2 — spawned by `serve` on ANY postgres+AGE backend, not
    /// only under `AI_MEMORY_AGE_PROJECTION_MODE=deferred`: sync mode now also
    /// RECORDS unreconciled projections/unprojections here when an AGE runtime
    /// failure prevents the inline write, so a sync deployment needs the same
    /// self-heal. On a healthy sync deployment the queue is empty and every
    /// tick is a single indexed no-op count.
    pub fn spawn_drainer(
        self: std::sync::Arc<Self>,
        interval: std::time::Duration,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            // Boot-recovery drain — self-heal projections orphaned by a crash.
            const M_KG_09: &str = "kg_projection drainer: boot-recovery drain frozen by record-stop; will resume when it lifts";
            const M_KG_10: &str =
                "kg_projection drainer: boot-recovery drain failed (will retry on tick)";
            match self
                .drain_kg_projection_outbox(Self::AGE_PROJECTION_DRAIN_BATCH)
                .await
            {
                Ok(_) => {}
                // #3883 follow-up — a record-stop gates the drainer (derived-data
                // maintenance is still a record-plane write); that is INTENDED,
                // not a fault, so log at INFO rather than WARN.
                Err(StoreError::Stopped { .. }) => {
                    tracing::info!(target: TRACE_TARGET_KG, "{M_KG_09}")
                }
                Err(e) => tracing::warn!(target: TRACE_TARGET_KG, err = %e, "{M_KG_10}"),
            }
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // #3883 follow-up — a record-stop freezes the drainer for its whole
            // duration; latch so the "frozen" line is logged ONCE per stop
            // episode (at INFO — intended), not per tick as a WARN fault. Reset
            // whenever the drainer runs again so a later stop re-announces.
            let mut stopped_logged = false;
            loop {
                ticker.tick().await;
                match self
                    .drain_kg_projection_outbox(Self::AGE_PROJECTION_DRAIN_BATCH)
                    .await
                {
                    Ok(n) if n > 0 => {
                        stopped_logged = false;
                        const M_KG_11: &str =
                            "kg_projection drainer: projected pending edges into memory_graph";
                        tracing::debug!(target: TRACE_TARGET_KG, projected = n, "{M_KG_11}");
                    }
                    Ok(_) => stopped_logged = false,
                    Err(StoreError::Stopped { .. }) => {
                        if !stopped_logged {
                            const M_KG_12: &str = "kg_projection drainer: frozen by record-stop; will resume when it lifts";
                            tracing::info!(target: TRACE_TARGET_KG, "{M_KG_12}");
                            stopped_logged = true;
                        }
                    }
                    Err(e) => {
                        stopped_logged = false;
                        const M_KG_13: &str =
                            "kg_projection drainer: drain tick failed; will retry next interval";
                        tracing::warn!(target: TRACE_TARGET_KG, err = %e, "{M_KG_13}");
                    }
                }
            }
        })
    }
}
