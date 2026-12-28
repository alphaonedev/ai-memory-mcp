// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    pub(super) async fn action_create_inner(
        &self,
        _ctx: &CallerContext,
        action: &ai_memory_core::models::Action,
    ) -> StoreResult<String> {
        self.gate_record_stop().await?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("action_create begin", e))?;
        let id = self
            .create_guarded_action_in_transaction(&mut tx, action.clone())
            .await?;
        // #10830 (`S3-P1-2`) — atomic in-tx `coordination.action_create`.
        let actor = action.agent_id.as_deref().unwrap_or_default();
        let anchor = lease_audit_7098::append_op_audit_in_tx(
            &mut tx,
            ai_memory_security::coordination_audit::ACTION_CREATE,
            actor,
            &[&id, &action.kind, "create"],
        )
        .await
        .map_err(|e| to_store_err("action_create audit", e))?;
        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("action_create commit", e))?;
        Ok(id)
    }

    pub(super) async fn action_get_inner(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<ai_memory_core::models::Action>> {
        sqlx::query(PG_ACTION_SELECT_BY_ID)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("action_get", e))?
            .as_ref()
            .map(pg_row_to_action)
            .transpose()
    }

    pub(super) async fn action_transition_inner(
        &self,
        _ctx: &CallerContext,
        id: &str,
        to: ai_memory_core::models::ActionState,
        claimed_by: Option<&str>,
        now: i64,
    ) -> StoreResult<ai_memory_core::models::Action> {
        self.gate_record_stop().await?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin action_transition tx", e))?;
        let current: Option<String> = sqlx::query_scalar(PG_ACTION_STATE_FOR_UPDATE)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| to_store_err("action_transition select", e))?;
        let Some(cs) = current else {
            return Err(StoreError::NotFound { id: id.to_string() });
        };
        let from = ai_memory_core::models::ActionState::from_str(&cs).unwrap_or_default();
        if !from.can_transition_to(to) {
            return Err(StoreError::InvalidInput {
                detail: ai_memory_core::models::sal_pure::illegal_transition_detail(from, to),
            });
        }
        // #3191 F-2 — the `SELECT ... FOR UPDATE` above already holds the row
        // lock for the whole compare-and-swap window, so this backend is not
        // vulnerable to the sqlite "one action, many winners" TOCTOU. The
        // `AND state = $5` predicate mirrors the sqlite guarded CAS for
        // structural parity + defense-in-depth: it can only miss if the locked
        // state changed under us (impossible under `FOR UPDATE`), in which case
        // we fail closed rather than silently refetching a row we did not write.
        // #10830 (`DIST-P1-4`) — transitioning to `Pending` releases ownership:
        // never clobber or leave a stale `claimed_by` on a `Pending` action.
        let effective_claimed_by = if to == ai_memory_core::models::ActionState::Pending {
            None
        } else {
            claimed_by
        };
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_action = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                row_attest_pg_helpers::TABLE_ACTIONS,
                &[id],
            )
            .await?
        } else {
            None
        };
        let changed = sqlx::query(
            "UPDATE actions SET state = $1, claimed_by = $2, updated_at = $3 \
             WHERE id = $4 AND state = $5",
        )
        .bind(to.as_str())
        .bind(effective_claimed_by)
        .bind(now)
        .bind(id)
        .bind(from.as_str())
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("action_transition update", e))?
        .rows_affected();
        if changed == 0 {
            return Err(StoreError::IntegrityFailed {
                detail: format!(
                    "action_transition CAS miss under row lock for {id}: expected state {}",
                    from.as_str()
                ),
            });
        }
        if let Some(ref rt) = pg_ra_rt {
            row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                row_attest_pg_helpers::TABLE_ACTIONS,
                ra_old_action,
                &[id],
            )
            .await?;
        }
        let row = sqlx::query(PG_ACTION_SELECT_BY_ID)
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| to_store_err("action_transition refetch", e))?;
        let action = pg_row_to_action(&row)?;
        // #10830 (`S3-P1-2`) — atomic in-tx `coordination.action_transition`.
        let actor = claimed_by.unwrap_or_default();
        let anchor = lease_audit_7098::append_op_audit_in_tx(
            &mut tx,
            ai_memory_security::coordination_audit::ACTION_TRANSITION,
            actor,
            &[id, to.as_str(), actor],
        )
        .await
        .map_err(|e| to_store_err("action_transition audit", e))?;
        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("commit action_transition", e))?;
        Ok(action)
    }

    pub(super) async fn action_transition_cas_inner(
        &self,
        _ctx: &CallerContext,
        id: &str,
        from: ai_memory_core::models::ActionState,
        to: ai_memory_core::models::ActionState,
        claimed_by: Option<&str>,
        now: i64,
    ) -> StoreResult<ai_memory_sal::sal_workflows::CasOutcome> {
        self.gate_record_stop().await?;
        use ai_memory_sal::sal_workflows::CasOutcome;
        // Reject illegal edges before locking the row (mirrors the sqlite
        // free-fn order in `crate::actions::transition_cas`).
        if !from.can_transition_to(to) {
            return Ok(CasOutcome::Illegal { from, to });
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin action_transition_cas tx", e))?;
        // `FOR UPDATE` locks the row for the compare-and-swap window so a
        // concurrent transition cannot slip between the read and the write.
        let current: Option<String> = sqlx::query_scalar(PG_ACTION_STATE_FOR_UPDATE)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| to_store_err("action_transition_cas select", e))?;
        let Some(cs) = current else {
            // tx rolls back on drop — nothing was written.
            return Ok(CasOutcome::NotFound);
        };
        let cur = ai_memory_core::models::ActionState::from_str(&cs).unwrap_or_default();
        if cur != from {
            // Lost the CAS — local state has moved past `from`. Safe no-op.
            return Ok(CasOutcome::StateMismatch { current: cur });
        }
        // #10830 (`DIST-P1-4`) — transitioning to `Pending` releases ownership:
        // never clobber or leave a stale `claimed_by` on a `Pending` action.
        let effective_claimed_by = if to == ai_memory_core::models::ActionState::Pending {
            None
        } else {
            claimed_by
        };
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_action = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                row_attest_pg_helpers::TABLE_ACTIONS,
                &[id],
            )
            .await?
        } else {
            None
        };
        sqlx::query(
            "UPDATE actions SET state = $1, claimed_by = $2, updated_at = $3 WHERE id = $4",
        )
        .bind(to.as_str())
        .bind(effective_claimed_by)
        .bind(now)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("action_transition_cas update", e))?;
        if let Some(ref rt) = pg_ra_rt {
            row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                row_attest_pg_helpers::TABLE_ACTIONS,
                ra_old_action,
                &[id],
            )
            .await?;
        }
        let row = sqlx::query(PG_ACTION_SELECT_BY_ID)
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| to_store_err("action_transition_cas refetch", e))?;
        let action = pg_row_to_action(&row)?;
        // #10830 (`S3-P1-2`) — atomic in-tx `coordination.action_transition`.
        let actor = claimed_by.unwrap_or_default();
        let anchor = lease_audit_7098::append_op_audit_in_tx(
            &mut tx,
            ai_memory_security::coordination_audit::ACTION_TRANSITION,
            actor,
            &[id, to.as_str(), actor],
        )
        .await
        .map_err(|e| to_store_err("action_transition_cas audit", e))?;
        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("commit action_transition_cas", e))?;
        Ok(CasOutcome::Applied(action))
    }

    /// `#10830` (`DIST-P1-4`) — fuse the lease check, holder authorization,
    /// current-state fetch, and CAS update into ONE PostgreSQL transaction
    /// (`SELECT ... FROM leases ... FOR UPDATE` -> `authorize_claimed_by` ->
    /// `SELECT state, namespace FROM actions ... FOR UPDATE` -> `UPDATE actions`),
    /// closing the multi-transaction TOCTOU race where a lease could expire and
    /// be re-acquired between `lease_get` and `action_transition_cas`.
    /// Lock order (`leases` -> `actions`) matches `lease_sweep_expired_inner`
    /// (`CONCURRENCY-04`).
    pub(super) async fn action_transition_leased_inner(
        &self,
        ctx: &CallerContext,
        action_id: &str,
        to: ai_memory_core::models::ActionState,
        claimed_by: Option<&str>,
        now: i64,
    ) -> StoreResult<ai_memory_sal::sal_workflows::LeasedTransitionOutcome> {
        use ai_memory_sal::sal_workflows::LeasedTransitionOutcome;
        self.gate_record_stop().await?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin action_transition_leased tx", e))?;
        let lease_row = sqlx::query(
            "SELECT action_id, holder, acquired_at, expires_at, heartbeat_at \
               FROM leases WHERE action_id = $1 FOR UPDATE",
        )
        .bind(action_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| to_store_err("action_transition_leased lease select", e))?;
        let lease = lease_row.as_ref().map(pg_row_to_lease).transpose()?;
        let principal = ai_memory_security::coordination_guard::ActingPrincipal::Authenticated(
            ctx.effective_principal(),
        );
        if let Err(msg) = ai_memory_sal::sal_workflows::authorize_claimed_by(
            claimed_by,
            principal,
            lease.as_ref(),
            now,
            action_id,
        ) {
            return Ok(LeasedTransitionOutcome::LeaseUnauthorized(msg));
        }
        let action_meta: Option<(String, String)> =
            sqlx::query_as("SELECT state, namespace FROM actions WHERE id = $1 FOR UPDATE")
                .bind(action_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| to_store_err("action_transition_leased action select", e))?;
        let Some((state_str, namespace)) = action_meta else {
            return Ok(LeasedTransitionOutcome::NotFound);
        };
        let from_state =
            ai_memory_core::models::ActionState::from_str(&state_str).unwrap_or_default();
        if !from_state.can_transition_to(to) {
            return Ok(LeasedTransitionOutcome::Illegal {
                from: from_state,
                to,
            });
        }
        let effective_claimed_by = if to == ai_memory_core::models::ActionState::Pending {
            None
        } else {
            claimed_by
        };
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_action = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                row_attest_pg_helpers::TABLE_ACTIONS,
                &[action_id],
            )
            .await?
        } else {
            None
        };
        sqlx::query(
            "UPDATE actions SET state = $1, claimed_by = $2, updated_at = $3 \
             WHERE id = $4 AND state = $5",
        )
        .bind(to.as_str())
        .bind(effective_claimed_by)
        .bind(now)
        .bind(action_id)
        .bind(from_state.as_str())
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("action_transition_leased update", e))?;
        if let Some(ref rt) = pg_ra_rt {
            row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                row_attest_pg_helpers::TABLE_ACTIONS,
                ra_old_action,
                &[action_id],
            )
            .await?;
        }
        let row = sqlx::query(PG_ACTION_SELECT_BY_ID)
            .bind(action_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| to_store_err("action_transition_leased refetch", e))?;
        let action = pg_row_to_action(&row)?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit action_transition_leased", e))?;
        Ok(LeasedTransitionOutcome::Applied {
            action,
            from_state,
            namespace,
        })
    }

    pub(super) async fn action_transition_cas_once_inner(
        &self,
        _ctx: &CallerContext,
        t: &ai_memory_sal::sal_workflows::RemoteTransition<'_>,
    ) -> StoreResult<ai_memory_sal::sal_workflows::RemoteCasOutcome> {
        // Gate here as well as in the child module: the record-stop parity
        // scanner (`qual_pg_record_stop_gate_parity_3175`) reads only this file.
        self.gate_record_stop().await?;
        // #4024 — one transaction: row lock, identity probe, CAS, identity insert.
        self.transition_cas_once_tx(t).await
    }

    pub(super) async fn action_list_inner(
        &self,
        _ctx: &CallerContext,
        namespace: Option<&str>,
        state: Option<ai_memory_core::models::ActionState>,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_core::models::Action>> {
        let mut qb: sqlx::QueryBuilder<sqlx::Postgres> = sqlx::QueryBuilder::new(
            "SELECT id, namespace, kind, state, title, payload, priority, agent_id, \
                    claimed_by, vector_clock, metadata, created_at, updated_at \
               FROM actions WHERE TRUE",
        );
        if let Some(ns) = namespace {
            qb.push(" AND namespace = ").push_bind(ns.to_string());
        }
        if let Some(st) = state {
            qb.push(" AND state = ").push_bind(st.as_str().to_string());
        }
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        qb.push(" ORDER BY updated_at DESC LIMIT ").push_bind(lim);
        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("action_list", e))?;
        rows.iter().map(pg_row_to_action).collect()
    }

    pub(super) async fn action_add_edge_inner(
        &self,
        ctx: &CallerContext,
        from_action: &str,
        to_action: &str,
        edge_type: ai_memory_core::models::EdgeType,
        now: i64,
    ) -> StoreResult<()> {
        self.gate_record_stop().await?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("action_add_edge begin tx", e))?;
        pg_advisory_lock_action_edges(&mut tx)
            .await
            .map_err(|e| to_store_err("action_add_edge advisory lock", e))?;
        // #8790 — the caller must own both existing endpoints (the sqlite
        // twin's `authorize_action_edge`); a missing endpoint keeps its
        // shipped answer from the insert below.
        if !ctx.bypass_visibility {
            for endpoint in [from_action, to_action] {
                let owner: Option<Option<String>> =
                    sqlx::query_scalar("SELECT agent_id FROM actions WHERE id = $1")
                        .bind(endpoint)
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(|e| to_store_err("action_add_edge owner lookup", e))?;
                if let Some(owner) = owner {
                    pg_owner_gate(
                        ctx,
                        &ai_memory_security::identity::object_owner::optional_owner_metadata(
                            owner.as_deref(),
                        ),
                        endpoint,
                        ai_memory_security::identity::object_owner::funnel::ACTION_ADD_EDGE,
                        from_action,
                    )?;
                }
            }
        }
        self.add_action_edge_in_transaction(&mut tx, from_action, to_action, edge_type, now)
            .await?;
        // #10830 (`S3-P1-2`) — atomic in-tx `coordination.action_add_edge`.
        let anchor = lease_audit_7098::append_op_audit_in_tx(
            &mut tx,
            ai_memory_security::coordination_audit::ACTION_ADD_EDGE,
            ctx.effective_principal(),
            &[from_action, to_action, edge_type.as_str()],
        )
        .await
        .map_err(|e| to_store_err("action_add_edge audit", e))?;
        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("action_add_edge commit", e))?;
        Ok(())
    }

    pub(super) async fn action_edges_for_inner(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
    ) -> StoreResult<Vec<ai_memory_core::models::ActionEdge>> {
        use sqlx::Row;
        let rows = sqlx::query(
            "SELECT from_action, to_action, edge_type, created_at FROM action_edges \
              WHERE from_action = $1 OR to_action = $1 ORDER BY created_at ASC",
        )
        .bind(action_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("action_edges_for", e))?;
        rows.iter()
            .map(|r| {
                let g = |k: &str, e: sqlx::Error| to_store_err(k, e);
                let et: String = r.try_get("edge_type").map_err(|e| g("edge.edge_type", e))?;
                Ok(ai_memory_core::models::ActionEdge {
                    from_action: r.try_get("from_action").map_err(|e| g("edge.from", e))?,
                    to_action: r.try_get("to_action").map_err(|e| g("edge.to", e))?,
                    edge_type: ai_memory_core::models::EdgeType::from_str(&et)
                        .unwrap_or(ai_memory_core::models::EdgeType::Sibling),
                    created_at: r
                        .try_get(ai_memory_core::models::field_names::CREATED_AT)
                        .map_err(|e| g("edge.created_at", e))?,
                })
            })
            .collect()
    }

    pub(super) async fn action_frontier_inner(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_core::models::Action>> {
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        let sql = format!(
            "SELECT id, namespace, kind, state, title, payload, priority, agent_id, \
                    claimed_by, vector_clock, metadata, created_at, updated_at \
               FROM actions a WHERE {} \
              ORDER BY a.priority DESC, a.created_at ASC LIMIT $2",
            pg_frontier_where_tail()
        );
        let rows = sqlx::query(&sql)
            .bind(namespace)
            .bind(lim)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("action_frontier", e))?;
        rows.iter().map(pg_row_to_action).collect()
    }

    pub(super) async fn action_next_inner(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        agent_id: Option<&str>,
    ) -> StoreResult<Option<ai_memory_core::models::Action>> {
        let owner_clause = if agent_id.is_some() {
            " AND (a.agent_id = $2 OR a.agent_id IS NULL)"
        } else {
            ""
        };
        let sql = format!(
            "SELECT id, namespace, kind, state, title, payload, priority, agent_id, \
                    claimed_by, vector_clock, metadata, created_at, updated_at \
               FROM actions a WHERE {}{owner_clause} \
              ORDER BY a.priority DESC, a.created_at ASC LIMIT 1",
            pg_frontier_where_tail()
        );
        let mut q = sqlx::query(&sql).bind(namespace);
        if let Some(a) = agent_id {
            q = q.bind(a);
        }
        q.fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("action_next", e))?
            .as_ref()
            .map(pg_row_to_action)
            .transpose()
    }

    pub(super) async fn lease_acquire_inner(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
        holder: &str,
        now: i64,
        expires_at: i64,
    ) -> StoreResult<ai_memory_core::models::Lease> {
        self.gate_record_stop().await?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin lease_acquire tx", e))?;
        let existing: Option<(String, i64)> =
            sqlx::query_as("SELECT holder, expires_at FROM leases WHERE action_id = $1 FOR UPDATE")
                .bind(action_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| to_store_err("lease_acquire select", e))?;
        if let Some((h, exp)) = existing
            && exp > now
            && h != holder
        {
            return Err(StoreError::Conflict {
                id: action_id.to_string(),
            });
        }
        // #2310 — the FOR UPDATE pre-read above cannot lock an ABSENT row, so
        // two concurrent first-acquires both read None and both reach this
        // upsert; the second one's INSERT blocks on the PK until the first
        // commits, then its ON CONFLICT arm fires. A previously-unconditional
        // DO UPDATE let that loser silently STEAL the just-committed live
        // lease (both callers returned Ok — mutual-exclusion break). The
        // upsert is therefore self-guarding: the update arm applies ONLY when
        // the surviving row is ours or expired (the same predicate the
        // pre-read evaluates), and `rows_affected() == 0` maps to the typed
        // Conflict the doc contract promises.
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_lease = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                row_attest_pg_helpers::TABLE_LEASES,
                &[action_id],
            )
            .await?
        } else {
            None
        };
        let upsert = sqlx::query(
            "INSERT INTO leases (action_id, holder, acquired_at, expires_at, heartbeat_at) \
             VALUES ($1, $2, $3, $4, $3) \
             ON CONFLICT (action_id) DO UPDATE SET holder = EXCLUDED.holder, \
                acquired_at = EXCLUDED.acquired_at, expires_at = EXCLUDED.expires_at, \
                heartbeat_at = EXCLUDED.heartbeat_at \
             WHERE leases.holder = EXCLUDED.holder \
                OR leases.expires_at <= EXCLUDED.acquired_at",
        )
        .bind(action_id)
        .bind(holder)
        .bind(now)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("lease_acquire upsert", e))?;
        if upsert.rows_affected() == 0 {
            return Err(StoreError::Conflict {
                id: action_id.to_string(),
            });
        }
        if let Some(ref rt) = pg_ra_rt {
            row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                row_attest_pg_helpers::TABLE_LEASES,
                ra_old_lease,
                &[action_id],
            )
            .await?;
        }
        let row = sqlx::query(PG_LEASE_SELECT_BY_ID)
            .bind(action_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| to_store_err("lease_acquire refetch", e))?;
        let lease = pg_row_to_lease(&row)?;
        // #7098 - the audit row commits with the lease, failing closed.
        let anchor = lease_audit_7098::append_lease_audit_in_tx(
            &mut tx,
            ai_memory_security::coordination_audit::LEASE_ACQUIRE,
            action_id,
            holder,
        )
        .await
        .map_err(|e| {
            permanent_err_7094::permanent_as_backend(to_store_err("lease_acquire audit", e))
        })?;
        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("commit lease_acquire", e))?;
        Ok(lease)
    }

    pub(super) async fn lease_renew_inner(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
        holder: &str,
        now: i64,
        expires_at: i64,
    ) -> StoreResult<ai_memory_core::models::Lease> {
        self.gate_record_stop().await?;
        // #7098 - one transaction: the UPDATE, the refetch and the audit row.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin lease_renew tx", e))?;
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_lease = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                row_attest_pg_helpers::TABLE_LEASES,
                &[action_id],
            )
            .await?
        } else {
            None
        };
        // #10830 (`DIST-P1-4`) — guard `AND expires_at > $2` so an already-expired
        // lease awaiting sweep cannot be zombie-renewed by its stale holder.
        let n = sqlx::query(
            "UPDATE leases SET expires_at = $1, heartbeat_at = $2 \
              WHERE action_id = $3 AND holder = $4 AND expires_at > $2",
        )
        .bind(expires_at)
        .bind(now)
        .bind(action_id)
        .bind(holder)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("lease_renew", e))?
        .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound {
                id: action_id.to_string(),
            });
        }
        if let Some(ref rt) = pg_ra_rt {
            row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                row_attest_pg_helpers::TABLE_LEASES,
                ra_old_lease,
                &[action_id],
            )
            .await?;
        }
        let row = sqlx::query(PG_LEASE_SELECT_BY_ID)
            .bind(action_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| to_store_err("lease_renew refetch", e))?;
        let lease = pg_row_to_lease(&row)?;
        let anchor = lease_audit_7098::append_lease_audit_in_tx(
            &mut tx,
            ai_memory_security::coordination_audit::LEASE_RENEW,
            action_id,
            holder,
        )
        .await
        .map_err(|e| {
            permanent_err_7094::permanent_as_backend(to_store_err("lease_renew audit", e))
        })?;
        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("commit lease_renew", e))?;
        Ok(lease)
    }

    pub(super) async fn lease_release_inner(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
        holder: &str,
    ) -> StoreResult<bool> {
        self.gate_record_stop().await?;
        // #7098 - one transaction: the DELETE and (when a row was removed) the
        // audit row.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin lease_release tx", e))?;
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_lease = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                row_attest_pg_helpers::TABLE_LEASES,
                &[action_id],
            )
            .await?
        } else {
            None
        };
        let n = sqlx::query("DELETE FROM leases WHERE action_id = $1 AND holder = $2")
            .bind(action_id)
            .bind(holder)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("lease_release", e))?
            .rows_affected();
        if n == 0 {
            return Ok(false);
        }
        if let Some(ref rt) = pg_ra_rt
            && let Some(ref old_l) = ra_old_lease
        {
            Self::attest_pg_row_delete_in_tx(
                rt,
                &mut tx,
                row_attest_pg_helpers::TABLE_LEASES,
                old_l,
            )
            .await?;
        }
        let anchor = lease_audit_7098::append_lease_audit_in_tx(
            &mut tx,
            ai_memory_security::coordination_audit::LEASE_RELEASE,
            action_id,
            holder,
        )
        .await
        .map_err(|e| {
            permanent_err_7094::permanent_as_backend(to_store_err("lease_release audit", e))
        })?;
        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("commit lease_release", e))?;
        Ok(true)
    }

    pub(super) async fn lease_get_inner(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
    ) -> StoreResult<Option<ai_memory_core::models::Lease>> {
        sqlx::query(PG_LEASE_SELECT_BY_ID)
            .bind(action_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("lease_get", e))?
            .as_ref()
            .map(pg_row_to_lease)
            .transpose()
    }

    pub(super) async fn lease_sweep_expired_inner(&self, now: i64) -> StoreResult<usize> {
        let (reclaimed, _requeued) = self.lease_sweep_expired_requeued_inner(now).await?;
        Ok(reclaimed)
    }

    pub(super) async fn lease_sweep_expired_requeued_inner(
        &self,
        now: i64,
    ) -> StoreResult<(
        usize,
        Vec<ai_memory_sal::sal_workflows::RequeuedLeaseAction>,
    )> {
        self.gate_record_stop().await?;
        use sqlx::Row;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("lease_sweep_expired.begin", e))?;
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_leases = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            row_attest_pg_helpers::read_pg_rows_by_col_le_int_in_tx(
                &mut tx,
                row_attest_pg_helpers::TABLE_LEASES,
                ai_memory_core::models::field_names::EXPIRES_AT,
                now,
            )
            .await?
        } else {
            Vec::new()
        };
        let rows =
            sqlx::query("DELETE FROM leases WHERE expires_at <= $1 RETURNING action_id, holder")
                .bind(now)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| to_store_err("lease_sweep_expired", e))?;
        let mut reclaimed: Vec<(String, String)> = Vec::with_capacity(rows.len());
        for r in &rows {
            let action_id: String = r
                .try_get("action_id")
                .map_err(|e| to_store_err("lease_sweep_expired.action_id", e))?;
            let holder: String = r
                .try_get("holder")
                .map_err(|e| to_store_err("lease_sweep_expired.holder", e))?;
            reclaimed.push((action_id, holder));
        }
        let mut requeued: Vec<ai_memory_sal::sal_workflows::RequeuedLeaseAction> = Vec::new();
        if !reclaimed.is_empty() {
            let ids: Vec<String> = reclaimed.iter().map(|(id, _)| id.clone()).collect();
            if let Some(ref rt) = pg_ra_rt {
                let after_leases = row_attest_pg_helpers::read_pg_rows_by_col_le_int_in_tx(
                    &mut tx,
                    row_attest_pg_helpers::TABLE_LEASES,
                    ai_memory_core::models::field_names::EXPIRES_AT,
                    now,
                )
                .await?;
                row_attest_pg_helpers::attest_pg_diff_in_tx(
                    rt,
                    &mut tx,
                    row_attest_pg_helpers::TABLE_LEASES,
                    ra_old_leases,
                    after_leases,
                )
                .await?;
            }
            let ra_old_actions = if pg_ra_rt.is_some() {
                row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                    &mut tx,
                    row_attest_pg_helpers::TABLE_ACTIONS,
                    "id",
                    &ids,
                )
                .await?
            } else {
                Vec::new()
            };
            let sql = format!(
                "UPDATE actions a SET state = '{pending}', claimed_by = NULL, updated_at = $1 \
                  WHERE a.id = ANY($2) AND a.state = '{claimed}' RETURNING a.id, a.namespace",
                pending = ai_memory_core::models::ActionState::Pending.as_str(),
                claimed = ai_memory_core::models::ActionState::Claimed.as_str(),
            );
            let updated = sqlx::query(&sql)
                .bind(now)
                .bind(&ids)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| to_store_err("lease_sweep_expired.requeue", e))?;
            if !updated.is_empty()
                && let Some(ref rt) = pg_ra_rt
            {
                let after_actions = row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                    &mut tx,
                    row_attest_pg_helpers::TABLE_ACTIONS,
                    "id",
                    &ids,
                )
                .await?;
                row_attest_pg_helpers::attest_pg_diff_in_tx(
                    rt,
                    &mut tx,
                    row_attest_pg_helpers::TABLE_ACTIONS,
                    ra_old_actions,
                    after_actions,
                )
                .await?;
            }
            for r in &updated {
                requeued.push(ai_memory_sal::sal_workflows::RequeuedLeaseAction {
                    action_id: r
                        .try_get("id")
                        .map_err(|e| to_store_err("lease_sweep_expired.requeue.id", e))?,
                    namespace: r
                        .try_get("namespace")
                        .map_err(|e| to_store_err("lease_sweep_expired.requeue.namespace", e))?,
                });
            }
        }
        let mut anchor = ai_memory_security::governance::audit::PendingAuditAnchor::none();
        for (action_id, holder) in &reclaimed {
            let reclaim_anchor = lease_audit_7098::append_lease_audit_in_tx(
                &mut tx,
                ai_memory_security::coordination_audit::LEASE_SWEEP_RECLAIM,
                action_id,
                holder,
            )
            .await
            .map_err(|e| {
                permanent_err_7094::permanent_as_backend(to_store_err(
                    "lease_sweep_expired.audit",
                    e,
                ))
            })?;
            anchor = anchor.merge(reclaim_anchor);
            if requeued.iter().any(|item| item.action_id == *action_id) {
                let requeue_anchor = lease_audit_7098::append_lease_audit_in_tx(
                    &mut tx,
                    ai_memory_security::coordination_audit::ACTION_LEASE_EXPIRE_REQUEUE,
                    action_id,
                    holder,
                )
                .await
                .map_err(|e| {
                    permanent_err_7094::permanent_as_backend(to_store_err(
                        "lease_sweep_expired.audit",
                        e,
                    ))
                })?;
                anchor = anchor.merge(requeue_anchor);
            }
        }
        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("lease_sweep_expired.commit", e))?;
        if !requeued.is_empty() {
            tracing::info!(
                target: ai_memory_core::models::vocab::LEASE_SWEEP_TRACE_TARGET,
                requeued = requeued.len(),
                reclaimed = reclaimed.len(),
                "lease sweep requeued stranded claimed actions to pending"
            );
        }
        Ok((reclaimed.len(), requeued))
    }
}
