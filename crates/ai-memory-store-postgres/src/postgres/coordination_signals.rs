// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// #3075 / FED-RQ-01 — delegated to `postgres/federation_3075.rs`. The
    /// receiver NEVER re-signs; the sender's attestation is persisted verbatim.
    pub(super) async fn apply_remote_checkpoint_resolution_inner(
        &self,
        ctx: &CallerContext,
        incoming: &ai_memory_core::models::Checkpoint,
    ) -> StoreResult<ai_memory_sal::sal_workflows::InboundResolutionOutcome> {
        // #3175 parity double-gate — see `apply_remote_pending_action` above.
        self.gate_record_stop().await?;
        self.apply_remote_checkpoint_resolution_pg(ctx, incoming)
            .await
    }

    pub(super) async fn signal_send_inner(
        &self,
        _ctx: &CallerContext,
        signal: &ai_memory_core::models::Signal,
        keypair: Option<&ai_memory_security::identity::keypair::AgentKeypair>,
    ) -> StoreResult<&'static str> {
        self.gate_record_stop().await?;
        // #4408 — refuse an invalid recipient before any sign or write; the
        // shared validator never echoes the value.
        ai_memory_core::validate::validate_signal_recipient(signal.to_agent.as_deref()).map_err(
            |e| StoreError::InvalidInput {
                detail: e.to_string(),
            },
        )?;
        // #1709 Pillar 1 — JSON columns (body, reference_ids) stored as TEXT
        // (parity with sqlite); signature/sender_pubkey are BYTEA. Mirror
        // `link_signed`: sign a clone when a signing keypair is present, else
        // persist verbatim (unsigned).
        let (to_store, attest) = match keypair {
            Some(kp) if kp.can_sign() => {
                let mut signed = signal.clone();
                ai_memory_sal::sal_workflows::sign_into(&mut signed, kp).map_err(|e| {
                    StoreError::IntegrityFailed {
                        detail: format!("signal sign failed: {e:#}"),
                    }
                })?;
                (
                    signed,
                    ai_memory_core::models::AttestLevel::SelfSigned.as_str(),
                )
            }
            _ => (
                signal.clone(),
                ai_memory_core::models::AttestLevel::Unsigned.as_str(),
            ),
        };
        // #10830 (`S3-P1-2`) — atomic in-tx signal insert + `coordination.signal_send`.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("signal_send begin", e))?;
        sqlx::query(
            "INSERT INTO signals \
                (id, namespace, from_agent, to_agent, subject, body, signal_type, \
                 in_reply_to, correlation_id, reference_ids, created_at, expires_at, \
                 delivered_at, read_at, acknowledged_at, signature, sender_pubkey) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)",
        )
        .bind(&to_store.id)
        .bind(&to_store.namespace)
        .bind(&to_store.from_agent)
        .bind(&to_store.to_agent)
        .bind(&to_store.subject)
        .bind(to_store.body.to_string())
        .bind(to_store.signal_type.as_str())
        .bind(&to_store.in_reply_to)
        .bind(&to_store.correlation_id)
        .bind(to_store.reference_ids.to_string())
        .bind(to_store.created_at)
        .bind(to_store.expires_at)
        .bind(to_store.delivered_at)
        .bind(to_store.read_at)
        .bind(to_store.acknowledged_at)
        .bind(&to_store.signature)
        .bind(&to_store.sender_pubkey)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("signal_send", e))?;
        let anchor = lease_audit_7098::append_op_audit_in_tx(
            &mut tx,
            ai_memory_security::coordination_audit::SIGNAL_SEND,
            &to_store.from_agent,
            &[
                &to_store.id,
                &to_store.from_agent,
                to_store.to_agent.as_deref().unwrap_or(""),
                &to_store.subject,
                to_store.signal_type.as_str(),
            ],
        )
        .await
        .map_err(|e| to_store_err("signal_send audit", e))?;
        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("signal_send commit", e))?;
        Ok(attest)
    }

    pub(super) async fn signal_get_inner(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<ai_memory_core::models::Signal>> {
        sqlx::query(PG_SIGNAL_SELECT_BY_ID)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("signal_get", e))?
            .as_ref()
            .map(pg_row_to_signal)
            .transpose()
    }

    pub(super) async fn signal_inbox_inner(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        to_agent: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_core::models::Signal>> {
        let mut qb: sqlx::QueryBuilder<sqlx::Postgres> = sqlx::QueryBuilder::new(
            "SELECT id, namespace, from_agent, to_agent, subject, body, signal_type, \
                    in_reply_to, correlation_id, reference_ids, created_at, expires_at, \
                    delivered_at, read_at, acknowledged_at, signature, sender_pubkey \
               FROM signals WHERE namespace = ",
        );
        qb.push_bind(namespace.to_string());
        // #3011 parity (v1.0.0 batch-2) — EXCLUDE acknowledged signals, exactly
        // as the sqlite SSOT `crate::signals::list_inbox` does
        // (`WHERE namespace = ? AND acknowledged_at IS NULL`). Pre-fix the pg
        // adapter carried NO `acknowledged_at` predicate while `signal_ack`
        // STAMPS-and-KEEPS the row, so a postgres inbox kept re-serving already
        // acked signals forever — the same work re-dispatched on every poll,
        // and a different result set than sqlite for an identical call.
        // `signal_thread` / `signal_get` remain the read paths for an
        // already-acked signal (unchanged on both backends).
        qb.push(" AND acknowledged_at IS NULL");
        if let Some(agent) = to_agent {
            qb.push(" AND (to_agent = ")
                .push_bind(agent.to_string())
                .push(" OR to_agent IS NULL)");
        }
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        qb.push(" ORDER BY created_at DESC LIMIT ").push_bind(lim);
        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("signal_inbox", e))?;
        rows.iter().map(pg_row_to_signal).collect()
    }

    pub(super) async fn signal_thread_inner(
        &self,
        _ctx: &CallerContext,
        correlation_id: &str,
    ) -> StoreResult<Vec<ai_memory_core::models::Signal>> {
        let rows = sqlx::query(
            "SELECT id, namespace, from_agent, to_agent, subject, body, signal_type, \
                    in_reply_to, correlation_id, reference_ids, created_at, expires_at, \
                    delivered_at, read_at, acknowledged_at, signature, sender_pubkey \
               FROM signals WHERE correlation_id = $1 ORDER BY created_at ASC",
        )
        .bind(correlation_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("signal_thread", e))?;
        rows.iter().map(pg_row_to_signal).collect()
    }

    pub(super) async fn signal_ack_inner(
        &self,
        ctx: &CallerContext,
        id: &str,
        now: i64,
    ) -> StoreResult<bool> {
        self.gate_record_stop().await?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("signal_ack begin", e))?;
        let res = sqlx::query(
            "UPDATE signals SET acknowledged_at = $1 WHERE id = $2 AND acknowledged_at IS NULL",
        )
        .bind(now)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("signal_ack", e))?;
        let acked = res.rows_affected() > 0;
        let anchor = if acked {
            // #10830 (`S3-P1-2`) — atomic in-tx `coordination.signal_ack`.
            let actor = ctx.effective_principal();
            lease_audit_7098::append_op_audit_in_tx(
                &mut tx,
                ai_memory_security::coordination_audit::SIGNAL_ACK,
                actor,
                &[id, actor, "ack"],
            )
            .await
            .map_err(|e| to_store_err("signal_ack audit", e))?
        } else {
            ai_memory_security::governance::audit::PendingAuditAnchor::none()
        };
        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("signal_ack commit", e))?;
        Ok(acked)
    }

    pub(super) async fn checkpoint_create_inner(
        &self,
        _ctx: &CallerContext,
        cp: &ai_memory_core::models::Checkpoint,
    ) -> StoreResult<String> {
        self.gate_record_stop().await?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("checkpoint_create begin", e))?;
        // #1709 Pillar 1 — JSON columns (condition, metadata) stored as TEXT
        // (parity with sqlite); signature/resolver_pubkey are BYTEA, persisted
        // verbatim (empty for an unattested checkpoint).
        sqlx::query(
            "INSERT INTO checkpoints \
                (id, namespace, title, condition_type, condition, state, created_by, \
                 resolved_by, resolution, resolution_note, signature, resolver_pubkey, \
                 created_at, deadline_at, resolved_at, metadata) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
        )
        .bind(&cp.id)
        .bind(&cp.namespace)
        .bind(&cp.title)
        .bind(cp.condition_type.as_str())
        .bind(cp.condition.to_string())
        .bind(cp.state.as_str())
        .bind(&cp.created_by)
        .bind(&cp.resolved_by)
        .bind(&cp.resolution)
        .bind(&cp.resolution_note)
        .bind(&cp.signature)
        .bind(&cp.resolver_pubkey)
        .bind(cp.created_at)
        .bind(cp.deadline_at)
        .bind(cp.resolved_at)
        .bind(cp.metadata.to_string())
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("checkpoint_create", e))?;
        // #10830 (`S3-P1-2`) — atomic in-tx `coordination.checkpoint_create`.
        let anchor = lease_audit_7098::append_op_audit_in_tx(
            &mut tx,
            ai_memory_security::coordination_audit::CHECKPOINT_CREATE,
            &cp.created_by,
            &[&cp.id, &cp.created_by, "create"],
        )
        .await
        .map_err(|e| to_store_err("checkpoint_create audit", e))?;
        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("checkpoint_create commit", e))?;
        Ok(cp.id.clone())
    }

    pub(super) async fn checkpoint_get_inner(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<ai_memory_core::models::Checkpoint>> {
        sqlx::query(PG_CHECKPOINT_SELECT_BY_ID)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("checkpoint_get", e))?
            .as_ref()
            .map(pg_row_to_checkpoint)
            .transpose()
    }

    pub(super) async fn checkpoint_list_inner(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        state: Option<ai_memory_core::models::CheckpointState>,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_core::models::Checkpoint>> {
        let mut qb: sqlx::QueryBuilder<sqlx::Postgres> = sqlx::QueryBuilder::new(
            "SELECT id, namespace, title, condition_type, condition, state, created_by, \
                    resolved_by, resolution, resolution_note, signature, resolver_pubkey, \
                    created_at, deadline_at, resolved_at, metadata \
               FROM checkpoints WHERE namespace = ",
        );
        qb.push_bind(namespace.to_string());
        if let Some(st) = state {
            qb.push(ai_memory_sal::sal_sql_consts::SQL_AND_STATE_EQ)
                .push_bind(st.as_str().to_string());
        }
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        qb.push(ai_memory_sal::sal_sql_consts::SQL_ORDER_BY_CREATED_DESC_LIMIT)
            .push_bind(lim);
        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("checkpoint_list", e))?;
        rows.iter().map(pg_row_to_checkpoint).collect()
    }

    pub(super) async fn checkpoint_resolve_inner(
        &self,
        _ctx: &CallerContext,
        id: &str,
        state: ai_memory_core::models::CheckpointState,
        resolved_by: &str,
        resolution: Option<&str>,
        resolution_note: Option<&str>,
        resolved_at: i64,
        keypair: Option<&ai_memory_security::identity::keypair::AgentKeypair>,
    ) -> StoreResult<ai_memory_sal::sal_workflows::ResolveOutcome> {
        self.gate_record_stop().await?;
        use ai_memory_sal::sal_workflows::ResolveOutcome;
        // #3191 F-1 (CRITICAL, fail-closed / ERRORS-09) — the postgres twin of
        // the sqlite `crate::checkpoints::resolve` fix. Pre-fix the CAS
        // state-flip and the attestation-signature write ran as TWO separate
        // autocommit statements on the pool: a signing failure (or a crash)
        // after the CAS committed left the checkpoint `state=resolved` with an
        // EMPTY signature, and — because the CAS is first-resolution-wins —
        // every retry then answered `Conflict` FOREVER, permanently stranding
        // the anchor unsigned. Both writes now run inside ONE transaction:
        // a signing failure returns before `commit`, so the `Transaction` drops
        // and the state-flip ROLLS BACK — a resolved checkpoint can never
        // persist without its attestation.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("checkpoint_resolve begin", e))?;
        // #2995 — FIRST-RESOLUTION-WINS: the `AND state = 'pending'` guard is the
        // postgres twin of the sqlite `RESOLVE_CAS_SQL`, so an already-resolved
        // freeze anchor is never silently overwritten.
        let row = sqlx::query(
            "UPDATE checkpoints SET state = $1, resolved_by = $2, resolution = $3, \
                resolution_note = $4, resolved_at = $5 WHERE id = $6 AND state = $7 \
             RETURNING id, namespace, title, condition_type, condition, state, created_by, \
                       resolved_by, resolution, resolution_note, signature, resolver_pubkey, \
                       created_at, deadline_at, resolved_at, metadata",
        )
        .bind(state.as_str())
        .bind(resolved_by)
        .bind(resolution)
        .bind(resolution_note)
        .bind(resolved_at)
        .bind(id)
        .bind(ai_memory_core::models::CheckpointState::Pending.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| to_store_err("checkpoint_resolve", e))?;
        let Some(mut cp) = row.as_ref().map(pg_row_to_checkpoint).transpose()? else {
            // The CAS did not fire: distinguish an absent id (NotFound) from an
            // already-resolved checkpoint (Conflict — first-resolution-wins).
            // This arm writes nothing; the txn rolls back on drop (read-only).
            let existing = sqlx::query(
                "SELECT id, namespace, title, condition_type, condition, state, created_by, \
                        resolved_by, resolution, resolution_note, signature, resolver_pubkey, \
                        created_at, deadline_at, resolved_at, metadata \
                   FROM checkpoints WHERE id = $1",
            )
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| to_store_err("checkpoint_resolve conflict-probe", e))?;
            return Ok(
                match existing.as_ref().map(pg_row_to_checkpoint).transpose()? {
                    None => ResolveOutcome::NotFound,
                    Some(local) => ResolveOutcome::Conflict(Box::new(local)),
                },
            );
        };
        // Sign the resolved row's canonical RESOLUTION + persist the
        // attestation columns when a signing keypair is supplied — mirroring
        // the sqlite free-fn (`crate::checkpoints::resolve`) and the
        // `signal_send` signed path, and inside the SAME transaction as the CAS
        // so the two can never diverge (#3191 F-1).
        //
        // #3007 (Wave-2 Cluster B) — WITHHOLD the auto-supplied key from an
        // `epoch_advance` freeze anchor under the certified posture
        // (`crate::checkpoints::withhold_daemon_signature`), the postgres twin
        // of the sqlite `resolve` gate: a daemon/node-signed epoch anchor is
        // caller-mintable authority, so it degrades to Unsigned (verify:false)
        // here too rather than being auto-signed and quorum-broadcast.
        if let Some(kp) = keypair
            && kp.can_sign()
            && !ai_memory_sal::sal_workflows::withhold_daemon_signature(&cp)
        {
            ai_memory_sal::sal_workflows::sign_resolution_into(&mut cp, kp).map_err(|e| {
                // Returning here drops `tx` before `commit` -> the CAS
                // state-flip ROLLS BACK, so the checkpoint stays PENDING and
                // a retry can succeed (never a stranded resolved-but-unsigned
                // row).
                StoreError::IntegrityFailed {
                    detail: format!("checkpoint resolution sign failed: {e:#}"),
                }
            })?;
            sqlx::query(
                "UPDATE checkpoints SET signature = $1, resolver_pubkey = $2 WHERE id = $3",
            )
            .bind(&cp.signature)
            .bind(&cp.resolver_pubkey)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("checkpoint_resolve sign-persist", e))?;
        }
        // #10830 (`S3-P1-2`) — atomic in-tx `coordination.checkpoint_resolve`
        // written directly to PostgreSQL's `signed_events` chain (closing the
        // HTTP dummy-SQLite audit sink defect).
        let anchor = lease_audit_7098::append_op_audit_in_tx(
            &mut tx,
            ai_memory_security::coordination_audit::CHECKPOINT_RESOLVE,
            resolved_by,
            &[id, resolved_by, state.as_str()],
        )
        .await
        .map_err(|e| to_store_err("checkpoint_resolve audit", e))?;
        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("checkpoint_resolve commit", e))?;
        Ok(ResolveOutcome::Resolved(Box::new(cp)))
    }

    pub(super) async fn checkpoint_query_inner(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        condition_type: Option<ai_memory_core::models::ConditionType>,
        state: Option<ai_memory_core::models::CheckpointState>,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_core::models::Checkpoint>> {
        let mut qb: sqlx::QueryBuilder<sqlx::Postgres> = sqlx::QueryBuilder::new(
            "SELECT id, namespace, title, condition_type, condition, state, created_by, \
                    resolved_by, resolution, resolution_note, signature, resolver_pubkey, \
                    created_at, deadline_at, resolved_at, metadata \
               FROM checkpoints WHERE namespace = ",
        );
        qb.push_bind(namespace.to_string());
        if let Some(ct) = condition_type {
            qb.push(" AND condition_type = ")
                .push_bind(ct.as_str().to_string());
        }
        if let Some(st) = state {
            qb.push(ai_memory_sal::sal_sql_consts::SQL_AND_STATE_EQ)
                .push_bind(st.as_str().to_string());
        }
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        qb.push(ai_memory_sal::sal_sql_consts::SQL_ORDER_BY_CREATED_DESC_LIMIT)
            .push_bind(lim);
        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("checkpoint_query", e))?;
        rows.iter().map(pg_row_to_checkpoint).collect()
    }

    pub(super) async fn routine_create_inner(
        &self,
        _ctx: &CallerContext,
        r: &ai_memory_core::models::Routine,
    ) -> StoreResult<String> {
        self.gate_record_stop().await?;
        // #1709 Pillar 1 — JSON columns (template, parameters, metadata)
        // stored as TEXT (parity with sqlite); signature/signer_pubkey are
        // BYTEA, persisted verbatim (empty for an unfrozen Draft routine).
        sqlx::query(
            "INSERT INTO routines \
                (id, namespace, name, template, parameters, state, created_by, \
                 created_at, frozen_at, signature, signer_pubkey, metadata) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(&r.id)
        .bind(&r.namespace)
        .bind(&r.name)
        .bind(r.template.to_string())
        .bind(r.parameters.to_string())
        .bind(r.state.as_str())
        .bind(&r.created_by)
        .bind(r.created_at)
        .bind(r.frozen_at)
        .bind(&r.signature)
        .bind(&r.signer_pubkey)
        .bind(r.metadata.to_string())
        .execute(&self.pool)
        .await
        .map_err(|e| to_store_err("routine_create", e))?;
        Ok(r.id.clone())
    }

    pub(super) async fn routine_get_inner(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<ai_memory_core::models::Routine>> {
        sqlx::query(PG_ROUTINE_SELECT_BY_ID)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("routine_get", e))?
            .as_ref()
            .map(pg_row_to_routine)
            .transpose()
    }

    pub(super) async fn routine_list_inner(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        state: Option<ai_memory_core::models::RoutineState>,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_core::models::Routine>> {
        let mut qb: sqlx::QueryBuilder<sqlx::Postgres> = sqlx::QueryBuilder::new(
            "SELECT id, namespace, name, template, parameters, state, created_by, \
                    created_at, frozen_at, signature, signer_pubkey, metadata \
               FROM routines WHERE namespace = ",
        );
        qb.push_bind(namespace.to_string());
        if let Some(st) = state {
            qb.push(ai_memory_sal::sal_sql_consts::SQL_AND_STATE_EQ)
                .push_bind(st.as_str().to_string());
        }
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        qb.push(ai_memory_sal::sal_sql_consts::SQL_ORDER_BY_CREATED_DESC_LIMIT)
            .push_bind(lim);
        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("routine_list", e))?;
        rows.iter().map(pg_row_to_routine).collect()
    }

    pub(super) async fn routine_freeze_inner(
        &self,
        _ctx: &CallerContext,
        id: &str,
        frozen_at: i64,
        keypair: Option<&ai_memory_security::identity::keypair::AgentKeypair>,
    ) -> StoreResult<Option<ai_memory_core::models::Routine>> {
        self.gate_record_stop().await?;
        // Only flip a Draft → Frozen (set frozen_at on the transition); an
        // already-frozen routine keeps its original frozen_at. The UPDATE is a
        // no-op on a frozen / missing row, so RETURNING yields no row in those
        // cases — fall back to a by-id fetch so an already-frozen routine
        // still returns Some (idempotent), and a truly-missing id → None.
        let updated = sqlx::query(
            "UPDATE routines SET state = $1, frozen_at = $2 \
             WHERE id = $3 AND state = $4 \
             RETURNING id, namespace, name, template, parameters, state, created_by, \
                       created_at, frozen_at, signature, signer_pubkey, metadata",
        )
        .bind(ai_memory_core::models::RoutineState::Frozen.as_str())
        .bind(frozen_at)
        .bind(id)
        .bind(ai_memory_core::models::RoutineState::Draft.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| to_store_err("routine_freeze", e))?;
        let frozen = match updated {
            Some(row) => pg_row_to_routine(&row)?,
            // No Draft row updated — either already frozen (return it) or
            // absent (None). Disambiguate via a by-id fetch.
            None => {
                let Some(existing) = self.routine_get(_ctx, id).await? else {
                    return Ok(None);
                };
                existing
            }
        };
        // Sign the frozen template's FREEZE-ATTESTATION + persist the attestation
        // columns when a signing keypair is supplied — done after the freeze
        // UPDATE so the signable view reads the final frozen surface. Mirrors the
        // sqlite free-fn (`crate::routines::routine_freeze`) signed path.
        let mut frozen = frozen;
        if let Some(kp) = keypair
            && kp.can_sign()
        {
            ai_memory_sal::sal_workflows::sign_freeze_into(&mut frozen, kp).map_err(|e| {
                StoreError::IntegrityFailed {
                    detail: format!("routine freeze sign failed: {e:#}"),
                }
            })?;
            sqlx::query("UPDATE routines SET signature = $1, signer_pubkey = $2 WHERE id = $3")
                .bind(&frozen.signature)
                .bind(&frozen.signer_pubkey)
                .bind(id)
                .execute(&self.pool)
                .await
                .map_err(|e| to_store_err("routine_freeze sign-persist", e))?;
        }
        Ok(Some(frozen))
    }

    pub(super) async fn routine_run_create_inner(
        &self,
        _ctx: &CallerContext,
        run: &ai_memory_core::models::RoutineRun,
    ) -> StoreResult<String> {
        self.gate_record_stop().await?;
        if let Some(rt) = self.row_attest_runtime() {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("routine_run_create begin", e))?;
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            sqlx::query(
                "INSERT INTO routine_runs \
                    (id, routine_id, namespace, arguments, state, created_action_ids, \
                     started_at, finished_at, error, metadata) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(&run.id)
            .bind(&run.routine_id)
            .bind(&run.namespace)
            .bind(run.arguments.to_string())
            .bind(run.state.as_str())
            .bind(run.created_action_ids.to_string())
            .bind(run.started_at)
            .bind(run.finished_at)
            .bind(&run.error)
            .bind(run.metadata.to_string())
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("routine_run_create", e))?;
            row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                &rt,
                &mut tx,
                row_attest_pg_helpers::TABLE_ROUTINE_RUNS,
                None,
                &[&run.id],
            )
            .await?;
            tx.commit()
                .await
                .map_err(|e| to_store_err("routine_run_create commit", e))?;
            return Ok(run.id.clone());
        }
        sqlx::query(
            "INSERT INTO routine_runs \
                (id, routine_id, namespace, arguments, state, created_action_ids, \
                 started_at, finished_at, error, metadata) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(&run.id)
        .bind(&run.routine_id)
        .bind(&run.namespace)
        .bind(run.arguments.to_string())
        .bind(run.state.as_str())
        .bind(run.created_action_ids.to_string())
        .bind(run.started_at)
        .bind(run.finished_at)
        .bind(&run.error)
        .bind(run.metadata.to_string())
        .execute(&self.pool)
        .await
        .map_err(|e| to_store_err("routine_run_create", e))?;
        Ok(run.id.clone())
    }

    pub(super) async fn routine_run_get_inner(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<ai_memory_core::models::RoutineRun>> {
        sqlx::query(PG_ROUTINE_RUN_SELECT_BY_ID)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("routine_run_get", e))?
            .as_ref()
            .map(pg_row_to_routine_run)
            .transpose()
    }

    pub(super) async fn routine_runs_for_inner(
        &self,
        _ctx: &CallerContext,
        routine_id: &str,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_core::models::RoutineRun>> {
        let mut qb: sqlx::QueryBuilder<sqlx::Postgres> = sqlx::QueryBuilder::new(
            "SELECT id, routine_id, namespace, arguments, state, created_action_ids, \
                    started_at, finished_at, error, metadata \
               FROM routine_runs WHERE routine_id = ",
        );
        qb.push_bind(routine_id.to_string());
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        qb.push(ai_memory_sal::sal_sql_consts::SQL_ORDER_BY_STARTED_DESC_LIMIT)
            .push_bind(lim);
        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("routine_runs_for", e))?;
        rows.iter().map(pg_row_to_routine_run).collect()
    }

    pub(super) async fn routine_run_set_state_inner(
        &self,
        _ctx: &CallerContext,
        run_id: &str,
        state: ai_memory_core::models::RoutineRunState,
        finished_at: Option<i64>,
        created_action_ids: Option<&serde_json::Value>,
        error: Option<&str>,
    ) -> StoreResult<Option<ai_memory_core::models::RoutineRun>> {
        self.gate_record_stop().await?;
        // COALESCE-style partial update: each optional column is overwritten
        // only when the corresponding argument is `Some`, so a state-only
        // advance never clobbers a previously-set column. RETURNING yields the
        // updated row, or no row when the id is absent (→ None).
        let action_ids_json = created_action_ids.map(std::string::ToString::to_string);
        if let Some(rt) = self.row_attest_runtime() {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("routine_run_set_state begin", e))?;
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let old_rr = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                row_attest_pg_helpers::TABLE_ROUTINE_RUNS,
                &[run_id],
            )
            .await?;
            let row = sqlx::query(
                "UPDATE routine_runs SET \
                    state = $1, \
                    finished_at = COALESCE($2, finished_at), \
                    created_action_ids = COALESCE($3, created_action_ids), \
                    error = COALESCE($4, error) \
                 WHERE id = $5 \
                 RETURNING id, routine_id, namespace, arguments, state, created_action_ids, \
                           started_at, finished_at, error, metadata",
            )
            .bind(state.as_str())
            .bind(finished_at)
            .bind(action_ids_json)
            .bind(error)
            .bind(run_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| to_store_err("routine_run_set_state", e))?;
            if row.is_some() {
                row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                    &rt,
                    &mut tx,
                    row_attest_pg_helpers::TABLE_ROUTINE_RUNS,
                    old_rr,
                    &[run_id],
                )
                .await?;
            }
            tx.commit()
                .await
                .map_err(|e| to_store_err("routine_run_set_state commit", e))?;
            return row.as_ref().map(pg_row_to_routine_run).transpose();
        }
        let row = sqlx::query(
            "UPDATE routine_runs SET \
                state = $1, \
                finished_at = COALESCE($2, finished_at), \
                created_action_ids = COALESCE($3, created_action_ids), \
                error = COALESCE($4, error) \
             WHERE id = $5 \
             RETURNING id, routine_id, namespace, arguments, state, created_action_ids, \
                       started_at, finished_at, error, metadata",
        )
        .bind(state.as_str())
        .bind(finished_at)
        .bind(action_ids_json)
        .bind(error)
        .bind(run_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| to_store_err("routine_run_set_state", e))?;
        row.as_ref().map(pg_row_to_routine_run).transpose()
    }
}
