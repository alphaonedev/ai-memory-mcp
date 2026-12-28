// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// v1.0.0 #3180 (v0.7.0 S5-M2) — the decision write and its
    /// `pending_action.denied` audit row now land in ONE transaction.
    ///
    /// Pre-#3180 `grep -rn 'pending_action.denied' src/` matched
    /// `storage/mod.rs` ONLY: the postgres twin appended nothing, so on every
    /// pg-backed fleet a governance REFUSAL left no trace in the signed chain
    /// — the deny was unprovable after the (mutable) `pending_actions` row was
    /// swept or edited. Approvals were equally unrecorded (see
    /// `execute_pending_action`).
    ///
    /// The emit is IN-TX rather than best-effort-after, unlike the sqlite twin,
    /// because the postgres chain append must read `MAX(sequence)` and the
    /// head's canonical hash atomically with the insert — outside a tx it
    /// cannot compute a correct `prev_hash`. The resulting disposition is also
    /// the fail-closed one: if the audit row cannot be written the decision
    /// rolls back and the action stays `pending`, which is refusable and
    /// retryable, rather than committing a state change nothing can attest to.
    pub(super) async fn pending_decide_inner(
        &self,
        _ctx: &CallerContext,
        id: &str,
        approve: bool,
        decided_by: &str,
    ) -> StoreResult<bool> {
        // Wave-2 B7' — sqlite twin `decide_pending_action` gates (ERRORS-09).
        self.gate_record_stop().await?;
        let new_status = if approve { "approved" } else { "rejected" };
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("pending_decide begin tx", e))?;
        let now = ai_memory_core::models::sal_pure::utc_now_micros();
        let now_str = ai_memory_core::models::sal_pure::format_utc_micros(now);
        let approvals_val: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT approvals FROM pending_actions WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| to_store_err("pending_decide read approvals", e))?;
        let approvals: Vec<ai_memory_core::models::Approval> = approvals_val
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let (sig, sig_ver) = ai_memory_sal::sal_signing::sign_decision(
            id,
            new_status,
            Some(decided_by),
            Some(&now_str),
            &approvals,
        );
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_pa = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                row_attest_pg_helpers::TABLE_PENDING_ACTIONS,
                &[id],
            )
            .await?
        } else {
            None
        };
        let rows_affected = sqlx::query(concat!(
            // #4345 — a REFUSAL never lands over an applied effect: a pending
            // row carrying the execution marker only moves forward.
            "UPDATE pending_actions SET status = $1, decided_by = $2, decided_at = $3,
                    decision_sig = $4, decision_sig_version = $5
             WHERE id = $6 AND status = 'pending'
               AND ($1 = 'approved' OR ",
            ai_memory_sal::sal_sql_consts::marker_absent_pg!("payload"),
            ")"
        ))
        .bind(new_status)
        .bind(decided_by)
        .bind(now)
        .bind(&sig)
        .bind(sig_ver)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("pending_decide", e))?
        .rows_affected();
        if rows_affected > 0
            && let Some(ref rt) = pg_ra_rt
        {
            row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                row_attest_pg_helpers::TABLE_PENDING_ACTIONS,
                ra_old_pa,
                &[id],
            )
            .await?;
        }
        // S5-M2 parity: emit ONLY on a landed DENY transition. An APPROVE emits
        // later, from `execute_pending_action`, so its audit row captures the
        // POST-execute state — the sqlite ordering, preserved exactly.
        // #7241 - the audit anchor is emitted only after the COMMIT below.
        let mut anchor = ai_memory_security::governance::audit::PendingAuditAnchor::none();
        if rows_affected > 0 && !approve {
            // Re-read INSIDE the tx so the audited row is the POST-update one
            // (`status = "rejected"`, `decided_by`/`decided_at` populated) —
            // the sqlite twin's `get_pending_action` after the UPDATE. Reading
            // the pre-update row would commit a payload hash for a `pending`
            // status that no longer exists.
            if let Some(pa) = pg_get_pending_in_tx(&mut tx, id).await? {
                anchor = crate::postgres_parity::emit_pending_action_event_in_tx(
                    &mut tx,
                    &pa,
                    "pending_action.denied",
                    Some(decided_by),
                )
                .await?;
            }
        }
        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("pending_decide commit", e))?;
        Ok(rows_affected > 0)
    }

    /// v1.0.0 #3474 — postgres twin of `db::queue_pending_action`. Same
    /// columns + same `'pending'` status as the `enforce_governance_action`
    /// Pending arm writes, so a row queued here is indistinguishable to every
    /// existing reader (`list_pending_actions`, `get_pending`, the approve
    /// funnels).
    pub(super) async fn queue_pending_action_inner(
        &self,
        _ctx: &CallerContext,
        action: ai_memory_sal::GovernedAction,
        namespace: &str,
        memory_id: Option<&str>,
        requested_by: &str,
        payload: &serde_json::Value,
    ) -> StoreResult<String> {
        self.gate_record_stop().await?;
        let pending_id = uuid::Uuid::new_v4().to_string();
        // #4416 — the server-only execution marker is never caller-writable.
        let mut payload = payload.clone();
        ai_memory_core::models::sal_pure::strip_reserved_payload_keys(&mut payload);
        let payload = &payload;
        if let Some(rt) = self.row_attest_runtime() {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("queue_pending_action begin", e))?;
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            sqlx::query(
                "INSERT INTO pending_actions \
                 (id, action_type, memory_id, namespace, payload, requested_by, requested_at, status) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending')",
            )
            .bind(&pending_id)
            .bind(action.as_str())
            .bind(memory_id)
            .bind(namespace)
            .bind(payload)
            .bind(requested_by)
            .bind(chrono::Utc::now())
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("queue_pending_action", e))?;
            row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                &rt,
                &mut tx,
                row_attest_pg_helpers::TABLE_PENDING_ACTIONS,
                None,
                &[&pending_id],
            )
            .await?;
            tx.commit()
                .await
                .map_err(|e| to_store_err("queue_pending_action commit", e))?;
            return Ok(pending_id);
        }
        sqlx::query(
            "INSERT INTO pending_actions \
             (id, action_type, memory_id, namespace, payload, requested_by, requested_at, status) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending')",
        )
        .bind(&pending_id)
        .bind(action.as_str())
        .bind(memory_id)
        .bind(namespace)
        .bind(payload)
        .bind(requested_by)
        .bind(chrono::Utc::now())
        .execute(&self.pool)
        .await
        .map_err(|e| to_store_err("queue_pending_action", e))?;
        Ok(pending_id)
    }

    pub(super) async fn sweep_pending_action_timeouts_inner(
        &self,
        default_secs: i64,
    ) -> StoreResult<Vec<(String, String)>> {
        self.gate_record_stop().await?;
        use sqlx::Row;
        // FBL-22 — backend twin of the sqlite `db::sweep_pending_action_timeouts`
        // free fn. A non-positive global default disables the sweeper (operator
        // escape hatch — parity with the sqlite guard). `RETURNING` makes the
        // expired set EXACTLY the rows transitioned (atomic; no
        // SELECT-then-UPDATE TOCTOU), so the daemon loop fans out one
        // `pending_action_expired` event per returned (id, namespace). The
        // `status='pending'` predicate re-checks under the UPDATE so a concurrent
        // decide wins. `requested_at` is TIMESTAMPTZ (schema v21 columns
        // `default_timeout_seconds` + `expired_at` exist for exactly this sweep).
        if default_secs <= 0 {
            return Ok(Vec::new());
        }
        let rows = if let Some(rt) = self.row_attest_runtime() {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("sweep_pending_action_timeouts begin", e))?;
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let before = row_attest_pg_helpers::read_pg_rows_by_col_eq_in_tx(
                &mut tx,
                row_attest_pg_helpers::TABLE_PENDING_ACTIONS,
                "status",
                "pending",
            )
            .await?;
            let rows = sqlx::query(concat!(
                "UPDATE pending_actions
                    SET status = 'expired', expired_at = NOW()
                  WHERE status = 'pending'
                    AND ",
                ai_memory_sal::sal_sql_consts::marker_absent_pg!("payload"),
                "
                    AND requested_at
                        + make_interval(secs => COALESCE(default_timeout_seconds, $1)::double precision)
                        < NOW()
                RETURNING id, namespace"
            ))
            .bind(default_secs)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| to_store_err("sweep_pending_action_timeouts", e))?;
            if !rows.is_empty() {
                let before_ids: Vec<String> = before
                    .iter()
                    .filter_map(|r| match r.first() {
                        Some(ai_memory_sal::row_attest::Cell::Text(s)) => Some(s.clone()),
                        _ => None,
                    })
                    .collect();
                let after = row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                    &mut tx,
                    row_attest_pg_helpers::TABLE_PENDING_ACTIONS,
                    "id",
                    &before_ids,
                )
                .await?;
                row_attest_pg_helpers::attest_pg_diff_in_tx(
                    &rt,
                    &mut tx,
                    row_attest_pg_helpers::TABLE_PENDING_ACTIONS,
                    before,
                    after,
                )
                .await?;
            }
            tx.commit()
                .await
                .map_err(|e| to_store_err("sweep_pending_action_timeouts commit", e))?;
            rows
        } else {
            sqlx::query(concat!(
                "UPDATE pending_actions
                    SET status = 'expired', expired_at = NOW()
                  WHERE status = 'pending'
                    AND ",
                ai_memory_sal::sal_sql_consts::marker_absent_pg!("payload"),
                "
                    AND requested_at
                        + make_interval(secs => COALESCE(default_timeout_seconds, $1)::double precision)
                        < NOW()
                RETURNING id, namespace"
            ))
            .bind(default_secs)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("sweep_pending_action_timeouts", e))?
        };
        let mut expired: Vec<(String, String)> = Vec::with_capacity(rows.len());
        for r in &rows {
            let id: String = r
                .try_get("id")
                .map_err(|e| to_store_err("sweep_pending_action_timeouts.id", e))?;
            let namespace: String = r
                .try_get("namespace")
                .map_err(|e| to_store_err("sweep_pending_action_timeouts.namespace", e))?;
            expired.push((id, namespace));
        }
        Ok(expired)
    }

    pub(super) async fn execute_pending_action_inner(
        &self,
        ctx: &CallerContext,
        pending_id: &str,
    ) -> StoreResult<Option<String>> {
        // v1.0.0 #3175 — gate EXPLICITLY, as the sqlite twin does, rather than
        // relying on the transitive gate the `store` / `delete` / `update`
        // arms provide. The transitive gate does hold for the mutation itself,
        // but it fires only AFTER this method has already appended a signed
        // `pending_action.refused_agent_id_mismatch` / `approved` audit row —
        // a record-plane write on a STOPPED plane. Gating first makes the
        // refusal uniform (and keeps this method inside the guard set
        // `tests/qual_pg_record_stop_gate_parity_3175.rs` pins).
        self.gate_record_stop().await?;
        // Mirror sqlite `db::execute_pending_action`. Loads the row,
        // asserts status='approved', and applies the action via the
        // standard SAL surfaces (`store_with_embedding` for create-
        // style, `delete` for delete, `update` for promote). Idempotent
        // re-execute is the caller's responsibility.
        let pa = match self.get_pending(ctx, pending_id).await? {
            Some(p) => p,
            None => {
                return Err(StoreError::InvalidInput {
                    detail: ai_memory_core::errors::msg::pending_action_not_found(pending_id),
                });
            }
        };
        if pa.status != "approved" {
            return Err(StoreError::InvalidInput {
                detail: format!("cannot execute non-approved action (status={})", pa.status),
            });
        }
        // #4416/F3 — a marked row's effect already landed (the marker is only
        // written server-side, after an effect): never run it a second time.
        let memory_id = if ai_memory_core::models::sal_pure::payload_has_effect_marker(&pa.payload)
        {
            None
        } else {
            let id = self.pg_execute_pending_effect(ctx, &pa).await?;
            // #4345 — stamp the execution marker (best-effort: the effect
            // already committed; see `postgres/pending_approve_execute_4025.rs`).
            self.pg_mark_effect_applied(pending_id).await;
            id
        };
        // v1.0.0 #3180 (v0.7.0 S5-M1) — append the `pending_action.approved`
        // audit row AFTER the side-effecting write succeeded, so the chain
        // reflects the post-execute state (byte-identical placement to the
        // sqlite twin's trailing `emit_pending_action_event`). Best-effort:
        // an audit-side failure must not roll back a governance decision that
        // already landed (the chain is allowed to gap; the write is not).
        if let Err(e) = self
            .pg_emit_pending_action_event(
                &pa,
                ai_memory_core::models::vocab::PENDING_ACTION_APPROVED_EVENT,
                pa.decided_by.as_deref(),
            )
            .await
        {
            tracing::warn!(
                target: ai_memory_security::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                pending_id = %pending_id,
                "failed to append pending_action.approved audit row: {e}"
            );
        }
        Ok(memory_id)
    }

    pub(super) async fn enforce_governance_action_pool(
        &self,
        action: ai_memory_sal::GovernedAction,
        namespace: &str,
        agent_id: &str,
        memory_id: Option<&str>,
        memory_owner: Option<&str>,
        payload: &serde_json::Value,
        capability: Option<&ai_memory_security::governance::capability::CapabilityToken>,
    ) -> StoreResult<ai_memory_core::models::GovernanceDecision> {
        use ai_memory_core::models::GovernanceDecision;
        use ai_memory_security::config::{
            PermissionsMode, active_permissions_mode, record_permissions_decision,
        };

        let mode = active_permissions_mode();
        record_permissions_decision(mode);

        if mode == PermissionsMode::Off {
            return Ok(GovernanceDecision::Allow);
        }

        // #10733 — single-query read-only fast path for ungoverned and
        // Allow/Deny-governed namespaces (skips 5-RT BEGIN/ROLLBACK). Returns
        // `None` to escalate to the atomic H10 transaction whenever a
        // `pending_actions` row must be written or an explicit `parent_namespace`
        // graft is present.
        if let Some(fast_decision) = self
            .enforce_governance_action_fast_pg(
                mode,
                action,
                namespace,
                agent_id,
                memory_owner,
                payload,
                capability,
            )
            .await?
        {
            return Ok(fast_decision);
        }

        // v0.7.0 H10 — open a SERIALIZABLE-equivalent transaction up-front
        // so every policy lookup AND the conditional pending_actions
        // INSERT ride a single connection. Pre-fix, the policy resolve
        // ran on connection A while the INSERT ran on connection B —
        // under concurrent governance writes the resolve and the INSERT
        // could observe different snapshots of namespace_meta /
        // pending_actions, producing a Pending decision whose row never
        // landed in the audit table.
        //
        // The transaction wraps the same surface area the sqlite path
        // serializes under its single rusqlite connection mutex, closing
        // the race without ratcheting backend-wide isolation level.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin enforce_governance_action tx", e))?;
        let decision = self
            .enforce_governance_action_inner(
                &mut tx,
                action,
                namespace,
                agent_id,
                memory_id,
                memory_owner,
                payload,
                capability,
            )
            .await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit enforce_governance_action tx", e))?;
        Ok(decision)
    }

    /// #10830 (`DATA-P1-3`) — transaction-bound core of
    /// [`Self::enforce_governance_action_pool`]. Runs every policy lookup,
    /// namespace-owner resolution, registered-agent check, and conditional
    /// `pending_actions` INSERT inside the caller's existing transaction `tx`
    /// (zero second-connection pool checkouts, zero out-of-transaction commits).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) async fn enforce_governance_action_inner(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        action: ai_memory_sal::GovernedAction,
        namespace: &str,
        agent_id: &str,
        memory_id: Option<&str>,
        memory_owner: Option<&str>,
        payload: &serde_json::Value,
        capability: Option<&ai_memory_security::governance::capability::CapabilityToken>,
    ) -> StoreResult<ai_memory_core::models::GovernanceDecision> {
        use ai_memory_core::models::{GovernanceDecision, GovernanceLevel};
        use ai_memory_security::config::{
            PermissionsMode, active_permissions_mode, record_permissions_decision,
        };

        let mode = active_permissions_mode();
        record_permissions_decision(mode);

        if mode == PermissionsMode::Off {
            return Ok(GovernanceDecision::Allow);
        }

        // Resolve the policy via the leaf-first walk — inline here so
        // every namespace_meta + memories.metadata read shares the same
        // tx snapshot as the INSERT below.
        // #2503 — THIRD governance walk (the in-tx twin of
        // `resolve_governance_policy`, re-implemented here so the resolve and
        // the conditional pending_actions INSERT share one snapshot). It gets
        // the SAME severed-floor treatment; leaving it out would make the
        // enforcement decision disagree with the resolver on the very state
        // this issue is about, which is the #2488 opposite-directions class.
        // #2542 — GOVERNANCE view (entitled parents only), mirroring the pool-side
        // `resolve_governance_policy` so the in-tx enforce agrees with the resolver.
        let chain = build_namespace_chain_in_tx(tx, namespace, true).await?;
        let mut resolved_policy: Option<ai_memory_core::models::GovernancePolicy> = None;
        let mut severed = false;
        for ns in chain.iter().rev() {
            let row: Option<(Option<String>,)> = sqlx::query_as(SQL_SELECT_STANDARD_ID_BY_NS)
                .bind(ns)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| to_store_err("resolve_governance_policy lookup (tx)", e))?;
            let standard_id = match row {
                // Row present, pointer severed → governed, policy gone.
                Some((None,)) => {
                    severed = true;
                    continue;
                }
                Some((Some(id),)) => id,
                // No row at all → never configured; allow-on-silence branch.
                None => continue,
            };
            let meta: Option<(serde_json::Value,)> =
                sqlx::query_as("SELECT metadata FROM memories WHERE id = $1")
                    .bind(&standard_id)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(|e| to_store_err("read governance standard metadata", e))?;
            let Some((m,)) = meta else {
                // Dangling pointer — the standard memory is gone.
                severed = true;
                continue;
            };
            let (policy, corrupt) = governance_corrupt_4285::parse_level(ns, &standard_id, &m);
            severed |= corrupt;
            if let Some(p) = policy {
                resolved_policy = Some(p);
                break;
            }
        }
        let resolved_policy = match (resolved_policy, severed) {
            (Some(p), true) => Some(p.with_severed_standard_floor()),
            (Some(p), false) => Some(p),
            // Nothing resolved but a level WAS severed: an operator governed
            // this chain and the policy is unrecoverable. Fail closed to the
            // floor instead of the allow-on-silence `Allow` below.
            (None, true) => Some(
                ai_memory_core::models::GovernancePolicy::default().with_severed_standard_floor(),
            ),
            (None, false) => None,
        };
        let Some(policy) = resolved_policy else {
            // FAIL-CLOSED admission — sqlite-parity twin of
            // `storage::ungoverned_namespace_decision` (security fix). Absence
            // of a policy stops being an unconditional Allow ONLY under the
            // OPT-IN strict posture; see
            // `governance::ENV_REQUIRE_GOVERNED_NAMESPACE` for why the default
            // is unchanged. Drop the tx (no writes) on every leg.
            if mode == PermissionsMode::Advisory
                || !ai_memory_security::governance::require_governed_namespace()
            {
                return Ok(GovernanceDecision::Allow);
            }
            let model_action = match action {
                ai_memory_sal::GovernedAction::Store => {
                    ai_memory_core::models::GovernedAction::Store
                }
                ai_memory_sal::GovernedAction::Delete => {
                    ai_memory_core::models::GovernedAction::Delete
                }
                ai_memory_sal::GovernedAction::Promote => {
                    ai_memory_core::models::GovernedAction::Promote
                }
                ai_memory_sal::GovernedAction::Reflect => {
                    ai_memory_core::models::GovernedAction::Reflect
                }
            };
            tracing::warn!(
                target: ai_memory_security::governance::GOVERNANCE_GATE_TRACE_TARGET,
                namespace = %namespace,
                agent_id = %agent_id,
                env = ai_memory_security::governance::ENV_REQUIRE_GOVERNED_NAMESPACE,
                "permissions.mode=enforce + strict admission posture: REFUSING a write into \
                 a namespace whose chain resolves no governance policy"
            );
            return Ok(GovernanceDecision::Deny(
                ai_memory_security::governance::ungoverned_namespace_refusal(
                    model_action,
                    agent_id,
                    namespace,
                ),
            ));
        };
        let level = match action {
            ai_memory_sal::GovernedAction::Store => &policy.core.write,
            ai_memory_sal::GovernedAction::Delete => &policy.core.delete,
            ai_memory_sal::GovernedAction::Promote => &policy.core.promote,
            // v0.7.0 L1-8: Reflect is gated by require_approval_above_depth
            // in the MCP handler; conservative fallback maps to write level.
            ai_memory_sal::GovernedAction::Reflect => &policy.core.write,
        };

        // v0.7.0 Wave-3 Continuation 4 (Bucket C / S60+S80) — resolve
        // the namespace owner via the inheritance chain. Walks leaf→root
        // under the same tx snapshot as the policy lookup above.
        // B15: always resolve — Approve uses ns_owner for promote/delete
        // as well as Store.
        let mut ns_owner: Option<String> = None;
        for ns in chain.iter().rev() {
            let row: Option<(Option<String>,)> = sqlx::query_as(
                "SELECT m.metadata->>'agent_id' AS agent_id \
                 FROM namespace_meta nm \
                 JOIN memories m ON m.id = nm.standard_id \
                 WHERE nm.namespace = $1",
            )
            .bind(ns)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| to_store_err("namespace_owner chain lookup (tx)", e))?;
            if let Some((Some(o),)) = row {
                ns_owner = Some(o);
                break;
            }
        }

        // Inline is_registered_agent under the same tx — the existing
        // helper takes &self.pool; we reproduce its single-row probe.
        let registered_agent_check = if matches!(level, GovernanceLevel::Registered) {
            use ai_memory_core::models::AGENTS_NAMESPACE;
            let title = ai_memory_core::models::agent_registration_title(agent_id);
            let row: Option<(String,)> = sqlx::query_as(SQL_SELECT_ID_BY_NS_TITLE)
                .bind(AGENTS_NAMESPACE)
                .bind(&title)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| to_store_err("is_registered_agent (tx)", e))?;
            row.is_some()
        } else {
            false
        };

        // Evaluate the level. Same rules as the sqlite path:
        // - Any: always allow
        // - Registered: caller must be in `_agents` namespace
        // - Owner: caller must equal `memory_owner` (delete/promote) or
        //   `namespace_owner` (store)
        // - Approve: caller is non-owner ⇒ queue pending action
        // #963 Phase 2: build the typed governance-action enum that the
        // refusal envelope carries. The SAL `crate::store::GovernedAction` and
        // the model-layer `crate::models::GovernedAction` are distinct
        // enums (the SAL one is a backend-trait abstraction; the model
        // one is the persisted serde shape). Map here once.
        let model_action = match action {
            ai_memory_sal::GovernedAction::Store => ai_memory_core::models::GovernedAction::Store,
            ai_memory_sal::GovernedAction::Delete => ai_memory_core::models::GovernedAction::Delete,
            ai_memory_sal::GovernedAction::Promote => {
                ai_memory_core::models::GovernedAction::Promote
            }
            ai_memory_sal::GovernedAction::Reflect => {
                ai_memory_core::models::GovernedAction::Reflect
            }
        };
        let mut decision = match level {
            GovernanceLevel::Any => GovernanceDecision::Allow,
            GovernanceLevel::Registered => {
                if registered_agent_check {
                    GovernanceDecision::Allow
                } else {
                    GovernanceDecision::Deny(
                        ai_memory_security::governance::GovernanceRefusal::new(
                            model_action,
                            GovernanceLevel::Registered,
                            agent_id,
                            format!(
                                "agent '{agent_id}' is not registered for namespace '{namespace}'"
                            ),
                        )
                        .with_namespace(namespace),
                    )
                }
            }
            GovernanceLevel::Owner => {
                let owner_to_compare = match action {
                    // #3638 — a reflect is a store-class write INTO the
                    // namespace; its authority is the standard's owner (the
                    // sqlite twin, byte-identical).
                    ai_memory_sal::GovernedAction::Store
                    | ai_memory_sal::GovernedAction::Reflect => ns_owner.as_deref(),
                    _ => memory_owner,
                };
                match owner_to_compare {
                    Some(o) if o == agent_id => GovernanceDecision::Allow,
                    Some(o) => GovernanceDecision::Deny(
                        ai_memory_security::governance::GovernanceRefusal::new(
                            model_action,
                            GovernanceLevel::Owner,
                            agent_id,
                            format!(
                                "owner-only namespace '{namespace}': caller '{agent_id}' is not '{o}'"
                            ),
                        )
                        .with_namespace(namespace)
                        .with_owner(o),
                    ),
                    // #2503 CROSS-BACKEND DIVERGENCE, discovered while proving
                    // the severed floor on live postgres. This arm — an
                    // Owner-level policy with NO resolvable owner — has always
                    // been `Deny` on sqlite
                    // (`storage::enforce_governance`: "owner-level action has
                    // no resolvable owner") and `Allow` here: the two backends
                    // fail in OPPOSITE directions on the same state, which is
                    // precisely the #2488 class.
                    //
                    // It is fixed HERE rather than deferred because #2503's
                    // severed floor makes the arm materially more reachable: a
                    // severed namespace resolves `write: Owner`, but its owner
                    // was read from the very standard memory that was reaped,
                    // so `ns_owner` is `None` and a `Store` would sail through
                    // — the pg half of the fail-closed floor would have been
                    // security theatre while the sqlite half worked. Aligned to
                    // the sqlite precedent verbatim, message included, so the
                    // two adapters cannot drift again.
                    None => GovernanceDecision::Deny(
                        ai_memory_security::governance::GovernanceRefusal::new(
                            model_action,
                            GovernanceLevel::Owner,
                            agent_id,
                            MSG_OWNER_ACTION_NO_RESOLVABLE_OWNER,
                        )
                        .with_namespace(namespace),
                    ),
                }
            }
            GovernanceLevel::Approve => {
                // B15: namespace-standard owner auto-allows on every
                // action (M6 contract). Do not use `memory_owner` for
                // promote/delete — that skipped the pending queue.
                if matches!(ns_owner.as_deref(), Some(o) if o == agent_id) {
                    GovernanceDecision::Allow
                } else {
                    GovernanceDecision::Pending(String::new())
                }
            }
        };

        // #1720 C — per-namespace `required_scope` (refuse-only, fail-closed).
        // Mirrors the sqlite `enforce_governance` Store path via the shared
        // `required_scope_refusal` helper so the semantics + message cannot
        // drift between adapters. Only fires when the write-level decision was
        // `Allow`; computed into `decision` BEFORE the Advisory/Enforce branch
        // so advisory logs-and-allows and enforce blocks.
        if matches!(action, ai_memory_sal::GovernedAction::Store)
            && matches!(decision, GovernanceDecision::Allow)
            && let Some(required) = policy.core.required_scope
            && let Some(refusal) = ai_memory_security::governance::required_scope_refusal(
                required,
                payload,
                model_action,
                policy.core.write.clone(),
                agent_id,
                namespace,
            )
        {
            decision = GovernanceDecision::Deny(refusal);
        }

        if mode == PermissionsMode::Advisory {
            // Drop the tx (no writes); advisory mode is read-only.
            return Ok(GovernanceDecision::Allow);
        }

        // v0.9.0 G10.1 (#1827) — capability-token grant joiner. The SAME
        // single wiring hook the sqlite gate (`db::enforce_governance`)
        // calls, applied to this adapter's inline decision at the identical
        // point (Enforce-only, before the Pending queue below) — parity by
        // construction. Pure identity when no token / disabled / base
        // Allow; a granted Pending never lands a stray approval row.
        let decision = ai_memory_security::governance::capability::apply_at_gate(
            decision,
            model_action,
            namespace,
            agent_id,
            capability,
        );

        // Enforce mode — Pending queues a pending_actions row inside
        // the caller's tx so the audit trail is atomic with the decision.
        if let GovernanceDecision::Pending(_) = decision {
            // Wave-2 B7 / DATA-P1-3 — Allow arm is read-only; the Pending
            // INSERT is a durable record-plane write. Use the tx-bound
            // `gate_record_stop_on` so we never borrow a second pooled conn.
            self.gate_record_stop_on(&mut *tx).await?;
            let pending_id = uuid::Uuid::new_v4().to_string();
            let now = chrono::Utc::now();
            let action_str = match action {
                ai_memory_sal::GovernedAction::Store => "store",
                ai_memory_sal::GovernedAction::Delete => "delete",
                ai_memory_sal::GovernedAction::Promote => "promote",
                // v0.7.0 L1-8: Reflect action type for pending_actions row.
                ai_memory_sal::GovernedAction::Reflect => "reflect",
            };
            let pg_ra_rt = self.row_attest_runtime();
            if pg_ra_rt.is_some() {
                Self::mark_tx_row_attest_armed(tx).await?;
            }
            sqlx::query(
                "INSERT INTO pending_actions \
                 (id, action_type, memory_id, namespace, payload, requested_by, requested_at, status) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending')",
            )
            .bind(&pending_id)
            .bind(action_str)
            .bind(memory_id)
            .bind(namespace)
            .bind(payload)
            .bind(agent_id)
            .bind(now)
            .execute(&mut **tx)
            .await
            .map_err(|e| to_store_err("queue_pending_action (tx)", e))?;
            if let Some(ref rt) = pg_ra_rt {
                row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                    rt,
                    tx,
                    row_attest_pg_helpers::TABLE_PENDING_ACTIONS,
                    None,
                    &[&pending_id],
                )
                .await?;
            }
            return Ok(GovernanceDecision::Pending(pending_id));
        }
        Ok(decision)
    }
}
