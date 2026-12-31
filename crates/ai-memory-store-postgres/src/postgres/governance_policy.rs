// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// #1955 R45 — current record-stop status on postgres.
    ///
    /// v1.0.0 #3175 — re-derives the state from the PERSISTED `signed_events`
    /// chain before answering, then reports the reconciled cache.
    ///
    /// Pre-#3175 this returned `self.record_stop.status()` — the
    /// PROCESS-LOCAL cache — which is seeded exactly once, at
    /// `PostgresStore::connect`. On the multi-pool deployment postgres exists
    /// for, a stop engaged by ANOTHER daemon (or by this one before a restart
    /// of a peer) left every other pool answering RUNNING while the chain said
    /// STOPPED: the operator asking "is the record plane stopped?" got a
    /// confident wrong answer about a safety control. The sqlite twin
    /// (`record_stop::status_sqlite`) has always derived from the chain,
    /// seeding via `seed_from_conn` when the flag was never touched.
    ///
    /// Reusing `seed_record_stop` (rather than a read-only probe) is
    /// deliberate: it also RECONCILES this pool's hot-path gate cache, so a
    /// stop engaged elsewhere starts refusing this pool's writes from the next
    /// status read onward — self-healing in the fail-closed direction. A chain
    /// read error is non-fatal there (WARN, cache untouched), so a transient
    /// DB hiccup degrades to the last known state and never wedges the status
    /// surface — but it also never silently downgrades a cached STOPPED to
    /// RUNNING.
    pub(super) async fn record_stop_status_inner(
        &self,
        _ctx: &CallerContext,
    ) -> StoreResult<ai_memory_sal::record_stop::RecordStopStatus> {
        self.seed_record_stop().await;
        Ok(self.record_stop.status())
    }

    /// `_ctx` is deliberately discarded — see the trait doc on
    /// [`MemoryStore::apply_remote_deletion`] (#2488).
    /// #3075 — delegated to `postgres/federation_3075.rs`. Owner-BLIND by trait
    /// contract; the #1920 authorship + #2478 scope gates are the authorization.
    pub(super) async fn apply_remote_pending_action_inner(
        &self,
        _ctx: &CallerContext,
        pa: &ai_memory_core::models::PendingAction,
    ) -> StoreResult<()> {
        // #3175 parity — the gate is called HERE as well as inside the
        // `postgres/federation_3075.rs` implementation (or the already-gated
        // funnel it composes). `tests/qual_pg_record_stop_gate_parity_3175.rs`
        // resolves the delegation TEXTUALLY within this file, so a callee in a
        // submodule is invisible to it: without this line the parity check
        // reports the arm ungated even though the write is gated. Keep BOTH —
        // deleting the inner call would make the gate depend on this file's
        // arm, and deleting this one re-breaks the parity scan.
        // `gate_record_stop` is an idempotent read-probe, so the double call is
        // behaviour-free and fails closed either way.
        self.gate_record_stop().await?;
        self.apply_remote_pending_action_pg(pa).await
    }

    pub(super) async fn get_pending_inner(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<ai_memory_core::models::PendingAction>> {
        let row = sqlx::query(PG_PENDING_ACTION_SELECT)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("get_pending", e))?;
        let Some(r) = row else {
            return Ok(None);
        };
        pg_row_to_pending_action(&r).map(Some)
    }

    pub(super) async fn set_namespace_standard_inner(
        &self,
        ctx: &CallerContext,
        namespace: &str,
        standard_id: &str,
        parent: Option<&str>,
    ) -> StoreResult<()> {
        // Wave-2 B7' — the record-stop gate stays visible HERE (the #3175 / B7
        // structural scanners read this method); the shared body repeats it.
        self.gate_record_stop().await?;
        // #4478 — one body for the caller and the federated apply (own module).
        let gate = ns_standard_bind::BindGate::Caller(ctx);
        ns_standard_bind::set_namespace_standard_gated(self, gate, namespace, standard_id, parent)
            .await
    }

    pub(super) async fn get_namespace_standard_inner(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
    ) -> StoreResult<Option<(String, Option<String>)>> {
        // #2503 — `standard_id` is NULLABLE and a SEVERED row (its standard
        // memory reaped) holds NULL. Decoding it as a non-nullable `String`
        // made every severed row a sqlx `ColumnDecode` error out of this
        // method — a 5xx for a state the substrate now creates deliberately.
        // Decode as `Option` and collapse NULL to "no standard bound": that is
        // what a severed row means, it is what the sqlite twin reports, and it
        // keeps the #1642 observable (`get_namespace_standard` is `None` once
        // the standard memory is deleted) byte-identical on both backends.
        let row: Option<(Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT standard_id, parent_namespace FROM namespace_meta WHERE namespace = $1",
        )
        .bind(namespace)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| to_store_err("get_namespace_standard", e))?;
        Ok(row.and_then(|(standard_id, parent)| standard_id.map(|s| (s, parent))))
    }

    pub(super) async fn get_namespace_standard_state_inner(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
    ) -> StoreResult<ai_memory_sal::traits::NamespaceStandardState> {
        use ai_memory_sal::traits::NamespaceStandardState;
        let row: Option<(Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT standard_id, parent_namespace FROM namespace_meta WHERE namespace = $1",
        )
        .bind(namespace)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| to_store_err("get_namespace_standard_state", e))?;
        Ok(match row {
            None => NamespaceStandardState::Unbound,
            Some((None, parent_namespace)) => NamespaceStandardState::Severed { parent_namespace },
            Some((Some(standard_id), parent_namespace)) => NamespaceStandardState::Bound {
                standard_id,
                parent_namespace,
            },
        })
    }

    pub(super) async fn resolve_governance_policy_inner(
        &self,
        namespace: &str,
    ) -> StoreResult<Option<ai_memory_core::models::GovernancePolicy>> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| to_store_err("resolve_governance_policy acquire", e))?;
        self.resolve_governance_policy_on(&mut conn, namespace)
            .await
    }

    /// Transaction-bound twin of [`Self::resolve_governance_policy_inner`]
    /// (`DATA-P0-3` / `#10830`): performs the namespace-chain walk,
    /// `namespace_meta` lookup, and standard-memory read exclusively on
    /// `&mut *conn` so callers holding a write transaction never acquire a
    /// second pooled connection.
    pub(super) async fn resolve_governance_policy_on(
        &self,
        conn: &mut sqlx::PgConnection,
        namespace: &str,
    ) -> StoreResult<Option<ai_memory_core::models::GovernancePolicy>> {
        // Walk leaf → root and return the most-specific policy.
        //
        // #2503 — a level whose `namespace_meta` row EXISTS but whose standard
        // is unresolvable (severed, or a legacy dangling pointer) is remembered
        // and the walk CONTINUES; the resolved policy is then returned with the
        // severed floor applied. Mirrors the sqlite
        // `storage::resolve_governance_policy` semantics exactly — see its doc
        // comment for why the floor composes over the walk instead of
        // short-circuiting it.
        //
        // #2542 — GOVERNANCE view: entitled-parents only, so a cross-tenant
        // `parent_namespace` graft cannot layer its policy onto this namespace.
        let chain = governance_chain_4477::build_chain_on(&mut *conn, namespace, true).await?;
        let mut severed = false;
        for ns in chain.into_iter().rev() {
            // Look up the standard memory.
            let row: Option<(Option<String>,)> = sqlx::query_as(SQL_SELECT_STANDARD_ID_BY_NS)
                .bind(&ns)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| to_store_err("resolve_governance_policy lookup", e))?;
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
            // Read the standard's metadata.
            //
            // #955 SECURITY-medium (Track A QC sweep, 2026-05-20) —
            // use `for_admin` instead of `for_agent("governance")`.
            use ai_memory_security::identity::sentinels::GOVERNANCE_INTERNAL;
            let ctx = CallerContext::for_admin(GOVERNANCE_INTERNAL);
            let mem = match self.get_inner_on(&mut *conn, &ctx, &standard_id).await {
                Ok(m) => m,
                // #2503 — the row names a memory that is not there: a dangling
                // pointer, same meaning as an explicit severance.
                Err(StoreError::NotFound { .. }) => {
                    severed = true;
                    continue;
                }
                Err(e) => return Err(e),
            };
            let (policy, corrupt) =
                governance_corrupt_4285::parse_level(&ns, &standard_id, &mem.metadata);
            severed |= corrupt;
            if let Some(p) = policy {
                return Ok(Some(if severed {
                    p.with_severed_standard_floor()
                } else {
                    p
                }));
            }
        }
        if severed {
            return Ok(Some(
                ai_memory_core::models::GovernancePolicy::default().with_severed_standard_floor(),
            ));
        }
        Ok(None)
    }

    /// #4357 — postgres twin of `storage::resolve_require_approval_above_depth`.
    /// Same governance chain (entitled parents only, #2542), same leaf-first
    /// walk, and the per-level decision is the SHARED pure function
    /// `storage::approval_depth_level_decision`, so the two backends cannot
    /// drift. A level whose standard is unresolvable is skipped (the sqlite
    /// walk's `continue`); a genuine DATABASE error is propagated so the
    /// reflect refuses instead of skipping a configured approval gate (fail
    /// closed — the sqlite helper has no error channel).
    pub(super) async fn resolve_require_approval_above_depth_inner(
        &self,
        namespace: &str,
    ) -> StoreResult<Option<u32>> {
        use ai_memory_sal::sal_types::{ApprovalDepthLevelState, ApprovalDepthWalk};
        let chain = pg_namespace_chain(&self.pool, namespace, true).await?;
        let mut walk = ApprovalDepthWalk::default();
        for ns in chain.into_iter().rev() {
            let row: Option<(Option<String>,)> = sqlx::query_as(SQL_SELECT_STANDARD_ID_BY_NS)
                .bind(&ns)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| to_store_err("resolve_require_approval_above_depth lookup", e))?;
            // An unresolvable standard is `Missing`; a corrupt one is Severed.
            let state = match row {
                Some((Some(standard_id),)) => {
                    // Substrate-internal policy read: admin context, exactly as
                    // `resolve_governance_policy` (#955) — a private standard
                    // must still gate.
                    let ctx = CallerContext::for_admin(
                        ai_memory_security::identity::sentinels::GOVERNANCE_INTERNAL,
                    );
                    match self.get(&ctx, &standard_id).await {
                        Ok(m) => {
                            governance_corrupt_4285::level_state(&ns, &standard_id, &m.metadata)
                        }
                        Err(StoreError::NotFound { .. }) => ApprovalDepthLevelState::Missing,
                        Err(e) => return Err(e),
                    }
                }
                _ => ApprovalDepthLevelState::Missing,
            };
            if let Some(n) = walk.step(state) {
                return Ok(Some(n));
            }
            if walk.is_done() {
                break;
            }
        }
        Ok(walk.finish())
    }

    /// v1.0.0 #3448 — approver-gated REJECT (veto), the postgres twin of
    /// `db::reject_with_approver_type` (#3388) and the companion of
    /// [`Self::governance_approve_with_consensus`] above.
    ///
    /// Pre-#3448 every caller-originated reject surface reached the raw
    /// `pending_decide(.., false, ..)` transition, which asks nothing about
    /// WHO is deciding — so on postgres (multi-tenant, per-request
    /// `X-Agent-Id`) any principal, including the requester whom approve
    /// refuses, could veto any other tenant's queued action. This method runs
    /// the SAME shared eligibility predicate approve runs
    /// ([`Self::approver_refusal_reason`]) BEFORE any state change.
    ///
    /// Existence is resolved before eligibility, matching approve, and an
    /// already-decided row collapses into `NotFound` so the handler renders
    /// its existing "not found or already decided" 404 envelope byte-identically.
    pub(super) async fn reject_with_approver_type_inner(
        &self,
        ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<ai_memory_sal::RejectOutcome> {
        // Wave-2 B7' — sqlite twin `reject_with_approver_type` gates (ERRORS-09).
        self.gate_record_stop().await?;
        let Some(pa) = self.get_pending(ctx, pending_id).await? else {
            return Ok(ai_memory_sal::RejectOutcome::NotFound);
        };
        if pa.status != "pending" {
            return Ok(ai_memory_sal::RejectOutcome::NotFound);
        }
        let approver = self
            .resolve_governance_policy(&pa.namespace)
            .await?
            .map_or(ai_memory_core::models::ApproverType::Human, |p| {
                p.core.approver
            });
        if let Some(reason) = self
            .approver_refusal_reason(&approver, &pa.requested_by, approver_agent_id)
            .await?
        {
            return Ok(ai_memory_sal::RejectOutcome::Refused(reason));
        }
        if self
            .pending_decide(ctx, pending_id, false, approver_agent_id)
            .await?
        {
            Ok(ai_memory_sal::RejectOutcome::Rejected)
        } else {
            // Lost a race with a concurrent decision — no longer `pending`.
            Ok(ai_memory_sal::RejectOutcome::NotFound)
        }
    }

    pub(super) async fn governance_approve_with_consensus_inner(
        &self,
        ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<ai_memory_sal::ApproveOutcome> {
        // Wave-2 B7' — sqlite twin `approve_with_approver_type` gates (ERRORS-09).
        self.gate_record_stop().await?;
        // Load the pending row + assert state. Missing pending_id surfaces
        // as StoreError::NotFound so the HTTP layer maps it to 404 (the
        // contract the sqlite path provides via db::approve_with_approver_type's
        // ApproveOutcome::NotFound variant). Returning Rejected here would
        // collapse "missing row" into the "policy refused" 403 bucket, which
        // hides a real distinction from operators.
        let pa = self
            .get_pending(ctx, pending_id)
            .await?
            .ok_or_else(|| StoreError::NotFound {
                id: pending_id.to_string(),
            })?;
        if pa.status != "pending" {
            return Ok(ai_memory_sal::ApproveOutcome::Rejected(
                ai_memory_core::errors::msg::pending_already_decided(&pa.status),
            ));
        }

        // Resolve namespace policy → approver type.
        let approver = self
            .resolve_governance_policy(&pa.namespace)
            .await?
            .map_or(ai_memory_core::models::ApproverType::Human, |p| {
                p.core.approver
            });

        // v1.0.0 #3448 — the eligibility half is now ONE shared predicate
        // (`crate::approvals::approver_eligibility_step`, via
        // `Self::approver_refusal_reason`) that the SQLite substrate and the
        // reject twin below both call, so no backend and no decision can drift
        // from the others. Same arms, same order, same messages as the per-arm
        // blocks this replaced. Quorum bookkeeping stays in the arm below,
        // because quorum is not eligibility.
        if let Some(reason) = self
            .approver_refusal_reason(&approver, &pa.requested_by, approver_agent_id)
            .await?
        {
            return Ok(ai_memory_sal::ApproveOutcome::Rejected(reason));
        }

        // #8577 — a tenant context is gated on the row owner BEFORE the vote
        // is written (a bypass context, federation, keeps its bypass).
        if !ctx.bypass_visibility {
            self.pg_assert_execute_owner(&pa).await?;
        }

        match approver {
            ai_memory_core::models::ApproverType::Human => {
                // #1793 (5-agent vote 4d3ea1c5) — UNCONDITIONALLY harden the
                // Human arm (the DEFAULT) on the postgres approval surface: the
                // requester may not self-approve their own Human-gated action,
                // and the approver must be a REGISTERED agent (mirroring the
                // Consensus arm #216). Unlike the sqlite #1787 fix this is NOT
                // opt-in-keyed: the postgres SAL is reachable only via the
                // inherently multi-tenant HTTP daemon (MCP stdio is sqlite-only),
                // where the process-wide AI_MEMORY_AGENT_ID the sqlite opt-in
                // keys on is unset (so an opt-in gate would never fire) and the
                // per-request X-Agent-Id approver is a distinct authenticated
                // identity — there is no single-operator self-lock to avoid.
                // #3448 — self-approval + registered-approver refusals moved to
                // the shared `approver_refusal_reason` above (unchanged rules).
                let ok = self
                    .pending_decide(ctx, pending_id, true, approver_agent_id)
                    .await?;
                if ok {
                    Ok(ai_memory_sal::ApproveOutcome::Approved)
                } else {
                    Ok(ai_memory_sal::ApproveOutcome::Rejected(
                        ai_memory_core::errors::msg::DECISION_WRITE_FAILED.to_string(),
                    ))
                }
            }
            ai_memory_core::models::ApproverType::Agent(_required) => {
                // #3448 — named-approver equality moved to the shared
                // `approver_refusal_reason` above (unchanged rule).
                // #2538 (CWE-863) — pre-fix this arm was a BARE STRING COMPARE
                // on BOTH backends: no self-approval refusal, no
                // registered-agent check, while the Human arm above carries
                // both and the Consensus arm below carries the registered
                // check. `approver_agent_id` arrives from the per-request
                // `X-Agent-Id`, a CLAIMED (not attested) principal, so a
                // requester who is also the namespace's designated approver
                // could self-approve their own governance-gated action.
                //
                // UNCONDITIONAL here, exactly like the #1793 Human arm above:
                // the postgres SAL is reachable only via the inherently
                // multi-tenant HTTP daemon, so there is no single-operator
                // self-lock to avoid and the sqlite `ApproveSurface`
                // opt-in has no analogue.
                //
                // TRAP NOTE: `approve_with_approver_type` is overridden by
                // SqliteStore ONLY — postgres reaches this arm through the
                // trait default in `src/store/mod.rs` which delegates to THIS
                // method, so a fix landed in the sqlite override alone would
                // never execute here. Both paths are pinned by
                // `tests/authz_named_approver_2538_pg.rs`.
                // #3448 — self-approval + registered-approver refusals moved to
                // the shared `approver_refusal_reason` above (unchanged rules).
                let ok = self
                    .pending_decide(ctx, pending_id, true, approver_agent_id)
                    .await?;
                if ok {
                    Ok(ai_memory_sal::ApproveOutcome::Approved)
                } else {
                    Ok(ai_memory_sal::ApproveOutcome::Rejected(
                        ai_memory_core::errors::msg::DECISION_WRITE_FAILED.to_string(),
                    ))
                }
            }
            ai_memory_core::models::ApproverType::Consensus(quorum) => {
                // #3448 — the registered-voter refusal moved to the shared
                // `approver_refusal_reason` above (unchanged rule).
                let canonical_id = approver_agent_id.to_ascii_lowercase();
                let mut approvals = pa.approvals.clone();
                if approvals
                    .iter()
                    .any(|a| a.agent_id.eq_ignore_ascii_case(&canonical_id))
                {
                    return Ok(ai_memory_sal::ApproveOutcome::Pending {
                        votes: approvals.len(),
                        quorum,
                    });
                }
                approvals.push(ai_memory_core::models::Approval {
                    agent_id: canonical_id.clone(),
                    approved_at: chrono::Utc::now().to_rfc3339(),
                });
                let approvals_json =
                    serde_json::to_value(&approvals).map_err(|e| StoreError::IntegrityFailed {
                        detail: format!("serialize approvals: {e}"),
                    })?;
                let (sig, sig_ver) = ai_memory_sal::sal_signing::sign_decision(
                    pending_id, "pending", None, None, &approvals,
                );
                if let Some(rt) = self.row_attest_runtime() {
                    let mut tx = self
                        .pool
                        .begin()
                        .await
                        .map_err(|e| to_store_err("update consensus approvals begin", e))?;
                    Self::mark_tx_row_attest_armed(&mut tx).await?;
                    let old_pa = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                        &mut tx,
                        row_attest_pg_helpers::TABLE_PENDING_ACTIONS,
                        &[pending_id],
                    )
                    .await?;
                    let n = sqlx::query(
                        "UPDATE pending_actions SET approvals = $1, decision_sig = $2, decision_sig_version = $3 \
                         WHERE id = $4 AND status = 'pending'",
                    )
                    .bind(&approvals_json)
                    .bind(&sig)
                    .bind(sig_ver)
                    .bind(pending_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("update consensus approvals", e))?
                    .rows_affected();
                    if n > 0 {
                        row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                            &rt,
                            &mut tx,
                            row_attest_pg_helpers::TABLE_PENDING_ACTIONS,
                            old_pa,
                            &[pending_id],
                        )
                        .await?;
                    }
                    tx.commit()
                        .await
                        .map_err(|e| to_store_err("update consensus approvals commit", e))?;
                } else {
                    sqlx::query(
                        "UPDATE pending_actions SET approvals = $1, decision_sig = $2, decision_sig_version = $3 \
                         WHERE id = $4 AND status = 'pending'",
                    )
                    .bind(&approvals_json)
                    .bind(&sig)
                    .bind(sig_ver)
                    .bind(pending_id)
                    .execute(&self.pool)
                    .await
                    .map_err(|e| to_store_err("update consensus approvals", e))?;
                }
                let votes = approvals.len();
                if u32::try_from(votes).unwrap_or(u32::MAX) >= quorum {
                    let ok = self
                        .pending_decide(ctx, pending_id, true, &canonical_id)
                        .await?;
                    if ok {
                        return Ok(ai_memory_sal::ApproveOutcome::Approved);
                    }
                    return Ok(ai_memory_sal::ApproveOutcome::Rejected(
                        "decision write failed at consensus threshold".to_string(),
                    ));
                }
                Ok(ai_memory_sal::ApproveOutcome::Pending { votes, quorum })
            }
        }
    }

    pub(super) async fn approve_execute_pending_action_inner(
        &self,
        ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<ai_memory_sal::sal_types::FederatedApproveOutcome> {
        // #4025 — see `postgres/pending_approve_execute_4025.rs`. Gated here
        // too (the #3175 parity scanner reads this arm): record-stop refuses
        // before any read or lock.
        self.gate_record_stop().await?;
        self.pg_approve_execute_pending_action(ctx, pending_id, approver_agent_id)
            .await
    }

    pub(super) async fn list_pending_actions_inner(
        &self,
        status: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_core::models::PendingAction>> {
        let limit_i64: i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = sqlx::query(
            "SELECT id, action_type, memory_id, namespace, payload, requested_by,
                    requested_at, status, decided_by, decided_at, approvals,
                    decision_sig, decision_sig_version
             FROM pending_actions
             WHERE ($1::TEXT IS NULL OR status = $1)
             ORDER BY requested_at DESC
             LIMIT $2",
        )
        .bind(status)
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err(SITE_LIST_PENDING_ACTIONS, e))?;

        rows.iter().map(pg_row_to_pending_action).collect()
    }
}
