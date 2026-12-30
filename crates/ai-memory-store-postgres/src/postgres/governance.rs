// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// v1.0.0 #3448 — resolve approver eligibility for one pending action.
    ///
    /// The RULES are [`crate::approvals::approver_eligibility_step`], the ONE
    /// backend-agnostic statement shared with the SQLite substrate
    /// (`storage::evaluate_approver_eligibility`). This method supplies only
    /// the postgres-side I/O the rules need: the (lazy) agent-registry lookup.
    ///
    /// `enforce_identity_gate` is `true` UNCONDITIONALLY here, per #1793 /
    /// #2538: the postgres SAL is reachable only through the inherently
    /// multi-tenant HTTP daemon, where the approver is a per-request
    /// `X-Agent-Id` principal, the sqlite `AI_MEMORY_AGENT_ID` opt-in is unset
    /// (so an opt-in gate would never fire), and there is no single-operator
    /// self-lock to avoid.
    ///
    /// Returns `Ok(None)` when the caller is eligible, `Ok(Some(reason))` when
    /// it is refused. Takes the ALREADY-RESOLVED `approver` so the caller can
    /// reuse it for its own arm dispatch, mirroring the sqlite twin's shape.
    ///
    /// # Errors
    ///
    /// Propagates a backend failure from the registry lookup, so an unreadable
    /// registry fails CLOSED at every call site.
    pub(super) async fn approver_refusal_reason(
        &self,
        approver: &ai_memory_core::models::ApproverType,
        requested_by: &str,
        approver_agent_id: &str,
    ) -> StoreResult<Option<String>> {
        use ai_memory_security::approvals::ApproverEligibilityStep as Step;
        match ai_memory_security::approvals::approver_eligibility_step(
            approver,
            requested_by,
            approver_agent_id,
            true,
        ) {
            Step::Eligible => Ok(None),
            Step::Refused(reason) => Ok(Some(reason)),
            Step::RequiresRegisteredAgent { refusal } => {
                if ai_memory_sal::MemoryStoreGovernance::is_registered_agent(
                    self,
                    approver_agent_id,
                )
                .await?
                {
                    Ok(None)
                } else {
                    Ok(Some(refusal))
                }
            }
        }
    }

    /// #8577 — the row-owner rule of an approved `delete` / tier-bump
    /// `promote` as a precondition of the approval vote: the same
    /// `FOR UPDATE` owner probe the `delete` / `update` funnels run in the
    /// execute arms, evaluated for the REQUESTER before the vote is written.
    /// A refusal writes the `pending_action.refused_owner_gate` audit row and
    /// leaves the pending row `pending`; a missing target is left to the
    /// execute step. Parity doc `federation_signing_check.rs:86-112`.
    pub(super) async fn pg_assert_execute_owner(
        &self,
        pa: &ai_memory_core::models::PendingAction,
    ) -> StoreResult<()> {
        let Some((arm, mid)) = ai_memory_sal::sal_workflows::execute_arm_target(pa) else {
            return Ok(());
        };
        let (action, unstamped_reason, allow_inbox) = match arm {
            ai_memory_sal::sal_types::ExecuteArm::Delete => (
                "delete",
                REASON_UNSTAMPED_TENANT_DELETE,
                ai_memory_core::visibility::inbox_delete_retains(&pa.namespace),
            ),
            ai_memory_sal::sal_types::ExecuteArm::TierBump => {
                ("update", REASON_UNSTAMPED_TENANT_WRITE, false)
            }
        };
        let requester = CallerContext::for_agent(&pa.requested_by);
        match Self::assert_caller_owns_for_mutation_on(
            &self.pool,
            &requester,
            mid,
            action,
            unstamped_reason,
            allow_inbox,
        )
        .await
        {
            Err(StoreError::NotFound { .. }) | Ok(()) => Ok(()),
            Err(refusal) => {
                if let Err(e) = self
                    .pg_emit_pending_action_event(
                        pa,
                        ai_memory_core::models::vocab::EVENT_REFUSED_OWNER_GATE,
                        None,
                    )
                    .await
                {
                    tracing::warn!("pending_action owner-gate refusal audit row not written: {e}");
                }
                Err(refusal)
            }
        }
    }

    /// v1.0.0 #3180 / #3175 — append ONE `pending_action.<state>` audit row
    /// in its own transaction.
    ///
    /// Used by the governance paths that have no surrounding transaction of
    /// their own (`execute_pending_action`, which applies its effect through
    /// the SAL surfaces). The postgres chain append is transactional by
    /// necessity — it reads `MAX(sequence)` and the head hash and inserts
    /// atomically — so "no surrounding tx" means "its own tx", not "no tx".
    /// `pending_decide` deliberately does NOT use this helper: its audit row
    /// must share the decision's transaction.
    ///
    /// # Errors
    ///
    /// Propagates the begin / append / commit error. Callers decide the
    /// disposition (the post-execute `approved` emit warns; the S5-H4 refusal
    /// emit warns and still refuses).
    pub(super) async fn pg_emit_pending_action_event(
        &self,
        pa: &ai_memory_core::models::PendingAction,
        event_type: &str,
        decided_by_override: Option<&str>,
    ) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("pending_action audit begin tx", e))?;
        let anchor = crate::postgres_parity::emit_pending_action_event_in_tx(
            &mut tx,
            pa,
            event_type,
            decided_by_override,
        )
        .await?;
        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("pending_action audit commit", e))
    }

    /// v1.0.0 #3259 — pool twin of the in-tx namespace-owner walk in
    /// [`Self::enforce_governance_action`] (and of the sqlite
    /// `storage::namespace_owner`): walk the GOVERNANCE chain leaf→root and
    /// return the `metadata.agent_id` of the first namespace-standard memory
    /// found. Used by the destination gate below to resolve the `Owner`/
    /// `Approve` authority for a `Store` into the destination namespace.
    pub(super) async fn pg_resolve_namespace_owner(
        &self,
        namespace: &str,
    ) -> StoreResult<Option<String>> {
        let chain = pg_namespace_chain(&self.pool, namespace, true).await?;
        for ns in chain.iter().rev() {
            let row: Option<(Option<String>,)> = sqlx::query_as(
                "SELECT m.metadata->>'agent_id' AS agent_id \
                 FROM namespace_meta nm JOIN memories m ON m.id = nm.standard_id \
                 WHERE nm.namespace = $1",
            )
            .bind(ns)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("pg_resolve_namespace_owner chain lookup", e))?;
            if let Some((Some(o),)) = row {
                return Ok(Some(o));
            }
        }
        Ok(None)
    }

    /// v1.0.0 #3259 — postgres twin of
    /// `storage::refuse_unapproved_destination_store`. DECIDE-ONLY (it NEVER
    /// queues a pending row — an `enforce_governance_action` call would insert
    /// one on `Pending`): re-evaluate the STORE-class write gate into the
    /// destination namespace at execute time and REFUSE on `Deny` OR
    /// still-`Pending`, so an approved SOURCE `promote` cannot clone into a
    /// namespace whose write policy would not admit the requester.
    ///
    /// Fail-closed and byte-for-byte with the sqlite helper: the `Off`→allow
    /// and `Advisory`→allow short-circuits, the level evaluation (mirroring
    /// `storage::evaluate_level` for `Store`), the ungoverned-destination
    /// decision (`storage::ungoverned_namespace_decision` twin), and the
    /// `pending_action.refused_destination_{deny,pending}` audit events all
    /// match. An audit-append failure is logged but does NOT convert the
    /// refusal into an allow.
    pub(super) async fn pg_refuse_unapproved_destination_store(
        &self,
        pa: &ai_memory_core::models::PendingAction,
        to_ns: &str,
    ) -> StoreResult<()> {
        use ai_memory_core::models::{GovernanceDecision, GovernanceLevel, GovernedAction};
        use ai_memory_security::config::{PermissionsMode, active_permissions_mode};
        use ai_memory_security::governance::GovernanceRefusal;
        let mode = active_permissions_mode();
        if mode == PermissionsMode::Off {
            return Ok(());
        }
        let requester = pa.requested_by.as_str();
        let decision = match self.resolve_governance_policy(to_ns).await? {
            Some(policy) => match &policy.core.write {
                GovernanceLevel::Any => GovernanceDecision::Allow,
                GovernanceLevel::Registered => {
                    if self.is_registered_agent(requester).await? {
                        GovernanceDecision::Allow
                    } else {
                        GovernanceDecision::Deny(
                            GovernanceRefusal::new(
                                GovernedAction::Store,
                                GovernanceLevel::Registered,
                                requester,
                                format!("caller '{requester}' is not a registered agent"),
                            )
                            .with_namespace(to_ns),
                        )
                    }
                }
                // #3259 — a `Store` resolves the OWNER authority from the
                // namespace-standard owner (never a memory owner), matching
                // `storage::evaluate_level`'s action-keyed selection.
                GovernanceLevel::Owner => match self.pg_resolve_namespace_owner(to_ns).await? {
                    Some(o) if o == requester => GovernanceDecision::Allow,
                    Some(o) => GovernanceDecision::Deny(
                        GovernanceRefusal::new(
                            GovernedAction::Store,
                            GovernanceLevel::Owner,
                            requester,
                            format!("caller '{requester}' is not the owner ('{o}')"),
                        )
                        .with_namespace(to_ns)
                        .with_owner(o.as_str()),
                    ),
                    None => GovernanceDecision::Deny(
                        GovernanceRefusal::new(
                            GovernedAction::Store,
                            GovernanceLevel::Owner,
                            requester,
                            "owner-level action has no resolvable owner",
                        )
                        .with_namespace(to_ns),
                    ),
                },
                GovernanceLevel::Approve => {
                    let ns_owner = self.pg_resolve_namespace_owner(to_ns).await?;
                    if matches!(ns_owner.as_deref(), Some(o) if o == requester) {
                        GovernanceDecision::Allow
                    } else {
                        GovernanceDecision::Pending(String::new())
                    }
                }
            },
            // Ungoverned destination — sqlite `ungoverned_namespace_decision`
            // twin: allow under Advisory or the default (opt-in strict) posture,
            // else fail-closed refuse.
            None => {
                if mode == PermissionsMode::Advisory
                    || !ai_memory_security::governance::require_governed_namespace()
                {
                    GovernanceDecision::Allow
                } else {
                    GovernanceDecision::Deny(
                        ai_memory_security::governance::ungoverned_namespace_refusal(
                            GovernedAction::Store,
                            requester,
                            to_ns,
                        ),
                    )
                }
            }
        };
        if mode == PermissionsMode::Advisory {
            return Ok(());
        }
        match decision {
            GovernanceDecision::Allow => Ok(()),
            GovernanceDecision::Deny(refusal) => {
                if let Err(audit_err) = self
                    .pg_emit_pending_action_event(
                        pa,
                        "pending_action.refused_destination_deny",
                        None,
                    )
                    .await
                {
                    tracing::warn!(
                        target: ai_memory_security::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                        pending_id = %pa.id,
                        "failed to append pending_action.refused_destination_deny audit row: {audit_err}"
                    );
                }
                Err(StoreError::InvalidInput {
                    detail: format!("destination write into {to_ns} denied: {}", refusal.reason),
                })
            }
            GovernanceDecision::Pending(_) => {
                if let Err(audit_err) = self
                    .pg_emit_pending_action_event(
                        pa,
                        "pending_action.refused_destination_pending",
                        None,
                    )
                    .await
                {
                    tracing::warn!(
                        target: ai_memory_security::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                        pending_id = %pa.id,
                        "failed to append pending_action.refused_destination_pending audit row: {audit_err}"
                    );
                }
                Err(StoreError::InvalidInput {
                    detail: format!(
                        "destination write into {to_ns} requires approval that was not granted"
                    ),
                })
            }
        }
    }

    /// v1.0.0 #3259 — postgres twin of `storage::promote_to_namespace`. Clones
    /// `source_id` into `to_namespace` (already validated as a proper ancestor
    /// by the SHARED [`crate::storage::validate_promotion_target`]), attributing
    /// the clone to `promoted_by` while preserving the origin under
    /// `promoted_from*`, then records the clone→source `derived_from` edge. The
    /// clone's 30+-field shape comes from the SHARED
    /// [`crate::storage::build_promotion_clone`] so it cannot drift from the
    /// sqlite primitive. The clone is persisted through the store funnel's
    /// shared preamble and body ([`pg_store_prepare`] / [`pg_store_in_tx`];
    /// fresh embedding re-derived from the durable TEXT — the North-Star
    /// "derived artifacts are regenerable" rule).
    ///
    /// #8890 / #7093 — the clone row, its `derived_from` edge, and the #7095
    /// link audit row commit in ONE transaction: a refused or failed link
    /// rolls the clone back, so a same-title target the clone would have
    /// merged into stays unchanged.
    pub(super) async fn pg_promote_to_namespace(
        &self,
        ctx: &CallerContext,
        source_id: &str,
        to_namespace: &str,
        promoted_by: Option<&str>,
    ) -> StoreResult<String> {
        // `get` returns `StoreError::NotFound` when the source is gone — the
        // twin of the sqlite `MemoryNotFound` bail.
        let source = self.get(ctx, source_id).await?;
        ai_memory_sal::sal_workflows::validate_promotion_target(&source, to_namespace).map_err(
            |e| StoreError::InvalidInput {
                detail: e.to_string(),
            },
        )?;
        self.gate_record_stop().await?;
        // #9299 — global canonical lock order (CONCURRENCY-04) + bounded
        // transient 40P01/40001 retry funnel (`tx_retry::TxRetry`).
        // Pre-fix, `pg_store_in_tx` took `FOR UPDATE` on any existing
        // destination `(title, namespace)` row BEFORE `link_internal_in_tx`
        // locked the source row, violating the ascending bytewise `id` lock
        // order of `lock_order_4209` and deadlocking (40P01) against any
        // canonical ascending-order writer or opposite-order promote.
        let mut retry = tx_retry::TxRetry::new("promote tx");
        let (clone, clone_id) = loop {
            let raw_clone = ai_memory_sal::sal_workflows::build_promotion_clone(
                &source,
                to_namespace,
                promoted_by,
            );
            let (prepared_clone, binds) = pg_store_prepare(ctx, &raw_clone)?;
            let attempt: StoreResult<String> = async {
                let mut tx = self
                    .pool
                    .begin()
                    .await
                    .map_err(|e| to_store_err("begin promote tx", e))?;
                // Probe any existing live occupant of `(clone.title, clone.namespace)`
                // without locking, then lock both `source_id` (`FOR KEY SHARE`) and
                // any existing destination row (`FOR UPDATE`) in ONE canonical
                // ascending bytewise `id` order before any mutation.
                let existing_dest_id: Option<String> = sqlx::query_scalar(&format!(
                    "SELECT id FROM memories WHERE title = $1 AND namespace = $2 AND {} LIMIT 1",
                    ai_memory_core::models::TITLE_SLOT_INDEX_PREDICATE
                ))
                .bind(&prepared_clone.title)
                .bind(&prepared_clone.namespace)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| to_store_err("promote probe destination slot", e))?;
                let lock_targets =
                    lock_order_4209::promote_lock_targets(source_id, existing_dest_id.as_deref());
                lock_order_4209::lock_memories_in_id_order(&mut tx, &lock_targets)
                    .await
                    .map_err(|e| to_store_err("lock promote rows in id order", e))?;
                let clone_id = self
                    .pg_store_in_tx(
                        &mut tx,
                        ctx,
                        &prepared_clone,
                        binds,
                        PgVersionVectorMode::LocalDerived,
                    )
                    .await?;
                // Clone → source: derived_from. Distinct ids (fresh uuid or
                // distinct ancestor row), so the link layer's self-link
                // short-circuit can never fire.
                let (_attest, _outcome, audit_anchor) = self
                    .link_internal_in_tx(
                        &mut tx,
                        ctx,
                        &MemoryLink {
                            source_id: clone_id.clone(),
                            target_id: source_id.to_string(),
                            relation: ai_memory_core::models::MemoryLinkRelation::DerivedFrom,
                            created_at: Utc::now().to_rfc3339(),
                            signature: None,
                            observed_by: None,
                            valid_from: None,
                            valid_until: None,
                            attest_level: None,
                            source_cid: None,
                            target_cid: None,
                        },
                        PgLinkWrite::Sign(None),
                    )
                    .await?;
                pg_commit_and_emit(tx, audit_anchor)
                    .await
                    .map_err(|e| to_store_err("commit promote tx", e))?;
                Ok(clone_id)
            }
            .await;
            match attempt {
                Ok(clone_id) => break (prepared_clone.into_owned(), clone_id),
                Err(e) => retry.consider(e).await?,
            }
        };
        // #3323 — meter the committed clone exactly as the store funnel does.
        ai_memory_security::cost::postgres::record_write_pg(&self.pool, &clone, &clone_id).await;
        Ok(clone_id)
    }
    /// #4025 — the side-effecting half of
    /// [`MemoryStore::execute_pending_action`], split out so the federated
    /// approve funnel can run the effect BEFORE it commits the approval
    /// (`pending_approve_execute_4025`). `pa` is the row to execute as-if
    /// approved; the caller owns the status contract.
    pub(super) async fn pg_execute_pending_effect(
        &self,
        ctx: &CallerContext,
        pa: &ai_memory_core::models::PendingAction,
    ) -> StoreResult<Option<String>> {
        // v1.0.0 #3175 (v0.7.0 S5-H4) [security, BLOCKING] — refuse
        // approver-on-behalf LAUNDERING before the side-effecting write.
        //
        // The S5 audit closed this on sqlite: a caller queues a pending action
        // with `requested_by = "alice"` but embeds a payload whose
        // `metadata.agent_id = "bob"`, and on execute the new memory lands
        // attributed to bob — the approver, not the requester, attributes the
        // write. `db::execute_pending_action` has run
        // `verify_payload_agent_id` before every arm since S5-H4; the postgres
        // twin never did, so the whole gate was absent on the multi-tenant
        // HTTP daemon — the ONE surface with a real adversary. Calling the
        // storage-layer function directly (rather than re-implementing the
        // payload probe) means the two backends cannot drift again.
        //
        // On refusal we FIRST append the
        // `pending_action.refused_agent_id_mismatch` audit row so the attempt
        // is captured by the signed chain even though the execute bails, then
        // return 403. An audit-append failure does NOT convert the refusal
        // into an allow — it is logged and the refusal still stands
        // (fail closed).
        if let Err(e) = ai_memory_sal::sal_workflows::verify_payload_agent_id(pa) {
            if let Err(audit_err) = self
                .pg_emit_pending_action_event(pa, "pending_action.refused_agent_id_mismatch", None)
                .await
            {
                tracing::warn!(
                    target: ai_memory_security::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                    pending_id = %pa.id,
                    "failed to append pending_action.refused_agent_id_mismatch audit row: {audit_err}"
                );
            }
            return Err(StoreError::PermissionDenied {
                action: ai_memory_sal::EXECUTE_PENDING_ACTION.to_string(),
                target: pa.id.clone(),
                reason: e.to_string(),
            });
        }
        let memory_id: Option<String> = match pa.action_type.as_str() {
            "store" => {
                // v1.0.0 #3755 — the #3202 VERTICAL-promote payload. When the
                // DESTINATION namespace of a cross-namespace promote requires
                // approval, the destination STORE gate queues `action_type =
                // "store"` carrying `{mode: "vertical", id, to_namespace}` —
                // a clone REQUEST, not a `Memory`. The sqlite executor
                // dispatches that shape onto `promote_to_namespace`
                // (`db::execute_pending_action`, the #3202 arm); pre-#3755 this
                // arm ran `from_value::<Memory>` over it, which cannot parse,
                // so an APPROVED vertical store surfaced as
                // `IntegrityFailed("invalid store payload …")` — on the
                // federated lane counted `skipped` behind an HTTP 200 (the
                // receiver approved and landed nothing). ONE predicate, the
                // sqlite arm's: source = `memory_id` or the payload `id`,
                // destination = `to_namespace`. No destination re-gate here —
                // this pending row IS the destination-store approval; the
                // re-gate belongs to the `promote` arm below (#3259).
                let is_vertical_promote = pa
                    .payload
                    .get(ai_memory_core::models::field_names::MODE)
                    .and_then(|v| v.as_str())
                    == Some(ai_memory_core::models::field_names::MODE_VERTICAL);
                if is_vertical_promote {
                    let mid = pa.memory_id.clone().or_else(|| {
                        pa.payload
                            .get(PENDING_PAYLOAD_ID_KEY)
                            .and_then(|v| v.as_str())
                            .map(str::to_string)
                    });
                    let to_ns = pa
                        .payload
                        .get(ai_memory_core::models::field_names::TO_NAMESPACE)
                        .and_then(|v| v.as_str());
                    match (mid, to_ns) {
                        (Some(mid), Some(to_ns)) => {
                            self.pg_recheck_pending_replay_admission(
                                pa,
                                ai_memory_core::models::GovernedAction::Store,
                                to_ns,
                                None,
                                None,
                            )
                            .await?;
                            Some(
                                self.pg_promote_to_namespace(
                                    ctx,
                                    &mid,
                                    to_ns,
                                    Some(pa.requested_by.as_str()),
                                )
                                .await?,
                            )
                        }
                        _ => {
                            return Err(StoreError::InvalidInput {
                                detail: ai_memory_core::models::vocab::MSG_VERTICAL_STORE_PAYLOAD_INCOMPLETE
                                    .to_string(),
                            });
                        }
                    }
                } else {
                    let mut mem: Memory = match serde_json::from_value(pa.payload.clone()) {
                        Ok(m) => m,
                        Err(e) => {
                            return Err(StoreError::IntegrityFailed {
                                detail: format!("invalid store payload: {e}"),
                            });
                        }
                    };
                    // #4419 — re-check requester's CURRENT write admission for
                    // the target namespace before any mutation (decide-only).
                    let target_ns = if mem.namespace.is_empty() {
                        pa.namespace.as_str()
                    } else {
                        mem.namespace.as_str()
                    };
                    self.pg_recheck_pending_replay_admission(
                        pa,
                        ai_memory_core::models::GovernedAction::Store,
                        target_ns,
                        None,
                        Some(&pa.payload),
                    )
                    .await?;
                    // #9953 F2 / #10408 — enforce object metadata + agent_id
                    // parity, scrub stray attestation keys on unsigned rows,
                    // preserve the signed `created_at` verbatim for attested
                    // payloads, and enforce `gate_unsigned_surface_attestation`
                    // on unsigned rows (SQLite parity).
                    let has_signed_attestation =
                        ai_memory_sal::sal_workflows::prepare_pending_store_memory(
                            &mut mem,
                            &pa.requested_by,
                        )
                        .map_err(|e| StoreError::IntegrityFailed {
                            detail: e.to_string(),
                        })?;
                    let actual_id = if has_signed_attestation {
                        self.store_with_embedding_no_overwrite(ctx, &mem, None, None)
                            .await?
                    } else {
                        ai_memory_security::identity::attest::gate_unsigned_surface_attestation(
                            &mut mem.metadata,
                        )
                        .map_err(|e| StoreError::InvalidInput {
                            detail: e.to_string(),
                        })?;
                        self.store(ctx, &mem).await?
                    };
                    Some(actual_id)
                }
            }
            "delete" => {
                if let Some(mid) = pa.memory_id.clone() {
                    // #4419 — re-check requester's current delete admission.
                    let mem_owner = self.pg_memory_owner_for_replay(&mid).await?;
                    self.pg_recheck_pending_replay_admission(
                        pa,
                        ai_memory_core::models::GovernedAction::Delete,
                        &pa.namespace,
                        mem_owner.as_deref(),
                        None,
                    )
                    .await?;
                    // #8548 / #8495 r4 Option C — run as requester on tenant ctx.
                    let requester_owned;
                    let actor = if ctx.bypass_visibility {
                        ctx
                    } else {
                        requester_owned = CallerContext::for_agent(&pa.requested_by);
                        &requester_owned
                    };
                    self.delete(actor, &mid).await?;
                    Some(mid)
                } else {
                    None
                }
            }
            "promote" => {
                if let Some(mid) = pa.memory_id.clone() {
                    // #4419 — re-check requester's current source promote admission.
                    let mem_owner = self.pg_memory_owner_for_replay(&mid).await?;
                    self.pg_recheck_pending_replay_admission(
                        pa,
                        ai_memory_core::models::GovernedAction::Promote,
                        &pa.namespace,
                        mem_owner.as_deref(),
                        None,
                    )
                    .await?;
                    if let Some(to_ns) = pa
                        .payload
                        .get(ai_memory_core::models::field_names::TO_NAMESPACE)
                        .and_then(|v| v.as_str())
                    {
                        self.pg_refuse_unapproved_destination_store(pa, to_ns)
                            .await?;
                        let clone_id = self
                            .pg_promote_to_namespace(
                                ctx,
                                &mid,
                                to_ns,
                                Some(pa.requested_by.as_str()),
                            )
                            .await?;
                        Some(clone_id)
                    } else {
                        let patch = ai_memory_sal::UpdatePatch {
                            tier: Some(Tier::Long),
                            ..Default::default()
                        };
                        let requester_owned;
                        let actor = if ctx.bypass_visibility {
                            ctx
                        } else {
                            requester_owned = CallerContext::for_agent(&pa.requested_by);
                            &requester_owned
                        };
                        self.update(actor, &mid, patch).await?;
                        Some(mid)
                    }
                } else {
                    None
                }
            }
            // #4357 + #4419 — replay approved reflect as the REQUESTER's tenant
            // after re-checking current write admission for the target namespace.
            "reflect" => {
                let input =
                    ai_memory_sal::sal_workflows::reflect_input_from_pending(pa).map_err(|e| {
                        StoreError::InvalidInput {
                            detail: e.to_string(),
                        }
                    })?;
                let target_ns = input.namespace.as_deref().unwrap_or(&pa.namespace);
                self.pg_recheck_pending_replay_admission(
                    pa,
                    ai_memory_core::models::GovernedAction::Reflect,
                    target_ns,
                    None,
                    Some(&pa.payload),
                )
                .await?;
                let requester = CallerContext::for_agent(&pa.requested_by);
                let outcome = MemoryStoreCognition::reflect(self, &requester, &input, None)
                    .await
                    .map_err(|e| match e {
                        ai_memory_sal::sal_reflect::ReflectError::SourceNotFound(id) => {
                            StoreError::NotFound { id }
                        }
                        other => StoreError::InvalidInput {
                            detail: format!("reflect execute failed: {other}"),
                        },
                    })?;
                Some(outcome.id)
            }
            other => {
                return Err(StoreError::InvalidInput {
                    detail: format!("unsupported action_type: {other}"),
                });
            }
        };
        Ok(memory_id)
    }

    /// List pending governance actions filtered by optional status
    /// + namespace. Mirrors the sqlite `db::list_pending_actions`
    /// wire shape but projects directly from the postgres
    /// `pending_actions` table; on a fresh schema-init the row set
    /// is empty and the handler returns `count=0` cleanly.
    pub async fn list_pending_actions(
        &self,
        status: Option<&str>,
        namespace: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<serde_json::Value>> {
        use sqlx::Row;
        let limit_i: i64 = limit
            .clamp(1, ai_memory_core::models::vocab::LIST_MAX_LIMIT)
            .try_into()
            .unwrap_or(LIST_FALLBACK_LIMIT_I64);
        let rows = sqlx::query(
            "SELECT id, action_type, memory_id, namespace, payload, requested_by, \
                    requested_at, status, decided_by, decided_at, approvals, \
                    default_timeout_seconds, expired_at, decision_sig, decision_sig_version \
             FROM pending_actions \
             WHERE ($1::text IS NULL OR status = $1) \
               AND ($2::text IS NULL OR namespace = $2) \
             ORDER BY requested_at DESC \
             LIMIT $3",
        )
        .bind(status)
        .bind(namespace)
        .bind(limit_i)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err(SITE_LIST_PENDING_ACTIONS, e))?;
        let mut out: Vec<serde_json::Value> = Vec::with_capacity(rows.len());
        for r in &rows {
            let id: String = r.try_get("id").unwrap_or_default();
            let action_type: String = r.try_get(field_names::ACTION_TYPE).unwrap_or_default();
            let memory_id: Option<String> = r.try_get("memory_id").ok();
            let ns: String = r.try_get("namespace").unwrap_or_default();
            let payload: serde_json::Value =
                r.try_get("payload").unwrap_or(serde_json::Value::Null);
            let requested_by: String = r.try_get(field_names::REQUESTED_BY).unwrap_or_default();
            let requested_at: chrono::DateTime<chrono::Utc> = r
                .try_get(field_names::REQUESTED_AT)
                .unwrap_or_else(|_| chrono::Utc::now());
            let status_v: String = r.try_get("status").unwrap_or_default();
            let decided_by: Option<String> = r.try_get(field_names::DECIDED_BY).ok();
            let decided_at: Option<chrono::DateTime<chrono::Utc>> =
                r.try_get(field_names::DECIDED_AT).ok();
            let approvals: serde_json::Value = r
                .try_get("approvals")
                .unwrap_or(serde_json::Value::Array(Vec::new()));
            let parsed_approvals: Vec<ai_memory_core::models::Approval> =
                serde_json::from_value(approvals.clone()).unwrap_or_default();
            let decided_at_str =
                decided_at.map(ai_memory_core::models::sal_pure::format_utc_micros);
            let decision_sig: Option<Vec<u8>> = r
                .try_get(ai_memory_core::models::vocab::COL_DECISION_SIG)
                .unwrap_or(None);
            let decision_sig_version: Option<i32> = r
                .try_get(ai_memory_core::models::vocab::COL_DECISION_SIG_VERSION)
                .unwrap_or(None);
            let decision_attestation = ai_memory_sal::sal_signing::attest_decision_row(
                &id,
                &status_v,
                decided_by.as_deref(),
                decided_at_str.as_deref(),
                &parsed_approvals,
                decision_sig.as_deref(),
                decision_sig_version,
            );
            let default_timeout_seconds: Option<i64> =
                r.try_get(field_names::DEFAULT_TIMEOUT_SECONDS).ok();
            let expired_at: Option<chrono::DateTime<chrono::Utc>> =
                r.try_get(field_names::EXPIRED_AT).ok();
            let mut obj = serde_json::json!({
                "id": id,
                (field_names::ACTION_TYPE): action_type,
                "memory_id": memory_id,
                "namespace": ns,
                "payload": payload,
                (field_names::REQUESTED_BY): requested_by,
                (field_names::REQUESTED_AT): requested_at.to_rfc3339(),
                "status": status_v,
                (field_names::DECIDED_BY): decided_by,
                (field_names::DECIDED_AT): decided_at_str,
                "approvals": approvals,
                (field_names::DEFAULT_TIMEOUT_SECONDS): default_timeout_seconds,
                (field_names::EXPIRED_AT): expired_at.map(|t| t.to_rfc3339()),
            });
            if let Some(att) = decision_attestation {
                obj["decision_attestation"] = serde_json::Value::String(att);
            }
            out.push(obj);
        }
        Ok(out)
    }
}
