// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Swarm rewind, quarantine, taint, and pending-action execution surface of [`super::MemoryStore`].

#![allow(clippy::doc_lazy_continuation)]

use crate::store::{CallerContext, StoreError, StoreResult};

#[async_trait::async_trait]
pub trait MemoryStoreSafety: Send + Sync {
    /// Boids predator plan item 3 (#3266, vote `4d3ea1c5`) — contaminate a
    /// cascade root + its bounded `derives_from` descendants, freeze the named
    /// routines, append one signed `swarm.rewind` event (one transaction).
    /// `ctx.agent_id` is the recorded issuer. `root_id` is already resolved
    /// (memory or checkpoint target) by the caller.
    ///
    /// # Errors
    ///
    /// Adapter-specific; `UnsupportedCapability` by default.
    async fn swarm_rewind(
        &self,
        _ctx: &CallerContext,
        _root_id: &str,
        _max_depth: usize,
        _target_kind: &str,
        _freeze_routine_ids: &[String],
        _dry_run: bool,
    ) -> StoreResult<crate::store::sal_types::SwarmRewindReport> {
        Err(StoreError::UnsupportedCapability {
            capability: "SWARM_REWIND".to_string(),
        })
    }

    /// Epic #10646 (`G-17`) — [`Self::swarm_rewind`] with explicit
    /// `auto_freeze_routines` control: when `auto_freeze_routines` is true (or
    /// `freeze_routine_ids` is non-empty), automatically discovers routines
    /// whose definition/parameters/trigger/metadata references any contaminated
    /// memory id in the rewind set and transitions `draft`/`active` routines to
    /// `frozen` atomically inside the rewind transaction.
    ///
    /// # Errors
    ///
    /// Adapter-specific; `UnsupportedCapability` by default.
    #[allow(clippy::too_many_arguments)]
    async fn swarm_rewind_with_auto_freeze(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        auto_freeze_routines: bool,
        dry_run: bool,
    ) -> StoreResult<crate::store::sal_types::SwarmRewindReport> {
        if !auto_freeze_routines {
            return self
                .swarm_rewind(
                    ctx,
                    root_id,
                    max_depth,
                    target_kind,
                    freeze_routine_ids,
                    dry_run,
                )
                .await;
        }
        Err(StoreError::UnsupportedCapability {
            capability: "SWARM_REWIND_AUTO_FREEZE".to_string(),
        })
    }

    /// #10646 G-05 — inbound federation ancestor taint lookup and post-apply /
    /// post-link contamination propagation.
    ///
    /// # Errors
    ///
    /// Propagates substrate query or record-stop errors.
    async fn inbound_taint_op(
        &self,
        _op: crate::store::InboundTaintOp<'_>,
    ) -> StoreResult<Option<String>> {
        Ok(None)
    }

    /// G-09b (#10646) — stamp downstream descendants of `root_id` (up to
    /// `max_depth`) as `Contaminated`, respecting `ctx` caller authority.
    ///
    /// # Errors
    ///
    /// Adapter-specific; `UnsupportedCapability` by default.
    async fn stamp_contaminated_descendants(
        &self,
        _ctx: &CallerContext,
        _root_id: &str,
        _max_depth: usize,
    ) -> StoreResult<crate::store::sal_types::ContaminationStampReport> {
        Err(StoreError::UnsupportedCapability {
            capability: "STAMP_CONTAMINATED_DESCENDANTS".to_string(),
        })
    }

    /// #10646 (G-08) — [`Self::swarm_rewind`] with explicit
    /// [`crate::storage::SwarmRewindOptions`] (deep lineage up to 256 hops +
    /// optional `include_recall_consumers`).
    ///
    /// # Errors
    ///
    /// Adapter-specific; delegates to [`Self::swarm_rewind`] by default.
    #[allow(clippy::too_many_arguments)]
    async fn swarm_rewind_with_options(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        dry_run: bool,
        _options: &crate::store::sal_types::SwarmRewindOptions,
    ) -> StoreResult<crate::store::sal_types::SwarmRewindReport> {
        self.swarm_rewind(
            ctx,
            root_id,
            max_depth,
            target_kind,
            freeze_routine_ids,
            dry_run,
        )
        .await
    }

    /// v1.0.0 R19/A3 (#1948, decision `560c8007`) — system-only RAW
    /// dequarantine: clear a [`crate::models::LifecycleState::Quarantined`]
    /// row back to [`crate::models::LifecycleState::Open`] via a raw UPDATE
    /// that bypasses the `can_transition_to` gate (`Quarantined` is terminal +
    /// system-only). The adapter guards on `lifecycle_state = 'quarantined'`
    /// so it is idempotent and a no-op on any non-quarantined row. This is the
    /// shared route-OUT surface for both dequarantine-on-attest (federation
    /// receive-attestation upgrade) and operator dequarantine.
    ///
    /// Returns `true` when a quarantined row was cleared.
    ///
    /// # Errors
    ///
    /// Adapter-specific backend error. The default is a no-op `Ok(false)`
    /// (in-memory / test adapters that hold no quarantine state).
    async fn dequarantine(&self, _id: &str) -> StoreResult<bool> {
        Ok(false)
    }

    /// #4208 — the evidence-bound SYSTEM route-OUT used by the federation
    /// receive funnels: clear `id`'s quarantine ONLY when the row the adapter
    /// PERSISTED shows the signed content this node verified
    /// ([`crate::models::persisted_is_verified_unit`]), read and released
    /// under one row lock. A verified unit that lost the newer-wins merge
    /// leaves never-attested content on the row, so it releases nothing.
    ///
    /// # Errors
    ///
    /// Adapter-specific backend error. The default is a FAIL-CLOSED no-op
    /// `Ok(false)`: an adapter that cannot prove the stored surface never
    /// releases a quarantine.
    async fn dequarantine_verified(
        &self,
        _id: &str,
        _verified_inbound: &crate::models::Memory,
    ) -> StoreResult<bool> {
        Ok(false)
    }

    /// v1.0.0 [#2402] — the OPERATOR release: clear a quarantined row AND
    /// append a `memory.dequarantined` signed event in the SAME transaction.
    ///
    /// This is the sanctioned route OUT that #1948 advertised and never
    /// exposed. It differs from [`Self::dequarantine`] — the SYSTEM
    /// dequarantine-on-attest path, where the substrate re-decides on new
    /// cryptographic evidence — in exactly the way that matters for an audit:
    /// a human is OVERRIDING a containment decision, so WHO released WHAT
    /// must be recorded. Under `asi-hard`,
    /// `AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED` is pinned on and this is the
    /// only lever that exists.
    ///
    /// Adapters MUST make the state change and the audit row ATOMIC (the
    /// #1552 SAL-port-fanout failure mode: a postgres branch that silently
    /// skips the audit half). `ctx.agent_id` is the recorded actor and MUST be
    /// the authenticated principal, never a self-asserted request field.
    ///
    /// Returns `true` when a quarantined row was cleared, `false` when the id
    /// does not exist or is not quarantined (idempotent, no audit row).
    ///
    /// [#2402]: https://github.com/alphaonedev/ai-memory-mcp/issues/2402
    ///
    /// # Errors
    ///
    /// Adapter-specific backend error; [`StoreError::UnsupportedCapability`]
    /// by default so an adapter that cannot audit cannot silently release.
    async fn operator_dequarantine(&self, _ctx: &CallerContext, _id: &str) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "OPERATOR_DEQUARANTINE".to_string(),
        })
    }

    /// Epic #10646 (`G-13c`) — [`Self::operator_dequarantine`] with an optional
    /// Ed25519 operator signing key for `swarm.decontaminate` attestation
    /// (falls back to the daemon key when `operator_key` is `None`).
    ///
    /// # Errors
    ///
    /// Adapter-specific; `UnsupportedCapability` by default.
    async fn operator_dequarantine_with_key(
        &self,
        ctx: &CallerContext,
        id: &str,
        operator_key: Option<&crate::store::sal_quarantine::OperatorDecontaminateKey>,
    ) -> StoreResult<bool> {
        if operator_key.is_none() {
            return self.operator_dequarantine(ctx, id).await;
        }
        Err(StoreError::UnsupportedCapability {
            capability: "OPERATOR_DEQUARANTINE_KEY".to_string(),
        })
    }

    /// Epic #10646 (`G-13b` + `G-13c`) — atomically decontaminate a subtree
    /// rooted at `root_id` in ONE transaction (restores `prior_lifecycle_state`,
    /// strips `metadata.contamination`, leaves `quarantined`/`tombstoned` rows
    /// untouched, appends ONE signed `swarm.decontaminate` event binding all
    /// released ids; idempotent on already-open rows).
    ///
    /// # Errors
    ///
    /// Adapter-specific; `UnsupportedCapability` by default.
    async fn decontaminate_subtree(
        &self,
        _ctx: &CallerContext,
        _root_id: &str,
        _max_depth: usize,
        _dry_run: bool,
        _operator_key: Option<&crate::store::sal_quarantine::OperatorDecontaminateKey>,
    ) -> StoreResult<crate::store::sal_quarantine::SubtreeDecontaminateReport> {
        Err(StoreError::UnsupportedCapability {
            capability: "DECONTAMINATE_SUBTREE".to_string(),
        })
    }

    /// v1.0.0 [#2402] — the INSPECTION half of the quarantine route-OUT
    /// contract: list the rows currently held in
    /// [`crate::models::LifecycleState::Quarantined`].
    ///
    /// Quarantine hides a row from every ordinary lane, so without this an
    /// operator on an `asi-hard` node (where
    /// `AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED` is PINNED on) can neither see
    /// what is held nor decide whether to release it — the #1948 route-OUT was
    /// advertised but uninvocable. Backend twin of
    /// [`crate::storage::list_quarantined`]; returns identifying metadata
    /// only, never `content` (see [`crate::models::QuarantinedMemory`]).
    ///
    /// `namespace` narrows the listing; `limit` bounds the page.
    ///
    /// [#2402]: https://github.com/alphaonedev/ai-memory-mcp/issues/2402
    ///
    /// # Errors
    ///
    /// Adapter-specific backend error. The DEFAULT refuses with
    /// [`StoreError::UnsupportedCapability`] rather than returning an empty
    /// list: an adapter that cannot answer must say so, because "no rows are
    /// quarantined" and "I did not look" are opposite operator verdicts and
    /// conflating them is the #2444 reports-success-while-doing-nothing shape.
    async fn list_quarantined(
        &self,
        _namespace: Option<&str>,
        _limit: i64,
    ) -> StoreResult<Vec<crate::models::QuarantinedMemory>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_QUARANTINED".to_string(),
        })
    }

    /// #3945 / #10646 G-14 — list held (`quarantined`/`contaminated`) rows with
    /// optional SQL-level `state` filter applied BEFORE `LIMIT`.
    async fn list_quarantined_by_state(
        &self,
        namespace: Option<&str>,
        state: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<crate::models::QuarantinedMemory>> {
        let mut rows = self.list_quarantined(namespace, limit).await?;
        if let Some(st) = state.map(str::trim).filter(|s| !s.is_empty()) {
            rows.retain(|r| r.lifecycle_state.eq_ignore_ascii_case(st));
        }
        Ok(rows)
    }

    /// #9150 — read the raw `content` of a held (`quarantined`/`contaminated`)
    /// row for operator `expected_content_hash` verification prior to release.
    async fn get_content_for_quarantine_release(
        &self,
        _ctx: &CallerContext,
        _id: &str,
    ) -> StoreResult<Option<String>> {
        Ok(None)
    }

    /// #4025 — the FEDERATED approval of a pending action, as ONE
    /// approve-then-effect unit whose approval becomes durable only after the
    /// effect landed (see `crate::storage::approve_execute_pending_action`).
    ///
    /// The separate `approve_with_approver_type`
    /// + [`execute_pending_action`](Self::execute_pending_action) pair
    /// commits `approved` first, so a failed or interrupted execution left an
    /// approved row with no effect that every redelivery then refused as
    /// "already decided". Here a failed effect commits nothing (a redelivery
    /// retries), and an `approved` row reports
    /// [`AlreadyApproved`](crate::storage::FederatedApproveOutcome::AlreadyApproved)
    /// so a lost-response redelivery acknowledges as a converged no-op. The
    /// approver-eligibility gate is the same one the approve surface runs.
    ///
    /// Default: `UnsupportedCapability` (fail closed — never approve without
    /// the completion guarantee).
    ///
    /// # Errors
    ///
    /// A storage failure, or the effect's own error (nothing committed).
    async fn approve_execute_pending_action(
        &self,
        _ctx: &CallerContext,
        _pending_id: &str,
        _approver_agent_id: &str,
    ) -> StoreResult<crate::store::sal_types::FederatedApproveOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "FEDERATED_APPROVE_EXECUTE".to_string(),
        })
    }

    /// Execute an approved pending governance action — mirrors
    /// `db::execute_pending_action` on the SQLite path. The pending
    /// row's `action_type` selects the operation (`store` / `delete`
    /// / `promote`) and the `payload` carries the materialised
    /// memory data. Returns the resulting memory id when the action
    /// produced one (store + promote), or `None` for a delete.
    /// Default returns `UnsupportedCapability`.
    async fn execute_pending_action(
        &self,
        _ctx: &CallerContext,
        _pending_id: &str,
    ) -> StoreResult<Option<String>> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_EXECUTE_PENDING".to_string(),
        })
    }
}
