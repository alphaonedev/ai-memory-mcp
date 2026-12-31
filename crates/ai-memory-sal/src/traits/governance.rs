// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Governance approval, consensus, namespace standard, and quota surface of [`super::MemoryStore`].

#![allow(clippy::doc_lazy_continuation)]

use crate::quotas::QuotaStatus;
use crate::{
    ApproveOutcome, CallerContext, GovernedAction, RejectOutcome, StoreError, StoreResult,
};

/// `#3030` — Three-state namespace standard binding distinguishing a severed
/// row (`standard_id IS NULL`, enforcing Owner-floor writes) from an unbound
/// namespace (no `namespace_meta` row).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NamespaceStandardState {
    Unbound,
    Severed {
        parent_namespace: Option<String>,
    },
    Bound {
        standard_id: String,
        parent_namespace: Option<String>,
    },
}

#[async_trait::async_trait]
pub trait MemoryStoreGovernance: Send + Sync {
    // ==================================================================
    // v0.7.0 Wave-3 Continuation 2 — governance write paths
    // (Phase 11).
    //
    // These trait methods cover the simple, structural operations on
    // the governance surface — pending decision (approve/reject) +
    // namespace standard (set/clear/get). The full governance walk
    // (namespace inheritance chain, approver_type policy, consensus
    // tracking) remains where it lives: SQLite-backed daemons get the
    // full pipeline through `db::*` free functions; postgres-backed
    // daemons get the structural surface here. Operators who need the
    // full consensus + approver_type pipeline on postgres pin to the
    // `--store-url sqlite://` form for v0.7.0 — a follow-on track will
    // port the governance walk to the trait surface.
    // ==================================================================

    /// Decide a pending action (approve when `approve == true`, reject
    /// otherwise). Returns `true` when the row transitioned from
    /// `pending` to a decided state, `false` when no row matched or
    /// the row was already decided. Adapters MUST stamp `decided_by`
    /// and `decided_at`.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn pending_decide(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _approve: bool,
        _decided_by: &str,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_PENDING_DECIDE".to_string(),
        })
    }

    /// v1.0.0 #3448 — approver-gated REJECT (veto) of a pending action: the
    /// companion of [`Self::governance_approve_with_consensus`] and the
    /// SAL port of `db::reject_with_approver_type` (#3388).
    ///
    /// **Why this exists rather than another `pending_decide(.., false, ..)`
    /// call.** `pending_decide` is the raw structural transition — it asks no
    /// question about WHO is deciding. Every caller-originated reject surface
    /// (MCP, HTTP `POST /api/v1/pending/{id}/reject`, the K10
    /// `/approvals/decide` deny arm, the CLI) reached it directly, so any
    /// principal — including the REQUESTER, whom approve explicitly refuses —
    /// could veto any other tenant's queued action. This method applies the
    /// SAME eligibility approve applies
    /// ([`crate::approvals::approver_eligibility_step`]) before transitioning.
    /// `pending_decide` remains the correct primitive for the one path that is
    /// NOT caller-originated: federation replay of a decision a peer already
    /// gated (`handlers::federation_receive`, which carries its own #2532 peer
    /// authorization and #2720 decider binding).
    ///
    /// Adapters MUST refuse before any state change, and MUST stamp
    /// `decided_by` / `decided_at` on the allowed path exactly as
    /// [`Self::pending_decide`] does.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn reject_with_approver_type(
        &self,
        _ctx: &CallerContext,
        _pending_id: &str,
        _approver_agent_id: &str,
    ) -> StoreResult<RejectOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_PENDING_REJECT".to_string(),
        })
    }

    /// Read a pending action by id. Returns `None` when no row matches.
    /// Default returns `UnsupportedCapability`.
    async fn get_pending(
        &self,
        _ctx: &CallerContext,
        _id: &str,
    ) -> StoreResult<Option<crate::models::PendingAction>> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_GET_PENDING".to_string(),
        })
    }

    /// v1.0.0 #3474 — QUEUE a `pending_actions` row directly, without going
    /// through the `enforce_governance_action` decision funnel.
    ///
    /// **Why this is a separate seam.** `enforce_governance_action` queues a
    /// row only as the `Pending` arm of a namespace-policy decision, and the
    /// row it writes is destined for `execute_pending_action`'s MEMORY
    /// dispatch (`store` / `delete` / `promote` / `reflect`). A surface whose
    /// approved action is NOT a memory mutation — the #3474 admin api-key
    /// enrolment is the first — needs to park an approval WITHOUT claiming its
    /// payload can be executed by that dispatch. Queueing its own row and
    /// applying it in its own handler keeps ONE applier per payload shape.
    ///
    /// `memory_id` is `None` for such a row, which is also what makes the
    /// generic executor's behaviour on it a benign no-op rather than a
    /// corrupting one.
    ///
    /// Default returns `UnsupportedCapability` so an adapter that has not
    /// wired the governance queue fails loudly rather than silently dropping
    /// an approval the caller believes is parked.
    async fn queue_pending_action(
        &self,
        _ctx: &CallerContext,
        _action: GovernedAction,
        _namespace: &str,
        _memory_id: Option<&str>,
        _requested_by: &str,
        _payload: &serde_json::Value,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_QUEUE_PENDING".to_string(),
        })
    }

    /// Set the namespace standard memory id, optionally with an
    /// explicit parent namespace for the inheritance chain. Adapters
    /// validate that `standard_id` references an existing memory.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn set_namespace_standard(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
        _standard_id: &str,
        _parent: Option<&str>,
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_SET_STANDARD".to_string(),
        })
    }

    /// #4356 — the nearest governing ancestor of `namespace` for the
    /// ancestor-owner bind gate (the HTTP funnel's pre-write probe; the
    /// adapters' own `set_namespace_standard` re-runs the gate in-transaction
    /// as the fail-closed floor). Default returns `UnsupportedCapability`
    /// (fail-closed: an adapter that cannot answer cannot admit the bind).
    async fn namespace_governing_ancestor(
        &self,
        _namespace: &str,
    ) -> StoreResult<crate::ns_standard_ancestor::GoverningAncestor> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_GOVERNING_ANCESTOR".to_string(),
        })
    }

    /// Clear the namespace standard. Returns `true` when a row was
    /// removed, `false` when no namespace_meta row matched. Default
    /// returns `UnsupportedCapability`.
    async fn clear_namespace_standard(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_CLEAR_STANDARD".to_string(),
        })
    }

    /// Read the namespace standard tuple `(standard_id, parent_namespace)`.
    /// Default returns `UnsupportedCapability`.
    async fn get_namespace_standard(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
    ) -> StoreResult<Option<(String, Option<String>)>> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_GET_STANDARD".to_string(),
        })
    }

    /// `#3030` — Three-state namespace standard lookup (`Unbound` vs `Severed`
    /// vs `Bound`). Default delegates to [`Self::get_namespace_standard`].
    async fn get_namespace_standard_state(
        &self,
        ctx: &CallerContext,
        namespace: &str,
    ) -> StoreResult<NamespaceStandardState> {
        match self.get_namespace_standard(ctx, namespace).await? {
            Some((standard_id, parent_namespace)) => Ok(NamespaceStandardState::Bound {
                standard_id,
                parent_namespace,
            }),
            None => Ok(NamespaceStandardState::Unbound),
        }
    }

    // ==================================================================
    // v0.7.0 Wave-3 Continuation 3 — full governance pipeline (Phase 20).
    //
    // Closes the parity gap on multi-vote consensus + approver_type
    // variations + inheritance-chain walk on writes. The trait method
    // below encapsulates the full state machine so handlers can stay
    // backend-blind. Both adapters override.
    // ==================================================================

    /// Build the namespace inheritance chain top-down (`["*", root, ...,
    /// leaf]`). Adapters must:
    /// 1. Always start with the global standard `*`.
    /// 2. Walk explicit `namespace_meta.parent_namespace` ancestors
    ///    (bounded by 8 hops, cycle-safe).
    /// 3. Append `/`-derived hierarchical ancestors top-down.
    ///
    /// Default returns `[namespace.to_string()]` so adapters that
    /// haven't wired the namespace_meta walk degrade to a single-level
    /// chain.
    async fn build_namespace_chain(&self, namespace: &str) -> StoreResult<Vec<String>> {
        Ok(vec![namespace.to_string()])
    }

    /// Resolve the governance policy that gates writes in `namespace`.
    /// Walks the inheritance chain leaf-first; returns the most-specific
    /// policy. When no policy is found in the chain, returns `None`.
    ///
    /// Default returns `None` so adapters that haven't wired the walk
    /// surface "no governance configured" (the v0.6.x default).
    async fn resolve_governance_policy(
        &self,
        _namespace: &str,
    ) -> StoreResult<Option<crate::models::GovernancePolicy>> {
        Ok(None)
    }

    /// v0.7.0 L1-8 / #4357 — resolve the namespace's
    /// `governance.require_approval_above_depth` threshold, leaf-first, with
    /// the SAME walk semantics on every backend (the per-level decision is the
    /// shared [`crate::storage::approval_depth_level_decision`]). `Ok(None)`
    /// means no gate is configured; `Ok(Some(t))` means a reflection whose
    /// proposed depth exceeds `t` must be parked for approval, never written.
    ///
    /// Default returns `UnsupportedCapability` — NOT `Ok(None)`: an adapter
    /// that has not wired the walk must fail the reflect loudly rather than
    /// silently skip an approval gate the operator configured (fail closed).
    async fn resolve_require_approval_above_depth(
        &self,
        _namespace: &str,
    ) -> StoreResult<Option<u32>> {
        Err(StoreError::UnsupportedCapability {
            capability: "REFLECT_APPROVAL_GATE".to_string(),
        })
    }

    /// Apply an approval vote against a pending action with full
    /// approver_type semantics:
    /// - `Human`: any caller approves; transitions to `approved`.
    /// - `Agent(required)`: only `required` can approve.
    /// - `Consensus(quorum)`: voter must be a registered agent; vote
    ///   is recorded; threshold transitions to `approved`.
    ///
    /// Returns the resolved [`ApproveOutcome`] so the caller can
    /// surface the appropriate wire envelope (Approved / Pending /
    /// Rejected).
    ///
    /// Default returns `UnsupportedCapability` so backends that don't
    /// yet wire the consensus state machine fail loudly rather than
    /// silently downgrade to single-vote approval.
    async fn governance_approve_with_consensus(
        &self,
        _ctx: &CallerContext,
        _pending_id: &str,
        _approver_agent_id: &str,
    ) -> StoreResult<ApproveOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_CONSENSUS".to_string(),
        })
    }

    /// True iff `agent_id` is registered in the adapter's `_agents`
    /// namespace. Used by the consensus state machine to gate
    /// otherwise-anonymous voters.
    ///
    /// Default returns `Ok(false)` so adapters that haven't wired the
    /// agent registry default to "unregistered" (the safe-by-default
    /// posture for the consensus path).
    async fn is_registered_agent(&self, _agent_id: &str) -> StoreResult<bool> {
        Ok(false)
    }

    /// Enforce governance for a write/delete/promote action against the
    /// resolved policy. Returns the decision per the same contract as
    /// `db::enforce_governance`:
    /// - `Allow` — action proceeds.
    /// - `Deny(reason)` — action blocked.
    /// - `Pending(pending_id)` — action queued; caller must surface
    ///   the pending id and wait for approval.
    ///
    /// Default returns `Allow` so adapters that haven't wired the walk
    /// surface the v0.6.x posture (no governance) — consistent with
    /// `resolve_governance_policy`'s default.
    ///
    /// v0.9.0 G10.1 (#1827) — `capability` is the edge-parsed macaroon
    /// token (usually `CallerContext::capability.as_ref()`). Inside the
    /// adapter gates a verified in-caveat token flips a base
    /// `Deny`/`Pending` to `Allow`
    /// (`governance::capability::apply_at_gate`); `None` is
    /// byte-identical legacy. Threading it through the trait signature
    /// (rather than a call-site wrapper) means NO caller can be missed —
    /// the compiler enforces exhaustiveness.
    async fn enforce_governance_action(
        &self,
        _action: GovernedAction,
        _namespace: &str,
        _agent_id: &str,
        _memory_id: Option<&str>,
        _memory_owner: Option<&str>,
        _payload: &serde_json::Value,
        _capability: Option<&crate::governance::capability::CapabilityToken>,
    ) -> StoreResult<crate::models::GovernanceDecision> {
        Ok(crate::models::GovernanceDecision::Allow)
    }

    // ==================================================================
    // v0.7.0 Wave-3 Continuation 6 — quota + verify-link parity.
    //
    // The three trait methods below close the F7 cert-harness gaps for
    // S52 (link verify), S61 (quota status), and S65 (find-paths over
    // HTTP). All three adapters implement; the default returns
    // `UnsupportedCapability` so backends that haven't wired them yet
    // fail loudly rather than silently no-op.
    // ==================================================================

    /// Read the agent's quota row, auto-inserting a default row when
    /// none exists. Mirrors `crate::quotas::get_aggregate_status` on
    /// the SQLite path (v0.7.0 #1156 — returns the agent-wide
    /// aggregate, summing counters across every namespace the agent
    /// has written into so the pre-#1156 single-row response shape is
    /// preserved at the SAL boundary).
    ///
    /// Default returns `UnsupportedCapability`.
    async fn quota_status(&self, _agent_id: &str) -> StoreResult<QuotaStatus> {
        Err(StoreError::UnsupportedCapability {
            capability: "QUOTA_STATUS".to_string(),
        })
    }

    /// v0.7.0 #1156 — read the agent's quota row for one specific
    /// namespace, auto-inserting a default row when none exists.
    /// Drives the namespace-scoped form of `memory_quota_status` /
    /// `POST /api/v1/quota/status {agent_id, namespace}`.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn quota_status_ns(&self, _agent_id: &str, _namespace: &str) -> StoreResult<QuotaStatus> {
        Err(StoreError::UnsupportedCapability {
            capability: "QUOTA_STATUS_NS".to_string(),
        })
    }

    /// #1795 — ENFORCE the per-agent daily memory-count quota for a
    /// pending tenant write of `additional_count` memories (`additional_bytes`
    /// total payload). Returns `StoreError::QuotaExceeded` (→ HTTP 429) when
    /// the day-rolled `current_memories_today + additional_count` would exceed
    /// `max_memories_per_day`, or the storage cap would be exceeded.
    ///
    /// This is the postgres TENANT-handler enforcement seam: `store` /
    /// `store_batch` / `consolidate` only RECORD usage (they never reject),
    /// and the sqlite path enforces at the handler via
    /// `quotas::check_and_record`. The 3 postgres tenant handlers
    /// (`create_memory_postgres`, the `bulk_create` postgres branch, the
    /// `consolidate_memories` postgres branch) call this BEFORE their store
    /// write; the EXEMPT paths (federation-receive, migrate, CLI, curator)
    /// never call it, so they are uncharged by construction.
    ///
    /// Default is a no-op (`Ok(())`) for adapters that do not enforce quotas
    /// at all (in-memory/test doubles). BOTH production adapters override it:
    /// `PostgresStore` since #1795, and `SqliteStore` since #3181 — the
    /// sqlite handler-layer enforcement (`quotas::check_and_record`) is real
    /// but does NOT cover a trait-routed caller, so inheriting the no-op meant
    /// the SAL surface had no quota gate on the default backend.
    async fn check_memory_quota(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
        _additional_count: i64,
        _additional_bytes: i64,
    ) -> StoreResult<()> {
        Ok(())
    }

    /// FBL-12 residual (#2378) — charge the positive storage-byte GROWTH
    /// of an in-place `memory_update` against the row `owner`'s
    /// per-namespace storage cap BEFORE the write lands. The update
    /// funnels historically bypassed the storage-bytes quota entirely
    /// (only `insert` charged it), so an agent could grow each stored row
    /// toward `MAX_CONTENT_SIZE` while its `current_storage_bytes` counter
    /// reflected only the store-time bytes — an unbounded-growth bypass of
    /// the per-agent storage cap. FBL-12 fixed the MCP twin + the sqlite
    /// HTTP branch inline via `crate::quotas::charge_update_growth`; this
    /// trait method closes the gap on the postgres network surface.
    ///
    /// `old_bytes` / `new_bytes` are the `(title + content + serialized
    /// metadata)` byte counts before / after the update
    /// (`crate::quotas::coordination_payload_bytes`). A shrink / no-op
    /// (`new_bytes <= old_bytes`) or an empty `owner` charges nothing and
    /// returns `Ok(0)`. A positive growth that would breach
    /// `max_storage_bytes` returns [`StoreError::QuotaExceeded`] (→ HTTP
    /// 429) and the caller MUST refuse the update (fail-closed). On a
    /// successful charge the returned delta is what the caller refunds if
    /// the subsequent update itself fails.
    ///
    /// Default returns `UnsupportedCapability`; `SqliteStore` delegates to
    /// `crate::quotas::charge_update_growth` and `PostgresStore` charges
    /// via a single TOCTOU-free conditional `agent_quotas` UPDATE.
    async fn charge_update_growth(
        &self,
        _ctx: &CallerContext,
        _owner: &str,
        _ns: &str,
        _old_bytes: i64,
        _new_bytes: i64,
    ) -> StoreResult<i64> {
        Err(StoreError::UnsupportedCapability {
            capability: "CHARGE_UPDATE_GROWTH".to_string(),
        })
    }

    /// List every quota row in the substrate, sorted ascending by
    /// `(agent_id, namespace)`. Operator-facing surface that backs
    /// `quota_status`'s "no agent_id supplied" path.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn quota_status_list(&self) -> StoreResult<Vec<QuotaStatus>> {
        Err(StoreError::UnsupportedCapability {
            capability: "QUOTA_STATUS_LIST".to_string(),
        })
    }

    /// v0.7.0 #1156 — list every quota row in one namespace, sorted
    /// ascending by `agent_id`. Drives the namespace-scoped form of
    /// the operator-facing list path (`POST /api/v1/quota/status
    /// {namespace}` with admin-gate).
    ///
    /// Default returns `UnsupportedCapability`.
    async fn quota_status_list_ns(&self, _namespace: &str) -> StoreResult<Vec<QuotaStatus>> {
        Err(StoreError::UnsupportedCapability {
            capability: "QUOTA_STATUS_LIST_NS".to_string(),
        })
    }

    // ==================================================================
    // v0.7.0 ARCH-2 followup (FX-C2-batch5) — final 6 trait additions
    // that close the last "Missing-trait" handler reaches on the
    // governance + KG + archive surfaces. Each default returns
    // `UnsupportedCapability` so backends that don't wire the operation
    // fail loudly rather than silently returning empty / stale results.
    // ==================================================================

    /// v0.7.0 ARCH-2 FX-C2-batch5 — approver_type-aware approve. Mirrors
    /// the canonical sqlite primitive `db::approve_with_approver_type`
    /// (see `src/storage/mod.rs::approve_with_approver_type`); closes
    /// the missing-trait reach at `governance.rs:306` / `approvals.rs:280`.
    ///
    /// Wire-shape contract: identical to
    /// [`Self::governance_approve_with_consensus`] — both fan in
    /// to the same `ApproveOutcome` enum, both enforce the same
    /// Human / Agent(required) / Consensus(quorum) state machine. The
    /// two names are the same operation; this alias exists so the
    /// handler-side routing stays nominally aligned with the SQLite
    /// primitive name (`db::approve_with_approver_type`) the audit doc
    /// cites and so future backends can override either method.
    ///
    /// Default forwards to
    /// [`Self::governance_approve_with_consensus`] so adapters
    /// only have to wire one entry point. Override either if the
    /// adapter wants nominally-distinct implementations.
    async fn approve_with_approver_type(
        &self,
        ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<ApproveOutcome> {
        self.governance_approve_with_consensus(ctx, pending_id, approver_agent_id)
            .await
    }

    /// v0.7.0 ARCH-2 FX-C2-batch5 — decide a pending action (approve /
    /// reject). Closes the missing-trait reach at `governance.rs:480` /
    /// `approvals.rs:328` / `federation_receive.rs:941`.
    ///
    /// Wire-shape contract: identical to
    /// [`Self::pending_decide`] (same `(id, approve, decided_by)`
    /// signature, same `bool` return semantics — `true` when the row
    /// transitioned from `pending`, `false` otherwise). The two names
    /// are the same operation; this alias preserves nominal parity with
    /// the SQLite primitive name (`db::decide_pending_action`) the
    /// audit doc cites.
    ///
    /// Default forwards to [`Self::pending_decide`].
    async fn decide_pending_action(
        &self,
        ctx: &CallerContext,
        id: &str,
        approve: bool,
        decided_by: &str,
    ) -> StoreResult<bool> {
        self.pending_decide(ctx, id, approve, decided_by).await
    }

    /// List pending governance actions filtered by optional status/namespace
    /// (`#10830` `ARCH-05`).
    async fn list_pending_actions_filtered(
        &self,
        _status: Option<&str>,
        _namespace: Option<&str>,
        _limit: usize,
    ) -> StoreResult<Vec<serde_json::Value>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_PENDING_ACTIONS".to_string(),
        })
    }

    /// Read full `namespace_meta` entry for `namespace` (`#10830` `ARCH-05`).
    async fn get_namespace_meta_entry(
        &self,
        _namespace: &str,
    ) -> StoreResult<Option<crate::models::NamespaceMetaEntry>> {
        Err(StoreError::UnsupportedCapability {
            capability: "GET_NAMESPACE_META_ENTRY".to_string(),
        })
    }

    /// Apply a federated `namespace_meta` bind with the caller-supplied owner->actor
    /// authorizer (`#10830` `ARCH-05`).
    async fn set_namespace_standard_federated(
        &self,
        _actor_for: &(dyn for<'a> Fn(Option<&'a str>) -> Option<String> + Send + Sync),
        _namespace: &str,
        _standard_id: &str,
        _parent: Option<&str>,
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "SET_NAMESPACE_STANDARD_FEDERATED".to_string(),
        })
    }

    /// List agent-action governance rules (`#10830` `ARCH-03` PG parity for `RULE_LIST`).
    async fn list_governance_rules(
        &self,
        _kind: Option<&str>,
        _enabled_only: bool,
    ) -> StoreResult<Vec<crate::governance::rules_store::Rule>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_GOVERNANCE_RULES".to_string(),
        })
    }

    /// v1.1.0 (`#10837`) — unconditionally fetch ALL enabled pinned governance
    /// rules matching `"*"` or any namespace in `namespaces`, ordered by
    /// `id ASC` (zero semantic ranking, zero top-K cutoff).
    async fn list_pinned_governance_rules(
        &self,
        _namespaces: &[String],
    ) -> StoreResult<Vec<crate::governance::rules_store::Rule>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_PINNED_GOVERNANCE_RULES".to_string(),
        })
    }

    /// `#2807` — Idempotently import `governance_rules` rows during cross-
    /// backend migration (`ON CONFLICT (id) DO NOTHING`), preserving raw
    /// `enabled`, `signature`, `attest_level`, and `pinned` fields.
    /// Returns `(written, skipped)`.
    async fn import_governance_rules(
        &self,
        _rules: &[crate::governance::rules_store::Rule],
    ) -> StoreResult<(usize, usize)> {
        Err(StoreError::UnsupportedCapability {
            capability: "IMPORT_GOVERNANCE_RULES".to_string(),
        })
    }

    /// Dry-run an [`crate::governance::agent_action::AgentAction`] against
    /// `governance_rules` and append its `governance.check` audit row
    /// (`#10830` `ARCH-03` PG parity for `CHECK_AGENT_ACTION`).
    async fn check_agent_action(
        &self,
        _agent_id: &str,
        _action: &crate::governance::agent_action::AgentAction,
    ) -> StoreResult<crate::governance::agent_action::Decision> {
        Err(StoreError::UnsupportedCapability {
            capability: "CHECK_AGENT_ACTION".to_string(),
        })
    }

    /// List dead-lettered webhook subscription deliveries (`#10830` `ARCH-03`
    /// PG parity for `SUBSCRIPTION_DLQ_LIST`).
    async fn list_subscription_dlq(
        &self,
        _sub_id: Option<&str>,
        _limit: usize,
        _caller: &str,
        _is_admin: bool,
    ) -> StoreResult<Vec<SalSubscriptionDlqEntry>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_SUBSCRIPTION_DLQ".to_string(),
        })
    }

    /// Query recorded webhook delivery events for replay (`#10830` `ARCH-03`
    /// PG parity for `SUBSCRIPTION_REPLAY`).
    async fn list_subscription_events_for_replay(
        &self,
        _sub_id: &str,
        _since_rfc3339: &str,
        _limit: usize,
        _caller: &str,
    ) -> StoreResult<SalSubscriptionReplayResult> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_SUBSCRIPTION_EVENTS_FOR_REPLAY".to_string(),
        })
    }

    /// Prune `confidence_shadow_observations` older than `retention_days`
    /// (`#10830` `ARCH-02` PG parity for `shadow_gc`).
    async fn prune_confidence_shadow(&self, _retention_days: i64) -> StoreResult<usize> {
        Err(StoreError::UnsupportedCapability {
            capability: "PRUNE_CONFIDENCE_SHADOW".to_string(),
        })
    }

    /// Reset stale daily counters in `agent_quotas` (`#10830` `ARCH-02` PG
    /// parity for `agent_quota_reset`).
    async fn reset_daily_agent_quotas(&self) -> StoreResult<usize> {
        Err(StoreError::UnsupportedCapability {
            capability: "RESET_DAILY_AGENT_QUOTAS".to_string(),
        })
    }

    /// Archive/prune stale `memory_transcripts` according to `cfg`
    /// (`#10830` `ARCH-02` PG parity for `transcript_lifecycle_sweep`).
    async fn sweep_transcript_lifecycle(
        &self,
        _cfg: &crate::config::TranscriptsConfig,
    ) -> StoreResult<SalTranscriptSweepReport> {
        Err(StoreError::UnsupportedCapability {
            capability: "SWEEP_TRANSCRIPT_LIFECYCLE".to_string(),
        })
    }
}

/// Backend-agnostic projection of a `subscription_dlq` row (`#10830` `ARCH-03`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SalSubscriptionDlqEntry {
    pub id: i64,
    pub subscription_id: String,
    pub correlation_id: String,
    pub event_type: String,
    pub payload: String,
    pub retry_count: i64,
    pub last_error: String,
    pub first_failed_at: String,
    pub last_failed_at: String,
}

/// Backend-agnostic projection of a `subscription_events` row (`#10830` `ARCH-03`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SalSubscriptionEventEntry {
    pub id: i64,
    pub subscription_id: String,
    pub correlation_id: String,
    pub event_type: String,
    pub payload: String,
    pub delivered_at: String,
    pub delivery_status: String,
}

/// Outcome of [`MemoryStoreGovernance::list_subscription_events_for_replay`].
#[derive(Debug, Clone)]
pub enum SalSubscriptionReplayResult {
    NotFound,
    Forbidden,
    Events(Vec<SalSubscriptionEventEntry>),
}

/// Outcome of [`MemoryStoreGovernance::sweep_transcript_lifecycle`] (`#10830` `ARCH-02`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SalTranscriptSweepReport {
    pub archived: usize,
    pub pruned: usize,
    pub errors: usize,
}
