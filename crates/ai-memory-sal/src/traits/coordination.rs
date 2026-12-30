// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Action, lease, signal, checkpoint, and routine coordination surface of [`super::MemoryStore`].

#![allow(clippy::doc_lazy_continuation)]

use crate::{CallerContext, StoreError, StoreResult};

/// #1709 Pillar 1 — capability tag returned by the default (unsupported)
/// `checkpoint_*` trait methods. One named const referenced at every default
/// arm (the sibling `"SIGNALS"` / `"ACTIONS"` / `"LEASES"` tags stay bare
/// literals because they are under the 10-char no-hardcoded-literal gate
/// threshold; `"CHECKPOINTS"` is 11 chars and must be a named const).
const CAP_CHECKPOINTS: &str = "CHECKPOINTS";

/// `#10830` (`PERF/DIST-P2-4`) — hard upper bound on rows returned by a single
/// [`MemoryStoreCoordination::list_subscription_dlq`] query so unfiltered
/// listings across many subscriptions cannot exhaust memory.
pub const SUBSCRIPTION_DLQ_LIST_LIMIT: i64 = 1_000;

/// `#10830` (`PERF/DIST-P2-4`) — typed wire row serialized by
/// [`MemoryStoreCoordination::list_subscription_dlq`] across SQLite and
/// PostgreSQL backends so both emit identical JSON keys without duplicating
/// field-name literals.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SubscriptionDlqJsonRow {
    pub id: i64,
    pub subscription_id: String,
    pub correlation_id: String,
    pub event_type: String,
    pub payload: String,
    pub retry_count: i32,
    pub last_error: String,
    pub first_failed_at: String,
    pub last_failed_at: String,
}

#[async_trait::async_trait]
pub trait MemoryStoreCoordination: Send + Sync {
    /// #1709 Pillar 1 — create a coordination action (the v59 `actions`
    /// table). Returns the action id. Default `UnsupportedCapability` so a
    /// non-coordination adapter signals the gap rather than silently no-op.
    async fn action_create(
        &self,
        _ctx: &CallerContext,
        _action: &crate::models::Action,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #1709 Pillar 1 — fetch a coordination action by id. `Ok(None)` when
    /// the action does not exist. Default `UnsupportedCapability`.
    async fn action_get(
        &self,
        _ctx: &CallerContext,
        _id: &str,
    ) -> StoreResult<Option<crate::models::Action>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #1709 Pillar 1 — transition an action's state, enforcing the
    /// coordination state machine ([`crate::models::ActionState::can_transition_to`]).
    /// Sets `claimed_by` to the supplied value and bumps `updated_at` to
    /// `now` (epoch seconds). Returns the updated action. `NotFound` when the
    /// action does not exist; `InvalidInput` on an illegal transition edge.
    /// Default `UnsupportedCapability`.
    async fn action_transition(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _to: crate::models::ActionState,
        _claimed_by: Option<&str>,
        _now: i64,
    ) -> StoreResult<crate::models::Action> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #1718 Pillar-1 federation — **compare-and-swap** transition: apply
    /// `from → to` only when the action is still in `from`, atomically (the
    /// state guard is in the write predicate, not a separate read). The
    /// federation receive path uses this — not [`Self::action_transition`] —
    /// because the action state machine is non-monotonic (`Claimed → Pending`
    /// release is legal), so the target state alone is not a safe idempotency
    /// key for a replayed/out-of-order remote transition; the *expected source*
    /// state is the guard (#1718 H1). A CAS miss is a non-error
    /// [`crate::actions::CasOutcome::StateMismatch`] (safe no-op), not a failure.
    /// Default `UnsupportedCapability`.
    async fn action_transition_cas(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _from: crate::models::ActionState,
        _to: crate::models::ActionState,
        _claimed_by: Option<&str>,
        _now: i64,
    ) -> StoreResult<crate::sal_workflows::CasOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// `#10830` (`DIST-P1-4`) — atomic single-transaction leased transition:
    /// checks the live lease, authorizes `claimed_by` against `ctx`'s
    /// principal + lease holder, reads the action state & namespace, and
    /// applies the CAS in ONE transaction (closing the multi-tx TOCTOU race).
    async fn action_transition_leased(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _to: crate::models::ActionState,
        _claimed_by: Option<&str>,
        _now: i64,
    ) -> StoreResult<crate::sal_workflows::LeasedTransitionOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #4024 — the federation receive path's CAS: apply `t` and durably
    /// record its operation identity `(action_id, nonce)` in ONE transaction,
    /// so the identity is recorded **iff** the transition applied. An identity
    /// already recorded with the SAME op digest is
    /// [`crate::actions::RemoteCasOutcome::AlreadyApplied`] (the #1805 replay
    /// refusal, durable and exact); a DIFFERENT digest under the same identity
    /// is [`crate::actions::RemoteCasOutcome::IdentityConflict`] (F1, never a
    /// noop). Callers pass this ONLY for a signature-VERIFIED op (F2); a CAS miss, illegal edge
    /// or not-found writes nothing (the op stays applicable on a retry); a
    /// substrate error rolls both back.
    ///
    /// Default `UnsupportedCapability` — FAIL CLOSED: an adapter that cannot
    /// make the identity atomic with the CAS must not apply remote transitions
    /// at all, never fall back to a non-atomic record.
    async fn action_transition_cas_once(
        &self,
        _ctx: &CallerContext,
        _t: &crate::sal_workflows::RemoteTransition<'_>,
    ) -> StoreResult<crate::sal_workflows::RemoteCasOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #1709 Pillar 1 — list actions, optionally filtered by `namespace`
    /// and/or `state`, newest-`updated_at` first, capped at `limit`. Default
    /// `UnsupportedCapability`.
    async fn action_list(
        &self,
        _ctx: &CallerContext,
        _namespace: Option<&str>,
        _state: Option<crate::models::ActionState>,
        _limit: usize,
    ) -> StoreResult<Vec<crate::models::Action>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #1709 Pillar 1 — add a typed dependency-DAG edge between two actions.
    /// Idempotent: the `(from, to, edge_type)` primary key dedups a repeated
    /// declaration. Default `UnsupportedCapability`.
    async fn action_add_edge(
        &self,
        _ctx: &CallerContext,
        _from_action: &str,
        _to_action: &str,
        _edge_type: crate::models::EdgeType,
        _now: i64,
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #1709 Pillar 1 — every edge touching `action_id` (inbound + outbound
    /// union), for the per-node DAG view. Default `UnsupportedCapability`.
    async fn action_edges_for(
        &self,
        _ctx: &CallerContext,
        _action_id: &str,
    ) -> StoreResult<Vec<crate::models::ActionEdge>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #1709 §11.4 Pillar-1 FRONTIER — the ranked UNBLOCKED frontier: every
    /// pending action in `namespace` whose `requires` / `gated_by`
    /// prerequisites are all `done` and that no still-active `blocks` edge
    /// holds, ordered `priority DESC, created_at ASC` and capped at `limit`.
    /// Default `UnsupportedCapability`.
    async fn action_frontier(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
        _limit: usize,
    ) -> StoreResult<Vec<crate::models::Action>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #1709 §11.4 Pillar-1 FRONTIER — the single highest-ranked UNBLOCKED
    /// action a caller should pick up next (the top of the frontier query).
    /// When `agent_id` is `Some`, the candidate set is narrowed to actions
    /// with no owner OR owned by the caller. `Ok(None)` when the frontier is
    /// empty. Default `UnsupportedCapability`.
    async fn action_next(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
        _agent_id: Option<&str>,
    ) -> StoreResult<Option<crate::models::Action>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #1709 Pillar 1 — acquire a lease on an action. `Conflict` when a
    /// non-expired lease is held by a DIFFERENT holder; an expired lease (or
    /// the caller's own) is reclaimed. Sets `acquired_at` + `heartbeat_at` to
    /// `now`; `expires_at` is the caller-computed deadline. Default
    /// `UnsupportedCapability`.
    ///
    /// # Reachability at v1.0.0 (#2513) — MCP-stdio/sqlite-local, no HTTP surface
    ///
    /// This method and its siblings [`lease_renew`](Self::lease_renew) /
    /// [`lease_release`](Self::lease_release) / [`lease_get`](Self::lease_get) are
    /// a NODE-LOCAL, single-holder coordination primitive. At v1.0.0 the lease
    /// acquire/renew/release/get operations are surfaced on exactly ONE
    /// production path: the MCP stdio handlers
    /// ([`crate::mcp::tools::action::handle_lease_acquire`] et al.), which hold a
    /// bare `rusqlite::Connection` and call the `crate::actions::lease_*`
    /// free-functions directly — MCP stdio is structurally sqlite-only (#1675).
    /// There is deliberately NO HTTP lease route (unlike the FEDERATED
    /// coordination primitives — action-transition / signals / checkpoints —
    /// which got HTTP send surfaces under #1718/#2391 precisely because they
    /// fan out W-of-N; a single-holder lease does NOT federate — fanning an
    /// acquire to peers would split-brain the mutex).
    ///
    /// The consequence, and the whole of #2513: on a POSTGRES-backed daemon
    /// these four `PostgresStore` methods have **no production caller** — they
    /// are correct + live-PG-tested (#2310) forward-scaffolding, dormant until a
    /// pg-reachable lease wire surface is added. When one IS added, it MUST
    /// dispatch through THIS trait (`app.store.lease_acquire(...)`), never a
    /// direct `crate::actions::*` call, so BOTH backends are served — the exact
    /// SAL-routing discipline the L4/L2
    /// [`capture_turn_idempotent`](crate::store::MemoryStoreBatchEmbed::capture_turn_idempotent) /
    /// [`recover_turn_idempotent`](crate::store::MemoryStoreBatchEmbed::recover_turn_idempotent) methods
    /// already document. Contrast [`lease_sweep_expired`](Self::lease_sweep_expired),
    /// the one lease method that DOES have a pg production caller (the pg
    /// maintenance loop in `daemon_runtime`); it reclaims expired rows, so the
    /// pg `leases` table is maintained even while it is never written.
    async fn lease_acquire(
        &self,
        _ctx: &CallerContext,
        _action_id: &str,
        _holder: &str,
        _now: i64,
        _expires_at: i64,
    ) -> StoreResult<crate::models::Lease> {
        Err(StoreError::UnsupportedCapability {
            capability: "LEASES".to_string(),
        })
    }

    /// #1709 Pillar 1 — renew a lease the caller holds (extend `expires_at`,
    /// bump `heartbeat_at` to `now`). `NotFound` when no lease held by
    /// `holder` exists. Default `UnsupportedCapability`. See
    /// [`lease_acquire`](Self::lease_acquire) for the #2513 reachability note
    /// (MCP-stdio/sqlite-local; dormant on pg until an HTTP surface routes here).
    async fn lease_renew(
        &self,
        _ctx: &CallerContext,
        _action_id: &str,
        _holder: &str,
        _now: i64,
        _expires_at: i64,
    ) -> StoreResult<crate::models::Lease> {
        Err(StoreError::UnsupportedCapability {
            capability: "LEASES".to_string(),
        })
    }

    /// #1709 Pillar 1 — release a lease held by `holder`. Returns `true` when
    /// a row was removed. Default `UnsupportedCapability`. See
    /// [`lease_acquire`](Self::lease_acquire) for the #2513 reachability note
    /// (MCP-stdio/sqlite-local; dormant on pg until an HTTP surface routes here).
    async fn lease_release(
        &self,
        _ctx: &CallerContext,
        _action_id: &str,
        _holder: &str,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "LEASES".to_string(),
        })
    }

    /// #1709 Pillar 1 — the current lease on an action, if any. Default
    /// `UnsupportedCapability`. See [`lease_acquire`](Self::lease_acquire) for
    /// the #2513 reachability note (MCP-stdio/sqlite-local; dormant on pg until
    /// an HTTP surface routes here).
    async fn lease_get(
        &self,
        _ctx: &CallerContext,
        _action_id: &str,
    ) -> StoreResult<Option<crate::models::Lease>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LEASES".to_string(),
        })
    }

    /// #1709 Pillar 1 — reclaim (delete) every lease whose `expires_at <= now`,
    /// releasing the action for a fresh holder. Returns the count reclaimed.
    /// Driven by the [`crate::background::lease_sweep`] background loop. Default
    /// `UnsupportedCapability`.
    async fn lease_sweep_expired(&self, now: i64) -> StoreResult<usize> {
        let _ = now;
        Err(StoreError::UnsupportedCapability {
            capability: "LEASES".to_string(),
        })
    }

    /// `#10830` (`DIST-P1-4`) — audited lease-expiry reclaim returning both
    /// the reclaimed count and the `#2419`-requeued `(action_id, namespace)`
    /// list so callers can broadcast signed `ActionTransitionOp` updates.
    async fn lease_sweep_expired_requeued(
        &self,
        now: i64,
    ) -> StoreResult<(usize, Vec<crate::sal_workflows::RequeuedLeaseAction>)> {
        let n = self.lease_sweep_expired(now).await?;
        Ok((n, Vec::new()))
    }

    /// FBL-22 (v1.0.0) — sweep timed-out governance `pending_actions`: flip
    /// every `status='pending'` row whose age exceeds
    /// `COALESCE(default_timeout_seconds, default_secs)` to `status='expired'`
    /// (stamping `expired_at`), returning the `(id, namespace)` pairs marked so
    /// the caller can fan out a `pending_action_expired` lifecycle event per
    /// expired row. A non-positive `default_secs` disables the sweep entirely
    /// (operator escape hatch — parity with the sqlite guard) and returns an
    /// empty vec. The `status='pending'` predicate is re-checked under the
    /// transition so a concurrent `decide_pending_action` wins.
    ///
    /// This is the SAL twin of the sqlite-only rusqlite free fn
    /// [`crate::db::sweep_pending_action_timeouts`]: the postgres maintenance
    /// loop drives it against the pg corpus (the sqlite
    /// `spawn_pending_timeout_sweep_loop` binds the LOCAL sqlite `Db` mutex, so
    /// pre-FBL-22 a postgres daemon never expired its `pending_actions`). The
    /// `SqliteStore` impl delegates to that free fn; the `PostgresStore` impl is
    /// an `UPDATE ... RETURNING`. Default `UnsupportedCapability` so an
    /// in-memory / test adapter round-trips cleanly.
    async fn sweep_pending_action_timeouts(
        &self,
        _default_secs: i64,
    ) -> StoreResult<Vec<(String, String)>> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_PENDING_TIMEOUT".to_string(),
        })
    }

    /// #1709 Pillar 1 — send a signal, optionally Ed25519-signed (the v60
    /// `signals` table). Returns the resolved attestation level — mirrors the
    /// `MemoryStore::link_signed` contract: when `keypair` is `Some(kp)` AND
    /// `kp.can_sign()`, the signal's immutable content is CBOR-canonicalised
    /// and signed, the 64-byte signature + 32-byte public key are persisted,
    /// and `"self_signed"` is returned. Otherwise the signal lands verbatim
    /// (`signature` / `sender_pubkey` as supplied — empty for an unsigned
    /// send) and `"unsigned"` is returned.
    ///
    /// # Invariant (#4026)
    ///
    /// An `Err` means no row was stored, modulo the PostgreSQL ambiguous-commit
    /// residual documented on `apply_remote_signal`
    /// (a dropped acknowledgement can return `Err` with the row stored; the refund
    /// then under-charges by one signal). Its callers refund their quota
    /// pre-charge on `Err`. A future insert-if-absent
    /// override must report `rows_affected == 0` as
    /// [`crate::store::RemoteSignalApply::AlreadyPresent`] (see that type), never as stored.
    ///
    /// Default `UnsupportedCapability`.
    async fn signal_send(
        &self,
        _ctx: &CallerContext,
        _signal: &crate::models::Signal,
        _keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<&'static str> {
        Err(StoreError::UnsupportedCapability {
            capability: "SIGNALS".to_string(),
        })
    }

    /// #1709 Pillar 1 — fetch a signal by id. `Ok(None)` when the signal does
    /// not exist. Default `UnsupportedCapability`.
    async fn signal_get(
        &self,
        _ctx: &CallerContext,
        _id: &str,
    ) -> StoreResult<Option<crate::models::Signal>> {
        Err(StoreError::UnsupportedCapability {
            capability: "SIGNALS".to_string(),
        })
    }

    /// #1709 Pillar 1 — a namespace inbox, newest-first, capped at `limit`.
    /// When `to_agent` is `Some`, returns both direct messages and broadcasts
    /// (`to_agent IS NULL`); when `None`, returns every signal in the
    /// namespace. Default `UnsupportedCapability`.
    async fn signal_inbox(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
        _to_agent: Option<&str>,
        _limit: usize,
    ) -> StoreResult<Vec<crate::models::Signal>> {
        Err(StoreError::UnsupportedCapability {
            capability: "SIGNALS".to_string(),
        })
    }

    /// #1709 Pillar 1 — every signal sharing `correlation_id`, oldest-first
    /// (thread order). Default `UnsupportedCapability`.
    async fn signal_thread(
        &self,
        _ctx: &CallerContext,
        _correlation_id: &str,
    ) -> StoreResult<Vec<crate::models::Signal>> {
        Err(StoreError::UnsupportedCapability {
            capability: "SIGNALS".to_string(),
        })
    }

    /// #1709 Pillar 1 — stamp `acknowledged_at` on a signal once. Returns
    /// `true` when this call set the timestamp, `false` when it was already
    /// acknowledged (or no row matched). Default `UnsupportedCapability`.
    async fn signal_ack(&self, _ctx: &CallerContext, _id: &str, _now: i64) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "SIGNALS".to_string(),
        })
    }

    /// #1709 Pillar 1 — create a checkpoint (the v61 `checkpoints` table,
    /// conditional coordination gates whose resolution is Ed25519-attested).
    /// The `signature` / `resolver_pubkey` byte vectors on `cp` are persisted
    /// verbatim — empty for an unattested (pre-resolution) checkpoint. Returns
    /// the checkpoint id. Default `UnsupportedCapability`.
    async fn checkpoint_create(
        &self,
        _ctx: &CallerContext,
        _cp: &crate::models::Checkpoint,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_CHECKPOINTS.to_string(),
        })
    }

    /// #1709 Pillar 1 — fetch a checkpoint by id. `Ok(None)` when the
    /// checkpoint does not exist. Default `UnsupportedCapability`.
    async fn checkpoint_get(
        &self,
        _ctx: &CallerContext,
        _id: &str,
    ) -> StoreResult<Option<crate::models::Checkpoint>> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_CHECKPOINTS.to_string(),
        })
    }

    /// #1709 Pillar 1 — list a namespace's checkpoints, newest-first, capped
    /// at `limit`. When `state` is `Some`, narrows to that lifecycle state;
    /// when `None`, returns every checkpoint in the namespace. Default
    /// `UnsupportedCapability`.
    async fn checkpoint_list(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
        _state: Option<crate::models::CheckpointState>,
        _limit: usize,
    ) -> StoreResult<Vec<crate::models::Checkpoint>> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_CHECKPOINTS.to_string(),
        })
    }

    /// #1709 Pillar 1 — resolve a checkpoint: set state + `resolved_by` +
    /// `resolution` + `resolution_note` + `resolved_at`.
    ///
    /// #2995 — FIRST-RESOLUTION-WINS: the write fires ONLY while the checkpoint
    /// is still `pending`, so an already-resolved separation-of-duties freeze
    /// anchor can never be silently overwritten. Returns
    /// [`crate::checkpoints::ResolveOutcome`]: `Resolved` (this call won the
    /// pending→resolved transition), `NotFound` (no such id), or `Conflict`
    /// (already resolved locally — the prior verdict + attestation is kept and
    /// this resolve refused).
    ///
    /// When `keypair` is `Some(kp)` AND `kp.can_sign()`, the resolved row's
    /// canonical RESOLUTION (the separation-of-duties attestation) is
    /// Ed25519-signed and the 64-byte signature + 32-byte resolver public key
    /// are persisted into the `signature` / `resolver_pubkey` columns in the
    /// same write — mirroring the [`Self::signal_send`] signed path. A
    /// `None` (or public-only) keypair leaves the attestation columns empty
    /// (unattested), so [`crate::checkpoints::verify`] returns `false` for that
    /// row. Default `UnsupportedCapability`.
    async fn checkpoint_resolve(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _state: crate::models::CheckpointState,
        _resolved_by: &str,
        _resolution: Option<&str>,
        _resolution_note: Option<&str>,
        _resolved_at: i64,
        _keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<crate::sal_workflows::ResolveOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_CHECKPOINTS.to_string(),
        })
    }

    /// #1709 Pillar 1 — query a namespace's checkpoints narrowed by an
    /// optional `condition_type` AND an optional `state`, newest-first, capped
    /// at `limit`. Default `UnsupportedCapability`.
    async fn checkpoint_query(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
        _condition_type: Option<crate::models::ConditionType>,
        _state: Option<crate::models::CheckpointState>,
        _limit: usize,
    ) -> StoreResult<Vec<crate::models::Checkpoint>> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_CHECKPOINTS.to_string(),
        })
    }

    /// #1709 Pillar 1 — create a routine (the v62 `routines` table,
    /// parameterised action+edge templates that can be frozen into an
    /// immutable, regulatory-hold form). The `signature` / `signer_pubkey`
    /// byte vectors on `r` are persisted verbatim — empty for an unfrozen
    /// (Draft) routine. Returns the routine id. Default `UnsupportedCapability`.
    async fn routine_create(
        &self,
        _ctx: &CallerContext,
        _r: &crate::models::Routine,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "ROUTINES".to_string(),
        })
    }

    /// #1709 Pillar 1 — fetch a routine by id. `Ok(None)` when the routine
    /// does not exist. Default `UnsupportedCapability`.
    async fn routine_get(
        &self,
        _ctx: &CallerContext,
        _id: &str,
    ) -> StoreResult<Option<crate::models::Routine>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ROUTINES".to_string(),
        })
    }

    /// #1709 Pillar 1 — list a namespace's routines, newest-first, capped at
    /// `limit`. When `state` is `Some`, narrows to that lifecycle state; when
    /// `None`, returns every routine in the namespace. Default
    /// `UnsupportedCapability`.
    async fn routine_list(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
        _state: Option<crate::models::RoutineState>,
        _limit: usize,
    ) -> StoreResult<Vec<crate::models::Routine>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ROUTINES".to_string(),
        })
    }

    /// #1709 Pillar 1 — freeze a routine (Draft → Frozen, sets `frozen_at`).
    /// Idempotent on an already-frozen routine (the `frozen_at` is left
    /// as-is). Returns the routine, or `None` when the id does not exist.
    ///
    /// When `keypair` is `Some(kp)` AND `kp.can_sign()`, the frozen routine's
    /// Ed25519 FREEZE-ATTESTATION (over the immutable frozen template) is signed
    /// and the `signature` + `signer_pubkey` columns are persisted. A `None`
    /// (or public-only) keypair leaves the attestation columns empty
    /// (unattested), so [`crate::routines::verify`] returns `false` for that
    /// row. Default `UnsupportedCapability`.
    async fn routine_freeze(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _frozen_at: i64,
        _keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<Option<crate::models::Routine>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ROUTINES".to_string(),
        })
    }

    /// Atomically materialise a frozen routine into guarded, quota-charged actions
    /// and edges. Failure leaves no partial DAG or storage charge.
    async fn routine_materialize(
        &self,
        _ctx: &CallerContext,
        _routine_id: &str,
        _arguments: &serde_json::Value,
    ) -> StoreResult<Vec<String>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ROUTINES".to_string(),
        })
    }

    /// #1709 Pillar 1 — create a routine run (the v62 `routine_runs` table,
    /// one materialisation of a routine under a concrete argument binding).
    /// Returns the run id. Default `UnsupportedCapability`.
    async fn routine_run_create(
        &self,
        _ctx: &CallerContext,
        _run: &crate::models::RoutineRun,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "ROUTINES".to_string(),
        })
    }

    /// #1709 Pillar 1 — fetch a routine run by id. `Ok(None)` when the run
    /// does not exist. Default `UnsupportedCapability`.
    async fn routine_run_get(
        &self,
        _ctx: &CallerContext,
        _id: &str,
    ) -> StoreResult<Option<crate::models::RoutineRun>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ROUTINES".to_string(),
        })
    }

    /// #1709 Pillar 1 — list a routine's runs, newest-first (by `started_at`),
    /// capped at `limit`. Default `UnsupportedCapability`.
    async fn routine_runs_for(
        &self,
        _ctx: &CallerContext,
        _routine_id: &str,
        _limit: usize,
    ) -> StoreResult<Vec<crate::models::RoutineRun>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ROUTINES".to_string(),
        })
    }

    /// #1709 Pillar 1 — advance a run's lifecycle: set `state` plus, when
    /// `Some`, `finished_at` / `created_action_ids` / `error` (a `None`
    /// argument leaves that column untouched). Returns the updated run, or
    /// `None` when the id does not exist. Default `UnsupportedCapability`.
    async fn routine_run_set_state(
        &self,
        _ctx: &CallerContext,
        _run_id: &str,
        _state: crate::models::RoutineRunState,
        _finished_at: Option<i64>,
        _created_action_ids: Option<&serde_json::Value>,
        _error: Option<&str>,
    ) -> StoreResult<Option<crate::models::RoutineRun>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ROUTINES".to_string(),
        })
    }

    /// `#10830` (`PERF/DIST-P2-4`) — SAL webhook dead-letter queue record
    /// persistence (SQLite + PostgreSQL parity). Persists a failed webhook
    /// delivery into the backend's `subscription_dlq` table subject to the
    /// per-subscription depth cap (`1_000` rows). Returns `Ok(true)` when
    /// inserted and `Ok(false)` when refused by the per-subscription cap.
    #[allow(clippy::too_many_arguments)]
    async fn record_subscription_dlq(
        &self,
        _ctx: &CallerContext,
        _subscription_id: &str,
        _correlation_id: &str,
        _event_type: &str,
        _payload_json: &str,
        _retry_count: i32,
        _last_error: &str,
        _first_failed_at: &str,
        _last_failed_at: &str,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "SUBSCRIPTION_DLQ".to_string(),
        })
    }

    /// `#10830` (`PERF/DIST-P2-4`) — SAL webhook DLQ listing (optionally
    /// filtered by `subscription_id`), returning JSON entries ordered by `id`.
    async fn list_subscription_dlq_json(
        &self,
        _ctx: &CallerContext,
        _subscription_id: Option<&str>,
    ) -> StoreResult<Vec<serde_json::Value>> {
        Err(StoreError::UnsupportedCapability {
            capability: "SUBSCRIPTION_DLQ".to_string(),
        })
    }

    /// `#10842` — create a signed, immediately-resolved lossless chat-compaction
    /// snapshot anchor in the `checkpoints` table (zero schema migration),
    /// fingerprinting referenced memories and the current `signed_events` head.
    async fn compaction_anchor_create(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
        _title: &str,
        _input: &crate::models::compaction_anchor::CompactionSnapshotInput,
        _keypair: Option<&ai_memory_security::identity::keypair::AgentKeypair>,
    ) -> StoreResult<crate::models::compaction_anchor::CompactionAnchorCreated> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_CHECKPOINTS.to_string(),
        })
    }

    /// `#10842` — deterministically verify a compaction snapshot anchor against
    /// live substrate state (`memories`, `memory_links`, `forget_tombstones`,
    /// `signed_events`), returning the formal 4-way continuity verdict.
    async fn compaction_anchor_verify(
        &self,
        _ctx: &CallerContext,
        _anchor_id: &str,
        _caller: Option<&str>,
        _expected_pubkey: Option<&[u8; 32]>,
        _require_offbox_witness: bool,
    ) -> StoreResult<crate::models::compaction_anchor::ContinuityVerificationReport> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_CHECKPOINTS.to_string(),
        })
    }

    /// `#10841` — read live `signed_events` head, genesis `db_id`, chain
    /// verification status, and optional historical row hash at `anchored_seq`
    /// for off-box witness push & verification.
    async fn read_witness_db_snapshot(
        &self,
        _anchored_seq: Option<i64>,
        _audit_pubkey: Option<&ed25519_dalek::VerifyingKey>,
    ) -> StoreResult<ai_memory_security::signed_events::witness_push::WitnessDbSnapshot> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_CHECKPOINTS.to_string(),
        })
    }
}
