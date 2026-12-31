// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `SqliteStore` governance domain implementation.

use crate::db;
use crate::quotas::{self, QuotaStatus};
use crate::store::{CallerContext, StoreError, StoreResult};

use super::SqliteStore;
use super::errors::{box_err, models_governed_action};
use super::owner_gate::{approve_for_ctx, execute_owner_gate};

impl SqliteStore {
    pub(super) async fn pending_decide_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
        approve: bool,
        decided_by: &str,
    ) -> StoreResult<bool> {
        let id = id.to_string();
        let decided_by = decided_by.to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            let decided_by = decided_by.as_str();
            db::decide_pending_action(conn, id, approve, decided_by).map_err(box_err)
        })
        .await
    }

    pub(super) async fn get_pending_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<crate::models::PendingAction>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            db::get_pending_action(conn, id).map_err(box_err)
        })
        .await
    }

    /// v1.0.0 #3474 — thin delegate to the sqlite `pending_actions` INSERT.
    pub(super) async fn queue_pending_action_impl(
        &self,
        _ctx: &CallerContext,
        action: crate::store::GovernedAction,
        namespace: &str,
        memory_id: Option<&str>,
        requested_by: &str,
        payload: &serde_json::Value,
    ) -> StoreResult<String> {
        let namespace = namespace.to_string();
        let memory_id = memory_id.map(str::to_string);
        let requested_by = requested_by.to_string();
        let payload = payload.clone();
        self.with_write(move |conn| {
            let namespace = namespace.as_str();
            let memory_id = memory_id.as_deref();
            let requested_by = requested_by.as_str();
            let payload = &payload;
            db::queue_pending_action(
                conn,
                models_governed_action(action),
                namespace,
                memory_id,
                requested_by,
                payload,
            )
            .map_err(box_err)
        })
        .await
    }

    pub(super) async fn set_namespace_standard_impl(
        &self,
        ctx: &CallerContext,
        namespace: &str,
        standard_id: &str,
        parent: Option<&str>,
    ) -> StoreResult<()> {
        let ctx = ctx.clone();
        let namespace = namespace.to_string();
        let standard_id = standard_id.to_string();
        let parent = parent.map(str::to_string);
        self.with_write(move |conn| {
            let ctx = &ctx;
            let namespace = namespace.as_str();
            let standard_id = standard_id.as_str();
            let parent = parent.as_deref();
            // #3758 — the REBIND gate: the standard CURRENTLY bound decides, through
            // the same predicate CLEAR uses. Pre-fix this adapter discarded `ctx`
            // and any trait-routed caller could replace another tenant's
            // governance standard. Owner read + upsert in ONE WriteTxn (the #3237
            // item 5 TOCTOU discipline of the CLEAR twin).
            let write_txn = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            // #4356 — plus the ancestor-owner gate on a first bind (shared verdict).
            crate::storage::ns_standard_ancestor::set_admission_conn(
                conn,
                ctx.effective_principal(),
                ctx.bypass_visibility,
                namespace,
            )
            .map_err(|r| crate::store::set_refusal_to_store_err(r, namespace))?;
            db::set_namespace_standard(conn, namespace, standard_id, parent).map_err(|e| {
                // #4492 — the bind-time chain-depth refusal is typed input, not a
                // backend fault (byte-identical to the postgres adapter).
                if crate::storage::bind_chain_depth::is_bind_chain_over_depth(&e) {
                    StoreError::InvalidInput {
                        detail: crate::governance::bind_chain_depth::BIND_CHAIN_OVER_DEPTH
                            .to_string(),
                    }
                } else {
                    box_err(e)
                }
            })?;
            write_txn.commit().map_err(box_err)
        })
        .await
    }

    pub(super) async fn namespace_governing_ancestor_impl(
        &self,
        namespace: &str,
    ) -> StoreResult<crate::ns_standard_ancestor::GoverningAncestor> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            crate::storage::ns_standard_ancestor::governing_ancestor_binding(conn, namespace)
                .map_err(box_err)
        })
        .await
    }

    pub(super) async fn clear_namespace_standard_impl(
        &self,
        ctx: &CallerContext,
        namespace: &str,
    ) -> StoreResult<bool> {
        let ctx = ctx.clone();
        let namespace = namespace.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let namespace = namespace.as_str();
            // #3176 — SAL-level #1777 owner gate + #2545 fail-closed
            // unresolvable-standard refusal, the sqlite mirror of the postgres
            // twin. Pre-fix this adapter DISCARDED `ctx` and went straight to the
            // bare `DELETE FROM namespace_meta`: the gate existed only on the MCP
            // (`handle_namespace_clear_standard`) and postgres surfaces, so a
            // trait-routed sqlite caller could DISARM the governance standard
            // protecting every memory in another tenant's namespace — an
            // un-bind primitive postgres refuses. Clearing a standard reverts the
            // namespace to permissive allow-on-silence, so it is gated exactly
            // like SETTING one.
            //
            // The DECISION (and both refusal strings) live in
            // `crate::store::authorize_clear_namespace_standard`; this adapter
            // only reads the three-state binding, mirroring the postgres reads
            // one-for-one so the two cannot classify the same row differently.
            // `CAST(... AS TEXT)` is the sqlite analogue of postgres' `->>`
            // (both yield the unquoted scalar as text, NULL-preserving) so a
            // non-string `agent_id` cannot become a hard decode error on one
            // backend and a value on the other.
            // Fable #3237 item 5 — owner read + DELETE in ONE WriteTxn so a
            // concurrent SET cannot sneak a foreign standard in between the
            // check and the act (TOCTOU).
            let write_txn = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            if !ctx.bypass_visibility {
                // #3758 — the read is the ONE sqlite binding reader, shared with
                // the SET gate above and the MCP funnel.
                let binding = db::namespace_standard_binding(conn, namespace).map_err(box_err)?;
                crate::store::authorize_clear_namespace_standard(ctx, namespace, &binding)?;
            }
            let cleared = db::clear_namespace_standard(conn, namespace).map_err(box_err)?;
            write_txn.commit().map_err(box_err)?;
            Ok(cleared)
        })
        .await
    }

    pub(super) async fn get_namespace_standard_impl(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
    ) -> StoreResult<Option<(String, Option<String>)>> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            // db::get_namespace_standard returns the standard memory + parent
            // — we only need the (standard_id, parent_namespace) tuple here.
            let mut stmt = conn
                .prepare(
                    "SELECT standard_id, parent_namespace FROM namespace_meta WHERE namespace = ?1",
                )
                .map_err(box_err)?;
            // #2503 — `standard_id` is NULLABLE and a SEVERED row (its standard
            // memory reaped; see `storage::sever_namespace_standards`) holds NULL.
            // Decoding it as a non-nullable `String` made every severed row a
            // hard `Err` out of this method — i.e. a 5xx on the HTTP surface for a
            // state the substrate now creates deliberately. Decode as `Option` and
            // collapse NULL to "no standard bound", which is what a severed row
            // means and what the sqlite free-function `db::get_namespace_standard`
            // already reports; the postgres twin does the same, so the two
            // backends agree.
            let mut rows = stmt
                .query_map(rusqlite::params![namespace], |row| {
                    Ok((
                        row.get::<_, Option<String>>(0)?,
                        row.get::<_, Option<String>>(1)?,
                    ))
                })
                .map_err(box_err)?;
            match rows.next() {
                Some(Ok((Some(standard_id), parent))) => Ok(Some((standard_id, parent))),
                Some(Ok((None, _))) => Ok(None),
                Some(Err(e)) => Err(box_err(e)),
                None => Ok(None),
            }
        })
        .await
    }

    pub(super) async fn get_namespace_standard_state_impl(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
    ) -> StoreResult<crate::store::traits::NamespaceStandardState> {
        use crate::store::traits::NamespaceStandardState;
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT standard_id, parent_namespace FROM namespace_meta WHERE namespace = ?1",
                )
                .map_err(box_err)?;
            let mut rows = stmt
                .query_map(rusqlite::params![namespace.as_str()], |row| {
                    Ok((
                        row.get::<_, Option<String>>(0)?,
                        row.get::<_, Option<String>>(1)?,
                    ))
                })
                .map_err(box_err)?;
            match rows.next() {
                Some(Ok((Some(standard_id), parent_namespace))) => {
                    Ok(NamespaceStandardState::Bound {
                        standard_id,
                        parent_namespace,
                    })
                }
                Some(Ok((None, parent_namespace))) => {
                    Ok(NamespaceStandardState::Severed { parent_namespace })
                }
                Some(Err(e)) => Err(box_err(e)),
                None => Ok(NamespaceStandardState::Unbound),
            }
        })
        .await
    }

    // v0.7.0 Wave-3 Continuation 3 — lifecycle write paths for sqlite.
    // Delegates to the legacy `db::*` free functions so behaviour is
    // byte-identical to the pre-Wave-3 sqlite path.

    pub(super) async fn build_namespace_chain_impl(
        &self,
        namespace: &str,
    ) -> StoreResult<Vec<String>> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            Ok(db::build_namespace_chain(conn, namespace))
        })
        .await
    }

    pub(super) async fn resolve_governance_policy_impl(
        &self,
        namespace: &str,
    ) -> StoreResult<Option<crate::models::GovernancePolicy>> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            // #4043 — a read fault propagates (postgres parity); it is never `None`.
            db::resolve_governance_policy(conn, namespace).map_err(box_err)
        })
        .await
    }

    pub(super) async fn resolve_require_approval_above_depth_impl(
        &self,
        namespace: &str,
    ) -> StoreResult<Option<u32>> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            db::resolve_require_approval_above_depth(conn, namespace).map_err(box_err)
        })
        .await
    }

    pub(super) async fn governance_approve_with_consensus_impl(
        &self,
        ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<crate::store::ApproveOutcome> {
        let ctx = ctx.clone();
        let pending_id = pending_id.to_string();
        let approver_agent_id = approver_agent_id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let pending_id = pending_id.as_str();
            let approver_agent_id = approver_agent_id.as_str();
            // #1796 (5-agent vote 4d3ea1c5) — the SAL trait is the store-backed
            // (multi-tenant daemon) surface; enforce the Human-arm self-approval
            // gate UNCONDITIONALLY for behavioural parity with the postgres trait
            // impl (`governance_approve_with_consensus`, #1793). The single-operator
            // opt-in lives only on the MCP/CLI free-fn direct callers.
            let outcome = approve_for_ctx(conn, ctx, pending_id, approver_agent_id)?;
            // Translate the db-layer ApproveOutcome → SAL ApproveOutcome.
            let sal_outcome = match outcome {
                db::ApproveOutcome::Approved => crate::store::ApproveOutcome::Approved,
                db::ApproveOutcome::Pending { votes, quorum } => {
                    crate::store::ApproveOutcome::Pending { votes, quorum }
                }
                // #1620 — typed not-found maps to StoreError::NotFound so
                // the HTTP layer 404s, byte-parity with the postgres
                // adapter's get_pending(None) arm.
                db::ApproveOutcome::NotFound => {
                    return Err(crate::store::StoreError::NotFound {
                        id: pending_id.to_string(),
                    });
                }
                db::ApproveOutcome::Rejected(reason) => {
                    crate::store::ApproveOutcome::Rejected(reason)
                }
            };
            Ok(sal_outcome)
        })
        .await
    }

    pub(super) async fn is_registered_agent_impl(&self, agent_id: &str) -> StoreResult<bool> {
        let agent_id = agent_id.to_string();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            // #3182 — PROPAGATE. `db::is_registered_agent` used to swallow every
            // rusqlite error into `false`, so a dropped/locked/corrupt `memories`
            // table answered "this agent is not registered" — a benign-looking
            // answer that feeds the governance `Registered` level and the
            // pending-action approver gates, and that the postgres twin reports as
            // an error. A substrate fault must not be indistinguishable from a
            // negative registration lookup.
            db::is_registered_agent(conn, agent_id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn enforce_governance_action_impl(
        &self,
        action: crate::store::GovernedAction,
        namespace: &str,
        agent_id: &str,
        memory_id: Option<&str>,
        memory_owner: Option<&str>,
        payload: &serde_json::Value,
        capability: Option<&crate::governance::capability::CapabilityToken>,
    ) -> StoreResult<crate::models::GovernanceDecision> {
        let db_action = match action {
            crate::store::GovernedAction::Store => crate::models::GovernedAction::Store,
            crate::store::GovernedAction::Delete => crate::models::GovernedAction::Delete,
            crate::store::GovernedAction::Promote => crate::models::GovernedAction::Promote,
            // v0.7.0 L1-8: Reflect is gated by require_approval_above_depth
            // in the MCP handler; map to Store-level for conservative
            // fallback enforcement if called through this path.
            crate::store::GovernedAction::Reflect => crate::models::GovernedAction::Reflect,
        };
        let namespace = namespace.to_string();
        let agent_id = agent_id.to_string();
        let memory_id = memory_id.map(str::to_string);
        let memory_owner = memory_owner.map(str::to_string);
        let payload = payload.clone();
        let capability = capability.cloned();
        self.with_write(move |conn| {
            let namespace = namespace.as_str();
            let agent_id = agent_id.as_str();
            let memory_id = memory_id.as_deref();
            let memory_owner = memory_owner.as_deref();
            let payload = &payload;
            let capability = capability.as_ref();
            // v0.9.0 G10.1 (#1827) — `capability` threads straight into
            // `db::enforce_governance`, whose Enforce arm applies the
            // capability grant joiner (`governance::capability::apply_at_gate`)
            // — the same single wiring hook the postgres adapter calls, so the
            // two backends cannot drift.
            db::enforce_governance(
                conn,
                db_action,
                namespace,
                agent_id,
                memory_id,
                memory_owner,
                payload,
                capability,
            )
            .map_err(box_err)
        })
        .await
    }

    // -------- v0.7.0 Wave-3 Continuation 6 — quota + verify-link ---------

    /// #3181 — REAL sqlite quota gate. The trait default is a silent no-op
    /// `Ok(())`, documented as safe because "non-postgres adapters … enforce
    /// at the handler layer (sqlite)" — true for the HTTP/MCP handlers (which
    /// call `quotas::check_and_record`) but NOT for a TRAIT-routed caller,
    /// which got no quota gate at all while the postgres twin enforced one.
    ///
    /// Delegates to `quotas::check_memory_quota`, the read-only multi-row twin
    /// of the postgres arithmetic (day-rolled daily counter, cumulative
    /// storage bytes, defaults when no row exists yet), and maps the typed
    /// breach onto the SAME `StoreError::QuotaExceeded` envelope postgres
    /// returns so the 429 wire shape is byte-identical across backends.
    ///
    /// An empty/anonymous principal is UNCHARGED, mirroring both the postgres
    /// twin and the sqlite handler's skip-on-empty.
    pub(super) async fn check_memory_quota_impl(
        &self,
        ctx: &CallerContext,
        namespace: &str,
        additional_count: i64,
        additional_bytes: i64,
    ) -> StoreResult<()> {
        if ctx.agent_id.is_empty() {
            return Ok(());
        }
        let agent_id = ctx.agent_id.clone();
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            match quotas::check_memory_quota(
                conn,
                &agent_id,
                namespace,
                additional_count,
                additional_bytes,
            ) {
                Ok(()) => Ok(()),
                Err(quotas::QuotaCheckError::Quota(q)) => Err(StoreError::QuotaExceeded {
                    agent_id: q.agent_id,
                    namespace: q.namespace,
                    limit: q.limit.as_str().to_string(),
                    current: q.current,
                    max: q.max,
                }),
                Err(quotas::QuotaCheckError::Sql(e)) => Err(box_err(e)),
            }
        })
        .await
    }

    pub(super) async fn quota_status_impl(&self, agent_id: &str) -> StoreResult<QuotaStatus> {
        // v0.7.0 #1156 — SAL trait keeps the legacy single-arg shape;
        // the rollup view is the agent-wide aggregate so postgres-
        // backed callers see the same response shape pre-#1156
        // returned. Callers that want a single-`(agent, namespace)`
        // row land on the new `quota_status_ns` SAL method (added in
        // the same change so wire shape parity holds across adapters).
        // Note: `get_aggregate_status` materialises a default row via
        // `ensure_row` when absent, so this must run on the writer connection.
        let agent_id = agent_id.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            crate::storage::quotas_sqlite::get_aggregate_status(conn, agent_id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn quota_status_ns_impl(
        &self,
        agent_id: &str,
        namespace: &str,
    ) -> StoreResult<QuotaStatus> {
        // `quotas::get_status` calls `ensure_row` (may INSERT default row),
        // so this must run on the writer connection.
        let agent_id = agent_id.to_string();
        let namespace = namespace.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            let namespace = namespace.as_str();
            crate::storage::quotas_sqlite::get_status(conn, agent_id, namespace).map_err(box_err)
        })
        .await
    }

    /// FBL-12 residual (#2378) — delegate to the existing rusqlite
    /// `crate::quotas::charge_update_growth` so both backends share
    /// semantics. (The sqlite HTTP `PUT /memories/{id}` branch already
    /// charges via the rusqlite conn directly; this trait impl exists for
    /// cross-adapter completeness so any future trait-routed caller gets
    /// the same enforcement.) The `QuotaCheckError` variants map to the
    /// same typed `StoreError` shapes the postgres impl returns.
    pub(super) async fn charge_update_growth_impl(
        &self,
        _ctx: &CallerContext,
        owner: &str,
        ns: &str,
        old_bytes: i64,
        new_bytes: i64,
    ) -> StoreResult<i64> {
        if owner.is_empty() {
            return Ok(0);
        }
        let owner = owner.to_string();
        let ns = ns.to_string();
        self.with_write(move |conn| {
            let owner = owner.as_str();
            let ns = ns.as_str();
            match crate::storage::quotas_sqlite::charge_update_growth(
                conn, owner, ns, old_bytes, new_bytes,
            ) {
                Ok(delta) => Ok(delta),
                Err(quotas::QuotaCheckError::Quota(qe)) => Err(StoreError::QuotaExceeded {
                    agent_id: qe.agent_id,
                    namespace: qe.namespace,
                    limit: qe.limit.as_str().to_string(),
                    current: qe.current,
                    max: qe.max,
                }),
                Err(quotas::QuotaCheckError::Sql(e)) => Err(box_err(e)),
            }
        })
        .await
    }

    pub(super) async fn quota_status_list_impl(&self) -> StoreResult<Vec<QuotaStatus>> {
        self.with_read(move |conn| quotas::list_status(conn, None).map_err(box_err))
            .await
    }

    pub(super) async fn quota_status_list_ns_impl(
        &self,
        namespace: &str,
    ) -> StoreResult<Vec<QuotaStatus>> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            quotas::list_status(conn, Some(namespace)).map_err(box_err)
        })
        .await
    }

    /// #3064 lane L-PGP family F3 — delegates to the sqlite SSOT
    /// `crate::confidence::calibrate::calibrate_from_shadow`, so the wire
    /// bytes on this backend are what `memory_calibrate_confidence` emits
    /// (bounded-window refusal, two-pass streaming aggregation,
    /// `recall_outcome` backfill on the admin sweep, and all).
    ///
    /// v1.0.0 #3507 — `ctx` selects the audience through the SHARED
    /// [`CallerContext::calibration_audience`], the same helper the postgres
    /// adapter calls, so the caller gate cannot drift between backends. An
    /// unusable principal is refused as `InvalidInput`, never widened.
    pub(super) async fn calibrate_confidence_report_impl(
        &self,
        ctx: &CallerContext,
        days: i64,
        now: chrono::DateTime<chrono::Utc>,
    ) -> StoreResult<crate::confidence::calibrate::CalibrationReport> {
        let audience = ctx
            .calibration_audience()
            .map_err(|detail| StoreError::InvalidInput { detail })?;
        self.with_write(move |conn| {
            crate::confidence::calibrate::calibrate_from_shadow(conn, days, now, &audience)
                .map_err(box_err)
        })
        .await
    }

    pub(super) async fn list_pending_actions_impl(
        &self,
        status: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::PendingAction>> {
        let status = status.map(str::to_string);
        self.with_read(move |conn| {
            let status = status.as_deref();
            db::list_pending_actions(conn, status, limit).map_err(box_err)
        })
        .await
    }

    /// FX-C2-batch5 — SqliteStore override of the default
    /// `execute_pending_action` (which returned `UnsupportedCapability`).
    /// Delegates to the canonical sqlite primitive `db::execute_pending_action`
    /// so the SAL trait is the canonical execute surface across backends.
    ///
    /// #8564 — the delete and tier-bump arms run under the REQUESTER's
    /// owner gate ([`execute_owner_gate`]), the SQLite twin of the
    /// Postgres arms (f30c81a7f): another agent's row and an unstamped
    /// row are refused `PermissionDenied` and left untouched.
    pub(super) async fn execute_pending_action_impl(
        &self,
        ctx: &CallerContext,
        pending_id: &str,
    ) -> StoreResult<Option<String>> {
        let ctx = ctx.clone();
        let pending_id = pending_id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let pending_id = pending_id.as_str();
            let gate = |conn: &rusqlite::Connection,
                        pa: &crate::models::PendingAction,
                        mid: &str,
                        arm: db::ExecuteArm|
             -> anyhow::Result<()> {
                execute_owner_gate(conn, ctx, pa, mid, arm).map_err(anyhow::Error::new)
            };
            db::execute_pending_action_gated(conn, pending_id, Some(&gate)).map_err(|e| {
                if let Some(se) = e.downcast_ref::<db::StorageError>() {
                    match se {
                        db::StorageError::PendingReplayAdmissionDenied {
                            pending_id,
                            reason,
                            ..
                        } => {
                            return StoreError::PermissionDenied {
                                action: crate::store::EXECUTE_PENDING_ACTION.to_string(),
                                target: pending_id.clone(),
                                reason: reason.clone(),
                            };
                        }
                        db::StorageError::MemoryNotFound { id, .. } => {
                            return StoreError::NotFound { id: id.clone() };
                        }
                        _ => {}
                    }
                }
                e.downcast::<StoreError>().unwrap_or_else(box_err)
            })
        })
        .await
    }

    /// #4025 — the federated approve-then-effect unit (see
    /// `db::approve_execute_pending_action`): the approval commits only after
    /// the effect landed. Store-backed surface ⇒ the Http eligibility posture,
    /// parity with `approve_with_approver_type` above.
    pub(super) async fn approve_execute_pending_action_impl(
        &self,
        _ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<crate::storage::FederatedApproveOutcome> {
        let pending_id = pending_id.to_string();
        let approver_agent_id = approver_agent_id.to_string();
        self.with_write(move |conn| {
            let pending_id = pending_id.as_str();
            let approver_agent_id = approver_agent_id.as_str();
            db::approve_execute_pending_action(
                conn,
                pending_id,
                approver_agent_id,
                db::ApproveSurface::Http,
            )
            .map_err(box_err)
        })
        .await
    }

    /// FX-C2-batch5 — Sqlite override matching the nominal SQLite
    /// primitive name. Delegates to `db::approve_with_approver_type`
    /// directly (bypassing the trait's default forward to
    /// `governance_approve_with_consensus` for one less indirection).
    pub(super) async fn approve_with_approver_type_impl(
        &self,
        ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<crate::store::ApproveOutcome> {
        let ctx = ctx.clone();
        let pending_id = pending_id.to_string();
        let approver_agent_id = approver_agent_id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let pending_id = pending_id.as_str();
            let approver_agent_id = approver_agent_id.as_str();
            // #1796 (5-agent vote 4d3ea1c5) — store-backed (multi-tenant) surface;
            // enforce the Human-arm gate UNCONDITIONALLY for parity with the
            // postgres trait impl (#1793). MCP/CLI single-operator opt-in lives on
            // the free-fn direct callers only.
            let outcome = approve_for_ctx(conn, ctx, pending_id, approver_agent_id)?;
            let sal = match outcome {
                db::ApproveOutcome::Approved => crate::store::ApproveOutcome::Approved,
                db::ApproveOutcome::Pending { votes, quorum } => {
                    crate::store::ApproveOutcome::Pending { votes, quorum }
                }
                // #1620 — typed not-found maps to StoreError::NotFound so
                // the HTTP layer 404s, byte-parity with the postgres
                // adapter's get_pending(None) arm.
                db::ApproveOutcome::NotFound => {
                    return Err(crate::store::StoreError::NotFound {
                        id: pending_id.to_string(),
                    });
                }
                db::ApproveOutcome::Rejected(reason) => {
                    crate::store::ApproveOutcome::Rejected(reason)
                }
            };
            Ok(sal)
        })
        .await
    }

    /// v1.0.0 #3448 — SAL port of the #3388 approver-gated reject. Delegates
    /// to `db::reject_with_approver_type` with `ApproveSurface::Http`, exactly
    /// as the `approve_with_approver_type` override above does: this trait
    /// surface is the store-backed (multi-tenant) daemon, so the gate is
    /// enforced UNCONDITIONALLY for parity with the postgres impl. The
    /// single-operator MCP/CLI opt-in lives on the free-fn direct callers only.
    ///
    /// `db::RejectOutcome::NotFound` is carried through as
    /// [`crate::store::RejectOutcome::NotFound`] rather than mapped to
    /// `StoreError::NotFound` (which is what the approve override does),
    /// because the reject surfaces render "not found or already decided" as
    /// their own 404 envelope and that wire text must stay byte-identical.
    pub(super) async fn reject_with_approver_type_impl(
        &self,
        _ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<crate::store::RejectOutcome> {
        let pending_id = pending_id.to_string();
        let approver_agent_id = approver_agent_id.to_string();
        self.with_write(move |conn| {
            let pending_id = pending_id.as_str();
            let approver_agent_id = approver_agent_id.as_str();
            let outcome = db::reject_with_approver_type(
                conn,
                pending_id,
                approver_agent_id,
                db::ApproveSurface::Http,
            )
            .map_err(box_err)?;
            Ok(match outcome {
                db::RejectOutcome::Rejected => crate::store::RejectOutcome::Rejected,
                db::RejectOutcome::Refused(reason) => crate::store::RejectOutcome::Refused(reason),
                db::RejectOutcome::NotFound => crate::store::RejectOutcome::NotFound,
            })
        })
        .await
    }

    /// FX-C2-batch5 — Sqlite override matching the nominal SQLite
    /// primitive name. Delegates to `db::decide_pending_action`.
    pub(super) async fn decide_pending_action_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
        approve: bool,
        decided_by: &str,
    ) -> StoreResult<bool> {
        let id = id.to_string();
        let decided_by = decided_by.to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            let decided_by = decided_by.as_str();
            db::decide_pending_action(conn, id, approve, decided_by).map_err(box_err)
        })
        .await
    }
}
