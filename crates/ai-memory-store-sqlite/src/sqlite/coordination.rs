// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `SqliteStore` coordination domain implementation.

use crate::store::{CallerContext, StoreError, StoreResult};

use super::SqliteStore;
use super::errors::{box_err, memory_guard_err, owner_refusal_or_backend};

impl SqliteStore {
    pub(super) async fn action_create_impl(
        &self,
        _ctx: &CallerContext,
        action: &crate::models::Action,
    ) -> StoreResult<String> {
        let action = action.clone();
        self.with_write(move |conn| {
            let action = &action;
            crate::actions::create_guarded(conn, action.clone())
                .map(|a| a.id)
                .map_err(memory_guard_err)
        })
        .await
    }

    pub(super) async fn action_get_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<crate::models::Action>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            crate::actions::get(conn, id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn action_transition_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
        to: crate::models::ActionState,
        claimed_by: Option<&str>,
        now: i64,
    ) -> StoreResult<crate::models::Action> {
        let id = id.to_string();
        let claimed_by = claimed_by.map(str::to_string);
        self.with_write(move |conn| {
            let id = id.as_str();
            let claimed_by = claimed_by.as_deref();
            match crate::actions::transition(conn, id, to, claimed_by, now).map_err(box_err)? {
                crate::actions::TransitionOutcome::NotFound => {
                    Err(StoreError::NotFound { id: id.to_string() })
                }
                crate::actions::TransitionOutcome::Illegal { from, to } => {
                    Err(StoreError::InvalidInput {
                        detail: crate::actions::illegal_transition_detail(from, to),
                    })
                }
                crate::actions::TransitionOutcome::Updated(a) => Ok(a),
            }
        })
        .await
    }

    pub(super) async fn action_transition_cas_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
        from: crate::models::ActionState,
        to: crate::models::ActionState,
        claimed_by: Option<&str>,
        now: i64,
    ) -> StoreResult<crate::actions::CasOutcome> {
        // Wave-2 B5 — B2 gated the postgres twin; sqlite CAS was the
        // remaining backend-parity hole (ERRORS-09).
        let id = id.to_string();
        let claimed_by = claimed_by.map(str::to_string);
        self.with_write(move |conn| {
            let id = id.as_str();
            let claimed_by = claimed_by.as_deref();
            crate::actions::transition_cas(conn, id, from, to, claimed_by, now).map_err(box_err)
        })
        .await
    }

    pub(super) async fn action_transition_cas_once_impl(
        &self,
        _ctx: &CallerContext,
        t: &crate::actions::RemoteTransition<'_>,
    ) -> StoreResult<crate::actions::RemoteCasOutcome> {
        // #4024 — the ONE sqlite implementation (the direct-db receive funnel
        // calls the same free fn), gated like `action_transition_cas`.
        let action_id = t.action_id.to_string();
        let from = t.from;
        let to = t.to;
        let claimed_by = t.claimed_by.map(str::to_string);
        let now = t.now;
        let nonce_bytes = t.nonce.as_bytes().to_vec();
        let digest = t.digest;
        self.with_write(move |conn| {
            let nonce = crate::actions::OpNonce::new(&nonce_bytes).ok_or_else(|| {
                StoreError::InvalidInput {
                    detail: "invalid remote transition nonce length".to_string(),
                }
            })?;
            let owned = crate::actions::RemoteTransition {
                action_id: &action_id,
                from,
                to,
                claimed_by: claimed_by.as_deref(),
                now,
                nonce,
                digest,
            };
            crate::actions::transition_cas_once(conn, &owned).map_err(box_err)
        })
        .await
    }

    pub(super) async fn action_list_impl(
        &self,
        _ctx: &CallerContext,
        namespace: Option<&str>,
        state: Option<crate::models::ActionState>,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::Action>> {
        let namespace = namespace.map(str::to_string);
        self.with_read(move |conn| {
            let namespace = namespace.as_deref();
            crate::actions::list(conn, namespace, state, limit).map_err(box_err)
        })
        .await
    }

    pub(super) async fn action_add_edge_impl(
        &self,
        ctx: &CallerContext,
        from_action: &str,
        to_action: &str,
        edge_type: crate::models::EdgeType,
        now: i64,
    ) -> StoreResult<()> {
        let ctx = ctx.clone();
        let from_action = from_action.to_string();
        let to_action = to_action.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let from_action = from_action.as_str();
            let to_action = to_action.as_str();
            // #8790 — the caller must own both existing endpoints.
            let principal = crate::store::identity_sal::mutation_principal_from_context(ctx);
            crate::storage::object_owner::authorize_action_edge(
                conn,
                &principal,
                from_action,
                to_action,
            )
            .map_err(|e| owner_refusal_or_backend(&e, from_action))?;
            // #3008 — a self-edge / ordering-cycle edge is refused (would wedge the
            // frontier). The typed outcome is mapped to an integrity error here.
            match crate::actions::add_edge(conn, from_action, to_action, edge_type, now)
                .map_err(box_err)?
            {
                crate::actions::AddEdgeOutcome::Added => Ok(()),
                crate::actions::AddEdgeOutcome::SelfEdge => Err(StoreError::IntegrityFailed {
                    detail: format!("refused self-edge on action {from_action}"),
                }),
                crate::actions::AddEdgeOutcome::WouldCycle => Err(StoreError::IntegrityFailed {
                    detail: format!(
                        "refused edge {from_action} -> {to_action}: would close an ordering cycle"
                    ),
                }),
            }
        })
        .await
    }

    pub(super) async fn action_edges_for_impl(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
    ) -> StoreResult<Vec<crate::models::ActionEdge>> {
        let action_id = action_id.to_string();
        self.with_read(move |conn| {
            let action_id = action_id.as_str();
            crate::actions::edges_for(conn, action_id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn action_frontier_impl(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::Action>> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            crate::actions::frontier(conn, namespace, limit).map_err(box_err)
        })
        .await
    }

    pub(super) async fn action_next_impl(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        agent_id: Option<&str>,
    ) -> StoreResult<Option<crate::models::Action>> {
        let namespace = namespace.to_string();
        let agent_id = agent_id.map(str::to_string);
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            let agent_id = agent_id.as_deref();
            crate::actions::next_action(conn, namespace, agent_id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn lease_acquire_impl(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
        holder: &str,
        now: i64,
        expires_at: i64,
    ) -> StoreResult<crate::models::Lease> {
        let action_id = action_id.to_string();
        let holder = holder.to_string();
        self.with_write(move |conn| {
            let action_id = action_id.as_str();
            let holder = holder.as_str();
            match crate::actions::lease_acquire(conn, action_id, holder, now, expires_at)
                .map_err(box_err)?
            {
                crate::actions::LeaseAcquire::Conflict => Err(StoreError::Conflict {
                    id: action_id.to_string(),
                }),
                crate::actions::LeaseAcquire::Acquired(l) => Ok(l),
            }
        })
        .await
    }

    pub(super) async fn lease_renew_impl(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
        holder: &str,
        now: i64,
        expires_at: i64,
    ) -> StoreResult<crate::models::Lease> {
        let action_id = action_id.to_string();
        let holder = holder.to_string();
        self.with_write(move |conn| {
            let action_id = action_id.as_str();
            let holder = holder.as_str();
            crate::actions::lease_renew(conn, action_id, holder, now, expires_at)
                .map_err(box_err)?
                .ok_or(StoreError::NotFound {
                    id: action_id.to_string(),
                })
        })
        .await
    }

    pub(super) async fn lease_release_impl(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
        holder: &str,
    ) -> StoreResult<bool> {
        let action_id = action_id.to_string();
        let holder = holder.to_string();
        self.with_write(move |conn| {
            let action_id = action_id.as_str();
            let holder = holder.as_str();
            crate::actions::lease_release(conn, action_id, holder).map_err(box_err)
        })
        .await
    }

    pub(super) async fn lease_get_impl(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
    ) -> StoreResult<Option<crate::models::Lease>> {
        let action_id = action_id.to_string();
        self.with_read(move |conn| {
            let action_id = action_id.as_str();
            crate::actions::lease_get(conn, action_id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn action_transition_leased_impl(
        &self,
        ctx: &CallerContext,
        id: &str,
        to: crate::models::ActionState,
        claimed_by: Option<&str>,
        now: i64,
    ) -> StoreResult<crate::store::sal_workflows::LeasedTransitionOutcome> {
        let id = id.to_string();
        let claimed_by = claimed_by.map(str::to_string);
        let principal = ctx.effective_principal().to_string();
        self.with_write(move |conn| {
            crate::actions::transition_leased(
                conn,
                &id,
                crate::coordination_guard::ActingPrincipal::Authenticated(&principal),
                to,
                claimed_by.as_deref(),
                now,
            )
            .map_err(box_err)
        })
        .await
    }

    pub(super) async fn lease_sweep_expired_impl(&self, now: i64) -> StoreResult<usize> {
        // Wave-2 B9 — pg twin gates; the sqlite SAL path used to skip
        // `gate_record_stop` and land in the (previously ungated) audited
        // reclaim. ERRORS-09.
        self.with_write(move |conn| {
            // #2371 — emit one coordination-audit `signed_events` row per reclaimed
            // lease (the FORCED-revocation twin of the voluntary lease-op audit).
            crate::actions::sweep_expired_leases_audited(conn, now).map_err(box_err)
        })
        .await
    }

    pub(super) async fn lease_sweep_expired_requeued_impl(
        &self,
        now: i64,
    ) -> StoreResult<(usize, Vec<crate::store::sal_workflows::RequeuedLeaseAction>)> {
        self.with_write(move |conn| {
            crate::actions::sweep_expired_leases_audited_requeued(conn, now).map_err(box_err)
        })
        .await
    }

    pub(super) async fn sweep_pending_action_timeouts_impl(
        &self,
        default_secs: i64,
    ) -> StoreResult<Vec<(String, String)>> {
        // FBL-22 — thin delegate to the existing rusqlite free fn, which
        // already SELECTs the candidate `(id, namespace)` pairs, flips them to
        // `status='expired'` in one transaction, and returns them (the RETURNING
        // equivalent). The postgres twin is `PostgresStore`'s
        // `UPDATE ... RETURNING`.
        self.with_write(move |conn| {
            crate::db::sweep_pending_action_timeouts(conn, default_secs).map_err(box_err)
        })
        .await
    }

    pub(super) async fn signal_send_impl(
        &self,
        _ctx: &CallerContext,
        signal: &crate::models::Signal,
        keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<&'static str> {
        // #4408 — refuse an invalid recipient before any sign or write; the
        // shared validator never echoes the value.
        crate::validate::validate_signal_recipient(signal.to_agent.as_deref()).map_err(|e| {
            StoreError::InvalidInput {
                detail: e.to_string(),
            }
        })?;
        // #1709 Pillar 1 — mirror `link_signed`: sign a clone when a signing
        // keypair is present, else persist the signal verbatim (unsigned).
        let signal = signal.clone();
        let keypair = keypair.cloned();
        self.with_write(move |conn| {
            let signal = &signal;
            let keypair = keypair.as_ref();
            match keypair {
                Some(kp) if kp.can_sign() => {
                    let mut signed = signal.clone();
                    crate::signals::sign_into(&mut signed, kp).map_err(box_err)?;
                    crate::signals::insert(conn, &signed).map_err(box_err)?;
                    Ok(crate::models::AttestLevel::SelfSigned.as_str())
                }
                _ => {
                    crate::signals::insert(conn, signal).map_err(box_err)?;
                    Ok(crate::models::AttestLevel::Unsigned.as_str())
                }
            }
        })
        .await
    }

    pub(super) async fn signal_get_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<crate::models::Signal>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            crate::signals::get(conn, id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn signal_inbox_impl(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        to_agent: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::Signal>> {
        let namespace = namespace.to_string();
        let to_agent = to_agent.map(str::to_string);
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            let to_agent = to_agent.as_deref();
            crate::signals::list_inbox(conn, namespace, to_agent, limit).map_err(box_err)
        })
        .await
    }

    pub(super) async fn signal_thread_impl(
        &self,
        _ctx: &CallerContext,
        correlation_id: &str,
    ) -> StoreResult<Vec<crate::models::Signal>> {
        let correlation_id = correlation_id.to_string();
        self.with_read(move |conn| {
            let correlation_id = correlation_id.as_str();
            crate::signals::thread(conn, correlation_id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn signal_ack_impl(
        &self,
        ctx: &CallerContext,
        id: &str,
        now: i64,
    ) -> StoreResult<bool> {
        let id = id.to_string();
        let actor = ctx.effective_principal().to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            crate::signals::mark_acked_by(conn, id, now, &actor).map_err(box_err)
        })
        .await
    }

    pub(super) async fn checkpoint_create_impl(
        &self,
        _ctx: &CallerContext,
        cp: &crate::models::Checkpoint,
    ) -> StoreResult<String> {
        let cp = cp.clone();
        self.with_write(move |conn| {
            let cp = &cp;
            crate::checkpoints::insert(conn, cp).map_err(box_err)
        })
        .await
    }

    pub(super) async fn checkpoint_get_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<crate::models::Checkpoint>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            crate::checkpoints::get(conn, id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn checkpoint_list_impl(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        state: Option<crate::models::CheckpointState>,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::Checkpoint>> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            crate::checkpoints::list(conn, namespace, state, limit).map_err(box_err)
        })
        .await
    }

    pub(super) async fn checkpoint_resolve_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
        state: crate::models::CheckpointState,
        resolved_by: &str,
        resolution: Option<&str>,
        resolution_note: Option<&str>,
        resolved_at: i64,
        keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<crate::checkpoints::ResolveOutcome> {
        let id = id.to_string();
        let resolved_by = resolved_by.to_string();
        let resolution = resolution.map(str::to_string);
        let resolution_note = resolution_note.map(str::to_string);
        let keypair = keypair.cloned();
        self.with_write(move |conn| {
            let id = id.as_str();
            let resolved_by = resolved_by.as_str();
            let resolution = resolution.as_deref();
            let resolution_note = resolution_note.as_deref();
            let keypair = keypair.as_ref();
            crate::checkpoints::resolve(
                conn,
                id,
                state,
                resolved_by,
                resolution,
                resolution_note,
                resolved_at,
                keypair,
            )
            .map_err(box_err)
        })
        .await
    }

    pub(super) async fn checkpoint_query_impl(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        condition_type: Option<crate::models::ConditionType>,
        state: Option<crate::models::CheckpointState>,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::Checkpoint>> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            crate::checkpoints::query(conn, namespace, condition_type, state, limit)
                .map_err(box_err)
        })
        .await
    }

    pub(super) async fn compaction_anchor_create_impl(
        &self,
        ctx: &CallerContext,
        namespace: &str,
        title: &str,
        input: &crate::models::compaction_anchor::CompactionSnapshotInput,
        keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<crate::models::compaction_anchor::CompactionAnchorCreated> {
        let namespace = namespace.to_string();
        let title = title.to_string();
        let created_by = ctx.effective_principal().to_string();
        let caller = if ctx.bypass_visibility {
            None
        } else {
            Some(created_by.clone())
        };
        let input = input.clone();
        let keypair = keypair.cloned();
        self.with_write(move |conn| {
            crate::checkpoints::compaction::create_compaction_anchor(
                conn,
                &namespace,
                &title,
                &created_by,
                caller.as_deref(),
                &input,
                keypair.as_ref(),
            )
            .map_err(|e| crate::store::StoreError::IntegrityFailed {
                detail: e.to_string(),
            })
        })
        .await
    }

    pub(super) async fn compaction_anchor_verify_impl(
        &self,
        _ctx: &CallerContext,
        anchor_id: &str,
        caller: Option<&str>,
        expected_pubkey: Option<&[u8; 32]>,
        require_offbox_witness: bool,
    ) -> StoreResult<crate::models::compaction_anchor::ContinuityVerificationReport> {
        let anchor_id = anchor_id.to_string();
        let caller = caller.map(str::to_string);
        let expected_pubkey = expected_pubkey.copied();
        self.with_read(move |conn| {
            crate::checkpoints::compaction::verify_compaction_anchor(
                conn,
                &anchor_id,
                caller.as_deref(),
                expected_pubkey.as_ref(),
                require_offbox_witness,
            )
            .map_err(|e| crate::store::StoreError::IntegrityFailed {
                detail: e.to_string(),
            })
        })
        .await
    }

    pub(super) async fn read_witness_db_snapshot_impl(
        &self,
        anchored_seq: Option<i64>,
        audit_pubkey: Option<&ed25519_dalek::VerifyingKey>,
    ) -> StoreResult<ai_memory_security::signed_events::witness_push::WitnessDbSnapshot> {
        let audit_pubkey = audit_pubkey.copied();
        self.with_read(move |conn| {
            crate::checkpoints::compaction::read_sqlite_witness_db_snapshot(
                conn,
                anchored_seq,
                audit_pubkey.as_ref(),
            )
            .map_err(|e| crate::store::StoreError::IntegrityFailed {
                detail: e.to_string(),
            })
        })
        .await
    }

    pub(super) async fn routine_create_impl(
        &self,
        _ctx: &CallerContext,
        r: &crate::models::Routine,
    ) -> StoreResult<String> {
        let r = r.clone();
        self.with_write(move |conn| {
            let r = &r;
            crate::routines::routine_insert(conn, r).map_err(box_err)
        })
        .await
    }

    pub(super) async fn routine_get_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<crate::models::Routine>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            crate::routines::routine_get(conn, id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn routine_list_impl(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        state: Option<crate::models::RoutineState>,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::Routine>> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            crate::routines::routine_list(conn, namespace, state, limit).map_err(box_err)
        })
        .await
    }

    pub(super) async fn routine_freeze_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
        frozen_at: i64,
        keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<Option<crate::models::Routine>> {
        let id = id.to_string();
        let keypair = keypair.cloned();
        self.with_write(move |conn| {
            let id = id.as_str();
            let keypair = keypair.as_ref();
            crate::routines::routine_freeze(conn, id, frozen_at, keypair).map_err(box_err)
        })
        .await
    }

    pub(super) async fn routine_materialize_impl(
        &self,
        ctx: &CallerContext,
        routine_id: &str,
        arguments: &serde_json::Value,
    ) -> StoreResult<Vec<String>> {
        let ctx = ctx.clone();
        let routine_id = routine_id.to_string();
        let arguments = arguments.clone();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let routine_id = routine_id.as_str();
            let arguments = &arguments;
            let routine = crate::routines::routine_get(conn, routine_id)
                .map_err(box_err)?
                .ok_or_else(|| box_err("routine not found"))?;
            if routine.state != crate::models::RoutineState::Frozen {
                return Err(box_err(crate::routines::ROUTINE_NOT_FROZEN));
            }
            crate::routines::materialization::materialize_template_for_caller(
                conn,
                &routine,
                arguments,
                chrono::Utc::now().timestamp(),
                Some(&ctx.agent_id),
            )
            .map_err(box_err)
        })
        .await
    }

    pub(super) async fn routine_run_create_impl(
        &self,
        _ctx: &CallerContext,
        run: &crate::models::RoutineRun,
    ) -> StoreResult<String> {
        let run = run.clone();
        self.with_write(move |conn| {
            let run = &run;
            crate::routines::run_insert(conn, run).map_err(box_err)
        })
        .await
    }

    pub(super) async fn routine_run_get_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<crate::models::RoutineRun>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            crate::routines::run_get(conn, id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn routine_runs_for_impl(
        &self,
        _ctx: &CallerContext,
        routine_id: &str,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::RoutineRun>> {
        let routine_id = routine_id.to_string();
        self.with_read(move |conn| {
            let routine_id = routine_id.as_str();
            crate::routines::runs_for(conn, routine_id, limit).map_err(box_err)
        })
        .await
    }

    pub(super) async fn routine_run_set_state_impl(
        &self,
        _ctx: &CallerContext,
        run_id: &str,
        state: crate::models::RoutineRunState,
        finished_at: Option<i64>,
        created_action_ids: Option<&serde_json::Value>,
        error: Option<&str>,
    ) -> StoreResult<Option<crate::models::RoutineRun>> {
        let run_id = run_id.to_string();
        let created_action_ids = created_action_ids.cloned();
        let error = error.map(str::to_string);
        self.with_write(move |conn| {
            let run_id = run_id.as_str();
            let created_action_ids = created_action_ids.as_ref();
            let error = error.as_deref();
            crate::routines::run_set_state(
                conn,
                run_id,
                state,
                finished_at,
                created_action_ids,
                error,
            )
            .map_err(box_err)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Action, ActionState, EdgeType};
    use crate::store::MemoryStoreCoordination;
    use serde_json::json;

    fn temp_store() -> (tempfile::TempDir, SqliteStore) {
        let base = std::env::var_os("TMPDIR")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let dir = tempfile::tempdir_in(base).expect("disk-backed tempdir");
        let path = dir.path().join("coord_sal.db");
        let store = SqliteStore::open(&path).expect("open sqlite store");
        (dir, store)
    }

    fn make_action(id: &str, ns: &str, title: &str, owner: &str, now: i64) -> Action {
        Action {
            id: id.to_string(),
            namespace: ns.to_string(),
            kind: "task".to_string(),
            state: ActionState::Pending,
            title: title.to_string(),
            payload: json!({}),
            priority: 5,
            agent_id: Some(owner.to_string()),
            claimed_by: None,
            vector_clock: json!({}),
            metadata: json!({}),
            created_at: now,
            updated_at: now,
        }
    }

    #[tokio::test]
    async fn coordination_sal_actions_edges_frontier_and_leases_cover_all_paths() {
        let (_dir, store) = temp_store();
        let alice = CallerContext::for_agent("ai:alice");
        let now = chrono::Utc::now().timestamp();

        let a1 = uuid::Uuid::new_v4().to_string();
        let a2 = uuid::Uuid::new_v4().to_string();
        store
            .action_create(
                &alice,
                &make_action(&a1, "coord-ns", "step-1", "ai:alice", now),
            )
            .await
            .expect("create a1");
        store
            .action_create(
                &alice,
                &make_action(&a2, "coord-ns", "step-2", "ai:alice", now),
            )
            .await
            .expect("create a2");

        // get, list, frontier, next
        assert!(
            store
                .action_get(&alice, &a1)
                .await
                .expect("get a1")
                .is_some()
        );
        assert_eq!(
            store
                .action_list(&alice, Some("coord-ns"), Some(ActionState::Pending), 10)
                .await
                .expect("list")
                .len(),
            2
        );
        assert!(
            !store
                .action_frontier(&alice, "coord-ns", 10)
                .await
                .expect("frontier")
                .is_empty()
        );
        assert!(
            store
                .action_next(&alice, "coord-ns", Some("ai:alice"))
                .await
                .expect("next")
                .is_some()
        );

        // edges: valid, self-edge, cycle, edges_for
        store
            .action_add_edge(&alice, &a1, &a2, EdgeType::Requires, now)
            .await
            .expect("add edge a1->a2");
        assert!(matches!(
            store
                .action_add_edge(&alice, &a1, &a1, EdgeType::Requires, now)
                .await
                .expect_err("self edge"),
            StoreError::IntegrityFailed { .. }
        ));
        assert!(matches!(
            store
                .action_add_edge(&alice, &a2, &a1, EdgeType::Requires, now)
                .await
                .expect_err("cycle edge"),
            StoreError::IntegrityFailed { .. }
        ));
        assert_eq!(
            store
                .action_edges_for(&alice, &a1)
                .await
                .expect("edges_for")
                .len(),
            1
        );

        // transitions: NotFound, Illegal, Updated, CAS
        assert!(matches!(
            store
                .action_transition(
                    &alice,
                    "missing-act",
                    ActionState::Claimed,
                    Some("ai:alice"),
                    now
                )
                .await
                .expect_err("not found"),
            StoreError::NotFound { .. }
        ));
        assert!(matches!(
            store
                .action_transition(&alice, &a1, ActionState::Done, Some("ai:alice"), now)
                .await
                .expect_err("illegal pending->done"),
            StoreError::InvalidInput { .. }
        ));
        let claimed = store
            .action_transition(&alice, &a1, ActionState::Claimed, Some("ai:alice"), now)
            .await
            .expect("claim a1");
        assert_eq!(claimed.state, ActionState::Claimed);

        let _cas = store
            .action_transition_cas(
                &alice,
                &a1,
                ActionState::Claimed,
                ActionState::InProgress,
                Some("ai:alice"),
                now + 1,
            )
            .await
            .expect("cas");

        // leases: acquire, conflict, get, renew (ok + not found), release
        let lease = store
            .lease_acquire(&alice, &a1, "ai:alice", now, now + 60)
            .await
            .expect("acquire lease");
        assert_eq!(lease.holder, "ai:alice");
        assert!(matches!(
            store
                .lease_acquire(&alice, &a1, "ai:bob", now + 1, now + 60)
                .await
                .expect_err("lease conflict"),
            StoreError::Conflict { .. }
        ));
        assert!(
            store
                .lease_get(&alice, &a1)
                .await
                .expect("lease_get")
                .is_some()
        );
        let renewed = store
            .lease_renew(&alice, &a1, "ai:alice", now + 5, now + 120)
            .await
            .expect("lease_renew");
        assert_eq!(renewed.expires_at, now + 120);
        assert!(matches!(
            store
                .lease_renew(&alice, &a1, "ai:bob", now + 5, now + 120)
                .await
                .expect_err("renew wrong holder"),
            StoreError::NotFound { .. }
        ));
        assert!(
            store
                .lease_release(&alice, &a1, "ai:alice")
                .await
                .expect("lease_release")
        );
    }
}
