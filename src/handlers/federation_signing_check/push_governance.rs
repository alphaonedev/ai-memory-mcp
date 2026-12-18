// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Postgres `/sync/push` governance receive stages:
//! `pendings[]`, `pending_decisions[]`, and `checkpoints[]`.

use crate::handlers::federation_receive::{ATTESTATION_TRACE_TARGET, resolve_inbound_decider};
use crate::validate;

use super::push_types::{PushCounters, PushEnv};

/// #2478 / #3075 — postgres PROBE half of the pending effect-namespace gate.
///
/// The DECISION lives once in
/// [`super::super::federation_receive::pending_namespaces_authorized_resolved`]; this
/// function only resolves, through the SAL trait, the stored namespaces of the
/// rows a pending action's EXECUTION would touch by id. The sqlite twin does
/// the same through `db::namespace_by_id`, so the two backends differ only in
/// HOW a namespace is read — never in what the answer means, which is the
/// #2488 lesson (the delete lane broke in OPPOSITE directions on the two
/// funnels because each carried its own copy of the gate).
///
/// The probe list is built here rather than inside the verdict so the #2488
/// ELISION is preserved: when Layer 1 is unarmed for this peer no stored
/// namespace can change the outcome, so a zero-config deployment pays ZERO
/// extra round-trips. A probe that cannot be answered is recorded as
/// [`ProbedNamespace::Unresolvable`], on which the shared verdict fails CLOSED.
#[allow(clippy::too_many_arguments)]
async fn pending_effect_namespaces_authorized(
    env: &PushEnv<'_>,
    base_lane: &str,
    pa: &crate::models::PendingAction,
    stored_pending_namespace: Option<&str>,
    attest_cfg: &crate::federation::peer_attestation::PeerAttestationConfig,
    peer_id: Option<&str>,
    require_push_ns_scope: bool,
) -> bool {
    use crate::handlers::federation_receive::{
        ProbedNamespace, pending_namespaces_authorized_resolved, pending_scope_by_id_targets,
        pending_scope_needs_by_id_probe,
    };

    let mut probes: Vec<(&str, ProbedNamespace)> = Vec::new();
    if pending_scope_needs_by_id_probe(peer_id, attest_cfg) {
        for memory_id in pending_scope_by_id_targets(pa) {
            let probed = match env.stored_namespace(memory_id).await {
                Ok(Some(namespace)) => ProbedNamespace::Resolved(namespace),
                Ok(None) => ProbedNamespace::Absent,
                Err(e) => {
                    tracing::warn!(
                        target: ATTESTATION_TRACE_TARGET,
                        pending_id = %pa.id,
                        memory_id = %memory_id,
                        "sync_push(store): pending by-id namespace probe failed (#2478 \
                         fail-closed): {e}"
                    );
                    ProbedNamespace::Unresolvable
                }
            };
            probes.push((memory_id, probed));
        }
    }
    pending_namespaces_authorized_resolved(
        base_lane,
        pa,
        stored_pending_namespace,
        &probes,
        attest_cfg,
        peer_id,
        require_push_ns_scope,
    )
}

#[allow(clippy::too_many_lines)]
pub(super) async fn apply_pendings(env: &PushEnv<'_>, counters: &mut PushCounters) {
    // ---- pendings / pending_decisions (#2478, #2529, #1920, #3075) -----
    //
    // The GOVERNANCE lanes. `pendings[]` injects UNDECIDED rows; decisions
    // converge through `pending_decisions[]`. Both apply through the SAL trait
    // with the sqlite receiver's gate chain, in the same order:
    //
    //   * #2529 — a wire row claiming a TERMINAL status is refused (a peer must
    //     not inject a pre-approved row and skip the decision path), and a
    //     locally-DECIDED row is never clobbered by a replay;
    //   * #1920 (CWE-862) — `pending_author_authorized` gates WHO a pending may
    //     be attributed to, so a hostile peer cannot file an action as an
    //     arbitrary `requested_by` and approve it in the same request;
    //   * #2478 (CWE-284) — the effect-namespace gate. The subject is the UNION
    //     of every namespace the EXECUTION would touch (claimed payload
    //     namespaces + the stored namespace of every by-id target), NOT the
    //     pending row's declared `namespace`, because `execute_pending_action`
    //     never reads that field. Unknown `action_type` is default-deny. The
    //     VERDICT is the shared `pending_namespaces_authorized_resolved`; only
    //     the by-id PROBE differs per backend, and the elision keeps a
    //     zero-config deployment at ZERO extra reads;
    //   * #3278 — the payload secret screen, AFTER the authorship + scope gates
    //     so they read the bytes the peer signed, and BEFORE the upsert.
    //
    // The APPROVE arm routes through `approve_with_approver_type` (the hardened
    // gate: self-approval refusal, registered-approver, approver-type policy),
    // never the raw `pending_decide`, which would trust the wire `decider`. The
    // REJECT arm grants no authority, so it keeps the idempotent
    // `pending_decide(false)` transition — but under the #2532 scope gate and
    // with the decider REBOUND to the attested peer (#2720), so a forged
    // operator id never reaches the signed audit row.
    for pa in &env.body.pendings {
        if validate::validate_id(&pa.id).is_err() {
            counters.skipped += 1;
            continue;
        }
        if env.body.dry_run {
            counters.noop += 1;
            continue;
        }
        if pa.status != crate::handlers::federation_receive::PENDING_STATUS_PENDING {
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                pending_id = %pa.id,
                status = %pa.status,
                "sync_push(store): refusing federated pendings entry with non-pending status \
                 (#2529) — use pending_decisions[] to converge decisions"
            );
            counters.skipped += 1;
            continue;
        }
        // #4445 — reject non-object pending payloads for parity with SQLite.
        if !pa.payload.is_object() {
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                pending_id = %pa.id,
                "sync_push(store): refusing federated pendings entry with non-object payload (#4445)"
            );
            counters.skipped += 1;
            continue;
        }
        if !crate::handlers::federation_receive::pending_author_authorized(
            pa,
            &env.body.sender_agent_id,
            env.attest_cfg,
            env.peer_header,
        ) {
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                pending_id = %pa.id,
                requested_by = %pa.requested_by,
                sender = %env.body.sender_agent_id,
                peer_id = %env.peer_header.unwrap_or(""),
                "sync_push(store): peer not authorized to inject a pending action attributed \
                 to requested_by (#1920) — skipping"
            );
            counters.skipped += 1;
            continue;
        }
        // Probe the LOCAL row once, for the #2529 terminal-status refusal and
        // the #2478 stored-namespace subject.
        let probe_ctx = env.probe_ctx;
        let local_pending = match env.app.store.get_pending(probe_ctx, &pa.id).await {
            Ok(row) => row,
            Err(e) => {
                tracing::warn!(
                    target: ATTESTATION_TRACE_TARGET,
                    pending_id = %pa.id,
                    cause = crate::federation::receive_auth::CAUSE_NAMESPACE_PROBE_UNRESOLVABLE,
                    "sync_push(store): refusing federated pendings entry — local governance \
                     row unresolvable (#2478/#2529 fail-closed): {e}"
                );
                counters.skipped += 1;
                continue;
            }
        };
        if let Some(existing) = local_pending.as_ref() {
            if existing.status != crate::handlers::federation_receive::PENDING_STATUS_PENDING {
                tracing::warn!(
                    target: ATTESTATION_TRACE_TARGET,
                    pending_id = %pa.id,
                    local_status = %existing.status,
                    "sync_push(store): refusing federated pendings upsert — local row is \
                     already decided (#2529); decisions converge via pending_decisions[]"
                );
                counters.skipped += 1;
                continue;
            }
        }
        if env.ns_gate_enabled {
            let stored_pending_ns = local_pending.as_ref().map(|row| row.namespace.clone());
            if !pending_effect_namespaces_authorized(
                env,
                crate::federation::receive_auth::LANE_PENDINGS,
                pa,
                stored_pending_ns.as_deref(),
                env.attest_cfg,
                env.peer_header,
                env.require_push_ns_scope,
            )
            .await
            {
                counters.skipped += 1;
                continue;
            }
        }
        let screened_pa = crate::secret_screen::redact_pending_action_for_storage(pa);
        let pa = screened_pa.as_ref().unwrap_or(pa);
        let apply_ctx = env.apply_ctx;
        match env
            .app
            .store
            .apply_remote_pending_action(apply_ctx, pa)
            .await
        {
            Ok(()) => {
                counters.pendings_applied += 1;
                // v0.7.0 K4 — peer-originated pending rows fire the
                // `approval_requested` event here too, so local approval-API
                // subscribers see a uniform queue regardless of which node
                // minted the row. The subscription plane lives on the sqlite
                // metadata DB on BOTH backends (the local pending-create
                // handlers dispatch through `env.app.db` identically), so this is
                // the same call the sqlite receive loop makes.
                let lock = env.app.db.lock().await;
                crate::subscriptions::dispatch_approval_requested(&lock.0, &pa.id, &lock.1);
            }
            Err(e) => {
                tracing::warn!(
                    "sync_push(store): apply_remote_pending_action failed for {}: {e}",
                    pa.id
                );
                counters.skipped += 1;
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(super) async fn apply_pending_decisions(env: &PushEnv<'_>, counters: &mut PushCounters) {
    for dec in &env.body.pending_decisions {
        if validate::validate_id(&dec.id).is_err() {
            counters.skipped += 1;
            continue;
        }
        if env.body.dry_run {
            counters.noop += 1;
            continue;
        }
        // The pending row is resolved from LOCAL STORAGE, never from the
        // `pendings[]` entry of this same request: that entry is
        // attacker-controlled, so gating against it would be a TOCTOU on the
        // gate's own input. It is also resolved BEFORE the approve, never
        // between approve and execute — the consensus arm durably appends the
        // vote and can flip `status` at threshold, so a refusal landing after
        // it would leave an approved-but-unexecuted row.
        let probe_ctx = env.probe_ctx;
        let pa = match env.app.store.get_pending(probe_ctx, &dec.id).await {
            Ok(Some(pa)) => pa,
            // Unknown pending — the converged no-op. Counting it `skipped`
            // would make every converged replica non-ack forever (#2491).
            Ok(None) => {
                counters.noop += 1;
                continue;
            }
            Err(e) => {
                tracing::warn!(
                    target: ATTESTATION_TRACE_TARGET,
                    pending_id = %dec.id,
                    cause = crate::federation::receive_auth::CAUSE_NAMESPACE_PROBE_UNRESOLVABLE,
                    "sync_push(store): refusing federated pending decision — the target \
                     governance row is UNRESOLVABLE on this node (#2478/#2532 fail-closed): {e}"
                );
                counters.skipped += 1;
                continue;
            }
        };
        // Both arms pass the SAME base lane: the destructive
        // `pending_decisions (delete)` variant is selected INSIDE the shared
        // verdict, from the pending action's own effect, not from the wire.
        if env.ns_gate_enabled
            && !pending_effect_namespaces_authorized(
                env,
                crate::federation::receive_auth::LANE_PENDING_DECISIONS,
                &pa,
                None,
                env.attest_cfg,
                env.peer_header,
                env.require_push_ns_scope,
            )
            .await
        {
            if !dec.approved {
                tracing::warn!(
                    target: ATTESTATION_TRACE_TARGET,
                    pending_id = %dec.id,
                    namespace = %pa.namespace,
                    "sync_push(store): refusing federated pending REJECT — peer not \
                     authorized for the pending's effect namespaces (#2532); unauthorized \
                     veto closed"
                );
            }
            counters.skipped += 1;
            continue;
        }
        let apply_ctx = env.apply_ctx;
        // #3628 (CWE-346) — ONE decider binding for BOTH arms, resolved before the
        // split (the sqlite funnel's shape): the APPROVE arm passed the wire
        // `dec.decider` verbatim into `approve_with_approver_type` while REJECT
        // rebound it (#2720 F-12), so an enrolled peer could record an approval
        // as any registered local agent other than the requester.
        let bound_decider = resolve_inbound_decider(
            &dec.decider,
            &env.body.sender_agent_id,
            env.attest_cfg,
            env.peer_header,
        );
        if dec.approved {
            // #2478 — the `deleted` counter must report rows DESTROYED, not
            // deletes attempted, or the 200 envelope lies in the other
            // direction. The executor's delete arm discards the boolean, so
            // probe first. An Err resolves to `false`, which UNDER-reports
            // rather than claiming a destruction that may not have happened.
            let delete_target_existed = pa.action_type
                == crate::models::GovernedAction::Delete.as_str()
                && match pa.memory_id.as_deref() {
                    Some(mid) => matches!(env.stored_namespace(mid).await, Ok(Some(_))),
                    None => false,
                };
            // #4025 — ONE approve-then-effect unit: the approval (and a
            // consensus threshold's final vote) commits in the transaction that
            // holds the pending row `FOR UPDATE`, only after the effect landed.
            // Pre-fix the approval committed first, so a failed or interrupted
            // execution left an `approved` row with no effect that every
            // redelivery refused as "already decided".
            match env
                .app
                .store
                .approve_execute_pending_action(apply_ctx, &dec.id, &bound_decider)
                .await
            {
                Ok(crate::storage::FederatedApproveOutcome::Executed(_)) => {
                    counters.pending_decisions_applied += 1;
                    if delete_target_existed {
                        counters.deleted += 1;
                    }
                }
                // Consensus-gated: the relayed vote was recorded but quorum is
                // not yet met on this peer — nothing to execute.
                Ok(crate::storage::FederatedApproveOutcome::VotePending { .. }) => {
                    counters.pending_decisions_applied += 1;
                }
                // #4025 — `approved` means its effect landed: a redelivery
                // (e.g. after a lost response) is the converged no-op.
                Ok(
                    crate::storage::FederatedApproveOutcome::AlreadyApproved
                    | crate::storage::FederatedApproveOutcome::NotFound,
                ) => counters.noop += 1,
                // #4345 — approved WITHOUT an execution marker: acknowledged (a
                // retry cannot change it) but never reported as a verified
                // converge; `doctor` counts these rows.
                Ok(crate::storage::FederatedApproveOutcome::AlreadyApprovedUnmarked) => {
                    tracing::warn!(
                        pending_id = %dec.id,
                        "sync_push: pending action is approved but carries no execution \
                         marker; its effect cannot be proven landed (#4345)"
                    );
                    counters.noop += 1;
                }
                Ok(crate::storage::FederatedApproveOutcome::Refused(reason)) => {
                    tracing::warn!(
                        target: ATTESTATION_TRACE_TARGET,
                        pending_id = %dec.id,
                        decider = %dec.decider,
                        bound_decider = %bound_decider,
                        "sync_push(store): refusing forged / unauthorized / conflicting \
                         federated approval (#1920): {reason}"
                    );
                    counters.skipped += 1;
                }
                Err(e) => {
                    // #4025 — the transaction rolled back: the row stays
                    // `pending`, so the sender's retry re-runs the unit.
                    // #2478 — `skipped`, so the sender never ACKs a write that
                    // does not exist here.
                    tracing::warn!(
                        "sync_push(store): approve_execute_pending_action failed for {}: {e}",
                        dec.id
                    );
                    counters.skipped += 1;
                }
            }
        } else {
            // #2720 F-12 (CWE-346) — the decider bound above the split (shared
            // with the APPROVE arm since #3628), never the self-asserted wire
            // `dec.decider`, so the signed `pending_action.denied` audit row
            // records the real actor.
            match env
                .app
                .store
                .decide_pending_action(apply_ctx, &dec.id, false, &bound_decider)
                .await
            {
                Ok(true) => counters.pending_decisions_applied += 1,
                Ok(false) => counters.noop += 1, // already decided — converged state
                Err(e) => {
                    tracing::warn!(
                        "sync_push(store): decide_pending_action (reject) failed for {}: {e}",
                        dec.id
                    );
                    counters.skipped += 1;
                }
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(super) async fn apply_checkpoints(env: &PushEnv<'_>, counters: &mut PushCounters) {
    // ---- checkpoints (FED-RQ-01 #1936, #125, #2708, L5, #3075) ---------
    //
    // Federated commit-checkpoint RESOLUTIONS — the separation-of-duties freeze
    // anchor. FAIL-CLOSED authorization, sqlite-twin parity, step for step:
    //
    //   * only RESOLVED checkpoints federate (a pending one carries no
    //     attestation, so there is nothing to authorize or apply);
    //   * #2708 (CB-3, CWE-284) namespace confinement on BOTH the CLAIMED wire
    //     namespace and the STORED by-id namespace, because the CAS keys on
    //     `(id, state)` only: a peer scoped to `public/*` must not resolve a
    //     `secure/ops` freeze anchor by presenting a benign wire namespace. The
    //     stored probe is ELIDED when Layer 1 is not armed for this peer, so a
    //     zero-config deployment pays ZERO extra reads, and FAILS CLOSED when
    //     it cannot resolve;
    //   * #125 / FED-RQ-01: the resolution's Ed25519 attestation is verified
    //     against the RESOLVER'S locally-ENROLLED key — never the wire
    //     `resolver_pubkey` (the #1718/#87 authority-lane discipline) — through
    //     the SHARED `receive_auth::authorize_remote_checkpoint_resolution`, so
    //     `AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG` now binds on a pg receiver
    //     exactly as it does on sqlite. A forged signature is refused
    //     UNCONDITIONALLY, regardless of the knob;
    //   * #3049 secret screen AFTER the attestation check, so the resolver-key
    //     verification still runs over the bytes the resolver actually signed;
    //   * the receiver NEVER re-signs (v0.8.0 local-substrate rule): the apply
    //     goes through `apply_remote_checkpoint_resolution`, NOT
    //     `checkpoint_resolve`, which would stamp this node's own attestation
    //     onto another node's verdict.
    //
    // Per-item skip on unverifiable / conflict — the batch survives. No storage
    // quota (a resolution is a state change, not net-new authorship, #1544).
    let require_checkpoint_sig = crate::federation::receive_auth::require_checkpoint_sig_enabled();
    for cp in &env.body.checkpoints {
        if validate::validate_id(&cp.id).is_err()
            || validate::validate_namespace(&cp.namespace).is_err()
        {
            counters.skipped += 1;
            continue;
        }
        if cp.state == crate::models::CheckpointState::Pending {
            counters.skipped += 1;
            continue;
        }
        let existing_cp_ns = if env.ns_scope_needs_existing {
            let probe_ctx = env.probe_ctx;
            match env.app.store.checkpoint_get(probe_ctx, &cp.id).await {
                Ok(row) => row.map(|c| c.namespace),
                Err(e) => {
                    // Fail CLOSED: an unresolvable existence probe cannot be
                    // reported as "provably no local row" — that is exactly the
                    // input the stored-vs-claimed relocate bypass needs.
                    tracing::warn!(
                        target: ATTESTATION_TRACE_TARGET,
                        checkpoint_id = %cp.id,
                        cause = crate::federation::receive_auth::CAUSE_NAMESPACE_PROBE_UNRESOLVABLE,
                        "sync_push(store): checkpoint namespace-scope pre-resolve failed for {}: \
                         {e}; refusing the resolution (#2708 fail-closed)",
                        cp.id
                    );
                    counters.skipped += 1;
                    continue;
                }
            }
        } else {
            None
        };
        if !crate::federation::receive_auth::inbound_write_namespace_authorized(
            crate::federation::receive_auth::LANE_CHECKPOINTS,
            &cp.id,
            &cp.namespace,
            existing_cp_ns.as_deref(),
            env.attest_cfg,
            env.peer_header,
            env.require_push_ns_scope,
        ) {
            counters.skipped += 1;
            continue;
        }
        let enrolled = cp
            .resolved_by
            .as_deref()
            .and_then(crate::identity::verify::lookup_peer_public_key);
        let signable = crate::checkpoints::resolution_signable(cp);
        match crate::federation::receive_auth::authorize_remote_checkpoint_resolution(
            &signable,
            &cp.signature,
            enrolled.as_ref(),
            require_checkpoint_sig,
        ) {
            // #3164 — `Accept(key)` is the authenticated verdict;
            // `AcceptUnverified` is the permissive rollout window. Both apply.
            crate::federation::receive_auth::CheckpointResolutionAuthz::Accept(_)
            | crate::federation::receive_auth::CheckpointResolutionAuthz::AcceptUnverified => {
                if env.body.dry_run {
                    counters.noop += 1;
                    continue;
                }
                let screened_cp = crate::secret_screen::redact_checkpoint_for_storage(cp);
                let cp = screened_cp.as_ref().unwrap_or(cp);
                let apply_ctx = env.apply_ctx;
                match env
                    .app
                    .store
                    .apply_remote_checkpoint_resolution(apply_ctx, cp)
                    .await
                {
                    Ok(crate::checkpoints::InboundResolutionOutcome::Applied) => {
                        counters.checkpoints_applied += 1;
                    }
                    Ok(crate::checkpoints::InboundResolutionOutcome::Noop) => counters.noop += 1,
                    Ok(crate::checkpoints::InboundResolutionOutcome::Conflict) => {
                        tracing::warn!(
                            target: ATTESTATION_TRACE_TARGET,
                            checkpoint_id = %cp.id,
                            "sync_push(store): inbound checkpoint resolution conflicts with a \
                             different local resolution — first-resolution-wins, keeping local \
                             (#1936)"
                        );
                        counters.checkpoints_conflicted += 1;
                        counters.skipped += 1;
                    }
                    Ok(crate::checkpoints::InboundResolutionOutcome::RefusedReservedKind) => {
                        // PR-1 / L5 (#2708-sibling, CWE-284): a wire-reachable
                        // `/sync/push` MUST NOT steer the substrate's own
                        // audit-signal spine. Per-item skip; batch survives.
                        tracing::warn!(
                            target: ATTESTATION_TRACE_TARGET,
                            checkpoint_id = %cp.id,
                            condition_type = %cp.condition_type.as_str(),
                            namespace = %cp.namespace,
                            "sync_push(store): refusing inbound resolution of a \
                             substrate-reserved checkpoint anchor (L5 audit-signal poisoning, \
                             #2708-sibling); skipping this entry, batch survives"
                        );
                        counters.skipped += 1;
                    }
                    Err(e) => {
                        tracing::warn!(
                            "sync_push(store): checkpoint resolution apply failed for {}: {e}",
                            cp.id
                        );
                        counters.skipped += 1;
                    }
                }
            }
            verdict => {
                tracing::warn!(
                    target: ATTESTATION_TRACE_TARGET,
                    checkpoint_id = %cp.id,
                    "sync_push(store): inbound checkpoint resolution refused ({verdict:?}) (#1936)"
                );
                counters.skipped += 1;
            }
        }
    }
}
