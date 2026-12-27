// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use crate::db;
use crate::federation::peer_attestation::{self};
use crate::validate;

use super::attestation::{signal_author_authorized, signal_wire_signature_forged};
use super::pending_scope::{
    TransitionTally, tally_remote_transition, verified_op_identity,
    warn_on_severed_out_of_scope_parent,
};
use super::push_types::{CoordinationLanes, SyncPushApplyContext, SyncPushCounters};
use super::wire_types::ATTESTATION_TRACE_TARGET;

/// SQLite `/sync/push` coordination, governance-standard, and vector-clock
/// stages: signals, action transitions, checkpoints, namespace_meta updates and
/// clears, and per-key authorized `sync_state` observation/merge.
pub(super) fn apply_inbound_coordination(
    conn: &rusqlite::Connection,
    ctx: &SyncPushApplyContext<'_>,
    lanes: &CoordinationLanes<'_>,
    counters: &mut SyncPushCounters,
) {
    let body = ctx.body;
    let peer_header_owned = ctx.peer_header_owned;
    let attest_cfg = ctx.attest_cfg;
    let local_agent_id = ctx.local_agent_id;
    let require_push_ns_scope = ctx.require_push_ns_scope;
    let ns_scope_needs_existing = ctx.ns_scope_needs_existing;
    let ns_gate_enabled = ctx.ns_gate_enabled;

    let mut noop = counters.noop;
    let mut skipped = counters.skipped;
    let latest_seen = counters.latest_seen.as_deref();

    // #1718 v0.8.0 Pillar-1 — process incoming signals. Accept-and-flag-unsigned
    // (a signal is a message, not an authority grant — same posture as
    // memories/links; the authority-granting action *transition* sibling is
    // fail-closed in `receive_auth`). Idempotent on the signal UUID; a
    // present-but-invalid signature is refused as forged. #1544: the receive
    // path charges the storage-bytes quota only (replication is not net-new
    // authorship) — a refusal skips the offending signal without 429-ing the
    // whole push (signals are not the primary write surface).
    let mut signals_applied = 0usize;
    let require_signal_sig = crate::federation::receive_auth::require_signal_sig_enabled();
    for sig in lanes.signals {
        if validate::validate_id(&sig.id).is_err() {
            skipped += 1;
            continue;
        }
        // #4408 — a federated signal whose recipient fails the agent-id
        // contract is a PER-SIGNAL skip on BOTH backends, before any quota
        // charge, insert or audit; the rest of the push still applies. The
        // value is never logged or echoed.
        if crate::validate::validate_signal_recipient(sig.to_agent.as_deref()).is_err() {
            tracing::warn!("federation signal skipped: invalid recipient");
            skipped += 1;
            continue;
        }
        if signal_wire_signature_forged(sig) {
            const M_PCO_SIG_A: &str = "sync_push: signal";
            const M_PCO_SIG_B: &str = "has an invalid signature — skipping (forged)";
            let id = &sig.id;
            tracing::warn!("{M_PCO_SIG_A} {id} {M_PCO_SIG_B}");
            skipped += 1;
            continue;
        }
        // #1843 (v0.8.1) — bind `from_agent` to the enrolled peer's authorship
        // before storing. The forged-signature check above only proves the
        // signal verifies against its OWN wire `sender_pubkey`; it never binds
        // `from_agent` to anything, so an enrolled peer could relay a signal
        // authored as ANY agent (CWE-346 — the memory + transition lanes already
        // close this). Signals carry `from_agent` inside the signed canonical
        // bytes, so a forged author cannot be cleanly re-attributed: the
        // disposition is a PER-SIGNAL skip — never a re-attribution and never a
        // drop of the rest of the batch (co-resident memories/links/transitions
        // in the same push still apply). 5-agent vote `4d3ea1c5`.
        let sig_keys = if require_signal_sig {
            match crate::db::lookup_verifying_keys_at_sqlite(
                conn,
                &sig.from_agent,
                Some(sig.created_at),
            ) {
                Ok(keys) => Some(keys),
                Err(e) => {
                    const M_PCO_SIGK: &str = "sync_push: verifying-key lookup failed for signal";
                    tracing::warn!(target: ATTESTATION_TRACE_TARGET, signal_id = %sig.id, from_agent = %sig.from_agent, error = %e, "{M_PCO_SIGK}");
                    skipped += 1;
                    continue;
                }
            }
        } else {
            None
        };
        if !signal_author_authorized(
            sig,
            &body.sender_agent_id,
            &attest_cfg,
            peer_header_owned,
            require_signal_sig,
            sig_keys.as_deref(),
        ) {
            skipped += 1;
            continue;
        }
        // Gate 1 / #2489 — namespace confinement for signals[] (claimed ns).
        // Structural lane token: receive_auth::LANE_SIGNALS / push_lanes::Signals.
        if !crate::federation::receive_auth::inbound_write_namespace_authorized(
            crate::federation::receive_auth::LANE_SIGNALS,
            &sig.id,
            &sig.namespace,
            None,
            &attest_cfg,
            peer_header_owned,
            require_push_ns_scope,
        ) {
            skipped += 1;
            continue;
        }
        match crate::signals::get(conn, &sig.id) {
            Ok(Some(_)) => {
                noop += 1; // already have it — idempotent replay
                continue;
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!("sync_push: signal get failed for {}: {e}", sig.id);
                skipped += 1;
                continue;
            }
        }
        if body.dry_run {
            noop += 1;
            continue;
        }
        // #3049 — federation-RECEIVE secret screen for the coordination plane.
        // The caller-origin arm (#2994) screens `subject` / `body` before a
        // LOCAL signal is signed + inserted, but the RECEIVE arm had none, so a
        // credential shipped by an `off`-mode (or hostile) peer landed verbatim
        // in this node's `signals` table (queryable here; not re-egressed
        // on the next push — #3297).
        // REDACT-only — a refusal here would diverge replicas (#1821) — and it
        // runs AFTER the forged-signature / authorship / namespace gates above
        // so those still see exactly the bytes the peer signed. The helper
        // clears the now-stale `signature`/`sender_pubkey` when it mutates the
        // signed surface (#2340 discipline).
        let screened_signal = crate::secret_screen::redact_signal_for_storage(sig);
        let sig = screened_signal.as_ref().unwrap_or(sig);
        let bytes = i64::try_from(sig.body.to_string().len()).unwrap_or(i64::MAX);
        if let Err(e) = crate::storage::quotas_sqlite::check_and_record_storage_only(
            conn,
            &sig.from_agent,
            &sig.namespace,
            bytes,
        ) {
            tracing::warn!("sync_push: signal {} refused by storage quota: {e}", sig.id);
            skipped += 1;
            continue;
        }
        match crate::signals::insert(conn, sig) {
            Ok(_) => signals_applied += 1,
            Err(e) => {
                // #4026 — the charge above bought no storage (a single INSERT
                // fails atomically, e.g. a same-UUID row another connection
                // stored after the probe fails the primary key): compensate it
                // exactly, postgres-twin parity.
                if let Err(re) =
                    crate::quotas::refund_storage_only(conn, &sig.from_agent, &sig.namespace, bytes)
                {
                    crate::quotas::log_refund_op_failed(&sig.from_agent, &re);
                }
                tracing::warn!("sync_push: signal insert failed for {}: {e}", sig.id);
                skipped += 1;
            }
        }
    }

    // #1718 v0.8.0 Pillar-1 — process incoming action-state transitions.
    // FAIL-CLOSED authorization (a transition is an authority-granting write,
    // unlike signals/memories): each op is cryptographically authorized via
    // `receive_auth::authorize_remote_transition` (signature verified against
    // the attested actor's ENROLLED key + best-effort local lease-holder auth;
    // 5-agent vote `4d3ea1c5`) BEFORE the atomic compare-and-swap on the
    // expected `from_state` (H1). An op for an action this node does not have,
    // or that loses the CAS, is a safe no-op. No storage quota is charged: a
    // transition mutates existing action state — it is not net-new storage
    // (#1544 scope is replication bytes, not state changes).
    let mut action_transitions_applied = 0usize;
    let require_tx_sig = crate::federation::receive_auth::require_transition_sig_enabled();
    for op in lanes.action_transitions {
        if validate::validate_id(&op.action_id).is_err() {
            skipped += 1;
            continue;
        }
        let local = match crate::actions::get(conn, &op.action_id) {
            Ok(Some(a)) => a,
            Ok(None) => {
                noop += 1; // action unknown here — nothing to transition
                continue;
            }
            Err(e) => {
                tracing::warn!("sync_push: action get failed for {}: {e}", op.action_id);
                skipped += 1;
                continue;
            }
        };
        // Gate 1 / #2649 — authentication is not authorization. Crypto authz
        // (authorize_remote_transition) answers "who signed"; this choke answers
        // "may this peer touch the stored action namespace". Subject is the
        // **stored** namespace already loaded for the signable — no extra read.
        // No allowlist refuses unless namespace scope was explicitly opted out.
        if !crate::federation::receive_auth::inbound_write_namespace_authorized(
            crate::federation::receive_auth::LANE_ACTION_TRANSITIONS,
            &op.action_id,
            &local.namespace,
            Some(local.namespace.as_str()),
            &attest_cfg,
            peer_header_owned,
            require_push_ns_scope,
        ) {
            skipped += 1;
            continue;
        }
        if body.dry_run {
            noop += 1;
            continue;
        }
        let enrolled = match op.claimed_by.as_deref() {
            Some(a) => {
                match crate::db::lookup_verifying_keys_at_sqlite(conn, a, Some(op.updated_at)) {
                    Ok(keys) => keys,
                    Err(e) => {
                        const M_PCO_TK: &str =
                            "sync_push: verifying-key lookup failed for transition";
                        tracing::warn!(target: ATTESTATION_TRACE_TARGET, action_id = %op.action_id, actor = %a, error = %e, "{M_PCO_TK}");
                        skipped += 1;
                        continue;
                    }
                }
            }
            None => Vec::new(),
        };
        let lease_holder = crate::actions::lease_get(conn, &op.action_id)
            .ok()
            .flatten()
            .map(|l| l.holder);
        let signable = crate::identity::sign::SignableTransition {
            action_id: &op.action_id,
            namespace: &local.namespace,
            from_state: op.from_state.as_str(),
            to_state: op.to_state.as_str(),
            claimed_by: op.claimed_by.as_deref(),
            nonce: &op.nonce,
            created_at: op.updated_at,
        };
        match crate::federation::receive_auth::authorize_remote_transition_any(
            &signable,
            &op.signature,
            &enrolled,
            lease_holder.as_deref(),
            require_tx_sig,
        ) {
            crate::federation::receive_auth::TransitionAuthz::Accept => {
                // #1805 + #4024 - per-transition anti-replay, ATOMIC with the
                // apply, on the VERIFIED arm only. The op's signed `(action_id,
                // nonce)` identity - bound to the op by a digest of the
                // canonical signed bytes (F1) - is recorded durably in the SAME
                // transaction as the CAS (`transition_cas_once`), so it is
                // consumed iff the op applied: a re-delivery of an applied op
                // is an idempotent noop, a DIFFERENT op under the same identity
                // is `skipped` (never a noop), and an op that missed the CAS or
                // hit an error keeps its identity for the retry. A nonce that
                // is not exactly 16 bytes is refused before the CAS (F3).
                let Some((nonce, digest)) = verified_op_identity(op, &signable, "sync_push") else {
                    skipped += 1;
                    continue;
                };
                let outcome = crate::actions::transition_cas_once(
                    conn,
                    &crate::actions::RemoteTransition {
                        action_id: &op.action_id,
                        from: op.from_state,
                        to: op.to_state,
                        claimed_by: op.claimed_by.as_deref(),
                        now: op.updated_at,
                        nonce,
                        digest,
                    },
                );
                match tally_remote_transition(op, outcome, "sync_push") {
                    TransitionTally::Applied => action_transitions_applied += 1,
                    TransitionTally::Noop => noop += 1,
                    TransitionTally::Skipped => skipped += 1,
                }
            }
            crate::federation::receive_auth::TransitionAuthz::AcceptUnverified => {
                // F2: admitted WITHOUT a verified signature (rollout hatch
                // `AI_MEMORY_FED_REQUIRE_TRANSITION_SIG=0`: unsigned op, or an
                // actor with no enrolled key). Plain CAS; records NO identity,
                // so an unauthenticated nonce can never pre-empt the real
                // actor's later signed op.
                let outcome = crate::actions::transition_cas(
                    conn,
                    &op.action_id,
                    op.from_state,
                    op.to_state,
                    op.claimed_by.as_deref(),
                    op.updated_at,
                )
                .map(crate::actions::RemoteCasOutcome::Fresh);
                match tally_remote_transition(op, outcome, "sync_push") {
                    TransitionTally::Applied => action_transitions_applied += 1,
                    TransitionTally::Noop => noop += 1,
                    TransitionTally::Skipped => skipped += 1,
                }
            }
            verdict => {
                const M_PCO_ACT: &str = "sync_push: action transition";
                let id = &op.action_id;
                tracing::warn!("{M_PCO_ACT} {id} refused ({verdict:?})");
                skipped += 1;
            }
        }
    }

    // FED-RQ-01 (#1936) — process incoming resolved commit-checkpoints.
    // FAIL-CLOSED authorization (a resolution is an authority-granting write,
    // like action_transitions): each resolution's Ed25519 attestation is
    // verified against the RESOLVER'S enrolled key (never the wire
    // `resolver_pubkey` — the #1718/#87 authority-lane discipline) via
    // `receive_auth::authorize_remote_checkpoint_resolution` BEFORE the
    // first-resolution-wins CRDT apply (`checkpoints::apply_inbound_resolution`).
    // The receiver NEVER re-signs; the sender's attestation is persisted
    // verbatim (v0.8.0 local-substrate rule). Per-item skip on
    // unverifiable/conflict — the batch survives. No storage quota is charged
    // (a resolution is a state change, not net-new authorship — #1544 scope).
    // Format spine votes: `4d3ea1c5` + #1947 decision `00d599ec`.
    let mut checkpoints_applied = 0usize;
    let mut checkpoints_conflicted = 0usize;
    let require_checkpoint_sig = crate::federation::receive_auth::require_checkpoint_sig_enabled();
    for cp in lanes.checkpoints {
        if validate::validate_id(&cp.id).is_err()
            || validate::validate_namespace(&cp.namespace).is_err()
        {
            skipped += 1;
            continue;
        }
        // Only RESOLVED checkpoints federate — a pending checkpoint carries no
        // resolution attestation, so there is nothing to authorize or apply.
        if cp.state == crate::models::CheckpointState::Pending {
            skipped += 1;
            continue;
        }
        // Gate 1 / #2650 — format validation is not scope. Resolver-key crypto
        // answers "who resolved"; this choke answers "may this peer write a
        // freeze-anchor resolution touching this checkpoint".
        //
        // #2708 (CB-3, CWE-284, security-high) — the write subject is NOT the
        // attacker-chosen wire `cp.namespace` on the pending→resolved arm. The
        // `apply_inbound_resolution` CAS keys on `(id, state)` only: when a
        // local row exists it resolves THAT row and never writes its namespace,
        // so a peer scoped to `public/*` could otherwise present a `public/ok`
        // wire namespace and resolve a `secure/ops` freeze anchor by id (the
        // #2447 stored-vs-claimed split, applied to checkpoints). Mirror the
        // memories lane exactly (`inbound_write_namespace_authorized` with BOTH
        // the claimed AND the STORED namespace): resolve the local row's stored
        // namespace by id and refuse when EITHER is out of scope. This keeps
        // the two legitimate arms intact — a first-landing resolution (no local
        // row) creates under the claimed namespace (checked; stored is None),
        // while a resolution of a locally-pending anchor is confined to that
        // anchor's STORED namespace. The probe is elided when Layer 1 is not
        // armed for this peer (`ns_scope_needs_existing`), so zero-config
        // deployments pay ZERO extra reads. Postgres still skips apply entirely
        // (#2464/#1936) — confinement still runs so both backends refuse
        // out-of-scope rows the same way.
        let existing_cp_ns = if ns_scope_needs_existing {
            match crate::checkpoints::namespace_by_id(conn, &cp.id) {
                Ok(ns) => ns,
                Err(e) => {
                    // Fail CLOSED: an unresolvable existence probe cannot be
                    // reported as "provably no local row" — that is exactly the
                    // input the stored-vs-claimed relocate bypass needs.
                    tracing::warn!(target: ATTESTATION_TRACE_TARGET, checkpoint_id = %cp.id, "sync_push: checkpoint namespace-scope pre-resolve failed for {}: {e}; refusing the resolution (#2708 fail-closed)", cp.id);
                    skipped += 1;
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
            &attest_cfg,
            peer_header_owned,
            require_push_ns_scope,
        ) {
            skipped += 1;
            continue;
        }
        let enrolled = match cp.resolved_by.as_deref() {
            Some(a) => match crate::db::lookup_verifying_keys_at_sqlite(conn, a, cp.resolved_at) {
                Ok(keys) => keys,
                Err(e) => {
                    const M_PCO_CK: &str = "sync_push: verifying-key lookup failed for checkpoint";
                    tracing::warn!(target: ATTESTATION_TRACE_TARGET, checkpoint_id = %cp.id, actor = %a, error = %e, "{M_PCO_CK}");
                    skipped += 1;
                    continue;
                }
            },
            None => Vec::new(),
        };
        let cond_hash = crate::identity::sign::checkpoint_condition_sha256(&cp.condition);
        let signable_v2 = crate::checkpoints::resolution_signable_v2(cp, &cond_hash);
        match crate::federation::receive_auth::authorize_remote_checkpoint_resolution_v2_any(
            &signable_v2,
            &cp.signature,
            &enrolled,
            require_checkpoint_sig,
        ) {
            // #3164 — `Accept(key)` is the authenticated verdict (the key that
            // verified the resolution); `AcceptUnverified` is the permissive
            // `require_checkpoint_sig = false` rollout window. Both apply the
            // resolution, which is byte-identical to the pre-split behaviour of
            // the single `Accept` arm — the split exists so no caller can
            // mistake the permissive outcome for an authenticated one.
            crate::federation::receive_auth::CheckpointResolutionAuthz::Accept(_)
            | crate::federation::receive_auth::CheckpointResolutionAuthz::AcceptUnverified => {
                if body.dry_run {
                    noop += 1;
                    continue;
                }
                // #3049 — federation-RECEIVE secret screen, checkpoint arm.
                // `apply_inbound_resolution` persists the wire `resolution` /
                // `resolution_note` onto a locally-pending anchor and the WHOLE
                // wire row (`title` / `condition` / `metadata` too) on the
                // first-landing INSERT arm — none of it screened before #3049.
                // REDACT-only, and applied AFTER
                // `authorize_remote_checkpoint_resolution` so the resolver-key
                // attestation is still checked against the bytes the resolver
                // actually signed. The helper clears the presented attestation
                // iff it had to redact the SIGNED `resolution` field (#2340).
                let screened_cp = crate::secret_screen::redact_checkpoint_for_storage(cp);
                let cp = screened_cp.as_ref().unwrap_or(cp);
                match crate::checkpoints::apply_inbound_resolution(conn, cp) {
                    Ok(crate::checkpoints::InboundResolutionOutcome::Applied) => {
                        checkpoints_applied += 1;
                    }
                    Ok(crate::checkpoints::InboundResolutionOutcome::Noop) => noop += 1,
                    Ok(crate::checkpoints::InboundResolutionOutcome::Conflict) => {
                        const M_PCO_04: &str = "sync_push: inbound checkpoint resolution conflicts with a different local resolution — first-resolution-wins, keeping local (#1936)";
                        tracing::warn!(target: ATTESTATION_TRACE_TARGET, checkpoint_id = %cp.id, "{M_PCO_04}");
                        checkpoints_conflicted += 1;
                        skipped += 1;
                    }
                    Ok(crate::checkpoints::InboundResolutionOutcome::RefusedReservedKind) => {
                        // PR-1 / L5 (#2708-sibling, CWE-284): the CLAIMED wire or
                        // STORED by-id checkpoint names a substrate-RESERVED
                        // anchor (audit-head witness, governance verdict/
                        // enforcement, peer-head entanglement,
                        // re-anchor). A wire-reachable `/sync/push` MUST NOT steer
                        // the substrate's own audit-signal spine — per-item skip,
                        // the batch survives.
                        const M_PCO_05: &str = "sync_push: refusing inbound resolution of a substrate-reserved checkpoint anchor (L5 audit-signal poisoning, #2708-sibling); skipping this entry, batch survives";
                        tracing::warn!(target: ATTESTATION_TRACE_TARGET, checkpoint_id = %cp.id, condition_type = %cp.condition_type.as_str(), namespace = %cp.namespace, "{M_PCO_05}");
                        skipped += 1;
                    }
                    Err(e) => {
                        const M_PCO_CP: &str = "sync_push: checkpoint resolution apply failed for";
                        let id = &cp.id;
                        tracing::warn!("{M_PCO_CP} {id}: {e}");
                        skipped += 1;
                    }
                }
            }
            verdict => {
                tracing::warn!(target: ATTESTATION_TRACE_TARGET, checkpoint_id = %cp.id, "sync_push: inbound checkpoint resolution refused ({verdict:?}) (#1936)");
                skipped += 1;
            }
        }
    }

    // v0.6.2 (S35): process incoming namespace_meta rows. Applies via
    // `set_namespace_standard` so the peer's inheritance-chain walk has
    // the originator's explicit parent link. The standard memory itself
    // rides on the same push via `memories` (or arrived earlier through
    // `broadcast_store_quorum`); the namespace-meta row closes the gap.
    let mut namespace_meta_applied = 0usize;
    // #2479 (CWE-284) — sender-visible refusal count for BOTH governance-standard
    // lanes. It is deliberately NOT folded into `skipped`: this funnel enqueues
    // nothing to the push DLQ (#2498), so a refused entry is LOST rather than
    // retried, and `skipped` already aggregates malformed ids, absent standard
    // memories and quota refusals — the sender, the only party that can retry,
    // could not attribute it. A governance-replication stop is invisible in a
    // way a memory-replication stop is not: both nodes keep answering
    // `get_standard` confidently with divergent policy.
    let mut namespace_meta_refused = 0usize;
    for entry in lanes.namespace_meta {
        if validate::validate_namespace(&entry.namespace).is_err()
            || validate::validate_id(&entry.standard_id).is_err()
        {
            skipped += 1;
            continue;
        }
        if body.dry_run {
            noop += 1;
            continue;
        }
        // #2479 (CWE-284) — confine the governance-STANDARD bind to the peer's
        // namespace scope. `set_namespace_standard` writes the explicit parent
        // that `build_namespace_chain` walks, and that chain is what
        // `resolve_governance_policy` consumes, so an ungated row re-writes the
        // rules every subsequent LOCAL write to that namespace is judged
        // against. Gates the UNION of the row's own namespace and the parent it
        // splices above it; see `inbound_namespace_meta_authorized` for the
        // reach this does NOT close (descendants by inheritance; the namespace
        // the `standard_id` memory itself lives in).
        if ns_gate_enabled {
            if !crate::federation::receive_auth::inbound_namespace_meta_authorized(
                crate::federation::receive_auth::LANE_NAMESPACE_META,
                &entry.namespace,
                entry.parent_namespace.as_deref(),
                &attest_cfg,
                peer_header_owned,
                require_push_ns_scope,
            ) {
                namespace_meta_refused += 1;
                skipped += 1;
                continue;
            }
            // AFTER the verdict, never before: a refused entry severs nothing,
            // so warning about it would be false.
            warn_on_severed_out_of_scope_parent(
                conn,
                crate::federation::receive_auth::LANE_NAMESPACE_META,
                &entry.namespace,
                entry.parent_namespace.as_deref(),
                &attest_cfg,
                peer_header_owned,
            );
        }
        // #4478 / #4495 — the shared #3758 + #4356 verdict for the agent the
        // peer is authenticated to act for, in EVERY binding state, read,
        // decided, written and re-checked (no detaching re-parent) INSIDE one
        // write transaction (race-safe on the single sqlite writer). The
        // standard's existence is checked first, so a missing standard is the
        // same not-found skip as on postgres. A refusal rolls the transaction
        // back and is a per-entry skip counted under `namespace_meta_refused`;
        // the batch survives.
        let applied = crate::storage::in_write_txn(conn, || {
            crate::federation::ns_meta_ancestor_gate::federated_bind_conn(
                conn,
                &entry.namespace,
                &entry.standard_id,
                entry.parent_namespace.as_deref(),
                |owner| {
                    crate::federation::ns_meta_ancestor_gate::federated_bind_actor(
                        peer_header_owned,
                        &body.sender_agent_id,
                        owner,
                        &attest_cfg,
                        peer_attestation::trust_body_agent_id_bypass(),
                    )
                },
            )
        });
        match applied {
            Ok(()) => namespace_meta_applied += 1,
            Err(e)
                if e
                    .downcast_ref::<crate::federation::ns_meta_ancestor_gate::FederatedBindRefused>()
                    .is_some() =>
            {
                tracing::warn!(target: ATTESTATION_TRACE_TARGET, "{}", crate::federation::ns_meta_ancestor_gate::ANCESTOR_GATE_SKIP_LOG);
                namespace_meta_refused += 1;
                skipped += 1;
            }
            Err(e) => {
                const M_PCO_NS: &str = "sync_push: set_namespace_standard failed for";
                let ns = &entry.namespace;
                tracing::warn!("{M_PCO_NS} {ns}: {e}");
                skipped += 1;
            }
        }
    }

    // v0.6.2 (S35 follow-up): process incoming namespace_meta_clears. Applies
    // via `db::clear_namespace_standard` so the peer drops its meta row and
    // subsequent `get_standard` returns empty. Missing-on-peer namespaces
    // no-op (`changed == 0`) — replays are safe.
    let mut namespace_meta_cleared = 0usize;
    for ns in lanes.namespace_meta_clears {
        if validate::validate_namespace(ns).is_err() {
            skipped += 1;
            continue;
        }
        if body.dry_run {
            noop += 1;
            continue;
        }
        // #2479 (CWE-284) — the DESTRUCTIVE twin. `clear_namespace_standard` is
        // a bare `DELETE FROM namespace_meta WHERE namespace = ?` with no
        // existence precondition and no tombstone: it removes the standard AND
        // the parent link in one statement, and because governance is
        // allow-on-silence an absent policy resolves PERMISSIVE — so this lane
        // DISARMS a namespace (and, by inheritance, its descendants) rather than
        // merely rewriting it. There is no `standard_id` on this lane, hence no
        // parent to gate: the namespace is the whole subject.
        if ns_gate_enabled {
            if !crate::federation::receive_auth::inbound_namespace_meta_authorized(
                crate::federation::receive_auth::LANE_NAMESPACE_META_CLEARS,
                ns,
                None,
                &attest_cfg,
                peer_header_owned,
                require_push_ns_scope,
            ) {
                namespace_meta_refused += 1;
                skipped += 1;
                continue;
            }
            // AFTER the verdict — see the sibling loop above.
            warn_on_severed_out_of_scope_parent(
                conn,
                crate::federation::receive_auth::LANE_NAMESPACE_META_CLEARS,
                ns,
                None,
                &attest_cfg,
                peer_header_owned,
            );
        }
        match db::clear_namespace_standard(conn, ns) {
            Ok(true) => namespace_meta_cleared += 1,
            Ok(false) => noop += 1,
            Err(e) => {
                tracing::warn!("sync_push: clear_namespace_standard failed for {ns}: {e}");
                skipped += 1;
            }
        }
    }

    // Advance the vector clock with the highest `updated_at` we observed.
    // Skipped in dry-run mode since the caller is only previewing.
    if !body.dry_run
        && let Some(at) = latest_seen
        && let Err(e) = db::sync_state_observe(conn, local_agent_id, &body.sender_agent_id, at)
    {
        tracing::warn!("sync_push: sync_state_observe failed: {e}");
    }

    // v0.8.0 Pillar-3 (#1709) / #224 Task 3a.1 — CRDT-lite merge: fold
    // the sender's vector clock into the receiver's persisted sync-state
    // (pointwise max), monotonic (an older incoming timestamp never
    // regresses a newer stored entry). Skipped in dry-run.
    //
    // v1.0.0 #2718 / CB-14 (relates #2670) — this fold is now PER-KEY
    // AUTHORIZED. Pre-fix it called the un-gated `db::sync_state_merge`,
    // which folded EVERY entry in `body.sender_clock`, so a hostile /
    // buggy peer A could inject an arbitrarily-high timestamp for peer
    // B's key and permanently PIN B's cursor (every later pull from B
    // then returns zero rows). A peer is only authorized to advance its
    // OWN clock entry, so the fold now accepts ONLY the entry keyed by
    // `body.sender_agent_id` — the sender can move its own clock forward
    // and NOTHING ELSE. Peer A's push can never touch peer B's entry.
    if !body.dry_run
        && let Err(e) = db::sync_state_merge_authorized(
            conn,
            local_agent_id,
            &body.sender_agent_id,
            &body.sender_clock,
        )
    {
        tracing::warn!("sync_push: sync_state_merge failed: {e}");
    }

    counters.noop = noop;
    counters.skipped = skipped;
    counters.signals_applied = signals_applied;
    counters.action_transitions_applied = action_transitions_applied;
    counters.checkpoints_applied = checkpoints_applied;
    counters.checkpoints_conflicted = checkpoints_conflicted;
    counters.namespace_meta_applied = namespace_meta_applied;
    counters.namespace_meta_refused = namespace_meta_refused;
    counters.namespace_meta_cleared = namespace_meta_cleared;
}
