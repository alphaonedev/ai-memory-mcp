// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Postgres `/sync/push` graph and coordination receive stages:
//! `deletions[]`, `links[]`, `signals[]`, and `action_transitions[]`.

use crate::handlers::federation_receive::{
    ATTESTATION_TRACE_TARGET, signal_author_authorized, signal_wire_signature_forged,
};
use crate::validate;

use super::push_types::{PG_FUNNEL_LABEL, PushCounters, PushEnv};

#[allow(clippy::too_many_lines)]
pub(super) async fn apply_deletions(env: &PushEnv<'_>, counters: &mut PushCounters) {
    // ---- deletions ---------------------------------------------------
    for del_id in &env.body.deletions {
        if validate::validate_id(del_id).is_err() {
            counters.skipped += 1;
            continue;
        }
        if env.body.dry_run {
            counters.noop += 1;
            continue;
        }
        // #1934 (CWE-284) POSTGRES PARITY, landed with #2447 — the #1934 fix
        // confined the SQLITE delete loop to the peer's `allowed_namespaces`
        // but never reached this twin, so a `public/*`-scoped peer could
        // hard-delete a `secure/ops` row on any postgres-backed node by id.
        // `PostgresStore::apply_remote_deletion` discards its `_ctx` entirely
        // (deliberately — see the trait doc), so nothing downstream re-checks.
        //
        // #2488 (CWE-284, GA blocker) — the #2447 form wrapped this whole gate
        // in `env.ns_scope_needs_existing`, i.e. in `inbound_write_needs_existing_
        // namespace`, which is the read-ELISION predicate and returns FALSE for
        // an enrolled peer whose `allowed_namespaces` is empty — exactly the
        // peer shape Layer 2 was voted in to refuse. So the gate was
        // structurally unreachable for that shape and `apply_remote_deletion`
        // ran unguarded: the peer that may not write anywhere could still
        // destroy anything. #3582 also arms the guard when scope is required
        // with no allowlist. The shared verdict decides, and the probe stays
        // elided on the Layer-2-only shapes where its answer cannot change the
        // verdict — so the fix costs ZERO extra reads versus pre-#2488.
        // A missing row stays a no-op (the peer may have GC'd it); an
        // UNRESOLVABLE row fails closed with a distinguishable cause.
        // Fable 5 1×7 vote (4d3ea1c5).
        if crate::federation::receive_auth::inbound_namespace_gate_enabled(
            env.attest_cfg,
            env.require_push_ns_scope,
        ) {
            let needs_stored = crate::federation::receive_auth::peer_declares_namespace_scope(
                env.peer_header,
                env.attest_cfg,
            );
            let stored_ns = if needs_stored {
                // #9147 — fall back to the archived copy (sqlite twin).
                match env.live_or_archived_namespace(del_id).await {
                    Ok(Some(namespace)) => Some(namespace),
                    Ok(None) => {
                        counters.noop += 1;
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %del_id, cause = crate::federation::receive_auth::CAUSE_NAMESPACE_PROBE_UNRESOLVABLE, error = %e, "sync_push: refusing federated deletion of {del_id} — the target row's namespace is UNRESOLVABLE on this node, so the scope gate cannot decide (#1934/#2488 fail-closed). This row cannot be federated-deleted until the read succeeds; investigate the storage error rather than the peer's scope.");
                        counters.skipped += 1;
                        continue;
                    }
                }
            } else {
                None
            };
            if !crate::federation::receive_auth::inbound_by_id_namespace_authorized(
                crate::federation::receive_auth::LANE_DELETIONS,
                del_id,
                stored_ns.as_deref(),
                env.attest_cfg,
                env.peer_header,
                env.require_push_ns_scope,
            ) {
                counters.skipped += 1;
                continue;
            }
        }
        match env
            .app
            .store
            .apply_remote_deletion_authorized(env.ctx, del_id, &|id: &str, stored: &str| {
                env.by_id_verdict(crate::federation::receive_auth::LANE_DELETIONS, id, stored)
            })
            .await
        {
            Ok(true) => counters.deleted += 1,
            Ok(false) => counters.noop += 1,
            Err(e) => {
                tracing::warn!("sync_push: apply_remote_deletion failed for {del_id}: {e}");
                counters.skipped += 1;
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(super) async fn apply_links(env: &PushEnv<'_>, counters: &mut PushCounters) {
    // ---- links -------------------------------------------------------
    //
    // H3 verify path: when a link arrives with a signature + observed_by,
    // verify against the locally enrolled public key. Tampered = skip.
    // Unknown observed_by = accept-and-flag as unsigned. Successful =
    // peer_attested. Mirrors the sqlite-backed handler's H3 contract.
    for link in &env.body.links {
        if validate::RequestValidator::validate_link_triple(
            &link.source_id,
            &link.target_id,
            link.relation.as_str(),
        )
        .is_err()
        {
            counters.skipped += 1;
            continue;
        }
        if env.body.dry_run {
            counters.noop += 1;
            continue;
        }
        // #2711 (CWE-284, CB-7) — namespace confinement for links[] on the
        // POSTGRES funnel (sqlite-twin parity; the sqlite lane is #2489). A link
        // binds two endpoints, so BOTH endpoints' STORED namespaces are the
        // subject — a claimed-only gate would let a `public/*`-scoped peer relate
        // (and thereby relocate-by-reference) a `secure/ops` row by id. Gate
        // under an allowlist OR required scope (#3582); only the explicit
        // no-allowlist opt-out bypasses it. A failed probe fails CLOSED (skip);
        // a missing endpoint under Layer 1 cannot prove scope, so it fails CLOSED
        // too. The probe is the SCALAR `MemoryStore::namespace_by_id` (never a
        // full-row `get` — the #2488 decrypt-fail-closed / over-read lesson).
        if crate::federation::receive_auth::inbound_namespace_gate_enabled(
            env.attest_cfg,
            env.require_push_ns_scope,
        ) {
            let needs_stored = crate::federation::receive_auth::peer_declares_namespace_scope(
                env.peer_header,
                env.attest_cfg,
            );
            let src_ns = if needs_stored {
                match env.stored_namespace(&link.source_id).await {
                    Ok(ns) => ns,
                    Err(e) => {
                        const M_GRAPH_02: &str = "sync_push (postgres): refusing federated link — source namespace unresolvable (#2711 fail-closed)";
                        tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %link.source_id, error = %e, "{M_GRAPH_02}");
                        counters.skipped += 1;
                        continue;
                    }
                }
            } else {
                None
            };
            let dst_ns = if needs_stored {
                match env.stored_namespace(&link.target_id).await {
                    Ok(ns) => ns,
                    Err(e) => {
                        const M_GRAPH_03: &str = "sync_push (postgres): refusing federated link — target namespace unresolvable (#2711 fail-closed)";
                        tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %link.target_id, error = %e, "{M_GRAPH_03}");
                        counters.skipped += 1;
                        continue;
                    }
                }
            } else {
                None
            };
            // Missing endpoint under Layer 1: fail closed (cannot prove scope).
            if needs_stored && (src_ns.is_none() || dst_ns.is_none()) {
                const M_GRAPH_04: &str = "sync_push (postgres): refusing federated link — endpoint missing so scope cannot decide (#2711)";
                tracing::warn!(target: ATTESTATION_TRACE_TARGET, source_id = %link.source_id, target_id = %link.target_id, "{M_GRAPH_04}");
                counters.skipped += 1;
                continue;
            }
            let src_ok = crate::federation::receive_auth::inbound_by_id_namespace_authorized(
                crate::federation::receive_auth::LANE_LINKS,
                &link.source_id,
                src_ns.as_deref(),
                env.attest_cfg,
                env.peer_header,
                env.require_push_ns_scope,
            );
            let dst_ok = crate::federation::receive_auth::inbound_by_id_namespace_authorized(
                crate::federation::receive_auth::LANE_LINKS,
                &link.target_id,
                dst_ns.as_deref(),
                env.attest_cfg,
                env.peer_header,
                env.require_push_ns_scope,
            );
            if !src_ok || !dst_ok {
                counters.skipped += 1;
                continue;
            }
        }
        let attest_level = match (link.signature.as_deref(), link.observed_by.as_deref()) {
            (Some(sig_bytes), Some(observed_by)) => {
                let at_ts = crate::identity::verify::parse_rfc3339_unix_secs(&link.created_at);
                let pubkeys = match env
                    .app
                    .store
                    .lookup_verifying_keys_at(observed_by, at_ts)
                    .await
                {
                    Ok(keys) => keys,
                    Err(e) => {
                        const M_G05K: &str = "sync_push: verifying-key lookup failed for link";
                        tracing::warn!(target: ATTESTATION_TRACE_TARGET, observed_by = %observed_by, error = %e, "{M_G05K}");
                        counters.skipped += 1;
                        continue;
                    }
                };
                if pubkeys.is_empty() {
                    crate::models::AttestLevel::Unsigned.as_str()
                } else {
                    let signable_v2 = crate::identity::sign::SignableLinkV2 {
                        v1: crate::identity::sign::SignableLink {
                            src_id: &link.source_id,
                            dst_id: &link.target_id,
                            relation: link.relation.as_str(),
                            observed_by: Some(observed_by),
                            created_at: Some(link.created_at.as_str()),
                            valid_from: link.valid_from.as_deref(),
                            valid_until: link.valid_until.as_deref(),
                        },
                        source_cid: link.source_cid.as_deref(),
                        target_cid: link.target_cid.as_deref(),
                    };
                    match crate::identity::verify::verify_link_v2_with_any_key(
                        &pubkeys,
                        &signable_v2,
                        sig_bytes,
                    ) {
                        Ok(_) => crate::models::AttestLevel::PeerAttested.as_str(),
                        Err(e) => {
                            const M_G05A: &str = "sync_push: signature rejected for link";
                            const M_G05B: &str = "from observed_by=";
                            let (s, t, r) = (&link.source_id, &link.target_id, &link.relation);
                            let o = observed_by;
                            tracing::warn!("{M_G05A} ({s} -> {t} / {r}) {M_G05B}{o}: {e}");
                            counters.skipped += 1;
                            continue;
                        }
                    }
                }
            }
            _ => crate::models::AttestLevel::Unsigned.as_str(),
        };
        match env
            .app
            .store
            .apply_remote_link_authorized(env.ctx, link, attest_level, &|id: &str, stored: &str| {
                env.by_id_verdict(crate::federation::receive_auth::LANE_LINKS, id, stored)
            })
            .await
        {
            Ok(()) => {
                counters.links_applied += 1;
                if let Err(e) = env
                    .app
                    .store
                    .inbound_taint_op(
                        crate::federation::inbound_taint::InboundTaintOp::PropagateLink {
                            source_id: &link.source_id,
                            target_id: &link.target_id,
                            relation: link.relation.as_str(),
                        },
                    )
                    .await
                {
                    const M_GRAPH_06: &str =
                        "sync_push (postgres): post-link ancestor taint propagation failed";
                    tracing::warn!(target: crate::federation::inbound_taint::TRACE_TARGET, source_id = %link.source_id, target_id = %link.target_id, error = %e, "{M_GRAPH_06}");
                }
            }
            Err(e) => {
                const M_G07: &str = "sync_push: apply_remote_link failed";
                let (s, t, r) = (&link.source_id, &link.target_id, &link.relation);
                tracing::warn!("{M_G07} ({s} -> {t} / {r}): {e}");
                counters.skipped += 1;
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(super) async fn apply_signals(env: &PushEnv<'_>, counters: &mut PushCounters) {
    // #3075 — the `unsupported_on_postgres` bucket that used to sit HERE is
    // gone: `archives[]`, `restores[]`, `pendings[]`, `pending_decisions[]`,
    // `namespace_meta[]`, `namespace_meta_clears[]` and `checkpoints[]` all
    // apply through the SAL trait now, each behind the SAME `receive_auth`
    // verdict the sqlite receiver runs (see their loops below). The counter
    // itself is retained and reported as zero — see its declaration above for
    // why the field must not be dropped from the wire, and what a future
    // un-migrated subcollection must do instead of omitting itself.
    //
    // #1718 — signals round-trip via the SAL trait (`apply_remote_signal`:
    // accept-and-flag-unsigned, idempotent on the UUID, forged-sig refused) —
    // sqlite-twin parity. The #1544 storage-bytes quota lives on the SQLite
    // metadata DB even on postgres-backed daemons (same as the memories loop
    // above), so it is charged via `env.app.db` before the trait write.
    let require_signal_sig = crate::federation::receive_auth::require_signal_sig_enabled();
    for sig in &env.body.signals {
        if validate::validate_id(&sig.id).is_err() {
            counters.skipped += 1;
            continue;
        }
        // #4408 — a federated signal whose recipient fails the agent-id
        // contract is a PER-SIGNAL skip on BOTH backends, before any quota
        // charge, insert or audit; the rest of the push still applies. The
        // value is never logged or echoed.
        if crate::validate::validate_signal_recipient(sig.to_agent.as_deref()).is_err() {
            tracing::warn!("federation signal skipped: invalid recipient");
            counters.skipped += 1;
            continue;
        }
        // #4027 — refuse a forged (present-but-invalid) wire signature HERE, on
        // the original bytes, BEFORE the #3049 secret screen below: the screen
        // clears the attestation when it redacts a signed field, and the
        // store-side check in `apply_remote_signal` only sees a non-empty
        // signature — so a forged signal was laundered into an accepted
        // unsigned one when `AI_MEMORY_FED_REQUIRE_SIGNAL_SIG=0`. One predicate
        // shared with the sqlite twin (which always checked first).
        if signal_wire_signature_forged(sig) {
            const M_G08A: &str = "sync_push(store): signal";
            const M_G08B: &str = "has an invalid signature — skipping (forged)";
            let id = &sig.id;
            tracing::warn!("{M_G08A} {id} {M_G08B}");
            counters.skipped += 1;
            continue;
        }
        // #1843 (v0.8.1) — bind `from_agent` to the enrolled peer's authorship
        // (sqlite-twin parity; see `federation_receive::signal_author_authorized`).
        // The author binding is checked here, before the quota charge + trait
        // write, and is a PER-SIGNAL skip — the rest of the push still applies.
        let sig_keys = if require_signal_sig {
            match env
                .app
                .store
                .lookup_verifying_keys_at(&sig.from_agent, Some(sig.created_at))
                .await
            {
                Ok(keys) => Some(keys),
                Err(e) => {
                    const M_G08K: &str = "sync_push(store): verifying-key lookup failed for signal";
                    tracing::warn!(target: ATTESTATION_TRACE_TARGET, signal_id = %sig.id, from_agent = %sig.from_agent, error = %e, "{M_G08K}");
                    counters.skipped += 1;
                    continue;
                }
            }
        } else {
            None
        };
        if !signal_author_authorized(
            sig,
            &env.body.sender_agent_id,
            env.attest_cfg,
            env.peer_header,
            require_signal_sig,
            sig_keys.as_deref(),
        ) {
            counters.skipped += 1;
            continue;
        }
        // #2711 (CWE-284, CB-7) — namespace confinement for signals[] on the
        // POSTGRES funnel (sqlite-twin parity; the sqlite lane is #2489).
        // Authorship (`signal_author_authorized` above) answers "who authored";
        // this choke answers "may this peer write in the signal's namespace". The
        // subject is the signal's own claimed namespace. With no allowlist,
        // `inbound_write_namespace_authorized` still enforces required scope (#3582).
        if !crate::federation::receive_auth::inbound_write_namespace_authorized(
            crate::federation::receive_auth::LANE_SIGNALS,
            &sig.id,
            &sig.namespace,
            None,
            env.attest_cfg,
            env.peer_header,
            env.require_push_ns_scope,
        ) {
            counters.skipped += 1;
            continue;
        }
        // #4026 — idempotent replay: a signal already stored here is a
        // converged no-op and must NOT be charged against the author's
        // cumulative storage-bytes quota (sqlite-twin parity: that funnel probes
        // before charging). The outcome-based refund after the write below
        // covers the concurrent duplicate this probe cannot see.
        match env.app.store.signal_get(env.ctx, &sig.id).await {
            Ok(Some(_)) => {
                counters.noop += 1;
                continue;
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!("sync_push(store): signal get failed for {}: {e}", sig.id);
                counters.skipped += 1;
                continue;
            }
        }
        if env.body.dry_run {
            counters.noop += 1;
            continue;
        }
        // #3049 / #3269 / #3278 — federation-RECEIVE secret screen for the
        // coordination plane on the POSTGRES funnel (sqlite-twin parity; the
        // sqlite lane screens at `federation_receive::sync_push`). Before this,
        // the postgres receive path applied signal `subject` / `body` /
        // `reference_ids` VERBATIM via `apply_remote_signal` — a credential
        // shipped by an `off`-mode or hostile peer landed unscreened. REDACT-
        // only, and AFTER the authorship / namespace gates above so those see
        // the bytes the peer signed. When the screen mutates the SIGNED surface
        // (`subject`/`body`) the helper clears the now-stale attestation, so the
        // subsequent `apply_remote_signal` verify accepts it as unsigned (#2340).
        let screened_signal = crate::secret_screen::redact_signal_for_storage(sig);
        let sig = screened_signal.as_ref().unwrap_or(sig);
        let bytes = i64::try_from(sig.body.to_string().len()).unwrap_or(i64::MAX);
        {
            let lock = env.app.db.lock().await;
            if let Err(e) = crate::storage::quotas_sqlite::check_and_record_storage_only(
                &lock.0,
                &sig.from_agent,
                &sig.namespace,
                bytes,
            ) {
                const M_G09: &str = "sync_push(store): signal";
                let id = &sig.id;
                tracing::warn!("{M_G09} {id} refused by storage quota: {e}");
                counters.skipped += 1;
                continue;
            }
        }
        // #4026 — the charge above is committed on the SQLite metadata DB
        // before this write on the postgres store, so it is compensated EXACTLY
        // when this call stored nothing: `AlreadyPresent` (a duplicate that
        // raced past the probe above) and any `Err`, which by the trait's
        // documented invariant means nothing was persisted.
        let outcome = env.app.store.apply_remote_signal(env.ctx, sig).await;
        if !matches!(&outcome, Ok(o) if o.stored_now()) {
            let lock = env.app.db.lock().await;
            if let Err(e) =
                crate::quotas::refund_storage_only(&lock.0, &sig.from_agent, &sig.namespace, bytes)
            {
                crate::quotas::log_refund_op_failed(&sig.from_agent, &e);
            }
        }
        match outcome {
            Ok(crate::store::RemoteSignalApply::Inserted(_)) => counters.signals_applied += 1,
            Ok(crate::store::RemoteSignalApply::AlreadyPresent) => counters.noop += 1,
            Err(crate::store::StoreError::InvalidInput { .. }) => {
                const M_G10: &str = "sync_push(store): signal";
                let id = &sig.id;
                tracing::warn!("{M_G10} {id} refused (invalid signature)");
                counters.skipped += 1;
            }
            Err(e) => {
                tracing::warn!("sync_push(store): signal apply failed for {}: {e}", sig.id);
                counters.skipped += 1;
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(super) async fn apply_action_transitions(env: &PushEnv<'_>, counters: &mut PushCounters) {
    // #1718 — action transitions round-trip via the SAL trait. FAIL-CLOSED
    // authorization (sqlite-twin parity): each op is authorized against the
    // attested actor's enrolled key + best-effort local lease before the atomic
    // compare-and-swap on the expected `from_state`. No storage quota — a
    // transition mutates existing action state, not net-new storage.
    let require_tx_sig = crate::federation::receive_auth::require_transition_sig_enabled();
    for op in &env.body.action_transitions {
        if validate::validate_id(&op.action_id).is_err() {
            counters.skipped += 1;
            continue;
        }
        let local = match env.app.store.action_get(env.ctx, &op.action_id).await {
            Ok(Some(a)) => a,
            Ok(None) => {
                counters.noop += 1;
                continue;
            }
            Err(e) => {
                const M_G11: &str = "sync_push(store): action get failed for";
                let id = &op.action_id;
                tracing::warn!("{M_G11} {id}: {e}");
                counters.skipped += 1;
                continue;
            }
        };
        // #2711 (CWE-284, CB-7) — namespace confinement for action_transitions[]
        // on the POSTGRES funnel (sqlite-twin parity; the sqlite lane is #2649).
        // Authentication is not authorization: the crypto authz below answers
        // "who signed"; this choke answers "may this peer touch the STORED action
        // namespace". Subject is the **stored** namespace already loaded for the
        // signable — no extra read. Zero-config short-circuits inside the helper.
        if !crate::federation::receive_auth::inbound_write_namespace_authorized(
            crate::federation::receive_auth::LANE_ACTION_TRANSITIONS,
            &op.action_id,
            &local.namespace,
            Some(local.namespace.as_str()),
            env.attest_cfg,
            env.peer_header,
            env.require_push_ns_scope,
        ) {
            counters.skipped += 1;
            continue;
        }
        if env.body.dry_run {
            counters.noop += 1;
            continue;
        }
        let enrolled = match op.claimed_by.as_deref() {
            Some(a) => match env
                .app
                .store
                .lookup_verifying_keys_at(a, Some(op.updated_at))
                .await
            {
                Ok(keys) => keys,
                Err(e) => {
                    const M_G11K: &str =
                        "sync_push(store): verifying-key lookup failed for transition";
                    tracing::warn!(target: ATTESTATION_TRACE_TARGET, action_id = %op.action_id, actor = %a, error = %e, "{M_G11K}");
                    counters.skipped += 1;
                    continue;
                }
            },
            None => Vec::new(),
        };
        let lease_holder = env
            .app
            .store
            .lease_get(env.ctx, &op.action_id)
            .await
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
                // #1805 + #4024 - per-transition anti-replay ATOMIC with the
                // apply (postgres twin of the sqlite `federation_receive`
                // path), VERIFIED arm only: the signed identity, bound to the
                // op by a digest of its canonical signed bytes (F1), is
                // recorded durably in the CAS transaction
                // (`action_transition_cas_once`). A nonce that is not exactly
                // 16 bytes is refused before the CAS (F3).
                let Some((nonce, digest)) =
                    crate::handlers::federation_receive::verified_op_identity(
                        op,
                        &signable,
                        PG_FUNNEL_LABEL,
                    )
                else {
                    counters.skipped += 1;
                    continue;
                };
                let outcome = env
                    .app
                    .store
                    .action_transition_cas_once(
                        env.ctx,
                        &crate::actions::RemoteTransition {
                            action_id: &op.action_id,
                            from: op.from_state,
                            to: op.to_state,
                            claimed_by: op.claimed_by.as_deref(),
                            now: op.updated_at,
                            nonce,
                            digest,
                        },
                    )
                    .await;
                match crate::handlers::federation_receive::tally_remote_transition(
                    op,
                    outcome,
                    PG_FUNNEL_LABEL,
                ) {
                    crate::handlers::federation_receive::TransitionTally::Applied => {
                        counters.action_transitions_applied += 1;
                    }
                    crate::handlers::federation_receive::TransitionTally::Noop => {
                        counters.noop += 1
                    }
                    crate::handlers::federation_receive::TransitionTally::Skipped => {
                        counters.skipped += 1
                    }
                }
            }
            crate::federation::receive_auth::TransitionAuthz::AcceptUnverified => {
                // F2: admitted WITHOUT a verified signature (rollout hatch
                // `AI_MEMORY_FED_REQUIRE_TRANSITION_SIG=0`): plain CAS, NO
                // identity recorded.
                let outcome = env
                    .app
                    .store
                    .action_transition_cas(
                        env.ctx,
                        &op.action_id,
                        op.from_state,
                        op.to_state,
                        op.claimed_by.as_deref(),
                        op.updated_at,
                    )
                    .await
                    .map(crate::actions::RemoteCasOutcome::Fresh);
                match crate::handlers::federation_receive::tally_remote_transition(
                    op,
                    outcome,
                    PG_FUNNEL_LABEL,
                ) {
                    crate::handlers::federation_receive::TransitionTally::Applied => {
                        counters.action_transitions_applied += 1;
                    }
                    crate::handlers::federation_receive::TransitionTally::Noop => {
                        counters.noop += 1
                    }
                    crate::handlers::federation_receive::TransitionTally::Skipped => {
                        counters.skipped += 1
                    }
                }
            }
            verdict => {
                const M_G12: &str = "sync_push(store): action transition";
                let id = &op.action_id;
                tracing::warn!("{M_G12} {id} refused ({verdict:?})");
                counters.skipped += 1;
            }
        }
    }
}
