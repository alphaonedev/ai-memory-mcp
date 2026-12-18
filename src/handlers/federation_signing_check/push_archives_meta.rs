// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Postgres `/sync/push` archive/restore and namespace-standard receive stages.

use crate::handlers::federation_receive::ATTESTATION_TRACE_TARGET;
use crate::validate;

use super::push_types::{PushCounters, PushEnv};
use crate::handlers::AppState;

/// #4478 — the federated `namespace_meta[]` bind on the store backend, gated
/// by the #4356 ancestor-owner check for the agent the pushing peer is
/// authenticated to act for (`crate::federation::ns_meta_ancestor_gate`).
/// Only the postgres adapter implements the in-transaction federated gate; any
/// other store refuses the entry (fail closed) rather than fall back to the
/// admin bypass.
#[cfg_attr(
    not(feature = "sal-postgres"),
    allow(
        unused_variables,
        clippy::unused_async,
        reason = "only the postgres arm uses the identity inputs; one signature for both legs"
    )
)]
async fn federated_namespace_meta_bind(
    app: &AppState,
    peer_header: Option<&str>,
    sender_agent_id: &str,
    attest_cfg: &crate::federation::peer_attestation::PeerAttestationConfig,
    namespace: &str,
    standard_id: &str,
    parent: Option<&str>,
) -> Result<(), crate::store::StoreError> {
    #[cfg(feature = "sal-postgres")]
    if let Some(pg) = app
        .store
        .as_any()
        .downcast_ref::<crate::store::postgres::PostgresStore>()
    {
        let bypass = crate::federation::peer_attestation::trust_body_agent_id_bypass();
        let actor_for = |owner: Option<&str>| {
            crate::federation::ns_meta_ancestor_gate::federated_bind_actor(
                peer_header,
                sender_agent_id,
                owner,
                attest_cfg,
                bypass,
            )
        };
        return pg
            .set_namespace_standard_federated(&actor_for, namespace, standard_id, parent)
            .await;
    }
    Err(crate::store::set_refusal_to_store_err(
        crate::ns_standard_ancestor::SetRefusal::Unverifiable,
        namespace,
    ))
}

/// #2479 / #3075 — postgres READER for the severed-out-of-scope-parent WARN.
///
/// The DECISION (unchanged-link short circuit, `namespace_allowed` verdict, WARN
/// text) lives once in
/// [`super::super::federation_receive::warn_on_severed_out_of_scope_parent_resolved`];
/// this function only supplies the stored `parent_namespace` the sqlite twin
/// reads through `db::get_namespace_meta_entry`. Observability-only and
/// deliberately fail-OPEN on a read error, exactly as the sqlite twin is: the
/// scope verdict has ALREADY been rendered by the caller and nothing downstream
/// consults this result, so a storage fault costs the log line and nothing else.
/// (`get_namespace_standard` returns `(standard_id, parent_namespace)`; only the
/// parent is used.)
async fn warn_on_severed_out_of_scope_parent_via_store(
    env: &PushEnv<'_>,
    lane: &str,
    namespace: &str,
    declared_parent: Option<&str>,
    attest_cfg: &crate::federation::peer_attestation::PeerAttestationConfig,
    peer_id: Option<&str>,
) {
    let stored_parent = match env
        .app
        .store
        .get_namespace_standard(env.apply_ctx, namespace)
        .await
    {
        Ok(Some((_standard_id, parent))) => parent,
        Ok(None) => return,
        Err(e) => {
            crate::handlers::federation_receive::warn_severed_parent_unreadable(
                lane, namespace, peer_id, &e,
            );
            return;
        }
    };
    crate::handlers::federation_receive::warn_on_severed_out_of_scope_parent_resolved(
        lane,
        namespace,
        stored_parent.as_deref(),
        declared_parent,
        attest_cfg,
        peer_id,
    );
}

#[allow(clippy::too_many_lines)]
pub(super) async fn apply_archives_and_restores(env: &PushEnv<'_>, counters: &mut PushCounters) {
    // ---- archives / restores (#2447, #3075) ----------------------------
    //
    // v0.6.2 (S29) sqlite-twin parity. `archives[]` is the SOFT move of a live
    // row into `archived_memories` (distinct from `deletions[]`, which hard
    // deletes); `restores[]` is its inverse. Both apply through the SAL trait
    // (`apply_remote_archive` / `apply_remote_restore`, both adapters) instead
    // of reporting the lane `unsupported_on_postgres` (#3075).
    //
    // #2447 — both lanes are the same BY-ID reach into a foreign namespace the
    // #1934 delete gate closed, one step softer: an archive still removes the
    // row from every live read of a namespace the peer was denied, and an
    // ARCHIVED row is the input `restores[]` resurrects. So both are confined
    // with the shared `inbound_by_id_namespace_authorized` verdict on the
    // row's STORED namespace, resolved through the SCALAR by-id projection —
    // `namespace_by_id` for archives (the row is still live) and
    // `archived_namespace_by_id` for restores (the row is in the archive
    // table, which is the whole point of the lane). A missing row stays a
    // no-op; an UNRESOLVABLE probe fails CLOSED, because reporting a read
    // fault as "provably no local row" is exactly the input a
    // stored-vs-claimed relocate bypass needs (#2497).
    //
    // The #1848 / G30 forget-tombstone gate on `restores[]` is NOT here: it
    // lives inside `apply_remote_restore` on BOTH adapters, so it cannot be
    // omitted by a future caller that reaches the trait method another way.
    for arch_id in &env.body.archives {
        if validate::validate_id(arch_id).is_err() {
            counters.skipped += 1;
            continue;
        }
        if env.body.dry_run {
            counters.noop += 1;
            continue;
        }
        if env.ns_gate_enabled {
            match env.stored_namespace(arch_id).await {
                Ok(Some(namespace)) => {
                    if !crate::federation::receive_auth::inbound_by_id_namespace_authorized(
                        crate::federation::receive_auth::LANE_ARCHIVES,
                        arch_id,
                        Some(&namespace),
                        env.attest_cfg,
                        env.peer_header,
                        env.require_push_ns_scope,
                    ) {
                        counters.skipped += 1;
                        continue;
                    }
                }
                Ok(None) => {
                    counters.noop += 1;
                    continue;
                }
                Err(e) => {
                    tracing::warn!(
                        target: ATTESTATION_TRACE_TARGET,
                        memory_id = %arch_id,
                        cause = crate::federation::receive_auth::CAUSE_NAMESPACE_PROBE_UNRESOLVABLE,
                        "sync_push(store): archive pre-resolve failed for {arch_id}: {e}; \
                         refusing the archive (#2447 fail-closed)"
                    );
                    counters.skipped += 1;
                    continue;
                }
            }
        }
        let apply_ctx = env.apply_ctx;
        match env
            .app
            .store
            .apply_remote_archive_authorized(apply_ctx, arch_id, &|id: &str, stored: &str| {
                env.by_id_verdict(crate::federation::receive_auth::LANE_ARCHIVES, id, stored)
            })
            .await
        {
            Ok(true) => counters.archived += 1,
            Ok(false) => counters.noop += 1,
            Err(e) => {
                tracing::warn!("sync_push(store): apply_remote_archive failed for {arch_id}: {e}");
                counters.skipped += 1;
            }
        }
    }
    for res_id in &env.body.restores {
        if validate::validate_id(res_id).is_err() {
            counters.skipped += 1;
            continue;
        }
        if env.body.dry_run {
            counters.noop += 1;
            continue;
        }
        if env.ns_gate_enabled {
            let probe_ctx = env.probe_ctx;
            match env
                .app
                .store
                .archived_namespace_by_id(probe_ctx, res_id)
                .await
            {
                Ok(Some(namespace)) => {
                    if !crate::federation::receive_auth::inbound_by_id_namespace_authorized(
                        crate::federation::receive_auth::LANE_RESTORES,
                        res_id,
                        Some(&namespace),
                        env.attest_cfg,
                        env.peer_header,
                        env.require_push_ns_scope,
                    ) {
                        counters.skipped += 1;
                        continue;
                    }
                }
                Ok(None) => {
                    counters.noop += 1;
                    continue;
                }
                Err(e) => {
                    tracing::warn!(
                        target: ATTESTATION_TRACE_TARGET,
                        memory_id = %res_id,
                        cause = crate::federation::receive_auth::CAUSE_NAMESPACE_PROBE_UNRESOLVABLE,
                        "sync_push(store): restore pre-resolve failed for {res_id}: {e}; \
                         refusing the restore (#2447 fail-closed)"
                    );
                    counters.skipped += 1;
                    continue;
                }
            }
        }
        let apply_ctx = env.apply_ctx;
        match env
            .app
            .store
            .apply_remote_restore_authorized(apply_ctx, res_id, &|id: &str, stored: &str| {
                env.by_id_verdict(crate::federation::receive_auth::LANE_RESTORES, id, stored)
            })
            .await
        {
            Ok(true) => counters.restored += 1,
            Ok(false) => counters.noop += 1,
            Err(e) => {
                tracing::warn!("sync_push(store): apply_remote_restore failed for {res_id}: {e}");
                counters.skipped += 1;
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(super) async fn apply_namespace_meta(env: &PushEnv<'_>, counters: &mut PushCounters) {
    // ---- namespace_meta / namespace_meta_clears (#2479, #3075) ---------
    //
    // v0.6.2 (S35) sqlite-twin parity: apply the peer's governance-STANDARD
    // rows through `MemoryStore::{set,clear}_namespace_standard` so a
    // postgres-backed receiver converges on the originator's inheritance chain
    // instead of reporting the whole lane `unsupported_on_postgres` (#3075).
    //
    // AUTHORIZATION IS THE SQLITE VERDICT, VERBATIM. Both loops call
    // `receive_auth::inbound_namespace_meta_authorized`, which is backend-blind
    // (no connection, no probe — `namespace_meta`'s PRIMARY KEY is the namespace
    // itself, so there is no stored-vs-claimed split to resolve and the #2447
    // relocate bypass has no subject here). That covers, in one shared
    // function: the #2479 Amendment E UNCONDITIONAL refusal on the GLOBAL `*`
    // standard for any peer that did not declare `**`, the row's own namespace,
    // the declared `parent_namespace` it splices above that namespace, and the
    // #2536 deep-descendant probe. A refusal increments the additive
    // `namespace_meta_refused` counter AND `skipped` — identical to the sqlite
    // twin, and deliberately not folded, because this funnel enqueues nothing to
    // the push DLQ (#2498) so the sender is the only party that can retry.
    for entry in &env.body.namespace_meta {
        if validate::validate_namespace(&entry.namespace).is_err()
            || validate::validate_id(&entry.standard_id).is_err()
        {
            counters.skipped += 1;
            continue;
        }
        if env.body.dry_run {
            counters.noop += 1;
            continue;
        }
        if env.ns_gate_enabled {
            if !crate::federation::receive_auth::inbound_namespace_meta_authorized(
                crate::federation::receive_auth::LANE_NAMESPACE_META,
                &entry.namespace,
                entry.parent_namespace.as_deref(),
                env.attest_cfg,
                env.peer_header,
                env.require_push_ns_scope,
            ) {
                counters.namespace_meta_refused += 1;
                counters.skipped += 1;
                continue;
            }
            // AFTER the verdict, never before: a refused entry severs nothing,
            // so warning about it would be false (sqlite-twin ordering).
            warn_on_severed_out_of_scope_parent_via_store(
                env,
                crate::federation::receive_auth::LANE_NAMESPACE_META,
                &entry.namespace,
                entry.parent_namespace.as_deref(),
                env.attest_cfg,
                env.peer_header,
            )
            .await;
        }
        // #4478 — NOT the admin apply context: the #4356 ancestor-owner gate
        // runs in the bind's transaction for the agent the peer is
        // authenticated to act for (sqlite-twin rule, one shared verdict). A
        // refusal is a per-entry skip under `namespace_meta_refused` with the
        // same fixed log line; nothing is written and the batch survives.
        match federated_namespace_meta_bind(
            env.app,
            env.peer_header,
            &env.body.sender_agent_id,
            env.attest_cfg,
            &entry.namespace,
            &entry.standard_id,
            entry.parent_namespace.as_deref(),
        )
        .await
        {
            Ok(()) => counters.namespace_meta_applied += 1,
            Err(crate::store::StoreError::PermissionDenied { .. }) => {
                tracing::warn!(
                    target: super::super::federation_receive::ATTESTATION_TRACE_TARGET,
                    "{}",
                    crate::federation::ns_meta_ancestor_gate::ANCESTOR_GATE_SKIP_LOG
                );
                counters.namespace_meta_refused += 1;
                counters.skipped += 1;
            }
            Err(e) => {
                tracing::warn!(
                    "sync_push(store): set_namespace_standard failed for {}: {e}",
                    entry.namespace
                );
                counters.skipped += 1;
            }
        }
    }
    for ns in &env.body.namespace_meta_clears {
        if validate::validate_namespace(ns).is_err() {
            counters.skipped += 1;
            continue;
        }
        if env.body.dry_run {
            counters.noop += 1;
            continue;
        }
        // The DESTRUCTIVE twin: `clear_namespace_standard` removes the standard
        // AND the parent link in one statement, and because governance is
        // allow-on-silence an absent policy resolves PERMISSIVE — so this lane
        // DISARMS a namespace (and, by inheritance, its descendants). No
        // `standard_id` rides this lane, hence no parent to gate: the namespace
        // is the whole subject (sqlite-twin reasoning, verbatim).
        if env.ns_gate_enabled {
            if !crate::federation::receive_auth::inbound_namespace_meta_authorized(
                crate::federation::receive_auth::LANE_NAMESPACE_META_CLEARS,
                ns,
                None,
                env.attest_cfg,
                env.peer_header,
                env.require_push_ns_scope,
            ) {
                counters.namespace_meta_refused += 1;
                counters.skipped += 1;
                continue;
            }
            warn_on_severed_out_of_scope_parent_via_store(
                env,
                crate::federation::receive_auth::LANE_NAMESPACE_META_CLEARS,
                ns,
                None,
                env.attest_cfg,
                env.peer_header,
            )
            .await;
        }
        let apply_ctx = env.apply_ctx;
        match env.app.store.clear_namespace_standard(apply_ctx, ns).await {
            Ok(true) => counters.namespace_meta_cleared += 1,
            Ok(false) => counters.noop += 1,
            Err(e) => {
                tracing::warn!("sync_push(store): clear_namespace_standard failed for {ns}: {e}");
                counters.skipped += 1;
            }
        }
    }
}
