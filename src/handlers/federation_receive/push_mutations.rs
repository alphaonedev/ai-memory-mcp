// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use crate::db;
use crate::validate;

use super::attestation::resolve_inbound_decider;
use super::pending_scope::{
    PENDING_STATUS_PENDING, pending_author_authorized, pending_namespaces_authorized,
};
use super::push_types::{MutationLanes, SyncPushApplyContext, SyncPushCounters};
use super::wire_types::ATTESTATION_TRACE_TARGET;

/// SQLite `/sync/push` by-id mutation and governance-pending stages:
/// deletions, archives, restores, links, pending actions, and pending decisions.
pub(super) fn apply_inbound_mutations(
    conn: &rusqlite::Connection,
    ctx: &SyncPushApplyContext<'_>,
    lanes: &MutationLanes<'_>,
    counters: &mut SyncPushCounters,
) {
    let body = ctx.body;
    let peer_header_owned = ctx.peer_header_owned;
    let attest_cfg = ctx.attest_cfg;
    let require_push_ns_scope = ctx.require_push_ns_scope;
    let ns_gate_enabled = ctx.ns_gate_enabled;

    let mut noop = counters.noop;
    let mut skipped = counters.skipped;
    let mut deleted = counters.deleted;
    let mut archived = counters.archived;
    let mut restored = counters.restored;

    // #4447 — the by-id lanes below (deletions / archives / restores / links)
    // each probe a target row's STORED namespace on a read that precedes the
    // write transaction; a broader writer on a second connection (or process)
    // can move the row out of the peer's scope in between. Each lane's write is
    // therefore the `*_authorized` free-fn, which re-evaluates THIS verdict on
    // the namespace read under the write lock. The verdict is the same shared
    // `inbound_by_id_namespace_authorized` the pre-check uses, with the stored
    // namespace elided exactly when the pre-check elides it (Layer 2 only).
    let by_id_needs_stored = crate::federation::receive_auth::peer_declares_namespace_scope(
        peer_header_owned,
        &attest_cfg,
    );
    let by_id_verdict = |lane: &str, id: &str, stored: &str| -> bool {
        crate::federation::receive_auth::inbound_by_id_namespace_authorized(
            lane,
            id,
            by_id_needs_stored.then_some(stored),
            &attest_cfg,
            peer_header_owned,
            require_push_ns_scope,
        )
    };

    // Process deletions (v0.6.0.1 — scenario 10 fanout). Invalid ids are
    // skipped silently; missing rows count as no-op. Peers that have
    // already GC'd the row see identical post-state.
    for del_id in lanes.deletions {
        if validate::validate_id(del_id).is_err() {
            skipped += 1;
            continue;
        }
        if body.dry_run {
            noop += 1;
            continue;
        }
        // #1934 (CWE-284) — confine deletions to the peer's per-peer
        // `allowed_namespaces` scope, like the read (`/sync/since`) and
        // write (`memories[]`, #2447) lanes.
        //
        // The pre-#2447 form of this comment claimed the write lane was
        // already confined "via `resolve_inbound_attribution`". That was
        // FALSE — that resolver gates WHO you may claim to be, never WHICH
        // namespace you may write into — and the false claim is why #1934
        // closed believing the whole class was covered while the write lane
        // stayed wide open. #2447 actually confines it.
        // Pre-fix the delete loop consulted NEITHER the peer's namespace
        // scope NOR per-row ownership, so a peer scoped to `public/*`
        // could hard-delete rows in `secure/ops` or any other agent's
        // namespace by guessing ids. Resolve the target row's namespace
        // and refuse ids outside the peer's scope. A missing row stays a
        // no-op (unchanged — the peer may have already GC'd it).
        //
        // #2491 (data-integrity, live outage) — the #1934 form called
        // `peer_attestation::namespace_allowed` UNCONDITIONALLY, with no
        // enrolled-posture wrapper. Its `scope_for(peer) == None` arm falls
        // through to `sync_trust_peer_bypass()`, which is FALSE by default, so
        // in the zero-config posture (and on any header-absent push) EVERY
        // federated deletion was refused and counted `skipped` inside an HTTP
        // 200 — no DLQ, no retry, replicas diverging permanently while the
        // origin believed the erasure propagated. This is the same trap
        // `receive_auth.rs` already documented for the write lane; the delete
        // lane never got the `has_allowlist()` guard.
        //
        // #2488 — route through the SHARED by-id verdict (not a third hand-
        // rolled variant) so this lane's disposition of all four peer shapes
        // (zero-config, enrolled-scoped, enrolled-unscoped, header-absent) is
        // byte-identical to the `memories[]` / `archives[]` / `restores[]`
        // lanes and to the postgres twin, and so the empty-scope case honours
        // `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE` instead of hard-coding
        // deny. The probe is the SCALAR `db::namespace_by_id` — `db::get` maps
        // through `row_to_memory`'s fail-closed at-rest decrypt, which made a
        // row with an unopenable envelope permanently un-erasable (see the
        // `namespace_by_id` doc). Fable 5 1×7 vote (4d3ea1c5).
        if ns_gate_enabled {
            let needs_stored = crate::federation::receive_auth::peer_declares_namespace_scope(
                peer_header_owned,
                &attest_cfg,
            );
            let stored_ns = if needs_stored {
                // #9147 — an id held only as an ARCHIVED copy is still a
                // deletion target (the store purges it): probe the archive
                // when no live row exists, so a scoped peer's deletion of an
                // archived row is authorized, not skipped as absent.
                let probe = db::namespace_by_id(conn, del_id).and_then(|live| match live {
                    Some(namespace) => Ok(Some(namespace)),
                    None => db::archived_namespace_by_id(conn, del_id),
                });
                match probe {
                    Ok(Some(namespace)) => Some(namespace),
                    Ok(None) => {
                        noop += 1;
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!(
                            target: ATTESTATION_TRACE_TARGET,
                            memory_id = %del_id,
                            cause = crate::federation::receive_auth::CAUSE_NAMESPACE_PROBE_UNRESOLVABLE,
                            error = %e,
                            "sync_push: refusing federated deletion of {del_id} — the target \
                             row's namespace is UNRESOLVABLE on this node, so the scope gate \
                             cannot decide (#1934/#2488 fail-closed). This row cannot be \
                             federated-deleted until the read succeeds; investigate the \
                             storage error rather than the peer's scope."
                        );
                        skipped += 1;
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
                &attest_cfg,
                peer_header_owned,
                require_push_ns_scope,
            ) {
                skipped += 1;
                continue;
            }
        }
        match db::delete_authorized(conn, del_id, &|id: &str, stored: &str| {
            by_id_verdict(crate::federation::receive_auth::LANE_DELETIONS, id, stored)
        }) {
            Ok(true) => deleted += 1,
            Ok(false) => noop += 1,
            Err(e) => {
                tracing::warn!("sync_push: delete failed for {del_id}: {e}");
                skipped += 1;
            }
        }
    }

    // v0.6.2 (S29): process explicit archives. Soft-move from `memories`
    // to `archived_memories` — distinct from deletions which hard-delete.
    // Missing rows count as no-op (peer may have already archived or
    // never received the original write).
    for arch_id in lanes.archives {
        if validate::validate_id(arch_id).is_err() {
            skipped += 1;
            continue;
        }
        if body.dry_run {
            noop += 1;
            continue;
        }
        // #2447 — `archives[]` is the same by-id reach into a foreign namespace
        // the #1934 delete gate closed, one step softer (a recoverable move to
        // `archived_memories` rather than a hard DELETE) — but it still removes
        // the row from every live read of a namespace the peer was denied, and
        // an ARCHIVED row is the input `restores[]` below resurrects. Confine
        // it to the peer's scope with the same resolve-then-refuse shape. A
        // missing row stays a no-op; an unresolvable one fails closed.
        if ns_gate_enabled {
            match db::namespace_by_id(conn, arch_id) {
                Ok(Some(namespace)) => {
                    if !crate::federation::receive_auth::inbound_by_id_namespace_authorized(
                        "archives",
                        arch_id,
                        Some(&namespace),
                        &attest_cfg,
                        peer_header_owned,
                        require_push_ns_scope,
                    ) {
                        skipped += 1;
                        continue;
                    }
                }
                Ok(None) => {
                    noop += 1;
                    continue;
                }
                Err(e) => {
                    tracing::warn!(
                        target: ATTESTATION_TRACE_TARGET,
                        memory_id = %arch_id,
                        "sync_push: archive pre-resolve failed for {arch_id}: {e}; \
                         refusing the archive (#2447 fail-closed)"
                    );
                    skipped += 1;
                    continue;
                }
            }
        }
        match db::archive_memory_authorized(
            conn,
            arch_id,
            Some("sync_push"),
            &|id: &str, stored: &str| {
                by_id_verdict(crate::federation::receive_auth::LANE_ARCHIVES, id, stored)
            },
        ) {
            Ok(true) => archived += 1,
            Ok(false) => noop += 1,
            Err(e) => {
                tracing::warn!("sync_push: archive_memory failed for {arch_id}: {e}");
                skipped += 1;
            }
        }
    }

    // v0.6.2 (S29): process explicit restores — the inverse of archives.
    // Move the row from `archived_memories` back into `memories`.
    // No-op posture matches archives: missing rows (peer hasn't received
    // the archive, or the row is already live) count as noop so replays
    // and out-of-order restore/archive pairs don't error.
    for res_id in lanes.restores {
        if validate::validate_id(res_id).is_err() {
            skipped += 1;
            continue;
        }
        if body.dry_run {
            noop += 1;
            continue;
        }
        // #1848 (security review S5, gap G30; 5-agent vote 4d3ea1c5 option B):
        // this federation /sync/push restores[] path is the AUTOMATIC,
        // peer-triggered resurrection vector. A peer must NOT undo a local
        // forget by pushing a restore of a tombstoned id — so the G30 tombstone
        // gate lives HERE, not on the operator restore_archived (an authorized
        // un-forget per #1771). Tombstoned → no-op (matches the loop's posture).
        // #2447 — `restores[]` is the resurrection twin of `archives[]`: it
        // moves a row BACK into the live `memories` table, so an unscoped
        // restore lets a `public/*` peer re-materialise rows in a namespace it
        // was denied (including the pre-merge snapshot the #2447 clobber path
        // would have left behind). The row lives in `archived_memories` at this
        // point, hence the archive-table twin of the namespace probe. The G30
        // tombstone gate below is orthogonal and still runs.
        if ns_gate_enabled {
            match db::archived_namespace_by_id(conn, res_id) {
                Ok(Some(namespace)) => {
                    if !crate::federation::receive_auth::inbound_by_id_namespace_authorized(
                        "restores",
                        res_id,
                        Some(&namespace),
                        &attest_cfg,
                        peer_header_owned,
                        require_push_ns_scope,
                    ) {
                        skipped += 1;
                        continue;
                    }
                }
                Ok(None) => {
                    noop += 1;
                    continue;
                }
                Err(e) => {
                    tracing::warn!(
                        target: ATTESTATION_TRACE_TARGET,
                        memory_id = %res_id,
                        "sync_push: restore pre-resolve failed for {res_id}: {e}; \
                         refusing the restore (#2447 fail-closed)"
                    );
                    skipped += 1;
                    continue;
                }
            }
        }
        // #4029 + #4447 — BOTH the G30 forget-tombstone gate and the in-txn
        // peer-scope re-check run INSIDE the restore's write transaction
        // (`restore_archived_authorized_unless_tombstoned`): a tombstoned id is
        // the lane's no-op (`Ok(false)`).
        match db::restore_archived_authorized_unless_tombstoned(
            conn,
            res_id,
            &|id: &str, stored: &str| {
                by_id_verdict(crate::federation::receive_auth::LANE_RESTORES, id, stored)
            },
        ) {
            Ok(true) => restored += 1,
            Ok(false) => noop += 1,
            Err(e) => {
                tracing::warn!("sync_push: restore_archived failed for {res_id}: {e}");
                skipped += 1;
            }
        }
    }

    // v0.6.2 (#325): process incoming links. Duplicates are expected on
    // retry / re-sync and collapse to a no-op via the unique index on
    // (source_id, target_id, relation). Invalid ids are skipped silently
    // — same posture as deletions.
    //
    // v0.7 H3: when a link arrives with a signature + observed_by claim,
    // verify it against the public key associated with that claim before
    // landing the row. Tampered signatures → reject with a warn log.
    // Unknown observed_by (no enrolled key on this host) → accept-and-
    // flag as `unsigned` so federation back-compat holds for peers that
    // haven't enrolled yet. Successful verify → land with attest_level
    // `peer_attested`.
    let mut links_applied = 0usize;
    for link in lanes.links {
        if validate::RequestValidator::validate_link_triple(
            &link.source_id,
            &link.target_id,
            link.relation.as_str(),
        )
        .is_err()
        {
            skipped += 1;
            continue;
        }
        if body.dry_run {
            noop += 1;
            continue;
        }

        // Gate 1 / #2489 — namespace confinement for links[] via the shared
        // by-id choke (source AND target stored namespaces). Structural
        // lane token: receive_auth::LANE_LINKS / push_lanes::Links.
        // Only an explicit no-allowlist scope opt-out bypasses this gate (#3582).
        if ns_gate_enabled {
            use crate::federation::receive_auth::{
                LANE_LINKS, inbound_by_id_namespace_authorized, peer_declares_namespace_scope,
            };
            let needs_stored = peer_declares_namespace_scope(peer_header_owned, &attest_cfg);
            let probe = |id: &str| -> Result<Option<String>, anyhow::Error> {
                if !needs_stored {
                    return Ok(None);
                }
                match db::namespace_by_id(conn, id) {
                    Ok(ns) => Ok(ns),
                    Err(e) => Err(e),
                }
            };
            let src_ns = match probe(&link.source_id) {
                Ok(ns) => ns,
                Err(e) => {
                    tracing::warn!(
                        target: ATTESTATION_TRACE_TARGET,
                        memory_id = %link.source_id,
                        error = %e,
                        "sync_push: refusing federated link — source namespace unresolvable (#2489)"
                    );
                    skipped += 1;
                    continue;
                }
            };
            let dst_ns = match probe(&link.target_id) {
                Ok(ns) => ns,
                Err(e) => {
                    tracing::warn!(
                        target: ATTESTATION_TRACE_TARGET,
                        memory_id = %link.target_id,
                        error = %e,
                        "sync_push: refusing federated link — target namespace unresolvable (#2489)"
                    );
                    skipped += 1;
                    continue;
                }
            };
            // Missing endpoint under Layer 1: fail closed (cannot prove scope).
            if needs_stored && (src_ns.is_none() || dst_ns.is_none()) {
                tracing::warn!(
                    target: ATTESTATION_TRACE_TARGET,
                    source_id = %link.source_id,
                    target_id = %link.target_id,
                    "sync_push: refusing federated link — endpoint missing so scope cannot decide (#2489)"
                );
                skipped += 1;
                continue;
            }
            let src_ok = inbound_by_id_namespace_authorized(
                LANE_LINKS,
                &link.source_id,
                src_ns.as_deref(),
                &attest_cfg,
                peer_header_owned,
                require_push_ns_scope,
            );
            let dst_ok = inbound_by_id_namespace_authorized(
                LANE_LINKS,
                &link.target_id,
                dst_ns.as_deref(),
                &attest_cfg,
                peer_header_owned,
                require_push_ns_scope,
            );
            if !src_ok || !dst_ok {
                skipped += 1;
                continue;
            }
        }

        // Decide attest_level via the H3 verify path before insert.
        let attest_level = match (link.signature.as_deref(), link.observed_by.as_deref()) {
            (Some(sig_bytes), Some(observed_by)) => {
                match crate::identity::verify::lookup_peer_public_key(observed_by) {
                    Some(pubkey) => {
                        let signable = crate::identity::sign::SignableLink {
                            src_id: &link.source_id,
                            dst_id: &link.target_id,
                            relation: link.relation.as_str(),
                            observed_by: Some(observed_by),
                            created_at: Some(link.created_at.as_str()),
                            valid_from: link.valid_from.as_deref(),
                            valid_until: link.valid_until.as_deref(),
                        };
                        match crate::identity::verify::verify(&pubkey, &signable, sig_bytes) {
                            Ok(()) => crate::models::AttestLevel::PeerAttested.as_str(),
                            Err(e) => {
                                // Tampered / malformed-sig: refuse to land
                                // the row. The receiver-side warn log is
                                // the operator's signal that a peer is
                                // misbehaving (or that a key rotation
                                // got out of sync).
                                tracing::warn!(
                                    "sync_push: signature rejected for link \
                                     ({} -> {} / {}) from observed_by={}: {e}",
                                    link.source_id,
                                    link.target_id,
                                    link.relation,
                                    observed_by
                                );
                                skipped += 1;
                                continue;
                            }
                        }
                    }
                    None => {
                        // No public key enrolled for this peer →
                        // accept-and-flag as unsigned. Operators can
                        // later enroll the key (`identity import`) and
                        // re-sync to upgrade the row's attest_level on
                        // a subsequent re-send.
                        crate::models::AttestLevel::Unsigned.as_str()
                    }
                }
            }
            // No signature on the wire (legacy v0.6.x peer) or no
            // observed_by claim → treat as unsigned. Same posture as
            // pre-H3 federation.
            _ => crate::models::AttestLevel::Unsigned.as_str(),
        };

        match db::create_link_inbound_authorized(
            conn,
            link,
            attest_level,
            &|id: &str, stored: &str| {
                by_id_verdict(crate::federation::receive_auth::LANE_LINKS, id, stored)
            },
        ) {
            Ok(()) => {
                links_applied += 1;
                if let Err(e) =
                    crate::federation::inbound_taint::propagate_inbound_link_taint_sqlite(
                        conn,
                        &link.source_id,
                        &link.target_id,
                        link.relation.as_str(),
                    )
                {
                    tracing::warn!(
                        target: crate::federation::inbound_taint::TRACE_TARGET,
                        source_id = %link.source_id,
                        target_id = %link.target_id,
                        error = %e,
                        "sync_push (sqlite): post-link ancestor taint propagation failed"
                    );
                }
            }
            Err(e) => {
                tracing::warn!(
                    "sync_push: create_link_inbound failed ({} -> {} / {}): {e}",
                    link.source_id,
                    link.target_id,
                    link.relation
                );
                skipped += 1;
            }
        }
    }

    // v0.6.2 (S34): process incoming pending-action rows. Uses
    // `upsert_pending_action` so replays / races converge on the
    // originator's canonical row. Invalid ids skipped silently.
    let mut pendings_applied = 0usize;
    for pa in lanes.pendings {
        if validate::validate_id(&pa.id).is_err() {
            skipped += 1;
            continue;
        }
        if body.dry_run {
            noop += 1;
            continue;
        }
        // #2529 (CWE-284) — `pendings[]` is the injection lane for UNDECIDED
        // governance rows. Decisions converge through `pending_decisions[]`.
        // Refuse wire rows that already claim a terminal status, so a peer
        // cannot inject a pre-approved/rejected row and skip the decision path.
        if pa.status != PENDING_STATUS_PENDING {
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                pending_id = %pa.id,
                status = %pa.status,
                "sync_push: refusing federated pendings entry with non-pending status \
                 (#2529) — use pending_decisions[] to converge decisions"
            );
            skipped += 1;
            continue;
        }
        // #4445 — reject non-object pending payloads so SQLite `json_set`
        // cannot silently erase `$.__effect_applied_at` on convergence.
        if !pa.payload.is_object() {
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                pending_id = %pa.id,
                "sync_push: refusing federated pendings entry with non-object payload (#4445)"
            );
            skipped += 1;
            continue;
        }
        // #1920 (CWE-862) — gate the pending upsert behind the per-peer
        // authorship allowlist so a hostile peer cannot inject a pending
        // action attributed to an arbitrary `requested_by` (or a forged
        // payload author) and then approve+execute it in the same request.
        if !pending_author_authorized(pa, &body.sender_agent_id, &attest_cfg, peer_header_owned) {
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                pending_id = %pa.id,
                requested_by = %pa.requested_by,
                sender = %body.sender_agent_id,
                peer_id = %peer_header_owned.unwrap_or(""),
                "sync_push: peer not authorized to inject a pending action attributed to \
                 requested_by (#1920) — skipping"
            );
            skipped += 1;
            continue;
        }
        // Probe local row once for #2529 terminal-status refuse + #2478 ns.
        let local_pending = match db::get_pending_action(conn, &pa.id) {
            Ok(row) => row,
            Err(e) => {
                tracing::warn!(
                    target: ATTESTATION_TRACE_TARGET,
                    pending_id = %pa.id,
                    cause = crate::federation::receive_auth::CAUSE_NAMESPACE_PROBE_UNRESOLVABLE,
                    error = %e,
                    "sync_push: refusing federated pendings entry — local governance row \
                     unresolvable (#2478/#2529 fail-closed)"
                );
                skipped += 1;
                continue;
            }
        };
        // #2529 — a locally DECIDED pending is terminal from the wire's view.
        // Refuse resurrection / clobber of decided_by / approvals / status.
        if let Some(ref existing) = local_pending {
            if existing.status != PENDING_STATUS_PENDING {
                tracing::warn!(
                    target: ATTESTATION_TRACE_TARGET,
                    pending_id = %pa.id,
                    local_status = %existing.status,
                    "sync_push: refusing federated pendings upsert — local row is already \
                     decided (#2529); decisions converge via pending_decisions[]"
                );
                skipped += 1;
                continue;
            }
        }
        // #2478 (CWE-284) — #1920 gates WHO a pending may be attributed to; it
        // never consults a namespace. Confine the injection to the peer's scope
        // through the SAME shared verdict the memories/deletions lanes use, so
        // an out-of-scope governance row cannot be parked here for a later
        // approval (by the `pending_decisions[]` loop below, or by a LOCAL
        // operator through an approve surface that has no peer scope to consult).
        //
        // #3582: the scope requirement also arms this gate with no allowlist.
        // An absent allowlist may bypass it only under the explicit opt-out.
        if ns_gate_enabled {
            let stored_pending_ns = local_pending.as_ref().map(|row| row.namespace.clone());
            if !pending_namespaces_authorized(
                conn,
                crate::federation::receive_auth::LANE_PENDINGS,
                pa,
                stored_pending_ns.as_deref(),
                &attest_cfg,
                peer_header_owned,
                require_push_ns_scope,
            ) {
                skipped += 1;
                continue;
            }
        }
        // #3278 — federation-RECEIVE secret screen for the pending-action
        // payload. The authorship (#1920) + namespace-scope (#2478) gates above
        // read the ORIGINAL bytes; the screen runs here, AFTER them and BEFORE
        // the upsert, so a credential in the arbitrary peer-controlled `payload`
        // (surfaced by the approvals API + K10 SSE stream, and whose executor
        // sink is strictly more destructive than `memories[]`) is masked before
        // it is persisted. REDACT-only — a `PendingAction` carries no signed
        // canonical bytes, so there is nothing to drop and nothing to diverge.
        let screened_pa = crate::secret_screen::redact_pending_action_for_storage(pa);
        let pa = screened_pa.as_ref().unwrap_or(pa);
        match db::upsert_pending_action(conn, pa) {
            Ok(()) => {
                pendings_applied += 1;
                // v0.7.0 K4 — peer-originated pending rows fire the
                // `approval_requested` event on this peer too so local
                // approval-API subscribers get a uniform view of the
                // queue regardless of which node minted the row.
                // `upsert_*` is idempotent (`ON CONFLICT(id) DO UPDATE`)
                // — replays of the same row currently re-fire the
                // event; that's the documented K4 behaviour and matches
                // the existing `pending_action_expired` semantics. K7
                // (subscription reliability) layers DLQ + dedup on top.
                if pa.status == PENDING_STATUS_PENDING {
                    crate::subscriptions::dispatch_approval_requested(conn, &pa.id, ctx.db_path);
                }
            }
            Err(e) => {
                tracing::warn!("sync_push: upsert_pending_action failed for {}: {e}", pa.id);
                skipped += 1;
            }
        }
    }

    // v0.6.2 (S34): process incoming pending-action decisions. No-op on
    // already-decided rows; that's the steady-state when the originator
    // and this peer both saw the decision. Rejected decisions still
    // transition status so retries on either side see `status != 'pending'`.
    let mut pending_decisions_applied = 0usize;
    for dec in lanes.pending_decisions {
        if validate::validate_id(&dec.id).is_err() {
            skipped += 1;
            continue;
        }
        if body.dry_run {
            noop += 1;
            continue;
        }
        // #1920 (CWE-862) — an APPROVAL is authority-granting (it triggers
        // the pending action's store/delete/promote/reflect side effect),
        // so route it through the SAME hardened governance gate the HTTP
        // approve surface uses (`approve_with_approver_type`), NOT the raw
        // `decide_pending_action` which trusted the attacker-supplied
        // `decider` verbatim. `ApproveSurface::Http` fires the self-approval
        // reject + registered-approver + approver-type-policy checks
        // UNCONDITIONALLY — the strongest posture, correct here because the
        // federation lane has a real adversary (a hostile-but-enrolled
        // peer). Only a genuinely-approved action is executed; a forged
        // approval (`decider` == requester, or an unregistered decider) is
        // refused. A REJECT merely DENIES a pending (converges toward the
        // originator's rejected state) and grants no authority, so it keeps
        // the idempotent `decide_pending_action(false)` transition.
        //
        // #3628 (CWE-346) — ONE decider binding for BOTH arms, resolved before
        // the split. #2720 F-12 rebound the REJECT arm's wire `dec.decider` to
        // the attested peer, but the APPROVE arm kept passing it verbatim into
        // `approve_with_approver_type`, whose self-approval gate only compares
        // `decider == requested_by` — so an enrolled peer could record an
        // approval (and the signed `pending_action.approved` audit row) as ANY
        // registered local agent other than the requester. The binding is the
        // same call, not a copy, so the two arms cannot drift on WHO again.
        let bound_decider = resolve_inbound_decider(
            &dec.decider,
            &body.sender_agent_id,
            &attest_cfg,
            peer_header_owned,
        );
        if dec.approved {
            // #2478 (CWE-284) — the APPROVE arm is the one that EXECUTES, and
            // `db::execute_pending_action` reaches `insert()` in the payload's
            // namespace, `delete()` on `pa.memory_id`, `promote_to_namespace()`
            // into `payload.to_namespace`, and `reflect()` over every
            // `payload.source_ids[i]` — none of which any pre-#2478 gate on this
            // lane consulted (`pending_author_authorized` inspects only
            // `requested_by` and the payload's `metadata.agent_id`).
            //
            // The pending row is resolved from LOCAL STORAGE, never from the
            // `pendings[]` entry of this same request: that entry is
            // attacker-controlled, so gating against it would be a TOCTOU on the
            // gate's own input. It is also resolved BEFORE
            // `approve_with_approver_type`, never between approve and execute —
            // the consensus arm durably appends the vote and can flip `status`
            // to `approved` at threshold, so a refusal landing after it would
            // leave an approved-but-unexecuted row: divergence plus a landmine
            // for whoever approves next.
            let pa = match db::get_pending_action(conn, &dec.id) {
                Ok(Some(pa)) => pa,
                // Unknown pending — the converged no-op that
                // `ApproveOutcome::NotFound` already counted below. Counting it
                // `skipped` instead would make every converged replica non-ack
                // forever, which is the #2491 class this campaign closed.
                Ok(None) => {
                    noop += 1;
                    continue;
                }
                Err(e) => {
                    tracing::warn!(
                        target: ATTESTATION_TRACE_TARGET,
                        pending_id = %dec.id,
                        cause = crate::federation::receive_auth::CAUSE_NAMESPACE_PROBE_UNRESOLVABLE,
                        error = %e,
                        "sync_push: refusing federated pending decision — the target \
                         governance row is UNRESOLVABLE on this node, so the namespaces its \
                         execution would touch cannot be resolved (#2478 fail-closed)."
                    );
                    skipped += 1;
                    continue;
                }
            };
            if ns_gate_enabled
                && !pending_namespaces_authorized(
                    conn,
                    crate::federation::receive_auth::LANE_PENDING_DECISIONS,
                    &pa,
                    None,
                    &attest_cfg,
                    peer_header_owned,
                    require_push_ns_scope,
                )
            {
                skipped += 1;
                continue;
            }
            // #2478 — the `deleted` counter must report rows DESTROYED, not
            // deletes attempted, or the 200 envelope lies in the other
            // direction. The executor's delete arm discards `db::delete`'s
            // boolean (`delete(conn, &mid)?; Some(mid)`), so after the fact the
            // handler cannot tell a removal from a no-op on an absent id —
            // hence this pre-probe. The sqlite mutex is held across the whole
            // handler, so the probe and the execute observe the same row set. An
            // Err resolves to `false`, which UNDER-reports rather than claiming
            // a destruction that may not have happened.
            let delete_target_existed = pa.action_type
                == crate::models::GovernedAction::Delete.as_str()
                && pa
                    .memory_id
                    .as_deref()
                    .is_some_and(|mid| matches!(db::namespace_by_id(conn, mid), Ok(Some(_))));
            // #4025 — ONE approve-then-effect unit: the approval becomes
            // durable only after the effect landed. Pre-fix the approval
            // committed first, so a failed (or interrupted) execution left an
            // `approved` row with no effect and every redelivery was refused as
            // "already decided" — the effect could never be completed.
            match db::approve_execute_pending_action(
                conn,
                &dec.id,
                &bound_decider,
                db::ApproveSurface::Http,
            ) {
                Ok(db::FederatedApproveOutcome::Executed(_)) => {
                    pending_decisions_applied += 1;
                    // #2478 — a pending-executed hard DELETE was previously
                    // invisible in the 200: report rows actually destroyed.
                    if delete_target_existed {
                        deleted += 1;
                    }
                }
                // Consensus-gated: the relayed vote was recorded but quorum
                // is not yet met on this peer — nothing to execute.
                Ok(db::FederatedApproveOutcome::VotePending { .. }) => {
                    pending_decisions_applied += 1;
                }
                // #4025 — `approved` here means its effect landed (this unit
                // commits the approval only after the effect): a redelivery,
                // e.g. after a lost response, is the converged no-op, not a
                // refusal that would keep the sender from ever acknowledging.
                // An unknown pending is the same converged no-op.
                Ok(
                    db::FederatedApproveOutcome::AlreadyApproved
                    | db::FederatedApproveOutcome::NotFound,
                ) => noop += 1,
                // #4345 — approved WITHOUT an execution marker: acknowledged (a
                // retry cannot change it) but never reported as a verified
                // converge; `doctor` counts these rows.
                Ok(db::FederatedApproveOutcome::AlreadyApprovedUnmarked) => {
                    tracing::warn!(
                        pending_id = %dec.id,
                        "sync_push: pending action is approved but carries no execution \
                         marker; its effect cannot be proven landed (#4345)"
                    );
                    noop += 1;
                }
                Ok(db::FederatedApproveOutcome::Refused(reason)) => {
                    tracing::warn!(
                        target: ATTESTATION_TRACE_TARGET,
                        pending_id = %dec.id,
                        decider = %dec.decider,
                        bound_decider = %bound_decider,
                        "sync_push: refusing forged / unauthorized / conflicting federated \
                         approval (#1920): {reason}"
                    );
                    skipped += 1;
                }
                Err(e) => {
                    // #4025 — nothing about the decision was committed (the row
                    // stays `pending`), so the sender's retry re-runs the unit.
                    // #2478 — counted `skipped` so the sender never ACKs a write
                    // that does not exist here.
                    tracing::warn!(
                        "sync_push: approve_execute_pending_action failed for {}: {e}",
                        dec.id
                    );
                    skipped += 1;
                }
            }
        } else {
            // #2532 (CWE-284) — REJECT was left ungated by the #2478 vote
            // (`4d3ea1c5`) on the theory that refusing a reject leaves the row
            // `pending` and still APPROVABLE, preserving an authority path the
            // originator killed. Re-analysis for multi-tenant enrollment:
            // an enrolled peer with scope `public/*` must NOT permanently veto
            // a `secure/**` tenant's queue. A correctly enrolled originator of a
            // pending for namespace N is in-scope for N, so legitimate reject
            // convergence still passes the same shared `pending_namespaces_*`
            // gate as APPROVE. Leaving a foreign pending approvable after an
            // out-of-scope refuse is the correct multi-tenant outcome — only
            // in-scope peers may decide. Probe the LOCAL row (never wire body).
            let pa = match db::get_pending_action(conn, &dec.id) {
                Ok(Some(pa)) => pa,
                Ok(None) => {
                    // Converged no-op: nothing to reject (same as approve NotFound).
                    noop += 1;
                    continue;
                }
                Err(e) => {
                    tracing::warn!(
                        target: ATTESTATION_TRACE_TARGET,
                        pending_id = %dec.id,
                        cause = crate::federation::receive_auth::CAUSE_NAMESPACE_PROBE_UNRESOLVABLE,
                        error = %e,
                        "sync_push: refusing federated pending REJECT — local governance \
                         row unresolvable (#2532 fail-closed)"
                    );
                    skipped += 1;
                    continue;
                }
            };
            if ns_gate_enabled
                && !pending_namespaces_authorized(
                    conn,
                    crate::federation::receive_auth::LANE_PENDING_DECISIONS,
                    &pa,
                    None,
                    &attest_cfg,
                    peer_header_owned,
                    require_push_ns_scope,
                )
            {
                tracing::warn!(
                    target: ATTESTATION_TRACE_TARGET,
                    pending_id = %dec.id,
                    namespace = %pa.namespace,
                    "sync_push: refusing federated pending REJECT — peer not authorized \
                     for the pending's effect namespaces (#2532); unauthorized veto closed"
                );
                skipped += 1;
                continue;
            }
            // #2720 F-12 (CWE-346) — the decider is the one bound above the
            // split (shared with the APPROVE arm since #3628), never the
            // self-asserted wire `dec.decider`. Mirrors the memory lane's
            // `resolve_inbound_attribution`: an unauthorized third-party claim is
            // rebound to the sender so the signed `pending_action.denied` audit
            // row records the real attested actor, not a forged operator id.
            match db::decide_pending_action(conn, &dec.id, false, &bound_decider) {
                Ok(true) => pending_decisions_applied += 1,
                Ok(false) => noop += 1, // already decided — converged state
                Err(e) => {
                    tracing::warn!(
                        "sync_push: decide_pending_action (reject) failed for {}: {e}",
                        dec.id
                    );
                    skipped += 1;
                }
            }
        }
    }

    counters.noop = noop;
    counters.skipped = skipped;
    counters.deleted = deleted;
    counters.archived = archived;
    counters.restored = restored;
    counters.links_applied = links_applied;
    counters.pendings_applied = pendings_applied;
    counters.pending_decisions_applied = pending_decisions_applied;
}
