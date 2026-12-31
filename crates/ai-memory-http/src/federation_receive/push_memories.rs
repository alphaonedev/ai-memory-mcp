// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use crate::db;
use crate::validate;

use super::attestation::{
    apply_inbound_write_attestation, attest_dequarantine_target, historical_author_key_or_warn,
    inbound_claim_is_write_attested, maybe_quarantine_unattributed,
    normalise_inbound_node_local_overlay_or_warn, report_inbound_attestation_rejection,
    resolve_inbound_attribution, row_is_agent_attested, strip_federated_pubkey_binding_or_warn,
};
use super::push_types::{MemoryLanes, SyncPushApplyContext, SyncPushCounters};
use super::wire_types::ATTESTATION_TRACE_TARGET;

/// Reason the SQLite `/sync/push` memory loop halted early with HTTP 429.
pub(super) enum PushMemoryHalt {
    Quota(crate::quotas::QuotaError),
    SwarmGuard(crate::swarm_guard::TripSnapshot),
}

/// SQLite `/sync/push` memory-merge stage (causal apply order, per-item
/// namespace scope, content attestation, quota check, SwarmGuard, inline
/// shipped-vector persistence). Returns `Some(PushMemoryHalt)` on the first
/// quota or SwarmGuard refusal so the caller can drop the DB lock and emit 429.
pub(super) fn apply_inbound_memories(
    conn: &rusqlite::Connection,
    ctx: &SyncPushApplyContext<'_>,
    lanes: &MemoryLanes<'_>,
    counters: &mut SyncPushCounters,
) -> Option<PushMemoryHalt> {
    let app = ctx.app;
    let body = ctx.body;
    let peer_header_owned = ctx.peer_header_owned;
    let authenticated_peer = ctx.authenticated_peer;
    let attest_cfg = ctx.attest_cfg;
    let require_push_ns_scope = ctx.require_push_ns_scope;
    let ns_scope_needs_existing = ctx.ns_scope_needs_existing;

    let mut applied = counters.applied;
    let mut merge_barrier_dropped = counters.merge_barrier_dropped;
    let mut noop = counters.noop;
    let mut skipped = counters.skipped;
    let mut attestation_rejections = std::mem::take(&mut counters.attestation_rejections);
    let mut latest_seen = counters.latest_seen.take();
    let mut quota_refused = counters.quota_refused;
    let mut halt_refusal: Option<PushMemoryHalt> = None;
    let mut deferred_embed = std::mem::take(&mut counters.deferred_embed);
    let mut hnsw_updates = std::mem::take(&mut counters.hnsw_updates);

    // v0.6.0.1 (#322): peers that apply a synced memory must also refresh
    // their embedding + HNSW index so downstream semantic recall surfaces
    // the row. Without this, scenario-18 observed a2a-hermes r14 black-hole
    // pattern: substrate CRUD fanout works, but semantic recall on peers
    // silently misses propagated writes.
    //
    // #1566 / #1579 B1 (2026-06-10) — embed-once-replicate-vector +
    // ack-after-commit. The pre-#1566 shape embedded every applied row
    // synchronously (~1s/row via ollama) while STILL HOLDING the DB
    // lock, inside the sender's quorum-ack window — the mechanism
    // behind the deadline_exceeded → DLQ cascade (the 62k-row #1578
    // event) and the up-to-9× duplicate embedding across the fleet.
    // Now:
    //   - a dim-matching shipped vector is stored directly under the
    //     already-held lock (one cheap UPDATE, microseconds);
    //   - everything else is DEFERRED to a detached background task
    //     spawned after the response is decided (see
    //     `spawn_deferred_embedding_refresh`), so the ack never waits
    //     on the embedder. FTS keeps the rows keyword-recallable in
    //     the gap, and the boot-time embed backfill
    //     (`db::get_unembedded_ids` — `embedding IS NULL` covers
    //     federation-applied rows) is the restart safety net.
    let receiver_dim = app
        .embedder
        .as_ref()
        .as_ref()
        .map(crate::embeddings::Embedder::dim);
    // #2168 (SEC, data-integrity) — the receiver's OWN configured
    // embedding-space fingerprint (`<canonical_model_id>#<prefix_scheme>`),
    // resolved from the SAME `app.embedder` the local embed path uses.
    // Compared per-row against each shipped vector's fingerprint so a
    // same-dimension vector from a FOREIGN embedding model is never stored
    // verbatim into the local space (see the receive gate below).
    let receiver_fp = app
        .embedder
        .as_ref()
        .as_ref()
        .map(crate::embeddings::Embedder::space_fingerprint);
    let shipped_by_id: std::collections::HashMap<&str, &crate::federation::ShippedEmbedding> =
        lanes
            .embeddings
            .iter()
            .map(|se| (se.memory_id.as_str(), se))
            .collect();

    // #3699 (5-agent vote 4d3ea1c5) — apply in CAUSAL order (updated_at, id)
    // so a consolidation tombstone in this body lands BEFORE a new memory
    // that reuses its freed title; see `federation::causal_apply_order`.
    for (wire_idx, mem) in crate::federation::causal_apply_order(lanes.memories) {
        if let Err(e) = validate::RequestValidator::validate_memory(mem) {
            tracing::warn!("sync_push: skipping memory {} ({}): {e}", mem.id, mem.title);
            skipped += 1;
            continue;
        }
        crate::models::write_clock::advance_clock_watermark(&mut latest_seen, &mem.updated_at);
        if body.dry_run {
            noop += 1;
            continue;
        }
        // #2447 (CWE-284, security-high) — confine the inbound WRITE lane to
        // the peer's per-peer `allowed_namespaces` scope, like the read
        // (`/sync/since`) and delete (#1934) lanes. Pre-fix this loop consulted
        // NEITHER the peer's namespace scope NOR the target row's, so a peer
        // scoped to `public/*` could push a row whose `namespace` is
        // `secure/ops` (and, because `merge_memory` LWWs the `namespace` field,
        // could RELOCATE + clobber an existing `secure/ops` row by pushing its
        // id under an in-scope namespace). Resolve the existing row's namespace
        // when Layer 1 is armed and refuse either namespace out of scope.
        // Reject-before-apply: nothing is written and the batch survives.
        let existing_ns = if ns_scope_needs_existing {
            match db::namespace_by_id(conn, &mem.id) {
                Ok(ns) => ns,
                Err(e) => {
                    // Fail CLOSED: an unresolvable existence probe cannot be
                    // reported as "provably no local row" — that is exactly the
                    // input the merge-clobber bypass needs.
                    tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %mem.id, "sync_push: namespace-scope pre-resolve failed for {}: {e}; refusing the write (#2447 fail-closed)", mem.id);
                    skipped += 1;
                    continue;
                }
            }
        } else {
            None
        };
        if !crate::federation::receive_auth::inbound_write_namespace_authorized(
            "memories",
            &mem.id,
            &mem.namespace,
            existing_ns.as_deref(),
            &attest_cfg,
            peer_header_owned,
            require_push_ns_scope,
        ) {
            skipped += 1;
            continue;
        }
        // v0.7.0 S6-M2 — per-agent quota gate. F7 (#639) closed this
        // on the HTTP POST store path but federation receive was a
        // back-door bypass: an mTLS peer could push N memories per
        // second past the local `agent_quotas.max_memories_per_day`
        // ceiling because `merge_inbound` (the #1709/#224 reconciliation
        // writer wrapping `insert_if_newer`) is the substrate-level
        // upsert and doesn't consult quotas. Charge each accepted
        // memory against the original author's quota row so the cap
        // is a true cluster-wide budget. On refusal: emit a signed
        // refusal event (for the cryptographic audit chain) and
        // short-circuit the loop with `quota_refused`; the outer
        // handler renders 429 + X-Quota-Reset-At so callers back off.
        // #1464 (v0.8.0, P0) — build the row first, then resolve its quota
        // + ownership attribution by gating the claimed `metadata.agent_id`
        // against the per-peer authorship allowlist (see
        // `resolve_inbound_attribution`). Done before the quota gate so the
        // gate charges the attributed agent, and so the persisted row's
        // owner (`metadata.agent_id`) reflects any re-attribution.
        // #4043 — an unreadable policy refuses this row (reject-before-apply,
        // the batch survives, the peer re-sends); it never stamps the compiled
        // default as the local cap on evidence nobody read.
        let cap_for_namespace = match db::resolve_governance_policy(conn, &mem.namespace) {
            Ok(policy) => policy.unwrap_or_default().effective_max_reflection_depth(),
            Err(e) => {
                tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %mem.id, "sync_push: governance policy unreadable for {}: {e:#}; refusing the write (#4043 fail-closed)", mem.namespace);
                skipped += 1;
                continue;
            }
        };
        let mut to_insert = crate::federation::reflection_bookkeeping::stamp_reflection_origin(
            mem,
            &body.sender_agent_id,
            cap_for_namespace,
        );
        // #3464 — remove peer-carried identity-key claims before ANY
        // signature/honor decision. A post-verification strip would mutate
        // the signed bytes while leaving `agent_attested` on the row.
        strip_federated_pubkey_binding_or_warn(&mut to_insert);
        // Boids item 3 R2.3 (#3266) — a wire contaminated / quarantined overlay
        // lands `open` (and its marker is dropped) BEFORE the #1948 route-IN
        // verdict below, so any `quarantined` the merge sees is this node's own.
        normalise_inbound_node_local_overlay_or_warn(&mut to_insert);
        // #1464 — capture the originally-claimed author BEFORE attribution
        // may rewrite it, so the content-attestation step can skip rows that
        // get re-attributed to the sender (an unauthorized third-party claim).
        let original_claim = to_insert
            .metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        // #2340 (FBL-32) — redact to the TO-BE-PERSISTED form FIRST. Moved
        // AHEAD of attribution for #2863 so BOTH the crypto-attest HONOR check
        // and the attestation stamp below verify over exactly the bytes
        // `db::merge_inbound` will persist (the funnel's own redact is then an
        // idempotent no-op). The reorder is behavior-preserving: redact touches
        // only content/title/write_signature while attribution reads/writes only
        // agent_id/attest_level. A cross-mode raw-signed row has its stale
        // write_signature dropped inside the helper and lands honestly `claimed`.
        if let Err(refusal) =
            crate::federation::receive_auth::redact_inbound_before_attestation(&mut to_insert)
        {
            const M_PMM_SCREEN: &str = "sync_push (sqlite): inbound memory refused by secret screen residual check (#10830 SEC-P1-1)";
            tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %to_insert.id, refusal = %refusal, "{M_PMM_SCREEN}");
            skipped += 1;
            continue;
        }
        // #2863 — resolve the CLAIMED author's enrolled key up front so a
        // cryptographically-attested third-party claim (a valid propagated
        // write_signature) is HONORED rather than re-attributed to the daemon
        // relay sender (the #2860 re-broadcast divergence). Reused below as the
        // attestation bound key when the claim is honored (attribute == claimed).
        let claim_bound_key =
            crate::identity::attest::presented_attestation_author_needing_bound_key(
                &to_insert,
                original_claim.as_deref(),
            )
            .and_then(|c| {
                // #2865 — DB registry FIRST, enrolled key-dir as a MISS-ONLY
                // fallback, so a third-party author whose FEDERATION identity key
                // is cross-enrolled in the key-dir (not DB-bound) is HONORED
                // rather than re-attributed to the relay sender.
                historical_author_key_or_warn(
                    db::agent_pubkey_for_attestation_at(conn, c, &to_insert.created_at),
                    c,
                )
            });
        let claim_write_attested = original_claim.as_deref().is_some_and(|c| {
            inbound_claim_is_write_attested(&to_insert, c, claim_bound_key.as_ref())
        });
        let attribute_agent = resolve_inbound_attribution(
            &mut to_insert,
            &body.sender_agent_id,
            &attest_cfg,
            peer_header_owned,
            claim_write_attested,
        );
        // #1464 (v0.8.0) — per-write CONTENT attestation. Verify any
        // presented `metadata.write_signature` against the attributed
        // author's enrolled key → upgrade to `agent_attested` (vs `claimed`);
        // reject a forged signature, or (strict, opt-in) an unsigned honored
        // third-party relayed claim. Skips re-attributed rows internally.
        // Hoist the author's bound key so the refusal WARN can distinguish
        // missing-author-key from missing-signature (item 7 observability —
        // the manual substitute for the deferred TOFU key distribution). When
        // the claim was honored, `attribute_agent == original_claim`, so reuse
        // the key already looked up above (avoids a second lookup, #2863).
        let author_bound_key = if Some(attribute_agent.as_str()) == original_claim.as_deref() {
            claim_bound_key.clone()
        } else if let Some(author) =
            crate::identity::attest::presented_attestation_author_needing_bound_key(
                &to_insert,
                original_claim.as_deref(),
            )
        {
            // #2865 — same DB-first, enrolled-key-dir MISS-ONLY fallback as the
            // claim key above (the honored branch already carries it via
            // `claim_bound_key`). Lets a peer's cross-enrolled FEDERATION
            // identity key verify a propagated write_signature and reach
            // agent_attested out-of-box, with no manual DB-bind step.
            historical_author_key_or_warn(
                db::agent_pubkey_for_attestation_at(conn, author, &to_insert.created_at),
                author,
            )
        } else {
            None
        };
        if let Err(e) = apply_inbound_write_attestation(
            &mut to_insert,
            &attribute_agent,
            &body.sender_agent_id,
            original_claim.as_deref(),
            author_bound_key.as_ref(),
            crate::federation::receive_auth::require_write_sig_enabled(),
        ) {
            // #10830 (`STD2-NHI-P1-7`) — anti-eclipse: attribute reputation
            // violations ONLY to cryptographically authenticated peers.
            if let Some(pid) = authenticated_peer {
                crate::federation::peer_reputation::global_peer_reputation().record_violation(
                    pid,
                    crate::federation::peer_reputation::ViolationKind::ForgedSignature,
                );
            }
            attestation_rejections.push((
                wire_idx,
                report_inbound_attestation_rejection(
                    &to_insert,
                    &attribute_agent,
                    &body.sender_agent_id,
                    author_bound_key.as_ref(),
                    crate::handlers::StorageBackend::Sqlite,
                    &e,
                ),
            ));
            skipped += 1;
            continue;
        }
        // v1.0.0 R19/A3 (#1948) — route-IN quarantine of a provenance-less
        // (non-`agent_attested`) relayed write. Shape-scoped knob (#2967): off on singleton/team unless set.
        maybe_quarantine_unattributed(
            &mut to_insert,
            crate::federation::receive_auth::quarantine_unattributed_enabled(),
        );
        // #10830 (`STD2-NHI-P0-1`) — strip wire corroboration and enforce
        // `cap_non_operator_writes` for non-operator inbound authors.
        let inbound_is_admin = crate::handlers::admin_role::is_admin_caller(app, &attribute_agent)
            || crate::identity::is_admin_agent(&attribute_agent);
        // v1.1.0 (#10838) — fail-closed federation check AFTER attribution and
        // cryptographic write attestation: an inbound `OperatorDirective` must
        // be BOTH attributed to an admin AND cryptographically write-attested
        // (`row_is_agent_attested`). Never trust raw wire `metadata.agent_id`.
        if to_insert.authority_origin == crate::models::AuthorityOrigin::OperatorDirective
            && (!inbound_is_admin || !row_is_agent_attested(&to_insert))
        {
            const M_PMM_OP_DIR: &str = "sync_push (sqlite): refusing unattested or non-operator OperatorDirective claim (#10838)";
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                memory_id = %to_insert.id,
                author = %attribute_agent,
                attested = row_is_agent_attested(&to_insert),
                "{M_PMM_OP_DIR}"
            );
            skipped += 1;
            continue;
        }
        crate::federation::inbound_attest::apply_inbound_corroboration_caps(
            &mut to_insert,
            &attribute_agent,
            inbound_is_admin,
            crate::config::ResolvedTtl::default().ttl_for_tier(&crate::models::Tier::Mid),
        );
        // #10830 (`STD2-NHI-P1-7`) — attribute violations ONLY to
        // cryptographically authenticated peers; check quarantine against
        // authenticated_peer or claimed peer_header (fail-closed read).
        if to_insert.lifecycle_state == crate::models::LifecycleState::Quarantined
            && let Some(pid) = authenticated_peer
        {
            crate::federation::peer_reputation::global_peer_reputation().record_violation(
                pid,
                crate::federation::peer_reputation::ViolationKind::UnattributedQuarantine,
            );
        }
        let reputation_check_peer = authenticated_peer.or(peer_header_owned);
        crate::federation::peer_reputation::apply_peer_reputation_quarantine(
            &mut to_insert,
            reputation_check_peer,
        );
        // #10830 (`STD2-NHI-P1-7`) — feed federation ingress into SwarmGuard so
        // remote write bursts cannot bypass local swarm circuit breakers.
        let guard_tokens =
            crate::swarm_guard::estimate_tokens(to_insert.title.len() + to_insert.content.len());
        let mut guard_probe =
            match crate::swarm_guard::global_guard().acquire_write_probe(&to_insert.namespace) {
                Ok(probe) => probe,
                Err(snap) => {
                    halt_refusal = Some(PushMemoryHalt::SwarmGuard(snap));
                    break;
                }
            };
        // #10646 G-05 — pre-apply inbound ancestor taint guard: if any
        // provenance ancestor (inline derived_from / citations, same-batch
        // links, or existing local memory_links) is locally contaminated,
        // stamp the inbound row contaminated so it cannot re-infect a rewound
        // node.
        let batch_link_triples: Vec<(&str, &str, &str)> = body
            .links
            .iter()
            .map(|l| {
                (
                    l.source_id.as_str(),
                    l.target_id.as_str(),
                    l.relation.as_str(),
                )
            })
            .collect();
        let inline_parents = crate::federation::inbound_taint::collect_inline_parent_ids(
            &to_insert,
            &batch_link_triples,
        );
        let inbound_taint_root =
            match crate::federation::inbound_taint::find_contaminated_ancestor_sqlite(
                conn,
                &to_insert.id,
                &inline_parents,
            ) {
                Ok(root) => root,
                Err(e) => {
                    const M_PMM_03: &str = "sync_push (sqlite): ancestor taint check failed";
                    tracing::warn!(target: crate::federation::inbound_taint::TRACE_TARGET, memory_id = %to_insert.id, error = %e, "{M_PMM_03}");
                    None
                }
            };
        if let Some(root) = inbound_taint_root.as_deref() {
            crate::federation::inbound_taint::mark_memory_contaminated(&mut to_insert, root);
        }
        let bytes_estimate = i64::try_from(
            to_insert.title.len() + to_insert.content.len() + to_insert.metadata.to_string().len(),
        )
        .unwrap_or(i64::MAX);
        // v0.7.0 #1156 — charge against the per-namespace accounting
        // row. Federation peers can no longer drain an agent's cap by
        // fanning across namespaces (the per-namespace dimension keeps
        // each namespace's allotment intact).
        // #1544 — charge the per-agent STORAGE-BYTES ceiling only (NOT the
        // daily write-COUNT) on the federation RECEIVE path. Replicating an
        // already-attested peer memory is not net-new authorship: the
        // pre-#1544 daily-count charge double-counted a memory that already
        // cleared the author's quota at its origin AND let an enrolled peer
        // exhaust an absent author's daily cap (503-ing that author's own
        // local writes — a cross-tenant DoS) AND 429-stormed the push DLQ
        // past 1000/day. Storage-bytes stays enforced (anti-flood). The
        // five inbound controls (enrollment + mTLS pin + attestation +
        // signature + nonce) gate fan-in; see 5-agent vote (memory 4d3ea1c5).
        match crate::storage::quotas_sqlite::check_and_record_storage_only(
            conn,
            &attribute_agent,
            &mem.namespace,
            bytes_estimate,
        ) {
            Ok(()) => {}
            Err(crate::quotas::QuotaCheckError::Quota(q)) => {
                const M_PMM_04: &str =
                    "sync_push: per-agent quota exceeded; refusing federation push";
                tracing::warn!(target: "federation::quota", peer = %body.sender_agent_id, attribute_agent = %attribute_agent, limit = q.limit.as_str(), current = q.current, max = q.max, "{M_PMM_04}");
                // Emit a signed audit event so the refusal lands in the
                // tamper-evident chain alongside the F7-equivalent HTTP
                // POST refusal. Best-effort: audit-write failure is
                // logged but does not change the refusal control flow.
                let _ = crate::signed_events::append_signed_event(
                    conn,
                    // v0.7.0 #1099 (SR-1 #4, HIGH) — sign the quota-
                    // refusal audit row with the daemon's installed
                    // signing key when one is available. Pre-#1099 the
                    // row always landed unsigned.
                    &crate::signed_events::with_daemon_signature(
                        crate::signed_events::payload_hash(
                            format!(
                                "peer={} agent={} limit={} current={} max={}",
                                body.sender_agent_id,
                                attribute_agent,
                                q.limit.as_str(),
                                q.current,
                                q.max,
                            )
                            .as_bytes(),
                        ),
                        attribute_agent.clone(),
                        "federation.quota_refused".to_string(),
                        chrono::Utc::now().to_rfc3339(),
                        // v73 (#1822, G5a): no cause bound here yet.
                        None,
                    ),
                );
                quota_refused += 1;
                if halt_refusal.is_none() {
                    halt_refusal = Some(PushMemoryHalt::Quota(q));
                }
                // Short-circuit: any further memories in this push
                // would only deepen the cap breach. The remainder of
                // the loop posture (skipping the rest) matches the
                // HTTP POST bulk-create refusal — first cap hit
                // returns 429 with the remaining batch unprocessed.
                break;
            }
            Err(crate::quotas::QuotaCheckError::Sql(e)) => {
                const M_PMM_QUOTA: &str = "sync_push: quota substrate read failed for";
                tracing::warn!("{M_PMM_QUOTA} {attribute_agent}: {e}");
                skipped += 1;
                continue;
            }
        }
        // (`cap_for_namespace`, `to_insert` + the #1464 per-write
        // attribution gate were resolved above the quota gate so the gate
        // operates on the exact row — with any re-attribution applied —
        // that is persisted here. `stamp_reflection_origin` carried the
        // `peer_origin` / `original_depth` / local-cap metadata.)
        // #2863 — pass the receiver's VERIFIED verdict so the merge-over-existing
        // path re-asserts `agent_attested` atomically when the persisted row is
        // byte-identical to the signed unit this node just verified (the merge's
        // `sanitize` otherwise demotes it to `claimed`). `row_is_agent_attested`
        // reads the post-`apply` `to_insert` (THIS node's verdict, never a peer
        // self-assertion).
        // #3631 — what the inbox row looked like before this apply, so a
        // delivered notify can wake its recipient below (non-inbox rows: no
        // read at all).
        let inbox_wake_pre = crate::federation::applied_wake::probe_sqlite(conn, &to_insert);
        // #4023 — the #2447 stored-namespace verdict above was taken on a read
        // that precedes the merge's write transaction; a second connection (or
        // process) can move the row in between, and `merge_memory` LWWs
        // `namespace`. Re-authorize the row the merge actually locks.
        let authorize_stored = |stored: &str| {
            crate::federation::receive_auth::inbound_write_namespace_authorized(
                crate::federation::receive_auth::LANE_MEMORIES,
                &mem.id,
                &mem.namespace,
                Some(stored),
                &attest_cfg,
                peer_header_owned,
                require_push_ns_scope,
            )
        };
        match db::merge_inbound_authorized(
            conn,
            &to_insert,
            row_is_agent_attested(&to_insert),
            Some(&authorize_stored),
        ) {
            // #9147 C5 — the receiver merge barrier dropped the row (nothing
            // written): counted apart from `applied`, and none of the
            // applied-row side effects (dequarantine, inbox wake, embedding)
            // run for a row that was not written.
            Ok(crate::storage::InboundMergeOutcome::Dropped { .. }) => {
                merge_barrier_dropped += 1;
            }
            Ok(crate::storage::InboundMergeOutcome::Applied(actual_id)) => {
                guard_probe.disarm();
                if let Some(snap) = crate::swarm_guard::global_guard()
                    .record_write(&to_insert.namespace, guard_tokens)
                {
                    crate::storage::swarm_guard_stop::emit_trip_audit_sqlite(conn, &snap);
                }
                applied += 1;
                // #10646 G-05 — ensure an existing local `open` row merged
                // against a tainted inbound descendant is also stamped
                // contaminated (ON CONFLICT keeps old lifecycle for wire taint).
                if let Some(root) = inbound_taint_root.as_deref()
                    && let Err(e) =
                        crate::federation::inbound_taint::stamp_inbound_contaminated_sqlite(
                            conn, &actual_id, root,
                        )
                {
                    const M_PMM_06: &str =
                        "sync_push (sqlite): post-apply ancestor taint stamp failed";
                    tracing::warn!(target: crate::federation::inbound_taint::TRACE_TARGET, memory_id = %actual_id, contaminated_from = %root, error = %e, "{M_PMM_06}");
                }
                // v1.0.0 R19/A3 (#1948) — route-OUT dequarantine-on-attest.
                // Boids item 3 R2.2 (#3905 closed): `merge_inbound`'s same-id
                // branch now reads via `db::get_any`, so a quarantined /
                // contaminated local row reaches `merge_memory`, whose R2.1
                // predicate keeps the LOCAL overlay and whose metadata merge keeps
                // the local contamination marker (postgres parity). The merge
                // therefore never clears a quarantine; the attest upgrade clears
                // it EXPLICITLY via a raw UPDATE (no-op on a non-quarantined row,
                // and never touches a contaminated one).
                // #3901 — only when the row written IS the inbound row: a
                // cross-id title-slot merge returns a DIFFERENT local row's id,
                // whose quarantine the attestation never covered.
                // #4208 — and only when the row PERSISTED is the verified signed
                // unit: a verified inbound that lost the newer-wins merge leaves
                // never-attested local content on the row, so it releases nothing.
                if let Some(target) = attest_dequarantine_target(&to_insert, &actual_id)
                    && let Err(e) = db::dequarantine_if_verified_unit(conn, target, &to_insert)
                {
                    // The merge is committed; the row simply stays
                    // quarantined (fail closed) — surface it, never swallow.
                    const M_PMM_07: &str = "sync_push: route-OUT dequarantine-on-attest failed; row stays quarantined (#1948/#3901)";
                    tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %target, error = %e, "{M_PMM_07}");
                }
                // #3631 — the row is committed (no outer transaction on this
                // funnel): wake the local recipient when this apply delivered
                // an inbox message it has not seen.
                crate::federation::applied_wake::fire_sqlite(
                    conn,
                    inbox_wake_pre,
                    &to_insert,
                    &actual_id,
                );
                // #1566 / #1579 B1 — store a dim-matching shipped
                // vector directly (no local embed at all); anything
                // else falls back to the deferred background embed.
                // `se.vector.len() == se.dim` guards a malformed
                // sender whose claimed dim disagrees with the payload.
                // #1584 (SEC) — the dim gate is necessary but not
                // sufficient: a shipped vector with NaN/±Inf components
                // or a non-unit norm poisons cosine ranking.
                // `sanitize_shipped_vector` rejects non-finite vectors
                // and L2-normalizes the rest; `None` (or a dim mismatch)
                // falls back to a local re-embed.
                let clean_shipped = shipped_by_id.get(mem.id.as_str()).and_then(|se| {
                    // #1566 / #1579 B1 — dim gate: store a shipped vector
                    // directly only when its dimensionality matches the local
                    // embedder AND the sender's claimed dim matches the payload.
                    if receiver_dim != Some(se.dim) || se.vector.len() != se.dim {
                        return None;
                    }
                    // #2168 (SEC, data-integrity) — vector-space fingerprint
                    // gate. A same-dimension vector produced by a DIFFERENT
                    // embedding model (or the same model under a different
                    // prefix scheme) lives in a different coordinate space:
                    // stored verbatim it would silently poison this node's
                    // cosine recall. Compare the shipped fingerprint against
                    // the receiver's configured embedder fingerprint; a
                    // mismatch falls through to the EXISTING deferred local
                    // re-embed so the row still lands (CRDT-safe) and is
                    // re-embedded under the LOCAL model. CORE INVARIANT: a
                    // foreign-fingerprint vector NEVER enters the local space —
                    // worst case the row is re-embed-pending, never poisoned.
                    // Degrade, never corrupt.
                    let shipped_fp = crate::embeddings::embedding_space_fingerprint(&se.model);
                    if receiver_fp.as_deref() != Some(shipped_fp.as_str()) {
                        const M_PMM_08: &str = "sync_push: refusing foreign-embedding-model shipped vector (#2168) — deferring local re-embed under the local model";
                        tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %actual_id, peer_id = %body.sender_agent_id, shipped_fingerprint = %shipped_fp, local_fingerprint = %receiver_fp.as_deref().unwrap_or("<none>"), "{M_PMM_08}");
                        return None;
                    }
                    // #1584 (SEC) — finite + L2-norm the accepted
                    // (matching-space) vector before it is stored.
                    crate::federation::sanitize_shipped_vector(&se.vector)
                        .map(|v| (v, se.model.clone()))
                });
                match clean_shipped {
                    Some((vector, model)) => {
                        // #2167 §2-EXC — a SHIPPED vector is stamped with the
                        // sender's CLAIMED space (`mint(se.model)`), NOT the
                        // receiver's. Recall then excludes it unless it equals
                        // the active space (degraded-not-wrong); a foreign
                        // shipped vector heals via deferred/boot re-embed.
                        let claimed_space = crate::embeddings::embedding_space_fingerprint(&model);
                        match db::set_embedding(conn, &actual_id, &vector, &claimed_space) {
                            Ok(()) => hnsw_updates.push((actual_id, vector, claimed_space)),
                            Err(e) => {
                                const M_PMM_EMB_A: &str =
                                    "sync_push: storing shipped embedding failed for";
                                const M_PMM_EMB_B: &str = "— deferring local embed";
                                let (a, m, b) = (M_PMM_EMB_A, model, M_PMM_EMB_B);
                                let id = &actual_id;
                                tracing::warn!("{a} {id} (model {m}): {e} {b}");
                                deferred_embed.push((
                                    actual_id,
                                    crate::embeddings::embedding_document(&mem.title, &mem.content),
                                ));
                            }
                        }
                    }
                    None => deferred_embed.push((
                        actual_id,
                        crate::embeddings::embedding_document(&mem.title, &mem.content),
                    )),
                }
            }
            Err(e) => {
                // Best-effort refund so a downstream insert failure
                // doesn't leak quota counters. `refund_op` saturates at
                // zero so a buggy double-refund cannot poison the row.
                // #1156 — refund on the same `(agent_id, namespace)`
                // row the check_and_record above incremented.
                if let Err(re) = crate::quotas::refund_op(
                    conn,
                    &attribute_agent,
                    &mem.namespace,
                    crate::quotas::QuotaOp::Memory {
                        bytes: bytes_estimate,
                    },
                ) {
                    tracing::warn!(
                        agent_id = %attribute_agent,
                        namespace = %mem.namespace,
                        delta = bytes_estimate,
                        error = %re,
                        "#9617: quota memory refund failed on sync_push merge_inbound error"
                    );
                }
                tracing::warn!("sync_push: merge_inbound failed for {}: {e}", mem.id);
                skipped += 1;
            }
        }
    }

    counters.applied = applied;
    counters.merge_barrier_dropped = merge_barrier_dropped;
    counters.noop = noop;
    counters.skipped = skipped;
    counters.attestation_rejections = attestation_rejections;
    counters.latest_seen = latest_seen;
    counters.quota_refused = quota_refused;
    counters.deferred_embed = deferred_embed;
    counters.hnsw_updates = hnsw_updates;
    halt_refusal
}
