// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SAL-backed `/sync/since` catch-up pass (`catchup_once_with_store`).

use std::sync::Arc;

use super::helpers::{
    apply_pulled_lineage_sqlite, apply_pulled_lineage_store, catchup_admit_row,
    catchup_memory_namespace_authorized, catchup_page_limit, catchup_probe_existing_ns_sqlite,
    catchup_refuse, catchup_take_ns_probe, extract_pulled_lineage_records, fetch_catchup_envelope,
    log_catchup_contact_stamp_failed, log_catchup_sync_state_observe_failed,
    log_catchup_unparseable_memory, log_catchup_window, record_catchup_namespace_refusal,
    sign_catchup_get, sync_since_url,
};
use crate::config_fed::FederationConfig;
use crate::pull_cursor::RefusalReason;

pub async fn catchup_once_with_store(
    config: &FederationConfig,
    db: &crate::db_handle::Db,
    store: Option<&Arc<dyn crate::store::MemoryStore>>,
) -> Vec<(String, crate::pull_cursor::PullOutcome)> {
    let local_id = config.sender_agent_id.clone();
    let mut outcomes = Vec::with_capacity(config.peers.len());
    for peer in &config.peers {
        // Rebuild the peer's base URL from sync_push_url to get the
        // /api/v1/sync/since endpoint without recomputing peer config.
        let base = peer
            .sync_push_url
            .trim_end_matches(crate::wire_consts::SYNC_PUSH)
            .to_string();

        // Load our local vector-clock entry for this peer so we only pull
        // the delta. First-time-ever runs with no prior clock pull a full
        // snapshot (capped below by ?limit=500 on the peer side).
        // #9082 — the sequence cursor rides beside the timestamp cursor:
        // `after_seq` is sent on every pull (0 when none is stored) and is
        // never seeded from the timestamp cursor.
        let (since_opt, seq_cursor) = {
            let lock = db.lock().await;
            let since: Option<String> = match crate::db::sync_state_load(&lock.0, &local_id) {
                Ok(clock) => clock.entries.get(&peer.id).cloned(),
                Err(_) => None,
            };
            (
                since,
                crate::pull_seq::load_cursor(&lock.0, &local_id, &peer.id),
            )
        };

        let url = sync_since_url(
            &base,
            &local_id,
            since_opt.as_deref(),
            Some(seq_cursor.after_seq()),
        );

        // v0.7.0 #239 — attach `x-peer-id` to the outbound /sync/since
        // GET so the peer's per-peer namespace allowlist can scope
        // the returned rows. Without this, a v0.7.0 peer that's
        // configured an allowlist will default-deny our catchup and
        // hand back an empty page.
        //
        // #935 (v0.7.0 Track D, 2026-05-20): attach `x-api-key` when
        // the daemon was configured with `[api] api_key` so peers
        // running with api-key auth accept the catchup GET. The
        // pre-#935 catchup loop omitted this header even though
        // `sync_cycle_once` and `broadcast_store_quorum` both forward
        // it, so alice's catchup-pull from bob 401'd on every tick
        // while the broadcast path worked. The header is attached
        // ONLY when `config.api_key` is `Some` so mTLS-only
        // deployments keep the v0.6.x backwards-compatible header
        // set (the inbound `/sync/since` auth bypass for mTLS
        // listeners absorbs the missing header). Also attach
        // `x-agent-id` for parity with `sync_cycle_once` so the
        // receive-side identity gate (#238/#239) sees a consistent
        // wire identity on every sync path.
        let mut req = config
            .client
            .get(&url)
            .header(crate::HEADER_AGENT_ID, local_id.as_str())
            .header(crate::peer_attestation::PEER_ID_HEADER, local_id.as_str());
        if let Some(ref key) = config.api_key {
            req = req.header(crate::HEADER_API_KEY, key);
        }
        // #2290 — sign the catch-up GET so enrolled peers accept it under
        // the default AI_MEMORY_FED_REQUIRE_SIG=1 posture (see fn docs).
        req = sign_catchup_get(req, config.signing_key.as_deref(), &url);
        // #3654 — one classifier for all three pullers; every malformed answer
        // records exactly one pull failure before this `continue`.
        let Some((body, memories)) = fetch_catchup_envelope(&peer.id, req).await else {
            continue;
        };
        // #9082 — a peer that walked its sequence answers `next_seq`; a
        // malformed sequence answer applies nothing and moves no cursor.
        let Some(seq) = crate::pull_seq::classify(&body, seq_cursor, &peer.id) else {
            continue;
        };
        // #2441 (CB-11) — the peer applies its per-peer namespace allowlist +
        // `scope=private` visibility filter IN MEMORY, AFTER the SQL `LIMIT`, so a
        // window composed entirely of out-of-scope rows returns `count:0` behind
        // an HTTP 200. `next_since` is the peer's honest examined-watermark;
        // consuming it lets an all-filtered (or empty) window still advance the
        // cursor instead of re-requesting the identical window forever — the
        // #2441 stall, which #2663 fixed on `sync_cycle_once` but never on this
        // `serve` puller. `PullCursorTracker::resolve` honours it only when it
        // is behind this node's clock and below every un-applied row (#8743).
        let next_since: Option<String> = body
            .get("next_since")
            .and_then(|v| v.as_str())
            .map(str::to_string);

        // #3655 — durable CONTACT stamp, apart from the data watermark below:
        // an empty window is still an answered pull. Carries this loop's
        // cadence so `doctor` applies the same reachability window (#3654).
        {
            let lock = db.lock().await;
            let cadence = crate::freshness::catchup_interval().map(|d| d.as_secs());
            if let Err(e) =
                crate::db::sync_peer_record_contact(&lock.0, &local_id, &peer.id, cadence)
            {
                log_catchup_contact_stamp_failed(&peer.id, e);
            }
        }
        // #2441 — NO `if memories.is_empty() { continue }` early-out: an empty
        // window must still fall through to consume `next_since` below so an
        // all-out-of-scope window converges. The apply loops no-op on empty.

        // #1687 / #2714 / #3233 / #8743 — every delivered row is recorded in
        // the tracker, which resolves the cursor from this node's clock and the
        // rows durably applied, held strictly below any delivered row that was
        // not applied (see `pull_cursor`).
        let mut tracker =
            crate::pull_seq::tracker_for(&seq, since_opt.clone(), catchup_page_limit(&body));
        // #9147 C5 — receiver merge-barrier drops; never part of `applied`.
        let mut merge_barrier_dropped = 0usize;
        // #2480 — load peer-attestation once per peer tick (not per row).
        let attest_cfg = crate::peer_attestation::PeerAttestationConfig::from_env();
        let require_push_ns_scope = crate::receive_auth::require_push_namespace_scope_enabled();
        // #10830 (SEC-P0-1) — extract signed fleet control-plane lanes from
        // `/sync/since`. Actuation order is strictly:
        //   1. `Lift` stops (resume before applying rows)
        //   2. `memories` (so a poisoned root on the same page lands first)
        //   3. `rewind_intents` (quarantine the landed root + descendants)
        //   4. `Engage` stops (lock the record plane last)
        let (pulled_stops, pulled_intents) =
            crate::rewind_intent::extract_pulled_fleet_control(&body);
        let pulled_lineage = extract_pulled_lineage_records(&body);
        let sorted_lineage = crate::identity::lineage::sort_wire_lineage_records(&pulled_lineage);
        let has_pulled_control = !pulled_stops.is_empty() || !pulled_intents.is_empty();
        if !pulled_stops.is_empty() {
            if let Some(store) = store {
                let _ = crate::rewind_intent::apply_pulled_fleet_stops_store(
                    store.as_ref(),
                    db,
                    &pulled_stops,
                    peer.id.as_str(),
                    Some(crate::rewind_intent::FleetRecordStopAction::Lift),
                )
                .await;
            } else {
                let lock = db.lock().await;
                let _ = crate::rewind_intent::apply_pulled_fleet_stops_sqlite(
                    &lock.0,
                    &pulled_stops,
                    peer.id.as_str(),
                    Some(crate::rewind_intent::FleetRecordStopAction::Lift),
                );
            }
        }
        // #3195 — elide the stored-namespace probe unless Layer 1 is
        // armed for this peer (same predicate the push lane uses).
        // Zero-config stays at ZERO extra reads.
        let ns_scope_needs_existing = crate::receive_auth::inbound_write_needs_existing_namespace(
            Some(peer.id.as_str()),
            &attest_cfg,
        );

        // v0.7.0 M3 — when a SAL store handle is supplied (postgres-
        // backed daemons) we dispatch each row through
        // `store.apply_remote_memory`, which routes the write to the
        // active backend instead of always landing in the local sqlite
        // file. Default-None preserves the legacy behavior (sqlite via
        // `db::insert_if_newer`) for daemons that don't yet have a SAL
        // handle plumbed through (e.g. v0.6.x configurations).
        if let Some(store) = store {
            // #910 — federation catchup is operator-level (peer sync);
            // it MUST round-trip every row regardless of metadata.scope
            // so the receiving daemon has the full snapshot. Use the
            // admin builder to bypass the SAL visibility filter.
            let ctx = crate::store::CallerContext::for_admin(
                crate::identity::sentinels::FEDERATION_CATCHUP,
            );
            let deferred_lineage =
                apply_pulled_lineage_store(store.as_ref(), &ctx, &peer.id, &sorted_lineage, true)
                    .await;
            for raw in &memories {
                // #8743 — judge the row's timestamp against this node's clock
                // before anything else; a deferred or rejected row is counted.
                let Some(row_ts) = catchup_admit_row(&mut tracker, raw, &peer.id) else {
                    continue;
                };
                let mut mem: crate::models::Memory = match serde_json::from_value(raw.clone()) {
                    Ok(m) => m,
                    Err(e) => {
                        log_catchup_unparseable_memory(&peer.id, e);
                        catchup_refuse(
                            &mut tracker,
                            raw,
                            &peer.id,
                            &row_ts,
                            RefusalReason::UnparseableBody,
                        );
                        continue;
                    }
                };
                if let Err(e) = crate::validate::validate_memory(&mem) {
                    crate::pull_cursor::log_invalid_memory(&peer.id, &mem.id, &e);
                    catchup_refuse(
                        &mut tracker,
                        raw,
                        &peer.id,
                        &row_ts,
                        RefusalReason::InvalidMemory,
                    );
                    continue;
                }
                // #3195 — SAL stored-namespace probe. Admin ctx is already
                // in scope (visibility bypass, NOT a namespace-scope
                // bypass); `namespace_by_id` is the SCALAR projection so
                // an unopenable at-rest envelope cannot brick the row
                // (#2488 decrypt trap). Probe error is TRANSIENT → skip
                // AND halt so the row is re-pulled. A scope REFUSAL
                // below is PERMANENT → skip without halt.
                let existing_ns = if ns_scope_needs_existing {
                    match catchup_take_ns_probe(
                        store.namespace_by_id(&ctx, &mem.id).await,
                        &peer.id,
                        &mem.id,
                        &mut tracker,
                        &row_ts,
                    ) {
                        Some(ns) => ns,
                        None => continue,
                    }
                } else {
                    None
                };
                if !catchup_memory_namespace_authorized(
                    &attest_cfg,
                    require_push_ns_scope,
                    peer.id.as_str(),
                    &mem,
                    existing_ns.as_deref(),
                ) {
                    // #3582 + #8788 + #9198: settle every refused delivery as
                    // `RefusalReason::NamespaceScope` without applying the row.
                    record_catchup_namespace_refusal(&mut tracker, raw, &peer.id, &row_ts);
                    continue;
                }
                // #2715 (CB-11 / B-4) — per-write CONTENT attestation, the pull
                // sibling of the `/sync/push` gate. Verify a presented
                // `metadata.write_signature` against the author's enrolled key:
                // forged → refuse (skip), valid → agent_attested, absent →
                // claimed.
                // #8788 — a *delivered* attest refusal is recorded and settled
                // (WARN + counter + outcome), never a silent skip and never a
                // halt of every later row.
                crate::inbound_attest::sanitize_inbound_pull_memory(&mut mem);
                let author_bound_key = if let Some(author) =
                    crate::identity::attest::presented_attestation_author_needing_bound_key(
                        &mem, None,
                    ) {
                    crate::inbound_attest::historical_author_key_or_warn(
                        store
                            .agent_pubkey_for_attestation_at(author, &mem.created_at)
                            .await,
                        author,
                    )
                } else {
                    None
                };
                if !crate::inbound_attest::attest_inbound_pull_memory(
                    &mut mem,
                    peer.id.as_str(),
                    &attest_cfg,
                    author_bound_key.as_ref(),
                ) {
                    super::helpers::catchup_refuse_forged_attest(
                        &mut tracker,
                        raw,
                        &peer.id,
                        &row_ts,
                    );
                    continue;
                }
                // #10646 G-04 + #10830 (`STD2-NHI-P0-1`, `STD2-NHI-P1-7`) —
                // route-IN quarantine, corroboration caps, peer reputation, SwarmGuard.
                let Some((mut guard_probe, guard_tokens)) =
                    super::pull_enforce_caps_reputation_and_guard(
                        &mut mem,
                        peer.id.as_str(),
                        &mut tracker,
                        &row_ts,
                        "SAL",
                    )
                else {
                    continue;
                };
                // #10646 G-05 — pre-apply inbound ancestor taint guard (SAL/PG pull).
                let inline_parents = crate::inbound_taint::collect_inline_parent_ids(&mem, &[]);
                let inbound_taint_root = match store
                    .inbound_taint_op(
                        crate::inbound_taint::InboundTaintOp::FindContaminatedAncestor {
                            memory_id: &mem.id,
                            extra_parents: &inline_parents,
                        },
                    )
                    .await
                {
                    Ok(root) => root,
                    Err(e) => {
                        tracing::warn!(
                            target: crate::inbound_taint::TRACE_TARGET,
                            memory_id = %mem.id,
                            error = %e,
                            "catchup (SAL): ancestor taint check failed"
                        );
                        None
                    }
                };
                if let Some(root) = inbound_taint_root.as_deref() {
                    crate::inbound_taint::mark_memory_contaminated(&mut mem, root);
                }
                // #1687/#2714 — advance the catchup watermark ONLY for rows that
                // durably applied, halting at the first failure, so sync_state
                // never moves past an un-persisted row (which would silently
                // drop it from every future delta). Idempotent upserts make
                // re-fetching post-failure rows next cycle harmless.
                // #3631 — pre-apply inbox probe; see `applied_wake`.
                let inbox_wake_pre = crate::applied_wake::probe_store(&**store, &ctx, &mem).await;
                match store.apply_remote_memory_outcome(&ctx, &mem).await {
                    // #9147 C5 — a merge-barrier drop wrote nothing: it is not
                    // applied and wakes no one, but the row is durably decided
                    // (re-fetching it would drop it again), so the cursor
                    // still settles past it.
                    Ok(crate::storage::InboundMergeOutcome::Dropped { .. }) => {
                        merge_barrier_dropped += 1;
                        tracker.barrier_dropped(&row_ts, &mem.id);
                    }
                    Ok(crate::storage::InboundMergeOutcome::Applied(applied_id)) => {
                        guard_probe.disarm();
                        if let Some(snap) = crate::swarm_guard::global_guard()
                            .record_write(&mem.namespace, guard_tokens)
                        {
                            crate::swarm_guard::emit_trip_audit_pg(&snap);
                        }
                        if let Some(root) = inbound_taint_root.as_deref()
                            && let Err(e) = store
                                .inbound_taint_op(
                                    crate::inbound_taint::InboundTaintOp::StampContaminated {
                                        memory_id: &applied_id,
                                        contaminated_from: root,
                                    },
                                )
                                .await
                        {
                            tracing::warn!(
                                target: crate::inbound_taint::TRACE_TARGET,
                                memory_id = %applied_id,
                                contaminated_from = %root,
                                error = %e,
                                "catchup (SAL): post-apply ancestor taint stamp failed"
                            );
                        }
                        tracker.applied(&row_ts, &mem.id);
                        // #3631 — wake the local recipient of a delivered
                        // inbox message (the catch-up half of the hop).
                        crate::applied_wake::fire_store(
                            &**store,
                            &ctx,
                            inbox_wake_pre,
                            &mem,
                            &applied_id,
                        )
                        .await;
                    }
                    Err(e) => crate::pull_cursor::record_apply_failure(
                        &mut tracker,
                        "catchup",
                        &peer.id,
                        &mem.id,
                        &row_ts,
                        crate::pull_cursor::is_permanent_apply_store_error(&e),
                        &e,
                    ),
                }
            }
            if !deferred_lineage.is_empty() {
                let _ = apply_pulled_lineage_store(
                    store.as_ref(),
                    &ctx,
                    &peer.id,
                    &deferred_lineage,
                    false,
                )
                .await;
            }
            // #10830 (SEC-P0-1) — phase 3 & 4: actuate pulled `rewind_intents`
            // (after memories landed, threading our existing allowlisted `ctx`)
            // and then `Engage` stops.
            if has_pulled_control {
                let _ = crate::rewind_intent::apply_pulled_rewind_intents_store(
                    store.as_ref(),
                    db,
                    &ctx,
                    &pulled_intents,
                    peer.id.as_str(),
                    &attest_cfg,
                    require_push_ns_scope,
                )
                .await;
                let _ = crate::rewind_intent::apply_pulled_fleet_stops_store(
                    store.as_ref(),
                    db,
                    &pulled_stops,
                    peer.id.as_str(),
                    Some(crate::rewind_intent::FleetRecordStopAction::Engage),
                )
                .await;
            }
            // #2714 + #2441 — advance to the peer's examined-watermark on a clean
            // window; hold at the last durable success when an apply halted.
            {
                let lock = db.lock().await;
                if let Err(e) = crate::pull_seq::persist_cursor(
                    &lock.0,
                    &mut tracker,
                    &seq,
                    next_since.as_deref(),
                    memories.len(),
                    &local_id,
                    &peer.id,
                ) {
                    log_catchup_sync_state_observe_failed(&peer.id, e);
                }
            }
        } else {
            let lock = db.lock().await;
            let deferred_lineage =
                apply_pulled_lineage_sqlite(&lock.0, &peer.id, &sorted_lineage, true);
            for raw in &memories {
                // #8743 — judge the row's timestamp against this node's clock
                // before anything else; a deferred or rejected row is counted.
                let Some(row_ts) = catchup_admit_row(&mut tracker, raw, &peer.id) else {
                    continue;
                };
                let mut mem: crate::models::Memory = match serde_json::from_value(raw.clone()) {
                    Ok(m) => m,
                    Err(e) => {
                        log_catchup_unparseable_memory(&peer.id, e);
                        catchup_refuse(
                            &mut tracker,
                            raw,
                            &peer.id,
                            &row_ts,
                            RefusalReason::UnparseableBody,
                        );
                        continue;
                    }
                };
                if let Err(e) = crate::validate::validate_memory(&mem) {
                    crate::pull_cursor::log_invalid_memory(&peer.id, &mem.id, &e);
                    catchup_refuse(
                        &mut tracker,
                        raw,
                        &peer.id,
                        &row_ts,
                        RefusalReason::InvalidMemory,
                    );
                    continue;
                }
                // #3195 — sqlite stored-namespace probe (legacy
                // `db::insert_if_newer` branch). Same halt-vs-skip
                // disposition as the SAL twin.
                let existing_ns = match catchup_take_ns_probe(
                    catchup_probe_existing_ns_sqlite(&lock.0, &mem.id, ns_scope_needs_existing),
                    &peer.id,
                    &mem.id,
                    &mut tracker,
                    &row_ts,
                ) {
                    Some(ns) => ns,
                    None => continue,
                };
                if !catchup_memory_namespace_authorized(
                    &attest_cfg,
                    require_push_ns_scope,
                    peer.id.as_str(),
                    &mem,
                    existing_ns.as_deref(),
                ) {
                    // #3582 + #8788 + #9198 — see SAL branch.
                    record_catchup_namespace_refusal(&mut tracker, raw, &peer.id, &row_ts);
                    continue;
                }
                // #2715 (CB-11 / B-4) — per-write content attestation (see the
                // SAL branch). #8788 — a delivered attest refusal is recorded.
                crate::inbound_attest::sanitize_inbound_pull_memory(&mut mem);
                let author_bound_key =
                    crate::identity::attest::presented_attestation_author_needing_bound_key(
                        &mem, None,
                    )
                    .and_then(|author| {
                        crate::inbound_attest::historical_author_key_or_warn(
                            crate::db::agent_pubkey_for_attestation_at(
                                &lock.0,
                                author,
                                &mem.created_at,
                            ),
                            author,
                        )
                    });
                if !crate::inbound_attest::attest_inbound_pull_memory(
                    &mut mem,
                    peer.id.as_str(),
                    &attest_cfg,
                    author_bound_key.as_ref(),
                ) {
                    super::helpers::catchup_refuse_forged_attest(
                        &mut tracker,
                        raw,
                        &peer.id,
                        &row_ts,
                    );
                    continue;
                }
                // #10646 G-04 + #10830 (`STD2-NHI-P0-1`, `STD2-NHI-P1-7`) —
                // route-IN quarantine, corroboration caps, peer reputation, SwarmGuard.
                let Some((guard_probe, guard_tokens)) =
                    super::pull_enforce_caps_reputation_and_guard(
                        &mut mem,
                        peer.id.as_str(),
                        &mut tracker,
                        &row_ts,
                        "SAL",
                    )
                else {
                    continue;
                };
                // #10646 G-05 — pre-apply inbound ancestor taint guard (sqlite pull).
                let inline_parents = crate::inbound_taint::collect_inline_parent_ids(&mem, &[]);
                let inbound_taint_root =
                    match crate::inbound_taint::find_contaminated_ancestor_sqlite(
                        &lock.0,
                        &mem.id,
                        &inline_parents,
                    ) {
                        Ok(root) => root,
                        Err(e) => {
                            tracing::warn!(
                                target: crate::inbound_taint::TRACE_TARGET,
                                memory_id = %mem.id,
                                error = %e,
                                "catchup (sqlite): ancestor taint check failed"
                            );
                            None
                        }
                    };
                if let Some(root) = inbound_taint_root.as_deref() {
                    crate::inbound_taint::mark_memory_contaminated(&mut mem, root);
                }
                // #1687/#2714 — advance the catchup watermark only on a successful
                // insert and halt at the first failure (see the SAL branch).
                // #3631 — pre-apply inbox probe; see `applied_wake`.
                let inbox_wake_pre = crate::applied_wake::probe_sqlite(&lock.0, &mem);
                match crate::db::insert_if_newer_outcome(&lock.0, &mem) {
                    // #9147 C5 — a merge-barrier drop wrote nothing: it is not
                    // applied and wakes no one, but the row is durably decided
                    // (re-fetching it would drop it again), so the cursor
                    // still settles past it.
                    Ok(crate::storage::InboundMergeOutcome::Dropped { .. }) => {
                        merge_barrier_dropped += 1;
                        tracker.barrier_dropped(&row_ts, &mem.id);
                    }
                    Ok(crate::storage::InboundMergeOutcome::Applied(applied_id)) => {
                        super::helpers::pull_commit_swarm_guard_sqlite(
                            &lock.0,
                            guard_probe,
                            &mem.namespace,
                            guard_tokens,
                        );
                        if let Some(root) = inbound_taint_root.as_deref()
                            && let Err(e) = crate::inbound_taint::stamp_inbound_contaminated_sqlite(
                                &lock.0,
                                &applied_id,
                                root,
                            )
                        {
                            tracing::warn!(
                                target: crate::inbound_taint::TRACE_TARGET,
                                memory_id = %applied_id,
                                contaminated_from = %root,
                                error = %e,
                                "catchup (sqlite): post-apply ancestor taint stamp failed"
                            );
                        }
                        tracker.applied(&row_ts, &mem.id);
                        // #3631 — wake the local recipient of a delivered
                        // inbox message (the catch-up half of the hop).
                        crate::applied_wake::fire_sqlite(
                            &lock.0,
                            inbox_wake_pre,
                            &mem,
                            &applied_id,
                        );
                    }
                    Err(e) => crate::pull_cursor::record_apply_failure(
                        &mut tracker,
                        "catchup",
                        &peer.id,
                        &mem.id,
                        &row_ts,
                        crate::pull_cursor::is_permanent_apply_sqlite_error(&e),
                        &e,
                    ),
                }
            }
            let _ = apply_pulled_lineage_sqlite(&lock.0, &peer.id, &deferred_lineage, false);
            // #10830 (SEC-P0-1) — phase 3 & 4: actuate pulled `rewind_intents`
            // after memories landed, then `Engage` stops.
            if has_pulled_control {
                let _ = crate::rewind_intent::apply_pulled_rewind_intents_sqlite(
                    &lock.0,
                    &pulled_intents,
                    peer.id.as_str(),
                    &attest_cfg,
                    require_push_ns_scope,
                );
                let _ = crate::rewind_intent::apply_pulled_fleet_stops_sqlite(
                    &lock.0,
                    &pulled_stops,
                    peer.id.as_str(),
                    Some(crate::rewind_intent::FleetRecordStopAction::Engage),
                );
            }
            // #2714 + #2441 — halt-gated, validated cursor advance.
            if let Err(e) = crate::pull_seq::persist_cursor(
                &lock.0,
                &mut tracker,
                &seq,
                next_since.as_deref(),
                memories.len(),
                &local_id,
                &peer.id,
            ) {
                log_catchup_sync_state_observe_failed(&peer.id, e);
            }
        }

        // #935 / #8743 — the canonical "pull: <peer-id> ok" line (pinned by
        // `tests/federation_catchup_api_key.rs`) is logged only for a window
        // that left no delivered row behind; any other window WARNs its counts.
        let outcome = tracker.outcome();
        log_catchup_window(&peer.id, &outcome);
        if outcome.applied > 0 || merge_barrier_dropped > 0 {
            tracing::info!(
                "catchup: applied {} memories ({merge_barrier_dropped} dropped by the \
                 receiver merge barrier) from peer {} (since={})",
                outcome.applied,
                peer.id,
                since_opt.as_deref().unwrap_or("<full-snapshot>"),
            );
        }
        outcomes.push((peer.id.clone(), outcome));
    }
    outcomes
}
