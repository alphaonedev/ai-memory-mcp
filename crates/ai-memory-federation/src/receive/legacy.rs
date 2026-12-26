// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Legacy SQLite-only `/sync/since` catch-up pass (`catchup_once_legacy`).

use super::helpers::{
    apply_pulled_lineage_sqlite, catchup_admit_row, catchup_memory_namespace_authorized,
    catchup_page_limit, catchup_probe_existing_ns_sqlite, catchup_refuse, catchup_take_ns_probe,
    extract_pulled_lineage_records, fetch_catchup_envelope, log_catchup_contact_stamp_failed,
    log_catchup_sync_state_observe_failed, log_catchup_unparseable_memory, log_catchup_window,
    record_catchup_namespace_refusal, sign_catchup_get, sync_since_url,
};
use crate::config_fed::FederationConfig;
use crate::pull_cursor::RefusalReason;

/// v0.7.0 M3 — non-SAL fallback. Default sqlite-only path is preserved
/// verbatim for builds without `--features sal`. The signature parallels
/// the SAL variant minus the `store` parameter so callers compiled
/// against the legacy posture continue to dispatch through the local
/// rusqlite connection.
pub(super) async fn catchup_once_legacy(
    config: &FederationConfig,
    db: &crate::db_handle::Db,
) -> Vec<(String, crate::pull_cursor::PullOutcome)> {
    let local_id = config.sender_agent_id.clone();
    let mut outcomes = Vec::with_capacity(config.peers.len());
    for peer in &config.peers {
        let base = peer
            .sync_push_url
            .trim_end_matches(crate::wire_consts::SYNC_PUSH)
            .to_string();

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

        // v0.7.0 #239 — attach `x-peer-id` so the peer's per-peer
        // namespace allowlist can scope the returned rows (sqlite
        // catchup path, parity with the SAL-routed loop above).
        //
        // #935 (v0.7.0 Track D, 2026-05-20): attach `x-api-key` +
        // `x-agent-id` for parity with the SAL branch and
        // `sync_cycle_once`. See the matching block in
        // `catchup_once_with_store` for the full RCA.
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

        // #2441 (CB-11) — consume the peer's examined-watermark so an
        // all-out-of-scope (count:0) window still advances (see the SAL branch).
        let next_since: Option<String> = body
            .get("next_since")
            .and_then(|v| v.as_str())
            .map(str::to_string);

        // #3655 — durable CONTACT stamp, apart from the data watermark (see
        // the SAL twin above): an empty window is still an answered pull.
        {
            let lock = db.lock().await;
            let cadence = crate::freshness::catchup_interval().map(|d| d.as_secs());
            if let Err(e) =
                crate::db::sync_peer_record_contact(&lock.0, &local_id, &peer.id, cadence)
            {
                log_catchup_contact_stamp_failed(&peer.id, e);
            }
        }
        // #2441 — no `if memories.is_empty() { continue }`: an empty window still
        // consumes `next_since`. The apply loop no-ops on empty.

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
        // #10830 (SEC-P0-1) — phase 1: apply pulled `Lift` stops before
        // memories; phases 3 & 4 (`rewind_intents` -> `Engage`) run after
        // memories land on this page.
        let (pulled_stops, pulled_intents) =
            crate::rewind_intent::extract_pulled_fleet_control(&body);
        let pulled_lineage = extract_pulled_lineage_records(&body);
        let sorted_lineage = crate::identity::lineage::sort_wire_lineage_records(&pulled_lineage);
        let has_pulled_control = !pulled_stops.is_empty() || !pulled_intents.is_empty();
        if !pulled_stops.is_empty() {
            let lock = db.lock().await;
            let _ = crate::rewind_intent::apply_pulled_fleet_stops_sqlite(
                &lock.0,
                &pulled_stops,
                peer.id.as_str(),
                Some(crate::rewind_intent::FleetRecordStopAction::Lift),
            );
        }
        let ns_scope_needs_existing = crate::receive_auth::inbound_write_needs_existing_namespace(
            Some(peer.id.as_str()),
            &attest_cfg,
        );
        {
            let lock = db.lock().await;
            // #10830 (`NHI-P1-6`) — apply pulled lineage records BEFORE memories.
            let deferred_lineage = if sorted_lineage.is_empty() {
                Vec::new()
            } else {
                apply_pulled_lineage_sqlite(&lock.0, peer.id.as_str(), &sorted_lineage, true)
            };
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
                // #3195 — no-sal catchup_once_legacy twin of the sqlite
                // probe in `catchup_once_with_store`. Without this, the
                // default (no-sal) CI clippy leg ships an ungated PULL.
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
                if let Err(refusal) = crate::inbound_attest::sanitize_inbound_pull_memory(&mut mem)
                {
                    const M_LEG_SCREEN: &str = "federation pull (legacy): inbound memory refused by secret screen residual check (#10830 SEC-P1-1)";
                    tracing::warn!(target: crate::wire_consts::ATTESTATION_TRACE_TARGET, memory_id = %mem.id, refusal = %refusal, "{M_LEG_SCREEN}");
                    catchup_refuse(
                        &mut tracker,
                        raw,
                        &peer.id,
                        &row_ts,
                        RefusalReason::InvalidMemory,
                    );
                    continue;
                }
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
                    // #10830 (`STD2-NHI-P1-7`) — pull-path reputation enforcement.
                    crate::peer_reputation::global_peer_reputation().record_violation(
                        peer.id.as_str(),
                        crate::peer_reputation::ViolationKind::ForgedSignature,
                    );
                    catchup_refuse(
                        &mut tracker,
                        raw,
                        &peer.id,
                        &row_ts,
                        RefusalReason::Attestation,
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
                        "sqlite",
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
            // #10830 (`NHI-P1-6`) — retry deferred lineage records after memories.
            if !deferred_lineage.is_empty() {
                let _ = apply_pulled_lineage_sqlite(
                    &lock.0,
                    peer.id.as_str(),
                    &deferred_lineage,
                    false,
                );
            }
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
