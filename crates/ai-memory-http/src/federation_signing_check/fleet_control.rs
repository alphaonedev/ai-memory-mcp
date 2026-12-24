// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Signed fleet control-plane lanes (`fleet_record_stops` and `rewind_intents`)
//! processed before the record-stop gate on postgres `/sync/push` (#10646,
//! hardened by `#10830` `SEC-P0-1`).

use axum::response::Response;

use crate::federation::peer_attestation::PeerAttestationConfig;
use crate::federation::rewind_intent::{
    CONTROL_KIND_FLEET_RECORD_STOP, CONTROL_KIND_REWIND_INTENT, FleetRecordStopAction,
    is_control_applied_sqlite, record_applied_control_sqlite,
    record_outbound_fleet_record_stop_sqlite, record_outbound_rewind_intent_sqlite,
    verify_fleet_record_stop_from_peer, verify_rewind_intent_from_peer,
};
use crate::store::CallerContext;

use super::super::AppState;
use super::super::federation_receive::SyncPushBody;

async fn is_applied_durable(app: &AppState, kind: &str, id: &str) -> Result<bool, String> {
    #[cfg(feature = "sal-postgres")]
    if let Some(pg) = app
        .store
        .as_any()
        .downcast_ref::<crate::store::postgres::PostgresStore>()
    {
        return crate::federation::rewind_intent::is_control_applied_pg(pg.pool(), kind, id)
            .await
            .map_err(|e| e.to_string());
    }
    let lock = app.db.lock().await;
    is_control_applied_sqlite(&lock.0, kind, id).map_err(|e| e.to_string())
}

async fn record_applied_durable(
    app: &AppState,
    kind: &str,
    id: &str,
    issued_at: &str,
    root_ns: Option<&str>,
    envelope_json: &str,
) {
    #[cfg(feature = "sal-postgres")]
    if let Some(pg) = app
        .store
        .as_any()
        .downcast_ref::<crate::store::postgres::PostgresStore>()
    {
        let _ = crate::federation::rewind_intent::record_applied_control_pg(
            pg.pool(),
            kind,
            id,
            issued_at,
            root_ns,
            envelope_json,
        )
        .await;
        return;
    }
    let lock = app.db.lock().await;
    let _ = record_applied_control_sqlite(&lock.0, kind, id, issued_at, root_ns, envelope_json);
}

async fn record_outbound_stop_durable(
    app: &AppState,
    stop: &crate::federation::rewind_intent::SignedFleetRecordStop,
) {
    #[cfg(feature = "sal-postgres")]
    if let Some(pg) = app
        .store
        .as_any()
        .downcast_ref::<crate::store::postgres::PostgresStore>()
    {
        let _ =
            crate::federation::rewind_intent::record_outbound_fleet_record_stop_pg(pg.pool(), stop)
                .await;
        return;
    }
    let lock = app.db.lock().await;
    let _ = record_outbound_fleet_record_stop_sqlite(&lock.0, stop);
}

async fn record_outbound_rewind_durable(
    app: &AppState,
    intent: &crate::federation::rewind_intent::SignedRewindIntent,
    root_ns: Option<&str>,
) {
    #[cfg(feature = "sal-postgres")]
    if let Some(pg) = app
        .store
        .as_any()
        .downcast_ref::<crate::store::postgres::PostgresStore>()
    {
        let _ = crate::federation::rewind_intent::record_outbound_rewind_intent_pg(
            pg.pool(),
            intent,
            root_ns,
        )
        .await;
        return;
    }
    let lock = app.db.lock().await;
    let _ = record_outbound_rewind_intent_sqlite(&lock.0, intent, root_ns);
}

/// Process any signed fleet control-plane entries carried in `body`.
/// Returns `Some(response)` when `body` contains only fleet control lanes.
#[allow(clippy::too_many_lines)]
pub(super) async fn process_fleet_control(
    app: &AppState,
    body: &SyncPushBody,
    peer_header: Option<&str>,
    attest_cfg: &PeerAttestationConfig,
    require_push_ns_scope: bool,
    by_id_needs_stored: bool,
    probe_ctx: &CallerContext,
) -> Option<Response> {
    if !body.fleet_record_stops.is_empty() || !body.rewind_intents.is_empty() {
        let mut stops_applied = 0usize;
        let mut stops_rejected = 0usize;
        let mut stops_noop = 0usize;
        for stop in &body.fleet_record_stops {
            if let Err(e) = verify_fleet_record_stop_from_peer(stop, peer_header) {
                const M_PG_STOP_REJ: &str = "federation(pg): rejected SignedFleetRecordStop";
                tracing::warn!(stop_id = %stop.stop_id, origin = %stop.origin_node_id, error = %e, "{M_PG_STOP_REJ}");
                stops_rejected += 1;
                continue;
            }
            if body.dry_run {
                stops_noop += 1;
                continue;
            }
            match is_applied_durable(app, CONTROL_KIND_FLEET_RECORD_STOP, &stop.stop_id).await {
                Ok(true) => {
                    stops_noop += 1;
                    continue;
                }
                Ok(false) => {}
                Err(e) => {
                    const M_PG_STOP_LED: &str =
                        "federation(pg): fleet_control_ledger check failed for stop";
                    tracing::warn!(stop_id = %stop.stop_id, error = %e, "{M_PG_STOP_LED}");
                    stops_rejected += 1;
                    continue;
                }
            }
            let engage = matches!(stop.action, FleetRecordStopAction::Engage);
            let scope = if engage && stop.freeze_reads {
                crate::storage::record_stop::SCOPE_RECORD_AND_READ_PLANE
            } else {
                crate::storage::record_stop::SCOPE_RECORD_PLANE
            };
            let issued_by = format!("fleet:{}", stop.origin_node_id);
            let verified_fleet_admin = true;
            let admin_ctx =
                CallerContext::for_admin_checked(issued_by.clone(), verified_fleet_admin);
            match app
                .store
                .record_stop(&admin_ctx, engage, &issued_by, scope)
                .await
            {
                Ok(_) => {
                    if let Ok(json) = serde_json::to_string(stop) {
                        record_applied_durable(
                            app,
                            CONTROL_KIND_FLEET_RECORD_STOP,
                            &stop.stop_id,
                            &stop.issued_at,
                            None,
                            &json,
                        )
                        .await;
                    }
                    record_outbound_stop_durable(app, stop).await;
                    stops_applied += 1;
                }
                Err(e) => {
                    const M_PG_STOP_ACT: &str = "federation(pg): failed to actuate SignedFleetRecordStop; leaving unclaimed";
                    tracing::warn!(stop_id = %stop.stop_id, error = %e, "{M_PG_STOP_ACT}");
                    stops_rejected += 1;
                }
            }
        }

        let mut rewind_applied = 0usize;
        let mut rewind_rejected = 0usize;
        let mut rewind_noop = 0usize;
        for intent in &body.rewind_intents {
            if let Err(e) = verify_rewind_intent_from_peer(intent, peer_header) {
                const M_PG_RW_REJ: &str = "federation(pg): rejected SignedRewindIntent";
                tracing::warn!(intent_id = %intent.intent_id, origin = %intent.origin_node_id, error = %e, "{M_PG_RW_REJ}");
                rewind_rejected += 1;
                continue;
            }
            if body.dry_run {
                rewind_noop += 1;
                continue;
            }
            match is_applied_durable(app, CONTROL_KIND_REWIND_INTENT, &intent.intent_id).await {
                Ok(true) => {
                    rewind_noop += 1;
                    continue;
                }
                Ok(false) => {}
                Err(e) => {
                    const M_PG_RW_LED: &str =
                        "federation(pg): fleet_control_ledger check failed for intent";
                    tracing::warn!(intent_id = %intent.intent_id, error = %e, "{M_PG_RW_LED}");
                    rewind_rejected += 1;
                    continue;
                }
            }
            let stored_ns = match app.store.namespace_by_id(probe_ctx, &intent.root_id).await {
                Ok(Some(ns)) => ns,
                Ok(None) => {
                    // Root not present locally yet: leave unclaimed so retries succeed.
                    rewind_noop += 1;
                    continue;
                }
                Err(e) => {
                    const M_PG_RW_NS: &str =
                        "federation(pg): root namespace lookup failed for SignedRewindIntent";
                    tracing::warn!(intent_id = %intent.intent_id, root_id = %intent.root_id, error = %e, "{M_PG_RW_NS}");
                    rewind_rejected += 1;
                    continue;
                }
            };
            if !crate::federation::receive_auth::inbound_by_id_namespace_authorized(
                crate::federation::receive_auth::LANE_REWIND_INTENTS,
                &intent.root_id,
                by_id_needs_stored.then_some(stored_ns.as_str()),
                attest_cfg,
                peer_header,
                require_push_ns_scope,
            ) {
                rewind_rejected += 1;
                continue;
            }
            let depth = intent.max_depth.clamp(1, crate::storage::LINEAGE_MAX_DEPTH);
            let issued_by = format!("fleet:{}", intent.origin_node_id);
            let verified_fleet_admin = true;
            let admin_ctx = CallerContext::for_admin_checked(issued_by, verified_fleet_admin);
            match app
                .store
                .swarm_rewind(
                    &admin_ctx,
                    &intent.root_id,
                    depth,
                    crate::mcp::REWIND_TARGET_KIND_MEMORY,
                    &[],
                    false,
                )
                .await
            {
                Ok(_) => {
                    if let Ok(json) = serde_json::to_string(intent) {
                        record_applied_durable(
                            app,
                            CONTROL_KIND_REWIND_INTENT,
                            &intent.intent_id,
                            &intent.issued_at,
                            Some(&stored_ns),
                            &json,
                        )
                        .await;
                    }
                    record_outbound_rewind_durable(app, intent, Some(&stored_ns)).await;
                    rewind_applied += 1;
                }
                Err(e) => {
                    const M_PG_RW_ACT: &str =
                        "federation(pg): SignedRewindIntent execution failed; leaving unclaimed";
                    tracing::warn!(intent_id = %intent.intent_id, root_id = %intent.root_id, error = %e, "{M_PG_RW_ACT}");
                    rewind_noop += 1;
                }
            }
        }

        if super::super::federation_receive::body_has_only_fleet_control(body) {
            return Some(
                super::super::federation_receive::fleet_control_only_response(
                    rewind_applied,
                    rewind_rejected,
                    rewind_noop,
                    stops_applied,
                    stops_rejected,
                    stops_noop,
                ),
            );
        }
    }
    None
}
