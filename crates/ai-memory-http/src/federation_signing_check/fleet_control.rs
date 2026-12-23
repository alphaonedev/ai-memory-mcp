// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Signed fleet control-plane lanes (`fleet_record_stops` and `rewind_intents`)
//! processed before the record-stop gate on postgres `/sync/push` (#10646).

use axum::response::Response;

use super::super::AppState;
use super::super::federation_receive::SyncPushBody;

/// Process any signed fleet control-plane entries carried in `body`.
/// Returns `Some(response)` when `body` contains only fleet control lanes.
#[allow(clippy::too_many_lines)]
pub(super) async fn process_fleet_control(app: &AppState, body: &SyncPushBody) -> Option<Response> {
    if !body.fleet_record_stops.is_empty() || !body.rewind_intents.is_empty() {
        let dedup_scope = format!("pg:{:p}", std::sync::Arc::as_ptr(&app.store));
        let mut stops_applied = 0usize;
        let mut stops_rejected = 0usize;
        let mut stops_noop = 0usize;
        for stop in &body.fleet_record_stops {
            if let Err(e) = crate::federation::rewind_intent::verify_fleet_record_stop(stop) {
                tracing::warn!(
                    stop_id = %stop.stop_id,
                    origin = %stop.origin_node_id,
                    "federation(pg): rejected SignedFleetRecordStop: {e}"
                );
                stops_rejected += 1;
                continue;
            }
            if body.dry_run {
                stops_noop += 1;
                continue;
            }
            if !crate::federation::rewind_intent::claim_fleet_stop_id(&dedup_scope, &stop.stop_id) {
                stops_noop += 1;
                continue;
            }
            let engage = matches!(
                stop.action,
                crate::federation::rewind_intent::FleetRecordStopAction::Engage
            );
            let scope = if engage && stop.freeze_reads {
                crate::storage::record_stop::SCOPE_RECORD_AND_READ_PLANE
            } else {
                crate::storage::record_stop::SCOPE_RECORD_PLANE
            };
            let issued_by = format!("fleet:{}", stop.origin_node_id);
            // `verify_fleet_record_stop` passed fail-closed above.
            let verified_fleet_admin = true;
            let admin_ctx = crate::store::CallerContext::for_admin_checked(
                issued_by.clone(),
                verified_fleet_admin,
            );
            match app
                .store
                .record_stop(&admin_ctx, engage, &issued_by, scope)
                .await
            {
                Ok(_) => {
                    crate::federation::rewind_intent::record_outbound_fleet_record_stop(
                        stop.clone(),
                    );
                    stops_applied += 1;
                }
                Err(e) => {
                    tracing::warn!(
                        stop_id = %stop.stop_id,
                        "federation(pg): failed to actuate SignedFleetRecordStop: {e}"
                    );
                    stops_rejected += 1;
                }
            }
        }

        let mut rewind_applied = 0usize;
        let mut rewind_rejected = 0usize;
        let mut rewind_noop = 0usize;
        for intent in &body.rewind_intents {
            if let Err(e) = crate::federation::rewind_intent::verify_rewind_intent(intent) {
                tracing::warn!(
                    intent_id = %intent.intent_id,
                    origin = %intent.origin_node_id,
                    "federation(pg): rejected SignedRewindIntent: {e}"
                );
                rewind_rejected += 1;
                continue;
            }
            if body.dry_run {
                rewind_noop += 1;
                continue;
            }
            if !crate::federation::rewind_intent::claim_rewind_intent_id(
                &dedup_scope,
                &intent.intent_id,
            ) {
                rewind_noop += 1;
                continue;
            }
            let depth = intent.max_depth.clamp(1, crate::storage::LINEAGE_MAX_DEPTH);
            let issued_by = format!("fleet:{}", intent.origin_node_id);
            // `verify_rewind_intent` passed fail-closed above.
            let verified_fleet_admin = true;
            let admin_ctx =
                crate::store::CallerContext::for_admin_checked(issued_by, verified_fleet_admin);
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
                    crate::federation::rewind_intent::record_outbound_rewind_intent(intent.clone());
                    rewind_applied += 1;
                }
                Err(e) => {
                    tracing::warn!(
                        intent_id = %intent.intent_id,
                        root_id = %intent.root_id,
                        "federation(pg): SignedRewindIntent execution skipped/failed: {e}"
                    );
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
