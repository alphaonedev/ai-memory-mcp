// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Fleet control-plane subcollection handling (`fleet_record_stops` and
//! `rewind_intents`) on the SAL / PostgreSQL `/api/v1/sync/push` path
//! (`#10646` `G-02` Wave 2A / `#10830` `SEC-P0-1`).

use axum::response::Response;

use crate::federation::peer_attestation::PeerAttestationConfig;
use crate::federation::rewind_intent::{
    CONTROL_KIND_FLEET_RECORD_STOP, CONTROL_KIND_REWIND_INTENT, FleetRecordStopAction,
    SignedFleetRecordStop, SignedRewindIntent, is_control_applied_sqlite,
    record_applied_control_sqlite, record_outbound_fleet_record_stop_sqlite,
    record_outbound_rewind_intent_sqlite, verify_fleet_record_stop_from_peer,
    verify_rewind_intent_from_peer,
};
use crate::handlers::AppState;
use crate::handlers::federation_receive::SyncPushBody;
use crate::store::CallerContext;

async fn is_applied_durable(app: &AppState, kind: &str, id: &str) -> anyhow::Result<bool> {
    #[cfg(feature = "sal-postgres")]
    if let Some(pg) = app
        .store
        .as_any()
        .downcast_ref::<crate::store::postgres::PostgresStore>()
    {
        return crate::federation::rewind_intent::is_control_applied_pg(pg.pool(), kind, id).await;
    }
    let lock = app.db.lock().await;
    is_control_applied_sqlite(&lock.0, kind, id)
}

async fn record_applied_durable(
    app: &AppState,
    kind: &str,
    id: &str,
    issued_at: &str,
    root_ns: Option<&str>,
    envelope_json: &str,
) -> anyhow::Result<bool> {
    #[cfg(feature = "sal-postgres")]
    if let Some(pg) = app
        .store
        .as_any()
        .downcast_ref::<crate::store::postgres::PostgresStore>()
    {
        return crate::federation::rewind_intent::record_applied_control_pg(
            pg.pool(),
            kind,
            id,
            issued_at,
            root_ns,
            envelope_json,
        )
        .await;
    }
    let lock = app.db.lock().await;
    record_applied_control_sqlite(&lock.0, kind, id, issued_at, root_ns, envelope_json)
}

async fn record_outbound_stop_durable(
    app: &AppState,
    stop: &SignedFleetRecordStop,
) -> anyhow::Result<()> {
    #[cfg(feature = "sal-postgres")]
    if let Some(pg) = app
        .store
        .as_any()
        .downcast_ref::<crate::store::postgres::PostgresStore>()
    {
        return crate::federation::rewind_intent::record_outbound_fleet_record_stop_pg(
            pg.pool(),
            stop,
        )
        .await;
    }
    let lock = app.db.lock().await;
    record_outbound_fleet_record_stop_sqlite(&lock.0, stop)
}

async fn record_outbound_rewind_durable(
    app: &AppState,
    intent: &SignedRewindIntent,
    root_ns: Option<&str>,
) -> anyhow::Result<()> {
    #[cfg(feature = "sal-postgres")]
    if let Some(pg) = app
        .store
        .as_any()
        .downcast_ref::<crate::store::postgres::PostgresStore>()
    {
        return crate::federation::rewind_intent::record_outbound_rewind_intent_pg(
            pg.pool(),
            intent,
            root_ns,
        )
        .await;
    }
    let lock = app.db.lock().await;
    record_outbound_rewind_intent_sqlite(&lock.0, intent, root_ns)
}

#[derive(Default)]
struct StopCounts {
    applied: usize,
    noop: usize,
    failed: usize,
}

async fn actuate_verified_stop(
    app: &AppState,
    stop: &SignedFleetRecordStop,
    dry_run: bool,
    counts: &mut StopCounts,
) {
    if dry_run {
        counts.noop += 1;
        return;
    }
    #[cfg(feature = "sal-postgres")]
    let pg_lock = if let Some(pg) = app
        .store
        .as_any()
        .downcast_ref::<crate::store::postgres::PostgresStore>()
    {
        match crate::federation::rewind_intent::acquire_pg_control_lock(
            pg.pool(),
            CONTROL_KIND_FLEET_RECORD_STOP,
            &stop.stop_id,
        )
        .await
        {
            Ok(c) => Some(c),
            Err(e) => {
                tracing::warn!(stop_id = %stop.stop_id, error = %e, "federation(pg): failed to acquire pg advisory lock for stop");
                counts.failed += 1;
                return;
            }
        }
    } else {
        None
    };

    match is_applied_durable(app, CONTROL_KIND_FLEET_RECORD_STOP, &stop.stop_id).await {
        Ok(true) => {
            counts.noop += 1;
            #[cfg(feature = "sal-postgres")]
            if let Some(conn) = pg_lock {
                crate::federation::rewind_intent::release_pg_control_lock(
                    conn,
                    CONTROL_KIND_FLEET_RECORD_STOP,
                    &stop.stop_id,
                )
                .await;
            }
            return;
        }
        Ok(false) => {}
        Err(e) => {
            const M_PG_STOP_LED: &str =
                "federation(pg): fleet_control_ledger check failed for stop";
            tracing::warn!(stop_id = %stop.stop_id, error = %e, "{M_PG_STOP_LED}");
            counts.failed += 1;
            #[cfg(feature = "sal-postgres")]
            if let Some(conn) = pg_lock {
                crate::federation::rewind_intent::release_pg_control_lock(
                    conn,
                    CONTROL_KIND_FLEET_RECORD_STOP,
                    &stop.stop_id,
                )
                .await;
            }
            return;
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
    let admin_ctx = CallerContext::for_admin_checked(issued_by.clone(), verified_fleet_admin);
    match app
        .store
        .record_stop(&admin_ctx, engage, &issued_by, scope)
        .await
    {
        Ok(_) => {
            let claim_res = match serde_json::to_string(stop) {
                Ok(json) => {
                    record_applied_durable(
                        app,
                        CONTROL_KIND_FLEET_RECORD_STOP,
                        &stop.stop_id,
                        &stop.issued_at,
                        None,
                        &json,
                    )
                    .await
                }
                Err(e) => Err(anyhow::Error::from(e)),
            };
            match claim_res {
                Ok(_) => {
                    if let Err(e) = record_outbound_stop_durable(app, stop).await {
                        tracing::warn!(stop_id = %stop.stop_id, error = %e, "federation(pg): failed to record outbound stop");
                    }
                    counts.applied += 1;
                }
                Err(e) => {
                    tracing::warn!(stop_id = %stop.stop_id, error = %e, "federation(pg): failed to persist applied stop claim");
                    counts.failed += 1;
                }
            }
        }
        Err(e) => {
            const M_PG_STOP_ACT: &str =
                "federation(pg): failed to actuate SignedFleetRecordStop; leaving unclaimed";
            tracing::warn!(stop_id = %stop.stop_id, error = %e, "{M_PG_STOP_ACT}");
            counts.failed += 1;
        }
    }

    #[cfg(feature = "sal-postgres")]
    if let Some(conn) = pg_lock {
        crate::federation::rewind_intent::release_pg_control_lock(
            conn,
            CONTROL_KIND_FLEET_RECORD_STOP,
            &stop.stop_id,
        )
        .await;
    }
}

/// Process any signed fleet control-plane entries carried in `body`.
/// Verifies all signatures up-front before touching storage, then actuates in
/// strict `Lift` -> `rewind_intents` -> `Engage` order with Postgres advisory
/// lock serialization. Returns `Some(response)` when `body` contains only fleet
/// control lanes.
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
    if body.fleet_record_stops.is_empty() && body.rewind_intents.is_empty() {
        return None;
    }

    let mut verified_stops = Vec::with_capacity(body.fleet_record_stops.len());
    let mut stops_rejected = 0usize;
    for stop in &body.fleet_record_stops {
        if let Err(e) = verify_fleet_record_stop_from_peer(stop, peer_header) {
            const M_PG_STOP_REJ: &str = "federation(pg): rejected SignedFleetRecordStop";
            tracing::warn!(stop_id = %stop.stop_id, origin = %stop.origin_node_id, error = %e, "{M_PG_STOP_REJ}");
            stops_rejected += 1;
        } else {
            verified_stops.push(stop);
        }
    }

    let mut verified_intents = Vec::with_capacity(body.rewind_intents.len());
    let mut rewind_rejected = 0usize;
    for intent in &body.rewind_intents {
        if let Err(e) = verify_rewind_intent_from_peer(intent, peer_header) {
            const M_PG_RW_REJ: &str = "federation(pg): rejected SignedRewindIntent";
            tracing::warn!(intent_id = %intent.intent_id, origin = %intent.origin_node_id, error = %e, "{M_PG_RW_REJ}");
            rewind_rejected += 1;
        } else {
            verified_intents.push(intent);
        }
    }

    let mut stop_counts = StopCounts::default();
    for stop in verified_stops
        .iter()
        .copied()
        .filter(|s| matches!(s.action, FleetRecordStopAction::Lift))
    {
        actuate_verified_stop(app, stop, body.dry_run, &mut stop_counts).await;
    }

    let mut rewind_applied = 0usize;
    let mut rewind_noop = 0usize;
    let mut rewind_failed = 0usize;
    for intent in &verified_intents {
        if body.dry_run {
            rewind_noop += 1;
            continue;
        }
        #[cfg(feature = "sal-postgres")]
        let pg_lock = if let Some(pg) = app
            .store
            .as_any()
            .downcast_ref::<crate::store::postgres::PostgresStore>()
        {
            match crate::federation::rewind_intent::acquire_pg_control_lock(
                pg.pool(),
                CONTROL_KIND_REWIND_INTENT,
                &intent.intent_id,
            )
            .await
            {
                Ok(c) => Some(c),
                Err(e) => {
                    tracing::warn!(intent_id = %intent.intent_id, error = %e, "federation(pg): failed to acquire pg advisory lock for intent");
                    rewind_failed += 1;
                    continue;
                }
            }
        } else {
            None
        };

        match is_applied_durable(app, CONTROL_KIND_REWIND_INTENT, &intent.intent_id).await {
            Ok(true) => {
                rewind_noop += 1;
                #[cfg(feature = "sal-postgres")]
                if let Some(conn) = pg_lock {
                    crate::federation::rewind_intent::release_pg_control_lock(
                        conn,
                        CONTROL_KIND_REWIND_INTENT,
                        &intent.intent_id,
                    )
                    .await;
                }
                continue;
            }
            Ok(false) => {}
            Err(e) => {
                const M_PG_RW_LED: &str =
                    "federation(pg): fleet_control_ledger check failed for intent";
                tracing::warn!(intent_id = %intent.intent_id, error = %e, "{M_PG_RW_LED}");
                rewind_failed += 1;
                #[cfg(feature = "sal-postgres")]
                if let Some(conn) = pg_lock {
                    crate::federation::rewind_intent::release_pg_control_lock(
                        conn,
                        CONTROL_KIND_REWIND_INTENT,
                        &intent.intent_id,
                    )
                    .await;
                }
                continue;
            }
        }

        let stored_ns = match app.store.namespace_by_id(probe_ctx, &intent.root_id).await {
            Ok(Some(ns)) => ns,
            Ok(None) => {
                // Root has not replicated yet: leave UNCLAIMED so a retry succeeds once it lands.
                rewind_noop += 1;
                #[cfg(feature = "sal-postgres")]
                if let Some(conn) = pg_lock {
                    crate::federation::rewind_intent::release_pg_control_lock(
                        conn,
                        CONTROL_KIND_REWIND_INTENT,
                        &intent.intent_id,
                    )
                    .await;
                }
                continue;
            }
            Err(e) => {
                const M_PG_RW_NS: &str =
                    "federation(pg): namespace lookup failed for SignedRewindIntent root";
                tracing::warn!(intent_id = %intent.intent_id, root_id = %intent.root_id, error = %e, "{M_PG_RW_NS}");
                rewind_failed += 1;
                #[cfg(feature = "sal-postgres")]
                if let Some(conn) = pg_lock {
                    crate::federation::rewind_intent::release_pg_control_lock(
                        conn,
                        CONTROL_KIND_REWIND_INTENT,
                        &intent.intent_id,
                    )
                    .await;
                }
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
            #[cfg(feature = "sal-postgres")]
            if let Some(conn) = pg_lock {
                crate::federation::rewind_intent::release_pg_control_lock(
                    conn,
                    CONTROL_KIND_REWIND_INTENT,
                    &intent.intent_id,
                )
                .await;
            }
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
                let claim_res = match serde_json::to_string(intent) {
                    Ok(json) => {
                        record_applied_durable(
                            app,
                            CONTROL_KIND_REWIND_INTENT,
                            &intent.intent_id,
                            &intent.issued_at,
                            Some(&stored_ns),
                            &json,
                        )
                        .await
                    }
                    Err(e) => Err(anyhow::Error::from(e)),
                };
                match claim_res {
                    Ok(_) => {
                        if let Err(e) =
                            record_outbound_rewind_durable(app, intent, Some(&stored_ns)).await
                        {
                            tracing::warn!(intent_id = %intent.intent_id, error = %e, "federation(pg): failed to record outbound intent");
                        }
                        rewind_applied += 1;
                    }
                    Err(e) => {
                        tracing::warn!(intent_id = %intent.intent_id, error = %e, "federation(pg): failed to persist applied intent claim");
                        rewind_failed += 1;
                    }
                }
            }
            Err(e) => {
                const M_PG_RW_ACT: &str =
                    "federation(pg): SignedRewindIntent execution failed; leaving unclaimed";
                tracing::warn!(intent_id = %intent.intent_id, root_id = %intent.root_id, error = %e, "{M_PG_RW_ACT}");
                rewind_failed += 1;
            }
        }
        #[cfg(feature = "sal-postgres")]
        if let Some(conn) = pg_lock {
            crate::federation::rewind_intent::release_pg_control_lock(
                conn,
                CONTROL_KIND_REWIND_INTENT,
                &intent.intent_id,
            )
            .await;
        }
    }

    for stop in verified_stops
        .iter()
        .copied()
        .filter(|s| matches!(s.action, FleetRecordStopAction::Engage))
    {
        actuate_verified_stop(app, stop, body.dry_run, &mut stop_counts).await;
    }

    if super::super::federation_receive::body_has_only_fleet_control(body) {
        return Some(
            super::super::federation_receive::fleet_control_only_response(
                rewind_applied,
                rewind_rejected,
                rewind_noop,
                rewind_failed,
                stop_counts.applied,
                stops_rejected,
                stop_counts.noop,
                stop_counts.failed,
            ),
        );
    }
    None
}
