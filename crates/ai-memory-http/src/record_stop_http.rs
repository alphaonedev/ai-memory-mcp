// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 (`G-02` Wave 2A) — admin-gated HTTP `record-stop` control surface
//! (`POST` / `GET /api/v1/admin/record-stop`) and shared HTTP read-freeze gate.
//!
//! - `GET /api/v1/admin/record-stop`: returns `{stopped, freeze_reads, issued_by, scope}`.
//! - `POST /api/v1/admin/record-stop`: engages or lifts `record-stop` locally on
//!   both SQLite and Postgres with optional `freeze_reads: bool` (default `false`
//!   for #1955 backward compatibility), and when `fleet: true` signs a
//!   [`crate::federation::rewind_intent::SignedFleetRecordStop`], records it in
//!   the `/sync/since` catch-up ring, and fans it out to all enrolled peers via
//!   [`crate::handlers::fed_fanout::fanout_into`].
//! - [`refuse_if_reads_frozen`]: called by caller read handlers (`get_memory`,
//!   `list_memories`, `search_memories`, `recall_memories_get`,
//!   `recall_memories_post`) so `freeze_reads = true` fails closed with `503`
//!   `RECORD_STOPPED` while admin inspection & lift routes remain accessible.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use crate::federation::rewind_intent::{
    FleetRecordStopAction, SignedFleetRecordStop, record_outbound_fleet_record_stop_sqlite,
};
use crate::handlers::identity_binding::IdentityHeaders;
use crate::storage::record_stop::{SCOPE_RECORD_AND_READ_PLANE, SCOPE_RECORD_PLANE};

use super::AppState;
#[cfg(feature = "sal")]
use super::StorageBackend;

const ENDPOINT: &str = "admin_record_stop";

/// Request body for `POST /api/v1/admin/record-stop`.
#[derive(Debug, Deserialize)]
pub struct RecordStopBody {
    /// Explicit action: `"engage"` / `"stop"` or `"lift"` / `"resume"`.
    /// Falls back to `engage` boolean (default `true`).
    #[serde(default)]
    pub action: Option<String>,
    /// Shorthand boolean when `action` is omitted (default `true` = engage).
    #[serde(default)]
    pub engage: Option<bool>,
    /// Also freeze caller reads (`get`/`list`/`search`/`recall`). Default `false`.
    #[serde(default)]
    pub freeze_reads: bool,
    /// When `true`, sign and broadcast a `SignedFleetRecordStop` to all peers.
    #[serde(default)]
    pub fleet: bool,
    /// Optional operator reason included in the signed fleet envelope.
    #[serde(default)]
    pub reason: Option<String>,
}

fn resolve_engage(body: &RecordStopBody) -> Result<bool, Response> {
    if let Some(ref action) = body.action {
        match action.trim().to_ascii_lowercase().as_str() {
            "engage" | "stop" => Ok(true),
            "lift" | "resume" => Ok(false),
            other => Err((
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": format!("invalid action '{other}'; expected engage|stop|lift|resume")
                })),
            )
                .into_response()),
        }
    } else {
        Ok(body.engage.unwrap_or(true))
    }
}

/// Seed `app`'s cached lock-free `Arc<RecordStopFlag>` once from the active
/// backend (`#10830` `SEC-P1-5` + `PERF-P1-1`). Called at router construction
/// and bootstrap so HTTP reads never acquire the global SQLite writer mutex.
pub fn init_app_record_stop_flag(app: &AppState) {
    if app.record_stop_flag().is_some() {
        return;
    }
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres)
        && let Some(flag) = app.store.record_stop_flag()
    {
        app.set_record_stop_flag(std::sync::Arc::new(flag));
        return;
    }
    if let Ok(lock) = app.db.try_lock() {
        let key = crate::signed_events::record_stop_gate::conn_key(&lock.0);
        if !crate::signed_events::record_stop_gate::is_key_seeded(&key)
            && let Err(e) = crate::signed_events::record_stop_gate::seed_from_conn(&lock.0)
        {
            const M_SEED_FAIL: &str =
                "record_stop_http: initial read-freeze seed failed; will retry fail-closed on read";
            tracing::warn!(error = %e, "{M_SEED_FAIL}");
            return;
        }
        let flag = crate::signed_events::record_stop_gate::flag_for_key(&key);
        app.set_record_stop_flag(std::sync::Arc::new(flag));
    }
}

/// Returns `true` when `method` + `path` MUST stay reachable even while
/// `record-stop` has `freeze_reads == true` (`#10830` `SEC-P1-5`):
/// - liveness/readiness/monitoring/metrics probes,
/// - operator admin inspection & lift control routes (`/api/v1/admin/*`),
/// - `POST /api/v1/sync/push` so a signed `SignedFleetRecordStop { action: Lift }`
///   can reach and unfreeze a stopped peer (data pushes remain blocked by the
///   write-plane `record-stop` gate inside `sync_push`).
#[must_use]
pub fn is_read_freeze_exempt_route(method: &axum::http::Method, path: &str) -> bool {
    path == super::routes::HEALTH
        || path == super::routes::METRICS
        || path == super::routes::METRICS_BARE
        || super::monitoring::is_health_path(path)
        || path == super::routes::ADMIN_RECORD_STOP
        || path == super::routes::ADMIN_QUARANTINE
        || path.starts_with("/api/v1/admin/")
        || (*method == axum::http::Method::POST && path == super::routes::SYNC_PUSH)
}

/// Central Axum middleware enforcing `freeze_reads` across ALL non-exempt HTTP
/// routes (`#10830` `SEC-P1-5` + `PERF-P1-1`), using the lock-free
/// `Arc<RecordStopFlag>` on [`AppState`].
pub async fn record_stop_read_freeze_layer(
    State(app): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if !is_read_freeze_exempt_route(req.method(), req.uri().path())
        && let Some(resp) = refuse_if_reads_frozen(&app).await
    {
        return resp;
    }
    next.run(req).await
}

/// Shared HTTP read-freeze gate (`#10646` `G-02` / `#10830` `SEC-P1-5` +
/// `PERF-P1-1`). Returns `Some(503)` ONLY when `record-stop` is engaged with
/// `freeze_reads == true`; returns `None` when running or when stopped with
/// default `freeze_reads == false`.
///
/// Uses the lock-free `Arc<RecordStopFlag>` cached on [`AppState`] so SQLite
/// HTTP reads never acquire the global `app.db` writer mutex on the hot path.
pub async fn refuse_if_reads_frozen(app: &AppState) -> Option<Response> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_agent(crate::identity::sentinels::AI_OPERATOR);
        return match app.store.read_freeze_status(&ctx).await {
            Ok(st) if st.stopped && st.freeze_reads => {
                let err = crate::storage::StorageError::RecordStopped {
                    issued_by: st.issued_by,
                    scope: st.scope,
                };
                Some(crate::handlers::errors::record_stopped_response(&err))
            }
            Ok(_) | Err(crate::store::StoreError::UnsupportedCapability { .. }) => None,
            Err(e) => {
                tracing::warn!("record_stop read-freeze status check failed on postgres: {e}");
                let err = crate::storage::StorageError::RecordStopIndeterminate {
                    reason: e.to_string(),
                };
                Some(crate::handlers::errors::record_stopped_response(&err))
            }
        };
    }

    if let Some(flag) = app.record_stop_flag() {
        return flag.read_freeze_refusal().map(|(issued_by, scope)| {
            let err = crate::storage::StorageError::RecordStopped { issued_by, scope };
            crate::handlers::errors::record_stopped_response(&err)
        });
    }

    // Cold path (only if `init_app_record_stop_flag` has not yet populated the
    // OnceLock, e.g. a direct handler unit test): seed once and cache the flag.
    let lock = app.db.lock().await;
    let res = crate::storage::record_stop::gate_read_conn(&lock.0);
    let key = crate::signed_events::record_stop_gate::conn_key(&lock.0);
    if crate::signed_events::record_stop_gate::is_key_seeded(&key) {
        let flag = crate::signed_events::record_stop_gate::flag_for_key(&key);
        app.set_record_stop_flag(std::sync::Arc::new(flag));
    }
    match res {
        Ok(()) => None,
        Err(e) => Some(crate::handlers::errors::record_stopped_response(&e)),
    }
}

/// `GET /api/v1/admin/record-stop` — inspect current record-stop + read-freeze status.
pub async fn handle_record_stop_status_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
) -> Response {
    let (caller, is_admin) =
        match crate::handlers::admin_role::require_admin(&app, &headers, ENDPOINT) {
            Ok(c) => (c, true),
            Err(resp) => return resp,
        };
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_admin_checked(caller, is_admin);
        return match app.store.record_stop_status(&ctx).await {
            Ok(st) => Json(json!({
                "stopped": st.stopped,
                (crate::storage::record_stop::FREEZE_READS_FIELD): st.freeze_reads,
                "issued_by": st.issued_by,
                "scope": st.scope,
            }))
            .into_response(),
            Err(e) => super::store_err_to_response(e),
        };
    }
    #[cfg(not(feature = "sal"))]
    let _ = (caller, is_admin);

    let lock = app.db.lock().await;
    match crate::storage::record_stop::status_sqlite(&lock.0) {
        Ok(st) => Json(json!({
            "stopped": st.stopped,
            "freeze_reads": st.freeze_reads,
            "issued_by": st.issued_by,
            "scope": st.scope,
        }))
        .into_response(),
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

/// `POST /api/v1/admin/record-stop` — engage or lift record-stop (with optional
/// `freeze_reads` and `fleet` broadcast).
pub async fn handle_record_stop_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<RecordStopBody>,
) -> Response {
    let (caller, is_admin) =
        match crate::handlers::admin_role::require_admin(&app, &headers, ENDPOINT) {
            Ok(c) => (c, true),
            Err(resp) => return resp,
        };
    let engage = match resolve_engage(&body) {
        Ok(e) => e,
        Err(resp) => return resp,
    };
    let freeze_reads = engage && body.freeze_reads;
    let scope = if freeze_reads {
        SCOPE_RECORD_AND_READ_PLANE
    } else {
        SCOPE_RECORD_PLANE
    };

    // `#10830` (`SEC-P0-1`) — validate fleet signing key availability BEFORE
    // mutating local record-stop state so a missing key returns 500 with zero
    // local side effects.
    let fleet_signing = if body.fleet {
        let origin_node_id = app.federation.as_ref().as_ref().map_or_else(
            || crate::federation::identity::resolver::resolve_federation_identity(None),
            |f| f.sender_agent_id.clone(),
        );
        let signing_key = app
            .federation
            .as_ref()
            .as_ref()
            .and_then(|f| f.signing_key.clone())
            .or_else(|| {
                crate::federation::rewind_intent::load_local_signing_key(&origin_node_id)
                    .map(std::sync::Arc::new)
            });
        let Some(sk) = signing_key else {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "fleet record-stop requires a signing key"})),
            )
                .into_response();
        };
        Some((origin_node_id, sk))
    } else {
        None
    };

    crate::governance::audit::record_decision(
        &caller,
        "allow",
        ENDPOINT,
        "",
        crate::governance::audit::ForensicPayload::new()
            .ident("action", if engage { "engage" } else { "lift" })
            .ident("scope", scope),
    );

    let changed = {
        #[cfg(feature = "sal")]
        if matches!(app.storage_backend, StorageBackend::Postgres) {
            let ctx = crate::store::CallerContext::for_admin_checked(caller.clone(), is_admin);
            match app.store.record_stop(&ctx, engage, &caller, scope).await {
                Ok(c) => c,
                Err(e) => return super::store_err_to_response(e),
            }
        } else {
            let lock = app.db.lock().await;
            match crate::storage::record_stop::actuate_sqlite(&lock.0, engage, &caller, scope) {
                Ok(c) => c,
                Err(e) => return crate::handlers::errors::handler_error_500(&e),
            }
        }
        #[cfg(not(feature = "sal"))]
        {
            let _ = is_admin;
            let lock = app.db.lock().await;
            match crate::storage::record_stop::actuate_sqlite(&lock.0, engage, &caller, scope) {
                Ok(c) => c,
                Err(e) => return crate::handlers::errors::handler_error_500(&e),
            }
        }
    };

    let mut receipt = json!({
        "action": if engage { "engage" } else { "lift" },
        "stopped": engage,
        (crate::storage::record_stop::FREEZE_READS_FIELD): freeze_reads,
        "changed": changed,
        "issued_by": caller,
        "scope": scope,
        "fleet": body.fleet,
    });

    if let Some((origin_node_id, sk)) = fleet_signing {
        let stop_action = if engage {
            FleetRecordStopAction::Engage
        } else {
            FleetRecordStopAction::Lift
        };
        let signed = SignedFleetRecordStop::sign(
            &sk,
            origin_node_id.clone(),
            stop_action,
            freeze_reads,
            body.reason
                .clone()
                .unwrap_or_else(|| "http admin record-stop".to_string()),
            origin_node_id,
        );
        record_outbound_fleet_stop_durable(&app, &signed).await;
        if let Some(obj) = receipt.as_object_mut() {
            obj.insert("stop_id".to_string(), json!(signed.stop_id));
        }
        if let Err(resp) = super::fed_fanout::fanout_into(
            &app,
            super::fed_fanout::FanoutEffect::FleetRecordStop(&signed),
            &mut receipt,
        )
        .await
        {
            return resp;
        }
    }

    Json(receipt).into_response()
}

async fn record_outbound_fleet_stop_durable(app: &AppState, stop: &SignedFleetRecordStop) {
    #[cfg(feature = "sal-postgres")]
    if matches!(app.storage_backend, StorageBackend::Postgres)
        && let Some(pg) = app
            .store
            .as_any()
            .downcast_ref::<crate::store::postgres::PostgresStore>()
    {
        if let Err(e) =
            crate::federation::rewind_intent::record_outbound_fleet_record_stop_pg(pg.pool(), stop)
                .await
        {
            const M_PG_REC: &str = "record-stop: failed to record outbound stop in pg ledger";
            tracing::warn!(stop_id = %stop.stop_id, error = %e, "{M_PG_REC}");
        }
        return;
    }
    let lock = app.db.lock().await;
    if let Err(e) = record_outbound_fleet_record_stop_sqlite(&lock.0, stop) {
        const M_SQ_REC: &str = "record-stop: failed to record outbound stop in sqlite ledger";
        tracing::warn!(stop_id = %stop.stop_id, error = %e, "{M_SQ_REC}");
    }
}
