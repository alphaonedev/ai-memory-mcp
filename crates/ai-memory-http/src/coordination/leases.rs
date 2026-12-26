// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10830` (`ARCH-03`) — HTTP routes exposing the already-implemented
//! `action_frontier` and `lease_*` (`lease_acquire`, `lease_renew`,
//! `lease_release`, `lease_get`) primitives on both SQLite and PostgreSQL.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use crate::handlers::AppState;
use crate::handlers::identity_binding::IdentityHeaders;

const DEFAULT_FRONTIER_LIMIT: usize = 50;
const MAX_FRONTIER_LIMIT: usize = 500;
const DEFAULT_LEASE_TTL_SECS: i64 = 300;
const MAX_LEASE_TTL_SECS: i64 = 86_400;

/// Query parameters for `GET /api/v1/actions/frontier`.
#[derive(Debug, Deserialize)]
pub struct ActionFrontierQuery {
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Request body for `POST /api/v1/leases` and `POST /api/v1/leases/renew`.
#[derive(Debug, Deserialize)]
pub struct LeaseWriteRequest {
    pub action_id: String,
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
    #[serde(default)]
    pub holder: Option<String>,
}

/// Request body for `POST /api/v1/leases/release`.
#[derive(Debug, Deserialize)]
pub struct LeaseReleaseRequest {
    pub action_id: String,
    #[serde(default)]
    pub holder: Option<String>,
}

fn check_unsigned_surface_write() -> Option<Response> {
    if crate::identity::attest::global_strict_attestation_enabled() {
        return Some(
            (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "code": crate::errors::error_codes::ATTESTATION_FAILED,
                    "error": crate::identity::attest::ATTESTATION_REFUSED_UNSIGNED_SURFACE,
                })),
            )
                .into_response(),
        );
    }
    None
}

fn check_holder_binding(caller: &str, body_holder: Option<&str>) -> Result<(), Response> {
    if let Some(h) = body_holder.filter(|s| !s.is_empty()) {
        if let Err(e) = crate::validate::validate_agent_id(h) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({"error": crate::errors::msg::invalid("holder", e)})),
            )
                .into_response());
        }
        if h != caller {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({"error": crate::errors::msg::AGENT_ID_BODY_MISMATCH})),
            )
                .into_response());
        }
    }
    Ok(())
}

/// `GET /api/v1/actions/frontier` — list unblocked pending coordination actions
/// ordered by priority DESC, created_at ASC on both SQLite and PostgreSQL.
pub async fn action_frontier(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Query(query): Query<ActionFrontierQuery>,
) -> impl IntoResponse {
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "action_frontier",
    ) {
        return resp;
    }
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(c) => c,
        Err(refusal) => return refusal,
    };
    #[cfg(not(feature = "sal"))]
    let _ = &caller;
    let namespace = query
        .namespace
        .as_deref()
        .unwrap_or(crate::DEFAULT_NAMESPACE)
        .to_string();
    if let Err(e) = crate::validate::validate_namespace(&namespace) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    let limit = query
        .limit
        .unwrap_or(DEFAULT_FRONTIER_LIMIT)
        .clamp(1, MAX_FRONTIER_LIMIT);

    #[cfg(feature = "sal")]
    if matches!(
        app.storage_backend,
        crate::handlers::StorageBackend::Postgres
    ) {
        let ctx = crate::store::CallerContext::for_agent(caller);
        return match app.store.action_frontier(&ctx, &namespace, limit).await {
            Ok(actions) => (
                StatusCode::OK,
                Json(json!({
                    "namespace": namespace,
                    "count": actions.len(),
                    "actions": actions,
                })),
            )
                .into_response(),
            Err(e) => crate::handlers::store_err_to_response(e),
        };
    }

    let lock = app.db.lock().await;
    let res = crate::actions::frontier(&lock.0, &namespace, limit);
    drop(lock);
    match res {
        Ok(actions) => (
            StatusCode::OK,
            Json(json!({
                "namespace": namespace,
                "count": actions.len(),
                "actions": actions,
            })),
        )
            .into_response(),
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

/// `POST /api/v1/leases` — acquire an exclusive lease on a coordination action.
pub async fn lease_acquire(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<LeaseWriteRequest>,
) -> impl IntoResponse {
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "lease_acquire",
    ) {
        return resp;
    }
    if let Some(resp) = check_unsigned_surface_write() {
        return resp;
    }
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(c) => c,
        Err(refusal) => return refusal,
    };
    #[cfg(not(feature = "sal"))]
    let _ = &caller;
    if let Err(resp) = check_holder_binding(&caller, body.holder.as_deref()) {
        return resp;
    }
    if let Err(e) = crate::validate::validate_id(&body.action_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    let ttl = body
        .ttl_seconds
        .unwrap_or(DEFAULT_LEASE_TTL_SECS)
        .clamp(1, MAX_LEASE_TTL_SECS);
    let now = chrono::Utc::now().timestamp();
    let expires_at = now.saturating_add(ttl);

    #[cfg(feature = "sal")]
    if matches!(
        app.storage_backend,
        crate::handlers::StorageBackend::Postgres
    ) {
        let ctx = crate::store::CallerContext::for_agent(caller.clone());
        return match app
            .store
            .lease_acquire(&ctx, &body.action_id, &caller, now, expires_at)
            .await
        {
            Ok(lease) => (StatusCode::OK, Json(json!({ "lease": lease }))).into_response(),
            Err(crate::store::StoreError::Conflict { id }) => (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "lease currently held by another caller",
                    "action_id": id,
                })),
            )
                .into_response(),
            Err(e) => crate::handlers::store_err_to_response(e),
        };
    }

    let lock = app.db.lock().await;
    if let Err(e) = crate::storage::record_stop::gate_storage_conn(&lock.0) {
        return crate::handlers::errors::record_stopped_response(&e);
    }
    let res = crate::actions::lease_acquire(&lock.0, &body.action_id, &caller, now, expires_at);
    drop(lock);
    match res {
        Ok(crate::actions::LeaseAcquire::Acquired(lease)) => {
            (StatusCode::OK, Json(json!({ "lease": lease }))).into_response()
        }
        Ok(crate::actions::LeaseAcquire::Conflict) => (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "lease currently held by another caller",
                "action_id": body.action_id,
            })),
        )
            .into_response(),
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

/// `POST /api/v1/leases/renew` — extend an active lease held by the caller.
pub async fn lease_renew(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<LeaseWriteRequest>,
) -> impl IntoResponse {
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "http_lease_renew",
    ) {
        return resp;
    }
    if let Some(resp) = check_unsigned_surface_write() {
        return resp;
    }
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(c) => c,
        Err(refusal) => return refusal,
    };
    #[cfg(not(feature = "sal"))]
    let _ = &caller;
    if let Err(resp) = check_holder_binding(&caller, body.holder.as_deref()) {
        return resp;
    }
    if let Err(e) = crate::validate::validate_id(&body.action_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    let ttl = body
        .ttl_seconds
        .unwrap_or(DEFAULT_LEASE_TTL_SECS)
        .clamp(1, MAX_LEASE_TTL_SECS);
    let now = chrono::Utc::now().timestamp();
    let expires_at = now.saturating_add(ttl);

    #[cfg(feature = "sal")]
    if matches!(
        app.storage_backend,
        crate::handlers::StorageBackend::Postgres
    ) {
        let ctx = crate::store::CallerContext::for_agent(caller.clone());
        return match app
            .store
            .lease_renew(&ctx, &body.action_id, &caller, now, expires_at)
            .await
        {
            Ok(lease) => (StatusCode::OK, Json(json!({ "lease": lease }))).into_response(),
            Err(e) => crate::handlers::store_err_to_response(e),
        };
    }

    let lock = app.db.lock().await;
    if let Err(e) = crate::storage::record_stop::gate_storage_conn(&lock.0) {
        return crate::handlers::errors::record_stopped_response(&e);
    }
    let res = crate::actions::lease_renew(&lock.0, &body.action_id, &caller, now, expires_at);
    drop(lock);
    match res {
        Ok(Some(lease)) => (StatusCode::OK, Json(json!({ "lease": lease }))).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "lease not found or not held by caller" })),
        )
            .into_response(),
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

/// `POST /api/v1/leases/release` — voluntarily release a lease held by the caller.
pub async fn lease_release(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<LeaseReleaseRequest>,
) -> impl IntoResponse {
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "http_lease_release",
    ) {
        return resp;
    }
    if let Some(resp) = check_unsigned_surface_write() {
        return resp;
    }
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(c) => c,
        Err(refusal) => return refusal,
    };
    #[cfg(not(feature = "sal"))]
    let _ = &caller;
    if let Err(resp) = check_holder_binding(&caller, body.holder.as_deref()) {
        return resp;
    }
    if let Err(e) = crate::validate::validate_id(&body.action_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }

    #[cfg(feature = "sal")]
    if matches!(
        app.storage_backend,
        crate::handlers::StorageBackend::Postgres
    ) {
        let ctx = crate::store::CallerContext::for_agent(caller.clone());
        return match app
            .store
            .lease_release(&ctx, &body.action_id, &caller)
            .await
        {
            Ok(released) => (
                StatusCode::OK,
                Json(json!({
                    "action_id": body.action_id,
                    "holder": caller,
                    "released": released,
                })),
            )
                .into_response(),
            Err(e) => crate::handlers::store_err_to_response(e),
        };
    }

    let lock = app.db.lock().await;
    if let Err(e) = crate::storage::record_stop::gate_storage_conn(&lock.0) {
        return crate::handlers::errors::record_stopped_response(&e);
    }
    let res = crate::actions::lease_release(&lock.0, &body.action_id, &caller);
    drop(lock);
    match res {
        Ok(released) => (
            StatusCode::OK,
            Json(json!({
                "action_id": body.action_id,
                "holder": caller,
                "released": released,
            })),
        )
            .into_response(),
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

/// `GET /api/v1/leases/{action_id}` — inspect the current lease on an action.
pub async fn lease_get(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(action_id): Path<String>,
) -> impl IntoResponse {
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "lease_get",
    ) {
        return resp;
    }
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(c) => c,
        Err(refusal) => return refusal,
    };
    #[cfg(not(feature = "sal"))]
    let _ = &caller;
    if let Err(e) = crate::validate::validate_id(&action_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }

    #[cfg(feature = "sal")]
    if matches!(
        app.storage_backend,
        crate::handlers::StorageBackend::Postgres
    ) {
        let ctx = crate::store::CallerContext::for_agent(caller);
        return match app.store.lease_get(&ctx, &action_id).await {
            Ok(lease) => (
                StatusCode::OK,
                Json(json!({
                    "action_id": action_id,
                    "lease": lease,
                })),
            )
                .into_response(),
            Err(e) => crate::handlers::store_err_to_response(e),
        };
    }

    let lock = app.db.lock().await;
    let res = crate::actions::lease_get(&lock.0, &action_id);
    drop(lock);
    match res {
        Ok(lease) => (
            StatusCode::OK,
            Json(json!({
                "action_id": action_id,
                "lease": lease,
            })),
        )
            .into_response(),
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}
