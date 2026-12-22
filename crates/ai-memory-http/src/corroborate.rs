// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10646` `G-03b` — `POST /api/v1/memories/{id}/corroborate` HTTP surface.
//!
//! Full SQLite & PostgreSQL 19.0 parity:
//! * Authenticated / attested caller identity required (refuses anonymous and
//!   unauthenticated bare `X-Agent-Id` claims with `403 attested_identity_required`).
//! * Record-stop gated (`503 RECORD_STOPPED`).
//! * Atomic metadata update + optional `related_to` evidence link + signed
//!   `memory.corroborated` audit event inside one transaction on both backends.
//! * `operator_endorsed` is derived solely from
//!   [`crate::handlers::admin_role::is_admin_caller_trusted`], never from the
//!   request body.

use crate::config::HttpIdentityMode;
use crate::corroboration::{
    CorroborateInput, CorroborationError, CorroborationOutcome, active_corroboration_config,
    corroborate_sqlite,
};
use crate::handlers::authority::ATTESTED_IDENTITY_REQUIRED;
use crate::handlers::identity_binding::{IdentityHeaders, resolve_auth_level};
use crate::models::field_names;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

#[cfg(feature = "sal")]
use super::StorageBackend;
use super::{AppState, JsonOrBadRequest};

/// Request body for `POST /api/v1/memories/{id}/corroborate`.
#[derive(Debug, Default, Deserialize)]
pub struct CorroborateHttpRequest {
    /// Optional model family label (e.g. `claude`, `gpt`, `gemini`, `grok`, `llama`).
    #[serde(default)]
    pub model_family: Option<String>,
    /// Optional verification evidence / rationale.
    #[serde(default)]
    pub evidence: Option<String>,
    /// Optional corroborating source memory id (validated & linked as `related_to`).
    #[serde(default)]
    pub source_memory_id: Option<String>,
}

/// `POST /api/v1/memories/{id}/corroborate`.
pub async fn corroborate_memory(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
    JsonOrBadRequest(body): JsonOrBadRequest<CorroborateHttpRequest>,
) -> Response {
    let response = corroborate_memory_write(&app, &headers, &id, &body).await;
    super::write_receipt_http::complete(
        &app,
        response,
        super::write_receipt_http::WriterConnection::Legacy,
    )
    .await
}

fn refused_unauthenticated(reason: &'static str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": ATTESTED_IDENTITY_REQUIRED,
            "reason": reason,
        })),
    )
        .into_response()
}

/// Resolve and authenticate the corroborating caller. Never blindly trusts an
/// unauthenticated `X-Agent-Id` header.
fn resolve_authenticated_corroborator(
    app: &AppState,
    headers: &IdentityHeaders,
) -> Result<String, Response> {
    let caller = crate::handlers::caller_identity::resolve_caller(headers, None)
        .map_err(IntoResponse::into_response)?;

    if crate::identity::is_anonymous_request_id(&caller) {
        return Err(refused_unauthenticated(
            "corroboration requires an authenticated non-anonymous agent identity",
        ));
    }

    let auth_level = resolve_auth_level(&app.enrolled_agent_keys, headers, &caller);
    if auth_level.is_key_bound() {
        return Ok(caller);
    }

    if !app.enrolled_agent_keys.snapshot().is_empty() {
        return Err(refused_unauthenticated(
            "per-agent api-keys are enrolled; corroboration requires a key-bound or certificate-bound principal",
        ));
    }

    if app.http_identity_mode == HttpIdentityMode::Enforce {
        return Err(refused_unauthenticated(
            "attested identity enforcement is active; corroboration requires a key-bound principal",
        ));
    }

    if crate::handlers::admin_role::request_authn_configured()
        || crate::handlers::admin_role::admin_header_trust_enabled()
    {
        return Ok(caller);
    }

    Err(refused_unauthenticated(
        "corroboration refuses unauthenticated caller-identity claims; configure api_key, per-agent keys, or mTLS",
    ))
}

fn corroboration_error_to_response(err: CorroborationError) -> Response {
    match err {
        CorroborationError::RecordStopped { reason } => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "code": crate::errors::error_codes::RECORD_STOPPED,
                "error": format!("record plane stopped: {reason}"),
            })),
        )
            .into_response(),
        CorroborationError::MemoryNotFound | CorroborationError::SourceMemoryNotFound => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "code": err.code(),
                "error": err.to_string(),
            })),
        )
            .into_response(),
        CorroborationError::SelfCorroboration
        | CorroborationError::DuplicateCorroboration
        | CorroborationError::MemoryNotCorroboratable { .. }
        | CorroborationError::LimitReached => (
            StatusCode::CONFLICT,
            Json(json!({
                "code": err.code(),
                "error": err.to_string(),
            })),
        )
            .into_response(),
        CorroborationError::InvalidInput(_) => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "code": err.code(),
                "error": err.to_string(),
            })),
        )
            .into_response(),
        CorroborationError::Storage(detail) => {
            tracing::error!(
                target: crate::corroboration::CORROBORATION_TRACE_TARGET,
                error = %detail,
                "HTTP corroborate_memory storage failure"
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "code": "corroboration_storage_error",
                    "error": "corroboration storage operation failed",
                })),
            )
                .into_response()
        }
    }
}

fn outcome_to_response(outcome: &CorroborationOutcome, backend: &'static str) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "memory_id": outcome.memory_id,
            (crate::corroboration::FIELD_PREVIOUS_STATUS): outcome.previous_status.as_str(),
            "status": outcome.status.as_str(),
            "promoted": outcome.promoted,
            (crate::corroboration::CORROBORATION_METADATA_KEY): outcome.record,
            (field_names::STORAGE_BACKEND): backend,
        })),
    )
        .into_response()
}

async fn corroborate_memory_write(
    app: &AppState,
    headers: &IdentityHeaders,
    id: &str,
    body: &CorroborateHttpRequest,
) -> Response {
    if let Err(e) = crate::validate::RequestValidator::validate_id(id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }

    let caller = match resolve_authenticated_corroborator(app, headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let operator_endorsed =
        crate::handlers::admin_role::is_admin_caller_trusted(app, headers, &caller);
    let policy = active_corroboration_config();

    let input = CorroborateInput {
        memory_id: id.to_string(),
        writer_id: caller.clone(),
        model_family: body.model_family.clone(),
        evidence: body.evidence.clone(),
        source_memory_id: body.source_memory_id.clone(),
        operator_endorsed,
    };

    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_agent(caller);
        return match app.store.corroborate_memory(&ctx, &input, policy).await {
            Ok(outcome) => {
                outcome_to_response(&outcome, crate::storage::schema_guard::BACKEND_POSTGRES)
            }
            Err(err) => corroboration_error_to_response(err),
        };
    }

    let lock = app.db.lock().await;
    match corroborate_sqlite(&lock.0, &input, policy) {
        Ok(outcome) => outcome_to_response(&outcome, crate::storage::schema_guard::BACKEND_SQLITE),
        Err(err) => corroboration_error_to_response(err),
    }
}
