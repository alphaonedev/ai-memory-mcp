// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 (G-07 / #3806) — `POST /api/v1/memories/detect-contradiction` HTTP
//! endpoint on BOTH SQLite and PostgreSQL.
//!
//! Evaluates whether two memories (`id_a`, `id_b`) contradict via the
//! calibrated `[decision]` provider slot (works 100% offline with the built-in
//! `HeuristicDecisionProvider`, no Ollama required) and optionally conserves
//! the contradiction (`conserve: true`, default `false`) by persisting the
//! canonical `contradicts` edge and stamping `metadata.contradiction_soft_loser`
//! on the losing memory.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::AppState;
#[cfg(feature = "sal")]
use super::StorageBackend;
use crate::handlers::identity_binding::IdentityHeaders;
use crate::{storage as db, validate};

fn mask_invisible_http(
    row: Option<crate::models::Memory>,
    caller: Option<&str>,
) -> Option<crate::models::Memory> {
    row.filter(|mem| {
        crate::visibility::admit_derived_source(
            mem,
            caller,
            crate::visibility::DerivedSourceUse::Read,
        )
        .is_ok()
    })
}

/// Request body for `POST /api/v1/memories/detect-contradiction`.
#[derive(Debug, Deserialize)]
pub struct DetectContradictionHttpRequest {
    /// First memory ID.
    pub id_a: String,
    /// Second memory ID.
    pub id_b: String,
    /// When `true`, persist `contradicts` edge + `contradiction_soft_loser`
    /// marker on the losing memory when a non-abstained contradiction is found.
    #[serde(default)]
    pub conserve: bool,
}

/// `POST /api/v1/memories/detect-contradiction`.
#[allow(clippy::too_many_lines)]
pub async fn detect_contradiction_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<DetectContradictionHttpRequest>,
) -> Response {
    if let Err(e) = validate::validate_id(&body.id_a) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    if let Err(e) = validate::validate_id(&body.id_b) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "http_detect_contradiction",
    ) {
        return resp;
    }

    let cfg = crate::decision::DecisionConfig::from_env();
    let provider = crate::decision::build_provider(&cfg);

    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return detect_contradiction_pg(&app, &headers, &body, provider, &cfg).await;
    }

    // #10830 (`STD2-P2-1`) — resolve the effective HTTP principal
    // unconditionally (matching PostgreSQL's `http_caller_ctx_checked`) so a
    // request omitting `X-Agent-Id` receives a synthesized anonymous principal
    // and can never bypass the mutation ownership check below.
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(c) => c,
        Err(refusal) => return refusal,
    };
    let (mem_a, mem_b) = {
        let lock = app.db.lock().await;
        let mem_a = match db::get(&lock.0, &body.id_a) {
            Ok(m) => match mask_invisible_http(m, Some(caller.as_str())) {
                Some(m) => m,
                None => {
                    return (
                        StatusCode::NOT_FOUND,
                        Json(json!({"error": "memory A not found"})),
                    )
                        .into_response();
                }
            },
            Err(e) => return crate::handlers::errors::handler_error_500(&e),
        };
        let mem_b = match db::get(&lock.0, &body.id_b) {
            Ok(m) => match mask_invisible_http(m, Some(caller.as_str())) {
                Some(m) => m,
                None => {
                    return (
                        StatusCode::NOT_FOUND,
                        Json(json!({"error": "memory B not found"})),
                    )
                        .into_response();
                }
            },
            Err(e) => return crate::handlers::errors::handler_error_500(&e),
        };
        (mem_a, mem_b)
    };

    let content_a = mem_a.content.clone();
    let content_b = mem_b.content.clone();
    let threshold = cfg.abstain_threshold;
    let outcome = match tokio::task::spawn_blocking(move || {
        provider.judge_contradiction(&content_a, &content_b, threshold)
    })
    .await
    {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return crate::handlers::errors::handler_error_500(&e),
        Err(e) => {
            return crate::handlers::errors::handler_error_500(&anyhow::anyhow!(
                "decision worker failed: {e}"
            ));
        }
    };

    let mut conserved = false;
    let mut winner_id: Option<String> = None;
    let mut loser_id: Option<String> = None;
    if body.conserve && outcome.is_contradiction() {
        let lock = app.db.lock().await;
        if let Err(e) = crate::storage::record_stop::gate_storage_conn(&lock.0) {
            return crate::handlers::errors::record_stopped_response(&e);
        }
        let (winner, loser) = crate::decision::pick_contradiction_winner_loser(&mem_a, &mem_b);
        if !crate::identity::owner_stamp::caller_owns_for_mutation(
            loser,
            &caller,
            false,
            crate::identity::owner_stamp::MutationSite::sqlite(
                crate::identity::owner_stamp::funnel::LINK,
            ),
        ) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY})),
            )
                .into_response();
        }
        if let Err(e) = db::conserve_contradiction(&lock.0, loser, &winner.id, None) {
            return crate::handlers::errors::handler_error_500(&e);
        }
        conserved = true;
        winner_id = Some(winner.id.clone());
        loser_id = Some(loser.id.clone());
    }

    Json(json!({
        (crate::models::link::REL_CONTRADICTS): outcome.is_contradiction(),
        (crate::models::field_names::CONFIDENCE): outcome.confidence,
        "abstained": outcome.abstained,
        "provider": outcome.provider,
        "rationale": outcome.rationale,
        "conserved": conserved,
        "winner_id": winner_id,
        "loser_id": loser_id,
        "memory_a": {"id": mem_a.id, "title": mem_a.title},
        "memory_b": {"id": mem_b.id, "title": mem_b.title},
    }))
    .into_response()
}

#[cfg(feature = "sal")]
async fn detect_contradiction_pg(
    app: &AppState,
    headers: &IdentityHeaders,
    body: &DetectContradictionHttpRequest,
    provider: Box<dyn crate::decision::DecisionProvider>,
    cfg: &crate::decision::DecisionConfig,
) -> Response {
    let ctx = match crate::handlers::parity::http_caller_ctx_checked(headers, None) {
        Ok(ctx) => ctx,
        Err(refusal) => return refusal,
    };
    let mem_a = match app.store.get(&ctx, &body.id_a).await {
        Ok(m) => m,
        Err(crate::store::StoreError::NotFound { .. }) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "memory A not found"})),
            )
                .into_response();
        }
        Err(e) => return super::store_err_to_response(e),
    };
    let mem_b = match app.store.get(&ctx, &body.id_b).await {
        Ok(m) => m,
        Err(crate::store::StoreError::NotFound { .. }) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "memory B not found"})),
            )
                .into_response();
        }
        Err(e) => return super::store_err_to_response(e),
    };

    let content_a = mem_a.content.clone();
    let content_b = mem_b.content.clone();
    let threshold = cfg.abstain_threshold;
    let outcome = match tokio::task::spawn_blocking(move || {
        provider.judge_contradiction(&content_a, &content_b, threshold)
    })
    .await
    {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return crate::handlers::errors::handler_error_500(&e),
        Err(e) => {
            return crate::handlers::errors::handler_error_500(&anyhow::anyhow!(
                "decision worker failed: {e}"
            ));
        }
    };

    #[cfg_attr(not(feature = "sal-postgres"), allow(unused_mut))]
    let mut conserved = false;
    #[cfg_attr(not(feature = "sal-postgres"), allow(unused_mut))]
    let mut winner_id: Option<String> = None;
    #[cfg_attr(not(feature = "sal-postgres"), allow(unused_mut))]
    let mut loser_id: Option<String> = None;
    if body.conserve && outcome.is_contradiction() {
        #[cfg_attr(not(feature = "sal-postgres"), allow(unused_variables))]
        let (winner, loser) = crate::decision::pick_contradiction_winner_loser(&mem_a, &mem_b);
        if !ctx.bypass_visibility
            && !crate::identity::owner_stamp::caller_owns_for_mutation(
                loser,
                ctx.effective_principal(),
                false,
                crate::identity::owner_stamp::MutationSite::postgres(
                    crate::identity::owner_stamp::funnel::LINK,
                ),
            )
        {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY})),
            )
                .into_response();
        }
        #[cfg(feature = "sal-postgres")]
        if let Some(pg) = app
            .store
            .as_any()
            .downcast_ref::<crate::store::postgres::PostgresStore>()
        {
            match pg
                .conserve_contradiction_pg(&loser.id, &winner.id, Some(outcome.confidence))
                .await
            {
                Ok(true) => {
                    conserved = true;
                    winner_id = Some(winner.id.clone());
                    loser_id = Some(loser.id.clone());
                }
                Ok(false) => {}
                Err(e) => return super::store_err_to_response(e),
            }
        }
    }

    Json(json!({
        (crate::models::link::REL_CONTRADICTS): outcome.is_contradiction(),
        (crate::models::field_names::CONFIDENCE): outcome.confidence,
        "abstained": outcome.abstained,
        "provider": outcome.provider,
        "rationale": outcome.rationale,
        "conserved": conserved,
        "winner_id": winner_id,
        "loser_id": loser_id,
        "memory_a": {"id": mem_a.id, "title": mem_a.title},
        "memory_b": {"id": mem_b.id, "title": mem_b.title},
    }))
    .into_response()
}
