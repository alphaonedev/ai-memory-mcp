// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! HTTP handler and helpers for coordination action-state transitions.

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::{Json, http::StatusCode};
use serde::Deserialize;
use serde_json::json;

use crate::handlers::AppState;
use crate::write_receipt::QUORUM_ACKS_FIELD;

/// Request body for `POST /api/v1/actions/{id}/transition`.
#[derive(Debug, Clone, Deserialize)]
pub struct ActionTransitionRequest {
    /// Target [`crate::models::ActionState`] (canonical `as_str` spelling, e.g.
    /// `"claimed"` / `"in_progress"` / `"done"`).
    pub to: String,
    /// Optional actor the local action is claimed by (local concern). The
    /// federated broadcast attests the NODE, not this value (see module docs).
    #[serde(default)]
    pub claimed_by: Option<String>,
}

/// `POST /api/v1/actions/{id}/transition` — apply a coordination-action state
/// transition locally, then fan it out to peers under W-of-N quorum when the
/// daemon is federation-configured.
///
/// Mirrors [`crate::handlers::create_memory`]: the local write lands FIRST; a
/// failed quorum returns `202 Accepted` + `quorum_met:false`
/// (`under_replicated_response`) and does NOT roll back the local write
/// (ADR-0001). With no federation configured, the local
/// transition is the whole operation (single-node fast path).
pub async fn transition_action(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(action_id): Path<String>,
    Json(body): Json<ActionTransitionRequest>,
) -> impl IntoResponse {
    let node_agent_id = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    // #10830 (`S3-P1-1`) — HTTP `POST /api/v1/actions/{id}/transition` presents
    // no caller Ed25519 signature; refuse unconditionally under
    // `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1` / `asi-hard` (never allow raw
    // `X-Agent-Id` matching `app.active_keypair` to bypass strict mode or act
    // as a daemon signing oracle).
    if crate::identity::attest::global_strict_attestation_enabled() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "code": crate::errors::error_codes::ATTESTATION_FAILED,
                "error": crate::identity::attest::ATTESTATION_REFUSED_UNSIGNED_SURFACE,
            })),
        )
            .into_response();
    }
    let Some(to) = crate::models::ActionState::from_str(&body.to) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("invalid action state: {}", body.to)})),
        )
            .into_response();
    };
    let now = chrono::Utc::now().timestamp();
    if let Some(cb) = body.claimed_by.as_deref()
        && let Err(e) = crate::validate::validate_agent_id(cb)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid(
                crate::mcp::param_names::CLAIMED_BY,
                e,
            )})),
        )
            .into_response();
    }

    // Local write (dual-path): sqlite via app.db + crate::actions (default),
    // postgres via the SAL trait (under --features sal). The #3009/#3226
    // lease-holder bind lives inside each local-write helper so sqlite and
    // postgres cannot drift.
    let local = {
        #[cfg(feature = "sal")]
        {
            if matches!(
                app.storage_backend,
                crate::handlers::StorageBackend::Postgres
            ) {
                local_transition_via_store(
                    &app,
                    &action_id,
                    &node_agent_id,
                    to,
                    body.claimed_by.as_deref(),
                    now,
                )
                .await
            } else {
                local_transition_via_db(
                    &app,
                    &action_id,
                    &node_agent_id,
                    to,
                    body.claimed_by.as_deref(),
                    now,
                )
                .await
            }
        }
        #[cfg(not(feature = "sal"))]
        {
            local_transition_via_db(
                &app,
                &action_id,
                &node_agent_id,
                to,
                body.claimed_by.as_deref(),
                now,
            )
            .await
        }
    };
    let (updated, from_state, namespace) = match local {
        Ok(t) => t,
        Err(resp) => return resp,
    };

    let mut response = json!({
        "id": updated.id,
        "state": updated.state.as_str(),
        (crate::mcp::param_names::CLAIMED_BY): updated.claimed_by,
        "updated_at": updated.updated_at,
    });

    // Federation fanout (W-of-N) — only when configured. Per ADR-0001 a failed
    // quorum returns `202 Accepted` + `quorum_met:false` and does NOT roll back
    // the local write above.
    if let Some(fed) = app.federation.as_ref() {
        let op = build_signed_transition_op(
            app.active_keypair.as_ref().as_ref(),
            &action_id,
            &namespace,
            from_state,
            to,
            &node_agent_id,
            now,
        );
        // #9996 — the transition is admitted against the action's namespace.
        let transition_ns =
            crate::federation::outbound_scope::ItemNamespaces::of(&action_id, &namespace);
        match crate::federation::broadcast_action_transition_quorum(fed, &op, &transition_ns).await
        {
            Ok(tracker) => match crate::federation::finalise_quorum(&tracker) {
                Ok(got) => {
                    response[QUORUM_ACKS_FIELD] = json!(got);
                    return (StatusCode::OK, Json(response)).into_response();
                }
                Err(err) => {
                    let payload = crate::federation::QuorumNotMetPayload::from_err(&err);
                    return crate::handlers::under_replicated_response(&payload);
                }
            },
            Err(err) => {
                let payload = crate::federation::QuorumNotMetPayload::from_err(&err);
                return crate::handlers::under_replicated_response(&payload);
            }
        }
    }

    // Single-node fast path: no peers configured.
    (StatusCode::OK, Json(response)).into_response()
}

/// Map a [`crate::actions::CasOutcome`] to either the updated action or the
/// caller-facing error response. Shared by both backends.
fn map_cas_outcome(
    outcome: crate::actions::CasOutcome,
    action_id: &str,
) -> Result<crate::models::Action, Response> {
    use crate::actions::CasOutcome;
    match outcome {
        CasOutcome::Applied(a) => Ok(a),
        CasOutcome::StateMismatch { current } => Err((
            StatusCode::CONFLICT,
            Json(json!({
                "error": "action state changed concurrently",
                "current_state": current.as_str(),
            })),
        )
            .into_response()),
        CasOutcome::Illegal { from, to } => Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::actions::illegal_transition_detail(from, to)})),
        )
            .into_response()),
        CasOutcome::NotFound => Err(action_not_found(action_id)),
    }
}

/// The shared `404 action not found` response (one spelling of the message,
/// per the pm-v3.1 literal gate).
fn action_not_found(action_id: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({"error": format!("action not found: {action_id}")})),
    )
        .into_response()
}

/// Sqlite local write: read current state (for the broadcast `from_state`) then
/// atomic CAS, all under the shared `app.db` connection lock. Returns
/// `(updated_action, from_state, namespace)` or a caller-facing error response.
async fn local_transition_via_db(
    app: &AppState,
    action_id: &str,
    node_agent_id: &str,
    to: crate::models::ActionState,
    claimed_by: Option<&str>,
    now: i64,
) -> Result<(crate::models::Action, crate::models::ActionState, String), Response> {
    let lock = app.db.lock().await;
    // #3360 — the lease is consulted UNCONDITIONALLY (it used to be read only
    // when the caller supplied `claimed_by`, which made the holder bind
    // opt-in: omitting the field bypassed it and NULLed the recorded owner).
    let lease = match crate::actions::lease_get(&lock.0, action_id) {
        Ok(l) => l,
        Err(e) => {
            // #3707 F1 (reviewer-f2r) — a rusqlite Display (SQL text, table and
            // column names, `database is locked`) went straight into the 500
            // body. The two calls BELOW this one in the same fn were converted
            // by the first #3707 pass; this arm was walked past. Detail to the
            // operator log, constant to the caller -- the same three-line shape.
            tracing::error!(error = %e, action_id, "lease_get failed");
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "lease_get failed"})),
            )
                .into_response());
        }
    };
    // #8759 — bound to the header-resolved principal (anonymous included),
    // never to the body field.
    if let Err(msg) = crate::actions::authorize_claimed_by(
        claimed_by,
        crate::coordination_guard::ActingPrincipal::Authenticated(node_agent_id),
        lease.as_ref(),
        now,
        action_id,
    ) {
        return Err((StatusCode::FORBIDDEN, Json(json!({"error": msg}))).into_response());
    }
    let current = match crate::actions::get(&lock.0, action_id) {
        Ok(Some(a)) => a,
        Ok(None) => {
            return Err(action_not_found(action_id));
        }
        Err(e) => {
            // #3707 — the driver text stays with the OPERATOR. Dropping it from
            // the body without logging it would trade a leak for an
            // undiagnosable 500, which is the #3708 mistake one plane over.
            tracing::error!(error = %e, action_id, "action_get failed");
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": crate::handlers::errors::ACTION_GET_FAILED})),
            )
                .into_response());
        }
    };
    let from_state = current.state;
    // Wave-2 B5 — local action CAS is a record-plane mutation. Reads
    // (the `get` above) stay live; the write is fenced (ERRORS-09).
    if let Err(e) = crate::storage::record_stop::gate_storage_conn(&lock.0) {
        return Err(crate::handlers::errors::record_stopped_response(&e));
    }
    let outcome =
        crate::actions::transition_cas(&lock.0, action_id, from_state, to, claimed_by, now)
            .map_err(|e| {
                tracing::error!(error = %e, action_id, "action_transition failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": crate::handlers::errors::ACTION_TRANSITION_FAILED})),
                )
                    .into_response()
            })?;
    let updated = map_cas_outcome(outcome, action_id)?;
    Ok((updated, from_state, current.namespace))
}

/// Postgres local write via the SAL trait. Same contract as
/// [`local_transition_via_db`].
#[cfg(feature = "sal")]
async fn local_transition_via_store(
    app: &AppState,
    action_id: &str,
    node_agent_id: &str,
    to: crate::models::ActionState,
    claimed_by: Option<&str>,
    now: i64,
) -> Result<(crate::models::Action, crate::models::ActionState, String), Response> {
    let ctx = crate::store::CallerContext::for_agent(node_agent_id.to_string());
    // #3360 — unconditional lease read + shared bind, byte-parity with the
    // sqlite lane above so the two backends cannot drift on ownership.
    let lease = match app.store.lease_get(&ctx, action_id).await {
        Ok(l) => l,
        Err(e) => return Err(crate::handlers::store_err_to_response(e)),
    };
    // #8759 — bound to the header-resolved principal (anonymous included),
    // never to the body field.
    if let Err(msg) = crate::actions::authorize_claimed_by(
        claimed_by,
        crate::coordination_guard::ActingPrincipal::Authenticated(node_agent_id),
        lease.as_ref(),
        now,
        action_id,
    ) {
        return Err((StatusCode::FORBIDDEN, Json(json!({"error": msg}))).into_response());
    }
    let current = match app.store.action_get(&ctx, action_id).await {
        Ok(Some(a)) => a,
        Ok(None) => {
            return Err(action_not_found(action_id));
        }
        Err(e) => {
            // #3707 — the driver text stays with the OPERATOR. Dropping it from
            // the body without logging it would trade a leak for an
            // undiagnosable 500, which is the #3708 mistake one plane over.
            tracing::error!(error = %e, action_id, "action_get failed");
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": crate::handlers::errors::ACTION_GET_FAILED})),
            )
                .into_response());
        }
    };
    let from_state = current.state;
    let outcome = app
        .store
        .action_transition_cas(&ctx, action_id, from_state, to, claimed_by, now)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, action_id, "action_transition failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": crate::handlers::errors::ACTION_TRANSITION_FAILED})),
            )
                .into_response()
        })?;
    let updated = map_cas_outcome(outcome, action_id)?;
    Ok((updated, from_state, current.namespace))
}

/// Build the broadcast [`ActionTransitionOp`], signing it with the daemon's
/// keypair and attesting `claimed_by = node_agent_id` so receivers verify
/// against the node's enrolled key (vote `c2fa96aa`). When no signing keypair
/// is present the op is broadcast unsigned (receivers gate it via
/// `AI_MEMORY_FED_REQUIRE_TRANSITION_SIG`).
///
/// [`ActionTransitionOp`]: crate::federation::sync::ActionTransitionOp
pub(super) fn build_signed_transition_op(
    keypair: Option<&crate::identity::keypair::AgentKeypair>,
    action_id: &str,
    namespace: &str,
    from_state: crate::models::ActionState,
    to_state: crate::models::ActionState,
    node_agent_id: &str,
    now: i64,
) -> crate::federation::sync::ActionTransitionOp {
    let nonce = fresh_nonce();
    let (signature, signer_pubkey) = match keypair {
        Some(kp) if kp.can_sign() => {
            let signable = crate::identity::sign::SignableTransition {
                action_id,
                namespace,
                from_state: from_state.as_str(),
                to_state: to_state.as_str(),
                claimed_by: Some(node_agent_id),
                nonce: &nonce,
                created_at: now,
            };
            match crate::identity::sign::sign_transition(kp, &signable) {
                Ok(sig) => (sig, kp.public.to_bytes().to_vec()),
                Err(e) => {
                    tracing::warn!("transition_action: sign_transition failed: {e}");
                    (Vec::new(), Vec::new())
                }
            }
        }
        _ => (Vec::new(), Vec::new()),
    };
    crate::federation::sync::ActionTransitionOp {
        action_id: action_id.to_string(),
        from_state,
        to_state,
        claimed_by: Some(node_agent_id.to_string()),
        vector_clock: serde_json::Value::Null,
        updated_at: now,
        signature,
        signer_pubkey,
        nonce,
    }
}

/// 16 random bytes from the platform CSPRNG — the per-delivery anti-replay
/// nonce bound into the signed transition surface.
pub(super) fn fresh_nonce() -> Vec<u8> {
    use rand_core::RngCore;
    let mut nonce = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut nonce);
    nonce.to_vec()
}
