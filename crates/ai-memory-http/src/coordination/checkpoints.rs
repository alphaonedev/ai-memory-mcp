// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! HTTP handler and helpers for federated commit-checkpoint resolution.

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::{Json, http::StatusCode};
use serde::Deserialize;
use serde_json::json;

use crate::handlers::AppState;
use crate::write_receipt::QUORUM_ACKS_FIELD;

/// Rejection detail for a non-terminal `state` on the checkpoint-resolve route
/// (one spelling, pm-v3.1 literal gate). Mirrors the MCP handler's wording.
const CHECKPOINT_STATE_INVALID: &str = "state must be one of: resolved, rejected";

/// #2391 — request body for `POST /api/v1/checkpoints/{id}/resolve`.
///
/// The resolver is the authenticated caller (the node), mirroring
/// [`super::SendSignalRequest`]'s `from_agent` provenance posture: a body-supplied
/// resolver could not be attested against the sending node's enrolled key on
/// the receiving peer. #8759 / #8773 — an optional body `resolved_by` (the MCP
/// field name) is accepted ONLY when it equals that principal; pre-fix it was
/// silently ignored, so a caller naming another agent got a `200` it could read
/// as "resolved as that agent".
#[derive(Debug, Clone, Deserialize)]
pub struct CheckpointResolveHttpRequest {
    /// Optional claimed resolver. Compared to the authenticated principal and
    /// refused (`403 acting_identity_mismatch`) when it differs; never used as
    /// the acting identity.
    #[serde(default)]
    pub resolved_by: Option<String>,
    /// Terminal resolution state — `"resolved"` or `"rejected"`.
    pub state: String,
    /// Structured resolution verdict (free-form string).
    #[serde(default)]
    pub resolution: Option<String>,
    /// Human-readable note explaining the resolution. Advisory prose — NOT part
    /// of the attested resolution tuple.
    #[serde(default)]
    pub resolution_note: Option<String>,
}

/// `POST /api/v1/checkpoints/{id}/resolve` — resolve a commit-checkpoint
/// locally, then fan the resolution out to peers under W-of-N quorum when the
/// daemon is federation-configured.
///
/// #2391 — this is the SEND leg of the FED-RQ-01 (#1936) checkpoint-federation
/// transport. The receive leg (`handlers::federation_receive` +
/// [`crate::checkpoints::apply_inbound_resolution`]) and the broadcast fn
/// ([`crate::federation::broadcast_checkpoint_resolution_quorum`]) both shipped
/// at v1.0.0, but checkpoints were the ONE coordination primitive #1718 never
/// gave an HTTP route — and fanout is only reachable from a handler that holds
/// [`AppState::federation`]. The result was a broadcast fn with ZERO production
/// callers: two nodes running this build could never exchange a checkpoint
/// resolution, which is the §25.2 epoch-freeze contract's only cross-node
/// mechanism. This route closes that leg.
///
/// Mirrors [`super::transition_action`] / [`super::send_signal`] exactly: local write FIRST,
/// `202 Accepted` + `quorum_met:false` on a failed quorum with NO rollback
/// (ADR-0001), single-node fast path
/// when no peers are configured.
///
/// **Node-granular attestation.** `resolved_by` is the NODE's resolved agent id
/// (never a body field), and the resolution is signed with the daemon's
/// `active_keypair` — so a receiving peer verifies it against the sending
/// node's already-enrolled public key, which is exactly what the fail-closed
/// `AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG` gate
/// ([`crate::federation::receive_auth::authorize_remote_checkpoint_resolution`])
/// requires. Same posture as [`super::actions::build_signed_transition_op`] (vote `c2fa96aa`)
/// and [`super::send_signal`]'s `from_agent`.
pub async fn resolve_checkpoint(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(checkpoint_id): Path<String>,
    Json(body): Json<CheckpointResolveHttpRequest>,
) -> impl IntoResponse {
    let node_agent_id = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    // #10830 (`S3-P1-1`) — HTTP `POST /api/v1/checkpoints/{id}/resolve`
    // presents no caller Ed25519 signature; refuse unconditionally under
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
    // #8759 / #8773 — a body `resolved_by` is a claim to COMPARE, never the
    // acting identity: shape-check it (400, same as `claimed_by`), then bind it
    // to the header principal through the one helper (403 on a mismatch).
    if let Some(claimed) = body.resolved_by.as_deref() {
        if let Err(e) = crate::validate::validate_agent_id(claimed) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": crate::errors::msg::invalid(
                    crate::mcp::param_names::RESOLVED_BY,
                    e,
                )})),
            )
                .into_response();
        }
        if let Err(err) = crate::coordination_guard::bind_claimed_identity(
            crate::mcp::param_names::RESOLVED_BY,
            claimed,
            crate::coordination_guard::ActingPrincipal::Authenticated(&node_agent_id),
            crate::coordination_guard::RESOLVE_CHECKPOINT_OP,
        ) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": err.to_string()})),
            )
                .into_response();
        }
    }
    // Only the two terminal resolution states are accepted — same filter as the
    // MCP `memory_checkpoint_resolve` handler.
    let Some(state) = crate::models::CheckpointState::from_str(&body.state).filter(|s| {
        matches!(
            s,
            crate::models::CheckpointState::Resolved | crate::models::CheckpointState::Rejected
        )
    }) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": CHECKPOINT_STATE_INVALID})),
        )
            .into_response();
    };
    // STD2-P1-6 (#10830) — enforce length caps, control-char cleanliness, and
    // secret screening on `resolution` and `resolution_note` (parity with MCP
    // `handle_checkpoint_resolve`) before signing, storing, or federating.
    let mut body = body;
    for (field, opt) in [
        (crate::mcp::param_names::RESOLUTION, &mut body.resolution),
        (
            crate::mcp::param_names::RESOLUTION_NOTE,
            &mut body.resolution_note,
        ),
    ] {
        if let Err(err) = crate::coordination_guard::validate_optional_text_and_screen(
            field,
            opt,
            crate::coordination_guard::MAX_TEXT_FIELD_BYTES,
        ) {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": err}))).into_response();
        }
    }
    let now = chrono::Utc::now().timestamp();

    // Local write (dual-path): sqlite via app.db + crate::checkpoints (default),
    // postgres via the SAL `checkpoint_resolve` trait method (under --features
    // sal). The fanout below sits ABOVE this split, so it is backend-agnostic:
    // a postgres-backed daemon federates checkpoint resolutions identically.
    // (#1552's lesson was a fanout wired INSIDE backend-specific branches, so
    // the postgres arm silently skipped it — this shape structurally cannot.)
    let resolved: Result<crate::checkpoints::ResolveOutcome, Response> = {
        #[cfg(feature = "sal")]
        {
            if matches!(
                app.storage_backend,
                crate::handlers::StorageBackend::Postgres
            ) {
                let ctx = crate::store::CallerContext::for_agent(node_agent_id.clone());
                app.store
                    .checkpoint_resolve(
                        &ctx,
                        &checkpoint_id,
                        state,
                        &node_agent_id,
                        body.resolution.as_deref(),
                        body.resolution_note.as_deref(),
                        now,
                        app.active_keypair.as_ref().as_ref(),
                    )
                    .await
                    .map_err(|e| {
                        tracing::error!(error = %e, "{}", crate::handlers::errors::CHECKPOINT_RESOLVE_FAILED);
                        checkpoint_resolve_error()
                    })
            } else {
                local_resolve_via_db(&app, &checkpoint_id, state, &node_agent_id, &body, now).await
            }
        }
        #[cfg(not(feature = "sal"))]
        {
            local_resolve_via_db(&app, &checkpoint_id, state, &node_agent_id, &body, now).await
        }
    };
    // #2995 — first-resolution-wins: an already-resolved checkpoint is a `409`
    // conflict (prior verdict kept), NOT a silent overwrite of the freeze anchor.
    let cp = match resolved {
        Ok(crate::checkpoints::ResolveOutcome::Resolved(cp)) => *cp,
        Ok(crate::checkpoints::ResolveOutcome::NotFound) => {
            return checkpoint_not_found(&checkpoint_id);
        }
        Ok(crate::checkpoints::ResolveOutcome::Conflict(existing)) => {
            return checkpoint_conflict(&checkpoint_id, &existing);
        }
        Err(resp) => return resp,
    };

    // #10830 (`S3-P1-2`) — checkpoint resolution `signed_events` audit rows are
    // now emitted ATOMICALLY inside the SQLite `checkpoints::resolve` and
    // PostgreSQL `checkpoint_resolve` transactions (never post-hoc to dummy
    // SQLite `app.db` on PostgreSQL!).

    let mut response = json!({
        (crate::mcp::param_names::ID): cp.id,
        (crate::mcp::param_names::STATE): cp.state.as_str(),
        (crate::mcp::param_names::RESOLVED_BY): cp.resolved_by,
        (crate::models::field_names::RESOLVED_AT): cp.resolved_at,
        (crate::models::field_names::ATTEST_LEVEL): if cp.signature.is_empty() {
            crate::models::AttestLevel::Unsigned.as_str()
        } else {
            crate::models::AttestLevel::SelfSigned.as_str()
        },
    });

    // Federation fanout (W-of-N) — only when configured. NOTE: every DB lock
    // above is released before this await; the fanout is a network round-trip
    // per peer and must never hold the shared sqlite connection.
    if let Some(fed) = app.federation.as_ref() {
        match crate::federation::broadcast_checkpoint_resolution_quorum(fed, &cp).await {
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

/// Sqlite local resolve under the shared `app.db` connection lock. The guard is
/// scoped to this fn so it is dropped before the caller's federation await.
async fn local_resolve_via_db(
    app: &AppState,
    checkpoint_id: &str,
    state: crate::models::CheckpointState,
    node_agent_id: &str,
    body: &CheckpointResolveHttpRequest,
    now: i64,
) -> Result<crate::checkpoints::ResolveOutcome, Response> {
    let lock = app.db.lock().await;
    crate::checkpoints::resolve(
        &lock.0,
        checkpoint_id,
        state,
        node_agent_id,
        body.resolution.as_deref(),
        body.resolution_note.as_deref(),
        now,
        app.active_keypair.as_ref().as_ref(),
    )
    .map_err(|e| {
        tracing::error!(error = %e, "{}", crate::handlers::errors::CHECKPOINT_RESOLVE_FAILED);
        checkpoint_resolve_error()
    })
}

/// Shared `500` for a failed checkpoint resolve (one spelling, literal gate).
///
/// #3707 — the `detail: &str` parameter is GONE. Every caller filled it with
/// `e.to_string()` over a `StoreError` / rusqlite error, so driver text reached
/// the HTTP caller. A helper that cannot be handed foreign text cannot leak it.
fn checkpoint_resolve_error() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": crate::handlers::errors::CHECKPOINT_RESOLVE_FAILED})),
    )
        .into_response()
}

/// Shared `404 checkpoint not found` response (one spelling, literal gate).
fn checkpoint_not_found(checkpoint_id: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({"error": format!("checkpoint not found: {checkpoint_id}")})),
    )
        .into_response()
}

/// #2995 — shared `409 checkpoint already resolved` response for the
/// first-resolution-wins refusal. Reports who won so the caller can reconcile.
fn checkpoint_conflict(checkpoint_id: &str, existing: &crate::models::Checkpoint) -> Response {
    (
        StatusCode::CONFLICT,
        Json(json!({
            "error": format!("checkpoint {checkpoint_id} already resolved; first resolution wins"),
            (crate::mcp::param_names::STATE): existing.state.as_str(),
            (crate::mcp::param_names::RESOLVED_BY): existing.resolved_by,
        })),
    )
        .into_response()
}
