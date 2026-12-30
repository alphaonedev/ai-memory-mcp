// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! HTTP handler and request DTO for federated coordination signals.

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::{Json, http::StatusCode};
use serde::Deserialize;
use serde_json::json;

use crate::handlers::AppState;
use crate::write_receipt::QUORUM_ACKS_FIELD;

/// Request body for `POST /api/v1/signals`. `from_agent` is NOT taken from the
/// body — it is the authenticated caller (the node), mirroring the `create_memory`
/// provenance posture.
#[derive(Debug, Clone, Deserialize)]
pub struct SendSignalRequest {
    /// Namespace the signal is sent within.
    pub namespace: String,
    /// Free-text subject line.
    pub subject: String,
    /// Recipient agent, or `None` for a namespace broadcast.
    #[serde(default)]
    pub to_agent: Option<String>,
    /// JSON-typed payload.
    #[serde(default)]
    pub body: serde_json::Value,
    /// Canonical [`crate::models::SignalType`] spelling; defaults when absent.
    #[serde(default)]
    pub signal_type: Option<String>,
    /// Threads a response back onto its request.
    #[serde(default)]
    pub in_reply_to: Option<String>,
    /// Groups the signal into a conversation thread.
    #[serde(default)]
    pub correlation_id: Option<String>,
    /// JSON array of related signal/memory ids.
    #[serde(default)]
    pub reference_ids: Option<serde_json::Value>,
    /// #3011 — optional retention TTL in seconds; sets `expires_at = now + ttl`.
    #[serde(default)]
    pub ttl_secs: Option<i64>,
}

/// `POST /api/v1/signals` — send a signal locally, then fan it out to peers
/// under W-of-N quorum when the daemon is federation-configured. Mirrors
/// [`super::transition_action`]: local write FIRST, `202 Accepted` +
/// `quorum_met:false` on a failed quorum (no rollback, ADR-0001), single-node fast path when no peers. The signal is
/// signed with the daemon's keypair (backend-agnostic) BEFORE insert + broadcast
/// so the inserted row and the broadcast carry the same verifying signature
/// (peers apply signals accept-and-flag — see `federation::receive_auth`).
pub async fn send_signal(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SendSignalRequest>,
) -> impl IntoResponse {
    let node_agent_id = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    // #10830 (`S3-P1-1`) — HTTP `POST /api/v1/signals` presents no caller
    // Ed25519 signature; refuse unconditionally under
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
    // #3226 — reject an unknown `signal_type` like MCP `handle_signal_send`
    // (A6-13 / #3007 sibling). An ABSENT value still defaults; a PRESENT
    // but unknown token is 400, never silently coerced to `notify`.
    let signal_type = match body.signal_type.as_deref() {
        Some(s) => match crate::models::SignalType::from_str(s) {
            Some(t) => t,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": format!("invalid signal_type: {s}")})),
                )
                    .into_response();
            }
        },
        None => crate::models::SignalType::default(),
    };
    // #4408 — validate a present `to_agent` ONCE, above the backend branch, so
    // sqlite and postgres answer an invalid recipient with the identical 400
    // body before any sign, quota charge, write or fan-out. Never echoed.
    if let Err(e) = crate::validate::validate_signal_recipient(body.to_agent.as_deref()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    // #10800 — parity with MCP `handle_signal_send`: refuse blank, over-size,
    // or control-char subjects before signing, quota charge, write or fan-out.
    if let Err(e) = crate::coordination_guard::require_text(
        crate::mcp::param_names::SUBJECT,
        &body.subject,
        crate::coordination_guard::MAX_TEXT_FIELD_BYTES,
    ) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response();
    }
    let now = chrono::Utc::now().timestamp();
    // #3011 — wire `signals.expires_at` from an optional `ttl_secs` (validated +
    // overflow-checked), so the gc pruner can reap the caller-declared-ephemeral
    // signal.
    let expires_at = match body.ttl_secs {
        Some(ttl) => {
            if let Err(e) = crate::validate::validate_ttl_secs(Some(ttl)) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": format!("invalid ttl_secs: {e}")})),
                )
                    .into_response();
            }
            match now.checked_add(ttl) {
                Some(v) => Some(v),
                None => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": crate::coordination_guard::TTL_SECS_OVERFLOW})),
                    )
                        .into_response();
                }
            }
        }
        None => None,
    };
    let mut signal = crate::models::Signal {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: body.namespace,
        from_agent: node_agent_id,
        to_agent: body.to_agent,
        subject: body.subject,
        body: body.body,
        signal_type,
        in_reply_to: body.in_reply_to,
        correlation_id: body.correlation_id,
        reference_ids: body.reference_ids.unwrap_or_else(|| json!([])),
        created_at: now,
        expires_at,
        delivered_at: None,
        read_at: None,
        acknowledged_at: None,
        signature: Vec::new(),
        sender_pubkey: Vec::new(),
    };
    // #2994 / STD2-P1-6 (#10830) — the coordination write plane bypasses the
    // memory-lane storage funnel, so enforce payload caps and screen all
    // caller-origin credential vectors (`subject`, `body`, `reference_ids`)
    // BEFORE signing + insert + the `/sync/push` EGRESS: refuse under
    // `SECRET_SCREEN_MODE=refuse`, mask under `redact`, byte-identical under
    // `off`. A refusal is a `400`.
    if let Err(e) =
        crate::coordination_guard::require_payload_size(crate::mcp::param_names::BODY, &signal.body)
            .and_then(|()| {
                crate::coordination_guard::require_payload_size(
                    crate::mcp::param_names::REFERENCE_IDS,
                    &signal.reference_ids,
                )
            })
    {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response();
    }
    if let Err(refusal) = crate::secret_screen::screen_text_field_for_caller(&mut signal.subject)
        .and_then(|()| crate::secret_screen::screen_json_field_for_caller(&mut signal.body))
        .and_then(|()| {
            crate::secret_screen::screen_json_field_for_caller(&mut signal.reference_ids)
        })
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": refusal.to_string()})),
        )
            .into_response();
    }
    // Sign with the daemon keypair (backend-agnostic) so the inserted row + the
    // broadcast carry the same verifying signature. Unsigned when no keypair.
    if let Some(kp) = app.active_keypair.as_ref().as_ref() {
        if kp.can_sign() {
            if let Err(e) = crate::signals::sign_into(&mut signal, kp) {
                // #3707 — `sign_signal` returns `anyhow::Result`: today its only
                // sources are "no private key" and a CBOR encode error, but an
                // anyhow chain is an OPEN BAG and any future `?` reaches this
                // body with no compiler involvement. Bounded by inspection is
                // not bounded. Log the chain, return the constant.
                tracing::error!(error = %e, "sign signal failed");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "sign signal failed"})),
                )
                    .into_response();
            }
        }
    }
    // #1807 — charge the sender's per-namespace storage quota for the signal
    // payload BEFORE insert (storage_only; a signal carries no metadata object,
    // so the byte cap IS the payload-size limit). The quota accounting row
    // always lives on the sqlite `app.db` connection regardless of the storage
    // backend — same as the federation-receive postgres path — so this charge
    // is backend-uniform. A quota breach returns 429 QUOTA_EXCEEDED, mirroring
    // the memory create path. T-exempt precedent-copy; 5-agent review
    // (memory `4d3ea1c5`) deemed #1807 legitimate.
    if !signal.from_agent.is_empty() {
        let bytes = crate::quotas::coordination_payload_bytes(
            &[
                &signal.subject,
                // #4408 — the recipient is persisted and federated, so it is
                // counted in the storage-only quota bytes.
                signal.to_agent.as_deref().unwrap_or(""),
            ],
            &[&signal.body, &signal.reference_ids],
        );
        let charge = {
            let conn = app.db.lock().await;
            crate::storage::quotas_sqlite::check_and_record_storage_only(
                &conn.0,
                &signal.from_agent,
                &signal.namespace,
                bytes,
            )
        };
        if let Err(e) = charge {
            return match e {
                crate::quotas::QuotaCheckError::Quota(qe) => (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({
                        "code": crate::errors::error_codes::QUOTA_EXCEEDED,
                        "error": qe.to_string(),
                        "limit": qe.limit.as_str(),
                        "current": qe.current,
                        "max": qe.max,
                        "agent_id": qe.agent_id,
                    })),
                )
                    .into_response(),
                crate::quotas::QuotaCheckError::Sql(se) => {
                    tracing::error!("signal quota substrate error: {se}");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"error": crate::errors::msg::QUOTA_CHECK_FAILED})),
                    )
                        .into_response()
                }
            };
        }
    }
    // Local insert (dual-path: postgres via SAL under --features sal, else sqlite).
    let insert_res: Result<(), Response> = {
        #[cfg(feature = "sal")]
        {
            if matches!(
                app.storage_backend,
                crate::handlers::StorageBackend::Postgres
            ) {
                let ctx = crate::store::CallerContext::for_agent(signal.from_agent.clone());
                app.store
                    .signal_send(&ctx, &signal, None)
                    .await
                    .map(|_| ())
                    // #3707 — a `StoreError` carries sqlx server text (query
                    // fragments, `Key (…)=(…)` tenant content, host, paths).
                    // Route it through the ONE typed funnel every other handler
                    // uses; the route-specific prefix belongs on the log line,
                    // not in the caller's body.
                    .map_err(|e| {
                        tracing::error!(error = %e, "signal insert failed (pg)");
                        crate::handlers::postgres_gate::store_err_to_response(e)
                    })
            } else {
                let lock = app.db.lock().await;
                crate::signals::insert(&lock.0, &signal)
                    .map(|_| ())
                    // #3707 — rusqlite text names tables and columns. Log it,
                    // return the opaque shared 500.
                    .map_err(|e| {
                        tracing::error!(error = %e, "signal insert failed (sqlite)");
                        signal_insert_error()
                    })
            }
        }
        #[cfg(not(feature = "sal"))]
        {
            let lock = app.db.lock().await;
            crate::signals::insert(&lock.0, &signal)
                .map(|_| ())
                // #3707 — rusqlite text names tables and columns.
                .map_err(|e| {
                    tracing::error!(error = %e, "signal insert failed (sqlite)");
                    signal_insert_error()
                })
        }
    };
    if let Err(resp) = insert_res {
        return resp;
    }

    // #10795 / #10813 — bridge directed `memory_signal_send` deliveries into
    // `a2a_delivery_events` and the live `/api/v1/a2a/stream` SSE wake bus.
    if let Some(ref recipient) = signal.to_agent {
        let a2a_evt = crate::a2a::NewA2aDeliveryEvent {
            message_id: signal.id.clone(),
            task_id: format!("signal:{}", signal.id),
            recipient_agent_id: recipient.clone(),
            namespace: signal.namespace.clone(),
            event_kind: crate::a2a::A2aDeliveryEventKind::MessageDelivered,
            created_at: crate::a2a::now_timestamp(),
        };
        crate::a2a_http::record_and_publish_delivery_event(&app, &a2a_evt).await;
    }

    let mut response = json!({
        "id": signal.id,
        (crate::mcp::param_names::NAMESPACE): signal.namespace,
        (crate::mcp::param_names::FROM_AGENT): signal.from_agent,
        (crate::mcp::param_names::SIGNAL_TYPE): signal.signal_type.as_str(),
        (crate::models::field_names::CREATED_AT): signal.created_at,
    });

    if let Some(fed) = app.federation.as_ref() {
        match crate::federation::broadcast_signal_create_quorum(fed, &signal).await {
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

    (StatusCode::OK, Json(response)).into_response()
}

/// Shared `500` response for a failed signal insert (one spelling, literal gate).
///
/// #3707 — this used to take a `detail: &str` that every caller filled with
/// `e.to_string()`, so driver text crossed to the HTTP caller. The parameter is
/// GONE rather than sanitised: a helper that cannot be handed foreign text
/// cannot leak it, which is a structural guarantee where screening is a habit.
/// The detail lives on the caller's `tracing::error!`.
fn signal_insert_error() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": "signal insert failed"})),
    )
        .into_response()
}
