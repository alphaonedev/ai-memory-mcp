// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use crate::handlers::identity_binding::IdentityHeaders;
use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use serde_json::Value;
#[cfg(feature = "sal")]
use serde_json::json;

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;
#[cfg(feature = "sal")]
use crate::models::field_names;
#[cfg(feature = "sal")]
const FIELD_CORRELATION_ID: &str = "correlation_id";

use super::helpers::err_response;

/// `POST /api/v1/memory_replay` — substrate audit-chain replay
/// for a memory id. Caller-ownership gate is enforced inside
/// [`crate::mcp::handle_replay`] (issue #1075 SR-1 #1 HIGH).
pub async fn handle_replay_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    // #2096 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the substrate ownership gate `handle_replay` applies to the forwarded
    // caller. Under `enforce`, a shared-key `Claimed` caller forging
    // `X-Agent-Id: <victim>` cannot replay the victim's memory operations.
    // Inert for zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "replay",
    ) {
        return resp;
    }
    // Resolve caller id so the substrate ownership gate has a
    // header-attributed principal. Mirror the inbox handler.
    let body_agent = body.get("agent_id").and_then(Value::as_str);
    let caller = match crate::handlers::parity::resolve_caller_agent_id(body_agent, &headers, None)
    {
        Ok(id) => id,
        Err(e) => return err_response(e),
    };
    let mut owned = body.clone();
    if let Some(obj) = owned.as_object_mut() {
        obj.insert("agent_id".to_string(), Value::String(caller.clone()));
    }
    // #3064 batch D — postgres SAL dispatch. Never `app.db.lock()`.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return replay_http_via_store(&app, &owned, &caller).await;
    }
    let lock = app.db.lock().await;
    // #1571 — the header-attributed principal is the bound caller; the
    // body `agent_id` was already forced to match above.
    let result = crate::mcp::handle_replay(&lock.0, &owned, None, Some(&caller));
    drop(lock);
    match result {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => err_response(e),
    }
}

/// #3064 batch D — postgres arm of [`handle_replay_http`].
/// `replay_transcript_union` + `get` visibility + `fetch_transcript_content`.
/// Envelope matches sqlite [`crate::mcp::handle_replay`]. ERRORS-01.
#[cfg(feature = "sal")]
async fn replay_http_via_store(
    app: &AppState,
    params: &Value,
    caller: &str,
) -> axum::response::Response {
    use crate::mcp::param_names;
    use crate::store::{CallerContext, StoreError};
    use crate::transcripts::replay::REPLAY_VERBOSE_THRESHOLD_BYTES;

    let memory_id = match params.get(param_names::MEMORY_ID).and_then(Value::as_str) {
        Some(id) if !id.is_empty() => id.to_string(),
        Some(_) => return err_response(crate::errors::msg::MEMORY_ID_EMPTY.to_string()),
        None => return err_response(crate::errors::msg::MEMORY_ID_REQUIRED.to_string()),
    };
    if let Err(e) = crate::validate::validate_id(&memory_id) {
        return err_response(e.to_string());
    }
    let verbose = params
        .get("verbose")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let depth: Option<u32> = match params.get(param_names::DEPTH) {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_i64() {
            Some(n) if n < 0 => Some(0),
            Some(n) => Some(u32::try_from(n).unwrap_or(u32::MAX)),
            None => return err_response("depth must be an integer or null".to_string()),
        },
    };

    let entries = match app.store.replay_transcript_union(&memory_id, depth).await {
        Ok(v) => v,
        Err(e) => return crate::handlers::store_err_to_response(e),
    };

    let vis_ctx = CallerContext::for_agent(caller);
    for entry in &entries {
        match app.store.get(&vis_ctx, &entry.memory_id).await {
            Ok(_) => {}
            Err(StoreError::NotFound { .. }) => {
                return Json(json!({
                    "memory_id": memory_id,
                    (field_names::TRANSCRIPTS): Vec::<Value>::new(),
                    "count": 0,
                }))
                .into_response();
            }
            Err(e) => return crate::handlers::store_err_to_response(e),
        }
    }

    for entry in &entries {
        use crate::permissions::{Op, PermissionContext};
        let ctx = PermissionContext {
            op: Op::MemoryReplay,
            namespace: entry.namespace.clone(),
            agent_id: caller.to_string(),
            payload: json!({
                "memory_id": memory_id,
                (field_names::TRANSCRIPT_ID): entry.transcript_id,
                (field_names::SOURCE_MEMORY_ID): entry.memory_id,
            }),
        };
        match crate::hooks::permission_eval::evaluate_permissions(&ctx, &[]) {
            crate::permissions::Decision::Allow | crate::permissions::Decision::Modify(_) => {}
            crate::permissions::Decision::Deny(reason) => {
                return err_response(crate::governance::deny_message(
                    "replay",
                    crate::governance::DenyGate::PermissionRule,
                    &reason,
                ));
            }
            crate::permissions::Decision::Ask(prompt) => {
                return Json(json!({
                    "status": "ask",
                    "reason": prompt,
                    "action": "replay",
                    "memory_id": memory_id,
                }))
                .into_response();
            }
        }
    }

    let mut transcripts_json: Vec<Value> = Vec::with_capacity(entries.len());
    for entry in entries {
        let truncate = !verbose && entry.original_size > REPLAY_VERBOSE_THRESHOLD_BYTES;
        let mut obj = serde_json::Map::new();
        obj.insert("id".into(), Value::String(entry.transcript_id.clone()));
        obj.insert(
            field_names::CREATED_AT.into(),
            Value::String(entry.created_at),
        );
        obj.insert(
            field_names::COMPRESSED_SIZE.into(),
            json!(entry.compressed_size),
        );
        obj.insert(
            field_names::ORIGINAL_SIZE.into(),
            json!(entry.original_size),
        );
        obj.insert(
            field_names::SPAN_START.into(),
            entry
                .span_start
                .map_or(Value::Null, |v| Value::Number(v.into())),
        );
        obj.insert(
            field_names::SPAN_END.into(),
            entry
                .span_end
                .map_or(Value::Null, |v| Value::Number(v.into())),
        );
        obj.insert(
            field_names::SOURCE_MEMORY_ID.into(),
            Value::String(entry.memory_id),
        );
        if truncate {
            obj.insert("truncated".into(), Value::Bool(true));
        } else {
            let content = match app
                .store
                .fetch_transcript_content(&entry.transcript_id)
                .await
            {
                Ok(Some(c)) => c,
                Ok(None) => {
                    return err_response(format!(
                        "transcript {} disappeared between metadata read and content fetch",
                        entry.transcript_id
                    ));
                }
                Err(e) => return crate::handlers::store_err_to_response(e),
            };
            obj.insert("content".into(), Value::String(content));
        }
        transcripts_json.push(Value::Object(obj));
    }

    Json(json!({
        "memory_id": memory_id,
        (field_names::TRANSCRIPTS): transcripts_json,
        "count": transcripts_json.len(),
    }))
    .into_response()
}

/// `POST /api/v1/memory_subscription_replay` — replay HMAC-signed
/// webhook deliveries for a subscription. Caller-ownership gate
/// enforced inside [`crate::mcp::handle_subscription_replay`] (issue
/// #1115 SR-1 #5 HIGH): only the subscription's owner can replay it.
pub async fn handle_subscription_replay_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    // #2096 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the substrate ownership gate `handle_subscription_replay` applies. Under
    // `enforce`, a shared-key `Claimed` caller forging `X-Agent-Id: <victim>`
    // cannot replay the victim's webhook deliveries. Inert for zero-config
    // deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "subscription_replay",
    ) {
        return resp;
    }
    let body_agent = body.get("agent_id").and_then(Value::as_str);
    let caller = match crate::handlers::parity::resolve_caller_agent_id(body_agent, &headers, None)
    {
        Ok(id) => id,
        Err(e) => return err_response(e),
    };
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return subscription_replay_http_via_store(&app, &body, &caller).await;
    }
    let lock = app.db.lock().await;
    let result = crate::mcp::handle_subscription_replay(&lock.0, &body, Some(&caller));
    drop(lock);
    match result {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => err_response(e),
    }
}

/// PostgreSQL SAL path for `POST /api/v1/memory_subscription_replay` (`#10830` `ARCH-03`).
#[cfg(feature = "sal")]
async fn subscription_replay_http_via_store(
    app: &AppState,
    params: &Value,
    caller: &str,
) -> axum::response::Response {
    let Some(subscription_id) = params
        .get(crate::mcp::param_names::SUBSCRIPTION_ID)
        .and_then(Value::as_str)
    else {
        return err_response("subscription_id is required".to_string());
    };
    let Some(since_raw) = params.get("since").and_then(Value::as_str) else {
        return err_response("since is required (RFC3339)".to_string());
    };
    if let Err(e) = crate::validate::validate_rfc3339_timestamp("since", since_raw) {
        return err_response(e.to_string());
    }
    let since = crate::validate::canonical_rfc3339(since_raw);
    match app
        .store
        .list_subscription_events_for_replay(subscription_id, &since, 1000, caller)
        .await
    {
        Ok(
            crate::store::SalSubscriptionReplayResult::NotFound
            | crate::store::SalSubscriptionReplayResult::Forbidden,
        ) => (
            StatusCode::OK,
            Json(json!({
                (field_names::SUBSCRIPTION_ID): subscription_id,
                "since": since,
                "count": 0,
                "events": Vec::<Value>::new(),
            })),
        )
            .into_response(),
        Ok(crate::store::SalSubscriptionReplayResult::Events(events)) => {
            let rendered: Vec<Value> = events
                .into_iter()
                .map(|e| {
                    let payload_val: Value =
                        serde_json::from_str(&e.payload).unwrap_or(Value::String(e.payload));
                    json!({
                        "id": e.id,
                        (field_names::SUBSCRIPTION_ID): e.subscription_id,
                        (FIELD_CORRELATION_ID): e.correlation_id,
                        (field_names::EVENT_TYPE): e.event_type,
                        "payload": payload_val,
                        "delivered_at": e.delivered_at,
                        "delivery_status": e.delivery_status,
                    })
                })
                .collect();
            (
                StatusCode::OK,
                Json(json!({
                    (field_names::SUBSCRIPTION_ID): subscription_id,
                    "since": since,
                    "count": rendered.len(),
                    "events": rendered,
                })),
            )
                .into_response()
        }
        Err(e) => crate::handlers::store_err_to_response(e),
    }
}

/// `POST /api/v1/memory_subscription_dlq_list` — list dead-lettered
/// webhook deliveries. Caller-ownership gate enforced inside
/// [`crate::mcp::handle_subscription_dlq_list`] (issue #1118 SR-1 #6
/// HIGH): non-admin callers can only see DLQ rows for their own
/// subscriptions.
pub async fn handle_subscription_dlq_list_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    // #2096 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the substrate ownership gate `handle_subscription_dlq_list` applies.
    // Under `enforce`, a shared-key `Claimed` caller forging
    // `X-Agent-Id: <victim>` cannot list the victim's dead-lettered webhook
    // deliveries. Inert for zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "subscription_dlq_list",
    ) {
        return resp;
    }
    let body_agent = body.get("agent_id").and_then(Value::as_str);
    let caller = match crate::handlers::parity::resolve_caller_agent_id(body_agent, &headers, None)
    {
        Ok(id) => id,
        Err(e) => return err_response(e),
    };
    let is_admin = crate::handlers::admin_role::is_admin_caller_trusted(&app, &headers, &caller);
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return subscription_dlq_list_http_via_store(&app, &body, &caller, is_admin).await;
    }
    let lock = app.db.lock().await;
    // #7501 / #7542: admins see every failed-lookup row, everyone else their
    // own. The widening is a privilege grant, so it needs the TRUSTED admin
    // predicate (allowlisted name AND request authn or explicit header trust
    // AND key attestation under `enforce`), never the bare allowlist match: the
    // X-Agent-Id header is self-asserted on a keyless daemon (#1582).
    let admin_ids: Vec<String> = if is_admin {
        vec![caller.clone()]
    } else {
        Vec::new()
    };
    let result = crate::mcp::handle_subscription_dlq_list_for(&lock.0, &body, &caller, &admin_ids);
    drop(lock);
    match result {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => err_response(String::from(e)),
    }
}

/// PostgreSQL SAL path for `POST /api/v1/memory_subscription_dlq_list` (`#10830` `ARCH-03`).
#[cfg(feature = "sal")]
async fn subscription_dlq_list_http_via_store(
    app: &AppState,
    params: &Value,
    caller: &str,
    is_admin: bool,
) -> axum::response::Response {
    let subscription_id = params
        .get(crate::mcp::param_names::SUBSCRIPTION_ID)
        .and_then(Value::as_str);
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .map_or(100usize, |n| usize::try_from(n).unwrap_or(1000))
        .clamp(1, 1000);
    match app
        .store
        .list_subscription_dlq(subscription_id, limit, caller, is_admin)
        .await
    {
        Ok(rows) => {
            let entries: Vec<Value> = rows
                .into_iter()
                .map(|r| {
                    let payload_val: Value =
                        serde_json::from_str(&r.payload).unwrap_or(Value::String(r.payload));
                    json!({
                        "id": r.id,
                        (field_names::SUBSCRIPTION_ID): r.subscription_id,
                        (FIELD_CORRELATION_ID): r.correlation_id,
                        (field_names::EVENT_TYPE): r.event_type,
                        "payload": payload_val,
                        "retry_count": r.retry_count,
                        "last_error": r.last_error,
                        "first_failed_at": r.first_failed_at,
                        "last_failed_at": r.last_failed_at,
                    })
                })
                .collect();
            (
                StatusCode::OK,
                Json(json!({
                    "count": entries.len(),
                    (field_names::SUBSCRIPTION_ID): subscription_id,
                    "limit": limit,
                    "entries": entries,
                })),
            )
                .into_response()
        }
        Err(crate::store::StoreError::PermissionDenied { .. }) => (
            StatusCode::OK,
            Json(json!({
                "count": 0,
                (field_names::SUBSCRIPTION_ID): subscription_id,
                "limit": limit,
                "entries": Vec::<Value>::new(),
            })),
        )
            .into_response(),
        Err(e) => crate::handlers::store_err_to_response(e),
    }
}
