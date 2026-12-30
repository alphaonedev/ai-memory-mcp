// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite storage paths for subscription and notify HTTP handlers.

use axum::{Json, http::StatusCode, response::IntoResponse};
use serde_json::json;

use crate::db;
use crate::handlers::{AUTHZ_TRACE_TARGET, AppState, bad_request_opaque, fanout_or_pending};
use crate::models::field_names;

use super::validation::SubscribeSpec;

/// Parameters for the SQLite `notify` storage arm.
pub(super) struct NotifySqliteParams<'a> {
    pub(super) sender: &'a str,
    pub(super) recipient: String,
    pub(super) title: String,
    pub(super) payload: String,
    pub(super) priority: Option<i32>,
    pub(super) tier: Option<String>,
    pub(super) why_trace: Option<String>,
    pub(super) idempotency_key: Option<&'a str>,
}

/// Result of the SQLite `notify` arm, keeping the 409 conflict rendering in
/// the parent handler alongside the postgres `StoreError::Conflict` arm.
pub(super) enum NotifySqliteOutcome {
    Conflict { original_id: String },
    Response(axum::response::Response),
}

pub(super) async fn notify(
    app: &AppState,
    delivery: NotifySqliteParams<'_>,
) -> NotifySqliteOutcome {
    let mut params = json!({
        (field_names::TARGET_AGENT_ID): delivery.recipient,
        "title": delivery.title,
        "payload": delivery.payload,
    });
    if let Some(p) = delivery.priority {
        params["priority"] = json!(p);
    }
    if let Some(t) = delivery.tier {
        params["tier"] = json!(t);
    }
    // #2122 — thread the caller's covenant clause-1 rationale through to
    // the MCP notify handler (parity with the postgres SAL branch above).
    if let Some(wt) = delivery.why_trace {
        params[crate::storage::META_KEY_WHY_TRACE] = json!(wt);
    }
    if let Some(k) = delivery.idempotency_key {
        params[crate::notify_dedup::IDEMPOTENCY_KEY_PARAM] = json!(k);
    }

    let lock = app.db.lock().await;
    let resolved_ttl = lock.2.clone();
    // #3579: pass the independently resolved HTTP sender directly. The MCP
    // client-name ladder would synthesize a different principal or select the
    // daemon's ambient identity. Validation, quota, receipt and write events
    // remain shared with MCP; the PostgreSQL arm uses the same resolved sender.
    let db_path = lock.1.clone();
    let result = crate::mcp::handle_notify_as_sender(
        &lock.0,
        &db_path,
        &params,
        &resolved_ttl,
        delivery.sender,
    );

    // v0.6.2 (S32): capture the just-inserted notify row and fan it out to
    // peers. Without this, alice's notify on node-1 lands in bob's inbox on
    // node-1 only — when bob polls `/api/v1/inbox` against node-2 he sees
    // nothing. The HTTP wrapper bypassed the `create_memory` fanout path
    // that every other `db::insert` write uses, so we wire it here with the
    // same posture as `fanout_or_pending`: on quorum miss return `202 Accepted` +
    // `quorum_met:false`; on a network error, swallow (local commit landed,
    // sync-daemon catches up).
    // #8487 — a dedup hit is answered from the original delivery: it was
    // already fanned out, so skip the fanout and answer 200, not 201.
    let dedup_hit = matches!(&result, Ok(v) if v[crate::mcp::DEDUP_HIT_FIELD] == json!(true));
    let fanout_mem = match &result {
        Ok(v) if !dedup_hit => v
            .get("id")
            .and_then(|x| x.as_str())
            .and_then(|id| db::get(&lock.0, id).ok().flatten()),
        Ok(_) | Err(_) => None,
    };
    drop(lock);

    match result {
        Ok(v) if dedup_hit => {
            NotifySqliteOutcome::Response((StatusCode::OK, Json(v)).into_response())
        }
        Err(crate::errors::MemoryError::NotifyIdempotencyConflict { original_id }) => {
            NotifySqliteOutcome::Conflict { original_id }
        }
        Ok(v) => {
            if let Some(id) = v.get("id").and_then(serde_json::Value::as_str) {
                let evt = crate::a2a::NewA2aDeliveryEvent {
                    message_id: id.to_string(),
                    task_id: format!("notify:{id}"),
                    recipient_agent_id: delivery.recipient.clone(),
                    namespace: crate::inbox_namespace(&delivery.recipient),
                    event_kind: crate::a2a::A2aDeliveryEventKind::MessageDelivered,
                    created_at: crate::a2a::now_timestamp(),
                };
                crate::a2a_http::record_and_publish_delivery_event(app, &evt).await;
            }
            if let Some(mem) = fanout_mem
                && let Some(resp) = fanout_or_pending(app, &mem).await
            {
                return NotifySqliteOutcome::Response(resp);
            }
            NotifySqliteOutcome::Response((StatusCode::CREATED, Json(v)).into_response())
        }
        // #851 / #3579: typed helper errors can still contain raw database
        // text. Keep the existing opaque 400 wire response and unprefixed log.
        Err(e) => {
            NotifySqliteOutcome::Response(bad_request_opaque("notify handler error", &e.message()))
        }
    }
}

pub(super) async fn subscribe(app: &AppState, spec: SubscribeSpec<'_>) -> axum::response::Response {
    let target = spec.target;
    // Ensure the caller is a registered agent (the MCP tool enforces this).
    // Auto-register for the S33 shape so scenario callers don't have to
    // pre-call /agents themselves — same auto-create pattern used elsewhere
    // for the HTTP surface.
    let lock = app.db.lock().await;
    let already = db::list_agents(&lock.0)
        .ok()
        .is_some_and(|a| a.iter().any(|x| x.agent_id == spec.caller));
    if !already {
        let _ = db::register_agent(&lock.0, spec.caller, "ai:generic", &[]);
    }
    // Inline subscribe path — we cannot delegate to `mcp::handle_subscribe`
    // here because that helper re-resolves the caller via
    // `resolve_agent_id(None, Some(mcp_client))`, which synthesizes a
    // `ai:<client>@<host>:pid-N` id rather than using the HTTP-resolved
    // `caller` verbatim. An HTTP caller registered under "ai:bob" must be
    // able to subscribe as "ai:bob", not as "ai:ai:bob@host:pid-N".
    let sub_result: Result<serde_json::Value, String> = (|| {
        crate::subscriptions::validate_url(&target.url).map_err(|e| e.to_string())?;
        let id = crate::subscriptions::insert(
            &lock.0,
            &crate::subscriptions::NewSubscription {
                url: &target.url,
                events: &spec.events,
                secret: spec.secret,
                namespace_filter: target.namespace_filter.as_deref(),
                agent_filter: target.agent_filter.as_deref(),
                created_by: Some(spec.caller),
                event_types: None,
            },
        )
        .map_err(|e| e.to_string())?;
        Ok(json!({
            "id": id,
            "url": target.url,
            "events": spec.events,
            (field_names::NAMESPACE_FILTER): target.namespace_filter,
            (field_names::AGENT_FILTER): target.agent_filter,
            (field_names::CREATED_BY): spec.caller,
        }))
    })();
    // Federate the `_agents` write we may have just done so registration is
    // cluster-wide. (Best-effort — subscriptions themselves live in a
    // separate table that does not ride `sync_push` today.)
    let registered_mem = if already {
        None
    } else {
        db::list(
            &lock.0,
            Some(crate::models::AGENTS_NAMESPACE),
            None,
            crate::storage::LIST_MAX_LIMIT,
            0,
            None,
            None,
            None,
            None,
            None,
            None, // #1834 valid_at (no as-of)
        )
        .ok()
        .and_then(|rows| {
            rows.into_iter()
                .find(|m| m.title == crate::models::agent_registration_title(spec.caller))
        })
    };
    drop(lock);

    if let Some(ref mem) = registered_mem
        && let Some(resp) = fanout_or_pending(app, mem).await
    {
        return resp;
    }

    match sub_result {
        Ok(mut v) => {
            // Echo the caller's view of the subscription so S33 can find
            // {namespace, agent_id} keys in the response without relying on
            // the synthetic URL.
            if let Some(obj) = v.as_object_mut() {
                if let Some(ref ns) = target.namespace_filter {
                    obj.insert("namespace".into(), json!(ns));
                }
                obj.insert("agent_id".into(), json!(spec.caller));
            }
            (StatusCode::CREATED, Json(v)).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response(),
    }
}

pub(super) async fn unsubscribe_by_id(
    app: &AppState,
    caller: &str,
    id: String,
) -> axum::response::Response {
    let lock = app.db.lock().await;
    // #3407 — a row ANOTHER agent created is refused with the ONE closed
    // shape (403 `NOT_OWNER`) instead of the idempotent `200 removed:
    // false` that a genuinely absent id still gets: the postgres arm
    // refuses the same act through the SAL owner gate, and the two
    // backends must answer with the same class. The creator goes to the
    // authz trace only; the body names nobody.
    match crate::subscriptions::owner_of(&lock.0, &id) {
        Ok(Some(creator)) if creator.as_deref() != Some(caller) => {
            drop(lock);
            tracing::warn!(
                target: AUTHZ_TRACE_TARGET,
                "DELETE /subscriptions 403: caller {caller} != creator {} (id={id})",
                creator.as_deref().unwrap_or("")
            );
            return crate::handlers::parity::owner_gate_refusal(
                crate::errors::msg::CALLER_DOES_NOT_OWN_SUBSCRIPTION,
                Some(caller),
                crate::handlers::parity::RefusedResource::Subscription(&id),
            );
        }
        Ok(_) => {}
        Err(e) => {
            drop(lock);
            tracing::error!("{}", crate::errors::msg::unsubscribe(&e));
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
            )
                .into_response();
        }
    }
    let outcome = crate::subscriptions::delete(&lock.0, &id, Some(caller));
    drop(lock);
    match outcome {
        Ok(removed) => {
            (StatusCode::OK, Json(json!({"id": id, "removed": removed}))).into_response()
        }
        Err(e) => {
            tracing::error!("{}", crate::errors::msg::unsubscribe(&e));
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
            )
                .into_response()
        }
    }
}

pub(super) async fn unsubscribe_by_namespace(
    app: &AppState,
    caller: &str,
    ns: String,
) -> axum::response::Response {
    let lock = app.db.lock().await;
    // Owner-scoped list — the find() below is now redundant on the
    // authorization side but still narrows by namespace_filter.
    //
    // #869 audit (Category B — safe default): a db substrate failure
    // on the list query collapses to an empty `Vec`, so the
    // subsequent `target` lookup is `None` and the handler returns
    // 404 instead of leaking the substrate error — same posture the
    // sanitised 4xx path uses elsewhere in this module.
    let subs = crate::subscriptions::list(&lock.0, Some(caller)).unwrap_or_default();
    let target = subs
        .into_iter()
        .find(|s| s.namespace_filter.as_deref() == Some(ns.as_str()));
    let outcome = match target {
        Some(s) => crate::subscriptions::delete(&lock.0, &s.id, Some(caller)).map(|r| (s.id, r)),
        None => Ok((String::new(), false)),
    };
    drop(lock);
    match outcome {
        Ok((id, removed)) => {
            (StatusCode::OK, Json(json!({"id": id, "removed": removed}))).into_response()
        }
        Err(e) => {
            tracing::error!("{}", crate::errors::msg::unsubscribe(&e));
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
            )
                .into_response()
        }
    }
}

pub(super) async fn list_subscriptions(app: &AppState, caller: &str) -> axum::response::Response {
    let state = app.db.clone();
    let lock = state.lock().await;
    // #872 — DB-side ownership scope: only the caller's rows.
    let subs = match crate::subscriptions::list(&lock.0, Some(caller)) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("list_subscriptions: {e}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
            )
                .into_response();
        }
    };
    drop(lock);
    let filtered = subs;
    // Expose the subscribed namespace as a top-level field per row so S33 can
    // read `namespace` directly without probing `namespace_filter`.
    let rows: Vec<serde_json::Value> = filtered
        .iter()
        .map(|s| {
            json!({
                "id": s.id,
                "url": s.url,
                "events": s.events,
                "namespace": s.namespace_filter,
                (field_names::NAMESPACE_FILTER): s.namespace_filter,
                (field_names::AGENT_FILTER): s.agent_filter,
                "agent_id": s.agent_filter.clone().or(s.created_by.clone()),
                (field_names::CREATED_BY): s.created_by,
                (field_names::CREATED_AT): s.created_at,
                "dispatch_count": s.dispatch_count,
                "failure_count": s.failure_count,
            })
        })
        .collect();
    let count = rows.len();
    (
        StatusCode::OK,
        Json(json!({"count": count, (field_names::SUBSCRIPTIONS): rows})),
    )
        .into_response()
}
