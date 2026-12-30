// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Postgres (`sal` / `sal-postgres`) storage paths for subscription and notify
//! HTTP handlers.

use axum::{Json, http::StatusCode, response::IntoResponse};
use chrono::Utc;
use serde_json::json;

use crate::handlers::{AppState, fanout_or_pending, store_err_to_response};
use crate::models::{ConfidenceSource, Memory, Tier, field_names};

use super::validation::SubscribeSpec;

/// Shared context for building postgres notify receipts (both dedup-hit and
/// freshly-inserted rows).
pub(super) struct NotifyReceiptCtx<'a> {
    pub(super) recipient: &'a str,
    pub(super) sender: &'a str,
    pub(super) id: &'a str,
    pub(super) title: &'a str,
    pub(super) requested_tier: Option<Tier>,
}

/// Shared L5 wrapper bridging `write_events::agent_notified_webhook_postgres`
/// to `handlers::dispatch_event_postgres` without growing `handlers/a2a.rs`.
#[cfg(feature = "sal")]
pub(crate) async fn dispatch_agent_notified_postgres(
    app: &AppState,
    ev: &crate::write_events::AgentNotified<'_>,
) {
    crate::write_events::agent_notified_webhook_postgres(ev, |event, id, ns, agent_id, details| {
        crate::handlers::dispatch_event_postgres(app, event, id, ns, agent_id, details)
    })
    .await;
}

/// #8487 — the postgres `dedup_hit` answer: 200 with the ORIGINAL row's tier
/// and timestamp (falling back to the requested tier and now when the row
/// cannot be re-read), and `dedup_hit: true`.
pub(super) async fn notify_dedup_hit(
    app: &AppState,
    ctx: &crate::store::CallerContext,
    delivery: &NotifyReceiptCtx<'_>,
) -> axum::response::Response {
    let original = app.store.get(ctx, delivery.id).await.ok();
    let fallback_tier = delivery.requested_tier.as_ref().unwrap_or(&Tier::Short);
    let fallback_at = Utc::now().to_rfc3339();
    let mut receipt = crate::mcp::notify_receipt(
        delivery.id,
        delivery.sender,
        delivery.recipient,
        &crate::inbox_namespace(delivery.recipient),
        original.as_ref().map_or(fallback_tier, |m| &m.tier),
        original
            .as_ref()
            .map_or(fallback_at.as_str(), |m| m.created_at.as_str()),
        delivery.title,
    );
    receipt[crate::mcp::DEDUP_HIT_FIELD] = json!(true);
    (StatusCode::OK, Json(receipt)).into_response()
}

/// Post-write postgres notify steps: fire subscription webhooks (#3465),
/// refetch the stored inbox row for peer fanout, and render the 201 receipt.
pub(super) async fn notify_fanout_and_receipt(
    app: &AppState,
    ctx: &crate::store::CallerContext,
    delivery: &NotifyReceiptCtx<'_>,
    payload: &str,
) -> axum::response::Response {
    // #3465 — the WAKE half already fired inside
    // `PostgresStore::notify` (so a direct SAL caller wakes its
    // recipient too). The WEBHOOK half has to run here: postgres
    // subscriptions live as `_subscriptions/<agent>` memory rows,
    // so the fan-out needs the `AppState`-scoped SAL scan — the
    // same split `create_memory_postgres` and the bulk lane already
    // have. Both halves derive the same correlation id from the row
    // id, so the two lanes name the same wake.
    let namespace = crate::inbox_namespace(delivery.recipient);
    dispatch_agent_notified_postgres(
        app,
        &crate::write_events::AgentNotified {
            recipient_agent_id: delivery.recipient,
            sender_agent_id: delivery.sender,
            inbox_row_id: delivery.id,
            namespace: &namespace,
            content: payload,
        },
    )
    .await;
    // #10795 / #10813 — bridge live `POST /api/v1/notify` into
    // `a2a_delivery_events` and the live `/api/v1/a2a/stream` SSE wake bus.
    let a2a_evt = crate::a2a::NewA2aDeliveryEvent {
        message_id: delivery.id.to_string(),
        task_id: format!("notify:{}", delivery.id),
        recipient_agent_id: delivery.recipient.to_string(),
        namespace: namespace.clone(),
        event_kind: crate::a2a::A2aDeliveryEventKind::MessageDelivered,
        created_at: crate::a2a::now_timestamp(),
    };
    crate::a2a_http::record_and_publish_delivery_event(app, &a2a_evt).await;
    // Re-fetch the just-written inbox memory so we can hand the full
    // wire-shape (id + metadata + namespace + ts) to the peers via
    // `broadcast_store_quorum`. The trait `notify()` returns only
    // the id; the row materialised on disk is what peers need to
    // mirror so the recipient's `GET /inbox` against any cluster
    // member returns the same row.
    let fanout_mem = match app.store.get(ctx, delivery.id).await {
        Ok(m) => Some(m),
        Err(e) => {
            tracing::warn!(
                "postgres notify: refetch for fanout failed for {}: {e:?} \
                 (local commit landed; sync-daemon will catch peers up)",
                delivery.id
            );
            None
        }
    };
    if let Some(mem) = fanout_mem.as_ref()
        && let Some(resp) = fanout_or_pending(app, mem).await
    {
        return resp;
    }
    let fallback_tier = delivery.requested_tier.as_ref().unwrap_or(&Tier::Short);
    let fallback_delivered_at = Utc::now().to_rfc3339();
    let receipt_mem = fanout_mem.as_ref();
    (
        StatusCode::CREATED,
        Json(crate::mcp::notify_receipt(
            delivery.id,
            delivery.sender,
            delivery.recipient,
            &namespace,
            receipt_mem.map_or(fallback_tier, |m| &m.tier),
            receipt_mem.map_or(fallback_delivered_at.as_str(), |m| m.created_at.as_str()),
            delivery.title,
        )),
    )
        .into_response()
}

/// Persist a subscription memory row on postgres and fan it out to peers.
pub(super) async fn subscribe(
    app: &AppState,
    sub_ns: String,
    kind: &str,
    spec: SubscribeSpec<'_>,
) -> axum::response::Response {
    let target = spec.target;
    // Skip registration-time SSRF validation for synthetic loopback
    // stubs (see the note where they are built: they ARE matched by
    // the dispatcher, and the dispatch-time guard refuses their
    // delivery by default). Real caller-supplied URLs still go
    // through the H11 SSRF guard here.
    if !target.url_was_synthesized
        && let Err(e) = crate::subscriptions::validate_url(&target.url)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    let sub_id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    // #932 (v0.7.0 Track D, 2026-05-20) — persist the SHA-256
    // hash of the per-subscription secret in the metadata blob
    // so `dispatch_event_postgres` can resolve it back without
    // an out-of-band sqlite lookup. The plaintext secret is
    // NEVER persisted (#-301 contract); only the SHA-256 hash
    // lands. When the operator skipped `secret` and relies on
    // the server-wide `[hooks.subscription] hmac_secret`, this
    // field is omitted and the dispatcher falls back to the
    // server-wide key per the K7 contract.
    let secret_hash_for_metadata: Option<String> = spec
        .secret
        .filter(|s| !s.is_empty())
        .map(crate::subscriptions::sha256_hex);
    let metadata = json!({
        "kind": kind,
        "agent_id": spec.caller,
        (field_names::SUBSCRIPTION_ID): sub_id,
        "url": target.url,
        "events": spec.events,
        (field_names::NAMESPACE_FILTER): target.namespace_filter,
        (field_names::AGENT_FILTER): target.agent_filter,
        "secret_hash": secret_hash_for_metadata,
        (field_names::CREATED_BY): spec.caller,
        (field_names::CREATED_AT): now,
    });
    let mem = Memory {
        id: sub_id.clone(),
        tier: Tier::Long,
        namespace: sub_ns,
        title: format!("subscription:{sub_id}"),
        content: format!(
            "subscription for {} -> {} (events={})",
            spec.caller,
            target.namespace_filter.as_deref().unwrap_or("*"),
            spec.events
        ),
        tags: vec![kind.to_owned()],
        priority: 5,
        confidence: 1.0,
        source: "subscribe".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata,
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        cid: None,
        valid_from: None,
        valid_until: None,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let ctx = crate::store::CallerContext::for_agent(spec.caller);
    let stored_id = match app.store.store(&ctx, &mem).await {
        Ok(id) => id,
        Err(e) => return store_err_to_response(e),
    };
    // Fan the freshly-persisted subscription memory out to peers
    // using the same quorum-write contract as `_agents` /
    // `_inbox` rows. On quorum miss return `202 Accepted` + `quorum_met:false`; on a network
    // error, swallow (local commit landed). Mirrors the sqlite
    // branch's `fanout_or_pending` call below.
    if let Some(resp) = fanout_or_pending(app, &mem).await {
        return resp;
    }
    (
        StatusCode::CREATED,
        Json(json!({
            "id": stored_id,
            "url": target.url,
            "events": spec.events,
            "namespace": target.namespace_filter,
            (field_names::NAMESPACE_FILTER): target.namespace_filter,
            (field_names::AGENT_FILTER): target.agent_filter,
            "agent_id": spec.caller,
            (field_names::CREATED_BY): spec.caller,
            (field_names::STORAGE_BACKEND): "postgres",
        })),
    )
        .into_response()
}

/// Remove a caller-owned subscription memory row on postgres by id or
/// namespace filter.
pub(super) async fn unsubscribe(
    app: &AppState,
    caller: &str,
    sub_ns: String,
    id: Option<String>,
    namespace: Option<String>,
) -> axum::response::Response {
    let ctx = crate::store::CallerContext::for_agent(caller);

    // Lookup the subscription memory-id via the persistent index.
    let target_id: Option<String> = if let Some(id) = id {
        Some(id)
    } else {
        let Some(ns) = namespace else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "id or (agent_id, namespace) required"})),
            )
                .into_response();
        };
        let filter = {
            let mut __f = crate::store::Filter::default();
            __f.namespace = Some(sub_ns);
            __f.limit = crate::storage::LIST_MAX_LIMIT;
            __f
        };
        match app.store.list(&ctx, &filter).await {
            Ok(rows) => rows
                .into_iter()
                .find(|m| {
                    m.metadata
                        .get(field_names::NAMESPACE_FILTER)
                        .and_then(|v| v.as_str())
                        == Some(ns.as_str())
                })
                .map(|m| {
                    m.metadata
                        .get(field_names::SUBSCRIPTION_ID)
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                        .unwrap_or(m.id)
                }),
            Err(e) => return store_err_to_response(e),
        }
    };
    match target_id {
        Some(id) => match app.store.delete(&ctx, &id).await {
            Ok(()) => (
                StatusCode::OK,
                Json(
                    json!({"id": id, "removed": true, (field_names::STORAGE_BACKEND): "postgres"}),
                ),
            )
                .into_response(),
            Err(crate::store::StoreError::NotFound { .. }) => (
                StatusCode::OK,
                Json(
                    json!({"id": id, "removed": false, (field_names::STORAGE_BACKEND): "postgres"}),
                ),
            )
                .into_response(),
            // #3407 — another agent's subscription: the ONE closed
            // refusal shape (403 `NOT_OWNER`), byte-identical to the
            // sqlite arm below. The SAL gate already logged the owner
            // to the authz trace; the caller learns that they may not,
            // never who may. (Pre-#3407 this fell through to the generic
            // memory-owner text while sqlite answered `200 removed:false`.)
            Err(crate::store::StoreError::PermissionDenied { .. }) => {
                crate::handlers::parity::owner_gate_refusal(
                    crate::errors::msg::CALLER_DOES_NOT_OWN_SUBSCRIPTION,
                    Some(caller),
                    crate::handlers::parity::RefusedResource::Subscription(&id),
                )
            }
            Err(e) => store_err_to_response(e),
        },
        None => (
            StatusCode::OK,
            Json(json!({
                "id": "",
                "removed": false,
                (field_names::STORAGE_BACKEND): "postgres",
            })),
        )
            .into_response(),
    }
}

/// List subscriptions scoped to the authenticated caller's `_subscriptions/`
/// namespace on postgres.
#[cfg(feature = "sal-postgres")]
pub(super) async fn list_subscriptions(
    app: &AppState,
    caller: &str,
    sub_ns: String,
    kind: &str,
) -> axum::response::Response {
    let ctx = crate::store::CallerContext::for_agent(caller);
    let namespaces: Vec<String> = vec![sub_ns];
    let mut rows: Vec<serde_json::Value> = Vec::new();
    for ns in namespaces {
        let filter = {
            let mut __f = crate::store::Filter::default();
            __f.namespace = Some(ns);
            __f.limit = crate::storage::LIST_MAX_LIMIT;
            __f
        };
        match app.store.list(&ctx, &filter).await {
            Ok(memories) => {
                for m in memories {
                    let meta = m.metadata;
                    if meta.get("kind").and_then(|v| v.as_str()) != Some(kind) {
                        continue;
                    }
                    let sub_id = meta
                        .get(field_names::SUBSCRIPTION_ID)
                        .cloned()
                        .unwrap_or_else(|| serde_json::Value::String(m.id.clone()));
                    rows.push(json!({
                        "id": sub_id,
                        "url": meta.get("url").cloned().unwrap_or(serde_json::Value::Null),
                        "events": meta.get("events").cloned().unwrap_or(serde_json::Value::Null),
                        "namespace": meta.get(field_names::NAMESPACE_FILTER).cloned().unwrap_or(serde_json::Value::Null),
                        (field_names::NAMESPACE_FILTER): meta.get(field_names::NAMESPACE_FILTER).cloned().unwrap_or(serde_json::Value::Null),
                        (field_names::AGENT_FILTER): meta.get(field_names::AGENT_FILTER).cloned().unwrap_or(serde_json::Value::Null),
                        "agent_id": meta.get("agent_id").cloned().unwrap_or(serde_json::Value::Null),
                        (field_names::CREATED_BY): meta.get(field_names::CREATED_BY).cloned().unwrap_or(serde_json::Value::Null),
                        (field_names::CREATED_AT): meta.get(field_names::CREATED_AT).cloned().unwrap_or(serde_json::Value::Null),
                        "dispatch_count": 0,
                        "failure_count": 0,
                    }));
                }
            }
            Err(e) => return store_err_to_response(e),
        }
    }
    let count = rows.len();
    (
        StatusCode::OK,
        Json(json!({
            "count": count,
            (field_names::SUBSCRIPTIONS): rows,
            (field_names::STORAGE_BACKEND): "postgres",
        })),
    )
        .into_response()
}

pub(super) async fn record_scan_failure_first_async(
    db_path: &std::path::Path,
    owned: &crate::subscriptions::scan_failure::OwnedFailure,
    class: &str,
) -> Option<i64> {
    let (path, owned_c, class_c) = (db_path.to_path_buf(), owned.clone(), class.to_owned());
    match tokio::task::spawn_blocking(move || {
        crate::subscriptions::scan_failure::record_scan_failure_first(
            &path,
            &owned_c.borrowed(),
            &class_c,
        )
    })
    .await
    {
        Ok(r) => r,
        Err(join) => {
            tracing::warn!("dispatch_event_postgres: scan-failure record task failed: {join}");
            None
        }
    }
}

pub(super) async fn clear_scan_failure_async(db_path: &std::path::Path, id: i64) {
    let path = db_path.to_path_buf();
    if let Err(join) = tokio::task::spawn_blocking(move || {
        crate::subscriptions::scan_failure::clear_scan_failure(&path, id);
    })
    .await
    {
        tracing::warn!("dispatch_event_postgres: record-clear task failed: {join}");
    }
}

pub(super) async fn settle_postgres(
    db_path: &std::path::Path,
    owned: &crate::subscriptions::scan_failure::OwnedFailure,
    class: &str,
    row: Option<i64>,
    attempts: usize,
) {
    let (path, owned, class) = (db_path.to_path_buf(), owned.clone(), class.to_string());
    if let Err(join) = tokio::task::spawn_blocking(move || {
        crate::subscriptions::scan_failure::settle_or_record(
            &path,
            &owned.borrowed(),
            &class,
            row,
            attempts,
        );
    })
    .await
    {
        tracing::warn!("dispatch_event_postgres: scan-failure settle task failed: {join}");
    }
}

/// Convert a scanned `_subscriptions/` memory row into a `(Subscription, secret_hash)`
/// pair when it matches the event, namespace, and agent filters.
pub(super) fn parse_matching_subscription(
    m: Memory,
    ns_prefix: &str,
    kind: &str,
    event: &str,
    namespace: &str,
    agent_id: Option<&str>,
) -> Option<(crate::subscriptions::Subscription, Option<String>)> {
    if !m.namespace.starts_with(ns_prefix) {
        return None;
    }
    let meta = &m.metadata;
    if meta.get("kind").and_then(|v| v.as_str()) != Some(kind) {
        return None;
    }
    let sub_id = meta
        .get(field_names::SUBSCRIPTION_ID)
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| m.id.clone());
    let url = meta.get("url").and_then(|v| v.as_str())?.to_string();
    let events_csv = meta
        .get("events")
        .and_then(|v| v.as_str())
        .unwrap_or("*")
        .to_string();
    let namespace_filter = meta
        .get(field_names::NAMESPACE_FILTER)
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let agent_filter = meta
        .get(field_names::AGENT_FILTER)
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let created_by = meta
        .get(field_names::CREATED_BY)
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let created_at = meta
        .get(field_names::CREATED_AT)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let secret_hash = meta
        .get("secret_hash")
        .and_then(|v| v.as_str())
        .map(str::to_string);

    // Apply the canonical filter (same predicate the sqlite path
    // uses) so dispatch surface matches across adapters.
    if !crate::subscriptions::matches_filters(
        &events_csv,
        None,
        namespace_filter.as_deref(),
        agent_filter.as_deref(),
        event,
        namespace,
        agent_id,
    ) {
        return None;
    }

    let sub = crate::subscriptions::Subscription {
        id: sub_id,
        url,
        events: events_csv,
        namespace_filter,
        agent_filter,
        created_by,
        created_at,
        dispatch_count: 0,
        failure_count: 0,
        event_types: None,
    };
    Some((sub, secret_hash))
}
