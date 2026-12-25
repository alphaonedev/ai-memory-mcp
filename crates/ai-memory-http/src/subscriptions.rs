// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Notify / subscribe / unsubscribe / list_subscriptions HTTP handlers.
//!
//! Extracted from [`super::hook_subscribers`] under issue #650 (handler
//! cap ≤1200 LOC). Handler bodies are unchanged; only the module surface
//! moved. Wire compatibility preserved via `pub use subscriptions::*` in
//! [`super`].

#![allow(clippy::too_many_lines)]

#[cfg(feature = "sal")]
#[path = "subscriptions/postgres.rs"]
pub(crate) mod postgres;
#[path = "subscriptions/sqlite.rs"]
mod sqlite;
#[path = "subscriptions/validation.rs"]
mod validation;

pub use validation::{ListSubscriptionsQuery, SubscribeBody, UnsubscribeQuery};

use crate::handlers::identity_binding::IdentityHeaders;

use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use serde::Deserialize;
use serde_json::json;

#[cfg(feature = "sal")]
use crate::models::{Memory, Tier};

use super::AppState;
#[cfg(feature = "sal")]
use super::StorageBackend;
use super::resolve_caller_agent_id;
#[cfg(feature = "sal")]
use super::store_err_to_response;

/// Namespace prefix under which subscriptions are mirrored as memories
/// (`_subscriptions/<agent_id>`). Used by the postgres dispatch path to
/// scope the subscriber lookup to a sargable namespace range.
#[cfg(feature = "sal")]
const SUBSCRIPTION_NS_PREFIX: &str = "_subscriptions/";

/// Memory `kind` marker for subscription rows (#1558 batch 6).
#[cfg(feature = "sal")]
const KIND_SUBSCRIPTION: &str = "subscription";

/// `_subscriptions/<caller>` — the per-caller subscription namespace.
/// (Single synthesis site; `SUBSCRIPTION_NS_PREFIX` above is the sargable
/// range form and is `sal`-gated, so the template stays self-contained.)
#[cfg(feature = "sal")]
fn caller_subscription_ns(caller: impl std::fmt::Display) -> String {
    format!("_subscriptions/{caller}")
}

/// Upper bound on subscription rows pulled per dispatch tick. Matches
/// the sqlite path's implicit ceiling; production deployments rarely
/// exceed dozens of subscribers.
///
/// v1.0.0 #2592 — this is a hard `LIMIT` on an `ORDER BY namespace` scan
/// with NO cursor, so past this many subscription rows the subscribers
/// sorting after the ceiling are never consulted — and because the ordering
/// is stable, the SAME tail is cut on every write, making the loss permanent
/// rather than transient. That was previously silent (no error, no metric,
/// no DLQ). It is now reported on all three surfaces by
/// [`crate::subscriptions::record_dispatch_scan_truncation`]; the ceiling
/// itself is unchanged, because raising it moves the cliff instead of
/// removing it and paging needs a cursor the SAL prefix scan does not yet
/// expose.
#[cfg(feature = "sal")]
const SUBSCRIPTION_DISPATCH_LIMIT: usize = 1000;

// --- /api/v1/notify (POST) + /api/v1/inbox (GET) ---------------------------

#[derive(Deserialize)]
pub struct NotifyBody {
    pub target_agent_id: String,
    pub title: String,
    /// Accept either `payload` (MCP tool name) or `content` (S32 scenario).
    #[serde(default)]
    pub payload: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub priority: Option<i64>,
    #[serde(default)]
    pub tier: Option<String>,
    /// Optional explicit sender id — falls back to the caller identity header.
    #[serde(default)]
    pub agent_id: Option<String>,
    /// #2122 — caller-supplied covenant clause-1 rationale
    /// (`metadata.why_trace`). Required under
    /// `AI_MEMORY_REQUIRE_WHY_TRACE=1` (the payload is caller content, so
    /// the substrate never stamps its own rationale on a notify).
    #[serde(default)]
    pub why_trace: Option<String>,
    /// #8487 — optional sender idempotency key (1-128 bytes of
    /// `[A-Za-z0-9._:-]`). A retry with the same key and content answers the
    /// first delivery with `dedup_hit: true`; the same key with different
    /// content is a 409 carrying `original_id`. Absent = today's behaviour.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

/// #8487 — the 409 for a reused idempotency key with different content.
/// Carries the original inbox row id; never echoes the key.
fn notify_idempotency_conflict(original_id: &str) -> axum::response::Response {
    let message = crate::errors::MemoryError::NotifyIdempotencyConflict {
        original_id: original_id.to_owned(),
    }
    .message();
    (
        StatusCode::CONFLICT,
        Json(json!({"error": message, "original_id": original_id})),
    )
        .into_response()
}

pub async fn notify(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<NotifyBody>,
) -> impl IntoResponse {
    crate::write_events::ensure_store_notify_hooks_installed();
    let Some(payload) = body.payload.or(body.content) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "payload or content is required"})),
        )
            .into_response();
    };
    // #901 (security-high, 2026-05-19) — sibling of #874. Authenticate
    // via caller identity header ONLY; the body-supplied `agent_id` is
    // caller-controlled and was the cross-tenant spoof vector. The
    // body value is now a refinement that must MATCH the authenticated
    // caller, else 403.
    let sender = match resolve_caller_agent_id(None, &headers, None) {
        Ok(id) => id,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response();
        }
    };
    if let Some(claimed) = body.agent_id.as_deref()
        && claimed != sender
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": crate::errors::msg::AGENT_ID_BODY_MISMATCH})),
        )
            .into_response();
    }
    // #10830 (`S3-P1-1`) — HTTP `POST /api/v1/notify` carries no caller
    // Ed25519 signature; refuse under `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1` / `asi-hard`.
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

    // v1.0.0 batch-2 (cross-backend parity) — normalize the caller-supplied
    // priority ONCE, ABOVE the backend branch, through the shared
    // `crate::models::normalize_priority` SSOT, exactly as the `tier` field
    // below routes through the canonical `Tier::from_str` SSOT (#1432).
    let priority = body.priority.map(crate::models::normalize_priority);

    // #4338 — validate the recipient ONCE, above the backend branch, with the
    // shared validator, so sqlite and postgres answer an invalid target with
    // the identical 400 body before any quota charge, write or wake. The
    // value is never echoed.
    if let Err(e) = crate::validate::validate_notify_target(&body.target_agent_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }

    // #8487 — validate the idempotency key ONCE, above the backend branch,
    // before any quota charge or write; the error never echoes the key.
    let idempotency_key = match body
        .idempotency_key
        .as_deref()
        .map(crate::notify_dedup::validate_idempotency_key)
        .transpose()
    {
        Ok(k) => k,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": e.to_string()})),
            )
                .into_response();
        }
    };

    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        // v0.7.0 F-C6 fix (issue #1432) + v1.0.0 #3130 — fail closed on an
        // unrecognised `tier` via the canonical `Tier::parse_optional` SSOT,
        // matching the sqlite branch and MCP `memory_notify`.
        let resolved_tier = match Tier::parse_optional(body.tier.as_deref()) {
            Ok(t) => t,
            Err(e) => {
                return (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response();
            }
        };
        let ctx = crate::store::CallerContext::for_agent(&sender);
        let outcome = match app
            .store
            .notify_outcome(
                &ctx,
                &body.target_agent_id,
                &body.title,
                &payload,
                priority,
                resolved_tier.as_ref(),
                body.why_trace.as_deref(),
                idempotency_key.as_deref(),
            )
            .await
        {
            Ok(o) => o,
            Err(crate::store::StoreError::Conflict { id }) if idempotency_key.is_some() => {
                return notify_idempotency_conflict(&id);
            }
            Err(e) => return store_err_to_response(e),
        };
        let receipt_ctx = postgres::NotifyReceiptCtx {
            recipient: &body.target_agent_id,
            sender: &sender,
            id: &outcome.id,
            title: &body.title,
            requested_tier: resolved_tier,
        };
        if outcome.dedup_hit {
            // #8487 — answered from the original delivery: no wake, no
            // webhook, no fanout (the original already did all three).
            return postgres::notify_dedup_hit(&app, &ctx, &receipt_ctx).await;
        }
        return postgres::notify_fanout_and_receipt(&app, &ctx, &receipt_ctx, &payload).await;
    }

    match sqlite::notify(
        &app,
        sqlite::NotifySqliteParams {
            sender: &sender,
            recipient: body.target_agent_id,
            title: body.title,
            payload,
            priority,
            tier: body.tier,
            why_trace: body.why_trace,
            idempotency_key: idempotency_key.as_deref(),
        },
    )
    .await
    {
        sqlite::NotifySqliteOutcome::Conflict { original_id } => {
            notify_idempotency_conflict(&original_id)
        }
        sqlite::NotifySqliteOutcome::Response(resp) => resp,
    }
}

// --- /api/v1/subscriptions (POST / DELETE / GET) ---------------------------
//
// Two shapes are supported. The webhook shape from the MCP tool
// (`{url, events, secret, namespace_filter, agent_filter}`) is the primary
// contract. Scenario S33 uses a lighter shape (`{agent_id, namespace}`) to
// express "subscribe this agent to a namespace". We accept both: when a
// namespace is supplied without a URL we synthesize an internal loopback URL
// (`https://localhost/_ns/<agent_id>/<namespace>` — https since #3705: no
// plaintext URL is accepted anywhere, synthetic or not) that passes validation
// and sets `agent_filter`/`namespace_filter` accordingly.

pub async fn subscribe(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<SubscribeBody>,
) -> impl IntoResponse {
    // #901 (security-high, 2026-05-19) — sibling of #874. Header-only auth;
    // body.agent_id (if present) must match the authenticated caller.
    let caller = match resolve_caller_agent_id(None, &headers, None) {
        Ok(id) => id,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response();
        }
    };
    if let Some(claimed) = body.agent_id.as_deref()
        && claimed != caller
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": crate::errors::msg::AGENT_ID_BODY_MISMATCH})),
        )
            .into_response();
    }
    // #3775 — a subscription is a durable OWNER-bound registration: a
    // per-request `anonymous:req-<uuid8>` principal cannot resolve on later
    // requests, so refuse with 403 `IDENTITY_REQUIRED` before the backend
    // branch so sqlite and postgres answer byte-identically.
    if crate::identity::is_anonymous_request_id(&caller) {
        tracing::warn!(
            target: super::AUTHZ_TRACE_TARGET,
            "POST /subscriptions 403: no X-Agent-Id asserted (anonymous principal {caller}); a subscription needs a resolvable owner"
        );
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": crate::errors::msg::SUBSCRIBE_REQUIRES_IDENTITY,
                "code": crate::errors::error_codes::IDENTITY_REQUIRED,
            })),
        )
            .into_response();
    }

    // R3-S1.HMAC (v0.7.0 fix campaign 2026-05-13): refuse to register a
    // subscription when neither a per-subscription `secret` nor a
    // server-wide `[hooks.subscription] hmac_secret` is configured.
    if body.secret.as_deref().is_none_or(str::is_empty)
        && crate::config::active_hooks_hmac_secret().is_none()
    {
        return validation::hmac_secret_missing_response();
    }

    let target = match validation::resolve_subscribe_target(
        &caller,
        body.url,
        body.namespace,
        body.namespace_filter,
        body.agent_filter,
    ) {
        Ok(t) => t,
        Err(resp) => return resp,
    };

    let spec = validation::SubscribeSpec {
        caller: &caller,
        events: body.events.unwrap_or_else(|| "*".to_string()),
        secret: body.secret.as_deref(),
        target,
    };

    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let sub_ns = caller_subscription_ns(&caller);
        return postgres::subscribe(&app, sub_ns, KIND_SUBSCRIPTION, spec).await;
    }

    sqlite::subscribe(&app, spec).await
}

pub async fn unsubscribe(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Query(q): Query<UnsubscribeQuery>,
) -> impl IntoResponse {
    // #2096 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the caller-scoped subscription delete below.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "unsubscribe",
    ) {
        return resp;
    }
    // #870 / #874 — authenticate via header only; never trust `q.agent_id`
    // as identity. Query `agent_id` degrades to a refinement that must match
    // the authenticated caller (mismatch = 403) on both backends.
    let caller = match resolve_caller_agent_id(None, &headers, None) {
        Ok(id) => id,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response();
        }
    };
    if let Some(claimed) = q.agent_id.as_deref()
        && claimed != caller
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": crate::errors::msg::AGENT_ID_QUERY_MISMATCH})),
        )
            .into_response();
    }

    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let sub_ns = caller_subscription_ns(&caller);
        return postgres::unsubscribe(&app, &caller, sub_ns, q.id, q.namespace).await;
    }

    // Prefer explicit id. If absent, dispatch by (agent_id, namespace) for S33.
    if let Some(id) = q.id {
        return sqlite::unsubscribe_by_id(&app, &caller, id).await;
    }
    let Some(ns) = q.namespace else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "id or (agent_id, namespace) required"})),
        )
            .into_response();
    };
    sqlite::unsubscribe_by_namespace(&app, &caller, ns).await
}

pub async fn list_subscriptions(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Query(q): Query<ListSubscriptionsQuery>,
) -> impl IntoResponse {
    // #2096 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the caller-scoped subscription listing below.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "list_subscriptions",
    ) {
        return resp;
    }
    // #872 / #874 — authenticate via header only; query `agent_id` is a
    // refinement that must match the authenticated caller, else 403.
    let caller = match resolve_caller_agent_id(None, &headers, None) {
        Ok(id) => id,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response();
        }
    };
    if let Some(claimed) = q.agent_id.as_deref()
        && claimed != caller
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": crate::errors::msg::AGENT_ID_QUERY_MISMATCH})),
        )
            .into_response();
    }

    // #872 — always scope to the authenticated caller's namespace.
    #[cfg(feature = "sal-postgres")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let sub_ns = caller_subscription_ns(&caller);
        return postgres::list_subscriptions(&app, &caller, sub_ns, KIND_SUBSCRIPTION).await;
    }

    sqlite::list_subscriptions(&app, &caller).await
}

/// #932 (v0.7.0 Track D, 2026-05-20) — postgres-backed webhook
/// dispatch.
///
/// The sqlite path runs `subscriptions::dispatch_event_with_details`
/// which queries the `subscriptions` table via the shared
/// `Mutex<Connection>`. On postgres-backed daemons that table is
/// EMPTY — subscriptions land as memory rows in
/// `_subscriptions/<agent_id>` via the SAL store (see `subscribe`
/// above).
///
/// This helper walks `_subscriptions/<*>` rows across every tenant
/// (using `for_admin`/`bypass_visibility=true` so visibility doesn't
/// drop cross-tenant subscribers — same as the sqlite dispatch which
/// passes `None` as the caller_agent_id scope), reshapes each row
/// into a `Subscription` struct, resolves the secret_hash from the
/// memory's metadata, and feeds the canonical
/// `subscriptions::dispatch_event_to_subs` worker pool.
///
/// Fire-and-forget — never panics, errors logged at warn / debug.
#[cfg(feature = "sal")]
pub async fn dispatch_event_postgres(
    app: &AppState,
    event: &str,
    memory_id: &str,
    namespace: &str,
    agent_id: Option<&str>,
    details: Option<serde_json::Value>,
) {
    // Cross-tenant view: subscription dispatch needs the full subscriber
    // population, not just the caller's. `for_admin` bypasses the
    // scope=private filter so a tenant's collective-scope event can fire
    // every matching subscriber's hook regardless of which tenant
    // registered it. The cross-tenant authorization gate lives at the
    // wire surface (subscribe/list/unsubscribe handlers).
    let ctx =
        crate::store::CallerContext::for_admin(crate::identity::sentinels::SUBSCRIPTION_DISPATCH);

    // Fetch LIMIT+1 so an exactly-full population is distinguishable
    // from a cut (Fable #3242 item 2). A single `LIMIT N` returning N
    // cannot tell "exactly N" from "N+ more".
    let fetch_limit = SUBSCRIPTION_DISPATCH_LIMIT.saturating_add(1);
    // v1.0.0 #7366/#7499/#7500: one inline attempt. A failure is recorded
    // durably BEFORE any retry (so a cancelled request future or a process
    // exit never loses the event), then the RETRY_BACKOFFS ladder runs on a
    // bounded detached task, never on this request future.
    let first = app
        .store
        .list_by_namespace_prefix(&ctx, SUBSCRIPTION_NS_PREFIX, fetch_limit)
        .await;
    let memories = match first {
        Ok(rows) => rows,
        Err(e) => {
            postgres_lookup_failed(app, event, memory_id, namespace, agent_id, details, e).await;
            return;
        }
    };
    dispatch_scanned_postgres(
        app, event, memory_id, namespace, agent_id, details, memories,
    )
    .await;
}

/// The first prefix scan failed (#7499, #7500): record the event, then hand
/// the retry ladder to a bounded detached task.
#[cfg(feature = "sal")]
async fn postgres_lookup_failed(
    app: &AppState,
    event: &str,
    memory_id: &str,
    namespace: &str,
    agent_id: Option<&str>,
    details: Option<serde_json::Value>,
    e: crate::store::StoreError,
) {
    use crate::subscriptions::scan_failure as sf;
    let sqlstate = match &e {
        crate::store::StoreError::BackendUnavailable { sqlstate, .. } => sqlstate.clone(),
        _ => None,
    };
    let class = sf::classify_sqlstate(sqlstate.as_deref());
    tracing::warn!(
        error_class = %class,
        "dispatch_event_postgres: SAL prefix-list failed: {e}; \
         recording to the DLQ before the retry ladder (#7499)"
    );
    let db_path = {
        let lock = app.db.lock().await;
        lock.1.clone()
    };
    let owned = sf::OwnedFailure::new(event, memory_id, namespace, agent_id, details);
    // `#10830` (`PERF/DIST-P2-4`) — mirror settled scan failures to the SAL
    // `subscription_dlq` surface ONLY when the failure actually settles (no
    // retry slot, shutdown, or retry ladder exhaustion), avoiding stale PG DLQ
    // rows whenever a transient lookup recovers on retry.
    let mirror_sal_dlq = |store: std::sync::Arc<dyn crate::store::MemoryStore>,
                          ev: String,
                          mid: String,
                          ns: String,
                          aid: Option<String>,
                          err_class: String,
                          retries: i32| async move {
        let now_ts = chrono::Utc::now().to_rfc3339();
        let sal_ctx = crate::store::CallerContext::for_admin(
            crate::identity::sentinels::SUBSCRIPTION_DISPATCH,
        );
        let payload_json = serde_json::json!({
            "event": ev,
            "memory_id": mid,
            "namespace": ns,
            "agent_id": aid,
        })
        .to_string();
        let corr_id = uuid::Uuid::now_v7().to_string();
        if let Err(err) = store
            .record_subscription_dlq(
                &sal_ctx,
                crate::subscriptions::scan_failure::DISPATCH_SCAN_FAILED_SUB_ID,
                &corr_id,
                &ev,
                &payload_json,
                retries,
                &err_class,
                &now_ts,
                &now_ts,
            )
            .await
        {
            tracing::warn!(
                error = %err,
                "failed to mirror settled subscription scan failure to SAL subscription_dlq (#10830)"
            );
        }
    };
    let row = postgres::record_scan_failure_first_async(&db_path, &owned, &class).await;
    let Some(slot) = sf::take_slot() else {
        postgres::settle_postgres(&db_path, &owned, &class, row, 1).await;
        mirror_sal_dlq(
            std::sync::Arc::clone(&app.store),
            event.to_string(),
            memory_id.to_string(),
            namespace.to_string(),
            agent_id.map(str::to_string),
            class.clone(),
            1,
        )
        .await;
        return;
    };
    if app.runtime.shutdown_token.is_cancelled() {
        postgres::settle_postgres(&db_path, &owned, &class, row, 1).await;
        mirror_sal_dlq(
            std::sync::Arc::clone(&app.store),
            event.to_string(),
            memory_id.to_string(),
            namespace.to_string(),
            agent_id.map(str::to_string),
            class.clone(),
            1,
        )
        .await;
        return;
    }
    let app_for_task = app.clone();
    // `#10830` (`PERF-P0-4`) — track PG webhook scan retries under
    // `DispatchInFlightGuard` (awaited by `drain_dispatches_with_report` under
    // its 30s webhook drain budget rather than the 5s `background_tasks` gate
    // which would prematurely time out multi-step retry ladders).
    let in_flight = crate::subscriptions::DispatchInFlightGuard::new();
    let _handle = tokio::spawn(async move {
        let _in_flight = in_flight;
        let _slot = slot;
        let app = app_for_task;
        let ctx = crate::store::CallerContext::for_admin(
            crate::identity::sentinels::SUBSCRIPTION_DISPATCH,
        );
        let fetch_limit = SUBSCRIPTION_DISPATCH_LIMIT.saturating_add(1);
        let retried =
            sf::retry_after_failure_async(crate::subscriptions::RETRY_BACKOFFS, e, || {
                app.store
                    .list_by_namespace_prefix(&ctx, SUBSCRIPTION_NS_PREFIX, fetch_limit)
            })
            .await;
        match retried {
            Ok(rows) => {
                let f = owned.borrowed();
                dispatch_scanned_postgres(
                    &app,
                    f.event,
                    f.memory_id,
                    f.namespace,
                    f.agent_id,
                    f.details.cloned(),
                    rows,
                )
                .await;
                // Dispatched first, then the record goes (#7498).
                if let Some(id) = row {
                    postgres::clear_scan_failure_async(&db_path, id).await;
                }
            }
            Err(_) => {
                let attempts = sf::lookup_attempts();
                postgres::settle_postgres(&db_path, &owned, &class, row, attempts).await;
                let f = owned.borrowed();
                mirror_sal_dlq(
                    std::sync::Arc::clone(&app.store),
                    f.event.to_string(),
                    f.memory_id.to_string(),
                    f.namespace.to_string(),
                    f.agent_id.map(str::to_string),
                    class,
                    i32::try_from(attempts).unwrap_or(i32::MAX),
                )
                .await;
            }
        }
    });
}

/// Everything `dispatch_event_postgres` does once the prefix scan returned.
#[cfg(feature = "sal")]
async fn dispatch_scanned_postgres(
    app: &AppState,
    event: &str,
    memory_id: &str,
    namespace: &str,
    agent_id: Option<&str>,
    details: Option<serde_json::Value>,
    memories: Vec<Memory>,
) {
    // v1.0.0 #2592 — the scan came back PAST the ceiling, so it was cut
    // and an unknown number of subscribers sorting after it were never
    // consulted. Report BEFORE the filter loop and before the zero-match
    // early return: the truncated tail may be exactly where the matching
    // subscribers were, so "matched zero subscribers" is not evidence
    // that nothing was lost.
    let truncated = memories.len() > SUBSCRIPTION_DISPATCH_LIMIT;
    let memories = if truncated {
        memories
            .into_iter()
            .take(SUBSCRIPTION_DISPATCH_LIMIT)
            .collect()
    } else {
        memories
    };
    if truncated {
        let db_path = {
            let lock = app.db.lock().await;
            lock.1.clone()
        };
        let (event, memory_id, namespace) = (
            event.to_string(),
            memory_id.to_string(),
            namespace.to_string(),
        );
        let scanned = SUBSCRIPTION_DISPATCH_LIMIT;
        // Fable #3242 item 3: do not swallow the join error — a failed
        // reporter would restore the silent cliff.
        match tokio::task::spawn_blocking(move || {
            crate::subscriptions::record_dispatch_scan_truncation(
                &db_path,
                &event,
                &memory_id,
                &namespace,
                scanned,
                SUBSCRIPTION_DISPATCH_LIMIT,
            );
        })
        .await
        {
            Ok(()) => {}
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "dispatch_event_postgres: truncation reporter task failed (#2592)"
                );
            }
        }
    }

    let mut matching: Vec<(crate::subscriptions::Subscription, Option<String>)> = Vec::new();
    for m in memories {
        if let Some(entry) = postgres::parse_matching_subscription(
            m,
            SUBSCRIPTION_NS_PREFIX,
            KIND_SUBSCRIPTION,
            event,
            namespace,
            agent_id,
        ) {
            matching.push(entry);
        }
    }

    if matching.is_empty() {
        tracing::debug!(
            "dispatch_event_postgres: event={event} ns={namespace} \
             matched zero subscribers (post-#932 dispatch path)"
        );
        return;
    }
    let n_matched = matching.len();
    tracing::debug!(
        "dispatch_event_postgres: event={event} ns={namespace} \
         dispatching to {n_matched} subscriber(s) via SAL"
    );

    // Resolve the audit sqlite path via the shared db_state. Postgres
    // daemons still keep a sqlite scratch DB for federation/governance
    // state — audit rows + DLQ + dispatch counters still land there.
    let db_path = {
        let lock = app.db.lock().await;
        lock.1.clone()
    };

    crate::subscriptions::dispatch_event_to_subs(
        matching, event, memory_id, namespace, agent_id, &db_path, details,
    );
}
