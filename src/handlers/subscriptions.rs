// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Notify / subscribe / unsubscribe / list_subscriptions HTTP handlers.
//!
//! Extracted from [`super::hook_subscribers`] under issue #650 (handler
//! cap ≤1200 LOC). Handler bodies are unchanged; only the module surface
//! moved. Wire compatibility preserved via `pub use subscriptions::*` in
//! [`super`].

#![allow(clippy::too_many_lines)]

use crate::handlers::identity_binding::IdentityHeaders;

use crate::models::field_names;
use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use serde::Deserialize;
use serde_json::json;

use crate::db;
#[cfg(feature = "sal")]
use crate::models::{ConfidenceSource, Memory, Tier};
#[cfg(feature = "sal")]
use chrono::Utc;

use super::AppState;
#[cfg(feature = "sal")]
use super::StorageBackend;
#[cfg(feature = "sal")]
use super::store_err_to_response;
use super::{fanout_or_pending, resolve_caller_agent_id};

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
    /// Optional explicit sender id — falls back to `X-Agent-Id` header.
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

/// #8487 — the postgres `dedup_hit` answer: 200 with the ORIGINAL row's tier
/// and timestamp (falling back to the requested tier and now when the row
/// cannot be re-read), and `dedup_hit: true`.
#[cfg(feature = "sal")]
async fn notify_dedup_hit_postgres(
    app: &AppState,
    ctx: &crate::store::CallerContext,
    target: &str,
    sender: &str,
    id: &str,
    title: &str,
    requested_tier: Option<Tier>,
) -> axum::response::Response {
    let original = app.store.get(ctx, id).await.ok();
    let fallback_tier = requested_tier.unwrap_or(Tier::Short);
    let fallback_at = Utc::now().to_rfc3339();
    let mut receipt = crate::mcp::notify_receipt(
        id,
        sender,
        target,
        &crate::inbox_namespace(target),
        original.as_ref().map_or(&fallback_tier, |m| &m.tier),
        original
            .as_ref()
            .map_or(fallback_at.as_str(), |m| m.created_at.as_str()),
        title,
    );
    receipt[crate::mcp::DEDUP_HIT_FIELD] = json!(true);
    (StatusCode::OK, Json(receipt)).into_response()
}

pub async fn notify(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<NotifyBody>,
) -> impl IntoResponse {
    let Some(payload) = body.payload.or(body.content) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "payload or content is required"})),
        )
            .into_response();
    };
    // #901 (security-high, 2026-05-19) — sibling of #874. Authenticate
    // via X-Agent-Id header ONLY; the body-supplied `agent_id` is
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

    // v0.7.0 fold-A2A1.1 (#700, F-A2A1.1) — postgres-backed daemons
    // route through the SAL `notify` trait method AND fan the resulting
    // inbox memory out to peers via the same quorum-write contract the
    // sqlite branch already uses below. Federation fanout is now backend-
    // blind: `broadcast_store_quorum` takes a `Memory` + `FederationConfig`
    // and HTTP-POSTs to each peer's `sync_push` regardless of where the
    // local row was persisted. Cross-namespace subscription dispatch
    // is achieved by writing the subscription memory itself through the
    // shared store (see `subscribe` below) so subscribers on every peer
    // see the same `_subscriptions/<aid>` namespace.
    // v1.0.0 batch-2 (cross-backend parity) — normalize the caller-supplied
    // priority ONCE, ABOVE the backend branch, through the shared
    // `crate::models::normalize_priority` SSOT, exactly as the `tier` field
    // below routes through the canonical `Tier::from_str` SSOT (#1432).
    //
    // Pre-fix the two branches disagreed on the SAME request: the sqlite branch
    // clamped into `[1, 10]` via `mcp::handle_notify`, while the postgres branch
    // used `i32::try_from(p).ok()` — which silently DROPPED an out-of-`i32`
    // priority to the SAL default 5 (sqlite stored 10) and never clamped an
    // in-`i32` but out-of-band value like 50 (sqlite stored 10, postgres stored
    // 50, outside the documented domain). Identical request, different durable
    // row, depending on the backend. Both branches now see the same value; the
    // sqlite path's own clamp is idempotent over it, so sqlite behaviour is
    // unchanged and postgres is brought onto the documented domain.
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
        let priority_i32 = priority;
        // Canonical wire deserializer for the HTTP `tier` field — the
        // raw string literals here pair byte-for-byte with
        // v0.7.0 F-C6 fix (issue #1432): route through the canonical
        // `Tier::from_str` SSOT at `src/models/memory.rs:395`. The prior
        // inline parser duplicated the match body; routing through the
        // const SSOT means future Tier variants land in one place.
        // v1.0.0 #3130 — FAIL CLOSED on an unrecognised `tier`, matching
        // the sqlite branch below (which forwards the raw string to
        // `handle_notify`, whose parse has been strict since #1432) and
        // the MCP `memory_notify` surface. Silently dropping it wrote the
        // notify at the backend default tier while reporting the caller's
        // requested one.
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
                priority_i32,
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
        let new_id = outcome.id;
        if outcome.dedup_hit {
            // #8487 — answered from the original delivery: no wake, no
            // webhook, no fanout (the original already did all three).
            return notify_dedup_hit_postgres(
                &app,
                &ctx,
                &body.target_agent_id,
                &sender,
                &new_id,
                &body.title,
                resolved_tier,
            )
            .await;
        }
        // #3465 — the WAKE half already fired inside
        // `PostgresStore::notify` (so a direct SAL caller wakes its
        // recipient too). The WEBHOOK half has to run here: postgres
        // subscriptions live as `_subscriptions/<agent>` memory rows,
        // so the fan-out needs the `AppState`-scoped SAL scan — the
        // same split `create_memory_postgres` and the bulk lane already
        // have. Both halves derive the same correlation id from the row
        // id, so the two lanes name the same wake.
        crate::write_events::agent_notified_webhook_postgres(
            &app,
            &crate::write_events::AgentNotified {
                recipient_agent_id: &body.target_agent_id,
                sender_agent_id: &sender,
                inbox_row_id: &new_id,
                namespace: &crate::inbox_namespace(&body.target_agent_id),
                content: &payload,
            },
        )
        .await;
        // Re-fetch the just-written inbox memory so we can hand the full
        // wire-shape (id + metadata + namespace + ts) to the peers via
        // `broadcast_store_quorum`. The trait `notify()` returns only
        // the id; the row materialised on disk is what peers need to
        // mirror so the recipient's `GET /inbox` against any cluster
        // member returns the same row.
        let fanout_mem = match app.store.get(&ctx, &new_id).await {
            Ok(m) => Some(m),
            Err(e) => {
                tracing::warn!(
                    "postgres notify: refetch for fanout failed for {new_id}: {e:?} \
                     (local commit landed; sync-daemon will catch peers up)"
                );
                None
            }
        };
        if let Some(mem) = fanout_mem.as_ref()
            && let Some(resp) = fanout_or_pending(&app, mem).await
        {
            return resp;
        }
        let namespace = crate::inbox_namespace(&body.target_agent_id);
        let fallback_tier = resolved_tier.unwrap_or(Tier::Short);
        let fallback_delivered_at = Utc::now().to_rfc3339();
        let receipt_mem = fanout_mem.as_ref();
        return (
            StatusCode::CREATED,
            Json(crate::mcp::notify_receipt(
                &new_id,
                &sender,
                &body.target_agent_id,
                &namespace,
                receipt_mem.map_or(&fallback_tier, |m| &m.tier),
                receipt_mem.map_or(fallback_delivered_at.as_str(), |m| m.created_at.as_str()),
                &body.title,
            )),
        )
            .into_response();
    }

    let mut params = json!({
        (field_names::TARGET_AGENT_ID): body.target_agent_id,
        "title": body.title,
        "payload": payload,
    });
    if let Some(p) = priority {
        params["priority"] = json!(p);
    }
    if let Some(t) = body.tier {
        params["tier"] = json!(t);
    }
    // #2122 — thread the caller's covenant clause-1 rationale through to
    // the MCP notify handler (parity with the postgres SAL branch above).
    if let Some(wt) = body.why_trace {
        params[crate::storage::META_KEY_WHY_TRACE] = json!(wt);
    }
    if let Some(k) = idempotency_key.as_deref() {
        params[crate::notify_dedup::IDEMPOTENCY_KEY_PARAM] = json!(k);
    }

    let lock = app.db.lock().await;
    let resolved_ttl = lock.2.clone();
    // #3579: pass the independently resolved HTTP sender directly. The MCP
    // client-name ladder would synthesize a different principal or select the
    // daemon's ambient identity. Validation, quota, receipt and write events
    // remain shared with MCP; the PostgreSQL arm uses the same resolved sender.
    let db_path = lock.1.clone();
    let result =
        crate::mcp::handle_notify_as_sender(&lock.0, &db_path, &params, &resolved_ttl, &sender);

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
        Ok(v) if dedup_hit => (StatusCode::OK, Json(v)).into_response(),
        Err(crate::errors::MemoryError::NotifyIdempotencyConflict { original_id }) => {
            notify_idempotency_conflict(&original_id)
        }
        Ok(v) => {
            if let Some(mem) = fanout_mem
                && let Some(resp) = fanout_or_pending(&app, &mem).await
            {
                return resp;
            }
            (StatusCode::CREATED, Json(v)).into_response()
        }
        // #851 / #3579: typed helper errors can still contain raw database
        // text. Keep the existing opaque 400 wire response and unprefixed log.
        Err(e) => super::bad_request_opaque("notify handler error", &e.message()),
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
// and sets `agent_filter`/`namespace_filter` accordingly. This lets S33 round-
// trip without needing a separate subscriptions table.

#[derive(Deserialize)]
pub struct SubscribeBody {
    /// Webhook URL — required for the MCP contract, optional for the S33
    /// namespace-subscription shape.
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub events: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub namespace_filter: Option<String>,
    #[serde(default)]
    pub agent_filter: Option<String>,
    /// S33 shape: caller-supplied namespace to track.
    #[serde(default)]
    pub namespace: Option<String>,
    /// Optional explicit subscriber id.
    #[serde(default)]
    pub agent_id: Option<String>,
}

pub async fn subscribe(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<SubscribeBody>,
) -> impl IntoResponse {
    // #901 (security-high, 2026-05-19) — sibling of #874. The pre-#901
    // path trusted body.agent_id as identity, allowing webhook-hijack
    // by an attacker registering hooks under another agent's name.
    // Header-only auth now; body.agent_id (if present) must match the
    // authenticated caller.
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
    // #3775 — a subscription is a durable OWNER-bound registration: `created_by`
    // is the caller, and `list` / `unsubscribe` are scoped to the caller
    // (#870 / #874 / #3407). A per-request `anonymous:req-<uuid8>` principal
    // is fresh on every request, so an anonymous create would store an owner
    // that no later request — not even the creator's next one — can resolve:
    // the webhook could never be listed or removed through the API, while the
    // #3407 owner gate on DELETE (correctly) refuses everyone. The ONE
    // predicate (`identity::is_anonymous_request_id`, also behind
    // `Authority::is_anonymous`) decides here, BEFORE the backend branch, so
    // sqlite and postgres answer byte-identically. Closed shape: 403
    // `{error, code: IDENTITY_REQUIRED}` — no row exists yet, so this is not
    // the `NOT_OWNER` cross-owner refusal (#3426).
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
    // Previously the dispatch loop silently delivered unsigned bodies
    // when no key was available (subscriptions.rs:600-606), which
    // overstates the "HMAC non-optional" guarantee documented for
    // Bucket-3 receivers. This is a deliberate behaviour break:
    // operators upgrading from <=v0.6 must either supply a per-sub
    // secret or configure the process-wide override before
    // subscribing.
    if body.secret.as_deref().is_none_or(str::is_empty)
        && crate::config::active_hooks_hmac_secret().is_none()
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "HMAC secret required: configure per-subscription `hmac_secret` or server-wide `[security] hmac_secret`",
                "hint": "Pass `secret: <value>` in the subscribe request body, OR set [hooks.subscription] hmac_secret in the daemon config. \
                        Unsigned subscription dispatch was disabled in v0.7.0 (fix campaign R3-S1.HMAC, 2026-05-13)."
            })),
        )
            .into_response();
    }

    // Rewrite S33's `{agent_id, namespace}` body into the webhook shape.
    let mut url_was_synthesized = false;
    // Suppress dead-code lint when sal feature is off (the variable is
    // only consulted inside the postgres-dispatch branch below).
    let _ = &url_was_synthesized;
    let (url, namespace_filter, agent_filter) = if let Some(u) = body.url {
        (u, body.namespace_filter, body.agent_filter)
    } else {
        let Some(ns) = body.namespace.clone() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "url or namespace is required"})),
            )
                .into_response();
        };
        // Synthetic loopback URL — round-trips the (agent_id, namespace)
        // pair through the wire shape. It is NOT excluded from dispatch:
        // the row is stored as an ordinary subscription with no marker,
        // and `dispatch_event_postgres` matches and enqueues it like any
        // other. Delivery to `https://localhost/...` is then refused by
        // the dispatch-time SSRF guard and recorded as a failed delivery
        // (DLQ reason `DNS_SSRF_REJECTED`), unless the operator enabled
        // `allow_loopback_webhooks`, in which case a localhost POST is
        // attempted. We mark it so the REGISTRATION-time SSRF guard can
        // skip the loopback rejection — H11's allow_loopback_webhooks knob
        // gates real callers, not internally-synthesized stubs.
        // The assignment is unused under default features (the reader
        // is `#[cfg(feature = "sal")]`-gated); allow the unused-assignment
        // warning specifically.
        #[allow(unused_assignments)]
        {
            url_was_synthesized = true;
        }
        let synthetic = format!("https://localhost/_ns/{caller}/{ns}");
        (
            synthetic,
            Some(ns),
            body.agent_filter.or_else(|| Some(caller.clone())),
        )
    };

    let events = body.events.unwrap_or_else(|| "*".to_string());

    // v0.7.0 fold-A2A1.1 (#700, F-A2A1.1) — postgres-backed daemons
    // persist subscriptions as memories under `_subscriptions/<agent_id>`
    // AND fan the subscription memory out to peers via the same quorum
    // contract the sqlite branch uses for `_agents` rows. This is what
    // makes K7-style cross-namespace event-type registration work on
    // postgres: a subscriber attached on peer-A becomes immediately
    // visible on peer-B's `_subscriptions/<aid>` namespace via the
    // sync_push receiver, so an event dispatched on peer-B matches the
    // subscription registered on peer-A. Historical replay via
    // `memory_subscription_replay` then operates on the unified store
    // — the dispatcher reads the same memory row regardless of which
    // peer originated the subscription.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        // Skip registration-time SSRF validation for synthetic loopback
        // stubs (see the note where they are built: they ARE matched by
        // the dispatcher, and the dispatch-time guard refuses their
        // delivery by default). Real caller-supplied URLs still go
        // through the H11 SSRF guard here.
        if !url_was_synthesized && let Err(e) = crate::subscriptions::validate_url(&url) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": e.to_string()})),
            )
                .into_response();
        }
        let sub_id = uuid::Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let ns = caller_subscription_ns(&caller);
        // #932 (v0.7.0 Track D, 2026-05-20) — persist the SHA-256
        // hash of the per-subscription secret in the metadata blob
        // so `dispatch_event_postgres` can resolve it back without
        // an out-of-band sqlite lookup. The plaintext secret is
        // NEVER persisted (#-301 contract); only the SHA-256 hash
        // lands. When the operator skipped `secret` and relies on
        // the server-wide `[hooks.subscription] hmac_secret`, this
        // field is omitted and the dispatcher falls back to the
        // server-wide key per the K7 contract.
        let secret_hash_for_metadata: Option<String> = body
            .secret
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(crate::subscriptions::sha256_hex);
        let metadata = json!({
            "kind": KIND_SUBSCRIPTION,
            "agent_id": caller,
            (field_names::SUBSCRIPTION_ID): sub_id,
            "url": url,
            "events": events,
            (field_names::NAMESPACE_FILTER): namespace_filter,
            (field_names::AGENT_FILTER): agent_filter,
            "secret_hash": secret_hash_for_metadata,
            (field_names::CREATED_BY): caller,
            (field_names::CREATED_AT): now,
        });
        let mem = Memory {
            id: sub_id.clone(),
            tier: Tier::Long,
            namespace: ns,
            title: format!("subscription:{sub_id}"),
            content: format!(
                "subscription for {caller} -> {} (events={events})",
                namespace_filter.as_deref().unwrap_or("*")
            ),
            tags: vec![KIND_SUBSCRIPTION.to_string()],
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
        };
        let ctx = crate::store::CallerContext::for_agent(&caller);
        let stored_id = match app.store.store(&ctx, &mem).await {
            Ok(id) => id,
            Err(e) => return store_err_to_response(e),
        };
        // Fan the freshly-persisted subscription memory out to peers
        // using the same quorum-write contract as `_agents` /
        // `_inbox` rows. On quorum miss return `202 Accepted` + `quorum_met:false`; on a network
        // error, swallow (local commit landed). Mirrors the sqlite
        // branch's `fanout_or_pending` call below.
        if let Some(resp) = fanout_or_pending(&app, &mem).await {
            return resp;
        }
        return (
            StatusCode::CREATED,
            Json(json!({
                "id": stored_id,
                "url": url,
                "events": events,
                "namespace": namespace_filter,
                (field_names::NAMESPACE_FILTER): namespace_filter,
                (field_names::AGENT_FILTER): agent_filter,
                "agent_id": caller,
                (field_names::CREATED_BY): caller,
                (field_names::STORAGE_BACKEND): "postgres",
            })),
        )
            .into_response();
    }

    // Ensure the caller is a registered agent (the MCP tool enforces this).
    // Auto-register for the S33 shape so scenario callers don't have to
    // pre-call /agents themselves — same auto-create pattern used elsewhere
    // for the HTTP surface.
    let lock = app.db.lock().await;
    let already = db::list_agents(&lock.0)
        .ok()
        .is_some_and(|a| a.iter().any(|x| x.agent_id == caller));
    if !already {
        let _ = db::register_agent(&lock.0, &caller, "ai:generic", &[]);
    }
    // Inline subscribe path — we cannot delegate to `mcp::handle_subscribe`
    // here because that helper re-resolves the caller via
    // `resolve_agent_id(None, Some(mcp_client))`, which synthesizes a
    // `ai:<client>@<host>:pid-N` id rather than using the HTTP-resolved
    // `caller` verbatim. An HTTP caller registered under "ai:bob" must be
    // able to subscribe as "ai:bob", not as "ai:ai:bob@host:pid-N".
    let sub_result: Result<serde_json::Value, String> = (|| {
        crate::subscriptions::validate_url(&url).map_err(|e| e.to_string())?;
        let id = crate::subscriptions::insert(
            &lock.0,
            &crate::subscriptions::NewSubscription {
                url: &url,
                events: &events,
                secret: body.secret.as_deref(),
                namespace_filter: namespace_filter.as_deref(),
                agent_filter: agent_filter.as_deref(),
                created_by: Some(&caller),
                event_types: None,
            },
        )
        .map_err(|e| e.to_string())?;
        Ok(json!({
            "id": id,
            "url": url,
            "events": events,
            (field_names::NAMESPACE_FILTER): namespace_filter,
            (field_names::AGENT_FILTER): agent_filter,
            (field_names::CREATED_BY): caller,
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
                .find(|m| m.title == crate::models::agent_registration_title(&caller))
        })
    };
    drop(lock);

    if let Some(ref mem) = registered_mem
        && let Some(resp) = fanout_or_pending(&app, mem).await
    {
        return resp;
    }

    match sub_result {
        Ok(mut v) => {
            // Echo the caller's view of the subscription so S33 can find
            // {namespace, agent_id} keys in the response without relying on
            // the synthetic URL.
            if let Some(obj) = v.as_object_mut() {
                if let Some(ref ns) = namespace_filter {
                    obj.insert("namespace".into(), json!(ns));
                }
                obj.insert("agent_id".into(), json!(caller));
            }
            (StatusCode::CREATED, Json(v)).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response(),
    }
}

#[derive(Deserialize)]
pub struct UnsubscribeQuery {
    #[serde(default)]
    pub id: Option<String>,
    /// S33 shape: (`agent_id`, namespace) lookup.
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
}

pub async fn unsubscribe(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Query(q): Query<UnsubscribeQuery>,
) -> impl IntoResponse {
    // #2096 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the caller-scoped subscription delete below. Under `enforce`, a
    // shared-key `Claimed` caller forging `X-Agent-Id: <victim>` cannot delete
    // the victim's webhook subscriptions. Inert for zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "unsubscribe",
    ) {
        return resp;
    }
    // v0.7.0 Wave-3 Continuation 5 (Bucket B / S33) — postgres-backed
    // daemons resolve subscriptions through the SAL `_subscriptions/
    // <agent_id>` namespace mirror that `subscribe` / `list_subscriptions`
    // write into. Both lookup-by-id and lookup-by-(agent_id, namespace)
    // resolve through the same memory-row index. Without this branch
    // the handler reaches into the scratch sqlite db which contains no
    // subscription rows on a postgres-backed daemon.
    //
    // #874 (security-medium, 2026-05-18) — DO NOT pass `q.agent_id` to
    // `resolve_caller_agent_id` as a trusted-input source. The query
    // parameter is caller-supplied and bypassable; authentication must
    // come from the request header (X-Agent-Id) only. The query
    // `agent_id` then degrades to a filter that must match the
    // authenticated caller (mismatch = 403).
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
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
        let ctx = crate::store::CallerContext::for_agent(&caller);

        // Lookup the subscription memory-id via the persistent index.
        let target_id: Option<String> = if let Some(id) = q.id.clone() {
            Some(id)
        } else {
            let Some(ns) = q.namespace.clone() else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "id or (agent_id, namespace) required"})),
                )
                    .into_response();
            };
            let sub_ns = caller_subscription_ns(&caller);
            let filter = crate::store::Filter {
                namespace: Some(sub_ns),
                limit: crate::storage::LIST_MAX_LIMIT,
                ..Default::default()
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
        return match target_id {
            Some(id) => match app.store.delete(&ctx, &id).await {
                Ok(()) => (
                    StatusCode::OK,
                    Json(json!({"id": id, "removed": true, (field_names::STORAGE_BACKEND): "postgres"})),
                )
                    .into_response(),
                Err(crate::store::StoreError::NotFound { .. }) => (
                    StatusCode::OK,
                    Json(json!({"id": id, "removed": false, (field_names::STORAGE_BACKEND): "postgres"})),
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
                        Some(caller.as_str()),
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
        };
    }

    // #870 / #874 (security-high/medium, 2026-05-18) — authenticate
    // the caller via header (or body) BEFORE touching the table; never
    // trust `q.agent_id` as identity. Then scope every DELETE to the
    // resolved caller so tenant A cannot remove tenant B's hooks.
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

    // Prefer explicit id. If absent, dispatch by (agent_id, namespace) for
    // S33 — find the first matching row from list() (already owner-scoped)
    // and delete it.
    if let Some(id) = q.id.clone() {
        let lock = app.db.lock().await;
        // #3407 — a row ANOTHER agent created is refused with the ONE closed
        // shape (403 `NOT_OWNER`) instead of the idempotent `200 removed:
        // false` that a genuinely absent id still gets: the postgres arm
        // refuses the same act through the SAL owner gate, and the two
        // backends must answer with the same class. The creator goes to the
        // authz trace only; the body names nobody.
        match crate::subscriptions::owner_of(&lock.0, &id) {
            Ok(Some(creator)) if creator.as_deref() != Some(caller.as_str()) => {
                drop(lock);
                tracing::warn!(
                    target: super::AUTHZ_TRACE_TARGET,
                    "DELETE /subscriptions 403: caller {caller} != creator {} (id={id})",
                    creator.as_deref().unwrap_or("")
                );
                return crate::handlers::parity::owner_gate_refusal(
                    crate::errors::msg::CALLER_DOES_NOT_OWN_SUBSCRIPTION,
                    Some(caller.as_str()),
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
        let outcome = crate::subscriptions::delete(&lock.0, &id, Some(&caller));
        drop(lock);
        return match outcome {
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
        };
    }

    let Some(ns) = q.namespace else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "id or (agent_id, namespace) required"})),
        )
            .into_response();
    };

    let lock = app.db.lock().await;
    // Owner-scoped list — the find() below is now redundant on the
    // authorization side but still narrows by namespace_filter.
    //
    // #869 audit (Category B — safe default): a db substrate failure
    // on the list query collapses to an empty `Vec`, so the
    // subsequent `target` lookup is `None` and the handler returns
    // 404 instead of leaking the substrate error — same posture the
    // sanitised 4xx path uses elsewhere in this module.
    let subs = crate::subscriptions::list(&lock.0, Some(&caller)).unwrap_or_default();
    let target = subs
        .into_iter()
        .find(|s| s.namespace_filter.as_deref() == Some(ns.as_str()));
    let outcome = match target {
        Some(s) => crate::subscriptions::delete(&lock.0, &s.id, Some(&caller)).map(|r| (s.id, r)),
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

#[derive(Deserialize)]
pub struct ListSubscriptionsQuery {
    #[serde(default)]
    pub agent_id: Option<String>,
}

pub async fn list_subscriptions(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Query(q): Query<ListSubscriptionsQuery>,
) -> impl IntoResponse {
    // #2096 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the caller-scoped subscription listing below. Under `enforce`, a
    // shared-key `Claimed` caller forging `X-Agent-Id: <victim>` cannot
    // enumerate the victim's webhook subscriptions (target URLs, secrets
    // metadata). Inert for zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "list_subscriptions",
    ) {
        return resp;
    }
    // #872 / #874 (security-high/medium, 2026-05-18) — authenticate
    // the caller via X-Agent-Id header (NOT the `?agent_id=` query
    // string, which is trivially spoofable and was the bypass surface
    // in #874). The query parameter is degraded to a refinement that
    // must match the authenticated caller, else 403.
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

    // v0.7.0 Wave-3 Continuation 4 (Bucket B / S33) — postgres-backed
    // daemons read subscriptions back from the `_subscriptions/
    // <agent_id>` namespace via the SAL `list` projection. The
    // dispatch loop itself is still sqlite-bound; the wire envelope
    // here lets the cert oracle observe that the subscription
    // round-trips through the persistent store.
    //
    // #872 — always scope to the authenticated caller's namespace; the
    // pre-fix code walked every namespace under `_subscriptions/` when
    // no `agent_id` query param was supplied, leaking every tenant's
    // hooks.
    #[cfg(feature = "sal-postgres")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_agent(&caller);
        let namespaces: Vec<String> = vec![caller_subscription_ns(&caller)];
        let mut rows: Vec<serde_json::Value> = Vec::new();
        for ns in namespaces {
            let filter = crate::store::Filter {
                namespace: Some(ns),
                limit: crate::storage::LIST_MAX_LIMIT,
                ..Default::default()
            };
            match app.store.list(&ctx, &filter).await {
                Ok(memories) => {
                    for m in memories {
                        let meta = m.metadata;
                        if meta.get("kind").and_then(|v| v.as_str()) != Some(KIND_SUBSCRIPTION) {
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
        return (
            StatusCode::OK,
            Json(json!({
                "count": count,
                (field_names::SUBSCRIPTIONS): rows,
                (field_names::STORAGE_BACKEND): "postgres",
            })),
        )
            .into_response();
    }
    let state = app.db.clone();
    let lock = state.lock().await;
    // #872 — DB-side ownership scope: only the caller's rows.
    let subs = match crate::subscriptions::list(&lock.0, Some(&caller)) {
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

/// #932 (v0.7.0 Track D, 2026-05-20) — postgres-backed webhook
/// dispatch.
///
/// The sqlite path runs `subscriptions::dispatch_event_with_details`
/// which queries the `subscriptions` table via the shared
/// `Mutex<Connection>`. On postgres-backed daemons that table is
/// EMPTY — subscriptions land as memory rows in
/// `_subscriptions/<agent_id>` via the SAL store (see `subscribe`
/// above). Pre-#932 the postgres `create_memory_postgres` path
/// invoked no dispatch helper at all, so a subscribe + store
/// round-trip on postgres fired zero webhooks — vacuously
/// satisfying the v0.7.0 "HMAC non-optional" contract.
///
/// This helper walks `_subscriptions/<*>` rows across every tenant
/// (using `for_admin`/`bypass_visibility=true` so visibility doesn't
/// drop cross-tenant subscribers — same as the sqlite dispatch which
/// passes `None` as the caller_agent_id scope), reshapes each row
/// into a `Subscription` struct, resolves the secret_hash from the
/// memory's metadata, and feeds the canonical
/// `subscriptions::dispatch_event_to_subs` worker pool. Audit
/// rows (`record_subscription_event` / `record_dispatch` / DLQ)
/// still write to sqlite via `db_path` because postgres-backed
/// daemons keep a sqlite scratch DB alongside the SAL store handle.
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

    // Pull only the subscription mirror rows (`_subscriptions/<agent>`)
    // via the sargable namespace-prefix scan. `Filter::namespace` is
    // exact-match, so dispatch historically listed with `namespace=None`
    // (every row) and filtered to `_subscriptions/` in Rust — a full
    // table seq-scan on EVERY write that scaled with corpus size. The
    // prefix scan lets the planner range-scan the `namespace` index
    // instead, making dispatch O(subscribers) rather than O(corpus).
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
    let row = {
        let (path, owned_c, class_c) = (db_path.clone(), owned.clone(), class.clone());
        match tokio::task::spawn_blocking(move || {
            sf::record_scan_failure_first(&path, &owned_c.borrowed(), &class_c)
        })
        .await
        {
            Ok(r) => r,
            Err(join) => {
                tracing::warn!("dispatch_event_postgres: scan-failure record task failed: {join}");
                None
            }
        }
    };
    let Some(slot) = sf::take_slot() else {
        settle_postgres(&db_path, &owned, &class, row, 1).await;
        return;
    };
    let app = app.clone();
    tokio::spawn(async move {
        let _slot = slot;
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
                    let path = db_path.clone();
                    if let Err(join) =
                        tokio::task::spawn_blocking(move || sf::clear_scan_failure(&path, id)).await
                    {
                        tracing::warn!("dispatch_event_postgres: record-clear task failed: {join}");
                    }
                }
            }
            Err(_) => {
                settle_postgres(&db_path, &owned, &class, row, sf::lookup_attempts()).await;
            }
        }
    });
}

#[cfg(feature = "sal")]
async fn settle_postgres(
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
        // The DLQ write is blocking sqlite; keep it off the executor thread
        // (this arm only fires in the already-pathological >1000-subscriber
        // regime, so the extra hop costs nothing in normal operation).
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
        if !m.namespace.starts_with(SUBSCRIPTION_NS_PREFIX) {
            continue;
        }
        let meta = &m.metadata;
        if meta.get("kind").and_then(|v| v.as_str()) != Some(KIND_SUBSCRIPTION) {
            continue;
        }
        let sub_id = meta
            .get(field_names::SUBSCRIPTION_ID)
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| m.id.clone());
        let url = match meta.get("url").and_then(|v| v.as_str()) {
            Some(u) => u.to_string(),
            None => continue, // malformed row, skip
        };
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
            continue;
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
        matching.push((sub, secret_hash));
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
