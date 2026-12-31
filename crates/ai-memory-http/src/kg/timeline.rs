// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//!
//! Functions in this module:
//!   - `entity_register`        (POST /api/v1/entities)
//!   - `entity_get_by_alias`    (GET  /api/v1/entities/by_alias)
//!   - `kg_timeline`            (GET  /api/v1/kg/timeline)
//!   - `kg_invalidate`          (POST /api/v1/kg/invalidate)
//!   - `kg_find_paths`          (POST /api/v1/kg/find_paths)
//!   - `kg_query`               (POST /api/v1/kg/query)

#![allow(clippy::too_many_lines)]

use crate::handlers::identity_binding::IdentityHeaders;

use crate::models::Memory;
use crate::models::field_names;
use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use serde::Deserialize;
use serde_json::json;

use crate::db;
use crate::identity::sentinels;
use crate::validate;

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;
#[cfg(feature = "sal-postgres")]
use crate::handlers::store_err_to_response;

/// Query parameters for `GET /api/v1/kg/timeline` (Pillar 2 / Stream C).
#[derive(Debug, Deserialize)]
pub struct KgTimelineQuery {
    pub source_id: String,
    pub since: Option<String>,
    pub until: Option<String>,
    pub limit: Option<usize>,
}

/// #8994 — the `kg_timeline` source lookup shared by both backends: an
/// unreadable SUBSTRATE row folds into "absent" (`None`, pre-existing); any
/// other row yields its owner, link target and the caller's visibility of
/// it, so the owner gate can answer an unreadable refused row exactly like
/// an absent one.
fn kg_timeline_source(
    mem: &Memory,
    caller: &str,
) -> Option<(String, String, crate::handlers::RowVisibility)> {
    // STD2-P1-4 (#10830) — quarantined / contaminated / tombstoned sources are
    // never recall-visible and fold into absent on the timeline surface.
    if !mem.lifecycle_state.is_recall_visible() {
        return None;
    }
    let visibility = crate::handlers::RowVisibility::of(mem, caller);
    if crate::visibility::is_substrate_namespace(&mem.namespace)
        && visibility == crate::handlers::RowVisibility::NotVisible
    {
        return None;
    }
    let field = |key: &str| {
        mem.metadata
            .get(key)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    Some((
        field("agent_id"),
        field(field_names::TARGET_AGENT_ID),
        visibility,
    ))
}

/// `GET /api/v1/kg/timeline?source_id=<>&since=<>&until=<>&limit=<>` —
/// REST mirror of the MCP `memory_kg_timeline` tool. Returns outbound
/// link assertions from `source_id` ordered by `valid_from ASC`.
pub async fn kg_timeline(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Query(p): Query<KgTimelineQuery>,
) -> impl IntoResponse {
    if let Err(e) = validate::validate_id(&p.source_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("source_id", e)})),
        )
            .into_response();
    }
    let since = p.since.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let until = p.until.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let Some(s) = since
        && let Err(e) = validate::validate_rfc3339_timestamp("since", s)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("invalid since: {e}")})),
        )
            .into_response();
    }
    if let Some(u) = until
        && let Err(e) = validate::validate_rfc3339_timestamp("until", u)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("invalid until: {e}")})),
        )
            .into_response();
    }

    // #2096 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the #944 caller-vs-source-owner check below. Under `enforce`, a
    // shared-key `Claimed` caller forging `X-Agent-Id: <victim>` cannot read
    // the victim's private temporal-graph timeline. Inert for zero-config
    // deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        crate::OP_KG_TIMELINE,
    ) {
        return resp;
    }

    // #944 SECURITY-high (Track A QC sweep, 2026-05-20) —
    // caller-vs-source-memory-owner gate. Pre-fix the GET handler
    // took NO `headers: HeaderMap` parameter, so any authenticated
    // caller could read the full outbound link-event timeline
    // (`target_id`, `relation`, `valid_from`, `valid_until`,
    // `observed_by`, `title`, `target_namespace`) for ANY source_id
    // — including memories owned by other tenants. Cross-tenant
    // info-leak on the temporal-graph surface. Mirrors the #938
    // `kg_invalidate` gate shape (commit 54706eeed, same file) and
    // the #937 `delete_memory` shape (commit a582bdc5b).
    let caller = match crate::handlers::parity::resolve_caller_agent_id(None, &headers, None) {
        Ok(c) => c,
        Err(err) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": err}))).into_response();
        }
    };

    // Fetch the source memory + verify caller owns it (or is the
    // inbox target, or the row is unowned-legacy, or caller is
    // "daemon" sentinel). Mirrors the gate shape in #938
    // kg_invalidate and #937 delete_memory.
    //
    // #1134: branch on storage_backend so postgres-backed daemons
    // read the source memory from postgres instead of the empty
    // SQLite scratch connection (which made every postgres-backed
    // kg_timeline call return 404 regardless of the actual memory's
    // existence in the live store).
    let source_owner: Option<(String, String, crate::handlers::RowVisibility)> = {
        #[cfg(feature = "sal")]
        if matches!(app.storage_backend, StorageBackend::Postgres) {
            // #3498/#944: inspect the anchor before the handler's owner gate;
            // SAL visibility would erase the required ordinary-row 403 shape.
            // This context is confined to this lookup, never to the traversal.
            let ctx = crate::store::CallerContext::for_admin(&caller);
            match app.store.get(&ctx, &p.source_id).await {
                Ok(mem) => kg_timeline_source(&mem, &caller),
                Err(e) => {
                    let msg = format!("{e:?}");
                    if msg.contains("NotFound") || msg.contains("not found") {
                        None
                    } else {
                        tracing::error!("kg_timeline: source lookup failed (postgres): {e:?}");
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
                        )
                            .into_response();
                    }
                }
            }
        } else {
            let lock = app.db.lock().await;
            match db::get(&lock.0, &p.source_id) {
                Ok(Some(mem)) => kg_timeline_source(&mem, &caller),
                Ok(None) => None,
                Err(e) => {
                    tracing::error!("kg_timeline: source lookup failed: {e}");
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
                    )
                        .into_response();
                }
            }
        }
        #[cfg(not(feature = "sal"))]
        {
            let lock = app.db.lock().await;
            match db::get(&lock.0, &p.source_id) {
                Ok(Some(mem)) => kg_timeline_source(&mem, &caller),
                Ok(None) => None,
                Err(e) => {
                    tracing::error!("kg_timeline: source lookup failed: {e}");
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
                    )
                        .into_response();
                }
            }
        }
    };
    let not_found = || {
        (
            StatusCode::NOT_FOUND,
            Json(json!({
                "found": false,
                "source_id": p.source_id,
                "error": crate::errors::msg::SOURCE_MEMORY_NOT_FOUND,
            })),
        )
            .into_response()
    };
    let Some((owner, target, visibility)) = source_owner else {
        return not_found();
    };
    let is_unowned_legacy = owner.is_empty();
    // PR 9390 M1 — an unowned (unstamped) source the caller cannot read
    // answers like an absent one; pre-fix the unowned carve-out skipped the
    // visibility verdict and served the hidden row's timeline.
    if is_unowned_legacy
        && visibility == crate::handlers::RowVisibility::NotVisible
        && caller != sentinels::DAEMON_PRINCIPAL
    {
        return not_found();
    }
    if !is_unowned_legacy
        && owner != caller
        && target != caller
        && caller != sentinels::DAEMON_PRINCIPAL
    {
        // #8994 — a refused caller who cannot even read the source gets the
        // absent-source answer, never the 403 that would confirm the row.
        if visibility == crate::handlers::RowVisibility::NotVisible {
            return not_found();
        }
        tracing::warn!(
            target: crate::handlers::AUTHZ_TRACE_TARGET,
            "GET /api/v1/kg/timeline 403: caller {caller} != owner {owner} (source_id={})",
            p.source_id
        );
        // #3426 — leak-resistant refusal: the owning agent id stays in the
        // AUTHZ trace line above and never reaches the refused caller.
        return crate::handlers::parity::owner_gate_refusal(
            crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER,
            Some(caller.as_str()),
            crate::handlers::parity::RefusedResource::SourceMemory(&p.source_id),
        );
    }

    // v0.7.0 ARCH-2 FX-C2-batch5 (2026-05-27): postgres dispatches via
    // the new `MemoryStore::kg_timeline` trait method (the SAL is the
    // canonical kg_timeline surface). The legacy
    // `kg_timeline_via_store` helper stays in place for out-of-tree
    // back-compat but new routes ride the trait. The adapter still
    // resolves AGE vs CTE backend at connect time and projects rows in
    // the shared `KgTimelineRow` shape so the wire envelope stays
    // parity-equal to the SQLite path.
    #[cfg(feature = "sal-postgres")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let limit = p.limit;
        return match app
            .store
            .kg_timeline(&p.source_id, since, until, limit)
            .await
        {
            Ok(events) => {
                // #1804 (SECURITY) — per-TARGET visibility filter. The
                // source-owner gate above does not cover the target
                // title/namespace these events disclose; drop any event whose
                // target memory is not visible to the caller (see the MCP
                // twin in mcp/tools/kg_timeline.rs). #3498: the substrate
                // gate also applies to daemon reads.
                let events = {
                    let raw_ctx = crate::store::CallerContext::for_admin(caller.clone());
                    let mut kept = Vec::with_capacity(events.len());
                    for e in events {
                        let visible = match app.store.get(&raw_ctx, &e.target_id).await {
                            Ok(m) => {
                                m.lifecycle_state.is_recall_visible()
                                    && crate::visibility::is_readable_on_query(
                                        &m,
                                        (caller != sentinels::DAEMON_PRINCIPAL)
                                            .then_some(caller.as_str()),
                                        None,
                                    )
                            }
                            Err(_) => false,
                        };
                        if visible {
                            kept.push(e);
                        }
                    }
                    kept
                };
                let events_json: Vec<serde_json::Value> = events
                    .iter()
                    .map(|e| {
                        json!({
                            "target_id": e.target_id,
                            "relation": e.relation,
                            (field_names::VALID_FROM): e.valid_from,
                            (field_names::VALID_UNTIL): e.valid_until,
                            (field_names::OBSERVED_BY): e.observed_by,
                            "title": e.title,
                            (field_names::TARGET_NAMESPACE): e.target_namespace,
                        })
                    })
                    .collect();
                Json(json!({
                    "source_id": p.source_id,
                    "events": events_json,
                    "count": events.len(),
                }))
                .into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    let lock = app.db.lock().await;
    match db::kg_timeline(&lock.0, &p.source_id, since, until, p.limit) {
        Ok(mut events) => {
            // #1804 (SECURITY) — per-TARGET visibility filter (see MCP twin +
            // the postgres branch above). `db::get` is the raw storage read,
            // so the visibility check is explicit here; a missing target row
            // has no metadata to leak and is retained.
            {
                events.retain(|e| match db::get_any(&lock.0, &e.target_id) {
                    Ok(Some(mem)) => {
                        mem.lifecycle_state.is_recall_visible()
                            && crate::visibility::is_readable_on_query(
                                &mem,
                                (caller != sentinels::DAEMON_PRINCIPAL).then_some(caller.as_str()),
                                None,
                            )
                    }
                    Ok(None) => true,
                    Err(_) => false,
                });
            }
            let events_json: Vec<serde_json::Value> = events
                .iter()
                .map(|e| {
                    json!({
                        "target_id": e.target_id,
                        "relation": e.relation,
                        (field_names::VALID_FROM): e.valid_from,
                        (field_names::VALID_UNTIL): e.valid_until,
                        (field_names::OBSERVED_BY): e.observed_by,
                        "title": e.title,
                        (field_names::TARGET_NAMESPACE): e.target_namespace,
                    })
                })
                .collect();
            Json(json!({
                "source_id": p.source_id,
                "events": events_json,
                "count": events.len(),
            }))
            .into_response()
        }
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

/// JSON body for `POST /api/v1/kg/invalidate` (Pillar 2 / Stream C —
/// `memory_kg_invalidate`). The link is identified by its composite
/// key; `valid_until` defaults to wall-clock now when omitted.
#[derive(Debug, Deserialize)]
pub struct KgInvalidateBody {
    pub source_id: String,
    pub target_id: String,
    pub relation: String,
    pub valid_until: Option<String>,
    /// G-09b (#10646) — when `true`, atomically stamp downstream memories
    /// derived from the invalidated edge's endpoints as `Contaminated`.
    #[serde(default)]
    pub cascade: bool,
}

/// `POST /api/v1/kg/invalidate` — REST mirror of `memory_kg_invalidate`.
/// 200 with `{found: true, …, previous_valid_until}` when the link
/// existed; 404 with `{found: false}` when no link matches the triple.
pub async fn kg_invalidate(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<KgInvalidateBody>,
) -> impl IntoResponse {
    if let Err(e) = validate::RequestValidator::validate_link_triple(
        &body.source_id,
        &body.target_id,
        &body.relation,
    ) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    let valid_until = match body.valid_until.as_deref() {
        None => None,
        Some(raw) => {
            let ts = raw.trim();
            if ts.is_empty() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "valid_until must be an RFC3339 timestamp (got empty string)"})),
                )
                    .into_response();
            }
            if let Err(e) = validate::validate_rfc3339_timestamp("valid_until", ts) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": format!("invalid valid_until: {e}")})),
                )
                    .into_response();
            }
            Some(ts)
        }
    };

    // #2125 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the #938 caller-vs-source-owner check below. Under `enforce`, a
    // shared-key `Claimed` caller forging `X-Agent-Id: <victim>` cannot forge
    // temporal-graph state (`valid_until = now()`) on the victim's
    // `:supersedes`/`:contradicts` edges. Inert for zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "kg_invalidate",
    ) {
        return resp;
    }

    // #938 SECURITY-high (Track A QC sweep, 2026-05-20) —
    // caller-vs-source-memory-owner gate. Pre-fix any HTTP caller
    // could forge temporal-graph state by invalidating another
    // tenant's `:supersedes` / `:contradicts` / governance edges via
    // `valid_until = now()`, hiding contradiction history. Mirrors the
    // #930 caller-vs-owner gate shape on update/promote.
    let caller = match crate::handlers::parity::resolve_caller_agent_id(None, &headers, None) {
        Ok(c) => c,
        Err(err) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": err}))).into_response();
        }
    };

    // Fetch the source memory + verify caller owns it (or is the
    // inbox target, or the row is unowned-legacy, or caller is
    // "daemon" sentinel). Mirrors the gate shape in #930 update_memory
    // and #936 archive_purge.
    //
    // #2793: branch on `storage_backend` so postgres-backed daemons read the
    // source memory from postgres via the SAL trait instead of the empty
    // SQLite scratch connection. Pre-fix EVERY postgres-backed kg_invalidate
    // returned 404 here (the scratch `db::get` found nothing), 404ing before
    // the `app.store.invalidate_link` postgres branch below could run — the
    // exact class #1134 fixed for the sibling `kg_timeline` handler.
    // #3124 — the ownership verdict is the ONE cross-backend mutation
    // predicate (unstamped rows decided by `AI_MEMORY_UNSTAMPED_MUTATION`),
    // taken here while the row is in hand; `owner` / `target` are kept only
    // for the 403 envelope.
    let site = crate::identity::owner_stamp::MutationSite::new(
        app.storage_backend.as_str(),
        crate::identity::owner_stamp::funnel::KG_INVALIDATE,
    );
    let extract_owner_target = |mem: &Memory| -> (String, String, bool) {
        let owner = crate::identity::owner_stamp::OwnerStamp::of(&mem.metadata)
            .owner_for_display()
            .to_string();
        let target = mem
            .metadata
            .get(field_names::TARGET_AGENT_ID)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let admitted = caller == sentinels::DAEMON_PRINCIPAL
            || crate::identity::owner_stamp::metadata_admits_mutation(
                &mem.metadata,
                &mem.id,
                &caller,
                true,
                site,
            );
        (owner, target, admitted)
    };
    let source_owner: Option<(String, String, bool)> = {
        #[cfg(feature = "sal")]
        if matches!(app.storage_backend, StorageBackend::Postgres) {
            let ctx = crate::store::CallerContext::for_agent(caller.clone());
            match app.store.get(&ctx, &body.source_id).await {
                Ok(mem) => Some(extract_owner_target(&mem)),
                Err(e) => {
                    let msg = format!("{e:?}");
                    if msg.contains("NotFound") || msg.contains("not found") {
                        None
                    } else {
                        tracing::error!("kg_invalidate: source lookup failed (postgres): {e:?}");
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
                        )
                            .into_response();
                    }
                }
            }
        } else {
            let lock = app.db.lock().await;
            // #8994 — a source the caller cannot read AND may not mutate
            // folds into the SAME not-found answer as an absent one; pre-fix
            // it reached the 403 owner gate below, an existence oracle. A
            // source the owner gate admits (an inbox target outside a team
            // subtree) keeps the answer it had before the fix.
            match db::get(&lock.0, &body.source_id) {
                Ok(Some(mem)) => {
                    let verdict = extract_owner_target(&mem);
                    (verdict.2
                        || crate::handlers::RowVisibility::of(&mem, &caller)
                            == crate::handlers::RowVisibility::Visible)
                        .then_some(verdict)
                }
                Ok(None) => None,
                Err(e) => {
                    tracing::error!("kg_invalidate: source lookup failed: {e}");
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
                    )
                        .into_response();
                }
            }
        }
        #[cfg(not(feature = "sal"))]
        {
            let lock = app.db.lock().await;
            // #8994 — a source the caller cannot read AND may not mutate
            // folds into the SAME not-found answer as an absent one; pre-fix
            // it reached the 403 owner gate below, an existence oracle. A
            // source the owner gate admits (an inbox target outside a team
            // subtree) keeps the answer it had before the fix.
            match db::get(&lock.0, &body.source_id) {
                Ok(Some(mem)) => {
                    let verdict = extract_owner_target(&mem);
                    (verdict.2
                        || crate::handlers::RowVisibility::of(&mem, &caller)
                            == crate::handlers::RowVisibility::Visible)
                        .then_some(verdict)
                }
                Ok(None) => None,
                Err(e) => {
                    tracing::error!("kg_invalidate: source lookup failed: {e}");
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
                    )
                        .into_response();
                }
            }
        }
    };
    let Some((owner, _target, admitted)) = source_owner else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "found": false,
                "source_id": body.source_id,
                "target_id": body.target_id,
                "relation": body.relation,
                "error": crate::errors::msg::SOURCE_MEMORY_NOT_FOUND,
            })),
        )
            .into_response();
    };
    if !admitted {
        tracing::warn!(
            target: crate::handlers::AUTHZ_TRACE_TARGET,
            "POST /api/v1/kg/invalidate 403: caller {caller} != owner {owner} (source_id={})",
            body.source_id
        );
        // #3426 — leak-resistant refusal: the owning agent id stays in the
        // AUTHZ trace line above and never reaches the refused caller.
        return crate::handlers::parity::owner_gate_refusal(
            crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER,
            Some(caller.as_str()),
            crate::handlers::parity::RefusedResource::SourceMemory(&body.source_id),
        );
    }

    // v0.7.0 SAL-routing batch-4 (FX-C2) — postgres dispatches via the
    // canonical `MemoryStore::invalidate_link` trait method. The
    // pre-fix `kg_invalidate_via_store` helper (an `as_any_for_postgres`
    // downcast hatch) stays in place for back-compat callers but new
    // routes ride the trait surface — no SAL-boundary bypass.
    #[cfg(feature = "sal-postgres")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return match app
            .store
            .invalidate_link(
                &body.source_id,
                &body.target_id,
                &body.relation,
                valid_until,
                // #3203 — the AUTHENTICATED caller (header/identity-bound via
                // `resolve_caller_agent_id`, already past `enforce_idor_identity`
                // above), stamped as the actor on the `memory_link.invalidated`
                // audit leaf. Never the edge's original attester.
                Some(caller.as_str()),
            )
            .await
        {
            Ok(res) if res.found => {
                let mut payload = json!({
                    "found": true,
                    "source_id": body.source_id,
                    "target_id": body.target_id,
                    "relation": body.relation,
                    (field_names::VALID_UNTIL): res.valid_until,
                    (field_names::PREVIOUS_VALID_UNTIL): res.previous_valid_until,
                });
                if body.cascade {
                    let cascade_ctx = if caller == sentinels::DAEMON_PRINCIPAL {
                        crate::store::CallerContext::for_admin(caller.clone())
                    } else {
                        crate::store::CallerContext::for_agent(caller.clone())
                    };
                    let mut stamped = match app
                        .store
                        .stamp_contaminated_descendants(
                            &cascade_ctx,
                            &body.source_id,
                            crate::storage::LINEAGE_MAX_DEPTH,
                        )
                        .await
                    {
                        Ok(r) => r.stamped,
                        Err(e) => return store_err_to_response(e),
                    };
                    if body.target_id != body.source_id {
                        match app
                            .store
                            .stamp_contaminated_descendants(
                                &cascade_ctx,
                                &body.target_id,
                                crate::storage::LINEAGE_MAX_DEPTH,
                            )
                            .await
                        {
                            Ok(r) => stamped += r.stamped,
                            Err(e) => return store_err_to_response(e),
                        }
                    }
                    payload["cascade"] = json!(true);
                    payload[crate::storage::contamination_marker::CONTAMINATED_STAMPED_FIELD] =
                        json!(stamped);
                }
                (StatusCode::OK, Json(payload)).into_response()
            }
            Ok(_) => (
                StatusCode::NOT_FOUND,
                Json(json!({
                    "found": false,
                    "source_id": body.source_id,
                    "target_id": body.target_id,
                    "relation": body.relation,
                })),
            )
                .into_response(),
            Err(e) => store_err_to_response(e),
        };
    }

    let lock = app.db.lock().await;
    match db::invalidate_link(
        &lock.0,
        &body.source_id,
        &body.target_id,
        &body.relation,
        valid_until,
        // #3203 — see the postgres arm above.
        Some(caller.as_str()),
    ) {
        Ok(Some(res)) => {
            let mut payload = json!({
                "found": true,
                "source_id": body.source_id,
                "target_id": body.target_id,
                "relation": body.relation,
                (field_names::VALID_UNTIL): res.valid_until,
                (field_names::PREVIOUS_VALID_UNTIL): res.previous_valid_until,
            });
            if body.cascade {
                let authority = if caller == sentinels::DAEMON_PRINCIPAL {
                    crate::storage::StampAuthority::Admin
                } else {
                    crate::storage::StampAuthority::Caller(&caller)
                };
                let mut stamped = match crate::storage::stamp_contaminated_descendants_as(
                    &lock.0,
                    &body.source_id,
                    crate::db::LINEAGE_MAX_DEPTH,
                    authority,
                ) {
                    Ok(r) => r.stamped,
                    Err(e) => return crate::handlers::errors::handler_error_500(&e),
                };
                if body.target_id != body.source_id {
                    let target_admitted = authority == crate::storage::StampAuthority::Admin
                        || db::get(&lock.0, &body.target_id)
                            .ok()
                            .flatten()
                            .is_some_and(|t| authority.admits(&t.metadata, &t.id, site));
                    if target_admitted {
                        match crate::storage::stamp_contaminated_descendants_as(
                            &lock.0,
                            &body.target_id,
                            crate::db::LINEAGE_MAX_DEPTH,
                            authority,
                        ) {
                            Ok(r) => stamped += r.stamped,
                            Err(e) => return crate::handlers::errors::handler_error_500(&e),
                        }
                    }
                }
                payload["cascade"] = json!(true);
                payload[crate::storage::contamination_marker::CONTAMINATED_STAMPED_FIELD] =
                    json!(stamped);
            }
            (StatusCode::OK, Json(payload)).into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "found": false,
                "source_id": body.source_id,
                "target_id": body.target_id,
                "relation": body.relation,
            })),
        )
            .into_response(),
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}
