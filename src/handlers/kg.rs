// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! HTTP handlers for the v0.7.0 knowledge-graph + entity surface (#650
//! follow-up per-domain split). Each handler is a thin Axum-layer
//! wrapper around the SAL `MemoryStore` trait (postgres path) or the
//! legacy `db::*` API (sqlite path), shaping the result into the
//! canonical wire envelope.
//!
//! All handlers were extracted verbatim from `src/handlers/http.rs`
//! (commit `12e1253`, lines 4169-5013 + 5192-5419); wire compatibility
//! is preserved via the `pub use kg::*` re-export from
//! `src/handlers/mod.rs`. The split keeps the kg/entity domain in
//! a single ~1 100-line module while shrinking the legacy
//! `handlers/http.rs` toward the long-term ≤600-LOC target.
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
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use serde::Deserialize;
use serde_json::json;

use crate::db;
use crate::identity::sentinels;
use crate::validate;

use super::AppState;
#[cfg(feature = "sal")]
use super::StorageBackend;
#[cfg(feature = "sal")]
use super::store_err_to_response;

/// Request body for `POST /api/v1/entities` (Pillar 2 / Stream B).
#[derive(Debug, Deserialize)]
pub struct EntityRegisterBody {
    pub canonical_name: String,
    pub namespace: String,
    /// Aliases that should resolve to this entity. Blanks are skipped;
    /// duplicates collapse via `entity_aliases`'s primary key.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Arbitrary metadata to merge onto the entity memory. `kind` is
    /// always overwritten with `"entity"`.
    #[serde(default)]
    pub metadata: serde_json::Value,
    /// Override the resolved NHI for this request's
    /// `metadata.agent_id`. Falls back to the `X-Agent-Id` header
    /// when omitted.
    pub agent_id: Option<String>,
}

/// Query parameters for `GET /api/v1/entities/by_alias` (Pillar 2 /
/// Stream B).
#[derive(Debug, Deserialize)]
pub struct EntityByAliasQuery {
    pub alias: String,
    pub namespace: Option<String>,
}

/// #8497 - the typed 403 for a claimed entity owner that is not the verified
/// caller (`code: AGENT_ID_MISMATCH`, the create-family shape).
fn entity_owner_forbidden(message: &str) -> axum::response::Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "code": crate::errors::error_codes::AGENT_ID_MISMATCH,
            "error": message,
        })),
    )
        .into_response()
}

/// #8741 (#9153) — the entity row a registration created or alias-merged
/// is delivered to the peers through the ONE funnel on both backends
/// (`memories[]`, insert-if-newer), then the unchanged receipt is returned
/// with the quorum fields, or the exact `202 quorum_met false`.
async fn entity_register_delivered(
    app: &AppState,
    reg: &crate::models::EntityRegistration,
    written: Option<&crate::models::Memory>,
) -> axum::response::Response {
    let mut receipt = json!({
        "entity_id": reg.entity_id,
        (field_names::CANONICAL_NAME): reg.canonical_name,
        "namespace": reg.namespace,
        "aliases": reg.aliases,
        "created": reg.created,
    });
    let delivered = match written {
        Some(mem) => {
            super::fed_fanout::fanout_into(
                app,
                super::fed_fanout::FanoutEffect::Store(mem),
                &mut receipt,
            )
            .await
        }
        None => super::fed_fanout::readback_failed(app, &reg.entity_id),
    };
    let status = if reg.created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    match delivered {
        Ok(()) => (status, Json(receipt)).into_response(),
        Err(resp) => resp,
    }
}

/// `POST /api/v1/entities` — REST mirror of the MCP
/// `memory_entity_register` tool. Idempotent on
/// `(canonical_name, namespace)`; merges aliases on re-registration.
pub async fn entity_register(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<EntityRegisterBody>,
) -> impl IntoResponse {
    if let Err(e) = validate::validate_title(&body.canonical_name) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("invalid canonical_name: {e}")})),
        )
            .into_response();
    }
    if let Err(e) = validate::validate_namespace(&body.namespace) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("namespace", e)})),
        )
            .into_response();
    }

    // #8497 - the entity owner is the VERIFIED caller: the `X-Agent-Id`
    // header (or the anonymous fallback), never the body. A body `agent_id`
    // that disagrees with it is a 403 `AGENT_ID_MISMATCH` plus an audit row;
    // before #8497 the body won, so a caller could register an entity as
    // anyone.
    let resolved_owner =
        match super::parity::resolve_caller_agent_id(body.agent_id.as_deref(), &headers, None) {
            Ok(id) => id,
            Err(msg) if msg.contains("agent_id_body_header_mismatch") => {
                let claimed = body.agent_id.clone().unwrap_or_default();
                // A mismatch means the header itself resolved (#9616: an
                // unusable header is refused before any comparison).
                let subject = crate::handlers::caller_identity::header_agent_id(&headers)
                    .ok()
                    .flatten()
                    .map(str::trim)
                    .unwrap_or_default()
                    .to_string();
                crate::identity::entity_owner::audit_entity_owner_refusal(
                    &crate::identity::entity_owner::EntityOwnerMismatch {
                        field: "agent_id",
                        subject,
                        claimed,
                    },
                    &body.namespace,
                    &body.canonical_name,
                    crate::audit::synthesis_sources::HTTP_HEADER,
                );
                return entity_owner_forbidden(crate::errors::msg::AGENT_ID_BODY_MISMATCH);
            }
            Err(msg) => {
                return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response();
            }
        };
    let agent_id = Some(resolved_owner.clone());

    let extra_metadata = if body.metadata.is_object() {
        body.metadata.clone()
    } else {
        json!({})
    };
    // #8497 - an inline `metadata.agent_id` that is not the verified owner is
    // refused too (the owner stamp is forced to the subject on both backends).
    if crate::identity::entity_owner::enforce_entity_owner(
        &resolved_owner,
        None,
        &extra_metadata,
        &body.namespace,
        &body.canonical_name,
        crate::audit::synthesis_sources::HTTP_HEADER,
    )
    .is_err()
    {
        return entity_owner_forbidden(crate::handlers::create::METADATA_AGENT_ID_MISMATCH);
    }

    // v0.7.0 Wave-3 Continuation — postgres-backed daemons register
    // the entity as a regular memory (title = canonical_name,
    // namespace = body.namespace, kind=entity in metadata) via the
    // SAL `store` method. The wire shape mirrors the SQLite path.
    //
    // v0.7.0 Wave-3 Continuation 4 (Bucket E / S47) — alias-union
    // persistence on re-register. The SAL `store` method upserts on
    // `(title, namespace)`, but a naive overwrite of `metadata.aliases`
    // erases any aliases registered previously. To preserve the
    // canonical SQLite contract (`db::entity_register` unions aliases
    // across registrations), we first list any matching entity row and
    // union its prior aliases into the incoming set before the upsert.
    // v0.7.0 ARCH-2 FX-C2-batch5 (2026-05-27): the postgres branch now
    // rides the SAL trait `entity_register` (the alias-union walk +
    // upsert is encapsulated inside the adapter, byte-for-byte aligned
    // with the sqlite `db::entity_register` contract). Pre-batch5 the
    // handler open-coded the alias union + `app.store.store` upsert in
    // ~150 LOC; the trait method collapses that to a single call. The
    // governance enforcement gate (F-A2A1.5 / #705) is preserved
    // verbatim — entity rows remain governance-relevant writes and
    // must consult the namespace policy before the underlying upsert.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let aid = resolved_owner.clone();
        // v0.9.0 G10.1 (#1827) — edge-parse the optional
        // `X-AI-Memory-Capability` header ONCE into the caller context;
        // inert unless `[capabilities].enabled`.
        let capability = match crate::handlers::capability_from_headers(&headers, &aid) {
            Ok(c) => c,
            Err(resp) => return resp,
        };
        let ctx = crate::store::CallerContext::for_agent(aid.clone()).with_capability(capability);

        // F-A2A1.5 (#705) — governance enforcement runs BEFORE the
        // entity_register trait call so deny / pending / 403 / 202
        // semantics match the sqlite path. The payload shape is the
        // canonical entity-create body so a downstream approver replay
        // can reconstruct the registration on `execute_pending_action`.
        {
            use crate::models::GovernanceDecision;
            let payload_for_pending = serde_json::json!({
                "title": body.canonical_name,
                "namespace": body.namespace,
                "tier": "long",
                "tags": ["entity"],
                "metadata": &extra_metadata,
                "aliases": &body.aliases,
            });
            // #2356 (W1A6-03) — `pre_governance_decision` presence consult
            // BEFORE the governance decision dispatches.
            if let Some(resp) = super::create::http_pre_governance_decision_gate(
                &body.namespace,
                "store",
                &aid,
                None,
            ) {
                return resp;
            }
            match app
                .store
                .enforce_governance_action(
                    crate::store::GovernedAction::Store,
                    &body.namespace,
                    &aid,
                    None,
                    None,
                    &payload_for_pending,
                    ctx.capability.as_ref(),
                )
                .await
            {
                Ok(GovernanceDecision::Allow) => {}
                Ok(GovernanceDecision::Deny(refusal)) => {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "error": crate::governance::deny_message(
                                "entity_register",
                                crate::governance::DenyGate::Governance,
                                &refusal.reason,
                            ),
                        })),
                    )
                        .into_response();
                }
                Ok(GovernanceDecision::Pending(pending_id)) => {
                    return (
                        StatusCode::ACCEPTED,
                        Json(json!({
                            "status": "pending",
                            (field_names::PENDING_ID): pending_id,
                            "reason": crate::errors::msg::GOVERNANCE_REQUIRES_APPROVAL,
                            "action": "store",
                            "namespace": body.namespace,
                            (field_names::STORAGE_BACKEND): "postgres",
                        })),
                    )
                        .into_response();
                }
                Err(e) => return store_err_to_response(e),
            }
        }

        return match app
            .store
            .entity_register(
                &ctx,
                &body.canonical_name,
                &body.namespace,
                &body.aliases,
                &extra_metadata,
                Some(&aid),
            )
            .await
        {
            Ok(reg) => {
                let written = app.store.get(&ctx, &reg.entity_id).await.ok();
                entity_register_delivered(&app, &reg, written.as_ref()).await
            }
            // #3014 — 403 ATTESTATION_FAILED under global-strict (parity with
            // the store path); otherwise the typed StoreError mapping.
            Err(e) => crate::handlers::errors::attestation_refused_response(&e.to_string())
                .unwrap_or_else(|| store_err_to_response(e)),
        };
    }

    let lock = app.db.lock().await;
    match db::entity_register(
        &lock.0,
        &body.canonical_name,
        &body.namespace,
        &body.aliases,
        &extra_metadata,
        agent_id.as_deref(),
    ) {
        Ok(reg) => {
            let written = db::get(&lock.0, &reg.entity_id).ok().flatten();
            drop(lock);
            entity_register_delivered(&app, &reg, written.as_ref()).await
        }
        Err(e) => {
            // Title-collision errors carry a stable, recognisable
            // substring; surface them as 409 Conflict so callers can
            // distinguish a genuine name clash from internal failure.
            // #8557 — a non-owner merging aliases gets the ONE owner refusal.
            if crate::identity::object_owner::is_owner_refusal(&e) {
                return crate::handlers::parity::owner_gate_refusal(
                    crate::errors::msg::CALLER_DOES_NOT_OWN_OBJECT,
                    None,
                    crate::handlers::parity::RefusedResource::Namespace(&body.namespace),
                );
            }
            let msg = e.to_string();
            // #3014 — 403 ATTESTATION_FAILED under global-strict (parity with
            // the store path).
            if let Some(resp) = crate::handlers::errors::attestation_refused_response(&msg) {
                return resp;
            }
            if msg.contains("non-entity memory") {
                return (StatusCode::CONFLICT, Json(json!({"error": msg}))).into_response();
            }
            crate::handlers::errors::handler_error_500(&e)
        }
    }
}

/// `GET /api/v1/entities/by_alias?alias=<>&namespace=<>` — REST mirror
/// of the MCP `memory_entity_get_by_alias` tool. Returns
/// `{ found: false, ... }` with HTTP 200 when no entity claims the
/// alias under the filter, so callers don't have to disambiguate
/// "no match" from a server error.
pub async fn entity_get_by_alias(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Query(p): Query<EntityByAliasQuery>,
) -> impl IntoResponse {
    let alias = p.alias.trim();
    if alias.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "alias is required"})),
        )
            .into_response();
    }
    let namespace = p
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(ns) = namespace
        && let Err(e) = validate::validate_namespace(ns)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("namespace", e)})),
        )
            .into_response();
    }

    // #2096 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the #947 visibility mask below. Under `enforce`, a shared-key `Claimed`
    // caller forging `X-Agent-Id: <victim>` cannot resolve the victim's
    // private entity by alias. Inert for zero-config deployments. (This gate
    // also makes `headers` used in every build, so the former non-sal
    // `let _ = &headers;` suppression is no longer needed.)
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "entity_get_by_alias",
    ) {
        return resp;
    }

    // v0.7.0 ARCH-2 followup (FX-C2-batch3) — postgres-backed daemons
    // route through `MemoryStore::entity_get_by_alias` first for an
    // exact-alias match (the canonical resolution path). When the
    // dedicated trait method returns `Ok(None)` we fall back to the
    // legacy SAL `list` walk to preserve the `m.title.eq_ignore_ascii_case`
    // fallback (alias-or-title match) and `metadata.aliases` array
    // walk. Visibility filtering applies to the fallback path
    // identically to pre-fix behaviour.
    #[cfg(feature = "sal-postgres")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        // 1. Trait-method exact-alias match — sqlx-native, single
        //    indexed lookup against `entity_aliases`.
        match app.store.entity_get_by_alias(alias, namespace).await {
            Ok(Some(rec)) => {
                // Apply the post-fix visibility mask: hide the entity
                // if the caller cannot see the underlying memory row.
                let caller = match crate::handlers::caller_identity::http_caller(&headers) {
                    Ok(caller) => caller,
                    Err(refusal) => return refusal,
                };
                let caller_is_admin =
                    crate::handlers::admin_role::is_admin_caller_trusted(&app, &headers, &caller);
                let ctx_admin =
                    crate::store::CallerContext::for_admin_checked(caller.clone(), caller_is_admin);
                // #3232 — `get` under a non-admin ctx maps an invisible
                // (`scope=private`, other owner) row to `Err(NotFound)`.
                // Pre-fix `.ok().is_none_or(...)` treated that Err as
                // visible, disclosing the private entity id/name. Match
                // the kg_timeline disposition: Ok → visibility predicate,
                // Err → hidden (`found: false`).
                let visible = caller_is_admin
                    || match app.store.get(&ctx_admin, &rec.entity_id).await {
                        Ok(m) => crate::visibility::is_readable_on_query(
                            &m,
                            Some(&caller),
                            Some(m.namespace.as_str()),
                        ),
                        Err(_) => false,
                    };
                if visible {
                    return Json(json!({
                        "found": true,
                        "entity_id": rec.entity_id,
                        (field_names::CANONICAL_NAME): rec.canonical_name,
                        "namespace": rec.namespace,
                        "aliases": rec.aliases,
                    }))
                    .into_response();
                }
                // Fall through to fallback-walk shape on visibility mask
                // — emits the `found:false` envelope below.
            }
            Ok(None) => { /* fall through to title-fallback walk */ }
            Err(e) => return store_err_to_response(e),
        }
        // 2. Fallback walk: legacy SAL `list` so the title-eq-alias
        //    branch and `metadata.aliases` array case-insensitive
        //    match stay functional.
        let ctx = match crate::handlers::parity::http_caller_ctx(&headers, None) {
            Ok(ctx) => ctx,
            Err(refusal) => return refusal,
        };
        let filter = crate::store::Filter {
            namespace: namespace.map(str::to_string),
            limit: 1000,
            ..Default::default()
        };
        return match app.store.list(&ctx, &filter).await {
            Ok(memories) => {
                for m in &memories {
                    let Some(meta) = m.metadata.as_object() else {
                        continue;
                    };
                    let Some(kind) = meta.get("kind").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    if kind != "entity" {
                        continue;
                    }
                    // #869 audit (Category B — safe default): an entity
                    // with no `aliases` array collapses to empty
                    // `Vec<String>`; the lookup falls through to the
                    // `m.title.eq_ignore_ascii_case(alias)` branch.
                    let aliases: Vec<String> = meta
                        .get("aliases")
                        .and_then(|v| v.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    if aliases.iter().any(|a| a.eq_ignore_ascii_case(alias))
                        || m.title.eq_ignore_ascii_case(alias)
                    {
                        return Json(json!({
                            "found": true,
                            "entity_id": m.id,
                            (field_names::CANONICAL_NAME): m.title,
                            "namespace": m.namespace,
                            "aliases": aliases,
                        }))
                        .into_response();
                    }
                }
                Json(json!({
                    "found": false,
                    "entity_id": null,
                    (field_names::CANONICAL_NAME): null,
                    "namespace": null,
                    "aliases": [],
                }))
                .into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    // #947 SECURITY-medium (Track A QC sweep, 2026-05-20) — resolve
    // caller for the visibility post-filter on entity aliases. Pre-fix
    // any caller could resolve a private entity by alias in the sqlite
    // branch. Admin bypasses the filter.
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    let caller_is_admin =
        crate::handlers::admin_role::is_admin_caller_trusted(&app, &headers, &caller);

    let lock = app.db.lock().await;
    match db::entity_get_by_alias(&lock.0, alias, namespace) {
        Ok(Some(rec)) => {
            // Mask the entity if the caller cannot see the underlying
            // memory row. The `entity_id` IS the memory id by the
            // entity-as-memory contract; if the row exists and is not
            // visible to the caller, return the found:false shape
            // (existence-leak mask). If the row is missing entirely
            // (e.g. legacy entity-alias row without a backing memory),
            // fall through to the visible path — the alias is a
            // namespace-scoped pointer, not a private secret.
            let visible = caller_is_admin
                || db::get(&lock.0, &rec.entity_id)
                    .ok()
                    .flatten()
                    .as_ref()
                    .is_none_or(|m| {
                        crate::visibility::is_readable_on_query(
                            m,
                            Some(&caller),
                            Some(m.namespace.as_str()),
                        )
                    });
            if !visible {
                return Json(json!({
                    "found": false,
                    "entity_id": null,
                    (field_names::CANONICAL_NAME): null,
                    "namespace": null,
                    "aliases": [],
                }))
                .into_response();
            }
            Json(json!({
                "found": true,
                "entity_id": rec.entity_id,
                (field_names::CANONICAL_NAME): rec.canonical_name,
                "namespace": rec.namespace,
                "aliases": rec.aliases,
            }))
            .into_response()
        }
        Ok(None) => Json(json!({
            "found": false,
            "entity_id": null,
            (field_names::CANONICAL_NAME): null,
            "namespace": null,
            "aliases": [],
        }))
        .into_response(),
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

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
) -> Option<(String, String, super::RowVisibility)> {
    let visibility = super::RowVisibility::of(mem, caller);
    if crate::visibility::is_substrate_namespace(&mem.namespace)
        && visibility == super::RowVisibility::NotVisible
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
        && let Err(e) = validate::validate_expires_at_format(s)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("invalid since: {e}")})),
        )
            .into_response();
    }
    if let Some(u) = until
        && let Err(e) = validate::validate_expires_at_format(u)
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
    let source_owner: Option<(String, String, super::RowVisibility)> = {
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
        && visibility == super::RowVisibility::NotVisible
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
        if visibility == super::RowVisibility::NotVisible {
            return not_found();
        }
        tracing::warn!(
            target: super::AUTHZ_TRACE_TARGET,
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
                            Ok(m) => crate::visibility::is_readable_on_query(
                                &m,
                                (caller != sentinels::DAEMON_PRINCIPAL).then_some(caller.as_str()),
                                None,
                            ),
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
                    Ok(Some(mem)) => crate::visibility::is_readable_on_query(
                        &mem,
                        (caller != sentinels::DAEMON_PRINCIPAL).then_some(caller.as_str()),
                        None,
                    ),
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
    let valid_until = body
        .valid_until
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(ts) = valid_until
        && let Err(e) = validate::validate_expires_at_format(ts)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("invalid valid_until: {e}")})),
        )
            .into_response();
    }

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
                        || super::RowVisibility::of(&mem, &caller) == super::RowVisibility::Visible)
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
                        || super::RowVisibility::of(&mem, &caller) == super::RowVisibility::Visible)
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
            target: super::AUTHZ_TRACE_TARGET,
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

/// JSON body for `POST /api/v1/kg/find_paths`.
///
/// `source_id` + `target_id` are required. `max_depth` defaults to the
/// adapter's `FIND_PATHS_DEFAULT_DEPTH`; `max_results` clamps the
/// returned path count.
#[derive(Debug, Deserialize)]
pub struct FindPathsBody {
    /// Source memory id. Accepts the legacy `from_id` alias for
    /// compatibility with the MCP `memory_find_paths` tool, the CLI
    /// `find-paths --from`, and pre-v0.7.0 docs (#934 field-name drift
    /// fix, 2026-05-20).
    #[serde(alias = "from_id")]
    pub source_id: String,
    /// Target memory id. Accepts the legacy `to_id` alias for the same
    /// MCP / CLI / docs compatibility surface as `source_id`.
    #[serde(alias = "to_id")]
    pub target_id: String,
    #[serde(default)]
    pub max_depth: Option<usize>,
    #[serde(default)]
    pub max_results: Option<usize>,
}

/// `POST /api/v1/kg/find_paths` — enumerate up to N paths between two
/// memories. Wraps the SAL [`MemoryStore::find_paths`] surface so both
/// SQLite (recursive CTE) and Postgres (AGE Cypher / CTE fallback)
/// dispatch through the same handler.
///
/// Wire shape: `{paths: [[id, id, ...], ...], count}`. Each inner
/// array is the chain of memory ids from `source_id` to `target_id`,
/// inclusive.
pub async fn kg_find_paths(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<FindPathsBody>,
) -> impl IntoResponse {
    if let Err(e) = validate::validate_id(&body.source_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("source_id", e)})),
        )
            .into_response();
    }
    if let Err(e) = validate::validate_id(&body.target_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("invalid target_id: {e}")})),
        )
            .into_response();
    }

    // #2133 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the #910 caller-keyed path-traversal visibility filter below. Under
    // `enforce`, a shared-key `Claimed` caller forging `X-Agent-Id: <victim>`
    // cannot enumerate the victim's private KG path topology. Inert for
    // zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "kg_find_paths",
    ) {
        return resp;
    }

    // #910 SAL-level — resolve the caller so the trait method's
    // visibility filter (path-traversal flavour) sees the right
    // principal. Header-only authentication on this POST surface;
    // anonymous callers get a per-request `anonymous:req-…` id.
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };

    #[cfg(feature = "sal")]
    {
        let ctx = crate::store::CallerContext::for_agent(&caller);
        return match app
            .store
            .find_paths(
                &ctx,
                &body.source_id,
                &body.target_id,
                body.max_depth,
                body.max_results,
            )
            .await
        {
            Ok(paths) => {
                if crate::audit::is_enabled() {
                    crate::audit::emit(crate::audit::EventBuilder::new(
                        crate::audit::AuditAction::Recall,
                        crate::audit::actor(sentinels::AI_HTTP, "http_body", None),
                        crate::audit::target_memory(
                            body.source_id.clone(),
                            String::new(),
                            Some(format!("find_paths -> {}", body.target_id)),
                            None,
                            None,
                        ),
                    ));
                }
                let count = paths.len();
                Json(json!({
                    "paths": paths,
                    "count": count,
                    "source_id": body.source_id,
                    "target_id": body.target_id,
                }))
                .into_response()
            }
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("max_depth") || msg.contains("depth") {
                    return (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        Json(json!({"error": msg})),
                    )
                        .into_response();
                }
                store_err_to_response(e)
            }
        };
    }

    #[cfg(not(feature = "sal"))]
    {
        let _ = app;
        let _ = body;
        let _ = caller;
        (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({"error": "find_paths requires --features sal"})),
        )
            .into_response()
    }
}

/// JSON body for `POST /api/v1/kg/query` (Pillar 2 / Stream C —
/// `memory_kg_query`). POST is used because `allowed_agents` is a list;
/// keeping it in a body avoids over-long query strings and keeps the
/// surface symmetric with `POST /api/v1/kg/invalidate`. `max_depth`
/// defaults to 1 and is bounded by `KG_QUERY_MAX_SUPPORTED_DEPTH`.
#[derive(Debug, Deserialize)]
pub struct KgQueryBody {
    /// Exact target namespace filter; substrate rows require explicit opt-in.
    #[serde(default)]
    pub namespace: Option<String>,
    /// Optional scope position that narrows the enforced caller's visibility.
    #[serde(default)]
    pub as_agent: Option<String>,
    /// Canonical name. Aliased by `from` (S82's wire shape).
    #[serde(default)]
    pub source_id: Option<String>,
    /// `from` alias for `source_id` — the cert harness S82 uses
    /// `{from, to, max_depth, rel_types}`.
    #[serde(default)]
    pub from: Option<String>,
    /// Optional target id — when present the query is interpreted as
    /// a find-path between (`source_id`, `to`); kg_query's existing
    /// surface ignores it but accepting it keeps the wire shape
    /// flexible for the cert harness.
    #[serde(default)]
    pub to: Option<String>,
    pub max_depth: Option<usize>,
    pub valid_at: Option<String>,
    pub allowed_agents: Option<Vec<String>>,
    pub limit: Option<usize>,
    /// NHI-P3-T7 (v0.7.0 NHI testing): when omitted or false, the
    /// "current view" filter excludes edges whose `valid_until` lies
    /// in the past (invalidated via `memory_kg_invalidate`). Pass
    /// `true` to traverse the full historical link graph.
    #[serde(default)]
    pub include_invalidated: bool,
    /// Optional relation-type filter — accepted for forward-compat
    /// with the find_paths shape; unused on the current trait
    /// surface (CTE walks `:related_to` only).
    #[serde(default)]
    pub rel_types: Option<Vec<String>>,
}

/// #3498/#910: admit only readable graph-path IDs. This HTTP request has no
/// namespace parameter: only the source anchor is explicit. Failed lookups
/// drop the path. Callers deduplicate IDs before fetching full memory rows.
#[cfg(feature = "sal-postgres")]
async fn kg_query_filter_visible(
    app: &AppState,
    caller: &str,
    target_ids: std::collections::HashSet<String>,
    source_id: &str,
    namespace: Option<&str>,
    as_agent: Option<&str>,
) -> std::collections::HashSet<String> {
    // v0.7.0 F-E3 fix (issue #1436): route through the canonical
    // `crate::visibility::is_visible_to_caller` helper instead of
    // reimplementing the predicate inline. The pre-fix copy was missing
    // the `target_agent_id` inbox carve-out (the same defect class #951
    // closed at the SAL layer — the kg post-filter pre-dated that fix
    // and silently dropped inbox rows the recipient was entitled to
    // see).
    use std::collections::HashSet;
    let mut visible: HashSet<String> = HashSet::with_capacity(target_ids.len());
    if target_ids.is_empty() {
        return visible;
    }
    let ctx = crate::store::CallerContext::for_agent(caller);
    let ids: Vec<String> = target_ids.into_iter().collect();
    // #10732 — single batched `WHERE id = ANY($1)` fetch instead of N+1
    // serial `app.store.get` calls; fall back to per-id `get` only if a batch
    // error (e.g. a single undecryptable row) occurs, preserving fail-closed
    // per-row isolation.
    match app.store.get_many(&ctx, &ids).await {
        Ok(fetched) => {
            for (id, mem) in fetched {
                if crate::visibility::is_readable_on_query_with_scope(
                    &mem,
                    Some(caller),
                    if id == source_id {
                        Some(mem.namespace.as_str())
                    } else {
                        namespace
                    },
                    as_agent,
                ) {
                    visible.insert(id);
                }
            }
        }
        Err(_) => {
            for id in ids {
                if let Ok(mem) = app.store.get(&ctx, &id).await
                    && crate::visibility::is_readable_on_query_with_scope(
                        &mem,
                        Some(caller),
                        if id == source_id {
                            Some(mem.namespace.as_str())
                        } else {
                            namespace
                        },
                        as_agent,
                    )
                {
                    visible.insert(id);
                }
            }
        }
    }
    visible
}

/// #3424 — the ONE wire projection for a `POST /api/v1/kg/query` result row.
///
/// `docs/API_REFERENCE.md` documents a NINE-field row. The sqlite branch
/// projected all nine from [`crate::models::KgQueryNode`]; the postgres branch
/// hand-built a FOUR-field object, so the same route answered with two
/// different shapes depending on the backend. Two hand-maintained projections
/// is the defect, not a symptom of it — both branches now call this function,
/// so a field can only be added or renamed in one place.
///
/// Field names come from the `field_names` SSOT wherever one exists, so a
/// rename cannot silently diverge from the rest of the wire surface.
fn kg_query_memories_json(nodes: &[crate::models::KgQueryNode]) -> Vec<serde_json::Value> {
    nodes
        .iter()
        .map(|n| {
            json!({
                "target_id": n.target_id,
                "relation": n.relation,
                (field_names::VALID_FROM): n.valid_from,
                (field_names::VALID_UNTIL): n.valid_until,
                (field_names::OBSERVED_BY): n.observed_by,
                "title": n.title,
                (field_names::TARGET_NAMESPACE): n.target_namespace,
                "depth": n.depth,
                "path": n.path,
            })
        })
        .collect()
}

/// #3424 — lift a SAL traversal row into the canonical
/// [`crate::models::KgQueryNode`] so the postgres branch feeds the SAME
/// projection the sqlite branch does. The five display fields are populated by
/// `PostgresStore::hydrate_kg_query_rows`.
///
/// Gated on `sal-postgres`, matching its ONLY caller: the postgres branch of
/// `kg_query` is `#[cfg(feature = "sal-postgres")]`, so a `sal`-only build has
/// no use for this and `-D dead-code` rejects it.
#[cfg(feature = "sal-postgres")]
fn kg_row_to_node(r: &crate::store::KgQueryRow) -> crate::models::KgQueryNode {
    crate::models::KgQueryNode {
        target_id: r.target_id.clone(),
        relation: r.relation.clone(),
        valid_from: r.valid_from.clone(),
        valid_until: r.valid_until.clone(),
        observed_by: r.observed_by.clone(),
        title: r.title.clone(),
        target_namespace: r.target_namespace.clone(),
        depth: r.depth,
        path: r.path.clone(),
    }
}

/// `POST /api/v1/kg/query` — REST mirror of the MCP `memory_kg_query`
/// tool. Returns outbound multi-hop traversal from `source_id` (1..=5
/// hops) filtered by the temporal/agent windows. 400 for invalid
/// IDs/timestamps; 422 when `max_depth` exceeds the supported ceiling
/// (clearer than 500 for what is a documented limitation, not an
/// internal error).
pub async fn kg_query(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<KgQueryBody>,
) -> impl IntoResponse {
    // #2133 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the #910 caller-keyed scope=private visibility filter below. Under
    // `enforce`, a shared-key `Claimed` caller forging `X-Agent-Id: <victim>`
    // cannot enumerate the victim's private KG target topology by walking from
    // a public source row. Inert for zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "kg_query",
    ) {
        return resp;
    }
    // #910 (security-medium, 2026-05-19) — resolve the caller via the
    // `X-Agent-Id` header so the scope=private visibility filter
    // below has a known principal to compare `metadata.agent_id`
    // against. Pre-#910 `kg_query` returned every reachable target
    // node regardless of the target memory's `metadata.scope` — a
    // caller could enumerate scope=private targets owned by other
    // agents by walking from a public source row. Anonymous callers
    // get a per-request `anonymous:req-…` id and see only
    // non-private targets.
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };

    // Astra cross-file review (2026-09-09): normalise ONCE at ingress exactly
    // as the MCP twin does (`str::trim`, empty ⇒ absent), so a padded value
    // validates AND filters/compares on the same string on both twins.
    let namespace = body
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let as_agent = body
        .as_agent
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    for (field, value) in [("namespace", namespace), ("as_agent", as_agent)] {
        if let Some(value) = value
            && let Err(e) = validate::validate_namespace(value)
        {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": crate::errors::msg::invalid(field, e)})),
            )
                .into_response();
        }
    }

    // #3499: match HTTP recall/search's header-bound scope selector.
    if as_agent.is_some_and(|scope| scope != caller) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "agent_id_query_header_mismatch: as_agent disagrees with authenticated caller"})),
        ).into_response();
    }

    // S82's wire shape sends `from` instead of `source_id`; resolve
    // the canonical id from either field with `source_id` taking
    // precedence when both are supplied.
    //
    // #869 audit (Category B — safe default): empty `String` flows
    // into `validate_id` below which returns a typed 400 with the
    // "invalid source_id" envelope.
    let source_id = body
        .source_id
        .clone()
        .or_else(|| body.from.clone())
        .unwrap_or_default();
    if let Err(e) = validate::validate_id(&source_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("source_id", e)})),
        )
            .into_response();
    }
    let max_depth = body.max_depth.unwrap_or(1);
    let valid_at = body
        .valid_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(t) = valid_at
        && let Err(e) = validate::validate_expires_at_format(t)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("invalid valid_at: {e}")})),
        )
            .into_response();
    }
    let allowed_agents: Option<Vec<String>> = body.allowed_agents.as_ref().map(|v| {
        v.iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    });
    if let Some(agents) = allowed_agents.as_ref() {
        for a in agents {
            if let Err(e) = validate::validate_agent_id(a) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": format!("invalid allowed_agents entry: {e}")})),
                )
                    .into_response();
            }
        }
    }

    // v0.7.0 ARCH-2 FX-C2-batch5 (2026-05-27): postgres dispatches via
    // the new `MemoryStore::kg_query` trait method (the SAL is the
    // canonical kg_query surface). The legacy `kg_query_via_store`
    // helper stays in place for out-of-tree back-compat but new routes
    // ride the trait. Backend (AGE vs CTE) is still resolved at
    // adapter connect time inside `kg_query_with_history`.
    // Temporal/agent filters are applied client-side post-traversal
    // because the AGE Cypher path returns the unfiltered topology —
    // match the SQLite recursive-CTE wire shape.
    #[cfg(feature = "sal-postgres")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return match app
            .store
            .kg_query(&source_id, max_depth, body.include_invalidated)
            .await
        {
            Ok(nodes) => {
                // #910 — fetch each target's metadata, filter by the
                // scope=private visibility rule (see
                // `kg_query_filter_visible`). Pre-#910 every reachable
                // target was returned verbatim regardless of the
                // target's owner / scope.
                let target_ids: std::collections::HashSet<String> = nodes
                    .iter()
                    .flat_map(|n| n.path.split("->").map(str::to_string))
                    .collect();
                let visible = kg_query_filter_visible(
                    &app, &caller, target_ids, &source_id, namespace, as_agent,
                )
                .await;
                // #3499: exact target-namespace filter on the result rows.
                let nodes: Vec<_> = nodes
                    .into_iter()
                    .filter(|n| namespace.is_none_or(|ns| n.target_namespace == ns))
                    .collect();
                let nodes: Vec<_> = nodes
                    .into_iter()
                    .filter(|n| n.path.split("->").all(|id| visible.contains(id)))
                    .collect();

                // S82's wire shape — when `to` is supplied, project a
                // single-path `paths` array of node-id chains so the
                // find-paths style consumer can read the result back
                // without a separate `find_paths` route.
                // #3424 — project through the SHARED wire projection instead
                // of a second hand-built object that omitted five of the nine
                // documented fields.
                let projected: Vec<crate::models::KgQueryNode> =
                    nodes.iter().map(kg_row_to_node).collect();
                let memories_json = kg_query_memories_json(&projected);
                let mut paths_json: Vec<serde_json::Value> = Vec::new();
                if let Some(target) = body.to.as_deref() {
                    // Find the first traversal path that ends at `target`
                    // and project the chain as a list of node ids.
                    for n in &nodes {
                        if n.target_id == target {
                            let chain: Vec<String> =
                                n.path.split("->").map(str::to_string).collect();
                            paths_json.push(serde_json::Value::Array(
                                chain.into_iter().map(serde_json::Value::String).collect(),
                            ));
                            break;
                        }
                    }
                } else {
                    for n in &nodes {
                        paths_json.push(serde_json::Value::String(n.path.clone()));
                    }
                }
                Json(json!({
                    "source_id": source_id,
                    "max_depth": max_depth,
                    "memories": memories_json,
                    "paths": paths_json,
                    "count": nodes.len(),
                }))
                .into_response()
            }
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("max_depth") || msg.contains("depth") {
                    (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        Json(json!({"error": msg})),
                    )
                        .into_response()
                } else {
                    store_err_to_response(e)
                }
            }
        };
    }

    // #910 — apply scope=private visibility filter on the SQLite path
    // too. The kg_query DB function returns the full reachable
    // topology with target metadata absent from the row shape; we
    // post-fetch each target's `metadata.scope` / `metadata.agent_id`
    // inside the same lock window so the filter sees an atomic view
    // of the traversal.
    let lock = app.db.lock().await;
    let kg_res = db::kg_query(
        &lock.0,
        &source_id,
        max_depth,
        valid_at,
        allowed_agents.as_deref(),
        body.limit,
        body.include_invalidated,
    );
    let nodes_opt = match &kg_res {
        Ok(nodes) => {
            // v0.7.0 F-E3 fix (#1436): route through the canonical
            // `is_visible_to_caller` helper. Pre-fix the predicate was
            // inlined here missing the inbox carve-out
            // (`target_agent_id` short-circuit) — the same defect class
            // #951 closed at the SAL layer.
            let mut visible: std::collections::HashSet<String> =
                std::collections::HashSet::with_capacity(nodes.len());
            for id in nodes.iter().flat_map(|n| n.path.split("->")) {
                if let Ok(Some(mem)) = db::get(&lock.0, id) {
                    if crate::visibility::is_readable_on_query_with_scope(
                        &mem,
                        Some(&caller),
                        if id == source_id {
                            Some(mem.namespace.as_str())
                        } else {
                            namespace
                        },
                        as_agent,
                    ) {
                        visible.insert(id.to_string());
                    }
                }
            }
            Some(visible)
        }
        Err(_) => None,
    };
    drop(lock);
    match kg_res {
        Ok(nodes) => {
            let visible = nodes_opt.unwrap_or_default();
            let nodes: Vec<_> = nodes
                .into_iter()
                .filter(|n| n.path.split("->").all(|id| visible.contains(id)))
                // #3499: exact target-namespace filter on the result rows.
                .filter(|n| namespace.is_none_or(|ns| n.target_namespace == ns))
                .collect();
            // #3424 — the SAME shared projection the postgres branch uses.
            let memories_json = kg_query_memories_json(&nodes);
            let paths_json: Vec<&str> = nodes.iter().map(|n| n.path.as_str()).collect();
            Json(json!({
                "source_id": source_id,
                "max_depth": max_depth,
                "memories": memories_json,
                "paths": paths_json,
                "count": nodes.len(),
            }))
            .into_response()
        }
        Err(e) => {
            // The `kg_query` DB layer raises explicit errors for
            // depth=0 and for max_depth past the supported ceiling;
            // those are caller-fixable, not server faults.
            let msg = e.to_string();
            if msg.contains("max_depth") {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({"error": msg})),
                )
                    .into_response();
            }
            crate::handlers::errors::handler_error_500(&e)
        }
    }
}
