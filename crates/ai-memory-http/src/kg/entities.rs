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
use crate::validate;

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;
#[cfg(feature = "sal")]
use crate::handlers::store_err_to_response;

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
            crate::handlers::fed_fanout::fanout_into(
                app,
                crate::handlers::fed_fanout::FanoutEffect::Store(mem),
                &mut receipt,
            )
            .await
        }
        None => crate::handlers::fed_fanout::readback_failed(app, &reg.entity_id),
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
    let resolved_owner = match crate::handlers::parity::resolve_caller_agent_id(
        body.agent_id.as_deref(),
        &headers,
        None,
    ) {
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
            if let Some(resp) = crate::handlers::create::http_pre_governance_decision_gate(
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
        let filter = {
            let mut __f = crate::store::Filter::default();
            __f.namespace = namespace.map(str::to_string);
            __f.limit = 1000;
            __f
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
