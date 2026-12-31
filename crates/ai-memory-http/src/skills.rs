// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! HTTP handlers for the v0.7.0 skills surface (#650 follow-up
//! per-domain split). Each handler is a thin Axum-layer wrapper that
//! transforms request data into the canonical JSON params the
//! underlying MCP `handle_skill_*` substrate functions expect, then
//! shapes their `Result<Value, String>` into the appropriate HTTP
//! status code.
//!
//! All handlers were extracted verbatim from `src/handlers/http.rs`
//! (commit 88d9a96, lines 7591-7782); wire compatibility is preserved
//! via the `pub use skills::*` re-export from `src/handlers/mod.rs`.
//!
//! # v0.7.0 #949 (Track A QC sweep, 2026-05-20) — admin-role gate on
//! every skill route
//!
//! Pre-#949 none of the 7 routes accepted a `HeaderMap`, resolved the
//! caller, or applied any cross-tenant gate. Skills are executable
//! artefacts (SKILL.md + resources + signing surface) — the supply-
//! chain attack surface is broader than a memory row:
//!
//! - register / promote / compose: WRITE surfaces that mint or
//!   re-mint executable capabilities. Cross-tenant write = forged
//!   provenance on a skill that other agents will subsequently
//!   activate.
//! - export: WRITES to the daemon-host filesystem (target_folder
//!   resolved on the daemon, written under the daemon user). Cross-
//!   tenant export = arbitrary-path write surface from any caller.
//! - list / get / resource: READ surfaces that exfiltrate skill
//!   bodies, manifests, and resource blobs (potentially tagged with
//!   another tenant's `signing_agent`).
//!
//! Posture: **admin-only across all 7 routes** via
//! [`crate::handlers::admin_role::require_admin`]. This is the same
//! shape #957 (`export_memories`) and #946 (`list_agents`) use for
//! their corpus-scale admin surfaces. Skills don't carry a Memory-
//! shaped `metadata.scope` / `metadata.agent_id` in the canonical
//! `Memory` struct the `crate::visibility::is_visible_to_caller`
//! helper operates on — the skill `signing_agent` column is only
//! populated when the daemon boots with a keypair (the default install
//! has none). A per-owner gate based on `signing_agent` would be open
//! by default; the admin gate is closed by default. Per the v0.7.0
//! safe-by-default posture, every skill HTTP surface MUST be admin-
//! only until a future cluster lands a richer skill-ACL model.

use crate::handlers::identity_binding::IdentityHeaders;

use crate::models::field_names;
use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use serde::Deserialize;
use serde_json::json;

use super::AppState;

/// Tracing target for the skills HTTP handlers (#1558 tracing-target SSOT).
const SKILLS_TRACE_TARGET: &str = "ai_memory::handlers::skills";

/// #3183 — fail-closed guard for the **SQLite-only** skills plane.
///
/// Every handler below reaches the skills substrate through
/// `crate::mcp::handle_skill_*`, which is typed on a
/// `rusqlite::Connection`, so each one takes `app.db.lock()`. On a
/// postgres-backed daemon `app.db` is NOT the operator's database — it is
/// the node-local scratch SQLite file `bootstrap_serve` opens against
/// `--db`: empty, invisible to every peer, and discarded when the
/// container restarts (`src/store/postgres.rs` `migrate_v82`: "postgres
/// ships no skills table"). Persisting an executable artefact there while
/// the daemon advertises a skills plane is a split-brain + claims-truth
/// defect, so the handlers REFUSE instead of writing to the wrong
/// database (North Star: degrade, never corrupt — the worst case on
/// postgres is a loud 501, never a silent local write).
///
/// Returns `Some(501)` carrying the documented postgres envelope from
/// [`crate::handlers::postgres_not_implemented`] — byte-identical in shape
/// to every other un-migrated surface — when the daemon is
/// postgres-backed, and `None` on sqlite.
///
/// This is the defence-in-depth twin of the router-layer gate, not a
/// replacement for it: the 8 `/api/v1/skill/*` paths are absent from
/// [`crate::handlers::postgres_endpoint_supported`], so
/// `postgres_route_gate` already 501s them on the wire, and that
/// partition is frozen by `tests/pg_supported_route_inventory_gate_2799.rs`
/// (`expected_fully_501_paths`). Duplicating the refusal at the handler
/// means a future middleware reorder, a direct in-process call, or a
/// custom router assembled without the gate can never re-open the
/// silent-local-write path. The postgres port is tracked by #2804.
/// `#2804` (`#2803`) — map a PostgreSQL `StoreError` from the native PG skills
/// plane into a sanitized HTTP response.
#[cfg(all(feature = "sal", feature = "sal-postgres"))]
fn pg_skill_err_to_response(err: crate::store::StoreError) -> axum::response::Response {
    match &err {
        crate::store::StoreError::NotFound { id } => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("{}: {id}", crate::errors::msg::SKILL_NOT_FOUND)})),
        )
            .into_response(),
        crate::store::StoreError::InvalidInput { detail } => {
            (StatusCode::BAD_REQUEST, Json(json!({"error": detail}))).into_response()
        }
        crate::store::StoreError::IntegrityFailed { detail } => {
            (StatusCode::BAD_REQUEST, Json(json!({"error": detail}))).into_response()
        }
        _ => super::store_err_to_response(err),
    }
}

/// Resolve the backing [`crate::store::postgres::PostgresStore`] when the
/// daemon is running on PostgreSQL (`#2804`). Returns `None` on SQLite.
#[cfg(all(feature = "sal", feature = "sal-postgres"))]
fn pg_skills_store(app: &AppState) -> Option<&crate::store::postgres::PostgresStore> {
    if matches!(app.storage_backend, super::StorageBackend::Postgres) {
        app.store
            .as_any()
            .downcast_ref::<crate::store::postgres::PostgresStore>()
    } else {
        None
    }
}

/// Fallback refusal only when `StorageBackend::Postgres` is active without a
/// downcastable `PostgresStore` (e.g. `sal`-only build without `sal-postgres`).
#[cfg(feature = "sal")]
fn refuse_skills_on_postgres(
    app: &AppState,
    endpoint: &'static str,
) -> Option<axum::response::Response> {
    if matches!(app.storage_backend, super::StorageBackend::Postgres) {
        #[cfg(feature = "sal-postgres")]
        if pg_skills_store(app).is_some() {
            return None;
        }
        return Some(crate::handlers::postgres_not_implemented(endpoint));
    }
    None
}

/// Non-`sal` builds compile no postgres adapter at all, so
/// `AppState::storage_backend` is structurally
/// [`super::StorageBackend::Sqlite`] and `app.db` IS the operator's
/// database. The guard is a compile-time no-op there (the `sal`-gated
/// [`crate::handlers::postgres_not_implemented`] helper does not exist in
/// this build).
#[cfg(not(feature = "sal"))]
fn refuse_skills_on_postgres(
    _app: &AppState,
    _endpoint: &'static str,
) -> Option<axum::response::Response> {
    None
}

/// `POST /api/v1/skill` — register a new skill from an inline body.
pub async fn skill_register_route(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    // #3183 — the skills substrate is sqlite-only; on a postgres-backed
    // daemon `app.db` below is the node-local scratch file, not the
    // operator's store. Refuse BEFORE the admin gate, mirroring the
    // ordering `postgres_route_gate` already enforces on the wire.
    if let Some(resp) = refuse_skills_on_postgres(&app, super::routes::SKILL_REGISTER) {
        return resp;
    }
    // #949 — admin-only. Skill registration mints an executable
    // artefact; non-admin callers MUST NOT be able to plant a row
    // other agents will subsequently activate.
    // #8832 — the admin-gated header principal is the authenticated caller a
    // caller-supplied `_visibility` binding is held to (the same principal
    // `skill_promote_route` stamps), never a body field.
    let caller = match crate::handlers::admin_role::require_admin(&app, &headers, "skill_register")
    {
        Ok(caller) => caller,
        Err(resp) => return resp,
    };
    let kp = (*app.active_keypair).as_ref();
    // #10830 (`S3-P1-1`) — enforce `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1` /
    // `asi-hard` on HTTP `POST /api/v1/skill`: refuse when no signing keypair
    // matching `caller` can sign the registration.
    if crate::identity::attest::global_strict_attestation_enabled()
        && kp.is_none_or(|k| !k.can_sign() || k.agent_id != caller)
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "code": crate::errors::error_codes::ATTESTATION_FAILED,
                "error": crate::identity::attest::ATTESTATION_REFUSED_UNSIGNED_SURFACE,
            })),
        )
            .into_response();
    }
    #[cfg(all(feature = "sal", feature = "sal-postgres"))]
    if let Some(pg) = pg_skills_store(&app) {
        return match pg.pg_skill_register(&body, kp, &caller).await {
            Ok(v) => (StatusCode::OK, Json(v)).into_response(),
            Err(e) => pg_skill_err_to_response(e),
        };
    }
    let lock = app.db.lock().await;
    match crate::mcp::handle_skill_register_as(
        &lock.0,
        &body,
        kp,
        &caller,
        // #8771: `require_admin` above is the shipped governance grant.
        &crate::identity::object_owner::MutationPrincipal::Granted,
    ) {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        // #8832 (B-11) — a register-metadata refusal carries its typed class:
        // the same text MCP and CLI print, plus its wire `code` and status
        // (the `AGENT_ID_MISMATCH` pattern of `handlers/create.rs`).
        Err(e) => match e.downcast_ref::<crate::mcp::RegisterMetadataRefusal>() {
            Some(refusal) => (
                register_refusal_status(*refusal),
                Json(json!({"code": refusal.code(), "error": refusal.message()})),
            )
                .into_response(),
            // #3762 — forward the renderer's closed-vocabulary text verbatim
            // so HTTP says byte-identically what MCP says; the absolute jail
            // path lives on the operator log at the refusal site, never here.
            None => (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": e.to_string()})),
            )
                .into_response(),
        },
    }
}

/// #8832 (B-11) — the HTTP status of a register-metadata refusal class: a
/// binding naming another principal and an unresolved principal are 403
/// (the caller may not own that binding), a shadowing supersede is 409, and
/// every malformed form is 400.
const fn register_refusal_status(refusal: crate::mcp::RegisterMetadataRefusal) -> StatusCode {
    use crate::mcp::RegisterMetadataRefusal as R;
    match refusal {
        R::ForeignBinding | R::UnresolvedPrincipal => StatusCode::FORBIDDEN,
        R::ShadowsExisting => StatusCode::CONFLICT,
        R::ReservedKey | R::MalformedBinding | R::ScopeInvalid | R::ScopeNotMember => {
            StatusCode::BAD_REQUEST
        }
    }
}

/// `GET /api/v1/skill/list?namespace=<ns>&filter=<text>`.
///
/// Query params mirror the MCP `namespace` and `filter` keys.
#[derive(Deserialize)]
pub struct SkillListQuery {
    pub namespace: Option<String>,
    pub filter: Option<String>,
    /// #2024 — include RETIRED skills in the listing (default hides them).
    pub include_retired: Option<bool>,
}

pub async fn skill_list_route(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Query(q): Query<SkillListQuery>,
) -> impl IntoResponse {
    // #3183 — the skills substrate is sqlite-only; on a postgres-backed
    // daemon `app.db` below is the node-local scratch file, not the
    // operator's store. Refuse BEFORE the admin gate, mirroring the
    // ordering `postgres_route_gate` already enforces on the wire.
    if let Some(resp) = refuse_skills_on_postgres(&app, super::routes::SKILL_LIST) {
        return resp;
    }
    // #949 — admin-only. The list payload enumerates every skill in
    // the requested namespace including bodies that may be tagged
    // with another tenant's `signing_agent`. Cross-tenant
    // enumeration of executable artefacts is a supply-chain probe
    // vector.
    if let Err(resp) = crate::handlers::admin_role::require_admin(&app, &headers, "skill_list") {
        return resp;
    }
    #[cfg(all(feature = "sal", feature = "sal-postgres"))]
    if let Some(pg) = pg_skills_store(&app) {
        return match pg
            .pg_skill_list(
                q.namespace.as_deref(),
                q.filter.as_deref(),
                q.include_retired.unwrap_or(false),
            )
            .await
        {
            Ok(v) => (StatusCode::OK, Json(v)).into_response(),
            Err(e) => pg_skill_err_to_response(e),
        };
    }
    let mut params = json!({});
    if let Some(ns) = q.namespace {
        params["namespace"] = json!(ns);
    }
    if let Some(f) = q.filter {
        params["filter"] = json!(f);
    }
    if let Some(ir) = q.include_retired {
        params[field_names::INCLUDE_RETIRED] = json!(ir);
    }
    let lock = app.db.lock().await;
    match crate::mcp::handle_skill_list(&lock.0, &params, None) {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => {
            // #1261 — never forward the raw substrate error (often a
            // `rusqlite::Error` string carrying SQL fragments) on the
            // HTTP wire. Log the raw text for operators, surface a
            // generic "internal server error" to the caller.
            tracing::error!(
                target: SKILLS_TRACE_TARGET,
                error = %e,
                "skill_list_route: substrate error (sanitized for wire response, #1261)"
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
            )
                .into_response()
        }
    }
}

/// `GET /api/v1/skill/{id}` — full activation payload (body included).
pub async fn skill_get_route(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
) -> impl IntoResponse {
    // #3183 — the skills substrate is sqlite-only; on a postgres-backed
    // daemon `app.db` below is the node-local scratch file, not the
    // operator's store. Refuse BEFORE the admin gate, mirroring the
    // ordering `postgres_route_gate` already enforces on the wire.
    if let Some(resp) = refuse_skills_on_postgres(&app, super::routes::SKILL_ID) {
        return resp;
    }
    // #949 — admin-only. The GET response includes the full
    // (decompressed) skill body — the executable capability bundle.
    if let Err(resp) = crate::handlers::admin_role::require_admin(&app, &headers, "skill_get") {
        return resp;
    }
    #[cfg(all(feature = "sal", feature = "sal-postgres"))]
    if let Some(pg) = pg_skills_store(&app) {
        return match pg.pg_skill_get(&id).await {
            Ok(v) => (StatusCode::OK, Json(v)).into_response(),
            Err(e) => pg_skill_err_to_response(e),
        };
    }
    let params = json!({"skill_id": id});
    let lock = app.db.lock().await;
    match crate::mcp::handle_skill_get(&lock.0, &params, None) {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => skill_read_error_response("skill_get_route", &e, &id, None),
    }
}

/// v1.0.0 #8834 — the closed-vocabulary error mapper of the skill read
/// routes (`GET /skill/{id}` and `GET /skill/{id}/resource`).
///
/// The substrate error `e` is NEVER rendered. It is only compared against
/// the text our own builders produce for this request's `skill_id` (and
/// resource path); the wire body is then rebuilt from those builders, so
/// nothing the store returned (SQL fragments, a decoder message, a stored
/// resource path) reaches the caller. A verify-on-read failure is the
/// caller's 400 (the stored row is not servable); anything outside the
/// vocabulary is logged and returned as the #1261 sanitized 500.
fn skill_read_error_response(
    route: &'static str,
    e: &str,
    skill_id: &str,
    resource_path: Option<&str>,
) -> axum::response::Response {
    let (status, text) = skill_read_status_text(route, e, skill_id, resource_path);
    (status, Json(json!({"error": text}))).into_response()
}

/// The status and wire text [`skill_read_error_response`] renders; split out
/// so the parity test pins one status and one body per class on every read
/// route (#8834).
fn skill_read_status_text(
    route: &'static str,
    e: &str,
    skill_id: &str,
    resource_path: Option<&str>,
) -> (StatusCode, String) {
    let class = crate::mcp::SkillReadClass::classify(e, skill_id, resource_path);
    if class.is_sanitized() {
        // #1261 — never forward the raw substrate error (often a
        // `rusqlite::Error` string carrying SQL fragments) or a decoder
        // message (which can name a stored resource path) on the HTTP wire.
        // Log the raw text; emit a generic error to the caller.
        tracing::error!(
            target: SKILLS_TRACE_TARGET,
            route,
            error = %e,
            "skill read route: substrate error (sanitized for wire response, #1261)"
        );
    }
    (skill_read_class_status(class), class.caller_text(skill_id))
}

/// The HTTP status of a skill read class: a missing skill or resource is a
/// 404, a stored row that is not servable is the caller's 400, and a
/// sanitized class is the #1261 500.
const fn skill_read_class_status(class: crate::mcp::SkillReadClass<'_>) -> StatusCode {
    use crate::mcp::SkillReadClass as C;
    match class {
        C::NotFound | C::ResourceNotFound(_) => StatusCode::NOT_FOUND,
        C::Decode | C::Substrate | C::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        C::DigestMismatch
        | C::SignatureInvalid
        | C::SignerKeyUnavailable
        | C::SignatureMissing
        | C::ResourceIntegrity
        | C::ResourcePathRequired
        | C::ResourceReferenceOnly(_) => StatusCode::BAD_REQUEST,
    }
}

/// #9174 R2 — the export route's status and wire text. The text is
/// [`crate::mcp::classify_skill_export_failure`], the SAME function the MCP tool
/// renders, so the two surfaces are byte-identical by construction (#3762);
/// a read class keeps its read-route status, an export refusal is a 400.
fn skill_export_failure_status(failure: &crate::mcp::SkillExportFailure) -> (StatusCode, String) {
    let (class, text) = crate::mcp::classify_skill_export_failure(failure);
    let status = match class {
        crate::mcp::SkillExportClass::Read(read) => skill_read_class_status(read),
        crate::mcp::SkillExportClass::Refused => StatusCode::BAD_REQUEST,
    };
    (status, text)
}

/// `GET /api/v1/skill/{id}/resource?path=<resource_path>`.
#[derive(Deserialize)]
pub struct SkillResourceQuery {
    pub path: String,
}

pub async fn skill_resource_route(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
    Query(q): Query<SkillResourceQuery>,
) -> impl IntoResponse {
    // #3183 — the skills substrate is sqlite-only; on a postgres-backed
    // daemon `app.db` below is the node-local scratch file, not the
    // operator's store. Refuse BEFORE the admin gate, mirroring the
    // ordering `postgres_route_gate` already enforces on the wire.
    if let Some(resp) = refuse_skills_on_postgres(&app, super::routes::SKILL_ID_RESOURCE) {
        return resp;
    }
    // #949 — admin-only. Skill resource blobs are part of the
    // executable bundle (scripts, prompts, fixtures) and inherit
    // the same supply-chain threat surface as the skill body.
    if let Err(resp) = crate::handlers::admin_role::require_admin(&app, &headers, "skill_resource")
    {
        return resp;
    }
    #[cfg(all(feature = "sal", feature = "sal-postgres"))]
    if let Some(pg) = pg_skills_store(&app) {
        return match pg.pg_skill_resource(&id, &q.path).await {
            Ok(v) => (StatusCode::OK, Json(v)).into_response(),
            Err(e) => pg_skill_err_to_response(e),
        };
    }
    let params = json!({
        "skill_id": id,
        (field_names::RESOURCE_PATH): &q.path,
    });
    let lock = app.db.lock().await;
    match crate::mcp::handle_skill_resource(&lock.0, &params, None) {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => skill_read_error_response("skill_resource_route", &e, &id, Some(&q.path)),
    }
}

/// `POST /api/v1/skill/{id}/export`.
///
/// Body: `{ "target_folder": "<path>" }`. The path is resolved on the
/// daemon host, so the operator must ensure it's writable by the
/// daemon user.
#[derive(Deserialize)]
pub struct SkillExportBody {
    pub target_folder: String,
}

pub async fn skill_export_route(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
    Json(body): Json<SkillExportBody>,
) -> impl IntoResponse {
    // #3183 — the skills substrate is sqlite-only; on a postgres-backed
    // daemon `app.db` below is the node-local scratch file, not the
    // operator's store. Refuse BEFORE the admin gate, mirroring the
    // ordering `postgres_route_gate` already enforces on the wire.
    if let Some(resp) = refuse_skills_on_postgres(&app, super::routes::SKILL_ID_EXPORT) {
        return resp;
    }
    // #949 — admin-only. Export writes `target_folder` on the daemon
    // host (resolved by the daemon, written under the daemon user);
    // any non-admin caller would gain an arbitrary-path write
    // primitive on the host filesystem. Same admin-class shape as
    // #957 (`export_memories`).
    if let Err(resp) = crate::handlers::admin_role::require_admin(&app, &headers, "skill_export") {
        return resp;
    }
    #[cfg(all(feature = "sal", feature = "sal-postgres"))]
    if let Some(pg) = pg_skills_store(&app) {
        let fallback_root = {
            let lock = app.db.lock().await;
            lock.1
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("skills-export")
        };
        return match pg
            .pg_skill_export(&id, &body.target_folder, &fallback_root)
            .await
        {
            Ok(v) => (StatusCode::OK, Json(v)).into_response(),
            Err(e) => pg_skill_err_to_response(e),
        };
    }
    let params = json!({
        "skill_id": id,
        (field_names::TARGET_FOLDER): body.target_folder,
    });
    let lock = app.db.lock().await;
    let kp = (*app.active_keypair).as_ref();
    // #3357 — `lock.1` is the resolved store path; it anchors the default
    // export jail root (`<db parent>/skills-export`).
    // #9174 R2 — the failure is typed; its caller text comes from the one
    // mapping the MCP tool renders too (byte-identical, #3762).
    match crate::mcp::handle_skill_export_classified(&lock.0, &lock.1, &params, kp, None) {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(failure) => {
            let (status, text) = skill_export_failure_status(&failure);
            (status, Json(json!({"error": text}))).into_response()
        }
    }
}

/// `POST /api/v1/skill/{id}/promote`.
///
/// Path `{id}` is the source **reflection** id (not a skill id — the
/// promote verb consumes a reflection and produces a skill). Body
/// carries the new skill's `name`, `description`, and optional
/// `parameters_schema`.
#[derive(Deserialize)]
pub struct SkillPromoteBody {
    pub name: String,
    pub description: String,
    pub parameters_schema: Option<serde_json::Value>,
}

pub async fn skill_promote_route(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
    Json(body): Json<SkillPromoteBody>,
) -> impl IntoResponse {
    // #3183 — the skills substrate is sqlite-only; on a postgres-backed
    // daemon `app.db` below is the node-local scratch file, not the
    // operator's store. Refuse BEFORE the admin gate, mirroring the
    // ordering `postgres_route_gate` already enforces on the wire.
    if let Some(resp) = refuse_skills_on_postgres(&app, super::routes::SKILL_ID_PROMOTE) {
        return resp;
    }
    // #949 — admin-only. Promote consumes a reflection memory and
    // mints a new skill row carrying the promoting agent's signing
    // surface. Cross-tenant promote = laundering an executable
    // capability through someone else's reflection.
    let caller = match super::admin_role::require_admin(&app, &headers, "skill_promote") {
        Ok(caller) => caller,
        Err(response) => return response,
    };
    let is_admin = crate::identity::is_admin_agent_in(&caller, &app.admin_agent_ids)
        && super::admin_role::is_admin_caller_trusted(&app, &headers, &caller);
    let read_caller = if is_admin {
        None
    } else {
        Some(caller.as_str())
    };
    #[cfg(all(feature = "sal", feature = "sal-postgres"))]
    if let Some(pg) = pg_skills_store(&app) {
        let ctx = if is_admin {
            crate::store::CallerContext::for_admin(caller.clone())
        } else {
            crate::store::CallerContext::for_agent(caller.clone())
        };
        let kp = (*app.active_keypair).as_ref();
        return match pg
            .pg_skill_promote(
                &ctx,
                &id,
                &body.name,
                &body.description,
                body.parameters_schema.as_ref(),
                kp,
                &caller,
            )
            .await
        {
            Ok(v) => (StatusCode::OK, Json(v)).into_response(),
            Err(e) => pg_skill_err_to_response(e),
        };
    }
    let mut params = json!({
        (field_names::REFLECTION_ID): id,
        (field_names::SKILL_NAME): body.name,
        (field_names::SKILL_DESCRIPTION): body.description,
    });
    if let Some(ps) = body.parameters_schema {
        params[field_names::PARAMETERS_SCHEMA] = ps;
    }
    let lock = app.db.lock().await;
    let kp = (*app.active_keypair).as_ref();
    match crate::mcp::handle_skill_promote_for_caller(
        &lock.0,
        &params,
        kp,
        &caller,
        read_caller,
        // #8772: `require_admin` above is the shipped governance grant.
        &crate::identity::object_owner::MutationPrincipal::Granted,
    ) {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => {
            // #10142 / #10178 / #10182 — a sealed-at-rest reflection or
            // `reflects_on` source refuses with typed 409 `SEALED_EXPORT_REFUSED`,
            // matching every other sealed export boundary (`refusal_response`).
            if let Some(refused) = e.downcast_ref::<crate::export_sealed::SealedExportRefused>() {
                return crate::export_sealed::refusal_response(refused);
            }
            // #3707 / #6115 - the chain may carry a store or driver `Display`
            // (SQL fragments, paths); the caller gets the class text below.
            // #6131 F5 - `mcp_foreign_err` below owns the ONE operator log
            // line for this failure (detail at error for a foreign root, warn
            // for a typed refusal), so this arm does not log it again.
            let status = promote_error_status(&e);
            // #6125 - the same classifier the MCP path of this operation
            // uses: our own typed refusal / not-found text reaches the
            // caller, a foreign (db / fs / codec) root becomes its class
            // constant. `mcp_foreign_err` also owns the operator log line.
            (status, Json(json!({"error": promote_error_message(e)}))).into_response()
        }
    }
}

/// #3707 / #6115 / #6125 - caller-facing message for a failed skill-promote,
/// byte-identical to the text the MCP tool returns for the same chain
/// (`crate::mcp::error_text::mcp_foreign_err`): first-party refusals keep
/// their typed text, store / driver / io text is replaced by its class
/// constant and never crosses to the wire.
fn promote_error_message(e: anyhow::Error) -> String {
    crate::mcp::error_text::mcp_foreign_err("skill_promote_route", e)
}

/// #4622 / #10142 - HTTP status for a failed skill-promote: 409 when the chain
/// carries `SealedExportRefused`, 404 when it carries `ReflectionNotFound`, and
/// 400 otherwise — always by typed root, never by matching error text.
fn promote_error_status(e: &anyhow::Error) -> StatusCode {
    if e.downcast_ref::<crate::export_sealed::SealedExportRefused>()
        .is_some()
    {
        StatusCode::CONFLICT
    } else if e
        .downcast_ref::<crate::errors::ReflectionNotFound>()
        .is_some()
    {
        StatusCode::NOT_FOUND
    } else {
        StatusCode::BAD_REQUEST
    }
}

/// `POST /api/v1/skill/{id}/compose`.
///
/// Body: `{ "budget_tokens": <N?> }`. Returns the skill body plus the
/// reflections declared in its `composes_with_reflections` frontmatter.
#[derive(Deserialize, Default)]
pub struct SkillComposeBody {
    pub budget_tokens: Option<u64>,
}

pub async fn skill_compose_route(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
    body: Option<Json<SkillComposeBody>>,
) -> impl IntoResponse {
    // #3183 — the skills substrate is sqlite-only; on a postgres-backed
    // daemon `app.db` below is the node-local scratch file, not the
    // operator's store. Refuse BEFORE the admin gate, mirroring the
    // ordering `postgres_route_gate` already enforces on the wire.
    if let Some(resp) = refuse_skills_on_postgres(&app, super::routes::SKILL_ID_COMPOSE) {
        return resp;
    }
    // #949 — admin-only. Compose reads the skill body PLUS the
    // reflections declared in `composes_with_reflections` — a
    // multi-row read across the caller and other agents' reflection
    // memories. Cross-tenant compose = exfiltrate the skill author's
    // private reflection chain bundled with the executable body.
    let caller = match crate::handlers::admin_role::require_admin(&app, &headers, "skill_compose") {
        Ok(caller) => caller,
        Err(resp) => return resp,
    };
    let Json(body) = body.unwrap_or(Json(SkillComposeBody::default()));
    #[cfg(all(feature = "sal", feature = "sal-postgres"))]
    if let Some(pg) = pg_skills_store(&app) {
        let ctx = crate::store::CallerContext::for_admin(caller);
        return match pg.pg_skill_compose(&ctx, &id, body.budget_tokens).await {
            Ok(v) => (StatusCode::OK, Json(v)).into_response(),
            Err(e) => pg_skill_err_to_response(e),
        };
    }
    let _ = caller;
    let mut params = json!({"skill_id": id});
    if let Some(b) = body.budget_tokens {
        params[field_names::BUDGET_TOKENS] = json!(b);
    }
    let lock = app.db.lock().await;
    // #4059 — explicit HTTP-admin semantics preserved: this route is
    // admin-only (`require_admin` above), and an admin compose reads the
    // declared namespaces under the operator trust-all posture (`None`).
    match crate::mcp::handle_skill_compositional_context(&lock.0, &params, None) {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        // #8834 (code LOW 3) — one status and one sanitized body per
        // refusal class, as on get / resource / export.
        Err(e) => skill_read_error_response("skill_compose_route", &e, &id, None),
    }
}

/// `POST /api/v1/skill/{id}/retire` — #2024 operator-authorized skill
/// retire/unretire. Path `{id}` names the target skill_id; body carries
/// `{ unretire?, reason?, namespace?, name? }`.
#[derive(Deserialize, Default)]
pub struct SkillRetireBody {
    #[serde(default)]
    pub unretire: bool,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

pub async fn skill_retire_route(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
    body: Option<Json<SkillRetireBody>>,
) -> impl IntoResponse {
    // #3183 — the skills substrate is sqlite-only; on a postgres-backed
    // daemon `app.db` below is the node-local scratch file, not the
    // operator's store. Refuse BEFORE the admin gate, mirroring the
    // ordering `postgres_route_gate` already enforces on the wire.
    if let Some(resp) = refuse_skills_on_postgres(&app, super::routes::SKILL_ID_RETIRE) {
        return resp;
    }
    // #2024 — admin-only, like every other skill HTTP surface (#949).
    // Retire toggles the discovery + re-register lifecycle of an
    // executable artefact; cross-tenant retire is a supply-chain lever.
    let caller = match crate::handlers::admin_role::require_admin(&app, &headers, "skill_retire") {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Json(body) = body.unwrap_or(Json(SkillRetireBody::default()));
    #[cfg(all(feature = "sal", feature = "sal-postgres"))]
    if let Some(pg) = pg_skills_store(&app) {
        return match pg
            .pg_skill_retire(
                &id,
                body.unretire,
                body.reason.as_deref(),
                body.namespace.as_deref(),
                body.name.as_deref(),
                &caller,
            )
            .await
        {
            Ok(v) => (StatusCode::OK, Json(v)).into_response(),
            Err(e) => pg_skill_err_to_response(e),
        };
    }
    let _ = caller;
    let mut params = json!({
        "skill_id": id,
        "unretire": body.unretire,
    });
    if let Some(r) = body.reason {
        params["reason"] = json!(r);
    }
    if let Some(ns) = body.namespace {
        params["namespace"] = json!(ns);
    }
    if let Some(nm) = body.name {
        params["name"] = json!(nm);
    }
    let lock = app.db.lock().await;
    let kp = (*app.active_keypair).as_ref();
    match crate::mcp::handle_skill_retire(
        &lock.0,
        &params,
        kp,
        // #8771: `require_admin` above is the shipped governance grant.
        &crate::identity::object_owner::MutationPrincipal::Granted,
    ) {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => {
            if e.starts_with(crate::errors::msg::SKILL_NOT_FOUND) {
                (StatusCode::NOT_FOUND, Json(json!({"error": e}))).into_response()
            } else {
                (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response()
            }
        }
    }
}

/// `DELETE /api/v1/skill/{id}` — #2024 operator-authorized HARD PURGE of
/// the whole lineage the `{id}` skill belongs to. Body carries
/// `{ force? }` (retire-first gate bypass). Irreversible.
#[derive(Deserialize, Default)]
pub struct SkillDeleteBody {
    #[serde(default)]
    pub force: bool,
}

pub async fn skill_delete_route(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
    body: Option<Json<SkillDeleteBody>>,
) -> impl IntoResponse {
    // #3183 — the skills substrate is sqlite-only; on a postgres-backed
    // daemon `app.db` below is the node-local scratch file, not the
    // operator's store. Refuse BEFORE the admin gate, mirroring the
    // ordering `postgres_route_gate` already enforces on the wire.
    if let Some(resp) = refuse_skills_on_postgres(&app, super::routes::SKILL_ID) {
        return resp;
    }
    // #2024 — admin-only (#949). Purge is irreversible; the substrate's
    // retire-first safety gate (or explicit force) still applies underneath.
    let caller = match crate::handlers::admin_role::require_admin(&app, &headers, "skill_delete") {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Json(body) = body.unwrap_or(Json(SkillDeleteBody::default()));
    #[cfg(all(feature = "sal", feature = "sal-postgres"))]
    if let Some(pg) = pg_skills_store(&app) {
        return match pg.pg_skill_delete(&id, body.force, &caller).await {
            Ok(v) => (StatusCode::OK, Json(v)).into_response(),
            Err(e) => pg_skill_err_to_response(e),
        };
    }
    let _ = caller;
    let params = json!({ "skill_id": id, "force": body.force });
    let lock = app.db.lock().await;
    let kp = (*app.active_keypair).as_ref();
    match crate::mcp::handle_skill_delete(
        &lock.0,
        &params,
        kp,
        // #8771: `require_admin` above is the shipped governance grant.
        &crate::identity::object_owner::MutationPrincipal::Granted,
    ) {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => {
            if e.starts_with(crate::errors::msg::SKILL_NOT_FOUND) {
                (StatusCode::NOT_FOUND, Json(json!({"error": e}))).into_response()
            } else {
                (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response()
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_api {
    use super::*;

    pub fn promote_error_message(e: anyhow::Error) -> String {
        super::promote_error_message(e)
    }

    pub fn promote_error_status(e: &anyhow::Error) -> StatusCode {
        super::promote_error_status(e)
    }

    pub fn skill_read_status_text(
        route: &'static str,
        raw: &str,
        skill_id: &str,
        path: Option<&str>,
    ) -> (StatusCode, String) {
        super::skill_read_status_text(route, raw, skill_id, path)
    }

    pub fn skill_export_failure_status(
        failure: &crate::mcp::SkillExportFailure,
    ) -> (StatusCode, String) {
        super::skill_export_failure_status(failure)
    }
}

// (promote_status_4622_tests and skill_read_error_8834_tests relocated to tests/it_sqlite_http_cli/.)
