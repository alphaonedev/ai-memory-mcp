// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 [#2402] — the ADMIN HTTP twin of `ai-memory quarantine list |
//! release <id>`.
//!
//! # Why the network surface exists at all
//!
//! [#1948] documented "operator dequarantine" as the route OUT of
//! `lifecycle_state = 'quarantined'` and shipped the SAL primitive with ZERO
//! operator callers. A quarantined row is hidden from every read lane, and
//! under `asi-hard` the `AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED` knob is
//! PINNED on, so on a fleet node the held row was unreachable and
//! unreleasable. The CLI twin covers an operator with shell access to the
//! host; a fleet is not operated that way at scale, so the same two verbs are
//! here.
//!
//! # The gate
//!
//! Both handlers run [`crate::handlers::admin_role::require_admin`] FIRST and
//! record the principal IT RETURNS as the audit actor. Precisely: that
//! principal is resolved from `X-Agent-Id`, and `require_admin` admits it only
//! when the name is on the operator's admin allowlist AND the deployment has
//! request authentication configured (or the explicit `#1570` legacy
//! header-trust opt-in) — and, under the `enforce` identity-binding posture,
//! only when the admin id is additionally KEY-ATTESTED to a per-agent api key
//! (`#2044`). So the recorded actor is always an ADMITTED admin principal, not
//! an arbitrary self-asserted id. The handlers themselves never read
//! `X-Agent-Id`: taking the id off the request rather than off the gate's
//! return value is exactly how the signed audit row for an operator override
//! would become attacker-chosen.
//!
//! # What is exposed
//!
//! The listing returns identifying metadata ONLY, never `content` — see
//! [`crate::models::QuarantinedMemory`]. A release routes through
//! [`crate::store::MemoryStoreSafety::operator_dequarantine`] (postgres) or
//! [`crate::db::operator_dequarantine`] (sqlite), each of which lands the
//! state change and the `memory.dequarantined` signed-chain row in ONE
//! transaction, so this surface cannot release a row without leaving a trace.
//! Boids item 3 R2.5 (#3266): the same release also DECONTAMINATES a
//! `contaminated` row (prior visible state restored, marker removed, a signed
//! `swarm.decontaminate` row appended) — the path is chosen by the state the
//! backend observes under its lock, never by this handler.
//!
//! [#2402]: https://github.com/alphaonedev/ai-memory-mcp/issues/2402
//! [#1948]: https://github.com/alphaonedev/ai-memory-mcp/issues/1948

use crate::handlers::identity_binding::IdentityHeaders;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::AppState;
#[cfg(feature = "sal")]
use super::StorageBackend;
use crate::db;

/// `require_admin` endpoint tag for the listing.
const LIST_ENDPOINT: &str = "quarantine_list";
/// `require_admin` endpoint tag for the release.
const RELEASE_ENDPOINT: &str = "quarantine_release";
/// `require_admin` endpoint tag for atomic subtree decontamination (#10646 G-13b).
const RELEASE_SUBTREE_ENDPOINT: &str = "quarantine_release_subtree";

/// Optional JSON body for `POST /api/v1/admin/quarantine/{id}/release-subtree`.
#[derive(Debug, Default, Deserialize)]
pub struct ReleaseSubtreeRequest {
    /// Maximum lineage depth to walk downstream of `{id}` (clamped to server ceiling).
    #[serde(default)]
    pub max_depth: Option<usize>,
    /// Preview only when `true` (zero writes and no audit event).
    #[serde(default)]
    pub dry_run: bool,
}

/// Query parameters for `GET /api/v1/admin/quarantine`.
#[derive(Debug, Deserialize)]
pub struct QuarantineListQuery {
    /// Restrict the listing to one namespace.
    pub namespace: Option<String>,
    /// #3945 — optional lifecycle state filter (`quarantined` or `contaminated`).
    pub state: Option<String>,
    /// Maximum rows to return. Clamped to
    /// [`crate::models::vocab::QUARANTINE_DEFAULT_LIST_LIMIT`] when absent and bounded
    /// by [`MAX_LIST_LIMIT`] regardless of what the caller asks for — an
    /// unbounded operator read of a federation-storm backlog is its own
    /// availability hazard.
    pub limit: Option<i64>,
}

/// Optional query parameters for `POST /api/v1/admin/quarantine/{id}/release`.
#[derive(Debug, Default, Deserialize)]
pub struct QuarantineReleaseQuery {
    /// #9150 — optional SHA-256 hex digest of the reviewed content; returns
    /// `409 Conflict` if the stored content changed since operator review.
    pub expected_content_hash: Option<String>,
}

/// Hard ceiling on one quarantine page. Mirrors the intent of the CLI
/// `--limit` default while refusing to let a wire caller ask for the whole
/// table in one response.
pub const MAX_LIST_LIMIT: i64 = 1_000;

/// Clamp a caller-supplied page size into `1..=MAX_LIST_LIMIT`.
///
/// A non-positive request is a caller error, not a licence to return
/// everything: it resolves to the default page rather than to `LIMIT 0`
/// (which would silently report an EMPTY quarantine — the one wrong answer
/// this endpoint must never give).
#[must_use]
pub fn clamp_limit(requested: Option<i64>) -> i64 {
    match requested {
        Some(n) if n > 0 => n.min(MAX_LIST_LIMIT),
        _ => crate::models::vocab::QUARANTINE_DEFAULT_LIST_LIMIT,
    }
}

/// `GET /api/v1/admin/quarantine` — list the memories currently held in
/// quarantine. Admin-gated, read-only.
pub async fn list_quarantined(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Query(q): Query<QuarantineListQuery>,
) -> impl IntoResponse {
    if let Err(resp) = crate::handlers::admin_role::require_admin(&app, &headers, LIST_ENDPOINT) {
        return resp;
    }
    let limit = clamp_limit(q.limit);
    let namespace = q.namespace.as_deref();
    let state_filter = q.state.as_deref().map(str::trim).filter(|s| !s.is_empty());

    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return match app
            .store
            .list_quarantined_by_state(namespace, state_filter, limit)
            .await
        {
            Ok(rows) => Json(json!({
                "count": rows.len(),
                (crate::models::field_names::QUARANTINED): rows,
                (crate::models::field_names::STORAGE_BACKEND): crate::storage::schema_guard::BACKEND_POSTGRES,
            }))
            .into_response(),
            Err(e) => super::store_err_to_response(e),
        };
    }

    let lock = app.db.lock().await;
    match db::list_quarantined_by_state(&lock.0, namespace, state_filter, limit) {
        // Same envelope as the postgres branch, `storage_backend` included: an
        // operator adjudicating a quarantine backlog must be able to tell WHICH
        // corpus answered without inferring it from the response's shape.
        Ok(rows) => Json(json!({
            "count": rows.len(),
            (crate::models::field_names::QUARANTINED): rows,
            (crate::models::field_names::STORAGE_BACKEND): crate::storage::schema_guard::BACKEND_SQLITE,
        }))
        .into_response(),
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

/// `POST /api/v1/admin/quarantine/{id}/release` — release one quarantined
/// memory back to `open`. Admin-gated; appends a `memory.dequarantined`
/// signed audit row in the same transaction as the state change.
///
/// Idempotent: an id that is not currently quarantined answers `200` with
/// `released: false` and writes NOTHING (no state change, no audit row). It is
/// deliberately not a `404`: "unknown id" and "already released" are
/// indistinguishable to a caller who cannot see quarantined rows, and turning
/// the difference into a status code would leak the existence of rows this
/// endpoint is not returning.
pub async fn release_quarantined(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
    Query(q): Query<QuarantineReleaseQuery>,
) -> impl IntoResponse {
    // The admin gate's RETURN VALUE is the audit actor: an id that passed the
    // admin allowlist, the #1570 authn requirement, and (under `enforce`) the
    // #2044 key-attestation binding. The handler never reads `X-Agent-Id`
    // itself — that is what keeps the signed row for an operator override from
    // being attacker-chosen.
    // #3943 — bind `is_admin` ONLY in the gate's Ok arm and thread it into
    // `for_admin_checked` below (the blessed swarm_rewind_http.rs shape):
    // deleting or moving this gate leaves `is_admin` undefined — a COMPILE
    // error — instead of a free-standing `true` that would still compile and
    // silently yield an admin-bypass context.
    let (caller, is_admin) =
        match crate::handlers::admin_role::require_admin(&app, &headers, RELEASE_ENDPOINT) {
            Ok(c) => (c, true),
            Err(resp) => return resp,
        };
    // `is_admin` is consumed only on the sal/postgres lane's admin
    // `CallerContext` below; the sqlite/default lane releases through the
    // caller-id path and needs no bypass flag. Bind-and-consume here so gate
    // removal is a compile error on every build, not only the sal one.
    #[cfg(not(feature = "sal"))]
    let _ = is_admin;

    // Forensic-chain entry BEFORE the write, matching `run_gc` / `import` /
    // `export`: the operator who triggered an override is captured even if
    // the storage write then fails.
    crate::governance::audit::record_decision(
        &caller,
        "allow",
        RELEASE_ENDPOINT,
        "",
        crate::governance::audit::ForensicPayload::new().ident("id", &id),
    );

    let expected_hash = q
        .expected_content_hash
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_admin_checked(caller.clone(), is_admin);
        if let Some(expected) = expected_hash {
            match app
                .store
                .get_content_for_quarantine_release(&ctx, &id)
                .await
            {
                Ok(Some(content))
                    if !crate::federation::peer_reputation::content_hash_matches(
                        &content, expected,
                    ) =>
                {
                    return (
                        axum::http::StatusCode::CONFLICT,
                        Json(json!({
                            "error": "quarantine release refused (#9150): stored content hash mismatch",
                            "id": id,
                            "released": false,
                        })),
                    )
                        .into_response();
                }
                Ok(_) => {}
                Err(e) => return super::store_err_to_response(e),
            }
        }
        return match app.store.operator_dequarantine(&ctx, &id).await {
            Ok(released) => Json(release_body(&id, released)).into_response(),
            Err(e) => super::store_err_to_response(e),
        };
    }

    let mut lock = app.db.lock().await;
    if let Some(expected) = expected_hash {
        match db::get_any(&lock.0, &id) {
            Ok(Some(row))
                if !crate::federation::peer_reputation::content_hash_matches(
                    &row.content,
                    expected,
                ) =>
            {
                return (
                    axum::http::StatusCode::CONFLICT,
                    Json(json!({
                        "error": "quarantine release refused (#9150): stored content hash mismatch",
                        "id": id,
                        "released": false,
                    })),
                )
                    .into_response();
            }
            Ok(_) => {}
            Err(e) => return crate::handlers::errors::handler_error_500(&e),
        }
    }
    match db::operator_dequarantine(&mut lock.0, &id, &caller) {
        Ok(released) => Json(release_body(&id, released)).into_response(),
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

/// Shared release response body, so both backends answer byte-identically.
fn release_body(id: &str, released: bool) -> serde_json::Value {
    json!({
        "id": id,
        "released": released,
    })
}

/// Parse an optional JSON body for `POST /api/v1/admin/quarantine/{id}/release-subtree`.
/// An empty body resolves to `ReleaseSubtreeRequest::default()`; a non-empty
/// malformed JSON body fails closed with `400 Bad Request`.
fn parse_release_subtree_body(body: &Bytes) -> Result<ReleaseSubtreeRequest, Response> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(ReleaseSubtreeRequest::default());
    }
    Json::<ReleaseSubtreeRequest>::from_bytes(body)
        .map(|Json(v)| v)
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid release-subtree JSON body: {}", e.body_text()) })),
            )
                .into_response()
        })
}

/// `POST /api/v1/admin/quarantine/{id}/release-subtree` — Epic #10646 (`G-13b`):
/// atomically decontaminate a contaminated subtree rooted at `{id}` in ONE
/// transaction on BOTH SQLite and PostgreSQL 19.0.
///
/// Admin-gated via [`crate::handlers::admin_role::require_admin`] and
/// record-stop gated (`503 RECORD_STOPPED` on mutating runs). Walks
/// contaminated rows via `contaminated_from` / `derives_from` lineage, restores
/// each row's `prior_lifecycle_state`, strips `metadata.contamination`, leaves
/// `quarantined` / `tombstoned` rows untouched, and appends ONE signed
/// `swarm.decontaminate` audit event binding all released ids. Idempotent on
/// already-open rows.
pub async fn release_quarantined_subtree(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
    body: Bytes,
) -> impl IntoResponse {
    let (caller, is_admin) = match crate::handlers::admin_role::require_admin(
        &app,
        &headers,
        RELEASE_SUBTREE_ENDPOINT,
    ) {
        Ok(c) => (c, true),
        Err(resp) => return resp,
    };
    #[cfg(not(feature = "sal"))]
    let _ = is_admin;

    if let Err(e) = crate::validate::RequestValidator::validate_id(&id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    let req = match parse_release_subtree_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let max_depth = crate::storage::decontaminate::clamp_subtree_depth(req.max_depth);

    crate::governance::audit::record_decision(
        &caller,
        "allow",
        RELEASE_SUBTREE_ENDPOINT,
        "",
        crate::governance::audit::ForensicPayload::new().ident("id", &id),
    );

    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_admin_checked(caller.clone(), is_admin);
        return match app
            .store
            .decontaminate_subtree(&ctx, &id, max_depth, req.dry_run, None)
            .await
        {
            Ok(report) => Json(report).into_response(),
            Err(crate::store::StoreError::Stopped { issued_by, scope }) => {
                let err = crate::storage::StorageError::RecordStopped { issued_by, scope };
                super::errors_http::record_stopped_response(&err)
            }
            Err(e) => super::store_err_to_response(e),
        };
    }

    let mut lock = app.db.lock().await;
    if !req.dry_run
        && let Err(e) = crate::storage::record_stop::gate_storage_conn(&lock.0)
    {
        return crate::handlers::errors::record_stopped_response(&e);
    }
    match db::decontaminate::decontaminate_subtree_sqlite(
        &mut lock.0,
        &id,
        max_depth,
        &caller,
        req.dry_run,
        None,
    ) {
        Ok(report) => Json(report).into_response(),
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_or_nonsense_limit_falls_back_to_the_default_page_not_to_zero() {
        assert_eq!(
            clamp_limit(None),
            crate::models::vocab::QUARANTINE_DEFAULT_LIST_LIMIT
        );
        assert_eq!(
            clamp_limit(Some(0)),
            crate::models::vocab::QUARANTINE_DEFAULT_LIST_LIMIT
        );
        assert_eq!(
            clamp_limit(Some(-5)),
            crate::models::vocab::QUARANTINE_DEFAULT_LIST_LIMIT,
            "LIMIT 0 would report an EMPTY quarantine — the one wrong answer here"
        );
    }

    #[test]
    fn a_caller_cannot_ask_for_an_unbounded_page() {
        assert_eq!(clamp_limit(Some(10)), 10);
        assert_eq!(clamp_limit(Some(MAX_LIST_LIMIT)), MAX_LIST_LIMIT);
        assert_eq!(clamp_limit(Some(i64::MAX)), MAX_LIST_LIMIT);
    }

    #[test]
    fn the_release_body_is_backend_blind() {
        assert_eq!(release_body("m1", true)["released"], json!(true));
        assert_eq!(release_body("m1", false)["released"], json!(false));
        assert_eq!(release_body("m1", true)["id"], json!("m1"));
    }
}
