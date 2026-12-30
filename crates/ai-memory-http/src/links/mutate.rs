// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! ≤600-LOC target.
//!
//! Functions in this module:
//!   - `verify_link_handler`    (POST   /api/v1/links/verify)
//!   - `create_link`            (POST   /api/v1/links)
//!   - `delete_link`            (DELETE /api/v1/links)
//!   - `get_links`              (GET    /api/v1/links/{id})

#![allow(clippy::too_many_lines)]

use crate::handlers::identity_binding::IdentityHeaders;

use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use serde::Deserialize;
use serde_json::json;

use crate::db;
use crate::identity::owner_stamp::{LinkEndpoint, UnlinkVerdict};
use crate::models::LinkBody;
use crate::validate;

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;
#[cfg(feature = "sal")]
use crate::handlers::store_err_to_response;

use super::helpers::{
    endpoint_metadata_as_stored, parse_link_body, stored_endpoint, unknown_link_body_fields,
};

/// v0.6.2 (#325) — DELETE /api/v1/links. Removes the directional link
/// `source_id → target_id` locally. Deletion is NOT fanned out in v0.6.2:
/// the receiving-side API is `db::delete_link`, and `sync_push` does not
/// yet carry a link-tombstone list. Full link tombstones ship with v0.7
/// CRDT-lite. For current scenario coverage (scenario-11 tests create),
/// create-link fanout is sufficient.
pub async fn delete_link(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(raw): Json<serde_json::Value>,
) -> impl IntoResponse {
    // v0.7.0 G-PHASE-E-1 (#706) — mirror create_link: reject unknown
    // fields with a structured 400 so caller bugs surface loudly
    // instead of silently defaulting.
    if let Some(unknown) = unknown_link_body_fields(&raw) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": super::helpers::ERR_UNKNOWN_FIELD, "fields": unknown})),
        )
            .into_response();
    }
    let body: LinkBody = match parse_link_body(&raw) {
        Ok(b) => b,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response();
        }
    };
    let (source_id, target_id, relation) = body.resolved();
    if let Err(e) =
        validate::RequestValidator::validate_link_triple(&source_id, &target_id, &relation)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }

    // #2125 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the caller-vs-endpoint-owner destructive delete below. Under `enforce`,
    // a shared-key `Claimed` caller forging `X-Agent-Id: <victim>` cannot
    // sever the victim's typed-graph edges. Inert for zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "delete_link",
    ) {
        return resp;
    }

    // #913 (security-medium / SOC2, 2026-05-19) — admin/destructive
    // action audit. Link delete mutates the graph topology; emit the
    // forensic-chain entry BEFORE the storage write so the audit trail
    // captures intent regardless of downstream success.
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    // #10830 (`S3-P1-1`) — HTTP `DELETE /api/v1/links` presents no caller
    // Ed25519 signature; refuse under `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1` /
    // `asi-hard`.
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
    crate::governance::audit::record_decision(
        &caller,
        "allow",
        "link_delete",
        "",
        crate::governance::audit::ForensicPayload::new()
            .ident("source_id", &source_id)
            .ident("target_id", &target_id)
            .ident("relation", &relation),
    );

    // FBL-08 (v1.0.0 pre-ship 3x7) — route the destructive link delete
    // through the SAL trait on a postgres-backed daemon so it hits the
    // CONFIGURED store. Pre-fix this handler ran `db::delete_link` against
    // the LOCAL sqlite `app.db` regardless of backend, silently mutating
    // an unrelated scratch DB while the postgres `memory_links` row + AGE
    // edge survived and the caller got a false `{"deleted": false}`.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = match crate::handlers::parity::http_caller_ctx_checked(&headers, None) {
            Ok(ctx) => ctx,
            Err(refusal) => return refusal,
        };
        // #9466 + #8994/#9043 — owner-gate parity with the sqlite #939 gate
        // below: the ONE shared predicate (`owner_stamp::unlink_verdict`) over
        // the visibility-scoped endpoint rows as read. A FAILED read of either
        // endpoint is the store error (never folded into "no row"); when
        // neither endpoint is visible, return `deleted: false` without calling
        // `delete_link`; a 403 is given when both rows are visible and the
        // caller is refused.
        let read = |res: Result<crate::models::Memory, crate::store::StoreError>| match res {
            Ok(m) => Ok(Some(m)),
            Err(crate::store::StoreError::NotFound { .. }) => Ok(None),
            Err(e) => Err(e),
        };
        let source_mem = match read(app.store.get(&ctx, &source_id).await) {
            Ok(m) => m,
            Err(e) => return store_err_to_response(e),
        };
        let target_mem = match read(app.store.get(&ctx, &target_id).await) {
            Ok(m) => m,
            Err(e) => return store_err_to_response(e),
        };
        if source_mem.is_none() && target_mem.is_none() {
            return Json(json!({"deleted": false})).into_response();
        }
        // #9390 L3 / #9466 E-1 — mirror the sqlite hidden-source decoy guard:
        // when `source_mem` is `None` under the caller's visibility-scoped
        // read, distinguish a genuinely absent orphan edge from an existing
        // owned row hidden from `caller` (`scope=private`). Confine the
        // visibility bypass to this read only, never the link delete.
        if source_mem.is_none() {
            let admin_ctx = crate::store::CallerContext::for_admin(&caller);
            let raw_source = match read(app.store.get(&admin_ctx, &source_id).await) {
                Ok(m) => m,
                Err(e) => return store_err_to_response(e),
            };
            if raw_source.as_ref().is_some_and(|m| {
                matches!(
                    LinkEndpoint::of(&m.metadata),
                    LinkEndpoint::Present {
                        owner: crate::identity::owner_stamp::OwnerStamp::Stamped(_),
                        ..
                    }
                ) && crate::handlers::RowVisibility::of(m, &caller)
                    == crate::handlers::RowVisibility::NotVisible
            }) {
                return Json(json!({"deleted": false})).into_response();
            }
        }
        if let Some(source_mem) = source_mem.as_ref() {
            let source = LinkEndpoint::of(&source_mem.metadata);
            let target = target_mem
                .as_ref()
                .map_or(LinkEndpoint::Absent, |m| LinkEndpoint::of(&m.metadata));
            let verdict = crate::identity::owner_stamp::unlink_verdict(
                source,
                target,
                &source_id,
                &caller,
                crate::identity::owner_stamp::MutationSite::postgres(
                    crate::identity::owner_stamp::funnel::UNLINK,
                ),
            );
            if verdict != UnlinkVerdict::Admit && target != LinkEndpoint::Absent {
                tracing::warn!(
                    target: crate::handlers::AUTHZ_TRACE_TARGET,
                    "DELETE /api/v1/links 403 (postgres): caller {caller} refused ({verdict:?}); source owner {} target owner {} (source_id={source_id})",
                    source.owner_for_display(),
                    target.owner_for_display()
                );
                // #3426 — leak-resistant refusal: both endpoint owners stay
                // in the AUTHZ trace line above, never on the wire.
                return crate::handlers::parity::owner_gate_refusal(
                    crate::errors::msg::CALLER_NOT_LINK_ENDPOINT_OWNER,
                    Some(caller.as_str()),
                    crate::handlers::parity::RefusedResource::Link {
                        source_id: &source_id,
                        target_id: &target_id,
                    },
                );
            }
        }
        return match app.store.delete_link(&ctx, &source_id, &target_id).await {
            Ok(removed) => Json(json!({"deleted": removed})).into_response(),
            Err(e) => store_err_to_response(e),
        };
    }

    // #939 SECURITY-high (Track A QC sweep, 2026-05-20) — caller-vs-
    // source-or-target-memory-owner gate. Pre-fix any caller could
    // remove any directional link in the graph regardless of who
    // authored either endpoint. The audit row above logs intent;
    // this gate enforces the actual write authorization.
    //
    // #9466 — the decision is the ONE shared predicate
    // (`owner_stamp::unlink_verdict`, the SAL gate's too) over each
    // endpoint row AS READ:
    //   * an absent row (either endpoint, #9483 the source) is a refusal,
    //     `{"deleted": false}` with no DELETE — never an unstamped row and
    //     never an ungated fall-through. The owner of the OTHER endpoint and
    //     the daemon still sever the orphan edge (D-3, E-7);
    //   * a FAILED read of either endpoint is a 500 and no DELETE runs;
    //   * the both-unstamped legacy admission needs an EMPTY source
    //     addressee and goes through `admit_unstamped` (E-3, E-4).
    // The reads and the DELETE run in ONE `BEGIN IMMEDIATE` transaction
    // (D-6), so no writer can change an endpoint between them.
    let lock = app.db.lock().await;
    let internal_error = || {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
        )
            .into_response()
    };
    let txn = match crate::storage::connection::WriteTxn::begin(&lock.0) {
        Ok(txn) => txn,
        Err(e) => {
            tracing::error!("delete_link: begin transaction failed: {e}");
            return internal_error();
        }
    };
    let (source_mem, target_mem) =
        match (db::get(&lock.0, &source_id), db::get(&lock.0, &target_id)) {
            (Ok(source), Ok(target)) => (source, target),
            (Err(e), _) | (_, Err(e)) => {
                drop(txn);
                drop(lock);
                tracing::error!("delete_link: endpoint lookup failed: {e}");
                return internal_error();
            }
        };
    // `db::get` folds an undecodable `metadata` column to `{}` (an unstamped
    // row); the owner decision reads the column AS STORED instead, so a
    // corrupt owner is `Malformed` (refused), as on the SAL path.
    let (source_meta, target_meta) = match (
        endpoint_metadata_as_stored(&lock.0, &source_id),
        endpoint_metadata_as_stored(&lock.0, &target_id),
    ) {
        (Ok(source), Ok(target)) => (source, target),
        (Err(e), _) | (_, Err(e)) => {
            drop(txn);
            drop(lock);
            tracing::error!("delete_link: endpoint metadata lookup failed: {e}");
            return internal_error();
        }
    };
    let (source, target) = (
        stored_endpoint(source_mem.as_ref(), source_meta.as_ref()),
        stored_endpoint(target_mem.as_ref(), target_meta.as_ref()),
    );
    // #9390 L3 / #9466 E-1 — if an owned source row EXISTS but is hidden from
    // `caller` (another agent's `scope=private` row), refuse with the exact
    // decoy answer (`{"deleted": false}`, no DELETE) even when `caller` owns
    // `target`. Orphan edges (`source_mem.is_none()`) and unstamped rows still
    // flow to `unlink_verdict` below.
    if source_mem.as_ref().is_some_and(|m| {
        matches!(
            source,
            LinkEndpoint::Present {
                owner: crate::identity::owner_stamp::OwnerStamp::Stamped(_),
                ..
            }
        ) && crate::handlers::RowVisibility::of(m, &caller)
            == crate::handlers::RowVisibility::NotVisible
    }) {
        drop(txn);
        drop(lock);
        return Json(json!({"deleted": false})).into_response();
    }
    let verdict = crate::identity::owner_stamp::unlink_verdict(
        source,
        target,
        &source_id,
        &caller,
        crate::identity::owner_stamp::MutationSite::sqlite(
            crate::identity::owner_stamp::funnel::UNLINK,
        ),
    );
    if verdict != UnlinkVerdict::Admit {
        drop(txn);
        drop(lock);
        tracing::warn!(
            target: crate::handlers::AUTHZ_TRACE_TARGET,
            "DELETE /api/v1/links refused: caller {caller} ({verdict:?}); source owner {} target owner {} (source_id={source_id})",
            source.owner_for_display(),
            target.owner_for_display()
        );
        if source == LinkEndpoint::Absent || target == LinkEndpoint::Absent {
            // E-1: the same "no edge removed" a missing edge gives; no
            // existence oracle, no DELETE.
            return Json(json!({"deleted": false})).into_response();
        }
        // #3426 — leak-resistant refusal: both endpoint owners stay in the
        // AUTHZ trace line above, never on the wire.
        return crate::handlers::parity::owner_gate_refusal(
            crate::errors::msg::CALLER_NOT_LINK_ENDPOINT_OWNER,
            Some(caller.as_str()),
            crate::handlers::parity::RefusedResource::Link {
                source_id: &source_id,
                target_id: &target_id,
            },
        );
    }

    let delete_result = db::delete_link(&lock.0, &source_id, &target_id)
        .and_then(|removed| txn.commit().map(|()| removed).map_err(Into::into));
    drop(lock);
    match delete_result {
        Ok(removed) => Json(json!({"deleted": removed})).into_response(),
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

/// JSON body for `POST /api/v1/links/raise-attest` (#10410 Option B).
#[derive(Debug, Deserialize)]
pub struct RaiseLinkAttestHttpRequest {
    pub source_id: String,
    pub target_id: String,
    pub relation: String,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub expected_observed_by: Option<String>,
    #[serde(default)]
    pub expected_signature_hex: Option<String>,
}

/// `POST /api/v1/links/raise-attest` (#10410 Option B, R-1..R-5) —
/// admin-authenticated explicit operator verb to raise a lowered link's
/// `attest_level` after enrolling its signer's key on this node.
pub async fn raise_link_attest_handler(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<RaiseLinkAttestHttpRequest>,
) -> axum::response::Response {
    let (caller, is_admin) = match crate::handlers::admin_role::require_admin(
        &app,
        &headers,
        crate::handlers::routes::LINKS_RAISE_ATTEST,
    ) {
        Ok(c) => (c, true),
        Err(resp) => return resp,
    };
    #[cfg(not(feature = "sal"))]
    let _ = is_admin;

    let expected_signature = match body.expected_signature_hex.as_deref() {
        Some(h) => match hex::decode(h.trim()) {
            Ok(bytes) => Some(bytes),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("invalid expected_signature_hex: {e}") })),
                )
                    .into_response();
            }
        },
        None => None,
    };

    let req = crate::storage::RaiseLinkAttestRequest {
        source_id: body.source_id,
        target_id: body.target_id,
        relation: body.relation,
        archived: body.archived,
        expected_signature,
        expected_observed_by: body.expected_observed_by,
        actor: caller.clone(),
        key_dir: None,
    };

    #[cfg(feature = "sal")]
    {
        let ctx = crate::store::CallerContext::for_admin_checked(caller, is_admin);
        return match app.store.raise_link_attestation(&ctx, &req).await {
            Ok(outcome) => (StatusCode::OK, Json(outcome)).into_response(),
            Err(crate::store::StoreError::NotFound { .. }) => (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": crate::storage::RaiseLinkAttestError::NOT_FOUND_MESSAGE })),
            )
                .into_response(),
            Err(crate::store::StoreError::Conflict { id }) => {
                (StatusCode::CONFLICT, Json(json!({ "error": id }))).into_response()
            }
            Err(crate::store::StoreError::InvalidInput { detail }) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": detail })),
            )
                .into_response(),
            Err(e) => store_err_to_response(e),
        };
    }

    #[cfg(not(feature = "sal"))]
    {
        let conn = app.db.lock().await;
        match crate::db::raise_link_attestation(&conn.0, &req) {
            Ok(outcome) => (StatusCode::OK, Json(outcome)).into_response(),
            Err(crate::storage::RaiseLinkAttestError::NotFound) => (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": crate::storage::RaiseLinkAttestError::NOT_FOUND_MESSAGE })),
            )
                .into_response(),
            Err(crate::storage::RaiseLinkAttestError::Conflict(detail)) => {
                (StatusCode::CONFLICT, Json(json!({ "error": detail }))).into_response()
            }
            Err(crate::storage::RaiseLinkAttestError::InvalidInput(detail)) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": detail })),
            )
                .into_response(),
            Err(crate::storage::RaiseLinkAttestError::Database(detail)) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": detail })),
            )
                .into_response(),
        }
    }
}
