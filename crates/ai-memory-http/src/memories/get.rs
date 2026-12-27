// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use crate::handlers::identity_binding::IdentityHeaders;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use serde_json::json;

use crate::db;
use crate::validate;

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;
#[cfg(feature = "sal")]
use crate::handlers::store_err_to_response;

use super::helpers::{far_endpoint, far_endpoint_readable};

pub async fn get_memory(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = validate::validate_id(&id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }

    // #2044 (#2032-A / H1 IDOR) — per-agent-key identity gate BEFORE the
    // ownership / visibility check.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "get_memory",
    ) {
        return resp;
    }

    // #10646 (G-02) — fail-closed read-freeze gate when record-stop engaged with freeze_reads=true.
    if let Some(resp) = crate::handlers::record_stop_http::refuse_if_reads_frozen(&app).await {
        return resp;
    }

    // v0.7.0 Wave-3 — Postgres-backed daemons dispatch through the
    // SAL trait. The legacy `db::resolve_id` path is SQLite-bound (it
    // walks `memories` + `memory_links` directly through the
    // mutex-guarded rusqlite connection); routing the postgres branch
    // through `app.store` keeps the wire-shape identical while
    // hitting the right backend. SQLite-backed daemons keep the
    // legacy direct-rusqlite path for v0.7.0 binary parity.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        // #910 SAL-level — resolve the caller from `X-Agent-Id` so the
        // SAL `get` filter has a known principal. Header-only auth on
        // this GET surface; anonymous callers get a per-request
        // `anonymous:req-…` id and see only non-private rows. Bound
        // inside the cfg block so default-features builds don't flag
        // it as unused.
        let caller = match crate::handlers::caller_identity::http_caller(&headers) {
            Ok(caller) => caller,
            Err(refusal) => return refusal,
        };
        let ctx = crate::store::CallerContext::for_agent(&caller);
        return match app.store.get(&ctx, &id).await {
            Ok(mem) => {
                // #3341a — per-anchor SAL surface (same as GET /links/{id}
                // FX-C2). Pre-fix this walked `list_links(None)` and
                // filtered client-side: a full-table scan on every GET.
                let edges = match app.store.get_links_for_anchor(&mem.id).await {
                    Ok(rows) => rows,
                    Err(e) => {
                        tracing::warn!(
                            "store.get_links_for_anchor during get_memory failed: {e}; \
                             returning memory with empty links"
                        );
                        Vec::new()
                    }
                };
                // #3204 item 1 — the anchor passed the SAL `get` visibility
                // filter, but every edge names a FAR endpoint that never did:
                // a caller who owns one memory enumerated the ids (and
                // relations) of every other tenant's private row linked to
                // it. Same filter `GET /links/{id}` applies (FX-C2): keep an
                // edge only when its far endpoint is itself readable by the
                // caller; a hidden / absent / scope-denied endpoint surfaces
                // as `Err` from `get` and drops the edge (fail closed).
                let mut links = Vec::with_capacity(edges.len());
                for link in edges {
                    let far = far_endpoint(&link, &mem.id);
                    let visible = match app.store.get(&ctx, far).await {
                        Ok(m) => far_endpoint_readable(&m, &caller, &mem),
                        Err(_) => false,
                    };
                    if visible {
                        links.push(link);
                    }
                }
                Json(json!({"memory": mem, "links": links})).into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    // #927 SECURITY-medium (Track A P4, 2026-05-20): apply the
    // scope=private visibility filter on the sqlite GET-by-id path.
    // Pre-fix Bob could fetch Alice's scope=private row by id — the
    // single-record GET surface didn't extract X-Agent-Id and didn't
    // gate on ownership. Mirrors the postgres SAL branch above which
    // routes through `app.store.get(&ctx, &id)` with caller context.
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };

    // #1580 (PERF, supersedes the PERF-1/FX-3 `db_op` wrap): `get_memory`
    // is a pure read (resolve_id + get_links), so it dispatches through
    // the WAL read-pool (`db_read_op`) instead of the single writer
    // mutex — concurrent GETs now run on distinct read-only connections
    // rather than serializing. The visibility check is pure CPU on the
    // owned Memory so it stays outside the helper; only the SELECTs touch
    // a pool connection.
    let id_clone = id.clone();
    let caller_for_edges = caller.clone();
    let lookup: Result<
        Option<(crate::models::Memory, Vec<crate::models::MemoryLink>)>,
        anyhow::Error,
    > = crate::handlers::transport::flatten_db_op(
        crate::handlers::read_pool::db_read_op(app.db.clone(), move |conn| {
            match db::resolve_id_for_caller(conn, &id_clone, &caller_for_edges) {
                Ok(Some(mem)) => {
                    // #869 audit (Category B — safe default): a substrate
                    // failure on `get_links` is non-fatal — the memory
                    // body itself was retrieved cleanly. Empty `links`
                    // array degrades graph navigation rather than
                    // failing the GET.
                    //
                    // #3204 item 1 — sqlite twin of the postgres far-endpoint
                    // filter above: an edge rides the response only when its
                    // far endpoint is readable by the caller. `db::get` yields
                    // `Ok(None)` for a hidden (tombstoned / quarantined) row
                    // and the edge is dropped with it (fail closed).
                    let links = db::get_links(conn, &mem.id)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|link| {
                            db::get(conn, far_endpoint(link, &mem.id))
                                .ok()
                                .flatten()
                                .as_ref()
                                .is_some_and(|m| far_endpoint_readable(m, &caller_for_edges, &mem))
                        })
                        .collect();
                    Ok(Some((mem, links)))
                }
                Ok(None) => Ok(None),
                Err(e) => Err(e),
            }
        })
        .await,
    );
    match lookup {
        Ok(Some((mem, links))) => {
            // #927 — 404 (not 403) on a private-row read by a non-owner
            // matches the existing visibility convention: returning
            // 403 would leak the existence of a row the caller is not
            // entitled to know about.
            //
            // #951 (Track A QC sweep, 2026-05-20) — delegated to the
            // canonical `crate::visibility::is_visible_to_caller`
            // helper. Pre-#951 the inline check duplicated the
            // semantic at risk of drifting from the SAL version.
            if !crate::visibility::is_readable_on_query(
                &mem,
                Some(&caller),
                Some(mem.namespace.as_str()),
            ) {
                tracing::warn!(
                    target: "ai_memory::visibility",
                    "GET /memories/{{id}} 404-masked: not visible to caller {caller} (id={})",
                    mem.id
                );
                return (StatusCode::NOT_FOUND, Json(json!({"error": "not found"})))
                    .into_response();
            }
            Json(json!({"memory": mem, "links": links})).into_response()
        }
        Ok(None) => (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response(),
        Err(e) => {
            // #962 — typed downcast (was: msg.contains("ambiguous ID
            // prefix")). The substrate emits `StorageError::AmbiguousIdPrefix`
            // wrapped in anyhow; surface 400 with the typed Display body
            // (byte-identical to the legacy bail!() string).
            //
            // SAL-bypass intentional (#961): the SAL `StoreError` enum
            // (`src/store/mod.rs`) does not carry the
            // `AmbiguousIdPrefix` variant — id-prefix resolution lives
            // on the legacy `db::resolve_id` free-function which
            // returns `anyhow::Error`-wrapped `StorageError`. The
            // typed downcast is required to map the 400 envelope; the
            // pattern repeats four more times in this file (update,
            // delete, promote, plus this get path). The postgres
            // branch above never reaches here because it dispatches
            // through `app.store.get` which has its own typed
            // `StoreError::NotFound`/`InvalidInput` shape.
            if matches!(
                e.downcast_ref::<crate::storage::StorageError>(),
                Some(crate::storage::StorageError::AmbiguousIdPrefix { .. })
            ) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": e.to_string()})),
                )
                    .into_response();
            }
            crate::handlers::errors::handler_error_500(&e)
        }
    }
}
