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

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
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

pub async fn get_links(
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

    // #2096 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the #959 visibility post-filter below. Under `enforce`, a shared-key
    // `Claimed` caller forging `X-Agent-Id: <victim>` cannot enumerate the
    // victim's private link topology. Inert for zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "get_links",
    ) {
        return resp;
    }

    // #959 SECURITY-medium (Track A QC sweep, 2026-05-20) — resolve
    // caller for the visibility post-filter on the edge set. Pre-fix
    // an attacker who knew / guessed a victim's memory id could
    // enumerate that memory's outgoing link topology regardless of
    // whether either endpoint memory was scope=private owned by a
    // different agent. Admin callers still apply the substrate gate.
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    let caller_is_admin =
        crate::handlers::admin_role::is_admin_caller_trusted(&app, &headers, &caller);
    // v0.7.0 Wave-3 + FX-C2 (ARCH-2 followup) — Postgres-backed daemons
    // ride the SAL `get_links_for_anchor` trait method. Pre-FX-C2 this
    // branch walked the full `list_links(None)` set and narrowed
    // client-side; the per-anchor SAL surface lands the filter on the
    // server, mirroring the SQLite `db::get_links` shape and dropping
    // the over-fetch + linear-scan cost for daemons with non-trivial
    // edge counts.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return match app.store.get_links_for_anchor(&id).await {
            Ok(edges) => {
                if edges.is_empty() {
                    return Json(json!({"links": edges})).into_response();
                }
                let ctx =
                    crate::store::CallerContext::for_admin_checked(caller.clone(), caller_is_admin);
                // `#10830` (`PERF-P1-3`) — batch all unique endpoint fetches
                // into one `get_many` (`WHERE id = ANY($1)`) instead of 2N
                // per-endpoint round trips.
                let mut unique_ids: Vec<String> = Vec::with_capacity(edges.len() * 2);
                let mut seen: std::collections::HashSet<&str> =
                    std::collections::HashSet::with_capacity(edges.len() * 2);
                for link in &edges {
                    if seen.insert(link.source_id.as_str()) {
                        unique_ids.push(link.source_id.clone());
                    }
                    if seen.insert(link.target_id.as_str()) {
                        unique_ids.push(link.target_id.clone());
                    }
                }
                let endpoints = match app.store.get_many(&ctx, &unique_ids).await {
                    Ok(map) => map,
                    Err(e) => return store_err_to_response(e),
                };
                let visible: Vec<_> = edges
                    .into_iter()
                    .filter(|link| {
                        let endpoint_readable = |eid: &str| {
                            endpoints.get(eid).is_some_and(|m| {
                                crate::visibility::is_readable_on_query(
                                    m,
                                    (!caller_is_admin).then_some(caller.as_str()),
                                    (m.id == id).then_some(m.namespace.as_str()),
                                )
                            })
                        };
                        endpoint_readable(&link.source_id) && endpoint_readable(&link.target_id)
                    })
                    .collect();
                Json(json!({"links": visible})).into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    // `#10830` (`PERF-P1-3` + `PERF-P1-4`) — offload the SQLite link +
    // batched endpoint visibility lookup onto the WAL read pool (falling back
    // to the writer connection on `:memory:` test fixtures) in ONE `db::get_many`
    // batch instead of 2N per-endpoint `db::get` queries on a Tokio worker.
    let id_for_db = id.clone();
    let caller_for_db = caller.clone();
    match crate::handlers::transport::flatten_db_op(
        crate::handlers::read_pool::db_read_op(app.db.clone(), move |conn| -> anyhow::Result<_> {
            let links = db::get_links(conn, &id_for_db)?;
            if links.is_empty() {
                return Ok(links);
            }
            let mut unique_ids: Vec<String> = Vec::with_capacity(links.len() * 2);
            let mut seen: std::collections::HashSet<&str> =
                std::collections::HashSet::with_capacity(links.len() * 2);
            for link in &links {
                if seen.insert(link.source_id.as_str()) {
                    unique_ids.push(link.source_id.clone());
                }
                if seen.insert(link.target_id.as_str()) {
                    unique_ids.push(link.target_id.clone());
                }
            }
            let endpoints = db::get_many(conn, &unique_ids)?;
            let visible = links
                .into_iter()
                .filter(|link| {
                    let endpoint_readable = |eid: &str| {
                        endpoints.get(eid).is_some_and(|m| {
                            m.lifecycle_state.is_recall_visible()
                                && crate::visibility::is_readable_on_query(
                                    m,
                                    (!caller_is_admin).then_some(caller_for_db.as_str()),
                                    (m.id == id_for_db).then_some(m.namespace.as_str()),
                                )
                        })
                    };
                    endpoint_readable(&link.source_id) && endpoint_readable(&link.target_id)
                })
                .collect();
            Ok(visible)
        })
        .await,
    ) {
        Ok(visible) => Json(json!({"links": visible})).into_response(),
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

/// v0.9.0 G13-mem (#1859) — query parameters for
/// `GET /api/v1/memories/{id}/lineage`.
#[derive(Debug, Default, Deserialize)]
pub struct LineageQuery {
    /// "ancestors" (default) or "descendants".
    pub direction: Option<String>,
    /// Max hops (default = the shared lineage depth budget, 5).
    pub max_depth: Option<usize>,
}

/// v0.9.0 G13-mem (#1859) — `GET /api/v1/memories/{id}/lineage`: walk the
/// memory-derivation lineage-DAG (the provenance subset P = `derived_from`
/// / `reflects_on` / `derives_from` of `memory_links`) from `id`, returning
/// ancestors (default) or descendants as `{id, cid, relation, depth}`
/// nodes. Tombstoned ancestors are included (a consolidated-away source is
/// still an ancestor). Both backends return the identical wire shape: the
/// postgres branch rides the SAL `lineage_ancestors`/`lineage_descendants`
/// trait methods (AGE Cypher with CTE fallback + the deferred-projection
/// reroute); the sqlite branch rides `db::lineage_*` (recursive CTE).
///
/// Visibility mirrors the MCP `memory_lineage` tool (#1800 discipline):
/// non-admin callers are refused when the ROOT memory exists but is not
/// visible to them, so a provenance neighborhood cannot be enumerated
/// through a foreign private root.
pub async fn get_lineage(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
    axum::extract::Query(q): axum::extract::Query<LineageQuery>,
) -> impl IntoResponse {
    if let Err(e) = validate::validate_id(&id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    let direction = q
        .direction
        .as_deref()
        .unwrap_or(crate::mcp::LINEAGE_DIRECTION_ANCESTORS);
    if direction != crate::mcp::LINEAGE_DIRECTION_ANCESTORS
        && direction != crate::mcp::LINEAGE_DIRECTION_DESCENDANTS
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!(
                    "invalid direction '{direction}' (expected '{}' or '{}')",
                    crate::mcp::LINEAGE_DIRECTION_ANCESTORS,
                    crate::mcp::LINEAGE_DIRECTION_DESCENDANTS
                )
            })),
        )
            .into_response();
    }
    let max_depth = q.max_depth.unwrap_or(db::LINEAGE_MAX_DEPTH);

    // #2096 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the root-visibility gate below. Under `enforce`, a shared-key `Claimed`
    // caller forging `X-Agent-Id: <victim>` cannot walk the victim's private
    // derivation lineage. Inert for zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "get_lineage",
    ) {
        return resp;
    }

    // Caller resolution + root-visibility gate (the #959/#910 post-filter
    // family `get_links` rides, applied to the walk ROOT).
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    let caller_is_admin =
        crate::handlers::admin_role::is_admin_caller_trusted(&app, &headers, &caller);

    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        {
            let ctx =
                crate::store::CallerContext::for_admin_checked(caller.clone(), caller_is_admin);
            // v1.0.0 #3270 — TOTAL over the `get` Result. `PostgresStore::get`
            // folds a non-recall-visible (tombstoned / quarantined) row AND a
            // scope-denied row AND a genuinely-absent row all into
            // `Err(NotFound)`; the old `if let Ok(mem)` chain skipped the gate
            // on that `Err`, so a non-owner walked a hidden root's lineage. An
            // `Ok` row already passed `get`'s own visibility filter, so the
            // recheck is defense-in-depth; every `NotFound` disposition refuses
            // the walk with a 404 (fail closed, and indistinguishable to the
            // caller from a truly-absent id — no existence oracle). A real
            // backend error surfaces as itself, never as ALLOW (ERRORS-19).
            match app.store.get(&ctx, &id).await {
                Ok(mem) => {
                    if !crate::visibility::is_readable_on_query(
                        &mem,
                        (!caller_is_admin).then_some(caller.as_str()),
                        Some(&mem.namespace),
                    ) {
                        // #8994 — an unreadable root answers exactly like an
                        // absent one (pre-fix: 403, an existence oracle).
                        return crate::handlers::parity::not_visible_refusal(
                            crate::handlers::parity::RefusedResource::LineageRoot(&id),
                        );
                    }
                }
                Err(crate::store::StoreError::NotFound { .. }) => {
                    return crate::handlers::parity::not_visible_refusal(
                        crate::handlers::parity::RefusedResource::LineageRoot(&id),
                    );
                }
                Err(e) => return store_err_to_response(e),
            }
        }
        let walk = if direction == crate::mcp::LINEAGE_DIRECTION_DESCENDANTS {
            app.store.lineage_descendants(&id, max_depth).await
        } else {
            app.store.lineage_ancestors(&id, max_depth).await
        };
        return match walk {
            Ok(nodes) => {
                // `#10830` (`PERF-P1-3`) — batch all lineage node fetches into
                // one `get_many` (`WHERE id = ANY($1)`) instead of N sequential
                // `get()` calls.
                let nodes = if nodes.is_empty() {
                    nodes
                } else {
                    let ctx = crate::store::CallerContext::for_admin_checked(
                        caller.clone(),
                        caller_is_admin,
                    );
                    let node_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
                    let fetched = match app.store.get_many(&ctx, &node_ids).await {
                        Ok(map) => map,
                        Err(e) => return store_err_to_response(e),
                    };
                    nodes
                        .into_iter()
                        .filter(|node| {
                            fetched.get(&node.id).is_some_and(|mem| {
                                crate::visibility::is_readable_on_query(
                                    mem,
                                    (!caller_is_admin).then_some(caller.as_str()),
                                    None,
                                )
                            })
                        })
                        .collect()
                };
                Json(json!({
                    "id": id,
                    "direction": direction,
                    "nodes": nodes,
                    "count": nodes.len(),
                }))
                .into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    // `#10830` (`PERF-P1-3` + `PERF-P1-4`) — offload the SQLite lineage walk
    // and batched node visibility lookup (`db::get_many`) onto the WAL read
    // pool in one blocking hop.
    enum SqliteLineageOutcome {
        RootNotVisible,
        RootLookupFailed(String),
        WalkOk(Vec<crate::models::LineageNode>),
        WalkErr(anyhow::Error),
    }
    let id_for_db = id.clone();
    let dir_descendants = direction == crate::mcp::LINEAGE_DIRECTION_DESCENDANTS;
    let caller_for_db = caller.clone();
    let outcome = match crate::handlers::read_pool::db_read_op(app.db.clone(), move |conn| {
        // v1.0.0 #3270 — TOTAL over UNFILTERED `db::get_any`.
        let root_visible = match db::get_any(conn, &id_for_db) {
            Ok(Some(mem)) => crate::visibility::is_readable_on_query(
                &mem,
                (!caller_is_admin).then_some(caller_for_db.as_str()),
                Some(&mem.namespace),
            ),
            Ok(None) => false,
            Err(e) => return SqliteLineageOutcome::RootLookupFailed(e.to_string()),
        };
        if !root_visible {
            return SqliteLineageOutcome::RootNotVisible;
        }
        let walk = if dir_descendants {
            db::lineage_descendants(conn, &id_for_db, max_depth)
        } else {
            db::lineage_ancestors(conn, &id_for_db, max_depth)
        };
        match walk {
            Ok(nodes) => {
                if nodes.is_empty() {
                    return SqliteLineageOutcome::WalkOk(nodes);
                }
                let node_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
                let fetched = match db::get_many(conn, &node_ids) {
                    Ok(map) => map,
                    Err(e) => return SqliteLineageOutcome::WalkErr(e),
                };
                let kept = nodes
                    .into_iter()
                    .filter(|node| {
                        fetched.get(&node.id).is_some_and(|mem| {
                            crate::visibility::is_readable_on_query(
                                mem,
                                (!caller_is_admin).then_some(caller_for_db.as_str()),
                                None,
                            )
                        })
                    })
                    .collect();
                SqliteLineageOutcome::WalkOk(kept)
            }
            Err(e) => SqliteLineageOutcome::WalkErr(e),
        }
    })
    .await
    {
        Ok(o) => o,
        Err(e) => return crate::handlers::errors::handler_error_500(&e),
    };
    match outcome {
        SqliteLineageOutcome::RootNotVisible => crate::handlers::parity::not_visible_refusal(
            crate::handlers::parity::RefusedResource::LineageRoot(&id),
        ),
        SqliteLineageOutcome::RootLookupFailed(msg) => {
            tracing::error!("get_lineage: root ownership lookup failed: {msg}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
            )
                .into_response()
        }
        SqliteLineageOutcome::WalkOk(nodes) => Json(json!({
            "id": id,
            "direction": direction,
            "nodes": nodes,
            "count": nodes.len(),
        }))
        .into_response(),
        SqliteLineageOutcome::WalkErr(e) => {
            let msg = e.to_string();
            if msg.contains("max_depth") {
                (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response()
            } else {
                crate::handlers::errors::handler_error_500(&e)
            }
        }
    }
}
