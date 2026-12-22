// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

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
                let visible: Vec<_> = {
                    let ctx = crate::store::CallerContext::for_admin_checked(
                        caller.clone(),
                        caller_is_admin,
                    );
                    let mut keep: Vec<_> = Vec::with_capacity(edges.len());
                    for link in edges {
                        // The SAL `get` already applies its own #910
                        // visibility filter, so a private-blocked
                        // endpoint surfaces as Err(StoreError::NotFound)
                        // or Err(StoreError::Forbidden). Either way the
                        // edge gets dropped from the visible set.
                        let src_ok = app
                            .store
                            .get(&ctx, &link.source_id)
                            .await
                            .map(|m| {
                                crate::visibility::is_readable_on_query(
                                    &m,
                                    (!caller_is_admin).then_some(caller.as_str()),
                                    (m.id == id).then_some(m.namespace.as_str()),
                                )
                            })
                            .unwrap_or(false);
                        let tgt_ok = app
                            .store
                            .get(&ctx, &link.target_id)
                            .await
                            .map(|m| {
                                crate::visibility::is_readable_on_query(
                                    &m,
                                    (!caller_is_admin).then_some(caller.as_str()),
                                    (m.id == id).then_some(m.namespace.as_str()),
                                )
                            })
                            .unwrap_or(false);
                        if src_ok && tgt_ok {
                            keep.push(link);
                        }
                    }
                    keep
                };
                Json(json!({"links": visible})).into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    let lock = app.db.lock().await;
    // ARCH-2 FX-C2 status: the SAL `get_links_for_anchor` trait method
    // now exists (closes the missing-trait gap the audit cited at
    // docs/v0.7.0/arch-2-sal-boundary-audit.md:48); the Postgres branch
    // above already rides through it. The SQLite branch stays on
    // `db::get_links` because the unit-test harness at
    // `src/handlers/tests.rs::test_app_state` pins `app.store` to a
    // disjoint tempfile from `app.db` (`:memory:` SQLite cannot share
    // a backing connection across the trait + free-function paths).
    // Routing here would break the ~30+ unit tests that seed via
    // `db::create_link(&lock.0, …)`; classified as test-blocked drift,
    // tracked for the FX-C2-a follow-up (test-fixture convergence).
    let links_for_anchor = db::get_links(&lock.0, &id);
    drop(lock);
    match links_for_anchor {
        Ok(links) => {
            let visible: Vec<_> = {
                // Read endpoints from the same SQLite connection as the edges.
                {
                    let lock = app.db.lock().await;
                    links
                        .into_iter()
                        .filter(|link| {
                            let src_ok = db::get(&lock.0, &link.source_id)
                                .ok()
                                .flatten()
                                .as_ref()
                                .is_some_and(|m| {
                                    crate::visibility::is_readable_on_query(
                                        m,
                                        (!caller_is_admin).then_some(caller.as_str()),
                                        (m.id == id).then_some(m.namespace.as_str()),
                                    )
                                });
                            let tgt_ok = db::get(&lock.0, &link.target_id)
                                .ok()
                                .flatten()
                                .as_ref()
                                .is_some_and(|m| {
                                    crate::visibility::is_readable_on_query(
                                        m,
                                        (!caller_is_admin).then_some(caller.as_str()),
                                        (m.id == id).then_some(m.namespace.as_str()),
                                    )
                                });
                            src_ok && tgt_ok
                        })
                        .collect()
                }
            };
            Json(json!({"links": visible})).into_response()
        }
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
                let ctx =
                    crate::store::CallerContext::for_admin_checked(caller.clone(), caller_is_admin);
                let mut kept = Vec::with_capacity(nodes.len());
                for node in nodes {
                    if let Ok(mem) = app.store.get(&ctx, &node.id).await {
                        if crate::visibility::is_readable_on_query(
                            &mem,
                            (!caller_is_admin).then_some(caller.as_str()),
                            None,
                        ) {
                            kept.push(node);
                        }
                    }
                }
                let nodes = kept;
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

    let lock = app.db.lock().await;
    // v1.0.0 #3270 — TOTAL over the UNFILTERED `db::get_any`. #3235 made
    // `db::get` return `Ok(None)` for hidden (tombstoned / quarantined) rows,
    // so the old `if let Ok(Some(mem))` chain skipped the gate for a hidden
    // root and a non-owner walked it. Reading unfiltered keeps a hidden row
    // owner-checked (the owner keeps access to their own tombstoned root's
    // conserved lineage); a lookup error fails closed.
    // #8994 — a root the caller cannot read AND an absent root both answer
    // the postgres branch's ONE not-found shape (pre-fix: 403 for the
    // former and an empty 200 walk for the latter, an existence oracle).
    {
        let root_visible = match db::get_any(&lock.0, &id) {
            Ok(Some(mem)) => crate::visibility::is_readable_on_query(
                &mem,
                (!caller_is_admin).then_some(caller.as_str()),
                Some(&mem.namespace),
            ),
            Ok(None) => false,
            Err(e) => {
                drop(lock);
                tracing::error!("get_lineage: root ownership lookup failed: {e}");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
                )
                    .into_response();
            }
        };
        if !root_visible {
            drop(lock);
            return crate::handlers::parity::not_visible_refusal(
                crate::handlers::parity::RefusedResource::LineageRoot(&id),
            );
        }
    }
    let walk = if direction == crate::mcp::LINEAGE_DIRECTION_DESCENDANTS {
        db::lineage_descendants(&lock.0, &id, max_depth)
    } else {
        db::lineage_ancestors(&lock.0, &id, max_depth)
    };
    let walk = walk.map(|nodes| {
        nodes
            .into_iter()
            .filter(|node| {
                matches!(db::get_any(&lock.0, &node.id), Ok(Some(mem))
            if crate::visibility::is_readable_on_query(&mem, (!caller_is_admin).then_some(caller.as_str()), None))
            })
            .collect::<Vec<_>>()
    });
    drop(lock);
    match walk {
        Ok(nodes) => Json(json!({
            "id": id,
            "direction": direction,
            "nodes": nodes,
            "count": nodes.len(),
        }))
        .into_response(),
        Err(e) => {
            // Depth-budget violations are caller errors (400), mirroring
            // the kg_query HTTP convention; everything else is a 500.
            let msg = e.to_string();
            if msg.contains("max_depth") {
                (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response()
            } else {
                crate::handlers::errors::handler_error_500(&e)
            }
        }
    }
}
