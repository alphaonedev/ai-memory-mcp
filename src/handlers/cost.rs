// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3323 (G-12) — `GET /api/v1/cost` live cost observability endpoint.
//!
//! Full SQLite and PostgreSQL 19.0 parity:
//! - `?all_namespaces=true` (or no selector): fleet-wide per-namespace rollups
//!   (admin-gated via [`crate::handlers::admin_role::require_admin`], matching
//!   `GET /api/v1/stats` and `GET /api/v1/namespaces`).
//! - `?namespace=<ns>`: single-namespace rollup (admin-gated because
//!   `token_cost_counters` aggregates all principals in a namespace).
//! - `?lineage_id=<root_id>[&max_depth=<1..=5>]`: per-lineage-root rollup.
//!   Admins observe the full provenance closure (including contaminated roots);
//!   non-admins are gated by [`crate::handlers::identity_binding::enforce_idor_identity`]
//!   and [`crate::visibility::is_readable_on_query`] on both the root (404
//!   non-disclosure on missing/unreadable root) and descendants.
//!
//! Pure read — performs zero database writes and stays live under record-stop.

use std::collections::BTreeSet;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::AppState;
#[cfg(feature = "sal-postgres")]
use super::StorageBackend;
use crate::cost::{CostQuery, CostReport};
use crate::handlers::identity_binding::IdentityHeaders;
use crate::storage as db;

/// Endpoint tag for `require_admin` / `enforce_idor_identity` forensic records.
const ENDPOINT: &str = "get_cost";

/// Query string parameters accepted by `GET /api/v1/cost`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CostHttpQuery {
    /// Restrict report to one namespace.
    pub namespace: Option<String>,
    /// Roll up cost across a lineage root + its provenance descendants.
    pub lineage_id: Option<String>,
    /// Max provenance-DAG depth for `lineage_id` (1..=5, default 5).
    pub max_depth: Option<usize>,
    /// Explicitly request fleet-wide per-namespace rollups.
    #[serde(default)]
    pub all_namespaces: bool,
}

fn bad_request(detail: impl std::fmt::Display) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": detail.to_string() })),
    )
        .into_response()
}

/// `GET /api/v1/cost` — live per-namespace and per-lineage cost rollups.
pub async fn get_cost(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Query(q): Query<CostHttpQuery>,
) -> Response {
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        ENDPOINT,
    ) {
        return resp;
    }

    let query = match CostQuery::parse(
        q.namespace.as_deref(),
        q.lineage_id.as_deref(),
        q.max_depth,
        q.all_namespaces,
    ) {
        Ok(parsed) => parsed,
        Err(e) => return bad_request(e),
    };

    match &query {
        CostQuery::AllNamespaces | CostQuery::Namespace { .. } => {
            if let Err(resp) = crate::handlers::admin_role::require_admin(&app, &headers, ENDPOINT)
            {
                return resp;
            }
            #[cfg(feature = "sal-postgres")]
            if matches!(app.storage_backend, StorageBackend::Postgres) {
                return run_admin_query_pg(&app, &query).await;
            }
            run_admin_query_sqlite(&app, &query).await
        }
        CostQuery::Lineage { root_id, max_depth } => {
            let caller = match crate::handlers::caller_identity::http_caller(&headers) {
                Ok(c) => c,
                Err(refusal) => return refusal,
            };
            let caller_is_admin =
                crate::handlers::admin_role::is_admin_caller_trusted(&app, &headers, &caller);
            #[cfg(feature = "sal-postgres")]
            if matches!(app.storage_backend, StorageBackend::Postgres) {
                return run_lineage_query_pg(&app, &caller, caller_is_admin, root_id, *max_depth)
                    .await;
            }
            run_lineage_query_sqlite(&app, &caller, caller_is_admin, root_id, *max_depth).await
        }
    }
}

async fn run_admin_query_sqlite(app: &AppState, query: &CostQuery) -> Response {
    let lock = app.db.lock().await;
    let report = match crate::storage::cost_sqlite::execute_query_sqlite(&lock.0, query) {
        Ok(r) => r,
        Err(e) => return crate::handlers::errors::handler_error_500(&e),
    };
    if matches!(query, CostQuery::AllNamespaces) {
        let now = chrono::Utc::now().timestamp();
        let _ = crate::cost::refresh_metrics_sqlite(&lock.0, now);
    }
    drop(lock);
    Json(report).into_response()
}

async fn run_lineage_query_sqlite(
    app: &AppState,
    caller: &str,
    caller_is_admin: bool,
    root_id: &str,
    max_depth: usize,
) -> Response {
    let lock = app.db.lock().await;
    if caller_is_admin {
        let report = match crate::storage::cost_sqlite::lineage_rollup(&lock.0, root_id, max_depth)
        {
            Ok(r) => CostReport::from_lineage(root_id, max_depth, &r),
            Err(e) => return crate::handlers::errors::handler_error_500(&e),
        };
        drop(lock);
        return Json(report).into_response();
    }

    match db::get_any(&lock.0, root_id) {
        Ok(Some(root))
            if crate::visibility::is_readable_on_query(
                &root,
                Some(caller),
                Some(&root.namespace),
            ) => {}
        Ok(_) => {
            return crate::handlers::parity::not_visible_refusal(
                crate::handlers::parity::RefusedResource::LineageRoot(root_id),
            );
        }
        Err(e) => return crate::handlers::errors::handler_error_500(&e),
    }

    let descendants = match db::lineage_descendants(&lock.0, root_id, max_depth) {
        Ok(d) => d,
        Err(e) => return crate::handlers::errors::handler_error_500(&e),
    };
    let mut visible_ids = BTreeSet::new();
    visible_ids.insert(root_id.to_string());
    for node in descendants {
        match db::get_any(&lock.0, &node.id) {
            Ok(Some(mem))
                if crate::visibility::is_readable_on_query(
                    &mem,
                    Some(caller),
                    Some(&mem.namespace),
                ) =>
            {
                visible_ids.insert(node.id);
            }
            Ok(_) => {}
            Err(e) => return crate::handlers::errors::handler_error_500(&e),
        }
    }
    let rollup = match crate::cost::lineage_nodes_rollup(&lock.0, root_id, &visible_ids) {
        Ok(r) => r,
        Err(e) => return crate::handlers::errors::handler_error_500(&e),
    };
    drop(lock);
    Json(CostReport::from_lineage(root_id, max_depth, &rollup)).into_response()
}

#[cfg(feature = "sal-postgres")]
async fn run_admin_query_pg(app: &AppState, query: &CostQuery) -> Response {
    let Some(pg) = app
        .store
        .as_any()
        .downcast_ref::<crate::store::postgres::PostgresStore>()
    else {
        return crate::handlers::errors::handler_error_500(
            &"postgres storage backend missing PostgresStore instance",
        );
    };
    let report = match crate::cost::postgres::execute_query_pg(pg.pool(), query).await {
        Ok(r) => r,
        Err(e) => return crate::handlers::errors::handler_error_500(&e),
    };
    if matches!(query, CostQuery::AllNamespaces) {
        let now = chrono::Utc::now().timestamp();
        let _ = crate::cost::postgres::refresh_metrics_pg(pg.pool(), now).await;
    }
    Json(report).into_response()
}

#[cfg(feature = "sal-postgres")]
async fn run_lineage_query_pg(
    app: &AppState,
    caller: &str,
    caller_is_admin: bool,
    root_id: &str,
    max_depth: usize,
) -> Response {
    let Some(pg) = app
        .store
        .as_any()
        .downcast_ref::<crate::store::postgres::PostgresStore>()
    else {
        return crate::handlers::errors::handler_error_500(
            &"postgres storage backend missing PostgresStore instance",
        );
    };
    if caller_is_admin {
        return match crate::cost::postgres::lineage_rollup_pg(pg.pool(), root_id, max_depth).await {
            Ok(rollup) => {
                Json(CostReport::from_lineage(root_id, max_depth, &rollup)).into_response()
            }
            Err(e) => crate::handlers::errors::handler_error_500(&e),
        };
    }

    let ctx = crate::store::CallerContext::for_agent(caller.to_string());
    match app.store.get(&ctx, root_id).await {
        Ok(mem) => {
            if !crate::visibility::is_readable_on_query(&mem, Some(caller), Some(&mem.namespace)) {
                return crate::handlers::parity::not_visible_refusal(
                    crate::handlers::parity::RefusedResource::LineageRoot(root_id),
                );
            }
        }
        Err(crate::store::StoreError::NotFound { .. }) => {
            return crate::handlers::parity::not_visible_refusal(
                crate::handlers::parity::RefusedResource::LineageRoot(root_id),
            );
        }
        Err(e) => return super::store_err_to_response(e),
    }

    let candidate_ids =
        match crate::cost::postgres::lineage_descendant_ids_pg(pg.pool(), root_id, max_depth).await
        {
            Ok(ids) => ids,
            Err(e) => return crate::handlers::errors::handler_error_500(&e),
        };
    let mut visible_ids: Vec<String> = Vec::with_capacity(candidate_ids.len());
    for id in candidate_ids {
        if id == root_id {
            visible_ids.push(id);
            continue;
        }
        match app.store.get(&ctx, &id).await {
            Ok(mem)
                if crate::visibility::is_readable_on_query(
                    &mem,
                    Some(caller),
                    Some(&mem.namespace),
                ) =>
            {
                visible_ids.push(id);
            }
            Ok(_) | Err(crate::store::StoreError::NotFound { .. }) => {}
            Err(e) => return super::store_err_to_response(e),
        }
    }
    let visible_refs: Vec<&str> = visible_ids.iter().map(String::as_str).collect();
    match crate::cost::postgres::lineage_nodes_rollup_pg(pg.pool(), root_id, &visible_refs).await {
        Ok(rollup) => Json(CostReport::from_lineage(root_id, max_depth, &rollup)).into_response(),
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}
