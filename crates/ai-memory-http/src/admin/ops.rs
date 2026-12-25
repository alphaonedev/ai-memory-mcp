// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use crate::handlers::identity_binding::IdentityHeaders;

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
use crate::validate;

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;
use crate::handlers::admin_role::require_admin;
#[cfg(feature = "sal")]
use crate::handlers::store_err_to_response;

/// JSON body for `POST /api/v1/quota/status`.
///
/// `agent_id` is required when the caller wants a single-agent
/// snapshot; omitting it returns the full table (operator surface).
///
/// `namespace` (v0.7.0 #1156 — per-namespace K8 dimension):
/// - Supplied with `agent_id`: returns the single
///   `(agent_id, namespace)` row.
/// - Supplied without `agent_id`: returns every agent's row in that
///   namespace (operator-scoped, admin-gated).
/// - Omitted with `agent_id` supplied: returns the **aggregate**
///   view, summing counters across every namespace the agent has
///   written into (preserves pre-#1156 single-row response shape).
/// - Omitted with `agent_id` also omitted: full-substrate listing.
#[derive(Debug, Deserialize)]
pub struct QuotaStatusBody {
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
}

/// `POST /api/v1/quota/status` — read the agent's quota row, or the
/// full table when `agent_id` is omitted. Returns the canonical
/// `QuotaStatus` JSON projection.
///
/// Dispatches via `app.store.quota_status(agent_id)` so postgres-backed
/// daemons read from the postgres `agent_quotas` table rather than the
/// scratch sqlite connection.
pub async fn quota_status_handler(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<QuotaStatusBody>,
) -> impl IntoResponse {
    // #2138 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the per-agent quota read. The pre-#2138 `agent_id == caller` check below
    // compared TWO self-asserted values (`body.agent_id` vs the `X-Agent-Id`
    // header), so a shared-transport-key caller forging `X-Agent-Id: <victim>`
    // AND `body.agent_id: <victim>` satisfied the equality and read the
    // victim's quota row. Binding the caller to a server-held per-agent key
    // refuses the forged `Claimed` named principal under `enforce`; the
    // key-attested owner still reads their own row. Inert for zero-config
    // deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "quota_status",
    ) {
        return resp;
    }
    // #909 (security-medium, 2026-05-19) — sibling of #874/#901/#905/#907.
    // The pre-#909 path accepted `body.agent_id` with no authn binding —
    // any caller could probe `POST /api/v1/quota/status {agent_id:"alice"}`
    // and read alice's quota row (cross-tenant disclosure: count of
    // memories stored, last-reset timestamp, namespace usage stats).
    // Authenticate via `X-Agent-Id` header; when `body.agent_id` is
    // supplied it must MATCH the authenticated caller else 403. The
    // operator-facing list path (body.agent_id absent) is preserved.
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    if let Some(agent_id) = body.agent_id.as_deref() {
        if let Err(e) = validate::validate_agent_id(agent_id) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": crate::errors::msg::invalid("agent_id", e)})),
            )
                .into_response();
        }
        if agent_id != caller {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": crate::errors::msg::AGENT_ID_BODY_MISMATCH})),
            )
                .into_response();
        }

        // Postgres-backed daemons MUST take the SAL trait dispatch — the
        // scratch sqlite connection at `app.db` has no `agent_quotas`
        // rows.
        #[cfg(feature = "sal")]
        if matches!(app.storage_backend, StorageBackend::Postgres) {
            return match app.store.quota_status(agent_id).await {
                Ok(status) => Json(json!(status)).into_response(),
                Err(e) => store_err_to_response(e),
            };
        }

        // v0.7.0 #1156 — per-namespace K8 dimension. When the caller
        // supplies an explicit `namespace`, return the single
        // `(agent_id, namespace)` row; otherwise roll up the aggregate
        // view across every namespace the agent has written into so
        // the pre-#1156 single-row response shape is preserved.
        let lock = app.db.lock().await;
        let result = match body.namespace.as_deref() {
            Some(ns) => crate::storage::quotas_sqlite::get_status(&lock.0, agent_id, ns),
            None => crate::storage::quotas_sqlite::get_aggregate_status(&lock.0, agent_id),
        };
        return match result {
            Ok(status) => Json(json!(status)).into_response(),
            Err(e) => {
                tracing::error!("quota_status handler error: {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
                )
                    .into_response()
            }
        };
    }

    // No agent_id supplied — operator-facing list path.
    //
    // #960 SECURITY-medium (Track A QC sweep, 2026-05-20) — admin-
    // only gate on the list path. Pre-fix any HTTP caller posting
    // `{}` could enumerate the full per-agent quota table. Sibling
    // of #909 (per-agent path) — same disclosure shape.
    if let Err(resp) =
        crate::handlers::admin_role::require_admin(&app, &headers, "quota_status_list")
    {
        return resp;
    }
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return match app.store.quota_status_list().await {
            Ok(rows) => Json(json!({"quotas": rows, "count": rows.len()})).into_response(),
            Err(e) => store_err_to_response(e),
        };
    }

    // v0.7.0 #1156 — optional `?namespace=` filter on the operator
    // listing path. When supplied, restricts the response to rows
    // in that namespace; otherwise returns the full table.
    let lock = app.db.lock().await;
    match crate::quotas::list_status(&lock.0, body.namespace.as_deref()) {
        Ok(rows) => {
            let count = rows.len();
            Json(json!({"quotas": rows, "count": count})).into_response()
        }
        Err(e) => {
            tracing::error!("quota_status list handler error: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
            )
                .into_response()
        }
    }
}

pub async fn get_stats(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Query(q): Query<crate::handlers::inventory::StatsQuery>,
) -> impl IntoResponse {
    // #946 SECURITY-medium (Track A QC sweep, 2026-05-20) — admin-only
    // gate. Pre-fix any caller could enumerate full per-tier counts +
    // per-namespace stats + WAL counters; admin-class endpoint.
    if let Err(resp) = crate::handlers::admin_role::require_admin(&app, &headers, "get_stats") {
        return resp;
    }
    let summary = match crate::handlers::inventory::parse_summary_flag(q.summary.as_deref()) {
        Ok(v) => v,
        Err(e) => return crate::handlers::inventory::invalid_summary_response(e),
    };
    let ns_limit = q.resolved_by_namespace_limit();

    // v0.7.0 ARCH-2 followup (FX-C2-batch3) — postgres-backed daemons
    // now route stats through `MemoryStore::stats`, which projects the
    // full `Stats` shape via SQL aggregates (total + per-tier + per-
    // namespace + expiring_soon + links_count + table-size). This
    // replaces the previous client-side fold over a 1M-limit
    // `list()` scan which was a Drift cleanup target and would not
    // scale to large deployments.
    // #3343: cap `by_namespace` to top-N + `others`; `summary=1` omits
    // the map entirely. Memory totals are unchanged.
    #[cfg(feature = "sal-postgres")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return match app.store.stats().await {
            Ok(mut s) => {
                let original_ns = std::mem::take(&mut s.by_namespace);
                let (by_ns, others, ns_total) =
                    crate::handlers::inventory::cap_namespace_counts(original_ns, ns_limit);
                let mut envelope = crate::handlers::parity::postgres_stats_envelope(&s);
                crate::handlers::inventory::overlay_stats_inventory(
                    &mut envelope,
                    by_ns,
                    others,
                    ns_total,
                    summary,
                );
                Json(envelope).into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    // CONCURRENCY-03/20: drop the sqlite lock before capping/serializing.
    let s = {
        let lock = app.db.lock().await;
        match db::stats(&lock.0, &lock.1) {
            Ok(s) => s,
            Err(e) => return crate::handlers::errors::handler_error_500(&e),
        }
    };
    let mut s = s;
    let original_ns = std::mem::take(&mut s.by_namespace);
    let (by_ns, others, ns_total) =
        crate::handlers::inventory::cap_namespace_counts(original_ns, ns_limit);
    let mut envelope = json!(s);
    crate::handlers::inventory::overlay_stats_inventory(
        &mut envelope,
        by_ns,
        others,
        ns_total,
        summary,
    );
    Json(envelope).into_response()
}

pub async fn run_gc(State(app): State<AppState>, headers: IdentityHeaders) -> impl IntoResponse {
    // #1027 (security-critical, 2026-05-21) — admin-role gate. GC
    // permanently sweeps expired rows; pre-#1027 the handler logged
    // the caller to the forensic chain but accepted ANY API-key
    // holder (no admin allowlist membership required). An attacker
    // with the shared API key could force-purge mid-tier-expired
    // rows across tenants in advance of any restore window. The
    // require_admin gate now matches the shape of export_memories
    // (#957) / forget_memories (#956): non-admin callers get a 403
    // FORBIDDEN before any state change.
    let caller = match require_admin(&app, &headers, "run_gc") {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    // #913 (security-medium / SOC2, 2026-05-19) — admin/destructive
    // state-change audit. GC permanently sweeps expired rows; the
    // forensic-chain entry MUST land before the storage write so the
    // audit trail captures the operator who triggered the sweep even
    // when the downstream collector errors.
    crate::governance::audit::record_decision(
        &caller,
        "allow",
        "run_gc",
        "",
        crate::governance::audit::ForensicPayload::new(),
    );

    // `#10830` (`PERF-P1-4`) — flush any buffered async `recall_observations`
    // before fold-before-gc so recent recalls within the coalesce window never
    // miss their `#1869` TTL extension on either backend.
    if let Some(ref queue) = app.recall_obs_queue {
        queue.flush().await;
    }

    // v0.7.0 Wave-3 Continuation 3 (Phase 17) — postgres-backed daemons
    // route through the SAL trait. Returns the same `{expired_deleted}`
    // envelope so wire shape is backend-blind.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        // v0.9.0 P0-1 (#1869) — fold-before-gc: this admin endpoint is
        // one of the two postgres eviction paths (the other is
        // spawn_postgres_maintenance_loop_if_enabled, FBL-22; #2362);
        // BOTH must fold first, so the recall-access fold MUST run
        // first here too or an unfolded TTL extension could be evicted
        // out from under a hot memory. Best-effort: a fold failure is
        // WARNed, never blocks the sweep.
        if let Err(e) = app.store.fold_recall_accesses().await {
            tracing::warn!("run_gc (postgres): recall-access fold failed (pre-gc): {e}");
        }
        let archive_flag = {
            let lock = app.db.lock().await;
            lock.3
        };
        return match app.store.run_gc(archive_flag).await {
            Ok(n) => {
                Json(json!({(field_names::EXPIRED_DELETED): n, (field_names::STORAGE_BACKEND): "postgres"}))
                    .into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    let lock = app.db.lock().await;
    // v0.9.0 P0-1 (#1869) — fold-before-gc (sqlite branch): apply
    // pending recall-access TTL extensions before evaluating eviction.
    if let Err(e) =
        db::fold_recall_accesses(&lock.0, lock.2.short_extend_secs, lock.2.mid_extend_secs)
    {
        tracing::warn!("run_gc (sqlite): recall-access fold failed (pre-gc): {e}");
    }
    match db::gc(&lock.0, lock.3) {
        Ok(n) => Json(json!({(field_names::EXPIRED_DELETED): n})).into_response(),
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

/// `GET /api/v1/tools/list` — enumerate the MCP tools currently
/// advertised under the daemon's resolved [`Profile`]. The response
/// shape mirrors MCP `tools/list`: `{tools: [{name, description, ...}],
/// schema_version: <tag>}`. Backend-agnostic — works on both sqlite
/// and postgres daemons because the data is configuration, not user
/// content.
pub async fn tools_list(State(app): State<AppState>) -> impl IntoResponse {
    // `tool_definitions_for_profile` already applies the C2 / C4
    // trims that match the MCP `tools/list` shape. No further shaping
    // is needed for the HTTP wire — the field names line up with the
    // MCP JSON-RPC payload exactly.
    let defs = crate::mcp::tool_definitions_for_profile(app.profile.as_ref());
    (StatusCode::OK, Json(defs)).into_response()
}
