// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pre-event and pre-governance enforcement gates shared by HTTP write
//! handlers (`create`, `delete`, `promote`, `link`, `consolidate`, `reflect`).

use axum::{Json, http::StatusCode, response::IntoResponse};
use serde_json::json;

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;

/// #1924 (CWE-288) — consult the process pre-event enforcement gate on the HTTP
/// write surface, mirroring the MCP `consult_pre_event_gate` install/consult
/// pattern. The HTTP write handlers are a SEPARATE implementation from the MCP
/// `handle_*` functions, so the #1885 gate — installed for HTTP by
/// `daemon_runtime::serve` — was never consulted on this surface: an operator
/// running `[hooks].enforce_mode = enforce` with a `required_events` entry saw
/// the boot banner / `doctor --hooks` "WILL DENY" while every HTTP-routed write
/// committed with NO required hook running. This is that missing consult.
///
/// Returns `Some(503 response)` when the gate DENIES (enforce-mode + the event
/// is required + NO enabled hook is configured for it, or a present required
/// hook fails closed); `None` to proceed. INERT (`None`) when no gate is
/// installed — the default enforce-off deployment — so callers consult
/// unconditionally at ~zero cost beyond one `OnceLock` load.
///
/// Shared by every HTTP write handler (`create`, `delete`, `promote`, `link`,
/// `consolidate`, `reflect`) so the enforcement surface is uniform. The
/// underlying consult drives the async hook chain via `block_on_local_bounded`, which
/// uses `block_in_place` on the daemon's multi-thread runtime — safe to call
/// from an async handler.
/// #2390 (N9) — `namespaces` is the SUBSTRATE-resolved namespace set the
/// operation will touch (see [`resolve_pre_event_namespaces`]). It is a required
/// parameter rather than a payload key so the compiler enumerates every dispatch
/// site — the 11-of-13 omission that made namespace-scoped hooks dead code is
/// now a build error — and so a caller-supplied `"namespace"` in a forwarded
/// request body can never decide which hook is in scope.
pub(crate) fn http_pre_event_gate(
    event: crate::hooks::HookEvent,
    namespaces: Vec<String>,
    payload: serde_json::Value,
) -> Option<axum::response::Response> {
    match crate::mcp::consult_pre_event_gate(event, namespaces, payload) {
        Ok(()) => None,
        Err(reason) => Some(
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": reason })),
            )
                .into_response(),
        ),
    }
}

/// #2390 (N9) — resolve the namespace(s) of `ids` on the HTTP surface for
/// pre-event hook scoping.
///
/// Resolution MIRRORS THE BACKEND the write itself will take, because a
/// resolution skew is a live defect in both directions: resolving nothing where
/// the handler resolves something re-opens the #2390 bypass (or, under
/// `enforce` with a scoped hook, 503s a legitimate write), and the postgres
/// daemon must not be left resolving nothing while sqlite works — a sqlite-only
/// `db::get` here would silently re-open the bypass on postgres with no
/// non-`#[ignore]` test to catch it (the #1799 lesson).
///
/// * Sqlite backend (and every non-`sal` build) → [`crate::db::resolve_id`], the
///   PREFIX-capable resolution the sqlite write handlers use, so a caller
///   passing a legitimate id prefix resolves at the gate exactly as it will at
///   the write.
/// * Postgres backend → `app.store.get`, matching the postgres branches, which
///   resolve by exact id through the same SAL call.
///
/// The DB read happens ONLY when the pre-event gate is installed
/// (`[hooks].enforce_mode != off` AND a non-empty `required_events`), so the
/// default deployment pays one `OnceLock` load and no query.
///
/// Returns de-duplicated namespaces; empty when nothing resolves, which
/// `dispatch_pre_event_enforced` converts into a fail-closed refusal under
/// `enforce` when a namespace-scoped hook is configured for the event.
pub(crate) async fn resolve_pre_event_namespaces(
    app: &AppState,
    headers: &axum::http::HeaderMap,
    ids: &[String],
) -> Vec<String> {
    if !crate::mcp::pre_event_gate_installed() || ids.is_empty() {
        return Vec::new();
    }
    resolve_memory_namespaces_for_ids(app, headers, ids).await
}

/// Unconditionally resolve the distinct namespaces of `ids` on the active
/// backend (Postgres SAL or SQLite WAL read pool), independent of whether
/// pre-event hooks are installed (`#10830` `SEC-P1-4`).
pub(crate) async fn resolve_memory_namespaces_for_ids(
    app: &AppState,
    headers: &axum::http::HeaderMap,
    ids: &[String],
) -> Vec<String> {
    if ids.is_empty() {
        return Vec::new();
    }
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let mut out: Vec<String> = Vec::new();
        // #9342 — an unresolvable caller resolves NO namespace, which the
        // dispatcher turns into the fail-closed refusal documented above;
        // never the silent `anonymous:invalid` principal.
        let Ok(ctx) = crate::handlers::parity::http_caller_ctx_checked(headers, None) else {
            return Vec::new();
        };
        for id in ids {
            if let Ok(mem) = app.store.get(&ctx, id).await
                && !out.contains(&mem.namespace)
            {
                out.push(mem.namespace);
            }
        }
        return out;
    }
    let _ = headers;
    // Sqlite: the prefix-capable resolution, matching the sqlite write handlers.
    // Offloaded onto the WAL read pool so it never blocks a Tokio worker thread.
    let ids_owned: Vec<String> = ids.to_vec();
    match crate::handlers::read_pool::db_read_op(app.db.clone(), move |conn| {
        let mut resolved: Vec<String> = Vec::new();
        for id in &ids_owned {
            if let Ok(Some(mem)) = crate::db::resolve_id(conn, id)
                && !resolved.contains(&mem.namespace)
            {
                resolved.push(mem.namespace);
            }
        }
        resolved
    })
    .await
    {
        Ok(resolved) => resolved,
        Err(e) => {
            tracing::warn!(
                target: crate::handlers::transport::DB_OP_TRACE_TARGET,
                error = %e,
                "resolve_namespaces_for_ids: db_read_op dispatch failed"
            );
            Vec::new()
        }
    }
}

/// #2356 (W1A6-03) — consult the pre-event enforcement gate for
/// `PreGovernanceDecision` on the HTTP surface, mirroring
/// [`http_pre_event_gate`]. Called immediately BEFORE every HTTP-side
/// governance-decision dispatch (both the sqlite `db::enforce_governance`
/// branches and the postgres `MemoryStore::enforce_governance_action`
/// branches) so `[hooks].required_events = ["pre_governance_decision"]`
/// under `enforce_mode = enforce` actually denies instead of silently
/// no-oping while the boot banner / `doctor --hooks` claim "WILL DENY".
///
/// Returns `Some(503 response)` when the gate DENIES; `None` to proceed.
/// INERT (`None`) when no gate is installed — the default enforce-off
/// deployment.
pub(crate) fn http_pre_governance_decision_gate(
    namespace: &str,
    action: &str,
    agent_id: &str,
    memory_id: Option<&str>,
) -> Option<axum::response::Response> {
    match crate::mcp::consult_pre_governance_decision_gate(namespace, action, agent_id, memory_id) {
        Ok(()) => None,
        Err(reason) => Some(
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": reason })),
            )
                .into_response(),
        ),
    }
}
