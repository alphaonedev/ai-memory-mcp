// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use crate::handlers::identity_binding::IdentityHeaders;
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use serde_json::Value;
#[cfg(feature = "sal")]
use serde_json::json;

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;
#[cfg(feature = "sal")]
use crate::models::field_names;

#[cfg(feature = "sal")]
use super::helpers::pg_row_readable;
use super::helpers::{err_response, http_read_caller};

/// `POST /api/v1/memory_smart_load` — substrate-routed family
/// load with intent-string keyword + embedder voting. Wraps
/// [`crate::mcp::handle_smart_load`]; embedder is pulled from
/// `AppState` so the HTTP surface picks up the same model the MCP
/// dispatch uses.
pub async fn handle_smart_load_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    // #2137 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the caller is resolved from `X-Agent-Id` for the forwarded load_family
    // read (smart_load wraps load_family). Pre-fix, a shared-transport-key
    // caller forging `X-Agent-Id: <victim>` read the victim's private
    // family-tagged content. Inert for zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "smart_load",
    ) {
        return resp;
    }
    // #1555 — resolve the caller from headers so the forwarded load_family read
    // applies the scope=private visibility filter (the always-on intent loader
    // must not surface another tenant's private family-tagged rows). Reuses the
    // shared `resolve_caller_agent_id` helper (non-sal-safe, anonymous-fallback
    // handling lives inside it, not duplicated here). #9616 — a resolution
    // error is the named 400, never the empty principal.
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    // #3064 lane L-PGP family F2 — postgres SAL dispatch. The family PICK is
    // pure Rust (`mcp::tools::load_family::pick_family_for_intent`) and the
    // family-tagged READ rides the SAME `app.store.list` path
    // `POST /api/v1/memory_load_family` already uses on postgres, so the
    // handler never reaches `app.db.lock()` (the empty scratch sqlite) on that
    // backend. Pre-fix the route was fail-closed 501 for exactly that reason.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return smart_load_http_via_store(&app, &headers, &body).await;
    }
    // #4089 (rust-1.98 CONCURRENCY-22) — route the intent BEFORE taking the
    // DB lock and OFF this worker: with an embedder the pick embeds the
    // intent AND every family descriptor (CPU-bound forward passes), which
    // pre-#4089 ran inline on this worker while holding the single shared
    // `Mutex<Connection>`. Only the read runs under the lock. Same parse,
    // same `intent is required` refusal and same trim as `handle_smart_load`.
    let Some(intent_raw) = body["intent"].as_str() else {
        return err_response(crate::mcp::load_family::INTENT_REQUIRED.to_string());
    };
    let intent = intent_raw.trim();
    let (family, score, source) = crate::handlers::embed_offload::pick_family_for_intent(
        app.embedder.as_ref().as_ref(),
        intent,
    )
    .await;
    let lock = app.db.lock().await;
    let result = crate::mcp::load_family::forward_to_load_family(
        &lock.0,
        family,
        score,
        source,
        intent,
        &body,
        Some(caller.as_str()),
    );
    drop(lock);
    match result {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => err_response(e),
    }
}

/// #3064 lane L-PGP family F2 — the postgres arm of
/// [`handle_smart_load_http`].
///
/// Mirrors the sqlite path step for step so the wire envelope is identical:
///
/// 1. `intent` is required and is TRIMMED before routing (same validation
///    order and same message as `mcp::handle_smart_load`, so a missing
///    `intent` is a 400 on both backends).
/// 2. `namespace`, when present, is validated with the SAME
///    `validate::validate_namespace` the sqlite `handle_load_family` applies,
///    so a malformed namespace refuses rather than silently listing the whole
///    corpus.
/// 3. `k` defaults to 20 and clamps to `1..=100` — the `handle_load_family`
///    contract, restated here because the postgres read does not pass through
///    that function.
/// 4. the family pick and the envelope build are the SHARED pure helpers, so
///    the routing decision and the JSON shape cannot drift between backends.
///
/// Never touches `app.db`: the read is `MemoryStore::list` through
/// [`crate::handlers::power_consolidation::load_family_rows_via_store`].
#[cfg(feature = "sal")]
async fn smart_load_http_via_store(
    app: &AppState,
    headers: &HeaderMap,
    body: &Value,
) -> axum::response::Response {
    let Some(intent_raw) = body["intent"].as_str() else {
        return err_response(crate::mcp::load_family::INTENT_REQUIRED.to_string());
    };
    let intent = intent_raw.trim();
    let namespace = body
        .get(crate::mcp::param_names::NAMESPACE)
        .and_then(Value::as_str);
    if let Some(ns) = namespace
        && let Err(e) = crate::validate::validate_namespace(ns)
    {
        return err_response(e.to_string());
    }
    let k_raw = body
        .get(crate::mcp::param_names::K)
        .and_then(Value::as_u64)
        .unwrap_or(20);
    let k = usize::try_from(k_raw).unwrap_or(usize::MAX).clamp(1, 100);

    // #4089 (rust-1.98 CONCURRENCY-22) — the embedder vote inside
    // `pick_family_for_intent` is CPU-bound; it runs on the blocking pool,
    // never inline on this worker (`embed_offload`).
    let (family, score, source) = crate::handlers::embed_offload::pick_family_for_intent(
        app.embedder.as_ref().as_ref(),
        intent,
    )
    .await;
    let family_name = family.name();
    tracing::info!(
        target: crate::mcp::load_family::SMART_LOAD_LOG_TARGET,
        chosen_family = family_name,
        score = score,
        source = source,
        intent_len = intent.len(),
        "smart_load routed intent to family (postgres)"
    );

    let rows = match crate::handlers::power_consolidation::load_family_rows_via_store(
        app,
        headers,
        family_name,
        namespace,
        k,
    )
    .await
    {
        Ok(rows) => rows,
        Err(resp) => return resp,
    };
    let inner = json!({
        "family": family_name,
        "namespace": namespace,
        "k": k,
        "count": rows.len(),
        "memories": rows,
    });
    let envelope = crate::mcp::smart_load_envelope(family_name, score, source, intent, &inner);
    (StatusCode::OK, Json(envelope)).into_response()
}

/// `POST /api/v1/memory_recall_observations` — Provenance Gap 3
/// recall-consumption observation read. Read-only over the
/// `recall_observations` table. #9366: a row is returned only to the
/// principal whose `agent_id` it carries, or to an enrolled admin; the
/// scope is the request authority's (an anonymous principal owns no row).
pub async fn handle_recall_observations_http(
    State(app): State<AppState>,
    authority: Option<axum::Extension<crate::identity::authority::Authority>>,
    _headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    // `#10830` (`PERF-P1-4`) — flush any buffered async recall_observations
    // before reading so callers see read-your-writes consistency.
    if let Some(ref queue) = app.recall_obs_queue {
        queue.flush().await;
    }
    // Fail closed without the authority layer (a scaffold router): a fresh
    // anonymous principal, which owns no row, never the whole ledger.
    let anonymous;
    let scope = if let Some(axum::Extension(a)) = &authority {
        crate::observations::ObservationScope::for_authority(a)
    } else {
        anonymous = crate::identity::anonymous_request_id();
        crate::observations::ObservationScope::Agent(&anonymous)
    };
    // Postgres SAL path (#1549): read the recall-consumption ledger
    // through `MemoryStore::list_recall_observations`. Mirrors the
    // sqlite MCP path's filter parsing + `{observations, count}` shape.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let recall_id = body
            .get("recall_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let consumed = body.get("consumed").and_then(Value::as_bool);
        let since = body
            .get("since")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let until = body
            .get("until")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let limit = body
            .get("limit")
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .map_or(crate::mcp::RECALL_OBS_DEFAULT_LIMIT, |n| {
                n.min(crate::mcp::RECALL_OBS_MAX_LIMIT)
            });
        return match app
            .store
            .list_recall_observations(scope, recall_id, consumed, since, until, limit)
            .await
        {
            Ok(rows) => {
                let count = rows.len();
                (
                    StatusCode::OK,
                    Json(json!({ (field_names::OBSERVATIONS): rows, "count": count })),
                )
                    .into_response()
            }
            // #3707 — a `StoreError` Display carries sqlx server text. Route it
            // through the typed funnel; the detail goes to the operator log.
            Err(e) => {
                tracing::error!(error = %e, "recall-observations substrate error");
                crate::handlers::postgres_gate::store_err_to_response(e)
            }
        };
    }
    let lock = app.db.lock().await;
    let result = crate::mcp::handle_recall_observations(&lock.0, &body, scope);
    drop(lock);
    match result {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => err_response(e),
    }
}

/// `POST /api/v1/memory_reflection_origin` — walk a reflection
/// memory backward along `reflects_on` edges to surface the original
/// observation set. Read-only.
pub async fn handle_reflection_origin_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    // #3600 — the same caller gate the MCP handler applies (sqlite arm) /
    // its postgres twin below.
    let caller = match http_read_caller(&app, &headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    // Postgres SAL path (#1549): walk reflection origin metadata through
    // `MemoryStore::get_reflection_origin`. Mirrors the sqlite MCP path's
    // `memory_id` validation + response shape + "memory not found" 4xx.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let memory_id = match body["memory_id"].as_str() {
            Some(s) if !s.is_empty() => s,
            Some(_) => return err_response(crate::errors::msg::MEMORY_ID_EMPTY.to_string()),
            None => return err_response(crate::errors::msg::MEMORY_ID_REQUIRED.to_string()),
        };
        if !pg_row_readable(&app, caller.as_deref(), memory_id).await {
            return err_response(crate::errors::msg::memory_not_found(memory_id));
        }
        return match app.store.get_reflection_origin(memory_id).await {
            Ok(Some(record)) => (
                StatusCode::OK,
                Json(json!({
                    "memory_id": record.memory_id,
                    (field_names::PEER_ORIGIN): record.peer_origin,
                    (field_names::SIGNING_AGENT): record.signing_agent,
                    (field_names::ORIGINAL_DEPTH): record.original_depth,
                    (field_names::LOCAL_DEPTH_AT_ARRIVAL): record.local_depth_at_arrival,
                    (field_names::IS_REFLECTION): record.is_reflection,
                })),
            )
                .into_response(),
            Ok(None) => err_response(crate::errors::msg::memory_not_found(memory_id)),
            // #3707 — typed funnel, detail to the log.
            Err(e) => {
                tracing::error!(error = %e, "reflection-origin substrate error");
                crate::handlers::postgres_gate::store_err_to_response(e)
            }
        };
    }
    let lock = app.db.lock().await;
    let result = crate::mcp::handle_reflection_origin(&lock.0, &body, caller.as_deref());
    drop(lock);
    match result {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => err_response(e),
    }
}

/// `POST /api/v1/memory_dependents_of_invalidated` — surface the
/// transitive closure of memories that derive from an invalidated row.
/// L2-3 / #668 substrate. Read-only.
pub async fn handle_dependents_of_invalidated_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    // #3599 — the same caller gate the MCP handler applies.
    let caller = match http_read_caller(&app, &headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    // #3064 batch B — postgres SAL dispatch. Direct list is
    // `MemoryStore::list_dependents_of_invalidated`; opt-in
    // `transitive` reuses `lineage_descendants` (sqlite
    // `db::transitive_suspects` is an alias of that).
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return dependents_http_via_store(&app, &body, caller.as_deref()).await;
    }
    let lock = app.db.lock().await;
    let result = crate::mcp::handle_dependents_of_invalidated(&lock.0, &body, caller.as_deref());
    drop(lock);
    match result {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => err_response(e),
    }
}

/// #3064 batch B — postgres arm of [`handle_dependents_of_invalidated_http`].
/// ERRORS-01: store faults go through [`crate::handlers::store_err_to_response`].
#[cfg(feature = "sal")]
async fn dependents_http_via_store(
    app: &AppState,
    params: &Value,
    caller: Option<&str>,
) -> axum::response::Response {
    use crate::mcp::param_names;
    use crate::store::StoreError;

    let memory_id = match params.get(param_names::MEMORY_ID).and_then(Value::as_str) {
        Some(id) if !id.is_empty() => id.to_string(),
        Some(_) => return err_response(crate::errors::msg::MEMORY_ID_EMPTY.to_string()),
        None => return err_response(crate::errors::msg::MEMORY_ID_REQUIRED.to_string()),
    };
    if let Err(e) = crate::validate::validate_id(&memory_id) {
        return err_response(e.to_string());
    }
    let dependents = match app.store.list_dependents_of_invalidated(&memory_id).await {
        Ok(v) => v,
        Err(e) => return crate::handlers::store_err_to_response(e),
    };
    // #3599 — render only the dependents the caller can read (postgres twin
    // of the sqlite handler's filter); `count` is the VISIBLE set.
    let mut rendered: Vec<Value> = Vec::with_capacity(dependents.len());
    for d in &dependents {
        if pg_row_readable(app, caller, &d.id).await {
            rendered.push(json!({
                "id": d.id,
                "namespace": d.namespace,
            }));
        }
    }
    let mut out = json!({
        "memory_id": memory_id,
        "count": rendered.len(),
        (field_names::DEPENDENTS): rendered,
    });
    if params
        .get(param_names::TRANSITIVE)
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        match app
            .store
            .lineage_descendants(&memory_id, crate::db::LINEAGE_MAX_DEPTH)
            .await
        {
            Ok(suspects) => {
                let mut rendered_suspects: Vec<Value> = Vec::with_capacity(suspects.len());
                for n in &suspects {
                    if pg_row_readable(app, caller, &n.id).await {
                        rendered_suspects.push(json!({
                            "id": n.id,
                            "cid": n.cid,
                            "relation": n.relation,
                            "depth": n.depth,
                        }));
                    }
                }
                if let Value::Object(map) = &mut out {
                    map.insert(
                        field_names::TRANSITIVE_COUNT.to_string(),
                        json!(rendered_suspects.len()),
                    );
                    map.insert(
                        field_names::TRANSITIVE_SUSPECTS.to_string(),
                        Value::Array(rendered_suspects),
                    );
                }
            }
            Err(StoreError::NotFound { .. }) => {
                if let Value::Object(map) = &mut out {
                    map.insert(field_names::TRANSITIVE_COUNT.to_string(), json!(0));
                    map.insert(field_names::TRANSITIVE_SUSPECTS.to_string(), json!([]));
                }
            }
            Err(e) => return crate::handlers::store_err_to_response(e),
        }
    }
    Json(out).into_response()
}

/// `POST /api/v1/memory_export_reflection` — export a reflection
/// memory + its full reflects_on lineage as a structured JSON bundle.
/// The reflection and every linked source must be readable before rendering.
pub async fn handle_export_reflection_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    if let Some(response) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "export_reflection",
    ) {
        return response;
    }
    let caller = match crate::handlers::parity::resolve_caller_agent_id(
        body["agent_id"].as_str(),
        &headers,
        None,
    ) {
        Ok(caller) => caller,
        Err(error) => return err_response(error),
    };
    let is_admin = crate::identity::is_admin_agent_in(&caller, &app.admin_agent_ids)
        && crate::handlers::admin_role::is_admin_caller_trusted(&app, &headers, &caller);
    let read_caller = if is_admin {
        None
    } else {
        Some(caller.as_str())
    };
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return export_reflection_http_via_store(&app, &body, &caller, is_admin).await;
    }
    let lock = app.db.lock().await;
    let result = crate::mcp::handle_export_reflection_for_caller(&lock.0, &body, read_caller);
    drop(lock);
    match result {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        // #3707 — TWO error populations ride this one anyhow arm, and my first
        // cut flattened both to 500 (cov3_handlers_sqlite caught it: a missing
        // `id` is OUR OWN 400 refusal, not a driver fault). A String error is
        // the handler's own closed-vocabulary refusal and keeps its 400; a
        // typed StorageError::InvalidArgument likewise; anything else is
        // rusqlite/anyhow text naming tables and columns -> log, opaque 500.
        Err(e) => {
            // `anyhow!(msg::CONST)` stores the `&'static str` itself, so that is
            // the type to downcast to; a `String`-built refusal is the other spelling.
            // #3707 R1 (reviewer-f2r): classify by the TYPED root, never by the
            // carrier — anyhow's downcast_ref also matches a `.context("literal")`
            // wrapper on a storage fault, so a `&'static str` arm turned a driver
            // fault into an unlogged 400. Own refusals are planted with
            // `crate::errors::{refusal, invalid_input}` in the substrate.
            // #10142 — a sealed-at-rest reflection or `reflects_on` source
            // refuses with typed 409 `SEALED_EXPORT_REFUSED` (never opaque 500).
            if let Some(refused) = e.downcast_ref::<crate::export_sealed::SealedExportRefused>() {
                return crate::export_sealed::refusal_response(refused);
            }
            if let Some(own) = e.downcast_ref::<crate::errors::OwnText>() {
                return err_response(own.to_string());
            }
            // #4622 - a hidden or missing member is the typed `ReflectionNotFound`
            // root (same 400 text as before; the type is not an `OwnText`).
            if let Some(rnf) = e.downcast_ref::<crate::errors::ReflectionNotFound>() {
                return err_response(rnf.to_string());
            }
            if let Some(crate::storage::StorageError::InvalidArgument { reason }) =
                e.downcast_ref::<crate::storage::StorageError>()
            {
                return err_response(reason.clone());
            }
            tracing::error!(error = %e, "export_reflection substrate error");
            crate::handlers::errors::handler_error_500(&e)
        }
    }
}

/// #3064 batch C — postgres arm of [`handle_export_reflection_http`].
#[cfg(feature = "sal")]
async fn export_reflection_http_via_store(
    app: &AppState,
    params: &Value,
    caller: &str,
    is_admin: bool,
) -> axum::response::Response {
    use crate::hooks::post_reflect::export_helpers::{
        self as export_reflections, ExportFormat, ReflectsOnEdge,
    };
    use crate::mcp::param_names;
    use crate::store::{CallerContext, StoreError};

    let memory_id = match params.get(param_names::MEMORY_ID).and_then(Value::as_str) {
        Some(id) if !id.is_empty() => id.to_string(),
        Some(_) => return err_response(crate::errors::msg::MEMORY_ID_EMPTY.to_string()),
        None => return err_response(crate::errors::msg::MEMORY_ID_REQUIRED.to_string()),
    };
    if let Err(e) = crate::validate::validate_id(&memory_id) {
        return err_response(e.to_string());
    }
    let format_str = match params.get(param_names::FORMAT) {
        None | Some(Value::Null) => "md",
        Some(v) => match v.as_str() {
            Some(s) => s,
            None => {
                return err_response(
                    "format must be a string ('md', 'markdown' or 'json')".to_string(),
                );
            }
        },
    };
    let format = match format_str.to_lowercase().as_str() {
        "md" | "markdown" => ExportFormat::Markdown,
        "json" => ExportFormat::Json,
        other => {
            return err_response(crate::errors::msg::unsupported_export_format(other));
        }
    };
    let ctx = CallerContext::for_admin_checked(caller, is_admin);
    let refusal = || err_response(format!("reflection not found: {memory_id}"));
    // #10142 — load reflection + outbound `reflects_on` edges inside ONE
    // snapshot through `load_reflection_for_export` so sealed reflections and
    // sealed sources fail closed with 409 `SEALED_EXPORT_REFUSED` BEFORE any
    // at-rest decryption (never calling `app.store.get`).
    let bundle = match app.store.load_reflection_for_export(&ctx, &memory_id).await {
        Ok(b) => b,
        Err(StoreError::NotFound { .. }) => return refusal(),
        Err(StoreError::SealedExportRefused(refused)) => {
            return crate::export_sealed::refusal_response(&refused);
        }
        Err(StoreError::InvalidInput { detail }) => return err_response(detail),
        Err(e) => return crate::handlers::store_err_to_response(e),
    };
    let mem = bundle.reflection;
    let edges = bundle
        .edges
        .into_iter()
        .map(|e| ReflectsOnEdge {
            target_id: e.target_id,
            attest_level: e.attest_level,
            created_at: e.created_at,
        })
        .collect::<Vec<_>>();
    let attest_level = export_reflections::summarise_attest_level(&edges);
    let content = export_reflections::render_payload(&mem, &edges, attest_level, format);
    let ns_clean = mem.namespace.trim_matches('/');
    let ext = format.extension();
    let suggested = if ns_clean.is_empty() {
        format!("{}.{ext}", mem.id)
    } else {
        format!("{ns_clean}/{}.{ext}", mem.id)
    };
    Json(json!({
        "content": content,
        "suggested_filename": suggested,
    }))
    .into_response()
}
