// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//!
//! Functions in this module:
//!   - `entity_register`        (POST /api/v1/entities)
//!   - `entity_get_by_alias`    (GET  /api/v1/entities/by_alias)
//!   - `kg_timeline`            (GET  /api/v1/kg/timeline)
//!   - `kg_invalidate`          (POST /api/v1/kg/invalidate)
//!   - `kg_find_paths`          (POST /api/v1/kg/find_paths)
//!   - `kg_query`               (POST /api/v1/kg/query)

#![allow(clippy::too_many_lines)]

use crate::handlers::identity_binding::IdentityHeaders;

use crate::models::field_names;
use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use serde::Deserialize;
use serde_json::json;

use crate::db;
#[cfg(feature = "sal")]
use crate::identity::sentinels;
use crate::validate;

use crate::handlers::AppState;
#[cfg(feature = "sal-postgres")]
use crate::handlers::StorageBackend;
#[cfg(feature = "sal")]
use crate::handlers::store_err_to_response;

/// JSON body for `POST /api/v1/kg/find_paths`.
///
/// `source_id` + `target_id` are required. `max_depth` defaults to the
/// adapter's `FIND_PATHS_DEFAULT_DEPTH`; `max_results` clamps the
/// returned path count.
#[derive(Debug, Deserialize)]
pub struct FindPathsBody {
    /// Source memory id. Accepts the legacy `from_id` alias for
    /// compatibility with the MCP `memory_find_paths` tool, the CLI
    /// `find-paths --from`, and pre-v0.7.0 docs (#934 field-name drift
    /// fix, 2026-05-20).
    #[serde(alias = "from_id")]
    pub source_id: String,
    /// Target memory id. Accepts the legacy `to_id` alias for the same
    /// MCP / CLI / docs compatibility surface as `source_id`.
    #[serde(alias = "to_id")]
    pub target_id: String,
    #[serde(default)]
    pub max_depth: Option<usize>,
    #[serde(default)]
    pub max_results: Option<usize>,
}

/// `POST /api/v1/kg/find_paths` — enumerate up to N paths between two
/// memories. Wraps the SAL [`crate::store::MemoryStoreCognition::find_paths`] surface so both
/// SQLite (recursive CTE) and Postgres (AGE Cypher / CTE fallback)
/// dispatch through the same handler.
///
/// Wire shape: `{paths: [[id, id, ...], ...], count}`. Each inner
/// array is the chain of memory ids from `source_id` to `target_id`,
/// inclusive.
pub async fn kg_find_paths(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<FindPathsBody>,
) -> impl IntoResponse {
    if let Err(e) = validate::validate_id(&body.source_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("source_id", e)})),
        )
            .into_response();
    }
    if let Err(e) = validate::validate_id(&body.target_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("invalid target_id: {e}")})),
        )
            .into_response();
    }

    // #2133 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the #910 caller-keyed path-traversal visibility filter below. Under
    // `enforce`, a shared-key `Claimed` caller forging `X-Agent-Id: <victim>`
    // cannot enumerate the victim's private KG path topology. Inert for
    // zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "kg_find_paths",
    ) {
        return resp;
    }

    // #910 SAL-level — resolve the caller so the trait method's
    // visibility filter (path-traversal flavour) sees the right
    // principal. Header-only authentication on this POST surface;
    // anonymous callers get a per-request `anonymous:req-…` id.
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };

    #[cfg(feature = "sal")]
    {
        let ctx = crate::store::CallerContext::for_agent(&caller);
        return match app
            .store
            .find_paths(
                &ctx,
                &body.source_id,
                &body.target_id,
                body.max_depth,
                body.max_results,
            )
            .await
        {
            Ok(paths) => {
                if crate::audit::is_enabled() {
                    crate::audit::emit(crate::audit::EventBuilder::new(
                        crate::audit::AuditAction::Recall,
                        crate::audit::actor(sentinels::AI_HTTP, "http_body", None),
                        crate::audit::target_memory(
                            body.source_id.clone(),
                            String::new(),
                            Some(format!("find_paths -> {}", body.target_id)),
                            None,
                            None,
                        ),
                    ));
                }
                let count = paths.len();
                Json(json!({
                    "paths": paths,
                    "count": count,
                    "source_id": body.source_id,
                    "target_id": body.target_id,
                }))
                .into_response()
            }
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("max_depth") || msg.contains("depth") {
                    return (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        Json(json!({"error": msg})),
                    )
                        .into_response();
                }
                store_err_to_response(e)
            }
        };
    }

    #[cfg(not(feature = "sal"))]
    {
        let _ = app;
        let _ = body;
        let _ = caller;
        (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({"error": "find_paths requires --features sal"})),
        )
            .into_response()
    }
}

/// JSON body for `POST /api/v1/kg/query` (Pillar 2 / Stream C —
/// `memory_kg_query`). POST is used because `allowed_agents` is a list;
/// keeping it in a body avoids over-long query strings and keeps the
/// surface symmetric with `POST /api/v1/kg/invalidate`. `max_depth`
/// defaults to 1 and is bounded by `KG_QUERY_MAX_SUPPORTED_DEPTH`.
#[derive(Debug, Deserialize)]
pub struct KgQueryBody {
    /// Exact target namespace filter; substrate rows require explicit opt-in.
    #[serde(default)]
    pub namespace: Option<String>,
    /// Optional scope position that narrows the enforced caller's visibility.
    #[serde(default)]
    pub as_agent: Option<String>,
    /// Canonical name. Aliased by `from` (S82's wire shape).
    #[serde(default)]
    pub source_id: Option<String>,
    /// `from` alias for `source_id` — the cert harness S82 uses
    /// `{from, to, max_depth, rel_types}`.
    #[serde(default)]
    pub from: Option<String>,
    /// Optional target id — when present the query is interpreted as
    /// a find-path between (`source_id`, `to`); kg_query's existing
    /// surface ignores it but accepting it keeps the wire shape
    /// flexible for the cert harness.
    #[serde(default)]
    pub to: Option<String>,
    pub max_depth: Option<usize>,
    pub valid_at: Option<String>,
    pub allowed_agents: Option<Vec<String>>,
    pub limit: Option<usize>,
    /// NHI-P3-T7 (v0.7.0 NHI testing): when omitted or false, the
    /// "current view" filter excludes edges whose `valid_until` lies
    /// in the past (invalidated via `memory_kg_invalidate`). Pass
    /// `true` to traverse the full historical link graph.
    #[serde(default)]
    pub include_invalidated: bool,
    /// Optional relation-type filter — accepted for forward-compat
    /// with the find_paths shape; unused on the current trait
    /// surface (CTE walks `:related_to` only).
    #[serde(default)]
    pub rel_types: Option<Vec<String>>,
}

/// #3498/#910: admit only readable graph-path IDs. This HTTP request has no
/// namespace parameter: only the source anchor is explicit. Failed lookups
/// drop the path. Callers deduplicate IDs before fetching full memory rows.
#[cfg(feature = "sal-postgres")]
async fn kg_query_filter_visible(
    app: &AppState,
    caller: &str,
    target_ids: std::collections::HashSet<String>,
    source_id: &str,
    namespace: Option<&str>,
    as_agent: Option<&str>,
) -> std::collections::HashSet<String> {
    // v0.7.0 F-E3 fix (issue #1436): route through the canonical
    // `crate::visibility::is_visible_to_caller` helper instead of
    // reimplementing the predicate inline. The pre-fix copy was missing
    // the `target_agent_id` inbox carve-out (the same defect class #951
    // closed at the SAL layer — the kg post-filter pre-dated that fix
    // and silently dropped inbox rows the recipient was entitled to
    // see).
    use std::collections::HashSet;
    let mut visible: HashSet<String> = HashSet::with_capacity(target_ids.len());
    if target_ids.is_empty() {
        return visible;
    }
    let ctx = crate::store::CallerContext::for_agent(caller);
    let ids: Vec<String> = target_ids.into_iter().collect();
    // #10732 — single batched `WHERE id = ANY($1)` fetch instead of N+1
    // serial `app.store.get` calls; fall back to per-id `get` only if a batch
    // error (e.g. a single undecryptable row) occurs, preserving fail-closed
    // per-row isolation.
    match app.store.get_many(&ctx, &ids).await {
        Ok(fetched) => {
            for (id, mem) in fetched {
                if crate::visibility::is_readable_on_query_with_scope(
                    &mem,
                    Some(caller),
                    if id == source_id {
                        Some(mem.namespace.as_str())
                    } else {
                        namespace
                    },
                    as_agent,
                ) {
                    visible.insert(id);
                }
            }
        }
        Err(_) => {
            for id in ids {
                if let Ok(mem) = app.store.get(&ctx, &id).await
                    && crate::visibility::is_readable_on_query_with_scope(
                        &mem,
                        Some(caller),
                        if id == source_id {
                            Some(mem.namespace.as_str())
                        } else {
                            namespace
                        },
                        as_agent,
                    )
                {
                    visible.insert(id);
                }
            }
        }
    }
    visible
}

/// #3424 — the ONE wire projection for a `POST /api/v1/kg/query` result row.
///
/// `docs/API_REFERENCE.md` documents a NINE-field row. The sqlite branch
/// projected all nine from [`crate::models::KgQueryNode`]; the postgres branch
/// hand-built a FOUR-field object, so the same route answered with two
/// different shapes depending on the backend. Two hand-maintained projections
/// is the defect, not a symptom of it — both branches now call this function,
/// so a field can only be added or renamed in one place.
///
/// Field names come from the `field_names` SSOT wherever one exists, so a
/// rename cannot silently diverge from the rest of the wire surface.
fn kg_query_memories_json(nodes: &[crate::models::KgQueryNode]) -> Vec<serde_json::Value> {
    nodes
        .iter()
        .map(|n| {
            json!({
                "target_id": n.target_id,
                "relation": n.relation,
                (field_names::VALID_FROM): n.valid_from,
                (field_names::VALID_UNTIL): n.valid_until,
                (field_names::OBSERVED_BY): n.observed_by,
                "title": n.title,
                (field_names::TARGET_NAMESPACE): n.target_namespace,
                "depth": n.depth,
                "path": n.path,
            })
        })
        .collect()
}

/// #3424 — lift a SAL traversal row into the canonical
/// [`crate::models::KgQueryNode`] so the postgres branch feeds the SAME
/// projection the sqlite branch does. The five display fields are populated by
/// `PostgresStore::hydrate_kg_query_rows`.
///
/// Gated on `sal-postgres`, matching its ONLY caller: the postgres branch of
/// `kg_query` is `#[cfg(feature = "sal-postgres")]`, so a `sal`-only build has
/// no use for this and `-D dead-code` rejects it.
#[cfg(feature = "sal-postgres")]
fn kg_row_to_node(r: &crate::store::KgQueryRow) -> crate::models::KgQueryNode {
    crate::models::KgQueryNode {
        target_id: r.target_id.clone(),
        relation: r.relation.clone(),
        valid_from: r.valid_from.clone(),
        valid_until: r.valid_until.clone(),
        observed_by: r.observed_by.clone(),
        title: r.title.clone(),
        target_namespace: r.target_namespace.clone(),
        depth: r.depth,
        path: r.path.clone(),
    }
}

/// `POST /api/v1/kg/query` — REST mirror of the MCP `memory_kg_query`
/// tool. Returns outbound multi-hop traversal from `source_id` (1..=5
/// hops) filtered by the temporal/agent windows. 400 for invalid
/// IDs/timestamps; 422 when `max_depth` exceeds the supported ceiling
/// (clearer than 500 for what is a documented limitation, not an
/// internal error).
pub async fn kg_query(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<KgQueryBody>,
) -> impl IntoResponse {
    // #2133 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the #910 caller-keyed scope=private visibility filter below. Under
    // `enforce`, a shared-key `Claimed` caller forging `X-Agent-Id: <victim>`
    // cannot enumerate the victim's private KG target topology by walking from
    // a public source row. Inert for zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "kg_query",
    ) {
        return resp;
    }
    // #910 (security-medium, 2026-05-19) — resolve the caller via the
    // `X-Agent-Id` header so the scope=private visibility filter
    // below has a known principal to compare `metadata.agent_id`
    // against. Pre-#910 `kg_query` returned every reachable target
    // node regardless of the target memory's `metadata.scope` — a
    // caller could enumerate scope=private targets owned by other
    // agents by walking from a public source row. Anonymous callers
    // get a per-request `anonymous:req-…` id and see only
    // non-private targets.
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };

    // Astra cross-file review (2026-09-09): normalise ONCE at ingress exactly
    // as the MCP twin does (`str::trim`, empty ⇒ absent), so a padded value
    // validates AND filters/compares on the same string on both twins.
    let namespace = body
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let as_agent = body
        .as_agent
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    for (field, value) in [("namespace", namespace), ("as_agent", as_agent)] {
        if let Some(value) = value
            && let Err(e) = validate::validate_namespace(value)
        {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": crate::errors::msg::invalid(field, e)})),
            )
                .into_response();
        }
    }

    // #3499: match HTTP recall/search's header-bound scope selector.
    if as_agent.is_some_and(|scope| scope != caller) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "agent_id_query_header_mismatch: as_agent disagrees with authenticated caller"})),
        ).into_response();
    }

    // S82's wire shape sends `from` instead of `source_id`; resolve
    // the canonical id from either field with `source_id` taking
    // precedence when both are supplied.
    //
    // #869 audit (Category B — safe default): empty `String` flows
    // into `validate_id` below which returns a typed 400 with the
    // "invalid source_id" envelope.
    let source_id = body
        .source_id
        .clone()
        .or_else(|| body.from.clone())
        .unwrap_or_default();
    if let Err(e) = validate::validate_id(&source_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("source_id", e)})),
        )
            .into_response();
    }
    let max_depth = body.max_depth.unwrap_or(1);
    let valid_at = match body.valid_at.as_deref() {
        None => None,
        Some(raw) => {
            let t = raw.trim();
            if t.is_empty() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "valid_at must be an RFC3339 timestamp (got empty string)"})),
                )
                    .into_response();
            }
            if let Err(e) = validate::validate_rfc3339_timestamp("valid_at", t) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": format!("invalid valid_at: {e}")})),
                )
                    .into_response();
            }
            Some(t)
        }
    };
    let allowed_agents: Option<Vec<String>> = body.allowed_agents.as_ref().map(|v| {
        v.iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    });
    if let Some(agents) = allowed_agents.as_ref() {
        for a in agents {
            if let Err(e) = validate::validate_agent_id(a) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": format!("invalid allowed_agents entry: {e}")})),
                )
                    .into_response();
            }
        }
    }

    // v0.7.0 ARCH-2 FX-C2-batch5 (2026-05-27): postgres dispatches via
    // the new `MemoryStore::kg_query` trait method (the SAL is the
    // canonical kg_query surface). The legacy `kg_query_via_store`
    // helper stays in place for out-of-tree back-compat but new routes
    // ride the trait. Backend (AGE vs CTE) is still resolved at
    // adapter connect time inside `kg_query_with_history`.
    // Temporal/agent filters are applied client-side post-traversal
    // because the AGE Cypher path returns the unfiltered topology —
    // match the SQLite recursive-CTE wire shape.
    #[cfg(feature = "sal-postgres")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return match app
            .store
            .kg_query(&source_id, max_depth, body.include_invalidated)
            .await
        {
            Ok(nodes) => {
                // #910 — fetch each target's metadata, filter by the
                // scope=private visibility rule (see
                // `kg_query_filter_visible`). Pre-#910 every reachable
                // target was returned verbatim regardless of the
                // target's owner / scope.
                let target_ids: std::collections::HashSet<String> = nodes
                    .iter()
                    .flat_map(|n| n.path.split("->").map(str::to_string))
                    .collect();
                let visible = kg_query_filter_visible(
                    &app, &caller, target_ids, &source_id, namespace, as_agent,
                )
                .await;
                // #3499: exact target-namespace filter on the result rows.
                let nodes: Vec<_> = nodes
                    .into_iter()
                    .filter(|n| namespace.is_none_or(|ns| n.target_namespace == ns))
                    .collect();
                let nodes: Vec<_> = nodes
                    .into_iter()
                    .filter(|n| n.path.split("->").all(|id| visible.contains(id)))
                    .collect();

                // S82's wire shape — when `to` is supplied, project a
                // single-path `paths` array of node-id chains so the
                // find-paths style consumer can read the result back
                // without a separate `find_paths` route.
                // #3424 — project through the SHARED wire projection instead
                // of a second hand-built object that omitted five of the nine
                // documented fields.
                let projected: Vec<crate::models::KgQueryNode> =
                    nodes.iter().map(kg_row_to_node).collect();
                let memories_json = kg_query_memories_json(&projected);
                let mut paths_json: Vec<serde_json::Value> = Vec::new();
                if let Some(target) = body.to.as_deref() {
                    // Find the first traversal path that ends at `target`
                    // and project the chain as a list of node ids.
                    for n in &nodes {
                        if n.target_id == target {
                            let chain: Vec<String> =
                                n.path.split("->").map(str::to_string).collect();
                            paths_json.push(serde_json::Value::Array(
                                chain.into_iter().map(serde_json::Value::String).collect(),
                            ));
                            break;
                        }
                    }
                } else {
                    for n in &nodes {
                        paths_json.push(serde_json::Value::String(n.path.clone()));
                    }
                }
                Json(json!({
                    "source_id": source_id,
                    "max_depth": max_depth,
                    "memories": memories_json,
                    "paths": paths_json,
                    "count": nodes.len(),
                }))
                .into_response()
            }
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("max_depth") || msg.contains("depth") {
                    (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        Json(json!({"error": msg})),
                    )
                        .into_response()
                } else {
                    store_err_to_response(e)
                }
            }
        };
    }

    // #910 — apply scope=private visibility filter on the SQLite path
    // too. The kg_query DB function returns the full reachable
    // topology with target metadata absent from the row shape; we
    // post-fetch each target's `metadata.scope` / `metadata.agent_id`
    // inside the same lock window so the filter sees an atomic view
    // of the traversal.
    let lock = app.db.lock().await;
    let kg_res = db::kg_query(
        &lock.0,
        &source_id,
        max_depth,
        valid_at,
        allowed_agents.as_deref(),
        body.limit,
        body.include_invalidated,
    );
    let nodes_opt = match &kg_res {
        Ok(nodes) => {
            // v0.7.0 F-E3 fix (#1436): route through the canonical
            // `is_visible_to_caller` helper. Pre-fix the predicate was
            // inlined here missing the inbox carve-out
            // (`target_agent_id` short-circuit) — the same defect class
            // #951 closed at the SAL layer.
            let mut visible: std::collections::HashSet<String> =
                std::collections::HashSet::with_capacity(nodes.len());
            for id in nodes.iter().flat_map(|n| n.path.split("->")) {
                if let Ok(Some(mem)) = db::get(&lock.0, id) {
                    if crate::visibility::is_readable_on_query_with_scope(
                        &mem,
                        Some(&caller),
                        if id == source_id {
                            Some(mem.namespace.as_str())
                        } else {
                            namespace
                        },
                        as_agent,
                    ) {
                        visible.insert(id.to_string());
                    }
                }
            }
            Some(visible)
        }
        Err(_) => None,
    };
    drop(lock);
    match kg_res {
        Ok(nodes) => {
            let visible = nodes_opt.unwrap_or_default();
            let nodes: Vec<_> = nodes
                .into_iter()
                .filter(|n| n.path.split("->").all(|id| visible.contains(id)))
                // #3499: exact target-namespace filter on the result rows.
                .filter(|n| namespace.is_none_or(|ns| n.target_namespace == ns))
                .collect();
            // #3424 — the SAME shared projection the postgres branch uses.
            let memories_json = kg_query_memories_json(&nodes);
            let paths_json: Vec<&str> = nodes.iter().map(|n| n.path.as_str()).collect();
            Json(json!({
                "source_id": source_id,
                "max_depth": max_depth,
                "memories": memories_json,
                "paths": paths_json,
                "count": nodes.len(),
            }))
            .into_response()
        }
        Err(e) => {
            // The `kg_query` DB layer raises explicit errors for
            // depth=0 and for max_depth past the supported ceiling;
            // those are caller-fixable, not server faults.
            let msg = e.to_string();
            if msg.contains("max_depth") {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({"error": msg})),
                )
                    .into_response();
            }
            crate::handlers::errors::handler_error_500(&e)
        }
    }
}
