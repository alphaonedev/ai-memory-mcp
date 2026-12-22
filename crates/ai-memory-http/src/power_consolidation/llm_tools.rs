// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! LLM-tool HTTP handlers (`auto_tag_handler`, `expand_query_handler`)
//! and their single-memory caller-scoped fetch helper.

#![allow(clippy::too_many_lines)]

use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;

use crate::db;
use crate::handlers::AppState;
use crate::handlers::identity_binding::IdentityHeaders;
#[cfg(feature = "sal")]
use crate::handlers::{StorageBackend, store_err_to_response};
use crate::models::{Memory, field_names};
use crate::validate;

/// L5 — cap on auto-tag output rows.
use crate::models::runtime_types::AUTO_TAG_MAX_TAGS;

/// Request body for `POST /api/v1/auto_tag`.
///
/// Two shapes are accepted to keep the surface compatible with both
/// the S51 contract (`{memory_id, namespace}`) and ad-hoc callers that
/// want to tag a free-text title + content blob without storing it
/// first (`{title, content}`). At least one of `(memory_id, title)`
/// must be present.
#[derive(serde::Deserialize, Default)]
pub struct AutoTagBody {
    /// S51 shape — id of an already-stored memory whose `(title,
    /// content)` will be fetched and tagged.
    #[serde(default)]
    pub memory_id: Option<String>,
    /// Optional namespace (S51 sends this for forward-compat; the
    /// underlying LLM call is namespace-agnostic).
    #[serde(default)]
    pub namespace: Option<String>,
    /// Ad-hoc shape — tag this title + content directly without a
    /// preceding store. Used when an operator wants to dry-run the
    /// tag prompt against an arbitrary string.
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
}

/// `POST /api/v1/auto_tag` — generate semantic tags for a memory via
/// the configured LLM (Ollama by default).
///
/// Wire shape:
/// - request: `{memory_id, namespace}` or `{title, content}`
/// - response 200: `{tags: [..], memory_id: <id or null>}`
/// - response 503: `{error: "LLM not configured"}` when no LLM is wired
/// - response 400: validation / missing-body errors
///
/// The blocking Ollama call is wrapped in `tokio::task::spawn_blocking`
/// mirroring [`maybe_auto_tag`] so the runtime stays responsive when
/// the model is slow.
pub async fn auto_tag_handler(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<AutoTagBody>,
) -> impl IntoResponse {
    if app.llm.is_none() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "LLM not configured"})),
        )
            .into_response();
    }

    // v1.0.0 #3381 (#2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the caller is resolved from `X-Agent-Id` for the `scope=private` source
    // read below. Pre-fix `AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY=enforce`
    // with per-agent keys enrolled 403'd `POST /api/v1/consolidate` but left
    // `POST /api/v1/auto_tag` open, so a shared-transport-key caller forging
    // `X-Agent-Id: <victim>` still read the victim's private content back
    // through the model. Inert for zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "auto_tag",
    ) {
        return resp;
    }

    // QC P1 fix (2026-05-20): use header-resolved caller principal
    // for the source-memory fetch so the SAL #910 visibility filter
    // applies. Helper takes `&str` so non-sal builds compile.
    let auto_tag_caller_principal =
        match crate::handlers::parity::resolve_caller_agent_id(None, &headers, None) {
            Ok(caller) => caller,
            Err(error) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": crate::errors::msg::invalid("agent_id", error)})),
                )
                    .into_response();
            }
        };

    // Resolve (title, content). S51 sends `memory_id`; we fetch the
    // memory from the active backend. Ad-hoc callers may instead
    // supply title+content inline.
    let (title, content, resolved_id): (String, String, Option<String>) =
        if let Some(id) = body.memory_id.as_deref() {
            if let Err(e) = validate::validate_id(id) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": e.to_string()})),
                )
                    .into_response();
            }
            match fetch_memory_for_handler(&app, id, &auto_tag_caller_principal).await {
                Ok(mem) => (mem.title, mem.content, Some(id.to_string())),
                Err(resp) => return resp,
            }
        } else {
            match (body.title.clone(), body.content.clone()) {
                (Some(t), Some(c)) => (t, c, None),
                _ => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({
                            "error": "auto_tag requires memory_id (preferred) or title+content"
                        })),
                    )
                        .into_response();
                }
            }
        };

    let llm_arc = app.llm.current();
    let auto_tag_model = app.auto_tag_model.as_ref().clone();
    let title_owned = title;
    let content_owned = content;
    let llm_timeout = app.llm_call_timeout;
    // H8 (v0.7.0 round-2) — bound the Ollama call by the configured
    // per-LLM-call timeout (default 30s). On timeout return an empty
    // tag list with a 200 — preserves the L6/S51 contract that 200 is
    // never withheld when the operator asked for tags but Ollama was
    // slow (matches the "LLM-absent fallback" branch the keyword/
    // semantic tiers already exercise).
    // PERF-9 (v0.7.0 FX-C1) — direct async auto_tag.
    let join = tokio::time::timeout(llm_timeout, async move {
        let Some(llm) = llm_arc.as_ref() else {
            return Ok::<Vec<String>, anyhow::Error>(Vec::new());
        };
        llm.auto_tag_async(&title_owned, &content_owned, auto_tag_model.as_deref())
            .await
    })
    .await;

    let tags = match join {
        Ok(Ok(tags)) => tags.into_iter().take(AUTO_TAG_MAX_TAGS).collect::<Vec<_>>(),
        Ok(Err(e)) => {
            tracing::warn!("L6: auto_tag LLM call failed: {e}");
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": format!("LLM auto_tag failed: {e}")})),
            )
                .into_response();
        }
        Err(_) => {
            tracing::warn!(
                "H8: LLM call (auto_tag) exceeded {}s timeout — returning empty tag list",
                llm_timeout.as_secs()
            );
            Vec::new()
        }
    };

    (
        StatusCode::OK,
        Json(json!({
            "tags": tags,
            "memory_id": resolved_id,
        })),
    )
        .into_response()
}

/// Request body for `POST /api/v1/expand_query`.
#[derive(serde::Deserialize, Default)]
pub struct ExpandQueryBody {
    pub query: String,
    #[serde(default)]
    pub namespace: Option<String>,
}

/// `POST /api/v1/expand_query` — generate semantic reformulations of a
/// free-text query via the configured LLM.
///
/// Wire shape:
/// - request: `{query, namespace?}`
/// - response 200: `{original: <q>, expanded_terms: [..]}` — same envelope
///   key as the MCP `memory_expand_query` tool and the `ai-memory expand`
///   CLI surface (three-surface envelope parity; #1445)
/// - response 503: `{error: "LLM not configured"}` when no LLM is wired
/// - response 502: `{error: "LLM expand_query failed: ..."}` on upstream error
/// - response 400: empty / missing query
pub async fn expand_query_handler(
    State(app): State<AppState>,
    Json(body): Json<ExpandQueryBody>,
) -> impl IntoResponse {
    if app.llm.is_none() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "LLM not configured"})),
        )
            .into_response();
    }
    let query = body.query.trim().to_string();
    if query.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::QUERY_REQUIRED})),
        )
            .into_response();
    }

    let llm_arc = app.llm.current();
    let query_owned = query.clone();
    let llm_timeout = app.llm_call_timeout;
    // H8 (v0.7.0 round-2) — bound the Ollama call by the configured
    // per-LLM-call timeout (default 30s). On timeout return an empty
    // expansion list — matches the LLM-absent fallback shape.
    // PERF-9 (v0.7.0 FX-C1) — direct async expand_query.
    let join = tokio::time::timeout(llm_timeout, async move {
        let Some(llm) = llm_arc.as_ref() else {
            return Ok::<Vec<String>, anyhow::Error>(Vec::new());
        };
        llm.expand_query_async(&query_owned).await
    })
    .await;

    let expanded_terms = match join {
        Ok(Ok(terms)) => terms,
        Ok(Err(e)) => {
            // #3648 — the chain is bounded at the client boundary (no response
            // body, no downstream source), so its `{:#}` render carries the
            // provider identity + classification to both audiences without
            // carrying anything foreign; pinned by
            // `tests/provider_echo_sinks_3648.rs`.
            tracing::warn!(
                target: crate::mcp::error_text::TRACE_TARGET,
                error = %format_args!("{e:#}"),
                "L6: expand_query LLM call failed"
            );
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": format!("LLM expand_query failed: {e:#}")})),
            )
                .into_response();
        }
        Err(_) => {
            tracing::warn!(
                "H8: LLM call (expand_query) exceeded {}s timeout — returning empty expansion list",
                llm_timeout.as_secs()
            );
            Vec::new()
        }
    };

    (
        StatusCode::OK,
        Json(json!({
            "original": query,
            (field_names::EXPANDED_TERMS): expanded_terms,
        })),
    )
        .into_response()
}

/// v0.7.0 L6/L7 — fetch a single memory by id off the active storage
/// backend. Returns a structured 4xx/5xx response on miss / lookup
/// failure so the calling handler can `return Err(resp)`.
async fn fetch_memory_for_handler(
    app: &AppState,
    id: &str,
    caller_principal: &str,
) -> Result<Memory, Response> {
    // HTTP only returns tags; it never writes them. Both backend reads must
    // satisfy #3348 before content reaches the model. MCP additionally checks
    // ownership and routes its write through the governed update funnel.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let caller = crate::store::CallerContext::for_agent(caller_principal.to_string());
        return match app.store.get(&caller, id).await {
            Ok(mem)
                if crate::visibility::is_readable_on_query(&mem, Some(caller_principal), None) =>
            {
                Ok(mem)
            }
            Ok(_) | Err(crate::store::StoreError::NotFound { .. }) => Err((
                StatusCode::NOT_FOUND,
                Json(json!({"error": crate::errors::msg::memory_not_found(id)})),
            )
                .into_response()),
            Err(e) => Err(store_err_to_response(e)),
        };
    }

    // ARCH-2 keeper: same constraint as `gate_consolidate_sources`
    // — `app.store` and `app.db` are pinned to disjoint files in the
    // test harness, so routing this sqlite read through `app.store.get`
    // breaks tests. ARCH-2-followup must converge the harness before
    // the sqlite path can route through SAL.
    let lock = app.db.lock().await;
    let fetched = db::get(&lock.0, id);
    drop(lock);
    match fetched {
        Ok(Some(mem))
            if crate::visibility::is_readable_on_query(&mem, Some(caller_principal), None) =>
        {
            Ok(mem)
        }
        Ok(_) => Err((
            StatusCode::NOT_FOUND,
            Json(json!({"error": crate::errors::msg::memory_not_found(id)})),
        )
            .into_response()),
        Err(e) => {
            tracing::error!("memory lookup failed: {e}");
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
            )
                .into_response())
        }
    }
}
