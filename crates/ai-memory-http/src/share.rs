// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 #1095 — HTTP route for `memory_share`.
//!
//! Mirrors the MCP shape (`source_memory_id` + `target_agent_id`)
//! and wraps the existing
//! [`crate::mcp::tools::share::handle_share`] substrate primitive so
//! the three surfaces (MCP / HTTP / CLI) share one implementation.
//!
//! The MCP and CLI surfaces also exist post-#1095; the audit lens
//! (SR-4) flagged the three-surface parity gap. CLI lands separately;
//! this module pins the HTTP half.

use crate::handlers::identity_binding::IdentityHeaders;

use crate::models::field_names;
use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use serde::Deserialize;
use serde_json::{Value, json};

use super::AppState;

/// HTTP wire shape for `POST /api/v1/share`.
#[derive(Debug, Deserialize)]
pub struct ShareBody {
    pub source_memory_id: String,
    pub target_agent_id: String,
    /// #2122 — optional covenant clause-1 rationale override; the shared
    /// copy inherits the source's `metadata.why_trace` when omitted.
    #[serde(default)]
    pub why_trace: Option<String>,
}

/// `POST /api/v1/share` — copy a memory into the target agent's
/// shared namespace `_shared/<from>→<to>/`. Wraps the existing
/// substrate primitive so the MCP/HTTP/CLI surfaces share one
/// implementation.
///
/// Returns the same JSON envelope as the MCP tool:
/// ```json
/// {
///   "shared_memory_id": "<new uuid>",
///   "source_memory_id": "<input>",
///   "target_namespace": "_shared/<from>→<to>/",
///   "target_agent_id": "<input>",
///   "from_agent_id": "<derived>"
/// }
/// ```
pub async fn share_memory(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<ShareBody>,
) -> impl IntoResponse {
    // v1.0.0 #3379 — per-agent-key identity gate BEFORE the caller is resolved
    // from `X-Agent-Id` for the caller-owns-source check below. Without it a
    // shared-transport-key caller could forge `X-Agent-Id: <victim>` and share
    // the victim's `scope=private` rows out to itself. Mirrors the #2044 gate
    // on `get_memory` / `load_family`; inert for zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "share_memory",
    ) {
        return resp;
    }
    // #10830 (`S3-P1-1`) — HTTP `POST /api/v1/share` presents no caller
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
    // #3379 — resolve the caller the same way every other gated HTTP read does
    // (`handlers::memories::get_memory`): header id, else a per-request
    // `anonymous:req-…` principal which owns nothing. The substrate primitive
    // then refuses any source this caller cannot read, with the identical
    // not-found body an absent id produces.
    let share_caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };

    let mut params: Value = json!({
        (field_names::SOURCE_MEMORY_ID): body.source_memory_id,
        (field_names::TARGET_AGENT_ID): body.target_agent_id,
    });
    // #2122 — thread the caller's covenant clause-1 rationale override
    // (parity with the MCP `why_trace` param + CLI `--why-trace` flag).
    if let Some(ref wt) = body.why_trace {
        params[crate::storage::META_KEY_WHY_TRACE] = json!(wt);
    }

    // `#10830` (`ARCH-03`) — PostgreSQL SAL dispatch for `POST /api/v1/share`.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, super::StorageBackend::Postgres) {
        return share_memory_via_store(&app, &body, &share_caller).await;
    }

    // Route through the existing substrate primitive. Lock the DB,
    // dispatch, release. The MCP path uses the same handler so wire
    // shape parity is guaranteed.
    let lock = app.db.lock().await;
    let result = crate::mcp::share::handle_share(&lock.0, &params, Some(&share_caller));
    drop(lock);

    match result {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => {
            // #3426: mask unreadable sources exactly like absent rows;
            // readable foreign rows receive the canonical ownership refusal.
            if e == format!("source memory {} not found", body.source_memory_id) {
                return (StatusCode::NOT_FOUND, Json(json!({"error": "not found"})))
                    .into_response();
            }
            if e == crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY {
                return (StatusCode::FORBIDDEN, Json(json!({"error": e}))).into_response();
            }
            tracing::warn!("share_memory failed: {e}");
            (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": e.to_string()})),
            )
                .into_response()
        }
    }
}

/// PostgreSQL SAL path for `POST /api/v1/share` (`#10830` `ARCH-03`).
/// Enforces the same visibility, lifecycle, ownership, re-ownership, and
/// audit invariants as `mcp::share::handle_share`.
#[cfg(feature = "sal")]
async fn share_memory_via_store(
    app: &AppState,
    body: &ShareBody,
    caller: &str,
) -> axum::response::Response {
    if let Err(e) = crate::validate::validate_id(&body.source_memory_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    if let Err(e) = crate::validate::validate_agent_id(&body.target_agent_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }

    let resolved = match app.store.get_any(&body.source_memory_id).await {
        Ok(m) => m,
        Err(e) => return super::store_err_to_response(e),
    };
    let existed = resolved.is_some();
    let Some(source) = resolved.filter(|source| {
        !matches!(
            source.lifecycle_state,
            crate::models::LifecycleState::Quarantined
                | crate::models::LifecycleState::Contaminated
                | crate::models::LifecycleState::Tombstoned
        ) && crate::visibility::is_readable_on_query(source, Some(caller), None)
    }) else {
        if existed {
            crate::governance::audit::record_decision(
                caller,
                "refuse",
                crate::mcp::registry::tool_names::MEMORY_SHARE,
                "",
                crate::governance::audit::ForensicPayload::new()
                    .ident(field_names::SOURCE_MEMORY_ID, &body.source_memory_id)
                    .ident(field_names::TARGET_AGENT_ID, &body.target_agent_id)
                    .label("reason", "source memory is not readable on this query"),
            );
        }
        return (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response();
    };

    if !crate::identity::owner_stamp::caller_owns_for_mutation(
        &source,
        caller,
        true,
        crate::identity::owner_stamp::MutationSite::postgres(
            crate::identity::owner_stamp::funnel::SHARE,
        ),
    ) {
        crate::governance::audit::record_decision(
            caller,
            "refuse",
            crate::mcp::registry::tool_names::MEMORY_SHARE,
            "",
            crate::governance::audit::ForensicPayload::new()
                .ident(field_names::SOURCE_MEMORY_ID, &body.source_memory_id)
                .ident(field_names::TARGET_AGENT_ID, &body.target_agent_id)
                .label("reason", crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY),
        );
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY})),
        )
            .into_response();
    }

    let from_agent_id = source
        .metadata
        .get("agent_id")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let target_namespace = format!("_shared/{from_agent_id}\u{2192}{}/", body.target_agent_id);
    let now = chrono::Utc::now().to_rfc3339();

    let mut metadata = source.metadata.clone();
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert("shared_from_memory_id".into(), json!(source.id.clone()));
        obj.insert("shared_to_agent_id".into(), json!(&body.target_agent_id));
        obj.insert("shared_at".into(), json!(now.clone()));
        if let Some(ref wt) = body.why_trace
            && !wt.trim().is_empty()
        {
            obj.insert(crate::storage::META_KEY_WHY_TRACE.into(), json!(wt));
        }
    }

    crate::identity::attest::reset_for_reowned_row(
        &mut metadata,
        Some(&body.target_agent_id),
        &crate::identity::attest::ReownProvenance {
            kind: crate::identity::attest::ReownKind::Share,
            source_id: &source.id,
            source_owner: Some(&from_agent_id),
        },
    );
    if !crate::identity::session_signer::covers(&body.target_agent_id)
        && let Err(e) = crate::identity::attest::gate_unsigned_surface_attestation(&mut metadata)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    crate::role_grounding::stamp_content_principal_for_receiver(
        &mut metadata,
        &crate::role_grounding::ContentPrincipal::from_agent_id_or_unknown(&from_agent_id),
        &body.target_agent_id,
    );

    let shared_id = uuid::Uuid::new_v4().to_string();
    let shared = crate::models::Memory {
        cid: None,
        valid_from: source.valid_from.clone(),
        valid_until: source.valid_until.clone(),
        id: shared_id.clone(),
        tier: source.tier,
        namespace: target_namespace.clone(),
        title: source.title.clone(),
        content: source.content.clone(),
        tags: source.tags.clone(),
        priority: source.priority,
        confidence: source.confidence,
        source: "shared".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata,
        reflection_depth: source.reflection_depth,
        memory_kind: source.memory_kind,
        entity_id: source.entity_id.clone(),
        persona_version: source.persona_version,
        citations: source.citations.clone(),
        source_uri: source.source_uri.clone(),
        source_span: source.source_span,
        confidence_source: source.confidence_source,
        confidence_signals: source.confidence_signals.clone(),
        confidence_decayed_at: source.confidence_decayed_at.clone(),
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };

    const FIELD_SHARED_MEMORY_ID: &str = "shared_memory_id";
    crate::governance::audit::record_decision(
        caller,
        "allow",
        crate::mcp::registry::tool_names::MEMORY_SHARE,
        "",
        crate::governance::audit::ForensicPayload::new()
            .ident(field_names::SOURCE_MEMORY_ID, &body.source_memory_id)
            .ident(field_names::TARGET_AGENT_ID, &body.target_agent_id)
            .ident(field_names::FROM_AGENT_ID, &from_agent_id)
            .ident(FIELD_SHARED_MEMORY_ID, &shared_id),
    );

    let mut ctx = crate::store::CallerContext::for_agent(body.target_agent_id.clone());
    ctx.keep_server_principal = true;
    match app.store.store(&ctx, &shared).await {
        Ok(stored_id) => (
            StatusCode::OK,
            Json(json!({
                (FIELD_SHARED_MEMORY_ID): stored_id,
                (field_names::SOURCE_MEMORY_ID): body.source_memory_id,
                "target_namespace": target_namespace,
                (field_names::TARGET_AGENT_ID): body.target_agent_id,
                (field_names::FROM_AGENT_ID): from_agent_id,
            })),
        )
            .into_response(),
        Err(e) => super::store_err_to_response(e),
    }
}
