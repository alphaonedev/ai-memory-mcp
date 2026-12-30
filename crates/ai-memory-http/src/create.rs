// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! HTTP `POST /api/v1/memories` create-path: six-stage orchestrator,
//! postgres branch, pinned identity/conflict/attestation/atomise hooks,
//! and inline stage-helper tests.
//!
//! Extracted from [`super::http`] under issue #650. Cohesive helpers live
//! in private Rust 2024 submodules under `src/handlers/create/`:
//! - `pre_event` — pre-event & pre-governance hook gates
//! - `projection` — `CreateFieldError`, caller resolution, memory projection
//! - `embed` — pre-lock embedding and federation vector-shipping helpers
//! - `attest` — signed-write attestation verification & admission helpers
//! - `sqlite_stages` — SQLite ANN, governance, quota, proactive conflict & fanout helpers
//! - `postgres_stages` — PostgreSQL TTL, governance, quota & post-commit/response helpers
//! (`resolve_create_conflict_title` and the PostgreSQL `on_conflict` probe live here.)
//!
//! Wire compatibility preserved via `pub use create::*` in [`super`] and
//! `pub(crate) use` re-exports below.

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use chrono::Utc;
use serde_json::json;

use crate::db;
use crate::handlers::identity_binding::IdentityHeaders;
use crate::models::{CreateMemory, Memory, field_names};
use crate::validate;

#[cfg(feature = "sal")]
use super::StorageBackend;
#[cfg(feature = "sal")]
use super::store_err_to_response;
use super::try_enqueue_auto_tag;
use super::{AppState, JsonOrBadRequest};

mod attest;
mod embed;
#[cfg(feature = "sal")]
mod postgres_stages;
mod pre_event;
mod projection;
pub(crate) mod sqlite_stages;

pub(crate) use pre_event::{
    http_pre_event_gate, http_pre_governance_decision_gate, resolve_memory_namespaces_for_ids,
    resolve_pre_event_namespaces,
};
pub(crate) use projection::{
    CreateFieldError, METADATA_AGENT_ID_MISMATCH, build_create_memory, resolve_create_caller,
};
use projection::{has_presented_signature, parse_on_conflict_mode};

// #866 — `create_memory` stage orchestrator.
// Sequences the six stage helpers (1 agent_id → 2 on_conflict →
// 3 embed-before-lock → 4 governance → 5 insert → 6 fanout) and returns
// the assembled HTTP response.

/// #866 stage 1 — resolve `agent_id` from headers and validate/merge
/// caller-supplied `body.agent_id`, `body.metadata.agent_id`, and
/// `body.scope` via [`resolve_create_metadata`].
fn resolve_create_agent_id(
    headers: &HeaderMap,
    body: &CreateMemory,
) -> Result<(String, serde_json::Value), axum::response::Response> {
    let agent_id = resolve_create_caller(headers).map_err(CreateFieldError::into_response)?;
    let metadata =
        resolve_create_metadata(&agent_id, body).map_err(CreateFieldError::into_response)?;
    Ok((agent_id, metadata))
}

/// #2550 — THE canonical per-row metadata resolution for every create-family
/// write funnel (single-create sqlite + postgres, `bulk_create` sqlite +
/// postgres).
///
/// Performs, in order:
/// 1. #907 — refuse a caller-supplied `agent_id` / `metadata.agent_id` that
///    disagrees with the authenticated principal (403).
/// 2. Stamp the resolved principal into `metadata.agent_id` (after stripping
///    any caller-supplied `content_principal`, #8443).
/// 3. #151 — validate the top-level `scope` shortcut and merge it into
///    `metadata.scope`.
pub(crate) fn resolve_create_metadata(
    agent_id: &str,
    body: &CreateMemory,
) -> Result<serde_json::Value, CreateFieldError> {
    if let Some(claimed) = body.agent_id.as_deref()
        && claimed != agent_id
    {
        return Err(CreateFieldError {
            status: StatusCode::FORBIDDEN,
            code: crate::errors::error_codes::AGENT_ID_MISMATCH,
            field: "agent_id",
            message: crate::errors::msg::AGENT_ID_BODY_MISMATCH.to_string(),
        });
    }
    if let Some(claimed) = body
        .metadata
        .get("agent_id")
        .and_then(serde_json::Value::as_str)
        && claimed != agent_id
    {
        return Err(CreateFieldError {
            status: StatusCode::FORBIDDEN,
            code: crate::errors::error_codes::AGENT_ID_MISMATCH,
            field: "metadata.agent_id",
            message: METADATA_AGENT_ID_MISMATCH.to_string(),
        });
    }
    let mut metadata = body.metadata.clone();
    // #8443: `content_principal` is server-stamped; drop a caller-supplied one.
    crate::role_grounding::strip_content_principal(&mut metadata);
    if let Some(obj) = metadata.as_object_mut() {
        // #10830 SEC-P0-2: attestation keys are strictly server-stamped; scrub
        // caller-supplied values unconditionally regardless of attestation posture.
        obj.remove(field_names::ATTEST_LEVEL);
        obj.remove(field_names::WRITE_SIGNATURE);
        obj.remove(crate::identity::META_KEY_MODEL_FAMILY_ATTEST);
        obj.insert(
            "agent_id".to_string(),
            serde_json::Value::String(agent_id.to_string()),
        );
    }
    if let Some(ref s) = body.scope {
        validate::validate_scope(s).map_err(|e| CreateFieldError {
            status: StatusCode::BAD_REQUEST,
            code: crate::errors::error_codes::VALIDATION_FAILED,
            field: "scope",
            message: e.to_string(),
        })?;
        if let Some(obj) = metadata.as_object_mut() {
            obj.insert("scope".to_string(), serde_json::Value::String(s.clone()));
        }
    }
    // #10817 — validate top-level `review_due_at` or inline `metadata.review_due_at`
    // via WriteClock and canonicalize into `metadata.review_due_at`.
    if let Some(ref raw_due) = body.review_due_at {
        let canon = crate::models::review_due::validate_review_due_at(raw_due).map_err(|e| {
            CreateFieldError {
                status: StatusCode::BAD_REQUEST,
                code: crate::errors::error_codes::VALIDATION_FAILED,
                field: crate::models::review_due::META_REVIEW_DUE_AT,
                message: e.to_string(),
            }
        })?;
        if let Some(obj) = metadata.as_object_mut() {
            obj.insert(
                crate::models::review_due::META_REVIEW_DUE_AT.to_string(),
                serde_json::Value::String(canon),
            );
        }
    } else {
        match crate::models::review_due::read_review_due_at_strict(&metadata) {
            Ok(Some(inline_due)) => {
                let canon =
                    crate::models::review_due::validate_review_due_at(inline_due).map_err(|e| {
                        CreateFieldError {
                            status: StatusCode::BAD_REQUEST,
                            code: crate::errors::error_codes::VALIDATION_FAILED,
                            field: crate::models::review_due::META_REVIEW_DUE_AT,
                            message: e.to_string(),
                        }
                    })?;
                if let Some(obj) = metadata.as_object_mut() {
                    obj.insert(
                        crate::models::review_due::META_REVIEW_DUE_AT.to_string(),
                        serde_json::Value::String(canon),
                    );
                }
            }
            Ok(None) => {}
            Err(e) => {
                return Err(CreateFieldError {
                    status: StatusCode::BAD_REQUEST,
                    code: crate::errors::error_codes::VALIDATION_FAILED,
                    field: crate::models::review_due::META_REVIEW_DUE_AT,
                    message: e.to_string(),
                });
            }
        }
    }
    Ok(metadata)
}

/// #866 stage 2 — resolve the `on_conflict` policy (`error` / `version` /
/// `merge`) against the live SQLite connection via the viewer-scoped
/// `db::find_by_title_namespace` admission probe.
fn resolve_create_conflict_title(
    conn: &rusqlite::Connection,
    body: &CreateMemory,
    on_conflict_mode: crate::mcp::tools::OnConflictMode,
    viewer: Option<&str>,
) -> Result<String, axum::response::Response> {
    use crate::mcp::tools::OnConflictMode;
    match on_conflict_mode {
        OnConflictMode::Error => {
            match db::find_by_title_namespace(conn, &body.title, &body.namespace, viewer) {
                Ok(Some(existing_id)) => Err(conflict_409_response(
                    &body.title,
                    &body.namespace,
                    &existing_id,
                )),
                Ok(None) => Ok(body.title.clone()),
                Err(e) => {
                    tracing::error!("on_conflict lookup failed: {e}");
                    Err((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"error": "conflict check failed"})),
                    )
                        .into_response())
                }
            }
        }
        OnConflictMode::Version => db::next_versioned_title(conn, &body.title, &body.namespace)
            .map_err(|e| {
                tracing::error!("on_conflict=version failed: {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "could not pick a versioned title"})),
                )
                    .into_response()
            }),
        OnConflictMode::Merge => Ok(body.title.clone()),
    }
}

/// #2771 — the ONE builder for the `409 CONFLICT` a `(title, namespace)`
/// create collision returns, whether probe-detected or write-detected.
fn conflict_409_response(
    title: &str,
    namespace: &str,
    existing_id: &str,
) -> axum::response::Response {
    (
        StatusCode::CONFLICT,
        Json(json!({
            "code": crate::errors::error_codes::CONFLICT,
            "error": format!(
                "memory with title '{title}' already exists in namespace '{namespace}'"
            ),
            (field_names::EXISTING_ID): existing_id,
        })),
    )
        .into_response()
}

/// #866 stage 5 — quota check + `db::insert` (+ refund on failure, embedding
/// write on success, typed `ConflictError` / `GovernanceRefusal` mapping).
fn insert_create_with_quota(
    lock: &sqlite_stages::SqliteDbTuple,
    mem: &Memory,
    embedding: &Option<Vec<f32>>,
    space: Option<&str>,
    fail_on_conflict: bool,
    viewer: Option<&str>,
) -> Result<String, axum::response::Response> {
    let (quota_agent_id, quota_op) = sqlite_stages::charge_sqlite_quota(&lock.0, mem)?;
    let insert_result = if fail_on_conflict {
        db::insert_no_overwrite_as(&lock.0, mem, viewer)
    } else {
        db::insert_as(&lock.0, mem, viewer)
    };
    match insert_result {
        Ok(actual_id) => {
            sqlite_stages::store_embedding_best_effort(
                &lock.0,
                &actual_id,
                embedding.as_deref(),
                space,
            );
            Ok(actual_id)
        }
        Err(e) => {
            sqlite_stages::refund_sqlite_quota(&lock.0, &quota_agent_id, &mem.namespace, quota_op);
            // #2771 — surface race-detected collision identically to probe-detected 409.
            if let Some(conflict) = e.downcast_ref::<crate::storage::ConflictError>() {
                return Err(conflict_409_response(
                    &conflict.title,
                    &conflict.namespace,
                    &conflict.existing_id,
                ));
            }
            // v0.7.0 L1-6 Deliverable E — substrate governance refusal downcast.
            if let Some(refusal) = e.downcast_ref::<crate::storage::GovernanceRefusal>() {
                tracing::info!(
                    "create_memory refused by substrate governance: {}",
                    refusal.reason
                );
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "code": crate::errors::error_codes::GOVERNANCE_REFUSED,
                        "error": refusal.reason,
                    })),
                )
                    .into_response());
            }
            Err(crate::handlers::errors::anyhow_error_response(&e))
        }
    }
}

/// #2771 — map a postgres create store-result error to a response, upgrading
/// [`crate::store::StoreError::Conflict`] to the shared 409 envelope.
#[cfg(feature = "sal")]
fn create_pg_store_err_to_response(
    e: crate::store::StoreError,
    title: &str,
    namespace: &str,
) -> axum::response::Response {
    if let crate::store::StoreError::Conflict { id } = &e {
        return conflict_409_response(title, namespace, id);
    }
    store_err_to_response(e)
}

/// #866 — postgres-backed daemon path for `create_memory`.
#[cfg(feature = "sal")]
#[allow(clippy::too_many_lines)]
async fn create_memory_postgres(
    app: &AppState,
    headers: &IdentityHeaders,
    body: &CreateMemory,
    agent_id: &str,
    metadata: serde_json::Value,
    capability: Option<&crate::governance::capability::CapabilityToken>,
) -> axum::response::Response {
    let now = Utc::now();
    let expiry_base =
        if has_presented_signature(body) && body.expires_at.is_none() && body.ttl_secs.is_none() {
            body.created_at
                .as_deref()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map_or(now, |dt| dt.with_timezone(&Utc))
        } else {
            now
        };
    let (tier_default, mid_ttl_secs) = postgres_stages::resolve_pg_ttls(app, &body.tier);
    let expires_at = crate::handlers::parity::resolve_create_expires_at(
        expiry_base,
        &body.tier,
        body.expires_at.clone(),
        body.ttl_secs,
        tier_default,
    );
    let on_conflict_mode = match parse_on_conflict_mode(body) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let resolved_title = match on_conflict_mode {
        crate::mcp::tools::OnConflictMode::Error => match app
            .store
            .find_by_title_namespace(&body.title, &body.namespace, Some(agent_id))
            .await
        {
            Ok(Some(id)) => return conflict_409_response(&body.title, &body.namespace, &id),
            Ok(None) => body.title.clone(),
            Err(e) => return store_err_to_response(e),
        },
        crate::mcp::tools::OnConflictMode::Version => match app
            .store
            .next_versioned_title(&body.title, &body.namespace)
            .await
        {
            Ok(title) => title,
            Err(e) => return store_err_to_response(e),
        },
        crate::mcp::tools::OnConflictMode::Merge => body.title.clone(),
    };
    // #9554 — `SignableWrite` commits to `title`; refuse signed `on_conflict=version` rename.
    if on_conflict_mode == crate::mcp::tools::OnConflictMode::Version
        && has_presented_signature(body)
        && resolved_title != body.title
    {
        return crate::identity::signed_store_policy::signed_version_conflict_response();
    }
    let mut mem = build_create_memory(
        body,
        metadata,
        resolved_title,
        body.tags.clone(),
        expires_at,
        &now,
    );
    let is_operator = crate::handlers::admin_role::is_admin_caller_trusted(app, headers, agent_id);
    // v1.1.0 (#10838) — fail-closed privilege check on OperatorDirective.
    if let Err(reason) =
        crate::models::validate_authority_origin_write(mem.authority_origin, is_operator)
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "code": crate::errors::error_codes::GOVERNANCE_REFUSED,
                "error": reason,
            })),
        )
            .into_response();
    }
    // #10646 G-03b — non-error summary discarded; mutates `mem` caps/corroboration stamp in place.
    let _ = crate::corroboration::apply_create_corroboration_policy(
        &mut mem,
        agent_id,
        is_operator,
        crate::corroboration::active_corroboration_config(),
        mid_ttl_secs,
        &now,
    );
    // #626 Layer-3 (C7) + #1985 — agent-attestation gate (postgres SAL branch).
    let presented_sig = body
        .signature
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(sig_b64) = presented_sig {
        if let Some(resp) = attest::verify_and_admit_signed_pg(
            app.store.as_ref(),
            headers,
            body,
            &mut mem,
            agent_id,
            sig_b64,
        )
        .await
        {
            return resp;
        }
    } else if let Err(e) = crate::store::identity_sal::stamp_attestation_async(
        app.store.as_ref(),
        &mut mem,
        agent_id,
        None,
        crate::identity::attest::WriteSurface::HttpDirect,
    )
    .await
    {
        return attest::attestation_failed_response(&e, "attestation failed (unsigned path)");
    }

    let ctx = crate::store::CallerContext::for_agent(agent_id.to_string());
    let (embedding, embed_status) =
        embed::embed_create_before_lock(app, &mem.title, &mem.content).await;
    let embedding_space: Option<String> = match (&embedding, app.embedder.as_ref().as_ref()) {
        (Some(_), Some(emb)) => Some(emb.space_fingerprint()),
        _ => None,
    };
    if let Err(resp) = postgres_stages::enforce_pg_governance(app, &mem, agent_id, capability).await
    {
        return resp;
    }
    if let Err(resp) = postgres_stages::check_pg_quota(app, &ctx, &mem).await {
        return resp;
    }
    let store_error_mode = matches!(on_conflict_mode, crate::mcp::tools::OnConflictMode::Error);
    let (id, quorum_outcome) = match postgres_stages::store_and_broadcast_pg(
        app,
        &ctx,
        &mem,
        embedding.as_deref(),
        embedding_space.as_deref(),
        store_error_mode,
    )
    .await
    {
        Ok(res) => res,
        Err(e) => return create_pg_store_err_to_response(e, &mem.title, &mem.namespace),
    };
    let (embed_status, receipt_quorum) = match postgres_stages::emit_pg_post_commit_and_quorum(
        app,
        &ctx,
        &mem,
        &id,
        agent_id,
        quorum_outcome,
        embed_status,
    )
    .await
    {
        Ok(res) => res,
        Err(resp) => return resp,
    };
    let auto_tag_outcome = try_enqueue_auto_tag(
        app,
        &id,
        &mem.title,
        &mem.content,
        &body.tags,
        &mem.namespace,
        agent_id,
    );
    // #2984 — postgres parity: reports `skipped_backend_unsupported`.
    let atomise_disposition =
        super::try_enqueue_auto_atomise(app, &id, &mem.namespace, agent_id).await;
    postgres_stages::assemble_pg_create_response(
        app,
        &mem,
        id,
        receipt_quorum,
        &embed_status,
        auto_tag_outcome,
        atomise_disposition,
    )
}

pub async fn create_memory(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    JsonOrBadRequest(body): JsonOrBadRequest<CreateMemory>,
) -> impl IntoResponse {
    let response = create_memory_write(State(app.clone()), headers, JsonOrBadRequest(body))
        .await
        .into_response();
    super::write_receipt_http::complete(
        &app,
        response,
        super::write_receipt_http::WriterConnection::Legacy,
    )
    .await
}

async fn create_memory_write(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    JsonOrBadRequest(body): JsonOrBadRequest<CreateMemory>,
) -> impl IntoResponse {
    if let Err(e) = validate::RequestValidator::validate_create(&body) {
        if let Some(resp) = projection::screen_mode_mismatch_on_validate(&headers, &body) {
            return resp;
        }
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    let (agent_id, metadata) = match resolve_create_agent_id(&headers, &body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Some(resp) = http_pre_event_gate(
        crate::hooks::HookEvent::PreStore,
        vec![body.namespace.clone()],
        json!({
            "agent_id": agent_id,
            "namespace": body.namespace,
            "title": body.title,
            "content": body.content,
            "tags": body.tags,
        }),
    ) {
        return resp;
    }
    let capability = match crate::handlers::capability_from_headers(&headers, &agent_id) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    // #10646 G-01 — automated swarm circuit breaker gate after authn/authz & validation.
    let ns_for_guard = body.namespace.clone();
    let est_tokens = crate::swarm_guard::estimate_tokens(body.title.len() + body.content.len());
    let mut guard_probe =
        match crate::swarm_guard::global_guard().acquire_write_probe(&ns_for_guard) {
            Ok(probe) => probe,
            Err(snap) => {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(crate::swarm_guard::tripped_http_error_body(&snap)),
                )
                    .into_response();
            }
        };
    let tier_label = body.tier.as_str();
    let response =
        create_memory_write_admitted(app.clone(), headers, body, agent_id, metadata, capability)
            .await;
    // #10830 (SRE-P1-2) — wire `ai_memory_store_total{tier,result}` across
    // both SQLite and PostgreSQL HTTP create paths.
    crate::metrics::record_store(tier_label, response.status().is_success());
    if response.status().is_success() {
        guard_probe.disarm();
        if let Some(snap) =
            crate::swarm_guard::global_guard().record_write(&ns_for_guard, est_tokens)
        {
            sqlite_stages::emit_swarm_guard_trip_audit(&app, snap).await;
        }
    }
    response
}

#[allow(clippy::too_many_lines)]
async fn create_memory_write_admitted(
    app: AppState,
    headers: IdentityHeaders,
    body: CreateMemory,
    agent_id: String,
    metadata: serde_json::Value,
    capability: Option<crate::governance::capability::CapabilityToken>,
) -> axum::response::Response {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return create_memory_postgres(
            &app,
            &headers,
            &body,
            &agent_id,
            metadata,
            capability.as_ref(),
        )
        .await;
    }

    // Stage 3 — embed-before-lock (issue #219, blocking pool per #4089).
    let (embedding, embed_status) =
        embed::embed_create_before_lock(&app, &body.title, &body.content).await;
    // #1579 A5 — pre-lock ANN candidate pool for proactive conflict check.
    let conflict_candidate_ids =
        sqlite_stages::search_conflict_candidates(&app, body.force, embedding.as_deref()).await;
    let on_conflict_mode = match parse_on_conflict_mode(&body) {
        Ok(m) => m,
        Err(resp) => return resp,
    };

    let now = Utc::now();
    let expiry_base =
        if has_presented_signature(&body) && body.expires_at.is_none() && body.ttl_secs.is_none() {
            body.created_at
                .as_deref()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map_or(now, |dt| dt.with_timezone(&Utc))
        } else {
            now
        };
    let expires_at = crate::handlers::parity::resolve_create_expires_at(
        expiry_base,
        &body.tier,
        body.expires_at.clone(),
        body.ttl_secs,
        app.resolved_ttl.ttl_for_tier(&body.tier),
    );
    let mid_ttl_secs = app.resolved_ttl.ttl_for_tier(&crate::models::Tier::Mid);
    let is_operator =
        crate::handlers::admin_role::is_admin_caller_trusted(&app, &headers, &agent_id);
    let create_space = app
        .embedder
        .as_ref()
        .as_ref()
        .map(|e| e.space_fingerprint());
    let fail_on_conflict = matches!(on_conflict_mode, crate::mcp::tools::OnConflictMode::Error);
    let app_for_db = app.clone();
    let body_title = body.title.clone();
    let body_content = body.content.clone();
    let body_tags = body.tags.clone();
    let body_namespace = body.namespace.clone();
    let agent_id_for_db = agent_id.clone();
    let embedding_for_db = embedding.clone();

    enum SqliteCreateDbOutcome {
        Committed {
            mem: Box<Memory>,
            actual_id: String,
            contradiction_ids: Vec<String>,
            embed_status: crate::embeddings::EmbedStatus,
        },
        PendingApproval {
            pending_id: String,
            namespace: String,
            pending_row: Option<crate::models::PendingAction>,
        },
        ShortCircuit(axum::response::Response),
    }

    // `#10830` (`PERF-P1-4`) — offload all synchronous SQLite stages
    // (on_conflict, attestation, governance, proactive conflict, quota +
    // insert) onto the blocking pool via `db_op` so Tokio worker threads never
    // stall on `rusqlite` I/O.
    let db_outcome = match crate::handlers::transport::db_op(app.db.clone(), move |lock| {
        // Stage 2 — on_conflict resolution against the live connection.
        let resolved_title = match resolve_create_conflict_title(
            &lock.0,
            &body,
            on_conflict_mode,
            Some(&agent_id_for_db),
        ) {
            Ok(t) => t,
            Err(resp) => return SqliteCreateDbOutcome::ShortCircuit(resp),
        };
        // #9554 — `SignableWrite` commits to `title`; refuse signed `on_conflict=version` rename.
        if on_conflict_mode == crate::mcp::tools::OnConflictMode::Version
            && has_presented_signature(&body)
            && resolved_title != body.title
        {
            return SqliteCreateDbOutcome::ShortCircuit(
                crate::identity::signed_store_policy::signed_version_conflict_response(),
            );
        }
        let mut mem = build_create_memory(
            &body,
            metadata,
            resolved_title,
            body.tags.clone(),
            expires_at,
            &now,
        );
        // v1.1.0 (#10838) — fail-closed privilege check on OperatorDirective.
        if let Err(reason) =
            crate::models::validate_authority_origin_write(mem.authority_origin, is_operator)
        {
            return SqliteCreateDbOutcome::ShortCircuit(
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "code": crate::errors::error_codes::GOVERNANCE_REFUSED,
                        "error": reason,
                    })),
                )
                    .into_response(),
            );
        }
        // #10646 G-03b — non-error summary discarded; mutates `mem` caps/corroboration stamp in place.
        let _ = crate::corroboration::apply_create_corroboration_policy(
            &mut mem,
            &agent_id_for_db,
            is_operator,
            crate::corroboration::active_corroboration_config(),
            mid_ttl_secs,
            &now,
        );
        // #626 Layer-3 (C7) + #1985 — agent-attestation gate (sqlite branch).
        let presented_sig = body
            .signature
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(sig_b64) = presented_sig {
            if let Some(resp) = attest::verify_and_admit_signed_sqlite(
                &lock.0,
                &headers,
                &body,
                &mut mem,
                &agent_id_for_db,
                sig_b64,
            ) {
                return SqliteCreateDbOutcome::ShortCircuit(resp);
            }
        } else if let Err(e) = crate::storage::attest_admission::stamp_attestation_sync(
            &lock.0,
            &mut mem,
            &agent_id_for_db,
            None,
            crate::identity::attest::WriteSurface::HttpDirect,
        ) {
            return SqliteCreateDbOutcome::ShortCircuit(attest::attestation_failed_response(
                &e,
                "attestation failed (sync unsigned path)",
            ));
        }

        // Stage 4 — governance pre-write hook.
        match sqlite_stages::evaluate_create_governance_sync(lock, &mem, capability.as_ref()) {
            sqlite_stages::SqliteGovernanceOutcome::Allow => {}
            sqlite_stages::SqliteGovernanceOutcome::Pending {
                pending_id,
                namespace,
                pending_row,
            } => {
                return SqliteCreateDbOutcome::PendingApproval {
                    pending_id,
                    namespace,
                    pending_row,
                };
            }
            sqlite_stages::SqliteGovernanceOutcome::ShortCircuit(resp) => {
                return SqliteCreateDbOutcome::ShortCircuit(resp);
            }
        }
        let contradiction_ids = sqlite_stages::find_non_self_contradictions(
            &lock.0,
            &mem.title,
            &mem.namespace,
            &agent_id_for_db,
            &mem.id,
        );
        // #519 — proactive contradiction detection.
        if !body.force
            && let Some(ref qe) = embedding_for_db
            && let Some(resp) = sqlite_stages::check_proactive_conflict(
                &lock.0,
                &mem,
                qe,
                conflict_candidate_ids.as_deref(),
                &agent_id_for_db,
            )
        {
            return SqliteCreateDbOutcome::ShortCircuit(resp);
        }

        // Stage 5 — quota + insert.
        let actual_id = match insert_create_with_quota(
            lock,
            &mem,
            &embedding_for_db,
            create_space.as_deref(),
            fail_on_conflict,
            Some(&agent_id_for_db),
        ) {
            Ok(id) => id,
            Err(resp) => return SqliteCreateDbOutcome::ShortCircuit(resp),
        };
        let embed_status = sqlite_stages::upsert_embed_status(
            &app_for_db,
            &lock.0,
            &actual_id,
            &mem.id,
            embed_status,
        );
        SqliteCreateDbOutcome::Committed {
            mem: Box::new(mem),
            actual_id,
            contradiction_ids,
            embed_status,
        }
    })
    .await
    {
        Ok(outcome) => outcome,
        Err(e) => {
            tracing::error!(
                target: crate::handlers::transport::DB_OP_TRACE_TARGET,
                error = %e,
                "create_memory (sqlite): db_op dispatch failed"
            );
            return crate::handlers::errors::handler_error_500(&e);
        }
    };

    let (mem, actual_id, contradiction_ids, embed_status) = match db_outcome {
        SqliteCreateDbOutcome::Committed {
            mem,
            actual_id,
            contradiction_ids,
            embed_status,
        } => (*mem, actual_id, contradiction_ids, embed_status),
        SqliteCreateDbOutcome::PendingApproval {
            pending_id,
            namespace,
            pending_row,
        } => {
            return sqlite_stages::finish_pending_governance_broadcast(
                &app,
                pending_id,
                namespace,
                pending_row,
            )
            .await;
        }
        SqliteCreateDbOutcome::ShortCircuit(resp) => return resp,
    };

    let auto_tag_outcome = try_enqueue_auto_tag(
        &app,
        &actual_id,
        &body_title,
        &body_content,
        &body_tags,
        &body_namespace,
        &agent_id,
    );
    // #2984 — HTTP create funnel's Batman auto-atomise enqueue.
    let atomise_disposition =
        super::try_enqueue_auto_atomise(&app, &actual_id, &mem.namespace, &agent_id).await;
    // Stage 6 — HNSW warm-up + audit emit + federation fanout + 201 response.
    sqlite_stages::fanout_and_assemble_create_response(
        &app,
        &mem,
        &actual_id,
        embedding,
        auto_tag_outcome,
        atomise_disposition,
        contradiction_ids,
        embed_status,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Tier;
    use axum::http::{HeaderMap, HeaderValue};
    use serde_json::json;

    pub(super) fn make_body(title: &str) -> CreateMemory {
        CreateMemory {
            tier: Tier::Long,
            namespace: "test-ns".to_string(),
            title: title.to_string(),
            content: "content body — long enough to satisfy validators".to_string(),
            tags: Vec::new(),
            priority: 5,
            confidence: Some(0.8),
            source: "test".to_string(),
            expires_at: None,
            ttl_secs: None,
            metadata: json!({}),
            agent_id: None,
            scope: None,
            on_conflict: None,
            detect_conflicts: None,
            force: false,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            kind: None,
            signature: None,
            created_at: None,
            valid_from: None,
            valid_until: None,
            authority_origin: None,
            falsifiers: Vec::new(),
            review_due_at: None,
        }
    }

    fn header(name: &'static str, value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(name, HeaderValue::from_str(value).unwrap());
        h
    }

    #[test]
    fn stage1_agent_id_body_disagreeing_with_header_returns_403() {
        let mut body = make_body("title-1");
        body.agent_id = Some("ai:from-body".to_string());
        let headers = header("x-agent-id", "ai:from-header");
        let err = resolve_create_agent_id(&headers, &body)
            .expect_err("body/header disagree must 403 post-#907");
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn stage1_agent_id_body_matching_header_succeeds() {
        let mut body = make_body("title-1-match");
        body.agent_id = Some("ai:same".to_string());
        let headers = header("x-agent-id", "ai:same");
        let (aid, metadata) = resolve_create_agent_id(&headers, &body).expect("resolve ok");
        assert_eq!(aid, "ai:same");
        assert_eq!(metadata["agent_id"], json!("ai:same"));
    }

    #[test]
    fn stage1_agent_id_metadata_disagreeing_with_header_returns_403() {
        let mut body = make_body("title-2");
        body.metadata = json!({"agent_id": "ai:from-metadata"});
        let headers = header("x-agent-id", "ai:from-header");
        let err = resolve_create_agent_id(&headers, &body)
            .expect_err("metadata/header disagree must 403 post-#907");
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn stage1_agent_id_metadata_matching_header_succeeds() {
        let mut body = make_body("title-2-match");
        body.metadata = json!({"agent_id": "ai:from-header"});
        let headers = header("x-agent-id", "ai:from-header");
        let (aid, metadata) = resolve_create_agent_id(&headers, &body).expect("resolve ok");
        assert_eq!(aid, "ai:from-header");
        assert_eq!(metadata["agent_id"], json!("ai:from-header"));
    }

    #[test]
    fn stage1_agent_id_x_agent_id_header_used_when_body_and_metadata_absent() {
        let body = make_body("title-3");
        let headers = header("x-agent-id", "ai:from-header");
        let (aid, metadata) = resolve_create_agent_id(&headers, &body).expect("resolve ok");
        assert_eq!(aid, "ai:from-header");
        assert_eq!(metadata["agent_id"], json!("ai:from-header"));
    }

    #[test]
    fn sec_p0_2_resolve_create_metadata_unconditionally_scrubs_attestation_keys() {
        let mut body = make_body("title-forged-attest");
        body.metadata = json!({
            "attest_level": "agent_attested",
            "write_signature": "Zm9yZ2VkLXNpZw==",
            "model_family_attest": "loader_observed",
            "user_tag": "keep-me"
        });
        let metadata = match resolve_create_metadata("ai:caller", &body) {
            Ok(m) => m,
            Err(e) => panic!("resolve_create_metadata failed: {}", e.message),
        };
        assert!(
            metadata.get(field_names::ATTEST_LEVEL).is_none(),
            "SEC-P0-2: forged attest_level must be scrubbed: {metadata}"
        );
        assert!(
            metadata.get(field_names::WRITE_SIGNATURE).is_none(),
            "SEC-P0-2: forged write_signature must be scrubbed: {metadata}"
        );
        assert!(
            metadata
                .get(crate::identity::META_KEY_MODEL_FAMILY_ATTEST)
                .is_none(),
            "SEC-P0-2: forged model_family_attest must be scrubbed: {metadata}"
        );
        assert_eq!(metadata["user_tag"], json!("keep-me"));
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn resolve_create_conflict_title_for_test(
    conn: &rusqlite::Connection,
    body: &CreateMemory,
    mode: crate::mcp::tools::OnConflictMode,
    caller_agent_id: Option<&str>,
) -> Result<String, StatusCode> {
    resolve_create_conflict_title(conn, body, mode, caller_agent_id).map_err(|e| e.status())
}

#[cfg(test)]
mod create_tests;
