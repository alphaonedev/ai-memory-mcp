// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL (`--features sal`) create-path stage helpers: TTL resolution,
//! governance walk, daily quota gate, pipelined store + quorum broadcast,
//! post-commit audit / webhook / quorum finalisation, and 201 response
//! assembly. (The PostgreSQL `on_conflict` probe stays in [`super`].)

use axum::{Json, http::StatusCode, response::IntoResponse};
use serde_json::json;

use crate::embeddings::EmbedStatus;
use crate::handlers::{
    AppState, AutoTagOutcome, dispatch_event_postgres, store_err_to_response, to_value_or_500,
    under_replicated_response,
};
use crate::models::{Memory, Tier, field_names};

use super::embed::shipped_embedding;
use super::pre_event::http_pre_governance_decision_gate;
use super::projection::{OverflowLog, memory_payload_bytes};

/// #1480 / ADR-0001 — pipeline peer broadcast with the local PostgreSQL write;
/// a local store failure returns `Err` and discards the quorum future.
pub(super) async fn store_and_broadcast_pg(
    app: &AppState,
    ctx: &crate::store::CallerContext,
    mem: &Memory,
    embedding: Option<&[f32]>,
    embedding_space: Option<&str>,
    store_error_mode: bool,
) -> Result<
    (
        String,
        Option<Result<crate::replication::AckTracker, crate::replication::QuorumError>>,
    ),
    crate::store::StoreError,
> {
    // #2771 — under `on_conflict=error`, use fail-closed no-overwrite insert.
    let store_fut: std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::store::StoreResult<String>> + Send>,
    > = if store_error_mode {
        Box::pin(
            app.store
                .store_with_embedding_no_overwrite(ctx, mem, embedding, embedding_space),
        )
    } else {
        Box::pin(
            app.store
                .store_with_embedding(ctx, mem, embedding, embedding_space),
        )
    };
    match app.federation.as_ref() {
        Some(fed) => {
            tracing::debug!(
                target: crate::federation::SYNC_TRACE_TARGET,
                memory_id = %mem.id,
                namespace = %mem.namespace,
                peer_count = fed.peer_count(),
                backend = "postgres",
                "create_memory_postgres: pipelining broadcast_store_quorum with local write",
            );
            let mem_echo = mem.clone();
            let shipped = shipped_embedding(app, &mem.id, embedding);
            // v1.1.0 CV-B5 (#10765): resolve persisted `memories.sovereign_class`
            // (when an existing row is being updated) and pass a real
            // `E1ExportContext` into the quorum broadcast.
            #[cfg(feature = "sal-postgres")]
            let (db_class, persisted_explicit) = match app
                .store
                .as_any()
                .downcast_ref::<crate::store::postgres::PostgresStore>(
            ) {
                Some(pg) => pg
                    .memory_sovereign_classification(&mem_echo.id)
                    .await
                    .unwrap_or((
                        ai_memory_core::models::sovereign_class::ClassificationLevel::Restricted,
                        false,
                    )),
                None => (
                    ai_memory_core::models::sovereign_class::ClassificationLevel::Restricted,
                    false,
                ),
            };
            #[cfg(not(feature = "sal-postgres"))]
            let (db_class, persisted_explicit) = (
                ai_memory_core::models::sovereign_class::ClassificationLevel::Restricted,
                false,
            );
            let owned_e1 =
                crate::federation::sovereign_gate_e1::build_e1_export_context_if_applicable(
                    &mem_echo,
                    &fed.sender_agent_id,
                    db_class,
                    persisted_explicit,
                );
            let mut peer_buf = Vec::new();
            let borrowed_e1 = owned_e1.as_ref().map(|o| o.borrow_into(&mut peer_buf));
            let (store_res, quorum_res) = tokio::join!(
                store_fut,
                crate::federation::broadcast_store_quorum_with_sovereign_context(
                    fed,
                    &mem_echo,
                    shipped.as_ref(),
                    borrowed_e1.as_ref(),
                )
            );
            store_res.map(|id| (id, Some(quorum_res)))
        }
        None => {
            tracing::debug!(
                target: crate::federation::SYNC_TRACE_TARGET,
                memory_id = %mem.id,
                namespace = %mem.namespace,
                backend = "postgres",
                "create_memory_postgres: federation disabled — skipping broadcast",
            );
            store_fut.await.map(|id| (id, None))
        }
    }
}

/// #1886 / `#10830` (`PERF-P1-2`) — fetch `(tier_default, mid_ttl_secs)`
/// directly from [`AppState::resolved_ttl`] without acquiring the dummy SQLite
/// mutex or touching the blocking pool.
pub(super) fn resolve_pg_ttls(app: &AppState, tier: &Tier) -> (Option<i64>, Option<i64>) {
    (
        app.resolved_ttl.ttl_for_tier(tier),
        app.resolved_ttl.ttl_for_tier(&Tier::Mid),
    )
}

/// v0.7.0 Wave-3 Continuation 3 (Phase 20) + #2356 — pre-event hook gate
/// and governance walk on the PostgreSQL create branch.
pub(super) async fn enforce_pg_governance(
    app: &AppState,
    mem: &Memory,
    agent_id: &str,
    capability: Option<&crate::governance::capability::CapabilityToken>,
) -> Result<(), axum::response::Response> {
    let payload_for_pending = serde_json::to_value(mem).unwrap_or_else(|_| json!({}));
    if let Some(resp) = http_pre_governance_decision_gate(&mem.namespace, "store", agent_id, None) {
        return Err(resp);
    }
    match app
        .store
        .enforce_governance_action(
            crate::store::GovernedAction::Store,
            &mem.namespace,
            agent_id,
            None,
            None,
            &payload_for_pending,
            capability,
        )
        .await
    {
        Ok(crate::models::GovernanceDecision::Allow) => Ok(()),
        Ok(crate::models::GovernanceDecision::Deny(refusal)) => Err((
            StatusCode::FORBIDDEN,
            Json(json!({"error": format!("denied: {reason}", reason = refusal.reason)})),
        )
            .into_response()),
        Ok(crate::models::GovernanceDecision::Pending(pending_id)) => Err((
            StatusCode::ACCEPTED,
            Json(json!({
                "status": "pending",
                (field_names::PENDING_ID): pending_id,
                "namespace": mem.namespace,
                (field_names::STORAGE_BACKEND): "postgres",
            })),
        )
            .into_response()),
        Err(e) => Err(store_err_to_response(e)),
    }
}

/// #1795 — enforce the per-agent daily write quota on the PostgreSQL
/// single-create tenant path before the durable write.
pub(super) async fn check_pg_quota(
    app: &AppState,
    ctx: &crate::store::CallerContext,
    mem: &Memory,
) -> Result<(), axum::response::Response> {
    let quota_bytes = memory_payload_bytes(mem, OverflowLog::Silent);
    app.store
        .check_memory_quota(ctx, &mem.namespace, 1, quota_bytes)
        .await
        .map_err(store_err_to_response)
}

/// Post-commit embedding-status receipt, audit emission, webhook subscription
/// dispatch, and pipelined quorum evaluation for PostgreSQL creates.
///
/// Runs BEFORE `try_enqueue_auto_tag` / `try_enqueue_auto_atomise` so a quorum
/// miss returns `202 Accepted` without firing side-effecting background enqueues
/// or warnings.
pub(super) async fn emit_pg_post_commit_and_quorum(
    app: &AppState,
    ctx: &crate::store::CallerContext,
    mem: &Memory,
    id: &str,
    agent_id: &str,
    quorum_outcome: Option<Result<crate::replication::AckTracker, crate::replication::QuorumError>>,
    embed_status: EmbedStatus,
) -> Result<(EmbedStatus, Option<usize>), axum::response::Response> {
    // #8907 X-3 — the postgres twin of the sqlite no-embedder upsert receipt.
    let embed_status = if app.embedder.as_ref().as_ref().is_none()
        && id != mem.id
        && !matches!(app.store.get_embedding(ctx, id).await, Ok(Some(_)))
    {
        crate::embeddings::no_embedder_status()
    } else {
        embed_status
    };

    // v0.7.0 Wave-3 Continuation 2 Phase 9 — audit emit on postgres write.
    if crate::audit::is_enabled() {
        let scope = mem
            .metadata
            .get("scope")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        crate::audit::emit(crate::audit::EventBuilder::new(
            crate::audit::AuditAction::Store,
            crate::audit::actor(agent_id.to_string(), "http_body", scope.clone()),
            crate::audit::target_memory(
                id.to_string(),
                mem.namespace.clone(),
                Some(mem.title.clone()),
                Some(mem.tier.to_string()),
                scope,
            ),
        ));
    }

    // #932 — postgres-backed subscription dispatch (fire-and-forget).
    dispatch_event_postgres(
        app,
        crate::mcp::registry::tool_names::MEMORY_STORE,
        id,
        &mem.namespace,
        Some(agent_id),
        None,
    )
    .await;

    // #1480 — evaluate pipelined quorum result now that local write is durable.
    let mut receipt_quorum = None;
    if let Some(quorum_res) = quorum_outcome {
        match quorum_res {
            Ok(tracker) => match crate::federation::finalise_quorum(&tracker) {
                Ok(got) => receipt_quorum = Some(got),
                Err(err) => {
                    let payload = crate::federation::QuorumNotMetPayload::from_err(&err);
                    return Err(under_replicated_response(&payload));
                }
            },
            Err(err) => {
                let payload = crate::federation::QuorumNotMetPayload::from_err(&err);
                return Err(under_replicated_response(&payload));
            }
        }
    }

    Ok((embed_status, receipt_quorum))
}

/// Assemble the `201 Created` JSON receipt for a committed, quorum-satisfied
/// PostgreSQL create.
pub(super) fn assemble_pg_create_response(
    app: &AppState,
    mem: &Memory,
    id: String,
    receipt_quorum: Option<usize>,
    embed_status: &EmbedStatus,
    auto_tag_outcome: AutoTagOutcome,
    atomise_disposition: Option<crate::hooks::pre_store::AtomiseDisposition>,
) -> axum::response::Response {
    // #869 — typed serialise helper so a 201 + `{}` never masks encode failure.
    let mut payload = match to_value_or_500("create_memory.postgres.response", mem) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let (Some(got), Some(fed)) = (receipt_quorum, app.federation.as_ref()) {
        payload[crate::write_receipt::QUORUM_ACKS_FIELD] = json!(got);
        payload[crate::write_receipt::QUORUM_N_FIELD] = json!(fed.policy.n);
        payload[crate::write_receipt::QUORUM_REQUIRED_FIELD] = json!(fed.policy.w);
    }
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("id".to_string(), serde_json::Value::String(id));
        if let Some(field) = auto_tag_outcome.response_field() {
            obj.insert("auto_tagging".to_string(), json!(field));
        }
    }
    // #2984 — postgres branch reports `skipped_backend_unsupported` explicitly.
    if let Some(d) = atomise_disposition {
        d.merge_into_response(&mut payload);
    }
    // #8907 — sqlite parity (Round-2 F10): a degraded embed is reported.
    crate::embeddings::attach_embed_status(&mut payload, embed_status);
    (StatusCode::CREATED, Json(payload)).into_response()
}
