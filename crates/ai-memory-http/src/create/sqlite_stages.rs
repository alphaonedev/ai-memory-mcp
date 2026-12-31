// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite create-path stage helpers: ANN candidate search, governance
//! pre-write hook, quota charge/refund, contradiction & proactive conflict
//! checks, upsert embed-status check, swarm-guard trip audit dispatch, and
//! stage-6 HNSW warm-up / audit / webhook / quorum response assembly.
//! (`resolve_create_conflict_title` stays in [`super`].)

use axum::{Json, http::StatusCode, response::IntoResponse};
use serde_json::json;

use crate::db;
use crate::embeddings::EmbedStatus;
use crate::handlers::{AppState, AutoTagOutcome, to_value_or_500, under_replicated_response};
use crate::models::{Memory, field_names};

use super::embed::shipped_embedding;
use super::pre_event::http_pre_governance_decision_gate;
use super::projection::{OverflowLog, memory_payload_bytes};

pub(super) type SqliteDbTuple = (
    rusqlite::Connection,
    std::path::PathBuf,
    crate::config::ResolvedTtl,
    bool,
);

/// #1579 A5 / `#10830` (`PERF-P1-4`) — ANN candidate pool for the proactive
/// conflict check (#519). Runs BEFORE the DB lock using a shared `RwLock` read
/// guard so concurrent recalls/creates read in parallel.
pub(super) async fn search_conflict_candidates(
    app: &AppState,
    force: bool,
    embedding: Option<&[f32]>,
) -> Option<Vec<String>> {
    if force {
        return None;
    }
    let qe = embedding?;
    let vi = app.vector_index.read().await;
    vi.as_ref()
        .filter(|idx| idx.is_fully_searchable() && !idx.is_empty())
        .map(|idx| {
            idx.search(qe, db::PROACTIVE_CONFLICT_INDEX_K, None)
                .into_iter()
                .map(|h| h.id)
                .collect()
        })
}

/// Synchronous governance outcome returned out of the SQLite `db_op` closure
/// so `Pending` federation broadcasts execute after the DB lock drops.
pub(super) enum SqliteGovernanceOutcome {
    Allow,
    Pending {
        pending_id: String,
        namespace: String,
        pending_row: Option<crate::models::PendingAction>,
    },
    ShortCircuit(axum::response::Response),
}

/// #866 stage 4 — synchronous substrate governance pre-write hook executed
/// inside `db_op`. Returns `Allow`, `Pending` (for post-lock federation
/// broadcast), or `ShortCircuit` (403/500/503 response).
pub(super) fn evaluate_create_governance_sync(
    lock: &SqliteDbTuple,
    mem: &Memory,
    capability: Option<&crate::governance::capability::CapabilityToken>,
) -> SqliteGovernanceOutcome {
    use crate::models::{GovernanceDecision, GovernedAction};
    let agent_for_gov = mem
        .metadata
        .get("agent_id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let payload = match to_value_or_500("create_memory.governance.payload", mem) {
        Ok(v) => v,
        Err(resp) => return SqliteGovernanceOutcome::ShortCircuit(resp),
    };
    if let Some(resp) =
        http_pre_governance_decision_gate(&mem.namespace, "store", &agent_for_gov, None)
    {
        return SqliteGovernanceOutcome::ShortCircuit(resp);
    }
    match db::enforce_governance(
        &lock.0,
        GovernedAction::Store,
        &mem.namespace,
        &agent_for_gov,
        None,
        None,
        &payload,
        capability,
    ) {
        Ok(GovernanceDecision::Allow) => SqliteGovernanceOutcome::Allow,
        Ok(GovernanceDecision::Deny(refusal)) => SqliteGovernanceOutcome::ShortCircuit(
            (
                StatusCode::FORBIDDEN,
                Json(json!({"error": crate::governance::deny_message(
                    "store",
                    crate::governance::DenyGate::Governance,
                    &refusal.reason,
                )})),
            )
                .into_response(),
        ),
        Ok(GovernanceDecision::Pending(pending_id)) => {
            let pending_row = db::get_pending_action(&lock.0, &pending_id).ok().flatten();
            crate::subscriptions::dispatch_approval_requested(&lock.0, &pending_id, &lock.1);
            SqliteGovernanceOutcome::Pending {
                pending_id,
                namespace: mem.namespace.clone(),
                pending_row,
            }
        }
        Err(e) => {
            SqliteGovernanceOutcome::ShortCircuit(crate::handlers::errors::governance_error_500(&e))
        }
    }
}

/// Post-lock async completion for a `Pending` governance decision: broadcasts
/// the pending action to federation peers and builds the `202 Accepted` body.
pub(super) async fn finish_pending_governance_broadcast(
    app: &AppState,
    pending_id: String,
    namespace: String,
    pending_row: Option<crate::models::PendingAction>,
) -> axum::response::Response {
    if let (Some(pa), Some(fed)) = (pending_row.as_ref(), app.federation.as_ref()) {
        match crate::federation::broadcast_pending_quorum(fed, pa).await {
            Ok(tracker) => {
                if let Err(err) = crate::federation::finalise_quorum(&tracker) {
                    let payload = crate::federation::QuorumNotMetPayload::from_err(&err);
                    return under_replicated_response(&payload);
                }
            }
            Err(err) => {
                let payload = crate::federation::QuorumNotMetPayload::from_err(&err);
                return under_replicated_response(&payload);
            }
        }
    }
    (
        StatusCode::ACCEPTED,
        Json(json!({
            "status": "pending",
            (field_names::PENDING_ID): pending_id,
            "reason": crate::errors::msg::GOVERNANCE_REQUIRES_APPROVAL,
            "action": "store",
            "namespace": namespace,
        })),
    )
        .into_response()
}

/// v0.7.0 (issue #519) — proactive contradiction detection. Refuse the write
/// with `409 CONFLICT` when an embedded near-duplicate (`>= 0.95` cosine) in
/// the same namespace has differing content, unless `force=true`.
pub(super) fn check_proactive_conflict(
    conn: &rusqlite::Connection,
    mem: &Memory,
    embedding: &[f32],
    conflict_candidate_ids: Option<&[String]>,
    agent_id: &str,
) -> Option<axum::response::Response> {
    // #1579 A5 — verify pre-lock ANN candidates when available; bounded
    // recency scan otherwise.
    // #3712 — as the resolved request agent: a near-duplicate this caller
    // cannot read neither refuses the write nor is named in the 409.
    let check_result = match conflict_candidate_ids {
        Some(ids) => {
            db::proactive_conflict_check_candidates(conn, mem, embedding, ids, Some(agent_id))
        }
        None => db::proactive_conflict_check(conn, mem, embedding, Some(agent_id)),
    };
    match check_result {
        Ok(Some(conflict)) => {
            tracing::info!(
                target: "create_memory",
                namespace = %mem.namespace,
                existing_id = %conflict.existing_id,
                similarity = conflict.similarity,
                reason = conflict.reason,
                "create_memory refused by proactive conflict detection (#519); \
                 pass force=true to override",
            );
            Some(
                (
                    StatusCode::CONFLICT,
                    Json(json!({
                        "error": format!(
                            "near-duplicate of existing memory in namespace '{}'",
                            mem.namespace,
                        ),
                        "code": crate::errors::error_codes::CONFLICT,
                        (field_names::EXISTING_ID): conflict.existing_id,
                        "existing_title": conflict.existing_title,
                        (field_names::SIMILARITY): conflict.similarity,
                        "reason": conflict.reason,
                        "hint": "pass force=true to insert anyway",
                    })),
                )
                    .into_response(),
            )
        }
        Ok(None) => None,
        Err(e) => {
            tracing::warn!("proactive_conflict_check failed (non-fatal, continuing): {e}");
            None
        }
    }
}

/// Charge the per-`(agent_id, namespace)` quota ahead of `db::insert`
/// (v0.7.0 Round-2 F7, #1156). Anonymous callers (`agent_id == ""`) skip
/// quota charging, mirroring the MCP path.
pub(super) fn charge_sqlite_quota(
    conn: &rusqlite::Connection,
    mem: &Memory,
) -> Result<(String, crate::quotas::QuotaOp), axum::response::Response> {
    let quota_agent_id = mem
        .metadata
        .get("agent_id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let payload_bytes = memory_payload_bytes(mem, OverflowLog::Warn(&quota_agent_id));
    let quota_op = crate::quotas::QuotaOp::Memory {
        bytes: payload_bytes,
    };
    if !quota_agent_id.is_empty()
        && let Err(e) = crate::storage::quotas_sqlite::check_and_record(
            conn,
            &quota_agent_id,
            &mem.namespace,
            quota_op,
        )
    {
        return Err(match e {
            crate::quotas::QuotaCheckError::Quota(qe) => {
                crate::handlers::errors::quota_exceeded_response(&qe)
            }
            crate::quotas::QuotaCheckError::Sql(se) => {
                tracing::error!("quota substrate error: {se}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": crate::errors::msg::QUOTA_CHECK_FAILED})),
                )
                    .into_response()
            }
        });
    }
    Ok((quota_agent_id, quota_op))
}

/// Best-effort quota refund after a failed SQLite insert (v0.7.0 Round-2 F7).
pub(super) fn refund_sqlite_quota(
    conn: &rusqlite::Connection,
    quota_agent_id: &str,
    namespace: &str,
    quota_op: crate::quotas::QuotaOp,
) {
    if !quota_agent_id.is_empty()
        && let Err(re) = crate::quotas::refund_op(conn, quota_agent_id, namespace, quota_op)
    {
        crate::quotas::log_refund_op_failed(quota_agent_id, &re);
    }
}

/// Issue #219 — persist the pre-computed embedding alongside the newly
/// inserted row so semantic recall indexes HTTP-authored memories.
pub(super) fn store_embedding_best_effort(
    conn: &rusqlite::Connection,
    actual_id: &str,
    embedding: Option<&[f32]>,
    space: Option<&str>,
) {
    if let Some(vec) = embedding
        && let Some(sp) = space
        && let Err(e) = db::set_embedding(conn, actual_id, vec, sp)
    {
        tracing::warn!("failed to store embedding for {actual_id}: {e}");
    }
}

/// #866 stage 6 — federation fanout + HNSW index warm-up + assembled
/// CREATED response.
///
/// Per ADR-0001 the substrate does NOT roll back on quorum failure:
/// the local commit has already landed when we reach this stage. A
/// quorum miss surfaces `202 Accepted` + `quorum_met:false` and the sync-daemon's
/// eventual-consistency loop catches stragglers up.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) async fn fanout_and_assemble_create_response(
    app: &AppState,
    mem: &Memory,
    actual_id: &str,
    embedding: Option<Vec<f32>>,
    auto_tag_outcome: AutoTagOutcome,
    // #2984/#2987 — honest atomisation disposition.
    atomise_disposition: Option<crate::hooks::pre_store::AtomiseDisposition>,
    contradiction_ids: Vec<String>,
    embed_status: EmbedStatus,
) -> axum::response::Response {
    // #1566 / #1579 B1 — capture vector before HNSW warm-up consumes it.
    let shipped = shipped_embedding(app, actual_id, embedding.as_deref());
    // HNSW warm-up after the DB lock dropped (done by the caller).
    if let Some(vec) = embedding {
        let mut idx_lock = app.vector_index.write().await;
        if let Some(idx) = idx_lock.as_mut() {
            idx.insert(actual_id.to_string(), vec);
        }
    }
    // #196: echo the resolved agent_id so callers don't need a follow-up get.
    let resolved_agent_id = mem
        .metadata
        .get("agent_id")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    // PR-5 (issue #487): security audit trail for HTTP store.
    crate::audit::emit(crate::audit::EventBuilder::new(
        crate::audit::AuditAction::Store,
        crate::audit::actor(
            resolved_agent_id.clone().unwrap_or_default(),
            "http_body",
            mem.metadata
                .get("scope")
                .and_then(|v| v.as_str())
                .map(str::to_string),
        ),
        crate::audit::target_memory(
            actual_id.to_string(),
            mem.namespace.clone(),
            Some(mem.title.clone()),
            Some(mem.tier.to_string()),
            mem.metadata
                .get("scope")
                .and_then(|v| v.as_str())
                .map(str::to_string),
        ),
    ));
    let mut response = json!({
        "id": actual_id,
        "tier": mem.tier,
        "namespace": mem.namespace,
        "title": mem.title,
        "agent_id": resolved_agent_id,
    });
    if !contradiction_ids.is_empty() {
        response["potential_contradictions"] = json!(contradiction_ids);
    }
    // #2587 — honest outcome signal.
    if let Some(field) = auto_tag_outcome.response_field() {
        response["auto_tagging"] = json!(field);
    }
    // #2984/#2987 — atomisation telemetry.
    if let Some(d) = atomise_disposition {
        d.merge_into_response(&mut response);
    }
    // v0.7.0 Round-2 F10 — surface non-Indexed embed_status.
    crate::embeddings::attach_embed_status(&mut response, &embed_status);
    // #932 — fire `memory_store` webhook subscribers off Tokio workers.
    {
        let actual_id_owned = actual_id.to_string();
        let ns_owned = mem.namespace.clone();
        let resolved_agent_owned = resolved_agent_id.clone();
        if let Err(e) = crate::handlers::transport::db_op(app.db.clone(), move |lock| {
            crate::subscriptions::dispatch_event(
                &lock.0,
                crate::mcp::registry::tool_names::MEMORY_STORE,
                &actual_id_owned,
                &ns_owned,
                resolved_agent_owned.as_deref(),
                &lock.1,
            );
        })
        .await
        {
            tracing::warn!(
                target: crate::handlers::transport::DB_OP_TRACE_TARGET,
                error = %e,
                "create_memory: webhook dispatch_event could not be dispatched"
            );
        }
    }

    // v0.7 federation: fan out to peers when --quorum-writes is configured.
    if let Some(fed) = app.federation.as_ref() {
        let mut mem_echo = mem.clone();
        mem_echo.id = actual_id.to_string();
        // v1.1.0 CV-B5 (#10765): load persisted `memories.sovereign_class` and
        // construct a real `E1ExportContext` whenever sovereign mode is active
        // or the row carries sovereign classification.
        let actual_id_for_e1 = actual_id.to_string();
        let (db_class, persisted_explicit) =
            match crate::handlers::transport::db_op(app.db.clone(), move |lock| {
                ai_memory_store_sqlite::storage::cv_b2_b5_b6::memory_sovereign_classification(
                    &lock.0,
                    &actual_id_for_e1,
                )
            })
            .await
            {
                Ok(Ok(pair)) => pair,
                _ => (
                    ai_memory_core::models::sovereign_class::ClassificationLevel::Restricted,
                    false,
                ),
            };
        let owned_e1 = crate::federation::sovereign_gate_e1::build_e1_export_context_if_applicable(
            &mem_echo,
            &fed.sender_agent_id,
            db_class,
            persisted_explicit,
        );
        let mut peer_buf = Vec::new();
        let borrowed_e1 = owned_e1.as_ref().map(|o| o.borrow_into(&mut peer_buf));
        let broadcast_res = if let Some(ctx) = borrowed_e1.as_ref() {
            crate::federation::broadcast_store_quorum_with_sovereign_context(
                fed,
                &mem_echo,
                shipped.as_ref(),
                Some(ctx),
            )
            .await
        } else {
            crate::federation::broadcast_store_quorum_with_embedding(
                fed,
                &mem_echo,
                shipped.as_ref(),
            )
            .await
        };
        match broadcast_res {
            Ok(tracker) => match crate::federation::finalise_quorum(&tracker) {
                Ok(got) => {
                    response[crate::write_receipt::QUORUM_ACKS_FIELD] = json!(got);
                    response[crate::write_receipt::QUORUM_N_FIELD] = json!(fed.policy.n);
                    response[crate::write_receipt::QUORUM_REQUIRED_FIELD] = json!(fed.policy.w);
                    return (StatusCode::CREATED, Json(response)).into_response();
                }
                Err(err) => {
                    let payload = crate::federation::QuorumNotMetPayload::from_err(&err);
                    return under_replicated_response(&payload);
                }
            },
            Err(err) => {
                let payload = crate::federation::QuorumNotMetPayload::from_err(&err);
                return under_replicated_response(&payload);
            }
        }
    }
    (StatusCode::CREATED, Json(response)).into_response()
}

/// Best-effort viewer-scoped contradiction probe (#3712), excluding `mem_id`.
pub(super) fn find_non_self_contradictions(
    conn: &rusqlite::Connection,
    title: &str,
    namespace: &str,
    agent_id: &str,
    mem_id: &str,
) -> Vec<String> {
    db::find_contradictions(conn, title, namespace, Some(agent_id))
        .unwrap_or_default()
        .into_iter()
        .filter(|c| c.id != mem_id)
        .map(|c| c.id)
        .collect()
}

/// #8907 X-3 — upsert over a live row with no embedder reports status.
pub(super) fn upsert_embed_status(
    app: &AppState,
    conn: &rusqlite::Connection,
    actual_id: &str,
    mem_id: &str,
    embed_status: EmbedStatus,
) -> EmbedStatus {
    if app.embedder.as_ref().as_ref().is_none()
        && actual_id != mem_id
        && !matches!(db::get_embedding(conn, actual_id), Ok(Some(_)))
    {
        crate::embeddings::no_embedder_status()
    } else {
        embed_status
    }
}

/// #10646 G-01 / #10830 (`SEC-P1-4`) — emit the swarm-guard trip audit event
/// (and optional `auto_record_stop`) for the active backend (SQLite or PG).
pub(crate) async fn emit_swarm_guard_trip_audit(
    app: &AppState,
    snap: crate::swarm_guard::TripSnapshot,
) {
    #[cfg(feature = "sal")]
    if matches!(
        app.storage_backend,
        crate::handlers::StorageBackend::Postgres
    ) {
        crate::swarm_guard::emit_trip_audit_pg(&snap);
        if let Err(e) = app.store.emit_swarm_guard_trip(&snap).await {
            const M_PG_TRIP_ERR: &str =
                "swarm_guard: failed to persist trip audit / auto_record_stop on postgres";
            tracing::warn!(target: crate::swarm_guard::TRACE_TARGET, namespace = %snap.namespace, error = %e, "{M_PG_TRIP_ERR}");
        }
        return;
    }
    if let Err(e) = crate::handlers::transport::db_op(app.db.clone(), move |lock| {
        crate::storage::swarm_guard_stop::emit_trip_audit_sqlite(&lock.0, &snap);
    })
    .await
    {
        tracing::warn!(
            target: crate::handlers::transport::DB_OP_TRACE_TARGET,
            error = %e,
            "swarm_guard trip audit could not be dispatched"
        );
    }
}
