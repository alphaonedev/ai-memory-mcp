// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use crate::handlers::identity_binding::IdentityHeaders;

use crate::models::field_names;
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use serde_json::json;

use crate::db;
use crate::validate;

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;
#[cfg(feature = "sal")]
use crate::handlers::store_err_to_response;

#[allow(clippy::too_many_lines)]
pub async fn delete_memory(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let state = app.db.clone();
    if let Err(e) = validate::validate_id(&id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }

    // #2044 (#2032-A / H1 IDOR) — per-agent-key identity gate before the
    // destructive delete.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "delete_memory",
    ) {
        return resp;
    }

    // #1924 (CWE-288) — consult the PRE-DELETE enforcement gate before the
    // destructive write, so `enforce_mode = enforce` + required `pre_delete`
    // with no hook DENIES (503) on the HTTP surface as it does on MCP.
    // #2390 (N9) — the deleted row's namespace is the in-flight namespace; the
    // payload used to be `{"id": id}` with no namespace at all, so every
    // namespace-scoped `pre_delete` hook was silently skipped. Resolved through
    // the SAL trait (sqlite + postgres parity), and only when the gate is armed.
    let delete_namespaces = crate::handlers::create::resolve_pre_event_namespaces(
        &app,
        &headers,
        std::slice::from_ref(&id),
    )
    .await;
    if let Some(resp) = crate::handlers::create::http_pre_event_gate(
        crate::hooks::HookEvent::PreDelete,
        delete_namespaces,
        json!({ "id": id }),
    ) {
        return resp;
    }

    // #913 (security-medium / SOC2, 2026-05-19) — admin/destructive
    // action audit. Memory delete is the canonical destructive operation;
    // the forensic-chain entry MUST land before the storage write so the
    // audit trail captures intent even when the downstream delete errors.
    // The existing `audit::emit(AuditAction::Delete)` further down writes
    // the SIEM-shaped enterprise audit row AFTER the delete commits;
    // these two channels are intentionally complementary.
    let caller_for_forensic = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    crate::governance::audit::record_decision(
        &caller_for_forensic,
        "allow",
        crate::mcp::registry::tool_names::MEMORY_DELETE,
        "",
        crate::governance::audit::ForensicPayload::new().ident("id", &id),
    );

    // v0.7.0 Wave-3 — Postgres-backed daemons dispatch through the
    // SAL trait. The legacy delete path threads governance, audit,
    // and federation fanout through the SQLite mutex; those layers
    // (governance owner-walk, audit chain, quorum broadcast) are
    // SQLite-bound today, so the postgres-eligible delete is the
    // simpler "delete by id" surface the SAL trait already provides.
    // Operators who need the full governance + audit + quorum bundle
    // on Postgres should follow the migration plan in
    // `docs/postgres-age-guide.md`.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        // Resolve the target memory before delete so the audit emit
        // captures namespace + title metadata (Phase 9 — audit emit
        // parity on postgres).
        // #9616 — the ONE caller this request resolved above (an unusable
        // header was already refused there; never the `ai:http` literal).
        let agent_id = caller_for_forensic.clone();
        // v0.9.0 G10.1 (#1827) — edge-parse the optional
        // `X-AI-Memory-Capability` header ONCE into the caller context;
        // inert unless `[capabilities].enabled`.
        let capability = match crate::handlers::capability_from_headers(&headers, &agent_id) {
            Ok(c) => c,
            Err(resp) => return resp,
        };
        let ctx =
            crate::store::CallerContext::for_agent(agent_id.clone()).with_capability(capability);
        // #3228 — a get() transport/DB fault is 503, never "not found".
        // `.ok()` collapsed every Err onto None, skipped the governance
        // consult, and still called delete (ERRORS-19 fail-open).
        // NotFound stays None so a missing row still 404s at delete.
        let target = match app.store.get(&ctx, &id).await {
            Ok(mem) => Some(mem),
            Err(crate::store::StoreError::NotFound { .. }) => None,
            Err(e) => {
                tracing::error!(
                    error = %e,
                    id = %id,
                    "postgres delete pre-get failed; refusing (#3228)"
                );
                return store_err_to_response(e);
            }
        };

        // F-A2A1.2 (#700) — governance enforcement on the postgres delete
        // path. Mirrors the sqlite gate at line ~1913 below: a denied
        // delete returns 403; an `Approve`-level policy queues a pending
        // action and returns 202 Accepted. Without this gate the postgres
        // branch silently bypassed the namespace standard's `delete=`
        // rule, allowing any caller to delete a row in a governed
        // namespace. Closes the postgres half of the same surface S34/S60
        // exercise on the write path.
        if let Some(ref mem) = target {
            use crate::models::GovernanceDecision;
            let memory_owner = mem
                .metadata
                .get("agent_id")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let payload = json!({"id": mem.id, "title": mem.title});
            // #2356 (W1A6-03) — `pre_governance_decision` presence consult
            // BEFORE the governance decision dispatches (postgres branch).
            if let Some(resp) = crate::handlers::create::http_pre_governance_decision_gate(
                &mem.namespace,
                "delete",
                &agent_id,
                Some(&mem.id),
            ) {
                return resp;
            }
            match app
                .store
                .enforce_governance_action(
                    crate::store::GovernedAction::Delete,
                    &mem.namespace,
                    &agent_id,
                    Some(&mem.id),
                    memory_owner.as_deref(),
                    &payload,
                    ctx.capability.as_ref(),
                )
                .await
            {
                Ok(GovernanceDecision::Allow) => {}
                Ok(GovernanceDecision::Deny(refusal)) => {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({"error": crate::governance::deny_message("delete", crate::governance::DenyGate::Governance, &refusal.reason)})),
                    )
                        .into_response();
                }
                Ok(GovernanceDecision::Pending(pending_id)) => {
                    return (
                        StatusCode::ACCEPTED,
                        Json(json!({
                            "status": "pending",
                            (field_names::PENDING_ID): pending_id,
                            "reason": crate::errors::msg::GOVERNANCE_REQUIRES_APPROVAL,
                            "action": "delete",
                            "memory_id": mem.id,
                            (field_names::STORAGE_BACKEND): "postgres",
                        })),
                    )
                        .into_response();
                }
                Err(e) => return store_err_to_response(e),
            }
        }

        return match app.store.delete(&ctx, &id).await {
            Ok(()) => {
                if crate::audit::is_enabled() {
                    let (namespace, title, tier) = target
                        .as_ref()
                        .map(|m| {
                            (
                                m.namespace.clone(),
                                Some(m.title.clone()),
                                Some(m.tier.to_string()),
                            )
                        })
                        .unwrap_or_else(|| (String::new(), None, None));
                    crate::audit::emit(crate::audit::EventBuilder::new(
                        crate::audit::AuditAction::Delete,
                        crate::audit::actor(
                            &agent_id,
                            crate::audit::synthesis_sources::HTTP_HEADER,
                            None,
                        ),
                        crate::audit::target_memory(id.clone(), namespace, title, tier, None),
                    ));
                }
                // #950 SECURITY-medium (Track A QC sweep, 2026-05-20) —
                // fire subscription dispatch on the postgres delete
                // path. Best-effort: when the target was missing we
                // skip dispatch (no namespace anchor); otherwise emit
                // the canonical `memory_delete` event so
                // K7-style cross-namespace event subscribers get the
                // delete notification on postgres-backed daemons.
                if let Some(ref mem) = target {
                    let mem_owner = mem
                        .metadata
                        .get("agent_id")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    crate::handlers::dispatch_event_postgres(
                        &app,
                        crate::mcp::registry::tool_names::MEMORY_DELETE,
                        &id,
                        &mem.namespace,
                        mem_owner.as_deref(),
                        None,
                    )
                    .await;
                }
                // #3730 / #10843 — the SAL `delete` applied the same namespace
                // retention policy (`inbox_delete_retains`) and `append_only_enabled`.
                let archived = target
                    .as_ref()
                    .is_some_and(|m| crate::visibility::inbox_delete_retains(&m.namespace))
                    || crate::config::append_only_enabled();
                // #9005 / #9087 — the PG delete sends the deletion through
                // the funnel before it returns (pre-fix it never did).
                let deleted_id = target.as_ref().map_or(id.as_str(), |m| m.id.as_str());
                // #9996 — the tombstone is admitted against the row's
                // namespace; an unread row goes only to all-namespaces peers.
                let delete_ns = target.as_ref().map_or_else(
                    crate::federation::outbound_scope::ItemNamespaces::new,
                    |m| crate::federation::outbound_scope::ItemNamespaces::of(&m.id, &m.namespace),
                );
                let mut receipt = json!({"deleted": true, "id": id, "archived": archived});
                if let Err(resp) = crate::handlers::fed_fanout::fanout_into(
                    &app,
                    crate::handlers::fed_fanout::FanoutEffect::Delete(deleted_id, &delete_ns),
                    &mut receipt,
                )
                .await
                {
                    return resp;
                }
                (StatusCode::OK, Json(receipt)).into_response()
            }
            // #8994 — the scoped pre-get decides visibility: a row the
            // caller cannot read answers like an absent id.
            Err(e) => crate::handlers::store_err_to_response_for(
                e,
                crate::handlers::parity::RowVisibility::from_scoped_lookup(target.is_some()),
            ),
        };
    }

    let lock = state.lock().await;
    // Resolve the target memory scoped to rows visible to `caller_for_forensic`
    // (`#10830` `SEC-P2-4`) so probing private IDs/prefixes never leaks existence.
    let target = match db::resolve_id_for_caller(&lock.0, &id, &caller_for_forensic) {
        Ok(Some(m)) => m,
        Ok(None) => {
            return (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response();
        }
        Err(e) => {
            // #962 — typed downcast (was: msg.contains("ambiguous ID
            // prefix")). The substrate emits `StorageError::AmbiguousIdPrefix`
            // wrapped in anyhow; surface 400 with the typed Display body
            // (byte-identical to the legacy bail!() string).
            //
            // SAL-bypass intentional (#961): see `get_memory` for the
            // canonical rationale — `AmbiguousIdPrefix` is sqlite-legacy.
            if matches!(
                e.downcast_ref::<crate::storage::StorageError>(),
                Some(crate::storage::StorageError::AmbiguousIdPrefix { .. })
            ) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": e.to_string()})),
                )
                    .into_response();
            }
            return crate::handlers::errors::handler_error_500(&e);
        }
    };

    // Task 1.9: governance enforcement (delete-side).
    {
        use crate::models::{GovernanceDecision, GovernedAction};
        // #9616 — the one caller resolved at the top of this handler.
        let agent_id = caller_for_forensic.clone();
        let mem_owner = target
            .metadata
            .get("agent_id")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        // #937 SECURITY-high (Track A QC sweep, 2026-05-20) — caller-
        // vs-row-owner gate on DELETE. Pre-fix any caller could delete
        // any memory in the unconfigured-governance default posture
        // because `enforce_governance` returns Allow when no policy is
        // set. Identity-level check is independent of governance —
        // even without a policy, a non-owner cannot delete someone
        // else's row. Mirrors the gate added in #930 for UPDATE +
        // PROMOTE (commit 49739bb46) and #938 / #940 / #939+#941.
        //
        // #954 (Track A QC sweep, 2026-05-20) — delegated to the
        // canonical DRY helper. Inbox carve-out: the recipient of an
        // inbox message (`metadata.target_agent_id`) IS permitted to
        // delete that message after consuming it, per the pre-#954
        // inline behaviour — #3730: ONLY for a row `inbox_delete_retains`
        // archives on delete (the disposition below). The admission is
        // derived from the namespace, never asserted beside it: a bare
        // `true` let a non-owner erase any row addressed to it outside an
        // inbox namespace (pinned by
        // recipient_gate_derived_from_namespace_3730).
        if let Some(resp) = crate::handlers::parity::require_caller_owns_memory(
            &target,
            &agent_id,
            crate::visibility::inbox_delete_retains(&target.namespace),
            crate::identity::owner_stamp::MutationSite::sqlite(
                crate::identity::owner_stamp::funnel::DELETE,
            ),
        ) {
            return resp;
        }
        let payload = json!({"id": target.id, "title": target.title});
        // v0.9.0 G10.1 (#1827) — edge-parse the optional
        // `X-AI-Memory-Capability` header ONCE; inert unless
        // `[capabilities].enabled`.
        let capability = match crate::handlers::capability_from_headers(&headers, &agent_id) {
            Ok(c) => c,
            Err(resp) => return resp,
        };
        // #2356 (W1A6-03) — `pre_governance_decision` presence consult
        // BEFORE the governance decision dispatches (sqlite branch).
        if let Some(resp) = crate::handlers::create::http_pre_governance_decision_gate(
            &target.namespace,
            "delete",
            &agent_id,
            Some(&target.id),
        ) {
            return resp;
        }
        match db::enforce_governance(
            &lock.0,
            GovernedAction::Delete,
            &target.namespace,
            &agent_id,
            Some(&target.id),
            mem_owner.as_deref(),
            &payload,
            capability.as_ref(),
        ) {
            Ok(GovernanceDecision::Allow) => {}
            Ok(GovernanceDecision::Deny(refusal)) => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({"error": crate::governance::deny_message("delete", crate::governance::DenyGate::Governance, &refusal.reason)})),
                )
                    .into_response();
            }
            Ok(GovernanceDecision::Pending(pending_id)) => {
                // v0.6.2 (S34): fan out the new pending delete row so peers
                // see consistent governance queue state.
                let pending_row = db::get_pending_action(&lock.0, &pending_id).ok().flatten();
                // v0.7.0 K4 — surface the new row through the
                // subscription dispatcher (`approval_requested`). See
                // the store-side companion call for rationale.
                crate::subscriptions::dispatch_approval_requested(&lock.0, &pending_id, &lock.1);
                let target_id = target.id.clone();
                drop(lock);
                if let (Some(pa), Some(fed)) = (pending_row.as_ref(), app.federation.as_ref()) {
                    match crate::federation::broadcast_pending_quorum(fed, pa).await {
                        Ok(tracker) => {
                            if let Err(err) = crate::federation::finalise_quorum(&tracker) {
                                // #869 — typed 503 envelope via the shared helper.
                                let payload =
                                    crate::federation::QuorumNotMetPayload::from_err(&err);
                                return crate::handlers::under_replicated_response(&payload);
                            }
                        }
                        Err(err) => {
                            let payload = crate::federation::QuorumNotMetPayload::from_err(&err);
                            return crate::handlers::under_replicated_response(&payload);
                        }
                    }
                }
                return (
                    StatusCode::ACCEPTED,
                    Json(json!({
                        "status": "pending",
                        (field_names::PENDING_ID): pending_id,
                        "reason": crate::errors::msg::GOVERNANCE_REQUIRES_APPROVAL,
                        "action": "delete",
                        "memory_id": target_id,
                    })),
                )
                    .into_response();
            }
            Err(e) => {
                return crate::handlers::errors::governance_error_500(&e);
            }
        }
    }

    // #3730 / #10843 — retention policy by namespace (`inbox_delete_retains`)
    // and `AI_MEMORY_APPEND_ONLY=1`: an inbox message OR any row deleted while
    // append-only is active is archived; `archived` is on the wire so the
    // caller can tell which happened.
    let archived = crate::visibility::inbox_delete_retains(&target.namespace)
        || crate::config::append_only_enabled();
    let delete_outcome = if archived {
        db::delete_archive_first(&lock.0, &target.id)
    } else {
        db::delete(&lock.0, &target.id)
    };
    // v0.6.4-017 — G9 HTTP webhook parity. Fire `memory_delete` after
    // the row is gone (mirrors the MCP pattern at mcp.rs:2227). Snapshot
    // fields come from the pre-delete `target`. Best-effort,
    // fire-and-forget: dispatch does a quick subscriber lookup on the
    // current connection and spawns a thread for the HTTP POST so the
    // response is never blocked. Held inside the lock so the subscriber
    // list query has a connection — release happens after.
    if matches!(delete_outcome, Ok(true)) {
        let details = serde_json::to_value(crate::subscriptions::DeleteEventDetails {
            title: target.title.clone(),
            tier: target.tier.to_string(),
        })
        .ok();
        let owner_aid = target
            .metadata
            .get("agent_id")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        crate::subscriptions::dispatch_event_with_details(
            &lock.0,
            crate::mcp::registry::tool_names::MEMORY_DELETE,
            &target.id,
            &target.namespace,
            owner_aid.as_deref(),
            &lock.1,
            details,
        );
    }
    // Drop DB lock before fanning out — peers POST back to our
    // sync_push and we'd deadlock on the shared Mutex if we held it.
    drop(lock);
    match delete_outcome {
        Ok(true) => {
            // PR-5 (#487) + #10830 (`SEC-P2-4`): attribute the delete audit
            // event to the authenticated caller who performed the delete
            // (matching the PostgreSQL branch), never the victim row owner.
            crate::audit::emit(crate::audit::EventBuilder::new(
                crate::audit::AuditAction::Delete,
                crate::audit::actor(
                    &caller_for_forensic,
                    crate::audit::synthesis_sources::HTTP_HEADER,
                    None,
                ),
                crate::audit::target_memory(
                    target.id.clone(),
                    target.namespace.clone(),
                    Some(target.title.clone()),
                    Some(target.tier.to_string()),
                    None,
                ),
            ));
            // v0.6.0.1: propagate tombstone via sync_push.deletions.
            // #8741 — through the one funnel (pre-fix a broadcast `Err`
            // was a silent 200).
            let mut receipt = json!({"deleted": true, "archived": archived});
            let delete_ns = crate::federation::outbound_scope::ItemNamespaces::of(
                &target.id,
                &target.namespace,
            );
            if let Err(resp) = crate::handlers::fed_fanout::fanout_into(
                &app,
                crate::handlers::fed_fanout::FanoutEffect::Delete(&target.id, &delete_ns),
                &mut receipt,
            )
            .await
            {
                return resp;
            }
            Json(receipt).into_response()
        }
        Ok(false) => (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response(),
        Err(e) => crate::handlers::errors::anyhow_error_response(&e),
    }
}
