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
use crate::models::Tier;
use crate::validate;

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;
#[cfg(feature = "sal")]
use crate::handlers::store_err_to_response;

#[allow(clippy::too_many_lines)]
pub async fn promote_memory(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let state = app.db.clone();
    if let Err(e) = validate::validate_id(&id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    // #2044 (#2032-A / H1 IDOR) — per-agent-key identity gate.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "promote_memory",
    ) {
        return resp;
    }
    // #10830 (`S3-P1-1`) — HTTP `POST /api/v1/memories/{id}/promote` presents
    // no caller Ed25519 signature; refuse under `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1`
    // / `asi-hard`.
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
    // #1924 (CWE-288) — consult the PRE-PROMOTE enforcement gate before the
    // tier-promotion write (HTTP parity with the MCP gate).
    // #2390 (N9) — the promoted row's namespace (see the `pre_delete` note).
    let promote_namespaces = crate::handlers::create::resolve_pre_event_namespaces(
        &app,
        &headers,
        std::slice::from_ref(&id),
    )
    .await;
    if let Some(resp) = crate::handlers::create::http_pre_event_gate(
        crate::hooks::HookEvent::PrePromote,
        promote_namespaces,
        json!({ "id": id }),
    ) {
        return resp;
    }
    // #1623 — optional JSON body `{"target_tier": "mid"|"long"}`,
    // closing the MCP/HTTP parity gap (#831 added the param on MCP;
    // the HTTP route read no body and silently jumped to long even
    // when a caller supplied one). Empty body preserves the
    // historical highest-reachable-tier default. Validation mirrors
    // the MCP handler's wording.
    let target_tier = if body.is_empty() {
        Tier::Long
    } else {
        const MAX_PROMOTE_BODY_BYTES: usize = 64 * 1024;
        if body.len() > MAX_PROMOTE_BODY_BYTES {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({"error": "promote body exceeds size limit"})),
            )
                .into_response();
        }
        let parsed: serde_json::Value = match Json::<serde_json::Value>::from_bytes(&body) {
            Ok(Json(v)) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": format!("invalid promote body JSON: {}", e.body_text())})),
                )
                    .into_response();
            }
        };
        match parsed.get("target_tier").and_then(|v| v.as_str()) {
            None => Tier::Long,
            Some("short") => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "target_tier 'short' is not a valid promote target (would be a downgrade)"})),
                )
                    .into_response();
            }
            Some(other) => match Tier::from_str(other) {
                Some(t) => t,
                None => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": format!("target_tier must be one of 'mid' or 'long' (got '{other}')")})),
                    )
                        .into_response();
                }
            },
        }
    };

    // v0.7.0 Wave-3 Continuation 5 (state-flake / S16+S49) — postgres-
    // backed daemons resolve the memory through the SAL trait so a
    // freshly-stored row promotes correctly across daemon restart.
    // Without this branch the handler reaches into the scratch SQLite
    // db (`:memory:` in test, stale on droplet after disposable DB
    // reset) and returns 404 — the documented Wave 4 R2 flake.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let agent_id = match crate::handlers::caller_identity::http_caller(&headers) {
            Ok(caller) => caller,
            Err(refusal) => return refusal,
        };
        // v0.9.0 G10.1 (#1827) — edge-parse the optional
        // `X-AI-Memory-Capability` header ONCE into the caller context;
        // inert unless `[capabilities].enabled`.
        let capability = match crate::handlers::capability_from_headers(&headers, &agent_id) {
            Ok(c) => c,
            Err(resp) => return resp,
        };
        let ctx = crate::store::CallerContext::for_agent(&agent_id).with_capability(capability);
        // F-A2A1.4 (#700, S16/S49) — bounded retry on NotFound. A
        // freshly-stored row that travelled through a read replica or
        // is still settling in WAL flush can briefly return
        // NotFound from the SAL `get`. The 22-failure triage (memory
        // 9ffaa55d) classified this as Bucket-A: the row exists, the
        // promote handler just races the visibility window. Retry up
        // to 4 times with bounded backoff (5/10/15/20 ms — 50 ms
        // total) before surfacing 404 — well below the 2 s daemon
        // p99 SLO and dwarfed by typical store-side replication
        // latency. See `get_with_visibility_retry` for the helper.
        let target =
            match crate::handlers::http::get_with_visibility_retry(app.store.as_ref(), &ctx, &id)
                .await
            {
                Ok(m) => m,
                Err(crate::store::StoreError::NotFound { .. }) => {
                    return (StatusCode::NOT_FOUND, Json(json!({"error": "not found"})))
                        .into_response();
                }
                Err(e) => return store_err_to_response(e),
            };

        // F-A2A1.2 (#700) — governance enforcement on the postgres promote
        // path. Mirrors the sqlite gate at line ~2169 below: an `owner`
        // policy on the namespace standard denies a non-owner promote
        // (403); an `approve`-level policy queues a pending action (202).
        // The postgres branch previously skipped this gate, letting any
        // caller promote a row to `long` tier regardless of namespace
        // governance.
        {
            use crate::models::GovernanceDecision;
            let memory_owner = target
                .metadata
                .get("agent_id")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let payload = json!({"id": target.id});
            // #2356 (W1A6-03) — `pre_governance_decision` presence consult
            // BEFORE the governance decision dispatches (postgres branch).
            if let Some(resp) = crate::handlers::create::http_pre_governance_decision_gate(
                &target.namespace,
                "promote",
                &agent_id,
                Some(&target.id),
            ) {
                return resp;
            }
            match app
                .store
                .enforce_governance_action(
                    crate::store::GovernedAction::Promote,
                    &target.namespace,
                    &agent_id,
                    Some(&target.id),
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
                        Json(json!({"error": crate::governance::deny_message("promote", crate::governance::DenyGate::Governance, &refusal.reason)})),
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
                            "action": "promote",
                            "memory_id": target.id,
                            (field_names::STORAGE_BACKEND): "postgres",
                        })),
                    )
                        .into_response();
                }
                Err(e) => return store_err_to_response(e),
            }
        }

        let patch = crate::store::UpdatePatch {
            tier: Some(target_tier),
            ..Default::default()
        };
        return match app.store.update(&ctx, &target.id, patch).await {
            Ok(()) => {
                // F-A2A1.4 (#700, S16/S49) — post-promote federation
                // fanout on the postgres branch. Mirrors the sqlite
                // path at lines ~2406-2417: after a successful local
                // tier-update, re-fetch the row to capture the new
                // tier + cleared expiry (#1626 — the trait update's
                // tier→long arm now clears `expires_at` in SQL, so
                // this re-fetch genuinely observes the clear) and
                // broadcast via
                // `broadcast_store_quorum` so peers' projections of
                // the same memory inherit the tier ladder. Without
                // this, a `notify` recipient on peer-B still sees the
                // row at its pre-promote tier and a recall against
                // `tier=long` on peer-B silently misses it.
                //
                // Failure handling: fanout failures surface as
                // `202 Accepted` + `quorum_met:false` mirroring sqlite. The local
                // tier update has already committed — per ADR-0001
                // we do NOT roll back the local commit on quorum
                // failure; the sync daemon's eventual-consistency
                // loop catches stragglers.
                let mut receipt = json!({
                    "promoted": true,
                    "id": target.id,
                    "tier": Tier::Long.as_str(),
                    (field_names::STORAGE_BACKEND): "postgres",
                });
                // #8741 — the one funnel; a failed read-back is the exact
                // 202, never a silent skip of the fan-out.
                let fanned = match app.store.get(&ctx, &target.id).await {
                    Ok(m) => {
                        crate::handlers::fed_fanout::fanout_into(
                            &app,
                            crate::handlers::fed_fanout::FanoutEffect::Store(&m),
                            &mut receipt,
                        )
                        .await
                    }
                    Err(_) => crate::handlers::fed_fanout::readback_failed(&app, &target.id),
                };
                if let Err(resp) = fanned {
                    return resp;
                }
                // #950 SECURITY-medium (Track A QC sweep, 2026-05-20)
                // — fire subscription dispatch on the postgres promote
                // path. Mirrors `memory_promote` on the sqlite branch.
                let mem_owner = target
                    .metadata
                    .get("agent_id")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                crate::handlers::dispatch_event_postgres(
                    &app,
                    crate::mcp::registry::tool_names::MEMORY_PROMOTE,
                    &target.id,
                    &target.namespace,
                    mem_owner.as_deref(),
                    None,
                )
                .await;
                Json(receipt).into_response()
            }
            Err(crate::store::StoreError::NotFound { .. }) => {
                (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    let agent_id = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    let lock = state.lock().await;
    // Resolve prefix if exact ID not found — scoped to rows visible to `agent_id`
    // (`#10830` `SEC-P2-4`) so probing private IDs/prefixes never leaks existence.
    let target = match db::resolve_id_for_caller(&lock.0, &id, &agent_id) {
        Ok(Some(mem)) => mem,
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
    // Task 1.9: governance enforcement (promote-side).
    {
        use crate::models::{GovernanceDecision, GovernedAction};
        let mem_owner = target
            .metadata
            .get("agent_id")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        // #930 SECURITY-high (Track A P9, 2026-05-20) — caller-owner
        // gate on PROMOTE. Pre-fix Bob could promote Alice's row from
        // `short`→`long` (changing the TTL semantics on her row) when
        // no namespace governance standard was set, because
        // enforce_governance defaults to Allow on absent policy. The
        // ownership check is identity-level, not governance-level —
        // even without a namespace policy, a non-owner cannot promote
        // someone else's row. Mirrors the UPDATE gate added in the
        // same campaign.
        //
        // #954 (Track A QC sweep, 2026-05-20) — delegated to the
        // canonical DRY helper at `parity::require_caller_owns_memory`.
        // Inbox carve-out disabled: the inbox target should not be
        // able to promote / TTL-change the sender's row.
        if let Some(resp) = crate::handlers::parity::require_caller_owns_memory(
            &target,
            &agent_id,
            false,
            crate::identity::owner_stamp::MutationSite::sqlite(
                crate::identity::owner_stamp::funnel::PROMOTE,
            ),
        ) {
            return resp;
        }
        let payload = json!({"id": target.id});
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
            "promote",
            &agent_id,
            Some(&target.id),
        ) {
            return resp;
        }
        match db::enforce_governance(
            &lock.0,
            GovernedAction::Promote,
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
                    Json(json!({"error": crate::governance::deny_message("promote", crate::governance::DenyGate::Governance, &refusal.reason)})),
                )
                    .into_response();
            }
            Ok(GovernanceDecision::Pending(pending_id)) => {
                // v0.6.2 (S34): fan out the new pending promote row too.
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
                        "action": "promote",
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

    let resolved_id = target.id.clone();
    match db::update(
        &lock.0,
        &resolved_id,
        None,
        None,
        Some(&target_tier),
        None,
        None,
        None,
        None,
        None,
        None,
    ) {
        Ok((true, _)) => {
            // #1623 — only a LONG landing clears expiry (long is
            // permanent); a mid landing keeps the row's live 7-day
            // TTL, matching the MCP handler's semantics.
            if matches!(target_tier, Tier::Long) {
                if let Err(e) = lock.0.execute(
                    "UPDATE memories SET expires_at = NULL WHERE id = ?1",
                    rusqlite::params![resolved_id],
                ) {
                    tracing::error!("promote clear expiry failed: {e}");
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
                    )
                        .into_response();
                }
            }
            // v0.6.0.1: fan out the promoted memory so peers pick up the
            // new tier + cleared expiry via insert_if_newer's newer-wins merge.
            let promoted_mem = db::get(&lock.0, &resolved_id).ok().flatten();
            // v0.6.4-017 — G9 HTTP webhook parity. Fire `memory_promote`
            // (tier mode — HTTP only does tier promotion, MCP also does
            // vertical). Mirrors mcp.rs:2369 pattern.
            let owner_aid = target
                .metadata
                .get("agent_id")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let details = serde_json::to_value(crate::subscriptions::PromoteEventDetails {
                mode: "tier".to_string(),
                tier: Some(target_tier.as_str().to_string()),
                to_namespace: None,
                clone_id: None,
            })
            .ok();
            crate::subscriptions::dispatch_event_with_details(
                &lock.0,
                crate::mcp::registry::tool_names::MEMORY_PROMOTE,
                &resolved_id,
                &target.namespace,
                owner_aid.as_deref(),
                &lock.1,
                details,
            );
            drop(lock);
            // #8741 — the one funnel (pre-fix a broadcast `Err` or a failed
            // read-back was a silent 200).
            let mut receipt =
                json!({"promoted": true, "id": resolved_id, "tier": Tier::Long.as_str()});
            let fanned = match promoted_mem.as_ref() {
                Some(m) => {
                    crate::handlers::fed_fanout::fanout_into(
                        &app,
                        crate::handlers::fed_fanout::FanoutEffect::Store(m),
                        &mut receipt,
                    )
                    .await
                }
                None => crate::handlers::fed_fanout::readback_failed(&app, &resolved_id),
            };
            if let Err(resp) = fanned {
                return resp;
            }
            Json(receipt).into_response()
        }
        Ok((false, _)) => {
            (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response()
        }
        Err(e) => crate::handlers::errors::anyhow_error_response(&e),
    }
}
