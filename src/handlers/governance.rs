// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Governance HTTP handlers — pending-action list / approve / reject.
//!
//! Extracted from [`super::http`] under issue #650 follow-up 2. Wire
//! shape is identical (re-exported from [`super`] so `handlers::list_pending`
//! / `handlers::approve_pending` / `handlers::reject_pending` continue
//! to resolve). The K10 SSE approval stream lives in [`super::approvals`]
//! because it carries its own state (subscriber map).

use crate::handlers::identity_binding::IdentityHeaders;

use crate::models::field_names;
use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use serde::Deserialize;
use serde_json::json;

use crate::db;
use crate::validate;

use super::AppState;
#[cfg(feature = "sal")]
use super::StorageBackend;
#[cfg(feature = "sal")]
use super::store_err_to_response;

#[derive(Deserialize)]
pub struct PendingListQuery {
    #[serde(default)]
    pub status: Option<String>,
    /// Optional namespace filter — S34 uses `?namespace=...&limit=50`.
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default = "default_pending_limit")]
    pub limit: Option<usize>,
}

#[allow(clippy::unnecessary_wraps)]
fn default_pending_limit() -> Option<usize> {
    Some(100)
}

pub async fn list_pending(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Query(p): Query<PendingListQuery>,
) -> impl IntoResponse {
    let limit = p.limit.unwrap_or(100).min(1000);

    // #2096 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the #958 caller-vs-requester post-filter below. Under `enforce`, a
    // shared-key `Claimed` caller forging `X-Agent-Id: <victim>` cannot
    // enumerate the victim's pending governance actions (proposed memory body,
    // requester id, target namespace topology). Inert for zero-config
    // deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "list_pending",
    ) {
        return resp;
    }

    // #958 (security-medium, 2026-05-20) — caller-vs-requester gate.
    // Pre-#958 the handler took NO `headers: HeaderMap`, resolved no
    // caller, and dispatched directly to the underlying list (sqlite
    // `db::list_pending_actions` / postgres
    // `list_pending_actions_via_store`) which themselves take NO
    // `caller` parameter. The K10 SSE handler (`approvals_sse`)
    // already applies the per-#628 tenant filter via
    // `sse_event_visible_to`, but the polling-style HTTP list path
    // was the legacy gap that same issue closed for the SSE channel
    // only. Any HTTP caller could enumerate every pending governance
    // action across every owner + every namespace — leaking the
    // proposed memory body, the requester agent_id, and the target
    // namespace topology.
    //
    // Fix: resolve the caller from `X-Agent-Id` (the same primitive
    // every other handler uses), check the admin role allowlist via
    // the shared `handlers::admin_role::is_admin_caller` predicate
    // (the #957 SHIP-cluster operator-bypass posture), and post-
    // filter the pending list to rows whose `requested_by` matches
    // the resolved caller. Admin callers bypass the filter — the
    // legitimate operator queue-view surface. Non-admin callers see
    // only their OWN pending rows; cross-tenant rows are silently
    // dropped (no enumeration / count leak).
    let header_agent_id = headers
        .get(crate::HEADER_AGENT_ID)
        .and_then(|v| v.to_str().ok());
    let caller = crate::identity::resolve_http_agent_id(None, header_agent_id)
        .unwrap_or_else(|_| crate::identity::sentinels::ANONYMOUS_INVALID.to_string());
    let is_admin = crate::handlers::admin_role::is_admin_caller_trusted(&app, &headers, &caller);

    // v0.7.0 Wave-3 Continuation 5 — postgres-backed daemons read
    // from the `pending_actions` table directly. The full governance
    // pipeline (Phase 20 / Cont 4 chain walk) writes pending rows on
    // both backends; this list path lights them up on the read side
    // so S34's "bob lists pending → approve/reject → charlie sees
    // approved" round-trip works end-to-end on postgres.
    #[cfg(feature = "sal-postgres")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return match crate::store::postgres::list_pending_actions_via_store(
            &app.store,
            p.status.as_deref(),
            p.namespace.as_deref(),
            limit,
        )
        .await
        {
            Ok(items) => {
                // #958 post-filter: drop rows whose `requested_by`
                // does not match the caller, unless the caller is an
                // operator-allowlisted admin. The postgres JSON shape
                // produced by `list_pending_actions_via_store`
                // includes `requested_by` as a top-level string field
                // (see `src/store/postgres.rs::list_pending_actions`).
                let filtered: Vec<serde_json::Value> = if is_admin {
                    items
                } else {
                    items
                        .into_iter()
                        .filter(|row| {
                            row.get(field_names::REQUESTED_BY)
                                .and_then(serde_json::Value::as_str)
                                .is_some_and(|rb| rb == caller)
                        })
                        .collect()
                };
                Json(json!({
                    "count": filtered.len(),
                    "pending": filtered,
                    (field_names::STORAGE_BACKEND): "postgres",
                    (field_names::OWNER_SCOPE): if is_admin { "admin" } else { "caller" },
                }))
                .into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    let lock = app.db.lock().await;
    match db::list_pending_actions(&lock.0, p.status.as_deref(), limit) {
        Ok(items) => {
            // #958 post-filter: drop rows whose `requested_by`
            // does not match the caller, unless the caller is an
            // operator-allowlisted admin. `PendingAction.requested_by`
            // is a plain `String` (see
            // `src/models/namespace.rs::PendingAction`).
            let filtered: Vec<crate::models::PendingAction> = if is_admin {
                items
            } else {
                items
                    .into_iter()
                    .filter(|row| row.requested_by == caller)
                    .collect()
            };
            Json(json!({
                "count": filtered.len(),
                "pending": filtered,
                (field_names::OWNER_SCOPE): if is_admin { "admin" } else { "caller" },
            }))
            .into_response()
        }
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

/// #2634 / CB-24 — record the TRUE governance verdict of a
/// `pending_approve` decision at the point the authorization gate has
/// produced it. `decision` is `"allow"` (approved / vote accepted) or
/// `"refuse"` (self-approval / unregistered-approver rejection). Kept in
/// one place so the postgres + sqlite branches emit identical rows.
fn audit_pending_verdict(agent_id: &str, id: &str, decision: &str) {
    crate::governance::audit::record_decision(
        agent_id,
        decision,
        "pending_approve",
        "",
        crate::governance::audit::ForensicPayload::new().ident(field_names::PENDING_ID, id),
    );
}

#[allow(clippy::too_many_lines)]
pub async fn approve_pending(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
    body_bytes: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::db::ApproveOutcome;
    use crate::models::PendingDecision;
    // S5-C1 (v0.7.0 fix campaign 2026-05-13): privileged governance
    // endpoints MUST verify HMAC. The legacy `api_key_auth` middleware
    // pass-throughs when `api_key` is unset (default!), which means an
    // attacker could approve any pending action by spoofing `X-Agent-Id`.
    // We mirror the K10 SSE handler's posture and require
    // `X-AI-Memory-Signature` on every inbound approve request,
    // regardless of `api_key` configuration. Without a server-wide
    // `[hooks.subscription].hmac_secret`, `verify_approver_bound_hmac`
    // refuses every request — the safe default.
    //
    // #8546: a non-empty body that is not JSON is refused BEFORE the HMAC,
    // so it never spends a signature and is never read as "no approvals".
    // #8563: the refusal writes one forensic row, like the HMAC refusals.
    if let Some(resp) = super::approvals::refuse_non_json_body(
        &headers,
        &body_bytes,
        &id,
        super::approvals::APPROVE_PENDING_ENDPOINT,
    ) {
        return resp;
    }
    if let Err(refusal) = super::approvals::verify_approver_bound_hmac(
        &headers,
        &body_bytes,
        "POST",
        &id,
        headers
            .get(crate::HEADER_AGENT_ID)
            .and_then(|v| v.to_str().ok()),
    ) {
        return refusal.refuse(&headers, &id, super::approvals::APPROVE_PENDING_ENDPOINT);
    }
    // #8495: under `identity_mode = enforce` the approver the signature
    // names must also be the principal the credential is bound to, so one
    // shared secret cannot cast every vote of a consensus quorum.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "approve_pending",
    ) {
        return resp;
    }
    let state = app.db.clone();
    if let Err(e) = validate::validate_id(&id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    let header_agent_id = headers
        .get(crate::HEADER_AGENT_ID)
        .and_then(|v| v.to_str().ok());
    let agent_id = match crate::identity::resolve_http_agent_id(None, header_agent_id) {
        Ok(a) => a,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": crate::errors::msg::invalid("agent_id", e)})),
            )
                .into_response();
        }
    };

    // #2355 — presented R40 approver signatures ride the request body as
    // `{"approvals":[{"pubkey","signature"}, …]}`. Best-effort: an empty /
    // non-JSON body (the ordinary non-escalated approve) yields `Null`, which
    // the chokepoint treats as "no signatures presented".
    let approvals_json: serde_json::Value =
        serde_json::from_slice::<serde_json::Value>(&body_bytes)
            .ok()
            .and_then(|v| v.get("approvals").cloned())
            .unwrap_or(serde_json::Value::Null);

    // #913 + #2634 / CB-24 — admin governance audit. Pre-fix a
    // `record_decision("allow")` fired UNCONDITIONALLY here, BEFORE the
    // `approve_with_approver_type` / consensus gate ran — so a REFUSED
    // approval (self-approval / unregistered approver, #2643) was chained
    // as "allow", a tamper-evident audit lying about the outcome. The
    // verdict is now recorded at the outcome points below via
    // `audit_pending_verdict`: an allowed approval → "allow" (emitted
    // BEFORE the downstream execution write, so #913's approver-identity
    // capture survives an execution error), a refused approval → "refuse".
    // An operational error (NotFound 404 / consensus 500) reaches no
    // governance verdict and so records no verdict row.

    // v0.7.0 Wave-3 Continuation 3 (Phase 20) — postgres-backed approve
    // routes through the FULL governance pipeline:
    // - inheritance-chain walk over `namespace_meta` (with explicit
    //   parent + `/`-derived ancestors, bounded + cycle-safe)
    // - approver_type variations: Human / Agent(required) / Consensus(N)
    // - multi-vote consensus state machine: registered-agent gating,
    //   case-insensitive duplicate-vote dedup, threshold transition
    // - audit emit + structured response envelope (Approved / Pending
    //   with vote count + quorum / Rejected with reason)
    //
    // #8741 (#9152): both arms fan out the decision and the executed
    // memory through the ONE funnel.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        use crate::store::ApproveOutcome as SalOutcome;
        let ctx = crate::store::CallerContext::for_agent(agent_id.clone());
        // #2355 — R40 signed-approval chokepoint, strictly ABOVE the pg
        // consensus finalizer. Term (2) is `false` (no rusqlite rules conn on
        // pg); the server-side stored escalation flag (term 1) gates the
        // escalated pending. The exemption guard is held across execute.
        let pending_snapshot = app.store.get_pending(&ctx, &id).await.ok().flatten();
        let stored_payload = pending_snapshot
            .as_ref()
            .map_or(serde_json::Value::Null, |pa| pa.payload.clone());
        let _exemption_guard = match super::approvals::run_http_signed_gate(
            &stored_payload,
            &id,
            &approvals_json,
            false,
            |v| audit_pending_verdict(&agent_id, &id, v),
        ) {
            Ok(g) => g,
            Err(resp) => return resp,
        };
        return match app
            .store
            .governance_approve_with_consensus(&ctx, &id, &agent_id)
            .await
        {
            Ok(SalOutcome::Approved) => {
                // #2634 — record "allow" BEFORE the execute write below.
                audit_pending_verdict(&agent_id, &id, "allow");
                if crate::audit::is_enabled() {
                    crate::audit::emit(crate::audit::EventBuilder::new(
                        crate::audit::AuditAction::Approve,
                        crate::audit::actor(
                            agent_id.clone(),
                            crate::audit::synthesis_sources::HTTP_HEADER,
                            None,
                        ),
                        crate::audit::target_memory(id.clone(), String::new(), None, None, None),
                    ));
                }
                // v0.7.0 Wave-3 Continuation 5 (S34) — execute the
                // approved action so the memory materialises in the
                // namespace where the cert oracle expects it. Mirrors
                // sqlite's `db::execute_pending_action` for the
                // `store` / `delete` / `promote` action types.
                let executed_id: Option<String> =
                    match app.store.execute_pending_action(&ctx, &id).await {
                        Ok(eid) => eid,
                        Err(e) => {
                            tracing::warn!(
                                "approve_pending: execute_pending_action failed for {id}: {e}"
                            );
                            None
                        }
                    };
                // #8741 (#9152) — fan out the decision AND the produced
                // memory exactly as the SQLite arm does, through the ONE
                // funnel; no PostgreSQL write path returns before it.
                // #8741 round 1 (F3 / sec-F2) — unfiltered read (not the
                // approver's visibility); a failed read-back is Unread.
                let produced_mem = match executed_id
                    .as_deref()
                    .filter(|_| super::fed_fanout::Produced::leaves_row(pending_snapshot.as_ref()))
                {
                    Some(mid) => super::fed_fanout::Produced::from_read(
                        mid,
                        super::consolidate_federation::store_get_any(&*app.store, mid).await,
                    ),
                    None => super::fed_fanout::Produced::Nothing,
                };
                let mut body = json!({
                    "approved": true,
                    "id": id,
                    (field_names::DECIDED_BY): agent_id,
                    "executed": executed_id.is_some(),
                    "memory_id": executed_id,
                    (field_names::STORAGE_BACKEND): "postgres",
                });
                let decision = PendingDecision {
                    id: id.clone(),
                    approved: true,
                    decider: agent_id.clone(),
                };
                // #9996 — admitted against the pending action's namespace.
                let pending_ns = pending_snapshot
                    .as_ref()
                    .map_or("", |p| p.namespace.as_str());
                match super::fed_fanout::fanout_decision(
                    &app,
                    &decision,
                    pending_ns,
                    &produced_mem,
                    &mut body,
                )
                .await
                {
                    Ok(()) => Json(body).into_response(),
                    Err(resp) => resp,
                }
            }
            Ok(SalOutcome::Pending { votes, quorum }) => {
                // #2634 — the approval vote was accepted (awaiting quorum).
                audit_pending_verdict(&agent_id, &id, "allow");
                (
                    StatusCode::ACCEPTED,
                    Json(json!({
                        "approved": false,
                        "status": "pending",
                        "id": id,
                        "votes": votes,
                        "quorum": quorum,
                        "reason": crate::errors::msg::CONSENSUS_NOT_REACHED,
                        (field_names::STORAGE_BACKEND): "postgres",
                    })),
                )
                    .into_response()
            }
            Ok(SalOutcome::Rejected(reason)) => {
                // #2634 / #2643 — governed refusal chains "refuse", not "allow".
                audit_pending_verdict(&agent_id, &id, "refuse");
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({"error": crate::errors::msg::approve_rejected(reason)})),
                )
                    .into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    let lock = state.lock().await;
    // #2355 — R40 signed-approval chokepoint, strictly ABOVE the approver-type
    // finalizer. Term (2) re-derives from the live rule engine on this sqlite
    // conn; the exemption guard is held across execute below.
    let pending_snapshot = db::get_pending_action(&lock.0, &id).ok().flatten();
    let stored_payload = pending_snapshot
        .as_ref()
        .map_or(serde_json::Value::Null, |pa| pa.payload.clone());
    let namespace_requires = pending_snapshot.as_ref().is_some_and(|pa| {
        crate::approvals::signed::namespace_requires_signed_approval(
            &lock.0,
            &pa.requested_by,
            &pa.namespace,
        )
    });
    let _exemption_guard = match super::approvals::run_http_signed_gate(
        &stored_payload,
        &id,
        &approvals_json,
        namespace_requires,
        |v| audit_pending_verdict(&agent_id, &id, v),
    ) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    // #1796 (5-agent vote 4d3ea1c5) — the HTTP surface enforces the Human-arm
    // self-approval reject + registered-approver requirement UNCONDITIONALLY
    // (it is multi-tenant via per-request X-Agent-Id and sets no process
    // AI_MEMORY_AGENT_ID, so the storage-layer env opt-in would never fire).
    match db::approve_with_approver_type(&lock.0, &id, &agent_id, db::ApproveSurface::Http) {
        Ok(ApproveOutcome::Approved) => {
            // #2634 — record "allow" BEFORE the execute write below.
            audit_pending_verdict(&agent_id, &id, "allow");
            match db::execute_pending_action(&lock.0, &id) {
                Ok(memory_id) => {
                    // v0.6.2 (S34): fan out the decision AND the resulting
                    // memory so approve on one node makes the governed write
                    // visible on every peer. Drop the DB lock before any
                    // outbound HTTP.
                    // #8741 round 1 (F3) — a failed read-back is Unread.
                    let produced_mem = memory_id
                        .as_deref()
                        .filter(|_| {
                            super::fed_fanout::Produced::leaves_row(pending_snapshot.as_ref())
                        })
                        .map_or(super::fed_fanout::Produced::Nothing, |mid| {
                            super::fed_fanout::Produced::from_read(mid, db::get(&lock.0, mid))
                        });
                    drop(lock);
                    // #8741 (#9152) — the decision and the produced memory
                    // through the ONE funnel, as on the PostgreSQL arm.
                    let decision = PendingDecision {
                        id: id.clone(),
                        approved: true,
                        decider: agent_id.clone(),
                    };
                    let mut body = json!({
                        "approved": true,
                        "id": id,
                        (field_names::DECIDED_BY): agent_id,
                        "executed": true,
                        "memory_id": memory_id,
                    });
                    match super::fed_fanout::fanout_decision(
                        &app,
                        &decision,
                        pending_snapshot
                            .as_ref()
                            .map_or("", |p| p.namespace.as_str()),
                        &produced_mem,
                        &mut body,
                    )
                    .await
                    {
                        Ok(()) => Json(body).into_response(),
                        Err(resp) => resp,
                    }
                }
                Err(e) => {
                    tracing::error!("execute pending error: {e}");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"error": super::approvals::APPROVED_BUT_EXECUTION_FAILED})),
                    )
                        .into_response()
                }
            }
        }
        Ok(ApproveOutcome::Pending { votes, quorum }) => {
            // #2634 — the approval vote was accepted (awaiting quorum).
            audit_pending_verdict(&agent_id, &id, "allow");
            (
                StatusCode::ACCEPTED,
                Json(json!({
                    "approved": false,
                    "status": "pending",
                    "id": id,
                    "votes": votes,
                    "quorum": quorum,
                    "reason": crate::errors::msg::CONSENSUS_NOT_REACHED,
                })),
            )
                .into_response()
        }
        // #1620 — missing pending id is 404, matching the postgres
        // branch's StoreError::NotFound mapping (was 403 Rejected).
        Ok(ApproveOutcome::NotFound) => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": crate::errors::msg::pending_action_not_found(&id),
            })),
        )
            .into_response(),
        Ok(ApproveOutcome::Rejected(reason)) => {
            // #2634 / #2643 — governed refusal chains "refuse", not "allow".
            audit_pending_verdict(&agent_id, &id, "refuse");
            (
                StatusCode::FORBIDDEN,
                Json(json!({"error": crate::errors::msg::approve_rejected(reason)})),
            )
                .into_response()
        }
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

pub async fn reject_pending(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
    body_bytes: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::models::PendingDecision;
    // S5-C1 (v0.7.0 fix campaign 2026-05-13): parity with approve_pending.
    // Legacy reject endpoint MUST verify HMAC for the same reason — an
    // unsigned reject is just as dangerous (denial-of-service against
    // governance state, write-amplifies pending row churn).
    //
    // #8546: same body-shape refusal as approve, BEFORE the HMAC.
    // #8563: and the same one forensic row.
    if let Some(resp) = super::approvals::refuse_non_json_body(
        &headers,
        &body_bytes,
        &id,
        super::approvals::REJECT_PENDING_ENDPOINT,
    ) {
        return resp;
    }
    if let Err(refusal) = super::approvals::verify_approver_bound_hmac(
        &headers,
        &body_bytes,
        "POST",
        &id,
        headers
            .get(crate::HEADER_AGENT_ID)
            .and_then(|v| v.to_str().ok()),
    ) {
        return refusal.refuse(&headers, &id, super::approvals::REJECT_PENDING_ENDPOINT);
    }
    // #8495: under `identity_mode = enforce` the approver the signature
    // names must also be the principal the credential is bound to, so one
    // shared secret cannot cast every vote of a consensus quorum.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "reject_pending",
    ) {
        return resp;
    }
    let state = app.db.clone();
    if let Err(e) = validate::validate_id(&id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    let header_agent_id = headers
        .get(crate::HEADER_AGENT_ID)
        .and_then(|v| v.to_str().ok());
    let agent_id = match crate::identity::resolve_http_agent_id(None, header_agent_id) {
        Ok(a) => a,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": crate::errors::msg::invalid("agent_id", e)})),
            )
                .into_response();
        }
    };

    // #913 (security-medium / SOC2, 2026-05-19) — admin governance audit.
    // Reject is the privileged-gate denial path; mirror approve so both
    // outcomes appear in the forensic chain BEFORE the storage write.
    crate::governance::audit::record_decision(
        &agent_id,
        "refuse",
        "pending_reject",
        "",
        crate::governance::audit::ForensicPayload::new().ident(field_names::PENDING_ID, &id),
    );

    // v0.7.0 Wave-3 Continuation 2 (Phase 11) — postgres-backed reject.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_agent(agent_id.clone());
        // v1.0.0 #3448 — approver gate, the twin of the `approve_pending`
        // postgres branch above. Pre-fix this called the raw structural
        // `pending_decide(.., false, ..)`, which asks nothing about WHO is
        // deciding, so any `X-Agent-Id` principal — including the requester,
        // whom approve refuses — could veto any other tenant's queued action.
        // #9996 — the pending action's namespace, read before the reject
        // so the decision fan-out is admitted against it.
        let pending_ns = app
            .store
            .get_pending(&ctx, &id)
            .await
            .ok()
            .flatten()
            .map(|p| p.namespace)
            .unwrap_or_default();
        return match app
            .store
            .reject_with_approver_type(&ctx, &id, &agent_id)
            .await
        {
            Ok(crate::store::RejectOutcome::Rejected) => {
                if crate::audit::is_enabled() {
                    crate::audit::emit(crate::audit::EventBuilder::new(
                        crate::audit::AuditAction::Reject,
                        crate::audit::actor(
                            agent_id.clone(),
                            crate::audit::synthesis_sources::HTTP_HEADER,
                            None,
                        ),
                        crate::audit::target_memory(id.clone(), String::new(), None, None, None),
                    ));
                }
                // #8741 (#9152) — the reject travels to the peers as the
                // same `pending_decisions` entry the SQLite arm sends.
                let mut body = json!({
                    "rejected": true,
                    "id": id,
                    (field_names::DECIDED_BY): agent_id,
                    (field_names::STORAGE_BACKEND): "postgres",
                });
                let decision = PendingDecision {
                    id: id.clone(),
                    approved: false,
                    decider: agent_id.clone(),
                };
                match super::fed_fanout::fanout_decision(
                    &app,
                    &decision,
                    &pending_ns,
                    &super::fed_fanout::Produced::Nothing,
                    &mut body,
                )
                .await
                {
                    Ok(()) => Json(body).into_response(),
                    Err(resp) => resp,
                }
            }
            Ok(crate::store::RejectOutcome::NotFound) => (
                StatusCode::NOT_FOUND,
                Json(json!({"error": crate::errors::msg::PENDING_ACTION_NOT_FOUND_OR_DECIDED})),
            )
                .into_response(),
            // #3448 — the CALLER is not an eligible approver; the pending row
            // is untouched. 403, mirroring the approve-side `Rejected` arm.
            Ok(crate::store::RejectOutcome::Refused(reason)) => (
                StatusCode::FORBIDDEN,
                Json(json!({"error": crate::errors::msg::reject_refused(reason)})),
            )
                .into_response(),
            Err(e) => store_err_to_response(e),
        };
    }

    let lock = state.lock().await;
    // v1.0.0 #3448 — approver gate, matching the `approve_pending` sqlite
    // branch above: `ApproveSurface::Http` enforces UNCONDITIONALLY because
    // this surface is multi-tenant via per-request X-Agent-Id and sets no
    // process AI_MEMORY_AGENT_ID, so the storage-layer env opt-in would never
    // fire here.
    // #9996 — the pending action's namespace, read before the reject.
    let pending_ns = db::get_pending_action(&lock.0, &id)
        .ok()
        .flatten()
        .map(|p| p.namespace)
        .unwrap_or_default();
    match db::reject_with_approver_type(&lock.0, &id, &agent_id, db::ApproveSurface::Http) {
        Ok(db::RejectOutcome::Rejected) => {
            drop(lock);
            // v0.6.2 (S34) / #8741 (#9152): fan out the reject through the
            // ONE funnel so peers converge and the receipt carries quorum.
            let decision = PendingDecision {
                id: id.clone(),
                approved: false,
                decider: agent_id.clone(),
            };
            let mut body = json!({"rejected": true, "id": id, (field_names::DECIDED_BY): agent_id});
            match super::fed_fanout::fanout_decision(
                &app,
                &decision,
                &pending_ns,
                &super::fed_fanout::Produced::Nothing,
                &mut body,
            )
            .await
            {
                Ok(()) => Json(body).into_response(),
                Err(resp) => resp,
            }
        }
        Ok(db::RejectOutcome::NotFound) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": crate::errors::msg::PENDING_ACTION_NOT_FOUND_OR_DECIDED})),
        )
            .into_response(),
        // #3448 — ineligible caller; the pending row is untouched. 403,
        // mirroring the approve-side `Rejected` arm.
        Ok(db::RejectOutcome::Refused(reason)) => (
            StatusCode::FORBIDDEN,
            Json(json!({"error": crate::errors::msg::reject_refused(reason)})),
        )
            .into_response(),
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}
