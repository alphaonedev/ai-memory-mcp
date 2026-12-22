// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! K10 approval decision DTO, R40 signed-approval gate chokepoint, backend
//! finalisers (SQLite and Postgres), broadcast fan-out, and federation
//! delivery. Private child module of `crate::handlers::approvals`.

use axum::{Json, http::StatusCode, response::IntoResponse};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;

use crate::db;
use crate::handlers::fed_fanout::Produced;
#[cfg(feature = "sal")]
use crate::handlers::store_err_to_response;
use crate::handlers::transport::AppState;
use crate::models::field_names;

/// Wire message for the approve-succeeded-but-execute-failed 500 path.
/// Shared by the sqlite + postgres branches of [`super::approval_decide`] and
/// the legacy governance `approve_pending` handler (#1618) so the
/// surfaces stay byte-identical without scattering the literal
/// (pm-v3.1 no-hardcoded-literals discipline).
pub(crate) const APPROVED_BUT_EXECUTION_FAILED: &str = "approved but execution failed";

/// Body of `POST /api/v1/approvals/{pending_id}`.
#[derive(Debug, Deserialize)]
pub struct ApprovalRequestBody {
    /// `"approve"` or `"deny"`.
    pub decision: crate::approvals::Decision,
    /// `"once"` (default) or `"session"`. `"forever"` deserializes so
    /// the refusal can name it, then [`crate::approvals::honourable_remember`]
    /// rejects the request (#3394).
    #[serde(default = "default_remember")]
    pub remember: crate::approvals::Remember,
    /// #2355 — R40 approver signatures presented on the HTTP wire:
    /// `[{"pubkey":"<b64>","signature":"<b64>"}, …]`. Absent (the default
    /// `Null`) for an ordinary, non-escalated approve. Consulted by the shared
    /// [`crate::approvals::signed::evaluate_signed_approval_gate`] chokepoint.
    #[serde(default)]
    pub approvals: serde_json::Value,
}

fn default_remember() -> crate::approvals::Remember {
    crate::approvals::Remember::Once
}

/// #2634 / CB-24 — record the TRUE governance verdict of a K10 approval
/// decision at the point the authorization gate produced it. The forensic
/// `kind` reflects the REQUESTED decision (approve / deny) while the
/// `verdict` token is the real outcome (`"allow"` / `"refuse"`). Kept in
/// one place so the sqlite + postgres branches emit identical rows.
fn audit_decide_verdict(
    agent_id: &str,
    id: &str,
    requested: crate::approvals::Decision,
    verdict: &str,
) {
    let kind = match requested {
        crate::approvals::Decision::Approve => "approval_decide_approve",
        crate::approvals::Decision::Deny => "approval_decide_deny",
    };
    crate::governance::audit::record_decision(
        agent_id,
        verdict,
        kind,
        "",
        crate::governance::audit::ForensicPayload::new().ident(field_names::PENDING_ID, id),
    );
}

/// #2355 — run the ONE R40 signed-approval chokepoint on an HTTP approve
/// funnel, strictly ABOVE the backend finalizer. Shared by all four HTTP
/// branches (`approval_decide` sqlite + pg, `approve_pending` sqlite + pg) so
/// the gate is enforced identically on every wire surface.
///
/// Returns:
/// - `Ok(guard)` — the gate did not block. `guard` is `Some` only when a signed
///   quorum was MET; the funnel MUST hold it across `execute_pending_action` so
///   the already-approved write is exempt from L1-6 re-escalation exactly once.
/// - `Err(resp)` — a TERMINAL response the funnel returns verbatim: `403`
///   fail-closed when signed approval is required-but-missing / forged /
///   unenrolled, or `202` pending when the quorum is not yet met.
///
/// `namespace_requires` is term (2) of the requirement predicate: sqlite
/// funnels re-derive it from the live rule engine
/// ([`crate::approvals::signed::namespace_requires_signed_approval`]); pg
/// funnels pass `false` and rely on the server-side stored escalation flag
/// (term 1), which fully gates the escalated pending on both backends.
/// `record_quorum_event` chains on the met path here, on EVERY surface —
/// closing the §5.4 audit-spine HTTP hole.
pub(crate) fn run_http_signed_gate<F: Fn(&str)>(
    stored_payload: &serde_json::Value,
    pending_id: &str,
    presented_json: &serde_json::Value,
    namespace_requires: bool,
    audit_verdict: F,
) -> Result<Option<crate::approvals::signed::ExemptionGuard>, axum::response::Response> {
    use crate::approvals::signed::{self, GateVerdict};
    let presented = signed::parse_presented_approvals(presented_json);
    match signed::evaluate_signed_approval_gate(
        stored_payload,
        pending_id,
        crate::approvals::Decision::Approve,
        &presented,
        namespace_requires,
    ) {
        GateVerdict::NotRequired => Ok(None),
        GateVerdict::Approved(quorum) => {
            signed::record_quorum_event(pending_id, crate::approvals::Decision::Approve, &quorum);
            Ok(signed::exemption_guard_for_pending(
                pending_id,
                stored_payload,
            ))
        }
        GateVerdict::Pending {
            distinct,
            threshold,
        } => {
            // #2634 — signatures accepted so far, awaiting quorum.
            audit_verdict("allow");
            Err((
                StatusCode::ACCEPTED,
                Json(json!({
                    "approved": false,
                    "status": "pending",
                    "id": pending_id,
                    (signed::SIGNED_VOTES_FIELD): distinct,
                    (signed::SIGNED_QUORUM_FIELD): threshold,
                    "reason": signed::SIGNED_QUORUM_NOT_YET_MET,
                })),
            )
                .into_response())
        }
        GateVerdict::Refused(e) => {
            // #2634 / #2643 — a rejected signature quorum is a fail-closed refusal.
            audit_verdict("refuse");
            Err((
                StatusCode::FORBIDDEN,
                Json(json!({ "error": signed::signed_approval_rejected(&e) })),
            )
                .into_response())
        }
    }
}

/// SQLite branch of [`super::approval_decide`]. Runs under the `app.db` mutex:
/// R40 signed-approval gate, approver-type gate, optional execution write,
/// broadcast event publication, and federation fan-out.
pub(super) async fn approval_decide_sqlite(
    app: &AppState,
    id: &str,
    agent_id: &str,
    body: &ApprovalRequestBody,
) -> axum::response::Response {
    let lock = app.db.lock().await;
    // Snapshot the pending row before deciding so we can synthesise a
    // permission rule even after the row transitions.
    let pending_snapshot = db::get_pending_action(&lock.0, id).ok().flatten();
    // #8741 (#9152) — the finalised decision (approved?, produced memory)
    // this request must deliver to the peers after the lock drops.
    let mut decided: Option<(bool, Produced)> = None;
    let outcome = match body.decision {
        crate::approvals::Decision::Approve => {
            // #2355 — R40 signed-approval chokepoint, strictly ABOVE the
            // approver-type finalizer. Term (2) re-derives from the live rule
            // engine on this sqlite conn.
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
            let _exemption_guard = match run_http_signed_gate(
                &stored_payload,
                id,
                &body.approvals,
                namespace_requires,
                |v| audit_decide_verdict(agent_id, id, body.decision, v),
            ) {
                Ok(g) => g,
                Err(resp) => return resp,
            };
            // #1796 (5-agent vote 4d3ea1c5) — HTTP approve surface enforces the
            // Human-arm self-approval gate UNCONDITIONALLY regardless of backend
            // (multi-tenant; no process AI_MEMORY_AGENT_ID to key the opt-in on).
            match db::approve_with_approver_type(&lock.0, id, agent_id, db::ApproveSurface::Http) {
                Ok(crate::db::ApproveOutcome::Approved) => {
                    // #2634 — record "allow" BEFORE the execute write below.
                    audit_decide_verdict(agent_id, id, body.decision, "allow");
                    let executed = db::execute_pending_action(&lock.0, id);
                    match executed {
                        Ok(memory_id) => {
                            // #8741 round 1 (F3) — a failed read-back is
                            // Unread (the exact 202), never "nothing produced".
                            let produced = memory_id
                                .as_deref()
                                .filter(|_| Produced::leaves_row(pending_snapshot.as_ref()))
                                .map_or(Produced::Nothing, |mid| {
                                    Produced::from_read(mid, db::get(&lock.0, mid))
                                });
                            decided = Some((true, produced));
                            json!({
                            "approved": true,
                            "id": id,
                            (field_names::DECIDED_BY): agent_id,
                            "executed": true,
                            "memory_id": memory_id,
                            "remember": format!("{:?}", body.remember).to_lowercase(),
                            })
                        }
                        Err(e) => {
                            tracing::error!("execute pending error: {e}");
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(json!({"error": APPROVED_BUT_EXECUTION_FAILED})),
                            )
                                .into_response();
                        }
                    }
                }
                Ok(crate::db::ApproveOutcome::Pending { votes, quorum }) => {
                    // #2634 — the approval vote was accepted (awaiting quorum).
                    audit_decide_verdict(agent_id, id, body.decision, "allow");
                    json!({
                        "approved": false,
                        "status": "pending",
                        "id": id,
                        "votes": votes,
                        "quorum": quorum,
                        "remember": format!("{:?}", body.remember).to_lowercase(),
                    })
                }
                // #1620 — missing pending id is 404 (was 403 via the
                // collapsed Rejected arm; postgres already 404'd).
                Ok(crate::db::ApproveOutcome::NotFound) => {
                    return (
                        axum::http::StatusCode::NOT_FOUND,
                        Json(json!({
                            "error": crate::errors::msg::pending_action_not_found(id),
                        })),
                    )
                        .into_response();
                }
                Ok(crate::db::ApproveOutcome::Rejected(reason)) => {
                    // #2634 / #2643 — governed refusal chains "refuse", not "allow".
                    audit_decide_verdict(agent_id, id, body.decision, "refuse");
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({"error": crate::errors::msg::approve_rejected(reason)})),
                    )
                        .into_response();
                }
                Err(e) => {
                    return crate::handlers::errors::handler_error_500(&e);
                }
            }
        }
        crate::approvals::Decision::Deny => {
            // v1.0.0 #3448 — approver gate on the deny arm, mirroring the
            // approve arm's `db::approve_with_approver_type(.., Http)` above.
            // Pre-fix this reached the raw structural transition, so an
            // HMAC-valid caller could veto ANY tenant's pending action —
            // including their own, which approve refuses.
            match db::reject_with_approver_type(&lock.0, id, agent_id, db::ApproveSurface::Http) {
                Ok(db::RejectOutcome::Rejected) => {
                    // #2634 — explicit deny chains "refuse".
                    audit_decide_verdict(agent_id, id, body.decision, "refuse");
                    decided = Some((false, Produced::Nothing));
                    json!({
                        "rejected": true,
                        "id": id,
                        (field_names::DECIDED_BY): agent_id,
                        "remember": format!("{:?}", body.remember).to_lowercase(),
                    })
                }
                Ok(db::RejectOutcome::NotFound) => {
                    return (
                        StatusCode::NOT_FOUND,
                        Json(json!({"error": crate::errors::msg::PENDING_ACTION_NOT_FOUND_OR_DECIDED})),
                    )
                        .into_response();
                }
                // #3448 — ineligible caller; the pending row is untouched.
                // 403, mirroring the approve arm's `Rejected` response.
                Ok(db::RejectOutcome::Refused(reason)) => {
                    audit_decide_verdict(agent_id, id, body.decision, "refuse");
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({"error": crate::errors::msg::reject_refused(reason)})),
                    )
                        .into_response();
                }
                Err(e) => {
                    return crate::handlers::errors::handler_error_500(&e);
                }
            }
        }
    };
    drop(lock);

    // #9996 — the decision is admitted against the pending action's namespace.
    let pending_ns = pending_snapshot
        .as_ref()
        .map(|p| p.namespace.clone())
        .unwrap_or_default();
    publish_decision_event(id, agent_id, body.decision, body.remember, pending_snapshot);
    deliver_decision(app, id, agent_id, &pending_ns, decided, outcome).await
}

/// #8741 (#9152) — the K10 decide route finalises the same decision as
/// `approve_pending` / `reject_pending`, so it delivers the same effects
/// through the ONE funnel on both backends: `200` with the quorum fields,
/// or the exact `202 quorum_met false`. A vote still awaiting consensus
/// (`decided == None`) finalises nothing and fans out nothing, as on the
/// governance route.
async fn deliver_decision(
    app: &AppState,
    id: &str,
    agent_id: &str,
    namespace: &str,
    decided: Option<(bool, Produced)>,
    mut outcome: serde_json::Value,
) -> axum::response::Response {
    if let Some((approved, produced)) = decided {
        let decision = crate::models::PendingDecision {
            id: id.to_string(),
            approved,
            decider: agent_id.to_string(),
        };
        if let Err(resp) = crate::handlers::fed_fanout::fanout_decision(
            app,
            &decision,
            namespace,
            &produced,
            &mut outcome,
        )
        .await
        {
            return resp;
        }
    }
    Json(outcome).into_response()
}

/// #1618 — postgres branch of [`super::approval_decide`]. Routes the K10
/// decision through the SAL trait so it lands on the real postgres
/// store instead of the scratch sqlite. Mirrors the governance
/// `approve_pending` postgres branch (src/handlers/governance.rs):
/// approve = `governance_approve_with_consensus` +
/// `execute_pending_action`; deny = `reject_with_approver_type`
/// (#3448 — the deny arm is approver-gated exactly like approve; it was
/// `pending_decide(false)`, which asks nothing about who is deciding).
///
/// Response shapes are byte-identical to the sqlite K10 path (same
/// fields, same status codes) — the storage backend is an
/// implementation detail the K10 wire contract does not expose.
#[cfg(feature = "sal")]
pub(super) async fn approval_decide_postgres(
    app: &AppState,
    id: &str,
    agent_id: &str,
    body: &ApprovalRequestBody,
) -> axum::response::Response {
    let ctx = crate::store::CallerContext::for_agent(agent_id.to_string());
    // Snapshot the pending row before deciding so we can synthesise a
    // permission rule even after the row transitions (same rationale
    // as the sqlite branch).
    let pending_snapshot = app.store.get_pending(&ctx, id).await.ok().flatten();
    let remember_label = format!("{:?}", body.remember).to_lowercase();
    let mut decided: Option<(bool, Produced)> = None;
    let outcome = match body.decision {
        crate::approvals::Decision::Approve => {
            // #2355 — R40 signed-approval chokepoint, strictly ABOVE the pg
            // consensus finalizer. Term (2) passes `false` — the pg funnel has
            // no rusqlite rules conn; the server-side stored escalation flag
            // (term 1, read from `get_pending`) fully gates the escalated
            // pending on both backends.
            let stored_payload = pending_snapshot
                .as_ref()
                .map_or(serde_json::Value::Null, |pa| pa.payload.clone());
            let _exemption_guard =
                match run_http_signed_gate(&stored_payload, id, &body.approvals, false, |v| {
                    audit_decide_verdict(agent_id, id, body.decision, v)
                }) {
                    Ok(g) => g,
                    Err(resp) => return resp,
                };
            match app
                .store
                .governance_approve_with_consensus(&ctx, id, agent_id)
                .await
            {
                Ok(crate::store::ApproveOutcome::Approved) => {
                    // #2634 — record "allow" BEFORE the execute write below.
                    audit_decide_verdict(agent_id, id, body.decision, "allow");
                    match app.store.execute_pending_action(&ctx, id).await {
                        Ok(memory_id) => {
                            // #8741 round 1 (F3 / sec-F2) — unfiltered read
                            // (not the approver's visibility), failure is Unread.
                            let produced = match memory_id
                                .as_deref()
                                .filter(|_| Produced::leaves_row(pending_snapshot.as_ref()))
                            {
                                Some(mid) => Produced::from_read(
                                    mid,
                                    crate::handlers::consolidate_federation::store_get_any(
                                        &*app.store,
                                        mid,
                                    )
                                    .await,
                                ),
                                None => Produced::Nothing,
                            };
                            decided = Some((true, produced));
                            json!({
                                "approved": true,
                                "id": id,
                                (field_names::DECIDED_BY): agent_id,
                                "executed": true,
                                "memory_id": memory_id,
                                "remember": remember_label,
                            })
                        }
                        Err(e) => {
                            tracing::error!("approval_decide(postgres): execute pending: {e}");
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(json!({"error": APPROVED_BUT_EXECUTION_FAILED})),
                            )
                                .into_response();
                        }
                    }
                }
                Ok(crate::store::ApproveOutcome::Pending { votes, quorum }) => {
                    // #2634 — the approval vote was accepted (awaiting quorum).
                    audit_decide_verdict(agent_id, id, body.decision, "allow");
                    json!({
                        "approved": false,
                        "status": "pending",
                        "id": id,
                        "votes": votes,
                        "quorum": quorum,
                        "remember": remember_label,
                    })
                }
                Ok(crate::store::ApproveOutcome::Rejected(reason)) => {
                    // #2634 / #2643 — governed refusal chains "refuse", not "allow".
                    audit_decide_verdict(agent_id, id, body.decision, "refuse");
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({"error": crate::errors::msg::approve_rejected(reason)})),
                    )
                        .into_response();
                }
                Err(e) => return store_err_to_response(e),
            }
        }
        crate::approvals::Decision::Deny => {
            // v1.0.0 #3448 — approver gate on the postgres deny arm, the twin
            // of the sqlite branch and of the approve arm above. Pre-fix this
            // reached the raw structural `pending_decide(.., false, ..)`, so
            // any HMAC-valid `X-Agent-Id` principal could veto ANY tenant's
            // pending action — including their own, which approve refuses.
            match app
                .store
                .reject_with_approver_type(&ctx, id, agent_id)
                .await
            {
                Ok(crate::store::RejectOutcome::Rejected) => {
                    // #2634 — explicit deny chains "refuse".
                    audit_decide_verdict(agent_id, id, body.decision, "refuse");
                    decided = Some((false, Produced::Nothing));
                    json!({
                        "rejected": true,
                        "id": id,
                        (field_names::DECIDED_BY): agent_id,
                        "remember": remember_label,
                    })
                }
                Ok(crate::store::RejectOutcome::NotFound) => {
                    return (
                        StatusCode::NOT_FOUND,
                        Json(
                            json!({"error": crate::errors::msg::PENDING_ACTION_NOT_FOUND_OR_DECIDED}),
                        ),
                    )
                        .into_response();
                }
                // #3448 — ineligible caller; the pending row is untouched.
                Ok(crate::store::RejectOutcome::Refused(reason)) => {
                    audit_decide_verdict(agent_id, id, body.decision, "refuse");
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({"error": crate::errors::msg::reject_refused(reason)})),
                    )
                        .into_response();
                }
                Err(e) => return store_err_to_response(e),
            }
        }
    };
    let pending_ns = pending_snapshot
        .as_ref()
        .map(|p| p.namespace.clone())
        .unwrap_or_default();
    publish_decision_event(id, agent_id, body.decision, body.remember, pending_snapshot);
    deliver_decision(app, id, agent_id, &pending_ns, decided, outcome).await
}

/// Shared post-decision fan-out for both storage-backend branches of
/// [`super::approval_decide`]: publish the `ApprovalDecided` event on the
/// process-wide broadcast bus and (for `remember=session`) record the
/// synthetic permission rule. `forever` never reaches here (#3394).
fn publish_decision_event(
    id: &str,
    agent_id: &str,
    decision: crate::approvals::Decision,
    remember: crate::approvals::Remember,
    pending_snapshot: Option<crate::models::PendingAction>,
) {
    let decision_label = match decision {
        crate::approvals::Decision::Approve => "approve",
        crate::approvals::Decision::Deny => "deny",
    };
    let remember_label = match remember {
        crate::approvals::Remember::Once => "once",
        crate::approvals::Remember::Session => "session",
        crate::approvals::Remember::Forever => "forever",
    };
    // Capture the namespace + original requester from the snapshot so
    // the published `ApprovalDecided` event carries enough metadata for
    // the SSE handler's tenant filter (review #628 blocker C2).
    //
    // #869 audit (Category B — safe default): `pending_snapshot` is
    // `None` when the row was decided before we could snapshot it
    // (rare race window). Empty `String` for namespace / requested_by
    // is a documented sentinel the SSE tenant filter treats as
    // "no-tenant" — degrades event visibility, not correctness.
    let evt_namespace = pending_snapshot
        .as_ref()
        .map(|p| p.namespace.clone())
        .unwrap_or_default();
    let evt_requested_by = pending_snapshot
        .as_ref()
        .map(|p| p.requested_by.clone())
        .unwrap_or_default();
    crate::approvals::publish(crate::approvals::ApprovalEvent::ApprovalDecided {
        pending_id: id.to_string(),
        decision: decision_label.to_string(),
        decided_by: agent_id.to_string(),
        remember: remember_label.to_string(),
        namespace: evt_namespace,
        requested_by: evt_requested_by,
    });
    if matches!(remember, crate::approvals::Remember::Session)
        && let Some(snap) = pending_snapshot
    {
        crate::approvals::record_synthetic_rule(crate::approvals::SyntheticPermissionRule {
            action_type: snap.action_type,
            namespace: snap.namespace,
            agent_id: Some(snap.requested_by),
            decision: decision_label.to_string(),
            recorded_at: Utc::now().to_rfc3339(),
        });
    }
}
