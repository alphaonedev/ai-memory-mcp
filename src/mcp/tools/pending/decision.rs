// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pending approve/reject execution, signed-approval gating, and governance
//! decision recording helpers for [`super`].

use crate::db;
use crate::models::field_names;
use serde_json::{Value, json};

/// Wrapper around the JSON response payload produced by
/// [`execute_pending_approve`] and [`execute_pending_reject`].
///
/// Keeps the extracted helpers from adding new legacy JSON-value string-error
/// signatures (QUAL-6) while keeping caller-facing errors as `String`
/// propagated via `?` into the enclosing MCP handlers.
pub(super) struct DecisionPayload(pub(super) Value);

/// v0.7 K10 — record a synthetic rule + publish on the approval bus
/// for an MCP-side approve/reject. Mirrors the HTTP-side hook in
/// `handlers::approval_decide` so the three transports stay
/// behaviourally identical.
pub(super) fn record_mcp_decision(
    conn: &rusqlite::Connection,
    pending_id: &str,
    decided_by: &str,
    decision_label: &str,
    remember: crate::approvals::Remember,
) {
    let pa = crate::db::get_pending_action(conn, pending_id)
        .ok()
        .flatten();
    let remember_label = match remember {
        crate::approvals::Remember::Once => "once",
        crate::approvals::Remember::Session => "session",
        crate::approvals::Remember::Forever => "forever",
    };
    // Carry the originating namespace + requester onto the bus so the
    // K10 SSE handler can scope this decision to the right tenant
    // (review #628 blocker C2). Snapshot may be absent if the row was
    // already swept; the SSE filter treats empty fields as "no tenant
    // hint" and falls back to the subscriber's K9 policy.
    let evt_namespace = pa.as_ref().map(|p| p.namespace.clone()).unwrap_or_default();
    let evt_requested_by = pa
        .as_ref()
        .map(|p| p.requested_by.clone())
        .unwrap_or_default();
    crate::approvals::publish(crate::approvals::ApprovalEvent::ApprovalDecided {
        pending_id: pending_id.to_string(),
        decision: decision_label.to_string(),
        decided_by: decided_by.to_string(),
        remember: remember_label.to_string(),
        namespace: evt_namespace,
        requested_by: evt_requested_by,
    });
    if matches!(remember, crate::approvals::Remember::Session)
        && let Some(snap) = pa
    {
        crate::approvals::record_synthetic_rule(crate::approvals::SyntheticPermissionRule {
            action_type: snap.action_type,
            namespace: snap.namespace,
            agent_id: Some(snap.requested_by),
            decision: decision_label.to_string(),
            recorded_at: chrono::Utc::now().to_rfc3339(),
        });
    }
}

/// #2634 / CB-24 — record the TRUE governance verdict of an MCP
/// `pending_approve` decision at the point its authorization gate
/// produced it. `decision` is `"allow"` (approved / vote accepted) or
/// `"refuse"` (self-approval / unregistered-approver / rejected-signature
/// refusal). Mirrors the HTTP `audit_pending_verdict` row shape.
pub(super) fn audit_pending_verdict(agent_id: &str, id: &str, decision: &str) {
    crate::governance::audit::record_decision(
        agent_id,
        decision,
        "pending_approve",
        "",
        crate::governance::audit::ForensicPayload::new().ident(field_names::PENDING_ID, id),
    );
}

/// v1.0.0 #3388 — the reject twin of [`audit_pending_verdict`]. Same row
/// shape, `pending_reject` resource. Attributed to the RESOLVED caller, never
/// to an id the request asserted.
pub(super) fn audit_reject_verdict(agent_id: &str, id: &str) {
    crate::governance::audit::record_decision(
        agent_id,
        "refuse",
        "pending_reject",
        "",
        crate::governance::audit::ForensicPayload::new().ident(field_names::PENDING_ID, id),
    );
}

/// Execute the post-parameter-validation stages of `handle_pending_approve`:
/// R40 signed-approval quorum verification, approver-eligibility gate,
/// action execution, audit verdict emission, and bus publication.
pub(super) fn execute_pending_approve(
    conn: &rusqlite::Connection,
    id: &str,
    agent_id: &str,
    remember: crate::approvals::Remember,
    presented: &[crate::approvals::signed::SignedApproval],
) -> Result<DecisionPayload, String> {
    use crate::db::ApproveOutcome;

    // #913 + #2634 / CB-24 — admin governance audit. Pre-fix a
    // `record_decision("allow")` fired UNCONDITIONALLY here, BEFORE the
    // R40 signed-approval gate + the `approve_with_approver_type` /
    // consensus gate below — so a REFUSED approval (self-approval /
    // unregistered approver #2643, or a rejected signature quorum) was
    // chained as "allow", a tamper-evident audit lying about the outcome.
    // The verdict is recorded at the outcome points below via
    // `audit_pending_verdict`: approved / vote-accepted → "allow"
    // (emitted BEFORE the downstream execution write so #913's
    // approver-identity capture survives an execution error), a refused
    // approval → "refuse". Operational errors (NotFound / storage) reach
    // no verdict and record no verdict row.

    // R40 (#1957) — human-key-signed approval gate. When the pending action was
    // routed from a typed escalation (`requires_signed_approval`) OR the caller
    // presents approver signatures, an m-of-n Ed25519 signature quorum over
    // enrolled operator/approver keys MUST be met before the underlying approve
    // proceeds. Back-compat: an ordinary (non-escalated) pending with no
    // signatures skips this gate entirely.
    // #2355 — route this funnel through the ONE pure chokepoint
    // (`evaluate_signed_approval_gate`) so MCP + the four HTTP branches enforce
    // the R40 gate identically. The verdict sits strictly ABOVE the
    // `approve_with_approver_type` + `execute_pending_action` finalizer below.
    let signed_snapshot = db::get_pending_action(conn, id)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("get_pending_action", e))?;
    // Term (2) of the requirement predicate — re-derive from the live rule
    // engine (server-side; PURE, no audit emit) so a payload whose escalation
    // flag was stripped is still gated.
    let namespace_requires = signed_snapshot.as_ref().is_some_and(|pa| {
        crate::approvals::signed::namespace_requires_signed_approval(
            conn,
            &pa.requested_by,
            &pa.namespace,
        )
    });
    let gate_payload = signed_snapshot
        .as_ref()
        .map_or(serde_json::Value::Null, |pa| pa.payload.clone());
    // Single-use execution exemption — armed only when a signed quorum is MET,
    // held across `execute_pending_action` so the already-approved write is not
    // re-escalated by the L1-6 producer. Bound to this pending's content CID.
    let mut _exemption_guard = None;
    match crate::approvals::signed::evaluate_signed_approval_gate(
        &gate_payload,
        id,
        crate::approvals::Decision::Approve,
        presented,
        namespace_requires,
    ) {
        crate::approvals::signed::GateVerdict::NotRequired => {}
        crate::approvals::signed::GateVerdict::Approved(quorum) => {
            crate::approvals::signed::record_quorum_event(
                id,
                crate::approvals::Decision::Approve,
                &quorum,
            );
            _exemption_guard =
                crate::approvals::signed::exemption_guard_for_pending(id, &gate_payload);
            // Quorum met — fall through to the existing approve + execute path.
        }
        crate::approvals::signed::GateVerdict::Pending {
            distinct,
            threshold,
        } => {
            // #2634 — signatures accepted so far, awaiting quorum.
            audit_pending_verdict(agent_id, id, "allow");
            return Ok(DecisionPayload(json!({
                "approved": false,
                "status": "pending",
                "id": id,
                (crate::approvals::signed::SIGNED_VOTES_FIELD): distinct,
                (crate::approvals::signed::SIGNED_QUORUM_FIELD): threshold,
                "reason": crate::approvals::signed::SIGNED_QUORUM_NOT_YET_MET,
            })));
        }
        crate::approvals::signed::GateVerdict::Refused(e) => {
            // #2634 / #2643 — a rejected signature quorum is a refusal.
            audit_pending_verdict(agent_id, id, "refuse");
            return Err(crate::approvals::signed::signed_approval_rejected(&e));
        }
    }

    // #1796 (5-agent vote 4d3ea1c5) — MCP/stdio is the single-operator surface;
    // keep the Human-arm gate on the AI_MEMORY_AGENT_ID opt-in (an unconditional
    // reject-self would self-lock the lone operator approving their own action).
    match db::approve_with_approver_type(conn, id, agent_id, db::ApproveSurface::LocalOperator)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("approve_with_approver_type", e))?
    {
        ApproveOutcome::Approved => {
            // #2634 — record "allow" BEFORE the execute write below.
            audit_pending_verdict(agent_id, id, "allow");
            // Task 1.10: auto-execute the queued action on final approval.
            let executed = db::execute_pending_action(conn, id).map_err(|e| {
                crate::mcp::error_text::mcp_foreign_err("execute_pending_action", e)
            })?;
            record_mcp_decision(conn, id, agent_id, "approve", remember);
            Ok(DecisionPayload(json!({
                "approved": true,
                "id": id,
                (field_names::DECIDED_BY): agent_id,
                "executed": true,
                "memory_id": executed,
                "remember": match remember {
                    crate::approvals::Remember::Once => "once",
                    crate::approvals::Remember::Session => "session",
                    crate::approvals::Remember::Forever => "forever",
                },
            })))
        }
        ApproveOutcome::Pending { votes, quorum } => {
            // #2634 — the approval vote was accepted (awaiting quorum).
            audit_pending_verdict(agent_id, id, "allow");
            Ok(DecisionPayload(json!({
                "approved": false,
                "status": "pending",
                "id": id,
                "votes": votes,
                "quorum": quorum,
                "reason": crate::errors::msg::CONSENSUS_NOT_REACHED,
            })))
        }
        // #1620 — typed not-found (was a Rejected string). Operational
        // not-found reaches no governance verdict → no verdict row.
        ApproveOutcome::NotFound => Err(crate::errors::msg::pending_action_not_found(id)),
        ApproveOutcome::Rejected(reason) => {
            // #2634 / #2643 — governed refusal chains "refuse", not "allow".
            audit_pending_verdict(agent_id, id, "refuse");
            Err(crate::errors::msg::approve_rejected(reason))
        }
    }
}

/// Execute the post-parameter-validation stages of `handle_pending_reject`:
/// forensic audit emission, approver-eligibility gate, and bus publication.
pub(super) fn execute_pending_reject(
    conn: &rusqlite::Connection,
    id: &str,
    agent_id: &str,
    remember: crate::approvals::Remember,
) -> Result<DecisionPayload, String> {
    // #913 (security-medium / SOC2, 2026-05-19) — admin governance audit.
    // Reject is the privileged-gate denial; mirror approve so both
    // outcomes appear in the forensic chain BEFORE the storage write.
    // #3388 — this fires for EVERY reject attempt that got as far as a
    // resolved caller, so an INELIGIBLE veto attempt is auditable too, keyed
    // on the resolved governance subject rather than a wire-chosen id.
    audit_reject_verdict(agent_id, id);

    // v1.0.0 #3388 — approver-eligibility gate. Pre-fix this called
    // `db::decide_pending_action(.., false, ..)` DIRECTLY, with no gate at all:
    // any tenant — including the requester, whom `memory_pending_approve`
    // explicitly refuses — could veto any tenant's queued action, and with
    // `remember` write a synthetic DENY rule off the back of it. Reject now
    // runs the SAME `evaluate_approver_eligibility` predicate approve runs,
    // under the SAME `LocalOperator` posture (#1796): armed by the
    // `AI_MEMORY_AGENT_ID` multi-agent opt-in, inert for the lone operator in
    // the trust-all default so they are not self-locked out of their own queue.
    match db::reject_with_approver_type(conn, id, agent_id, db::ApproveSurface::LocalOperator)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("reject_with_approver_type", e))?
    {
        db::RejectOutcome::Rejected => {}
        // Operational not-found (absent or already decided) — contract text
        // unchanged from pre-#3388.
        db::RejectOutcome::NotFound => {
            return Err(format!("pending action not found or already decided: {id}"));
        }
        // The CALLER is not an eligible approver. The pending action is
        // untouched and still `pending`; no synthetic rule is recorded.
        db::RejectOutcome::Refused(reason) => {
            return Err(crate::errors::msg::reject_refused(&reason));
        }
    }
    record_mcp_decision(conn, id, agent_id, "deny", remember);
    Ok(DecisionPayload(json!({
        "rejected": true,
        "id": id,
        "decided_by": agent_id,
        "remember": match remember {
            crate::approvals::Remember::Once => "once",
            crate::approvals::Remember::Session => "session",
            crate::approvals::Remember::Forever => "forever",
        },
    })))
}
