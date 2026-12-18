// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory pending` subcommand execution.

use super::types::{PendingAction, PendingArgs, parse_cli_approvals};
use crate::cli::CliOutput;
use crate::cli::helpers::id_short;
use crate::models::field_names;
use crate::{db, identity, validate};
use anyhow::Result;
use std::path::Path;

/// `pending` handler.
pub fn run_pending(
    db_path: &Path,
    args: PendingArgs,
    json_out: bool,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let conn = db::open(db_path)?;
    match args.action {
        PendingAction::List { status, limit } => {
            let items = db::list_pending_actions(&conn, status.as_deref(), limit)?;
            if json_out {
                writeln!(
                    out.stdout,
                    "{}",
                    serde_json::json!({"count": items.len(), "pending": items})
                )?;
            } else if items.is_empty() {
                writeln!(out.stdout, "no pending actions")?;
            } else {
                for item in &items {
                    writeln!(
                        out.stdout,
                        "[{}] {} ns={} action={} by={} ({})",
                        id_short(&item.id),
                        item.status,
                        item.namespace,
                        item.action_type,
                        item.requested_by,
                        item.requested_at
                    )?;
                }
                writeln!(out.stdout, "{} pending action(s)", items.len())?;
            }
        }
        PendingAction::Approve { id, approvals } => {
            use db::ApproveOutcome;
            validate::validate_id(&id)?;
            let agent = identity::resolve_agent_id(cli_agent_id, None)?;

            // #2991/#2355 — the CLI approve funnel routes through the SAME R40
            // signed-approval chokepoint as MCP + the four HTTP funnels, strictly
            // ABOVE the `approve_with_approver_type` + `execute_pending_action`
            // finalizer below. This is load-bearing on the CLI specifically: the
            // one-shot CLI process INTENTIONALLY does not install the
            // `GOVERNANCE_PRE_WRITE` execute-time backstop (operator-as-actor —
            // see `daemon_runtime::run` sqlite bootstrap), so this funnel gate is
            // the ONLY thing between a single operator and an unsigned
            // approve+execute of an escalation-routed (`requires_signed_approval`)
            // pending — exactly the unilateral single-operator approval R40
            // exists to stop. A rusqlite conn is in hand, so BOTH requirement
            // terms are supplied: the stored escalation flag AND the live
            // rule-engine namespace re-derivation.
            let snapshot = db::get_pending_action(&conn, &id)?;
            let stored_payload = snapshot
                .as_ref()
                .map_or(serde_json::Value::Null, |pa| pa.payload.clone());
            let namespace_requires = snapshot.as_ref().is_some_and(|pa| {
                crate::approvals::signed::namespace_requires_signed_approval(
                    &conn,
                    &pa.requested_by,
                    &pa.namespace,
                )
            });
            let presented = parse_cli_approvals(&approvals)?;
            // Single-use execution exemption, armed only on a MET signed quorum
            // and held across `execute_pending_action` (a no-op net on the CLI's
            // hook-less process, but kept identical to the other funnels).
            let mut _exemption_guard = None;
            match crate::approvals::signed::evaluate_signed_approval_gate(
                &stored_payload,
                &id,
                crate::approvals::Decision::Approve,
                &presented,
                namespace_requires,
            ) {
                crate::approvals::signed::GateVerdict::NotRequired => {}
                crate::approvals::signed::GateVerdict::Approved(quorum) => {
                    crate::approvals::signed::record_quorum_event(
                        &id,
                        crate::approvals::Decision::Approve,
                        &quorum,
                    );
                    _exemption_guard =
                        crate::approvals::signed::exemption_guard_for_pending(&id, &stored_payload);
                    // Quorum met — fall through to the approver-type finalizer.
                }
                crate::approvals::signed::GateVerdict::Pending {
                    distinct,
                    threshold,
                } => {
                    // Signatures accepted so far, m-of-n quorum not yet met.
                    if json_out {
                        writeln!(
                            out.stdout,
                            "{}",
                            serde_json::json!({
                                "approved": false,
                                "status": "pending",
                                "id": id,
                                (crate::approvals::signed::SIGNED_VOTES_FIELD): distinct,
                                (crate::approvals::signed::SIGNED_QUORUM_FIELD): threshold,
                                "reason": crate::approvals::signed::SIGNED_QUORUM_NOT_YET_MET,
                            })
                        )?;
                    } else {
                        writeln!(
                            out.stdout,
                            "signed approval recorded: {id} ({distinct}/{threshold} signers, \
                             quorum not yet met)"
                        )?;
                    }
                    return Ok(());
                }
                crate::approvals::signed::GateVerdict::Refused(e) => {
                    // Fail closed: missing-when-required / forged / unenrolled.
                    // `bail!` gives a clean refusal + nonzero exit (anyhow main),
                    // and — unlike `process::exit` — is unit-testable.
                    return Err(anyhow::anyhow!(
                        crate::approvals::signed::signed_approval_rejected(&e)
                    ));
                }
            }

            // #1796 (5-agent vote 4d3ea1c5) — CLI is operator-as-actor (single
            // operator); keep the Human-arm gate on the AI_MEMORY_AGENT_ID opt-in.
            match db::approve_with_approver_type(
                &conn,
                &id,
                &agent,
                db::ApproveSurface::LocalOperator,
            )? {
                ApproveOutcome::Approved => {
                    let executed = db::execute_pending_action(&conn, &id)?;
                    if json_out {
                        writeln!(
                            out.stdout,
                            "{}",
                            serde_json::json!({
                                "approved": true,
                                "id": id,
                                (field_names::DECIDED_BY): agent,
                                "executed": true,
                                "memory_id": executed,
                            })
                        )?;
                    } else {
                        writeln!(out.stdout, "approved + executed: {id} (by {agent})")?;
                    }
                }
                ApproveOutcome::Pending { votes, quorum } => {
                    if json_out {
                        writeln!(
                            out.stdout,
                            "{}",
                            serde_json::json!({
                                "approved": false,
                                "status": "pending",
                                "id": id,
                                "votes": votes,
                                "quorum": quorum,
                                "reason": crate::errors::msg::CONSENSUS_NOT_REACHED,
                            })
                        )?;
                    } else {
                        writeln!(
                            out.stdout,
                            "approval recorded: {id} ({votes}/{quorum} consensus, not yet met)"
                        )?;
                    }
                }
                // #1620 — typed not-found (was a Rejected string).
                ApproveOutcome::NotFound => {
                    anyhow::bail!(crate::errors::msg::pending_action_not_found(&id));
                }
                ApproveOutcome::Rejected(reason) => {
                    writeln!(
                        out.stderr,
                        "{}",
                        crate::errors::msg::approve_rejected(&reason)
                    )?;
                    std::process::exit(1);
                }
            }
        }
        PendingAction::Reject { id } => {
            validate::validate_id(&id)?;
            let agent = identity::resolve_agent_id(cli_agent_id, None)?;
            // v1.0.0 #3448 — approver gate, same posture as the CLI approve arm
            // above (#1796): CLI is operator-as-actor (single operator), so the
            // Human-arm gate stays on the AI_MEMORY_AGENT_ID opt-in and the lone
            // operator is never self-locked out of vetoing their own queue.
            // Pre-fix this reached the raw structural transition, so under the
            // multi-agent opt-in the requester could veto their own action while
            // `approve` refused them.
            match db::reject_with_approver_type(
                &conn,
                &id,
                &agent,
                db::ApproveSurface::LocalOperator,
            )? {
                db::RejectOutcome::Rejected => {}
                db::RejectOutcome::NotFound => {
                    writeln!(
                        out.stderr,
                        "pending action not found or already decided: {id}"
                    )?;
                    std::process::exit(1);
                }
                // `bail!` (not `process::exit`) so the refusal is a clean
                // nonzero exit via anyhow main AND unit-testable, matching the
                // #1620 `ApproveOutcome::NotFound` arm's rationale above.
                db::RejectOutcome::Refused(reason) => {
                    anyhow::bail!(crate::errors::msg::reject_refused(&reason));
                }
            }
            if json_out {
                writeln!(
                    out.stdout,
                    "{}",
                    serde_json::json!({"rejected": true, "id": id, (field_names::DECIDED_BY): agent})
                )?;
            } else {
                writeln!(out.stdout, "rejected: {id} (by {agent})")?;
            }
        }
    }
    Ok(())
}
