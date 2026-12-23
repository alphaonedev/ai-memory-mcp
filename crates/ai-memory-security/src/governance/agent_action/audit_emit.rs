// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Forensic JSONL and `signed_events` emission helpers for agent-action checks.

use super::types::{AgentAction, Decision, GOVERNANCE_CHECK_EVENT_TYPE, decision_wire_parts};
use crate::signed_events::{self as se, append_signed_event, payload_hash};
use anyhow::{Context, Result};
use rusqlite::Connection;
use serde::Serialize;

/// #3647 — the forensic commitment preimage: the same `{action, decision}`
/// object [`emit_check_event`] hashes into `signed_events.payload_hash`, so
/// one preimage backs both records. Held in memory only; never written.
#[derive(Serialize)]
struct ForensicActionContent<'a> {
    action: &'a AgentAction,
    decision: &'a Decision,
}

/// v0.7.0 #697 — translate a `(action, decision)` into the forensic
/// log shape and emit. No-op unless the sink is up (#3647: decision rows are
/// written whenever it is, screened, like integrity rows).
pub(super) fn emit_forensic_decision(agent_id: &str, action: &AgentAction, decision: &Decision) {
    if !crate::governance::audit::is_enabled() {
        return;
    }
    let (decision_str, rule_id) = match decision {
        Decision::Allow => ("allow", ""),
        Decision::Refuse { rule_id, .. } => ("refuse", rule_id.as_str()),
        Decision::Warn { rule_id, .. } => ("warn", rule_id.as_str()),
        Decision::Escalate { rule_id, .. } => ("escalate", rule_id.as_str()),
    };
    // #3647: the action's fields and the decision's reason reach the signed
    // JSONL only as a keyed commitment; identity and outcome stay readable.
    let emitted = crate::governance::audit::ForensicPayload::content(&ForensicActionContent {
        action,
        decision,
    })
    .and_then(|payload| {
        crate::governance::audit::try_record_decision(
            agent_id,
            decision_str,
            action.kind(),
            rule_id,
            payload,
        )
    });
    if let Err(error) = emitted {
        tracing::error!(
            target: crate::governance::audit::AUDIT_TRACE_TARGET,
            "forensic: emission failed: {error}"
        );
    }
}

/// Append a `governance.check` row to `signed_events`. Helper so
/// every exit point in [`check_agent_action`] is symmetric (audit
/// chain is otherwise lossy on the Refuse short-circuit path).
pub(super) fn emit_check_event(
    conn: &Connection,
    agent_id: &str,
    action: &AgentAction,
    decision: &Decision,
    policy: &crate::governance::policy_version::PolicyVersion,
) -> Result<()> {
    // #3818 (5-agent vote `4d3ea1c5`, #3818 comments 5774193216 + 5774241939) —
    // under an ENGAGED record-stop the `governance.check` row is a record-plane
    // mutation, so it is SKIPPED and the verdict CONTINUES: this helper never
    // returns `Err` for the stop (its `:1277`-class caller takes `?`, so an `Err`
    // would make `check_agent_action` FAIL under stop — the delist shape the vote
    // gave zero votes, and one a harness reads as tool-unavailable-proceed). The
    // gate lives INSIDE the emitter so BOTH funnels — `check_agent_action_cached`
    // and `gate_read` (search / get / list / recall once a read rule exists) —
    // and any future caller are covered at the class. It cannot wedge resume:
    // this is a governance helper, not the primitive; it is not on the B7
    // allowlist, and resume appends through `append_attestation_sqlite` ->
    // `append_signed_event`, never through here. Stated cost, intended: the
    // judge-signed `GovernanceVerdict` (`maybe_emit_governance_verdict`, opt-in)
    // is suppressed with the row — it is a record-plane artefact too. The
    // forensic-file emit (`emit_forensic_decision`) is the CALLER's and stays
    // LIVE, so an operator keeps visibility during the window. The gap is
    // counted + WARNed so it is visible, never silent. An INDETERMINATE gate
    // (#3877: chain unreadable) fails CLOSED on the write the same way.
    match se::record_stop_gate::gate_l1_write_conn(conn) {
        Ok(()) => {}
        Err(se::record_stop_gate::WriteGateError::RecordStopped { issued_by, scope }) => {
            crate::metrics::inc_governance_check_audit_suppressed();
            tracing::warn!(
                target: crate::governance::GOVERNANCE_RULES_TRACE_TARGET,
                agent_id,
                kind = action.kind(),
                issued_by = %issued_by,
                scope = %scope,
                "#3818: governance.check audit row SUPPRESSED under record-stop \
                 (verdict returned; forensic emit live; resume clears)"
            );
            return Ok(());
        }
        Err(se::record_stop_gate::WriteGateError::AuditTrailUnavailable { .. }) => {
            // #4465 — the flat audit trail failed under
            // AI_MEMORY_REQUIRE_AUDIT_TRAIL (#4400): the gate refuses every
            // record-plane write in this process, this signed row included.
            crate::metrics::inc_governance_check_audit_suppressed();
            tracing::warn!(
                target: crate::governance::GOVERNANCE_RULES_TRACE_TARGET,
                agent_id,
                kind = action.kind(),
                "#4465: governance.check audit row SUPPRESSED — the flat audit trail \
                 is not recording and {} is set (verdict returned; forensic emit \
                 live; clears when the trail records again)",
                crate::audit::REQUIRE_AUDIT_TRAIL_ENV
            );
            return Ok(());
        }
        Err(e) => {
            crate::metrics::inc_governance_check_audit_suppressed();
            tracing::warn!(
                target: crate::governance::GOVERNANCE_RULES_TRACE_TARGET,
                agent_id,
                kind = action.kind(),
                error = %e,
                "#3818: governance.check audit row SUPPRESSED — record-stop state \
                 indeterminate, failing closed on the write (verdict returned)"
            );
            return Ok(());
        }
    }
    // Canonical representation: serialize {action, decision} as a
    // stable JSON object and hash it. A future format-agility
    // change recomputes the hash over a different canonical
    // encoding without touching the call sites.
    let canonical = serde_json::json!({
        "action": action,
        "decision": decision,
    });
    let bytes =
        serde_json::to_vec(&canonical).context("emit_check_event: serialize canonical payload")?;
    let hash = payload_hash(&bytes);
    // v0.9.0 G9 (#1826) — RECORDER-sign FIRST with the distinct recorder role
    // key (over the domain-separated preimage), falling back to the daemon
    // signer on `None`, then to the legacy unsigned posture. With NO recorder
    // key enrolled `try_sign_recorder_payload` returns `None`, so the row is
    // byte-identical to the pre-G9 daemon-signed / unsigned output. The
    // `governance.check` row carries no bound cause (`cause_hash: None`), so
    // the recorder preimage folds `None` — C1 cause-fold machinery preserved.
    let (signature, attest_level) =
        match crate::governance::audit::try_sign_recorder_payload(&hash, None) {
            Some((sig, level)) => (Some(sig), level.to_string()),
            None => match crate::governance::daemon_signer::sign(
                crate::governance::daemon_signer::DaemonDomain::Governance,
                &hash,
            ) {
                Some((sig, level)) => (Some(sig), level.to_string()),
                None => (
                    None,
                    crate::models::AttestLevel::Unsigned.as_str().to_string(),
                ),
            },
        };
    let event = crate::signed_events::SignedEvent {
        id: uuid::Uuid::new_v4().to_string(),
        agent_id: agent_id.to_string(),
        event_type: GOVERNANCE_CHECK_EVENT_TYPE.to_string(),
        payload_hash: hash,
        signature,
        attest_level,
        timestamp: chrono::Utc::now().to_rfc3339(),
        ..crate::signed_events::SignedEvent::default()
    };
    append_signed_event(conn, &event).context("emit_check_event: append_signed_event")?;
    // C4 (#1826) — emit a JUDGE-signed GovernanceVerdict on EVERY governed
    // verdict (allow AND block) when a judge key is enrolled. Fire-and-forget:
    // a failure NEVER fails the audit append. Opt-in: no judge key → no-op
    // (byte-identical legacy).
    maybe_emit_governance_verdict(conn, agent_id, action, decision, policy);
    Ok(())
}

/// v0.9.0 G9 (#1826) — emit a judge-signed `GovernanceVerdict` checkpoint for
/// `(action, decision)` if a judge key is enrolled. Fire-and-forget wrapper.
fn maybe_emit_governance_verdict(
    conn: &Connection,
    agent_id: &str,
    action: &AgentAction,
    decision: &Decision,
    policy: &crate::governance::policy_version::PolicyVersion,
) {
    if let Err(e) = try_emit_governance_verdict(conn, agent_id, action, decision, policy) {
        tracing::warn!("governance verdict checkpoint emission failed (swallowed): {e:#}");
    }
}

/// Fallible core of [`maybe_emit_governance_verdict`]. No-op (`Ok`) when no
/// judge signing key is enrolled.
fn try_emit_governance_verdict(
    conn: &Connection,
    agent_id: &str,
    action: &AgentAction,
    decision: &Decision,
    pv: &crate::governance::policy_version::PolicyVersion,
) -> Result<()> {
    let Some(keypair) = crate::governance::audit::load_judge_signing_key()? else {
        return Ok(()); // opt-in: no judge key enrolled → no-op.
    };
    let (verdict, rule_id, reason) = decision_wire_parts(decision);
    let action_bytes = action.canonical_bytes()?;
    let action_hash = crate::governance::audit::action_hash_hex(&action_bytes);
    let now = chrono::Utc::now().timestamp();
    // v0.9.0 §25.3 S4 (F-41) — bind the governance policy version that
    // evaluated this verdict. #4044: `pv` was read in the SAME snapshot as the
    // evaluated rules (see `RuleEngine::load_for_action_attributed`); it is
    // NOT re-read here, because a signed rule change committed between the
    // evaluation and this point would otherwise be attributed a verdict it
    // never produced. The governance rules DB is always the sqlite `conn`
    // (Postgres ships no governance_rules table), on all backends.
    let cp = crate::governance::audit::build_signed_verdict_checkpoint(
        agent_id,
        action.kind(),
        &action_hash,
        verdict,
        rule_id,
        reason,
        pv.seq,
        &pv.digest_hex(),
        now,
        &keypair,
    )?;
    se::checkpoint_sql::insert_l1_gated(conn, &cp)
        .context("insert governance verdict checkpoint")?;
    Ok(())
}
