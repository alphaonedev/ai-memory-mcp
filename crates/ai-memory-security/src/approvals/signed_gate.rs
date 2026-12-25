// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! R40 (#2991/#2355) — escalation routing, audit emission, and the pure
//! signed-approval gate chokepoint.
//!
//! Imports only from `super::eligibility` and `super::signed_quorum` so the
//! `approvals` module graph remains strictly acyclic.

use super::eligibility::Decision;
use super::signed_quorum::{QuorumError, QuorumMet, SignedApproval, verify_quorum_from_env};

/// Pending-payload metadata key stamped on a pending action that was
/// routed from a typed
/// [`Decision::Escalate`](crate::governance::agent_action::Decision::Escalate)
/// and therefore REQUIRES a signed (human-key / m-of-n) approval before it
/// can proceed.
pub const REQUIRES_SIGNED_APPROVAL_KEY: &str = "requires_signed_approval";
/// Pending-payload metadata key carrying the governance rule id that
/// escalated the action.
pub const ESCALATED_FROM_RULE_KEY: &str = "escalated_from_rule";
/// Pending-payload metadata key carrying the human-readable escalation
/// reason.
pub const ESCALATION_REASON_KEY: &str = "escalation_reason";

/// Parse presented approver signatures from an `approvals` JSON array
/// (`[{"pubkey":"<b64>","signature":"<b64>"}, …]`). Shared by every approve
/// funnel — MCP (`params["approvals"]`) and the HTTP branches (request-body
/// `approvals`) — so the wire contract is one place. Non-array / malformed
/// entries yield an empty slice (the gate then fails closed when signatures
/// are REQUIRED).
#[must_use]
pub fn parse_presented_approvals(approvals: &serde_json::Value) -> Vec<SignedApproval> {
    let Some(arr) = approvals.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|entry| {
            let pubkey = entry.get("pubkey").and_then(serde_json::Value::as_str)?;
            let signature = entry.get("signature").and_then(serde_json::Value::as_str)?;
            let suite_id = match entry.get("suite_id") {
                None | Some(serde_json::Value::Null) => {
                    crate::identity::suite::SUITE_TAG_ED25519_SHA256
                }
                Some(v) => v.as_u64()?,
            };
            Some(SignedApproval {
                signer_pubkey_b64: pubkey.to_string(),
                signature_b64: signature.to_string(),
                suite_id,
            })
        })
        .collect()
}

/// Whether a pending action's payload was routed from a typed escalation
/// and therefore requires a signed approval.
#[must_use]
pub fn pending_requires_signed_approval(payload: &serde_json::Value) -> bool {
    payload
        .get(REQUIRES_SIGNED_APPROVAL_KEY)
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

/// Pure L1 escalation payload handed to an [`EscalationDeferrer`] so
/// `approvals` (L1) never references `storage::escalation_deferral` (L3).
#[derive(Debug, Clone)]
pub struct EscalationIntent {
    /// The pending id the queue write will use.
    pub pending_id: String,
    /// The governed action the pending replays.
    pub action: crate::models::GovernedAction,
    /// The escalated write's namespace.
    pub namespace: String,
    /// The memory the action targets, when any.
    pub memory_id: Option<String>,
    /// The escalated write's author.
    pub requested_by: String,
    /// The escalating rule (logs only).
    pub rule_id: String,
    /// The enriched pending payload (`requires_signed_approval` + escalation provenance).
    pub payload: serde_json::Value,
}

/// Port implemented by L3 `storage::escalation_deferral` to defer or queue an
/// [`EscalationIntent`] without violating the L1->L3 layering boundary.
pub trait EscalationDeferrer {
    /// Defer or immediately queue `intent` on `conn`.
    ///
    /// # Errors
    /// Propagates the storage error from queueing or deferring the pending action.
    fn defer_or_queue(
        &self,
        conn: &rusqlite::Connection,
        intent: EscalationIntent,
    ) -> anyhow::Result<()>;
}

/// Route a typed governance
/// [`Decision::Escalate`](crate::governance::agent_action::Decision::Escalate)
/// to the approval gate via `deferrer`: queue a `pending_actions` row whose
/// payload is stamped [`REQUIRES_SIGNED_APPROVAL_KEY`] so the escalated op
/// cannot proceed until a signed (human-key / m-of-n) approval quorum is met.
///
/// The escalation `rule_id` + `reason` are folded into the pending payload
/// so an operator inspecting the queue sees WHY the op was escalated.
/// Returns the new pending action id.
///
/// # Errors
///
/// Propagates the storage error from queueing the pending action.
#[expect(
    clippy::too_many_arguments,
    reason = "matches route_escalation_to_approval_gate plus injected EscalationDeferrer port"
)]
pub fn route_escalation_to_approval_gate_with(
    deferrer: &dyn EscalationDeferrer,
    conn: &rusqlite::Connection,
    action: crate::models::GovernedAction,
    namespace: &str,
    memory_id: Option<&str>,
    requested_by: &str,
    payload: &serde_json::Value,
    rule_id: &str,
    reason: &str,
) -> anyhow::Result<String> {
    // Fold the escalation provenance + the signed-approval requirement into
    // the pending payload. A non-object payload is wrapped so the metadata
    // keys always have an object to live on.
    let mut enriched = if payload.is_object() {
        payload.clone()
    } else {
        serde_json::json!({ "payload": payload.clone() })
    };
    if let Some(obj) = enriched.as_object_mut() {
        obj.insert(
            REQUIRES_SIGNED_APPROVAL_KEY.to_string(),
            serde_json::Value::Bool(true),
        );
        obj.insert(
            ESCALATED_FROM_RULE_KEY.to_string(),
            serde_json::Value::String(rule_id.to_string()),
        );
        obj.insert(
            ESCALATION_REASON_KEY.to_string(),
            serde_json::Value::String(reason.to_string()),
        );
    }
    // #4116 — when THIS thread holds a write transaction on the same
    // database (the L1-6 hook fires from inside a write funnel and queues on
    // its OWN connection), an INSERT here would wait out `busy_timeout`
    // behind that lock and fail SQLITE_BUSY: refused and never queued.
    // Defer it to that transaction instead; it lands on the funnel's own
    // connection the moment the transaction ends.
    let pending_id = uuid::Uuid::new_v4().to_string();
    let intent = EscalationIntent {
        pending_id: pending_id.clone(),
        action,
        namespace: namespace.to_string(),
        memory_id: memory_id.map(str::to_string),
        requested_by: requested_by.to_string(),
        rule_id: rule_id.to_string(),
        payload: enriched,
    };
    // #8662 - never into a LEAKED frame: the caller would be handed a
    // pending id with no row.
    deferrer.defer_or_queue(conn, intent)?;
    Ok(pending_id)
}

/// Emit a signed, chained `approval_quorum_met` event into the audit chain
/// (`signed_events`) recording the distinct approver signers that satisfied
/// the m-of-n gate. The chaining + per-row signature come from the audit
/// subsystem (per-row signed only when a daemon audit key is enrolled — the
/// same posture as every other audit row); the operator approval
/// SIGNATURES captured in the payload are the cryptographic anchor.
pub fn record_quorum_event(pending_id: &str, decision: Decision, quorum: &QuorumMet) {
    let decision_label = match decision {
        Decision::Approve => "approve",
        Decision::Deny => "deny",
    };
    crate::governance::audit::record_decision(
        "operator",
        decision_label,
        "approval_quorum_met",
        "",
        crate::governance::audit::ForensicPayload::new()
            .ident("pending_id", pending_id)
            .number("threshold", quorum.threshold)
            .number("distinct_signers", quorum.distinct_signers)
            .idents("signer_pubkeys", &quorum.signer_pubkeys_b64),
    );
}

/// R40 (#2991/#2355) — the PURE verdict a signed-approval quorum
/// evaluation yields, returned by [`evaluate_signed_approval_gate`]. It is
/// the single chokepoint every approve funnel (MCP + the four HTTP
/// branches, both backends) consults so the gate cannot be enforced on one
/// surface and bypassed on another. The verdict carries NO side effects —
/// the caller finalizes (`approve_with_approver_type` /
/// `governance_approve_with_consensus`) and, on [`Self::Approved`], wraps
/// the downstream execute in a single-use `register_execution_exemption`.
#[derive(Debug)]
pub enum GateVerdict {
    /// Signed approval was NOT required (no stored escalation flag, no
    /// namespace-policy escalation) and no approver signatures were
    /// presented. The caller proceeds with the ordinary approver-type
    /// finalizer and issues NO execution exemption.
    NotRequired,
    /// The m-of-n signed-approval quorum was MET. The caller MUST bind an
    /// execution exemption (`register_execution_exemption(pending_id,
    /// cid)`) around the downstream `execute_pending_action` so the
    /// already-approved write is not re-escalated by the L1-6 producer
    /// (the exemption is CID-bound + single-use — never namespace-scoped).
    Approved(QuorumMet),
    /// Signatures accepted so far but the distinct-signer count has not
    /// reached the threshold — respond `{approved:false,status:"pending"}`.
    Pending { distinct: usize, threshold: usize },
    /// Fail-closed refusal: signed approval required but missing, or a
    /// presented signature was forged / unenrolled / un-decodable. Maps to
    /// HTTP `403` (MCP: a tool error).
    Refused(QuorumError),
}

/// R40 (#2991/#2355) — THE single pure chokepoint. Given the SERVER-SIDE
/// stored pending payload, the target `pending_id`+`decision`, the presented
/// approver signatures, and the caller-resolved namespace-policy term,
/// return a [`GateVerdict`]. No DB reads, no writes, no audit emit — purely
/// `inputs -> verdict`, so the four HTTP funnels and the MCP funnel share
/// byte-identical enforcement.
///
/// # Requirement predicate (the anti-bypass core)
///
/// The gate engages when signed approval is REQUIRED **or** any signature
/// is presented. "Required" is the server-side OR of:
/// 1. the STORED escalation flag on the pending payload
///    ([`pending_requires_signed_approval`] — read from the DB snapshot, not
///    a caller-supplied request field), and
/// 2. `namespace_requires_signed` — the caller re-derives this from the
///    live governance rule engine ([`namespace_requires_signed_approval`])
///    so a payload whose flag was stripped is still gated.
///
/// Never trusting term (1)'s `unwrap_or(false)` ALONE is the fix for the
/// #2355 bypass: a pending that SHOULD require signing but lost its flag is
/// still convicted by term (2).
#[must_use]
pub fn evaluate_signed_approval_gate(
    stored_payload: &serde_json::Value,
    pending_id: &str,
    decision: Decision,
    presented: &[SignedApproval],
    namespace_requires_signed: bool,
) -> GateVerdict {
    let required = pending_requires_signed_approval(stored_payload) || namespace_requires_signed;
    // Back-compat: an ordinary (non-escalated) pending with no signatures
    // skips the gate entirely — the ordinary approver-type path decides.
    if !required && presented.is_empty() {
        return GateVerdict::NotRequired;
    }
    match verify_quorum_from_env(pending_id, decision, presented) {
        Ok(quorum) => GateVerdict::Approved(quorum),
        Err(QuorumError::ThresholdNotMet {
            distinct,
            threshold,
        }) => GateVerdict::Pending {
            distinct,
            threshold,
        },
        Err(e) => GateVerdict::Refused(e),
    }
}

/// R40 (#2355) — term (2) of the requirement predicate: re-derive, from the
/// LIVE governance rule engine, whether a `memory_write` by `requested_by`
/// into `namespace` escalates (and therefore requires a signed approval).
///
/// This defends the gate against a stored payload whose
/// [`REQUIRES_SIGNED_APPROVAL_KEY`] flag is absent/false (the strippable
/// term (1)): if the namespace's resolved rules STILL escalate the write,
/// the pending is gated regardless of the flag.
///
/// Fails SAFE toward term (1): a rule-consultation error resolves to
/// `false` (the stored server-side flag remains the enforcing gate) and is
/// logged — the escalated pending always carries the stored flag, so a
/// transient rule-store error never drops the primary gate, and never
/// blocks an approve the operator has no signatures to satisfy.
#[must_use]
pub fn namespace_requires_signed_approval(
    conn: &rusqlite::Connection,
    requested_by: &str,
    namespace: &str,
) -> bool {
    use crate::governance::agent_action::{AgentAction, RuleEngine};
    let action = AgentAction::Custom {
        custom_kind: "memory_write".to_string(),
        payload: serde_json::json!({ "namespace": namespace }),
    };
    // PURE evaluation — `RuleEngine::load_for_action` reads the rule set and
    // `evaluate` matches it in memory. Deliberately NOT
    // `check_agent_action`, whose `emit_check_event` / `emit_forensic_decision`
    // would WRITE a spurious `governance.check` audit row on every approve.
    match RuleEngine::load_for_action(conn, &action) {
        Ok(engine) => engine.evaluate(requested_by, &action).is_escalation(),
        Err(e) => {
            tracing::warn!(
                target: "approvals.signed",
                "namespace_requires_signed_approval: rule load failed for \
                 namespace={namespace:?} requested_by={requested_by:?}: {e}; \
                 relying on the stored escalation flag (term 1)"
            );
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escalation_stamps_signed_requirement() {
        let payload = serde_json::json!({ "k": "v" });
        let mut enriched = payload.clone();
        // Mirror route_escalation_to_approval_gate's payload enrichment.
        if let Some(obj) = enriched.as_object_mut() {
            obj.insert(
                REQUIRES_SIGNED_APPROVAL_KEY.to_string(),
                serde_json::Value::Bool(true),
            );
        }
        assert!(pending_requires_signed_approval(&enriched));
        assert!(!pending_requires_signed_approval(&payload));
    }

    // --- R40 (#2991/#2355) chokepoint helper ---

    // These verdict-mapping tests are ENV-INDEPENDENT: they assert the
    // variant-agnostic `Refused(_)` / `NotRequired`, so whether or not a
    // concurrent `--lib` test has enrolled approver keys, the outcome is the
    // same (a required-but-unsatisfied gate is `Refused` either as
    // `NoSignatures` or `NoEnrolledApprovers`). The met-quorum / pending /
    // forged mappings — which need enrolled keys — are proven end-to-end by
    // the integration funnel suite (`tests/r40_approval_chokepoint.rs`),
    // each in its OWN process (no libtest env bleed).

    #[test]
    fn gate_not_required_when_no_flag_no_sigs() {
        let payload = serde_json::json!({ "k": "v" });
        assert!(matches!(
            evaluate_signed_approval_gate(&payload, "pa-x", Decision::Approve, &[], false,),
            GateVerdict::NotRequired
        ));
    }
}
