// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Governance pre-write and pre-action consultation hooks extracted from `src/daemon_runtime.rs`.

use std::path::Path;
use std::sync::Arc;

use crate::models::field_names;
use crate::url_display::db_path_display;

/// v0.7.0 #1455 — `true` when the operator opted into the legacy
/// permissive governance posture via
/// `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR` (`1` / `true`). Default
/// `false` keeps the fail-CLOSED secure default. Shared by the storage
/// pre-write hook and the wire-check hook so the two read the same
/// override identically.
/// Actor/queue label for wire-action governance consultations.
const WIRE_ACTION_ACTOR: &str = "daemon:wire_action";

// #1730 (PE-2) — `pub` so the read-action gate
// (`governance::agent_action::gate_read`) honors the SAME fail-open knob as
// the write pre-hook below, keeping the read + write governance-error posture
// identical cross-surface.
pub fn governance_fail_open_on_error() -> bool {
    if let Some(fail_open) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.governance_fail_open_on_error)
    {
        return fail_open;
    }
    std::env::var(ENV_GOVERNANCE_FAIL_OPEN)
        .map(|v| governance_fail_open_value_enabled(&v))
        .unwrap_or(false)
}

/// Value-level half of [`governance_fail_open_on_error`]. The live grammar
/// is exact `"1"` OR case-insensitive `"true"` — NOT the house `is_truthy`
/// set (`yes`/`on` do NOT arm fail-OPEN) and NOT trimmed. Shared with the
/// `asi-hard` KNOBS `meets_floor` (#3168) so a value the live reader would
/// not arm cannot refuse boot (NB1).
#[must_use]
pub(crate) fn governance_fail_open_value_enabled(v: &str) -> bool {
    v == "1" || v.eq_ignore_ascii_case("true")
}

/// #1455 legacy fail-open opt-out env var — one spelling shared by the
/// reader above and the operator-facing log hints below (#1558).
///
/// `pub(crate)` (v1.0.0 §5.3 cutline ruling) — reused by
/// `crate::enterprise_federation_posture::evaluate` so the
/// `doctor --posture enterprise-federation` report names the exact env
/// var rather than re-declaring the literal.
pub(crate) const ENV_GOVERNANCE_FAIL_OPEN: &str = "AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR";

/// #1583 (SEC, MED) — install the substrate `GOVERNANCE_PRE_WRITE`
/// storage hook (the L1-6 agent-action `memory_write` gate). Extracted
/// from `bootstrap_serve` so every LONG-LIVED write surface installs
/// the SAME closure: the HTTP daemon (`serve`) AND the MCP stdio server
/// (`run_mcp_server`). Pre-#1583 only `serve` installed it, so
/// operator-configured agent-action rules were silently bypassed for
/// every MCP-driven write — the primary NHI agent interface.
///
/// CLI one-shot binaries (`ai-memory store …`) intentionally do NOT
/// call this (the L1-6 E operator-as-actor exemption — see
/// `src/storage/mod.rs` §hook doc + `cli_one_shot_does_not_install_hook`);
/// the operator's direct substrate ops stay unimpeded by design.
///
/// `hook_consultation_conn` MUST be a connection distinct from the
/// caller's main write connection (the hook fires synchronously from
/// inside `storage::insert`, which holds the main connection). When it
/// is `None` (open failed at install time) the hook fails CLOSED per
/// #1455.
/// #2991 — the L1-6 escalate PRODUCER decision, factored out of the pre-write
/// hook closure so it is unit-testable without installing the process-global
/// [`crate::storage::GOVERNANCE_PRE_WRITE`] hook.
///
/// Called only for a [`RuleDecision::Escalate`](crate::governance::agent_action::Decision::Escalate)
/// verdict on a substrate `memory_write`. Three ordered dispositions:
///
/// 1. **Post-quorum replay exemption.** When an approved, quorum-met pending is
///    replayed via `execute_pending_action`, its `store` re-enters this hook and
///    the rule STILL escalates. Consume the single-use, CID-bound exemption so
///    the already-approved write proceeds exactly once (`Ok(())`) — never
///    namespace-scoped, never "any store" (the CWE-306 replay class). A write
///    whose CID is not exempted falls through.
/// 2. **Keyless fail-closed guardrail.** With no approver keys enrolled the
///    quorum can never be satisfied, so routing would park a forever-un-
///    approvable pending (the availability trap). Keep the historical hard block
///    (`Err`) instead.
/// 3. **Route to the signed-approval gate.** Queue a `store` pending stamped
///    `requires_signed_approval`, its payload byte-shape-identical to
///    `execute_pending_action`'s store replay, then BLOCK the current write
///    (`Err`) — it materialises only when an m-of-n signed quorum is met on an
///    approve funnel. A queue failure ALSO fails closed.
pub(crate) fn route_or_block_escalated_write(
    conn: &rusqlite::Connection,
    mem: &crate::models::Memory,
    agent_id: &str,
    rule_id: &str,
    reason: &str,
) -> std::result::Result<(), String> {
    // (1) post-quorum replay exemption.
    let exemption_cid = crate::approvals::signed::execution_exemption_cid(mem);
    if crate::approvals::signed::consume_execution_exemption(&exemption_cid) {
        tracing::info!(
            "L1-6 governance pre-write: post-quorum execution exemption consumed \
             namespace={:?} rule_id={} (approved signed-approval replay proceeds once)",
            mem.namespace,
            rule_id
        );
        return Ok(());
    }
    // (2) keyless fail-closed guardrail.
    if crate::approvals::signed::enrolled_approver_keys().is_empty() {
        tracing::warn!(
            "L1-6 governance pre-write escalated namespace={:?} rule_id={} reason={} — \
             NO approver keys enrolled; blocking (fail-closed) rather than queuing an \
             un-approvable pending (enroll AI_MEMORY_OPERATOR_PUBKEY / AI_MEMORY_APPROVER_PUBKEYS)",
            mem.namespace,
            rule_id,
            reason
        );
        return Err(reason.to_string());
    }
    // (3) route to the signed-approval gate.
    let escalated_payload = serde_json::to_value(mem).unwrap_or(serde_json::Value::Null);
    match crate::storage::escalation_deferral::route_escalation_to_approval_gate(
        conn,
        crate::models::GovernedAction::Store,
        &mem.namespace,
        None,
        agent_id,
        &escalated_payload,
        rule_id,
        reason,
    ) {
        Ok(pending_id) => {
            tracing::info!(
                "L1-6 governance pre-write escalated namespace={:?} rule_id={} reason={} — \
                 routed signed-approval pending_id={} (now, or when the write txn ends: #4116)",
                mem.namespace,
                rule_id,
                reason,
                pending_id
            );
            // #4116 — deferred vs queued text (never a phantom id).
            Err(crate::storage::escalation_deferral::escalation_refusal_text(&pending_id, reason))
        }
        Err(e) => {
            // Fail CLOSED if the pending could not be queued — never let an
            // escalated write through un-approved.
            tracing::warn!(
                "L1-6 governance pre-write: escalation routing FAILED namespace={:?} \
                 rule_id={} err={}; failing CLOSED",
                mem.namespace,
                rule_id,
                e
            );
            Err(reason.to_string())
        }
    }
}

pub(crate) fn install_governance_pre_write_hook(
    db_path: &Path,
    deferred_audit_queue: &crate::governance::deferred_audit::DeferredAuditQueue,
    rule_cache: &Arc<crate::governance::rule_cache::RuleCache>,
    hook_consultation_conn: Option<Arc<std::sync::Mutex<rusqlite::Connection>>>,
) {
    use crate::governance::agent_action::{
        AgentAction, Decision as RuleDecision, check_agent_action_deferred_cached,
    };
    let rules_db_path = db_path.to_path_buf();
    let queue_for_hook = deferred_audit_queue.clone();
    let cache_for_hook = Arc::clone(rule_cache);
    let conn_for_hook = hook_consultation_conn;
    let install_result = crate::storage::GOVERNANCE_PRE_WRITE.set(Box::new(
        move |mem: &crate::models::Memory| -> std::result::Result<(), String> {
            let action = AgentAction::Custom {
                custom_kind: "memory_write".to_string(),
                payload: serde_json::json!({
                    "namespace": mem.namespace,
                    "tier": mem.tier.as_str(),
                    (field_names::MEMORY_KIND): mem.memory_kind.as_str(),
                    "title": mem.title,
                }),
            };
            // Resolve the agent_id from the memory's metadata
            // (every substrate-written memory carries it under
            // `metadata.agent_id` — see docs/reference/ARCHITECTURE_REFERENCE.md §"Agent
            // Identity"). Fall back to a stable hook-source tag
            // when the metadata key is missing so the audit row
            // still attributes the refusal.
            let agent_id = mem
                .metadata
                .get("agent_id")
                .and_then(|v| v.as_str())
                .unwrap_or("substrate:pre_write_hook")
                .to_string();
            let Some(conn_arc) = conn_for_hook.as_ref() else {
                // v0.7.0 #1455 (SEC, MED) — FAIL-CLOSED when the hook
                // consultation connection could not be opened at
                // install time. The pre-#1455 posture degraded to
                // ALLOW, which meant a daemon that lost its rules DB
                // at boot (permissions flip, disk pressure, an
                // attacker who can make `db::open` fail) silently
                // disabled the entire substrate write-gate while
                // continuing to accept writes. That is the same
                // bypass class #1054 closed for consultation ERRORS;
                // an unavailable connection is just a permanent
                // consultation failure and gets the same secure
                // default + the same operator escape hatch.
                return governance_consultation_unavailable(
                    &queue_for_hook,
                    &agent_id,
                    &action,
                    &rules_db_path,
                    "L1-6 governance pre-write",
                );
            };
            let conn_guard = match conn_arc.lock() {
                Ok(g) => g,
                Err(poisoned) => {
                    tracing::warn!(
                        "L1-6 governance pre-write: consultation connection mutex poisoned; \
                             recovering inner connection and continuing"
                    );
                    poisoned.into_inner()
                }
            };
            let conn_for_check: &rusqlite::Connection = &conn_guard;
            match check_agent_action_deferred_cached(
                conn_for_check,
                Some(&cache_for_hook),
                &agent_id,
                &action,
                &queue_for_hook,
            ) {
                Ok(RuleDecision::Allow | RuleDecision::Warn { .. }) => Ok(()),
                Ok(RuleDecision::Refuse { rule_id, reason }) => {
                    tracing::info!(
                        "L1-6 governance pre-write refused namespace={:?} rule_id={} \
                             reason={} (chain-logged via deferred audit queue)",
                        mem.namespace,
                        rule_id,
                        reason
                    );
                    Err(reason)
                }
                Ok(RuleDecision::Escalate { rule_id, reason }) => {
                    // #2991 — the L1-6 escalate PRODUCER. Pre-#2991 an
                    // `escalate` verdict just FAILED CLOSED (`Err`), so the
                    // already-written R40 signed-approval gate had no production
                    // trigger. It now routes the escalated write to that gate as
                    // a signed-approval pending (with the keyless fail-closed
                    // guardrail and the post-quorum replay exemption) — factored
                    // into `route_or_block_escalated_write` so the decision is
                    // unit-testable without installing this process-global hook.
                    route_or_block_escalated_write(
                        conn_for_check,
                        mem,
                        &agent_id,
                        &rule_id,
                        &reason,
                    )
                }
                Err(e) => {
                    if e.downcast_ref::<crate::governance::agent_action::AuditAdmissionError>()
                        .is_some()
                    {
                        return Err(
                            crate::governance::deferred_audit::AUDIT_ADMISSION_FAILED.to_string()
                        );
                    }
                    // v0.7.0 #1054 (Agent-2 #4) — fail-CLOSED on
                    // rule-consultation error and chain-log the
                    // refusal so an attacker who can induce
                    // consultation errors (concurrent PRAGMA
                    // wal_checkpoint, ATTACH-as-readonly
                    // contention, etc.) cannot race a refused
                    // write through the gate. The pre-#1054
                    // posture degraded to ALLOW, which made the
                    // gate dependent on the rule consultation
                    // never erroring — a fragile invariant.
                    //
                    // Operators with a legitimate need for the
                    // legacy fail-open posture (e.g. during a
                    // chaos-test window where transient SQL
                    // pressure is expected) can opt back in via
                    // `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=1`.
                    // The unsafe override is logged at WARN on
                    // every fire and counts toward the
                    // governance posture surface so an audit can
                    // detect the legacy-permissive mode.
                    let reason = format!("governance:consultation_failed: {e}");
                    let fail_open = governance_fail_open_on_error();
                    // Emit a governance.refusal-shaped row to the
                    // deferred audit queue regardless of the
                    // open/closed decision so the audit chain
                    // captures the consultation failure either
                    // way. The synthetic Decision::Refuse uses
                    // rule_id=`governance:consultation_failed` so
                    // a downstream auditor can distinguish
                    // "no rule fired" from "consultation broke".
                    let synthetic_refusal = RuleDecision::Refuse {
                        rule_id: "governance:consultation_failed".to_string(),
                        reason: reason.clone(),
                    };
                    let audit_admitted =
                        queue_for_hook.submit_refusal(&agent_id, &action, &synthetic_refusal);
                    let outcome =
                        governance_consultation_refusal_reason(fail_open, audit_admitted, &reason)
                            .map_or(Ok(()), Err);
                    if !audit_admitted {
                        return outcome;
                    }
                    if fail_open {
                        tracing::warn!(
                            "L1-6 governance pre-write: rule consultation failed: {}; \
                                 AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=1 — \
                                 degrading to ALLOW (UNSAFE, legacy posture)",
                            e
                        );
                        outcome
                    } else {
                        tracing::warn!(
                            "L1-6 governance pre-write: rule consultation failed: {}; \
                                 failing CLOSED (post-#1054 secure default — \
                                 set AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=1 to revert)",
                            e
                        );
                        outcome
                    }
                }
            }
        },
    ));
    if install_result.is_err() {
        // Already installed — happens if the same process boots a
        // write surface twice (test reuse via `bootstrap_serve`, or a
        // process that runs both `serve` and `mcp`). The OnceLock
        // contract guarantees the FIRST installed closure wins; we log
        // and proceed rather than abort.
        tracing::debug!(
            "L1-6 governance pre-write hook already installed (process-wide OnceLock); \
             the existing hook remains active for this process"
        );
    } else {
        tracing::info!(
            "L1-6 governance pre-write hook installed (substrate-authoritative \
             memory_write gate active + deferred chain-log on refusal)"
        );
    }
}

/// #1685 — shared installer for the wire-action egress gate
/// ([`crate::governance::wire_check::GOVERNANCE_PRE_ACTION`]) so BOTH the HTTP
/// daemon (`serve`) and the MCP stdio loop (`run_mcp_server`) install the SAME
/// closure. Before this, only `serve` installed it, leaving the `skill_export`
/// (FilesystemWrite) and LLM (NetworkRequest) egress sinks fail-OPEN on the MCP
/// surface — the primary NHI interface. Process-wide `OnceLock`, so a second
/// install (in-process serve+mcp) is a logged no-op. Mirrors
/// [`install_governance_pre_write_hook`]; the gate covers the agent-EXTERNAL
/// variants that have an egress sink today (FilesystemWrite/NetworkRequest/
/// ProcessSpawn; Bash + Custom have none yet — v0.8 #1695).
pub(crate) fn install_governance_pre_action_hook(
    db_path: &Path,
    deferred_audit_queue: &crate::governance::deferred_audit::DeferredAuditQueue,
    rule_cache: &Arc<crate::governance::rule_cache::RuleCache>,
    hook_consultation_conn: Option<Arc<std::sync::Mutex<rusqlite::Connection>>>,
) {
    use crate::governance::agent_action::{
        AgentAction, Decision as RuleDecision, check_agent_action_deferred_cached,
    };
    let rules_db_path = db_path.to_path_buf();
    let cache_for_wire_check = Arc::clone(rule_cache);
    let queue_for_wire_check = deferred_audit_queue.clone();
    let conn_for_wire_check = hook_consultation_conn;
    let install_result = crate::governance::wire_check::GOVERNANCE_PRE_ACTION.set(Box::new(
        move |action: &AgentAction| -> std::result::Result<(), String> {
            let Some(conn_arc) = conn_for_wire_check.as_ref() else {
                // #1455 — FAIL-CLOSED when the consultation connection is
                // unavailable; a daemon-internal wire action is higher-stakes
                // than a storage write, so degrading to ALLOW would be the
                // worst place to fail open.
                return governance_consultation_unavailable(
                    &queue_for_wire_check,
                    WIRE_ACTION_ACTOR,
                    action,
                    &rules_db_path,
                    "wire_check",
                );
            };
            let conn_guard = match conn_arc.lock() {
                Ok(g) => g,
                Err(poisoned) => {
                    tracing::warn!(
                        "wire_check: consultation connection mutex poisoned; \
                         recovering inner connection and continuing"
                    );
                    poisoned.into_inner()
                }
            };
            let conn_for_check: &rusqlite::Connection = &conn_guard;
            match check_agent_action_deferred_cached(
                conn_for_check,
                Some(&cache_for_wire_check),
                WIRE_ACTION_ACTOR,
                action,
                &queue_for_wire_check,
            ) {
                Ok(RuleDecision::Allow | RuleDecision::Warn { .. }) => Ok(()),
                Ok(RuleDecision::Refuse { rule_id, reason }) => {
                    tracing::info!(
                        "wire_check refused action kind={} rule_id={} reason={} \
                         (chain-logged via deferred audit queue)",
                        action.kind(),
                        rule_id,
                        reason,
                    );
                    Err(reason)
                }
                Ok(RuleDecision::Escalate { rule_id, reason }) => {
                    // §22 PE-5 — `escalate` FAILS CLOSED: block the
                    // action like a refusal (`Err`). Chain-logged via
                    // the deferred queue (blocking verdict). Queue
                    // persistence / human-review routing / timeout are
                    // the #697 PE-5 follow-on, not this primitive.
                    tracing::info!(
                        "wire_check escalated action kind={} rule_id={} reason={} \
                         (blocked pending human review; chain-logged)",
                        action.kind(),
                        rule_id,
                        reason,
                    );
                    Err(reason)
                }
                Err(e) => {
                    if e.downcast_ref::<crate::governance::agent_action::AuditAdmissionError>()
                        .is_some()
                    {
                        return Err(
                            crate::governance::deferred_audit::AUDIT_ADMISSION_FAILED.to_string()
                        );
                    }
                    // #1054 — same fail-CLOSED posture as the storage hook;
                    // env escape hatch AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=1.
                    let reason = format!("governance:consultation_failed: {e}");
                    let fail_open = governance_fail_open_on_error();
                    let synthetic_refusal = RuleDecision::Refuse {
                        rule_id: "governance:consultation_failed".to_string(),
                        reason: reason.clone(),
                    };
                    let audit_admitted = queue_for_wire_check.submit_refusal(
                        WIRE_ACTION_ACTOR,
                        action,
                        &synthetic_refusal,
                    );
                    let outcome =
                        governance_consultation_refusal_reason(fail_open, audit_admitted, &reason)
                            .map_or(Ok(()), Err);
                    if !audit_admitted {
                        return outcome;
                    }
                    if fail_open {
                        tracing::warn!(
                            "wire_check: rule consultation failed: {}; \
                             AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=1 — \
                             degrading to ALLOW for this action ({}) (UNSAFE, legacy posture)",
                            e,
                            action.kind(),
                        );
                        outcome
                    } else {
                        tracing::warn!(
                            "wire_check: rule consultation failed: {}; failing CLOSED \
                             for this action ({}) (post-#1054 secure default — set \
                             AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=1 to revert)",
                            e,
                            action.kind(),
                        );
                        outcome
                    }
                }
            }
        },
    ));
    if install_result.is_err() {
        tracing::debug!(
            "wire_check pre-action hook already installed (process-wide OnceLock); \
             the existing hook remains active for this daemon"
        );
    } else {
        tracing::info!(
            "wire_check pre-action hook installed (agent-action gate active for \
             FilesystemWrite/NetworkRequest/ProcessSpawn; n26: Bash + Custom \
             have no egress sink yet — structural coverage tracked v0.8 #1695)"
        );
    }
}

/// Resolve the post-consultation-error security posture shared by both hook
/// installers and the unavailable-connection path.
///
/// Durable audit admission is a prerequisite for the explicit fail-open
/// override. Without it, the action stays blocked regardless of the override.
pub(super) fn governance_consultation_refusal_reason(
    fail_open: bool,
    audit_admitted: bool,
    reason: &str,
) -> Option<String> {
    if !audit_admitted {
        Some(crate::governance::deferred_audit::AUDIT_ADMISSION_FAILED.to_string())
    } else if fail_open {
        None
    } else {
        Some(reason.to_string())
    }
}

/// v0.7.0 #1455 (SEC, MED) — shared fail-CLOSED handler for the case
/// where a governance hook's rule-consultation connection could not be
/// opened at install time. Chain-logs a synthetic
/// `governance:consultation_unavailable` refusal, then returns the
/// fail-CLOSED verdict (`Err`) unless the operator opted into the
/// legacy permissive posture. Reads the env override exactly once and
/// delegates the verdict to [`governance_consultation_unavailable_inner`]
/// so the decision is unit-testable without env mutation.
pub(super) fn governance_consultation_unavailable(
    queue: &crate::governance::deferred_audit::DeferredAuditQueue,
    agent_id: &str,
    action: &crate::governance::agent_action::AgentAction,
    rules_db_path: &Path,
    surface: &str,
) -> std::result::Result<(), String> {
    governance_consultation_unavailable_inner(
        queue,
        agent_id,
        action,
        rules_db_path,
        surface,
        governance_fail_open_on_error(),
    )
}

/// Pure inner of [`governance_consultation_unavailable`] — `fail_open`
/// is passed explicitly so tests can pin both the secure default
/// (`fail_open = false` ⇒ `Err`, the security contract) and the
/// operator-override path (`fail_open = true` ⇒ `Ok`) without touching
/// process env.
pub(super) fn governance_consultation_unavailable_inner(
    queue: &crate::governance::deferred_audit::DeferredAuditQueue,
    agent_id: &str,
    action: &crate::governance::agent_action::AgentAction,
    rules_db_path: &Path,
    surface: &str,
    fail_open: bool,
) -> std::result::Result<(), String> {
    use crate::governance::agent_action::Decision as RuleDecision;
    let reason = format!(
        "governance:consultation_unavailable: rules DB at {} could not be opened at hook install",
        db_path_display(rules_db_path),
    );
    // Chain-log the consultation failure regardless of the open/closed
    // decision so an audit can detect that the gate ran degraded.
    let synthetic_refusal = RuleDecision::Refuse {
        rule_id: "governance:consultation_unavailable".to_string(),
        reason: reason.clone(),
    };
    let audit_admitted = queue.submit_refusal(agent_id, action, &synthetic_refusal);
    let outcome = governance_consultation_refusal_reason(fail_open, audit_admitted, &reason)
        .map_or(Ok(()), Err);
    if !audit_admitted {
        return outcome;
    }
    if fail_open {
        tracing::warn!(
            "{surface}: hook consultation connection unavailable (rules DB at {}); \
             {ENV_GOVERNANCE_FAIL_OPEN}=1 — degrading to ALLOW (UNSAFE, legacy posture)",
            db_path_display(rules_db_path),
        );
        outcome
    } else {
        tracing::warn!(
            "{surface}: hook consultation connection unavailable (rules DB at {}); failing CLOSED \
             (#1455 secure default — set {ENV_GOVERNANCE_FAIL_OPEN}=1 to revert)",
            db_path_display(rules_db_path),
        );
        outcome
    }
}
