// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pre-write depth, admission, and approval gates for MCP `memory_reflect`.

use super::errors::{REFLECT_ACTION, map_reflect_error_to_wire_string};
use crate::db;
use crate::models::GovernedAction;
use crate::models::field_names;
use serde_json::{Value, json};
use std::path::Path;

/// #3638 — the operator-log site name for a failed write-admission consult
/// (the `mcp_foreign_err` funnel names the site ONCE per file).
const REFLECT_ADMISSION_SITE: &str = "reflect_admission";

/// Decision from the pre-write reflect gates (#1325, #3638, L1-8).
#[must_use]
pub(super) enum PreWriteGateOutcome {
    /// All pre-write gates passed; proceed to the substrate write.
    Proceed,
    /// Write admission or approval-above-depth queued a pending action.
    Pending(Value),
}

/// Evaluate the #1325 caller-depth check, #3638 write-admission gate, and
/// L1-8 `require_approval_above_depth` gate before the substrate write.
pub(super) fn evaluate_pre_write_gates(
    conn: &rusqlite::Connection,
    db_path: &Path,
    input: &db::ReflectInput,
    caller_depth: Option<i64>,
) -> Result<PreWriteGateOutcome, String> {
    // ─── #1325: caller-asserted depth mismatch refusal ──────────────
    // When the caller passed `depth: N`, verify it matches the
    // substrate-computed value `max(src depths) + 1` BEFORE the write.
    // Mirrors the same source-load pattern the L1-8 gate (below) uses.
    // Mismatch returns `CALLER_DEPTH_MISMATCH` so callers can detect
    // wire/intent drift without combing through the post-write
    // `reflection_depth` field.
    if let Some(caller_d) = caller_depth {
        let max_src_depth = input
            .source_ids
            .iter()
            .filter_map(|id| db::get(conn, id).ok().flatten())
            .map(|m| m.reflection_depth)
            .max()
            .unwrap_or(0);
        let computed = i64::from(max_src_depth.saturating_add(1));
        if caller_d != computed {
            return Err(format!(
                "CALLER_DEPTH_MISMATCH: caller asserted depth={caller_d} but \
                 substrate computed reflection_depth={computed} from sources \
                 (max(source_depths)+1). Omit the `depth` field to defer to the \
                 substrate, or pass the matching value."
            ));
        }
    }

    // ─── L1-8: require_approval_above_depth gate ────────────────────
    // Evaluated BEFORE the substrate write so we can intercept deep
    // reflections and queue a pending_actions row without writing a
    // partial reflection.  The gate fires only when the resolved
    // namespace chain carries a non-None `require_approval_above_depth`
    // threshold AND the proposed depth exceeds it.
    //
    // Implementation note: computing `new_depth` here mirrors step 3 of
    // `db::reflect_with_hooks` — we load the source memories to find the
    // max existing depth, add 1, then compare against the threshold.
    // This is intentionally a thin MCP-layer pre-check; the substrate
    // still enforces `max_reflection_depth` independently on the write
    // path, so the two gates compose: approval-above-depth fires first,
    // the substrate depth-cap fires second on the actual write.
    let target_namespace = input.namespace.clone().or_else(|| {
        // Mirror the substrate default: first source's namespace.
        input
            .source_ids
            .first()
            .and_then(|id| db::get(conn, id).ok().flatten())
            .map(|m| m.namespace)
    });

    if let Some(ref ns) = target_namespace {
        // Compute proposed depth: max(source depths) + 1 — used by BOTH
        // gates below (the #3638 write admission queues the same
        // pending shape the L1-8 gate does).
        let max_src_depth = input
            .source_ids
            .iter()
            .filter_map(|id| db::get(conn, id).ok().flatten())
            .map(|m| m.reflection_depth)
            .max()
            .unwrap_or(0);
        #[allow(clippy::cast_sign_loss)]
        let new_depth_u32: u32 = max_src_depth.max(0).saturating_add(1) as u32;
        // Serialise enough of the input to reconstruct the call when
        // the approver resolves a pending row.
        //
        // v0.7.x (issue #1176): `metadata` MUST be included —
        // `execute_reflect_from_payload` (`src/storage/mod.rs`, fn
        // `execute_reflect_from_payload`) reads `payload["metadata"]`
        // to rebuild the `ReflectInput.metadata` field, which the
        // substrate then merges with the canonical `agent_id` +
        // `reflection_metadata` blob. The pre-#1176 payload omitted
        // `metadata` entirely, so an L1-8-gated reflection bound via
        // `metadata.entity_id` (or any other caller-supplied key)
        // silently lost the binding on the pending → execute
        // round-trip — sibling defect to #1172, surfaced by the Block 1
        // QC audit.
        let payload = json!({
            (field_names::SOURCE_IDS): input.source_ids,
            "title": input.title,
            "content": input.content,
            "namespace": ns,
            "tier": input.tier.as_str(),
            "tags": input.tags,
            "priority": input.priority,
            (field_names::CONFIDENCE): input.confidence,
            "agent_id": input.agent_id,
            "metadata": input.metadata,
            (field_names::PROPOSED_DEPTH): new_depth_u32,
        });

        // ─── #3638: write admission BEFORE any policy-derived limit ──
        // A reflection is a WRITE into `ns`, and the caller must be
        // admitted to write there — the same `policy.core.write` gate
        // every `memory_store` crosses (`db::enforce_governance`,
        // `GovernedAction::Reflect`) — BEFORE the substrate resolves the
        // namespace's standard (an admin-context read of a possibly
        // PRIVATE standard) to derive the depth cap or the approval
        // threshold. Pre-#3638 a tenant could name ANY namespace as the
        // target and have its private policy resolved and enforced
        // against them, so the outcome of the depth cap was a 1-bit
        // oracle on a standard the tenant could not read. Now a tenant
        // the standard does not admit is refused HERE, with the
        // governance refusal every write surface renders, and never
        // reaches the cap. `Pending` queues the same payload the L1-8
        // gate queues, so an approved reflect replays through
        // `execute_reflect_from_payload` unchanged.
        match db::enforce_governance(
            conn,
            GovernedAction::Reflect,
            ns,
            &input.agent_id,
            None,
            None,
            &payload,
            None,
        )
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err(REFLECT_ADMISSION_SITE, e))?
        {
            crate::models::GovernanceDecision::Allow => {}
            crate::models::GovernanceDecision::Deny(refusal) => {
                tracing::warn!(
                    target: crate::storage::reflect::REFLECT_TRACE_TARGET,
                    namespace = %ns,
                    agent_id = %input.agent_id,
                    "reflection refused: caller not admitted to write into the target namespace: {}",
                    refusal.reason
                );
                return Err(crate::governance::deny_message(
                    REFLECT_ACTION,
                    crate::governance::DenyGate::Governance,
                    &refusal.reason,
                ));
            }
            crate::models::GovernanceDecision::Pending(pending_id) => {
                crate::subscriptions::dispatch_approval_requested(conn, &pending_id, db_path);
                return Ok(PreWriteGateOutcome::Pending(json!({
                    "status": "pending",
                    (field_names::PENDING_ID): pending_id,
                    "reason": crate::errors::msg::GOVERNANCE_REQUIRES_APPROVAL,
                    "action": REFLECT_ACTION,
                    "namespace": ns,
                })));
            }
        }

        // L1-8: read the approval threshold directly from the
        // namespace's governance metadata blob — avoids adding a
        // new field to the GovernancePolicy struct (which would
        // require updating every GovernancePolicy { … } literal).
        // #4043 — an unreadable threshold refuses the reflection; it is never
        // "no approval required".
        if let Some(threshold) =
            db::resolve_require_approval_above_depth(conn, ns).map_err(|e| {
                crate::mcp::error_text::mcp_foreign_err(
                    crate::storage::GOVERNANCE_POLICY_UNREADABLE,
                    e,
                )
            })?
        {
            if new_depth_u32 > threshold {
                let pending_id = db::queue_pending_action(
                    conn,
                    GovernedAction::Reflect,
                    ns,
                    None,
                    &input.agent_id,
                    &payload,
                )
                .map_err(|e| {
                    map_reflect_error_to_wire_string(db::ReflectError::Database(e.to_string()))
                })?;
                crate::subscriptions::dispatch_approval_requested(conn, &pending_id, db_path);
                tracing::info!(
                    target: crate::storage::reflect::REFLECT_TRACE_TARGET,
                    namespace = %ns,
                    proposed_depth = new_depth_u32,
                    require_approval_above_depth = threshold,
                    "reflection requires approval"
                );
                return Ok(PreWriteGateOutcome::Pending(json!({
                    "status": "pending",
                    (field_names::PENDING_ID): pending_id,
                    "reason": "governance requires approval for reflections above depth threshold",
                    "action": REFLECT_ACTION,
                    "namespace": ns,
                    (field_names::PROPOSED_DEPTH): new_depth_u32,
                })));
            }
        }
    }

    Ok(PreWriteGateOutcome::Proceed)
}
