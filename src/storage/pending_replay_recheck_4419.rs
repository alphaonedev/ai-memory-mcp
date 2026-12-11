// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #4419 — decide-only current write/action admission re-check on approved
//! pending-action replay (SQLite backend, CWE-613 / CWE-863).
//!
//! When an approved `PendingAction` is executed, the requester's CURRENT
//! namespace governance admission is re-evaluated without ever queuing a
//! second pending row:
//! - `GovernanceDecision::Allow` -> proceed.
//! - `GovernanceDecision::Pending(_)` -> proceed (this approved pending action
//!   IS the approval that satisfied `GovernanceLevel::Approve`; never re-queue).
//! - `GovernanceDecision::Deny(refusal)` -> refuse under `PermissionsMode::Enforce`
//!   with [`StorageError::PendingReplayAdmissionDenied`] and emit a signed
//!   `pending_action.refused_stale_admission` audit event before any mutation.

use anyhow::Result;
use rusqlite::Connection;

use crate::config::{PermissionsMode, active_permissions_mode};
use crate::models::{GovernanceDecision, GovernedAction, PendingAction};

use super::{
    StorageError, emit_pending_action_event, evaluate_level, get, namespace_owner,
    resolve_governance_policy, ungoverned_namespace_decision,
};

/// Signed audit event emitted when an approved pending action is refused at
/// execute time because the requester's current governance admission no longer
/// allows the write (#4419).
pub(crate) const PENDING_ACTION_REFUSED_STALE_ADMISSION_EVENT: &str =
    "pending_action.refused_stale_admission";

/// Resolve the stored owner (`metadata.agent_id`) of `memory_id` for
/// owner-level `delete`/`promote` replay checks.
pub(super) fn memory_owner_for_replay(
    conn: &Connection,
    memory_id: &str,
) -> Result<Option<String>> {
    Ok(get(conn, memory_id)?.and_then(|m| {
        m.metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    }))
}

/// Decide-only current admission re-check for `pa` at execute time (#4419).
///
/// Never inserts a second pending row (`GovernanceDecision::Pending(_)` is
/// treated as already-approved for this approved action). Refuses on `Deny`
/// (and unreadable policies under `Enforce`) with a typed
/// [`StorageError::PendingReplayAdmissionDenied`].
pub(super) fn recheck_pending_replay_admission(
    conn: &Connection,
    pa: &PendingAction,
    action: GovernedAction,
    namespace: &str,
    memory_owner: Option<&str>,
    payload: Option<&serde_json::Value>,
) -> Result<()> {
    let mode = active_permissions_mode();
    if mode == PermissionsMode::Off {
        return Ok(());
    }

    let resolved = match resolve_governance_policy(conn, namespace) {
        Ok(resolved) => resolved,
        Err(e) => {
            if mode == PermissionsMode::Advisory {
                tracing::warn!(
                    target: crate::governance::GOVERNANCE_GATE_TRACE_TARGET,
                    pending_id = %pa.id,
                    namespace = %namespace,
                    agent_id = %pa.requested_by,
                    action = ?action,
                    error = %e,
                    "permissions.mode=advisory: unreadable policy during pending replay suppressed"
                );
                return Ok(());
            }
            emit_pending_action_event(conn, pa, PENDING_ACTION_REFUSED_STALE_ADMISSION_EVENT, None);
            return Err(anyhow::Error::new(
                StorageError::PendingReplayAdmissionDenied {
                    pending_id: pa.id.clone(),
                    namespace: namespace.to_string(),
                    reason: format!("governance policy unreadable: {e}"),
                },
            ));
        }
    };

    let mut decision = match resolved {
        Some(policy) => {
            let level = match action {
                GovernedAction::Store | GovernedAction::Reflect => &policy.core.write,
                GovernedAction::Delete => &policy.core.delete,
                GovernedAction::Promote => &policy.core.promote,
            };
            let ns_owner = namespace_owner(conn, namespace)?;
            let mut dec = evaluate_level(
                conn,
                action,
                namespace,
                level,
                &pa.requested_by,
                memory_owner,
                ns_owner.as_deref(),
            )?;
            if matches!(action, GovernedAction::Store | GovernedAction::Reflect)
                && !matches!(dec, GovernanceDecision::Deny(_))
                && let (Some(required), Some(body)) = (policy.core.required_scope, payload)
                && let Some(refusal) = crate::governance::required_scope_refusal(
                    required,
                    body,
                    action,
                    policy.core.write.clone(),
                    &pa.requested_by,
                    namespace,
                )
            {
                dec = GovernanceDecision::Deny(refusal);
            }
            dec
        }
        None => ungoverned_namespace_decision(mode, action, namespace, &pa.requested_by),
    };

    if mode == PermissionsMode::Advisory {
        if let GovernanceDecision::Deny(ref refusal) = decision {
            tracing::warn!(
                target: crate::governance::GOVERNANCE_GATE_TRACE_TARGET,
                pending_id = %pa.id,
                namespace = %namespace,
                agent_id = %pa.requested_by,
                action = ?action,
                reason = %refusal.reason,
                "permissions.mode=advisory: would-deny pending replay suppressed"
            );
        }
        return Ok(());
    }

    match &mut decision {
        // `Pending` here means the current policy requires approval — which
        // THIS approved pending action already carries. Never re-queue.
        GovernanceDecision::Allow | GovernanceDecision::Pending(_) => Ok(()),
        GovernanceDecision::Deny(refusal) => {
            emit_pending_action_event(conn, pa, PENDING_ACTION_REFUSED_STALE_ADMISSION_EVENT, None);
            Err(anyhow::Error::new(
                StorageError::PendingReplayAdmissionDenied {
                    pending_id: pa.id.clone(),
                    namespace: namespace.to_string(),
                    reason: refusal.reason.clone(),
                },
            ))
        }
    }
}
