// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 adapter bridging [`crate::approvals::signed::EscalationDeferrer`] to
//! [`super::defer_or_queue`] while keeping [`super::DeferredEscalation`] in
//! `escalation_deferral.rs` (`#8168`).

use anyhow::Result;
use rusqlite::Connection;

use super::{DeferredEscalation, defer_or_queue};
use crate::models::GovernedAction;

/// L3 adapter implementing [`crate::approvals::signed::EscalationDeferrer`]
/// while keeping [`DeferredEscalation`] intact at this module path (`#8168`).
pub(crate) struct StorageEscalationDeferrer;

impl crate::approvals::signed::EscalationDeferrer for StorageEscalationDeferrer {
    fn defer_or_queue(
        &self,
        conn: &Connection,
        intent: crate::approvals::signed::EscalationIntent,
    ) -> Result<()> {
        defer_or_queue(
            conn,
            DeferredEscalation {
                pending_id: intent.pending_id,
                action: intent.action,
                namespace: intent.namespace,
                memory_id: intent.memory_id,
                requested_by: intent.requested_by,
                rule_id: intent.rule_id,
                payload: intent.payload,
            },
        )
    }
}

/// Route a governance `Escalate` verdict to the approval gate using
/// [`StorageEscalationDeferrer`].
///
/// # Errors
/// Propagates the storage error from queueing or deferring the pending action.
#[expect(
    clippy::too_many_arguments,
    reason = "preserves the historical route_escalation_to_approval_gate signature"
)]
pub fn route_escalation_to_approval_gate(
    conn: &Connection,
    action: GovernedAction,
    namespace: &str,
    memory_id: Option<&str>,
    requested_by: &str,
    payload: &serde_json::Value,
    rule_id: &str,
    reason: &str,
) -> Result<String> {
    crate::approvals::signed::route_escalation_to_approval_gate_with(
        &StorageEscalationDeferrer,
        conn,
        action,
        namespace,
        memory_id,
        requested_by,
        payload,
        rule_id,
        reason,
    )
}
