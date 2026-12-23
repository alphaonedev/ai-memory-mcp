// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #4419 — decide-only current write/action admission re-check on approved
//! pending-action replay (PostgreSQL backend, CWE-613 / CWE-863).
//!
//! Byte-for-byte parity twin of `crate::storage::pending_replay_recheck_4419`.

use ai_memory_core::models::vocab::PENDING_ACTION_REFUSED_STALE_ADMISSION_EVENT;
use ai_memory_core::models::{GovernanceDecision, GovernanceLevel, GovernedAction, PendingAction};
use ai_memory_sal::{MemoryStoreGovernance as _, StoreError, StoreResult};
use ai_memory_security::config::{PermissionsMode, active_permissions_mode};
use ai_memory_security::governance::GovernanceRefusal;

use super::{PostgresStore, to_store_err};

impl PostgresStore {
    /// Resolve the stored owner (`metadata->>'agent_id'`) of `memory_id` for
    /// owner-level `delete`/`promote` replay checks (#4419).
    pub(super) async fn pg_memory_owner_for_replay(
        &self,
        memory_id: &str,
    ) -> StoreResult<Option<String>> {
        let row: Option<(Option<String>,)> =
            sqlx::query_as("SELECT metadata->>'agent_id' FROM memories WHERE id = $1")
                .bind(memory_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| to_store_err("pg_memory_owner_for_replay", e))?;
        Ok(row.and_then(|(owner,)| owner))
    }

    /// Decide-only current admission re-check for `pa` at execute time (#4419).
    ///
    /// Never inserts a second pending row (`GovernanceDecision::Pending(_)` is
    /// treated as already-approved for this approved action). Refuses on `Deny`
    /// with [`StoreError::PermissionDenied`] and emits a best-effort signed
    /// `pending_action.refused_stale_admission` audit event before any write.
    pub(super) async fn pg_recheck_pending_replay_admission(
        &self,
        pa: &PendingAction,
        action: GovernedAction,
        namespace: &str,
        memory_owner: Option<&str>,
        payload: Option<&serde_json::Value>,
    ) -> StoreResult<()> {
        let mode = active_permissions_mode();
        if mode == PermissionsMode::Off {
            return Ok(());
        }

        let requester = pa.requested_by.as_str();
        let resolved = match self.resolve_governance_policy(namespace).await {
            Ok(policy) => policy,
            Err(e) => {
                if mode == PermissionsMode::Advisory {
                    tracing::warn!(
                        target: ai_memory_security::governance::GOVERNANCE_GATE_TRACE_TARGET,
                        pending_id = %pa.id,
                        namespace = %namespace,
                        agent_id = %requester,
                        action = ?action,
                        error = %e,
                        "permissions.mode=advisory: unreadable policy during pending replay suppressed"
                    );
                    return Ok(());
                }
                self.emit_stale_admission_refusal(pa).await;
                return Err(StoreError::PermissionDenied {
                    action: ai_memory_sal::EXECUTE_PENDING_ACTION.to_string(),
                    target: pa.id.clone(),
                    reason: format!("governance policy unreadable: {e}"),
                });
            }
        };

        let decision = match resolved {
            Some(policy) => {
                let level = match action {
                    GovernedAction::Store | GovernedAction::Reflect => &policy.core.write,
                    GovernedAction::Delete => &policy.core.delete,
                    GovernedAction::Promote => &policy.core.promote,
                };
                let mut dec = self
                    .pg_evaluate_replay_level(action, namespace, level, requester, memory_owner)
                    .await?;
                if matches!(action, GovernedAction::Store | GovernedAction::Reflect)
                    && !matches!(dec, GovernanceDecision::Deny(_))
                    && let (Some(required), Some(body)) = (policy.core.required_scope, payload)
                    && let Some(refusal) = ai_memory_security::governance::required_scope_refusal(
                        required,
                        body,
                        action,
                        policy.core.write.clone(),
                        requester,
                        namespace,
                    )
                {
                    dec = GovernanceDecision::Deny(refusal);
                }
                dec
            }
            None => {
                if mode == PermissionsMode::Advisory
                    || !ai_memory_security::governance::require_governed_namespace()
                {
                    GovernanceDecision::Allow
                } else {
                    GovernanceDecision::Deny(
                        ai_memory_security::governance::ungoverned_namespace_refusal(
                            action, namespace, requester,
                        ),
                    )
                }
            }
        };

        if mode == PermissionsMode::Advisory {
            if let GovernanceDecision::Deny(ref refusal) = decision {
                tracing::warn!(
                    target: ai_memory_security::governance::GOVERNANCE_GATE_TRACE_TARGET,
                    pending_id = %pa.id,
                    namespace = %namespace,
                    agent_id = %requester,
                    action = ?action,
                    reason = %refusal.reason,
                    "permissions.mode=advisory: would-deny pending replay suppressed"
                );
            }
            return Ok(());
        }

        match decision {
            GovernanceDecision::Allow | GovernanceDecision::Pending(_) => Ok(()),
            GovernanceDecision::Deny(refusal) => {
                self.emit_stale_admission_refusal(pa).await;
                Err(StoreError::PermissionDenied {
                    action: ai_memory_sal::EXECUTE_PENDING_ACTION.to_string(),
                    target: pa.id.clone(),
                    reason: refusal.reason,
                })
            }
        }
    }

    async fn pg_evaluate_replay_level(
        &self,
        action: GovernedAction,
        namespace: &str,
        level: &GovernanceLevel,
        requester: &str,
        memory_owner: Option<&str>,
    ) -> StoreResult<GovernanceDecision> {
        Ok(match level {
            GovernanceLevel::Any => GovernanceDecision::Allow,
            GovernanceLevel::Registered => {
                if self.is_registered_agent(requester).await? {
                    GovernanceDecision::Allow
                } else {
                    GovernanceDecision::Deny(
                        GovernanceRefusal::new(
                            action,
                            GovernanceLevel::Registered,
                            requester,
                            format!("caller '{requester}' is not a registered agent"),
                        )
                        .with_namespace(namespace),
                    )
                }
            }
            GovernanceLevel::Owner => {
                let ns_owner = match action {
                    GovernedAction::Store | GovernedAction::Reflect => {
                        self.pg_resolve_namespace_owner(namespace).await?
                    }
                    GovernedAction::Delete | GovernedAction::Promote => None,
                };
                let owner = match action {
                    GovernedAction::Store | GovernedAction::Reflect => ns_owner.as_deref(),
                    GovernedAction::Delete | GovernedAction::Promote => memory_owner,
                };
                match owner {
                    Some(o) if o == requester => GovernanceDecision::Allow,
                    Some(o) => GovernanceDecision::Deny(
                        GovernanceRefusal::new(
                            action,
                            GovernanceLevel::Owner,
                            requester,
                            format!("caller '{requester}' is not the owner ('{o}')"),
                        )
                        .with_namespace(namespace)
                        .with_owner(o),
                    ),
                    None => GovernanceDecision::Deny(
                        GovernanceRefusal::new(
                            action,
                            GovernanceLevel::Owner,
                            requester,
                            "owner-level replay action has no resolvable owner",
                        )
                        .with_namespace(namespace),
                    ),
                }
            }
            GovernanceLevel::Approve => {
                // Already approved by the pending action being executed; never
                // queue a second pending row.
                GovernanceDecision::Allow
            }
        })
    }

    async fn emit_stale_admission_refusal(&self, pa: &PendingAction) {
        if let Err(audit_err) = self
            .pg_emit_pending_action_event(pa, PENDING_ACTION_REFUSED_STALE_ADMISSION_EVENT, None)
            .await
        {
            tracing::warn!(
                target: ai_memory_security::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                pending_id = %pa.id,
                "failed to append {PENDING_ACTION_REFUSED_STALE_ADMISSION_EVENT} audit row: {audit_err}"
            );
        }
    }
}
