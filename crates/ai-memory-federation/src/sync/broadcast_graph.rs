// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Quorum-broadcast fan-out for memory links, consolidation tombstones,
//! pending actions, and pending governance decisions.

use super::transport::{execute_quorum_fanout, single_key_dlq_entries};
use crate::config_fed::FederationConfig;
use crate::models::{Memory, MemoryLink, PendingAction, PendingDecision, field_names};
use crate::replication::{AckTracker, QuorumError};

/// Fan out a just-committed memory link to every peer via `links: [link]`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` if the internal tracker Arc cannot
/// be unwrapped.
pub async fn broadcast_link_quorum(
    config: &FederationConfig,
    link: &MemoryLink,
    namespaces: &crate::outbound_scope::policy::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "links": [link],
        "dry_run": false,
    });
    namespaces.annotate(&mut body);
    let log_id = format!("{}→{}", link.source_id, link.target_id);
    let plan = crate::outbound_scope::dispatch::DispatchPlan::new(config, &body, "link");
    let dlq_key = format!(
        "link:{}:{}:{}",
        link.source_id,
        link.target_id,
        link.relation.as_str()
    );
    let dlq_entries = single_key_dlq_entries(&plan, &dlq_key);
    execute_quorum_fanout(
        config,
        &plan,
        &log_id,
        Some(&log_id),
        dlq_entries,
        "link",
        false,
    )
    .await
}

/// Fan out a consolidation in a single `sync_push` so peers reach the same
/// terminal state as the originator.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on pathological detach race.
pub async fn broadcast_consolidate_quorum(
    config: &FederationConfig,
    new_mem: &Memory,
    deletions: &[String],
    tombstoned_sources: &[Memory],
    derived_edges: &[MemoryLink],
) -> Result<AckTracker, QuorumError> {
    let mut memories: Vec<&Memory> = Vec::with_capacity(1 + tombstoned_sources.len());
    memories.push(new_mem);
    memories.extend(tombstoned_sources.iter());

    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": memories,
        "deletions": deletions,
        "links": derived_edges,
        "dry_run": false,
    });
    let mut namespaces = crate::outbound_scope::policy::ItemNamespaces::new();
    for m in &memories {
        namespaces.insert(&m.id, &m.namespace);
    }
    namespaces.annotate(&mut body);

    let plan = crate::outbound_scope::dispatch::DispatchPlan::new(
        config,
        &body,
        crate::audit::OP_CONSOLIDATE,
    );
    let dlq_key = format!("{}:{}", crate::audit::OP_CONSOLIDATE, new_mem.id);
    let dlq_entries = single_key_dlq_entries(&plan, &dlq_key);
    execute_quorum_fanout(
        config,
        &plan,
        &new_mem.id,
        Some(&new_mem.id),
        dlq_entries,
        crate::audit::OP_CONSOLIDATE,
        false,
    )
    .await
}

/// Fan out a just-created pending-action row to every peer via `pendings`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on pathological detach race.
pub async fn broadcast_pending_quorum(
    config: &FederationConfig,
    pending: &PendingAction,
) -> Result<AckTracker, QuorumError> {
    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "pendings": [pending],
        "dry_run": false,
    });
    let plan = crate::outbound_scope::dispatch::DispatchPlan::new(config, &body, "pending");
    let dlq_entries = single_key_dlq_entries(&plan, &format!("pending:{}", pending.id));
    execute_quorum_fanout(
        config,
        &plan,
        &pending.id,
        Some(&pending.id),
        dlq_entries,
        "pending",
        false,
    )
    .await
}

/// Fan out a pending-action decision (approve/reject) to peers via
/// `pending_decisions`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on pathological detach race.
pub async fn broadcast_pending_decision_quorum(
    config: &FederationConfig,
    decision: &PendingDecision,
    namespaces: &crate::outbound_scope::policy::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    const SURFACE: &str = "pending_decision";
    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "pending_decisions": [decision],
        "dry_run": false,
    });
    namespaces.annotate(&mut body);
    let plan = crate::outbound_scope::dispatch::DispatchPlan::new(config, &body, SURFACE);
    let dlq_entries = single_key_dlq_entries(&plan, &format!("pending_decision:{}", decision.id));
    execute_quorum_fanout(
        config,
        &plan,
        &decision.id,
        Some(&decision.id),
        dlq_entries,
        SURFACE,
        false,
    )
    .await
}
