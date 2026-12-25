// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Quorum-broadcast fan-out for control-plane & governance mutations (action
//! transitions, checkpoint resolutions, signals, namespace metadata) plus
//! terminal batched bulk catch-up push.

use super::ack::{ActionTransitionOp, http_status_reason, success_report_non_ack_reason};
use super::transport::{
    CATCHUP_HEADER, CATCHUP_HEADER_VALUE_BULK, build_governed_peer_post,
    drain_push_response_capped, execute_quorum_fanout, push_response_too_large_reason,
    single_key_dlq_entries,
};
use crate::config_fed::FederationConfig;
use crate::models::{Memory, NamespaceMetaEntry, field_names};
use crate::peer_tasks::PeerTasks;
use crate::replication::{AckTracker, QuorumError};

/// `#10830` (`DIST-P1-4`) — build a signed `ActionTransitionOp` for a `#2419`
/// lease-expiry `Claimed -> Pending` requeue so federation peers converge when
/// a lease expires on this node. `claimed_by` carries `node_agent_id` for
/// cryptographic signature attribution; receivers clear `actions.claimed_by` to
/// `NULL` when applying a transition to `ActionState::Pending`.
#[must_use]
pub fn build_signed_lease_requeue_op(
    keypair: Option<&crate::identity::keypair::AgentKeypair>,
    action_id: &str,
    namespace: &str,
    node_agent_id: &str,
    now: i64,
) -> ActionTransitionOp {
    use rand_core::RngCore as _;
    let mut nonce = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let (signature, signer_pubkey) = match keypair {
        Some(kp) if kp.can_sign() => {
            let signable = crate::identity::sign::SignableTransition {
                action_id,
                namespace,
                from_state: crate::models::ActionState::Claimed.as_str(),
                to_state: crate::models::ActionState::Pending.as_str(),
                claimed_by: Some(node_agent_id),
                nonce: &nonce,
                created_at: now,
            };
            match crate::identity::sign::sign_transition(kp, &signable) {
                Ok(sig) => (sig, kp.public.to_bytes().to_vec()),
                Err(e) => {
                    tracing::warn!(
                        action_id,
                        error = %e,
                        "lease_sweep: sign_transition failed for requeue op"
                    );
                    (Vec::new(), Vec::new())
                }
            }
        }
        _ => (Vec::new(), Vec::new()),
    };
    ActionTransitionOp {
        action_id: action_id.to_string(),
        from_state: crate::models::ActionState::Claimed,
        to_state: crate::models::ActionState::Pending,
        claimed_by: Some(node_agent_id.to_string()),
        vector_clock: serde_json::Value::Null,
        updated_at: now,
        signature,
        signer_pubkey,
        nonce: nonce.to_vec(),
    }
}

/// `#10830` (`DIST-P1-4`) — broadcast signed `Claimed -> Pending` transition
/// ops for every `#2419` lease-expiry requeued action.
pub async fn broadcast_lease_requeues(
    config: &FederationConfig,
    keypair: Option<&crate::identity::keypair::AgentKeypair>,
    requeued: &[crate::store::sal_workflows::RequeuedLeaseAction],
    now: i64,
) {
    for item in requeued {
        let op = build_signed_lease_requeue_op(
            keypair,
            &item.action_id,
            &item.namespace,
            &config.sender_agent_id,
            now,
        );
        let namespaces =
            crate::outbound_scope::policy::ItemNamespaces::of(&item.action_id, &item.namespace);
        if let Err(e) = broadcast_action_transition_quorum(config, &op, &namespaces).await {
            tracing::warn!(
                target: crate::models::vocab::LEASE_SWEEP_TRACE_TARGET,
                action_id = %item.action_id,
                error = %e,
                "lease sweep: broadcast_action_transition_quorum failed for requeued action"
            );
        }
    }
}

/// #1718 Commit B — fan out an action-state transition to peers via
/// `action_transitions`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on pathological detach race.
pub async fn broadcast_action_transition_quorum(
    config: &FederationConfig,
    op: &ActionTransitionOp,
    namespaces: &crate::outbound_scope::policy::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    const SURFACE: &str = "action_transition";
    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "action_transitions": [op],
        "dry_run": false,
    });
    namespaces.annotate(&mut body);
    let plan = crate::outbound_scope::dispatch::DispatchPlan::new(config, &body, SURFACE);
    let dlq_key = format!(
        "action_transition:{}:{}:{}",
        op.action_id,
        op.to_state.as_str(),
        op.updated_at
    );
    let dlq_entries = single_key_dlq_entries(&plan, &dlq_key);
    execute_quorum_fanout(
        config,
        &plan,
        &op.action_id,
        Some(&op.action_id),
        dlq_entries,
        SURFACE,
        false,
    )
    .await
}

/// FED-RQ-01 (#1936) — fan out a resolved commit-checkpoint to peers via
/// `checkpoints`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on pathological detach race.
pub async fn broadcast_checkpoint_resolution_quorum(
    config: &FederationConfig,
    checkpoint: &crate::models::Checkpoint,
) -> Result<AckTracker, QuorumError> {
    const SURFACE: &str = "checkpoint_resolution";
    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "checkpoints": [checkpoint],
        "dry_run": false,
    });
    let plan = crate::outbound_scope::dispatch::DispatchPlan::new(config, &body, SURFACE);
    let dlq_entries = single_key_dlq_entries(&plan, &format!("checkpoint:{}", checkpoint.id));
    execute_quorum_fanout(
        config,
        &plan,
        &checkpoint.id,
        Some(&checkpoint.id),
        dlq_entries,
        SURFACE,
        false,
    )
    .await
}

/// #1718 Commit B — fan out a freshly-created signal to peers via `signals`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on pathological detach race.
pub async fn broadcast_signal_create_quorum(
    config: &FederationConfig,
    signal: &crate::models::signal::Signal,
) -> Result<AckTracker, QuorumError> {
    const SURFACE: &str = "signal";
    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "signals": [signal],
        "dry_run": false,
    });
    let plan = crate::outbound_scope::dispatch::DispatchPlan::new(config, &body, SURFACE);
    let dlq_entries = single_key_dlq_entries(&plan, &format!("signal:{}", signal.id));
    execute_quorum_fanout(
        config,
        &plan,
        &signal.id,
        Some(&signal.id),
        dlq_entries,
        SURFACE,
        false,
    )
    .await
}

/// v0.6.2 (S35): fan out a `namespace_meta` row to peers.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on pathological detach race.
pub async fn broadcast_namespace_meta_quorum(
    config: &FederationConfig,
    entry: &NamespaceMetaEntry,
) -> Result<AckTracker, QuorumError> {
    const SURFACE: &str = "namespace_meta";
    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "namespace_meta": [entry],
        "dry_run": false,
    });
    let plan = crate::outbound_scope::dispatch::DispatchPlan::new(config, &body, SURFACE);
    let dlq_entries = single_key_dlq_entries(&plan, &format!("namespace_meta:{}", entry.namespace));
    execute_quorum_fanout(
        config,
        &plan,
        &entry.namespace,
        Some(&entry.namespace),
        dlq_entries,
        SURFACE,
        false,
    )
    .await
}

/// v0.6.2 (S35 follow-up): fan out a namespace-standard clear to peers via
/// `namespace_meta_clears`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on pathological detach race.
pub async fn broadcast_namespace_meta_clear_quorum(
    config: &FederationConfig,
    namespaces: &[String],
) -> Result<AckTracker, QuorumError> {
    const SURFACE: &str = "namespace_meta_clear";
    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "namespace_meta_clears": namespaces,
        "dry_run": false,
    });
    let target_id = namespaces.join(",");
    let plan = crate::outbound_scope::dispatch::DispatchPlan::new(config, &body, SURFACE);
    let dlq_entries = single_key_dlq_entries(&plan, &format!("namespace_meta_clear:{target_id}"));
    execute_quorum_fanout(
        config,
        &plan,
        &target_id,
        Some(&target_id),
        dlq_entries,
        SURFACE,
        false,
    )
    .await
}

/// v0.6.2 Patch 2 (S40): post-fanout catchup for `bulk_create`.
pub async fn bulk_catchup_push(
    config: &FederationConfig,
    memories: &[Memory],
) -> Vec<(String, String)> {
    if memories.is_empty() || config.peers.is_empty() {
        return Vec::new();
    }
    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": memories,
        "dry_run": false,
    });
    let plan = crate::outbound_scope::dispatch::DispatchPlan::new(config, &body, "bulk_catchup");
    let mut joins: PeerTasks<(String, Result<(), String>)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let url = peer.sync_push_url.clone();
        let id = peer.id.clone();
        let payload = scoped.body().clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let mut req = match build_governed_peer_post(
                &client,
                &url,
                &payload,
                api_key.as_deref(),
                signing_key.as_deref(),
            ) {
                Ok(req) => req,
                Err(reason) => {
                    crate::freshness::record(
                        &id,
                        crate::freshness::Direction::Push,
                        crate::freshness::Observation::Failure(
                            crate::freshness::FailureClass::Other,
                        ),
                    );
                    return (id, Err(reason));
                }
            };
            req = req.header(CATCHUP_HEADER, CATCHUP_HEADER_VALUE_BULK);
            use crate::freshness::{FailureClass, Observation};
            let (outcome, observation) = match req.send().await {
                Ok(resp) if resp.status().is_success() => {
                    match crate::capped_body::read_body_capped(
                        resp,
                        crate::capped_body::push_response_cap(),
                    )
                    .await
                    {
                        Err(e @ crate::capped_body::BodyReadError::TooLarge { .. }) => (
                            Err(push_response_too_large_reason(&e)),
                            Observation::Failure(FailureClass::NotApplied),
                        ),
                        read => {
                            let applied = read
                                .ok()
                                .and_then(|bytes| {
                                    serde_json::from_slice::<serde_json::Value>(&bytes).ok()
                                })
                                .is_some_and(|v| success_report_non_ack_reason(&v).is_none());
                            let observation = if applied {
                                Observation::Success
                            } else {
                                Observation::Failure(FailureClass::NotApplied)
                            };
                            (Ok(()), observation)
                        }
                    }
                }
                Ok(resp) => {
                    let status = resp.status();
                    drain_push_response_capped(resp).await;
                    (
                        Err(http_status_reason(status)),
                        Observation::Failure(FailureClass::from_http_status(status.as_u16())),
                    )
                }
                Err(e) => (
                    Err(crate::url_display::network_failure(&e)),
                    Observation::Failure(FailureClass::Unreachable),
                ),
            };
            crate::freshness::record(&id, crate::freshness::Direction::Push, observation);
            (id, outcome)
        });
    }
    let mut errors = Vec::new();
    while let Some(res) = joins.join_next().await {
        match res {
            Ok((peer_id, Err(err))) => {
                tracing::warn!("bulk_catchup_push: peer {peer_id} failed: {err}");
                errors.push((peer_id, err));
            }
            Ok((_, Ok(()))) => {}
            Err(e) => {
                tracing::warn!("bulk_catchup_push: join error: {e}");
                let reason = e.error.to_string();
                errors.push((e.peer_id, reason));
            }
        }
    }
    errors
}

/// `#10830` (`NHI-P1-6`) — fan out signed `agent_lineage` key-succession
/// records to peers via `/sync/push` `lineage_records[]`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on pathological detach race.
pub async fn broadcast_lineage_records_quorum(
    config: &FederationConfig,
    records: &[crate::identity::lineage::WireLineageRecord],
) -> Result<AckTracker, QuorumError> {
    const SURFACE: &str = "lineage_records";
    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        (crate::receive_auth::LANE_LINEAGE_RECORDS): records,
        "dry_run": false,
    });
    let plan = crate::outbound_scope::dispatch::DispatchPlan::new(config, &body, SURFACE);
    let subject = records.first().map_or_else(
        || "lineage:empty".to_string(),
        |r| format!("lineage:{}:{}", r.agent_id, r.epoch),
    );
    let dlq_entries = single_key_dlq_entries(&plan, &subject);
    execute_quorum_fanout(
        config,
        &plan,
        &subject,
        Some(&subject),
        dlq_entries,
        SURFACE,
        false,
    )
    .await
}
