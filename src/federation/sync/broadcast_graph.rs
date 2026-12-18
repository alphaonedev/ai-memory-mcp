// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Quorum-broadcast fan-out for memory links, consolidation tombstones,
//! pending actions, and pending governance decisions.

use std::sync::Arc;
use std::time::Instant;

use tokio::sync::Mutex;

use super::ack::{AckOutcome, TRACKER_ARC_STILL_REFERENCED};
use super::transport::{land_push_failures, post_and_classify};
use crate::federation::config::FederationConfig;
use crate::federation::peer_tasks::PeerTasks;
use crate::models::{Memory, MemoryLink, PendingAction, PendingDecision, field_names};
use crate::replication::{AckTracker, QuorumError};

/// v0.6.2 (#325): fan out a just-committed memory link to every peer.
/// Payload rides on `sync_push` via `links: [link]`. Same quorum contract
/// as `broadcast_store_quorum`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` if the internal tracker Arc cannot
/// be unwrapped (only occurs under a pathological detach race).
pub async fn broadcast_link_quorum(
    config: &FederationConfig,
    link: &MemoryLink,
    namespaces: &crate::federation::outbound_scope::policy::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "links": [link],
        "dry_run": false,
    });
    // #9996 (vote V2-9996 C-1) — the namespaces of the ids this push
    // names; an id with none goes only to an all-namespaces peer.
    namespaces.annotate(&mut body);
    let log_id = format!("{}→{}", link.source_id, link.target_id);

    // #2667 — DLQ landing bookkeeping (mirrors the store/delete lanes).
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan =
        crate::federation::outbound_scope::dispatch::DispatchPlan::new(config, &body, "link");
    plan.record_quorum_scope(&mut *tracker.lock().await, "link");
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let log_id = log_id.clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &log_id,
                Some(&log_id),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!("federation: link peer {peer_id} failed for {log_id}: {reason}");
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: link peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    if !joins.is_empty() {
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    tracing::debug!(
                        "federation: post-quorum link peer {peer_id} did not ack: {reason}"
                    );
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    land_push_failures(
        config,
        &tracker,
        &plan,
        explicit_failures,
        &format!(
            "link:{}:{}:{}",
            link.source_id,
            link.target_id,
            link.relation.as_str()
        ),
        "link",
    )
    .await;
    Ok(tracker)
}

/// v0.6.2 (#326): fan out a consolidation in a single `sync_push` so peers
/// reach the SAME terminal state as the originator. Mirrors the local
/// disposition of `db::consolidate`:
///
/// - **`deletions`** — the legacy hard-DELETE disposition: source ids the peer
///   must reap (populated only when `consolidate_tombstone_sources` is OFF).
/// - **`tombstoned_sources`** — #2860: the RETAINED, `lifecycle_state`-flipped
///   source rows under the v1.0.0-default TOMBSTONE disposition. Riding the
///   normal `memories[]` lane, they converge via the receiver's LWW
///   `insert_if_newer`/`merge_inbound` (the `SignableWrite` envelope excludes
///   `lifecycle_state` + `content` is unchanged, so each source's original
///   `write_signature` still verifies). Peers thus RETAIN + tombstone the
///   sources instead of hard-deleting them — closing the divergence where the
///   origin tombstoned while the `deletions[]` lane made peers hard-delete.
/// - **`derived_edges`** — #2860: the navigable `C -> source` `derived_from`
///   lineage edges, riding the existing `links[]` lane so the lineage DAG
///   converges (the `deletions[]` legacy path emits none — cascade would reap
///   them; `metadata.derived_from` carries provenance there instead).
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
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    // #2860 — the consolidated row FIRST, then any tombstoned source rows, so a
    // strict-write-sig peer applies the (self-relayed, agent-attested)
    // consolidation and converges the sources' tombstone state in one push.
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
    // #9996 (vote V2-9996 C-1) — the id-only items (`links`, `deletions`) are
    // admitted against the namespaces of the rows the push carries: the
    // consolidated row and the tombstoned sources. A legacy hard-delete id
    // whose row is not in the push stays unresolved, so a narrowed peer is
    // never sent it (counted under the unresolved label).
    let mut namespaces = crate::federation::outbound_scope::policy::ItemNamespaces::new();
    for m in &memories {
        namespaces.insert(&m.id, &m.namespace);
    }
    namespaces.annotate(&mut body);

    // #2667 — DLQ landing bookkeeping (mirrors the store/delete lanes).
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan = crate::federation::outbound_scope::dispatch::DispatchPlan::new(
        config,
        &body,
        crate::audit::OP_CONSOLIDATE,
    );
    plan.record_quorum_scope(&mut *tracker.lock().await, crate::audit::OP_CONSOLIDATE);
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let target_id = new_mem.id.clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target_id,
                Some(&target_id),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!(
                    "federation: consolidate peer {peer_id} failed for {}: {reason}",
                    new_mem.id
                );
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: consolidate peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    if !joins.is_empty() {
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    tracing::debug!(
                        "federation: post-quorum consolidate peer {peer_id} did not ack: {reason}"
                    );
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    // #2667 — PREFIXED key: the legacy-mode body carries `deletions[]`, so a
    // bare `new_mem.id` key would trip `payload_is_delete` and the replay
    // restore-race guard would supersede the whole consolidation (new_mem is
    // live). The `consolidate:` prefix makes the guard's lookup miss → replay.
    land_push_failures(
        config,
        &tracker,
        &plan,
        explicit_failures,
        &format!("{}:{}", crate::audit::OP_CONSOLIDATE, new_mem.id),
        crate::audit::OP_CONSOLIDATE,
    )
    .await;
    Ok(tracker)
}

/// v0.6.2 (S34): fan out a just-created pending-action row to every peer
/// via `sync_push.pendings`. Callers pass the fully-hydrated `PendingAction`
/// read from their local `pending_actions` table so peers can upsert it
/// with the same id / status / approvals tuple the originator has. Mirrors
/// the quorum semantics of `broadcast_store_quorum` — local pending row
/// is already persisted at call time; peer acks are counted against
/// `policy.write_quorum`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on pathological detach race.
pub async fn broadcast_pending_quorum(
    config: &FederationConfig,
    pending: &PendingAction,
) -> Result<AckTracker, QuorumError> {
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "pendings": [pending],
        "dry_run": false,
    });

    // #2667 — DLQ landing bookkeeping (mirrors the store/delete lanes).
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan =
        crate::federation::outbound_scope::dispatch::DispatchPlan::new(config, &body, "pending");
    plan.record_quorum_scope(&mut *tracker.lock().await, "pending");
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let target_id = pending.id.clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target_id,
                Some(&target_id),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!(
                    "federation: pending peer {peer_id} failed for {}: {reason}",
                    pending.id
                );
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: pending peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    if !joins.is_empty() {
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    tracing::debug!(
                        "federation: post-quorum pending peer {peer_id} did not ack: {reason}"
                    );
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    land_push_failures(
        config,
        &tracker,
        &plan,
        explicit_failures,
        &format!("pending:{}", pending.id),
        "pending",
    )
    .await;
    Ok(tracker)
}

/// v0.6.2 (S34): fan out a pending-action decision (approve/reject) to
/// peers via `sync_push.pending_decisions`. Without this, an approve on
/// node-2 leaves the row in `status='pending'` on node-1 and the caller
/// sees inconsistent governance state across the cluster. Peers apply
/// via `db::decide_pending_action` which is a no-op on already-decided
/// rows — replay-safe.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on pathological detach race.
pub async fn broadcast_pending_decision_quorum(
    config: &FederationConfig,
    decision: &PendingDecision,
    namespaces: &crate::federation::outbound_scope::policy::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    /// The surface name this broadcast records in scope rows and failure lanes.
    const SURFACE: &str = "pending_decision";
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "pending_decisions": [decision],
        "dry_run": false,
    });
    // #9996 (vote V2-9996 C-1) — the namespaces of the ids this push
    // names; an id with none goes only to an all-namespaces peer.
    namespaces.annotate(&mut body);

    // #2667 — DLQ landing bookkeeping (mirrors the store/delete lanes).
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan =
        crate::federation::outbound_scope::dispatch::DispatchPlan::new(config, &body, SURFACE);
    plan.record_quorum_scope(&mut *tracker.lock().await, SURFACE);
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let target_id = decision.id.clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target_id,
                Some(&target_id),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!(
                    "federation: pending-decision peer {peer_id} failed for {}: {reason}",
                    decision.id
                );
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: pending-decision peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    if !joins.is_empty() {
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    tracing::debug!(
                        "federation: post-quorum pending-decision peer {peer_id} did not ack: {reason}"
                    );
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    land_push_failures(
        config,
        &tracker,
        &plan,
        explicit_failures,
        &format!("pending_decision:{}", decision.id),
        SURFACE,
    )
    .await;
    Ok(tracker)
}
