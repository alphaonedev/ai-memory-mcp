// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Quorum-broadcast fan-out for control-plane & governance mutations (action
//! transitions, checkpoint resolutions, signals, namespace metadata) plus
//! terminal batched bulk catch-up push.

use std::sync::Arc;
use std::time::Instant;

use tokio::sync::Mutex;

use super::ack::{
    AckOutcome, ActionTransitionOp, TRACKER_ARC_STILL_REFERENCED, http_status_reason,
    success_report_non_ack_reason,
};
use super::transport::{
    CATCHUP_HEADER, CATCHUP_HEADER_VALUE_BULK, build_governed_peer_post,
    drain_push_response_capped, land_push_failures, post_and_classify,
    push_response_too_large_reason,
};
use crate::federation::config::FederationConfig;
use crate::federation::peer_tasks::PeerTasks;
use crate::models::{Memory, NamespaceMetaEntry, field_names};
use crate::replication::{AckTracker, QuorumError};

/// #1718 Commit B — fan out an action-state transition to peers via the
/// `/sync/push` envelope's `action_transitions` subcollection and collect
/// W-of-N acks. Mirrors [`broadcast_pending_quorum`] exactly (reusing
/// `AckTracker` + `finalise_quorum`); only the subcollection key + target id
/// differ. Wired into the action-transition write path by Commit C.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on the pathological detach race
/// where the tracker `Arc` is still referenced after fan-out.
pub async fn broadcast_action_transition_quorum(
    config: &FederationConfig,
    op: &ActionTransitionOp,
    namespaces: &crate::federation::outbound_scope::policy::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    /// The surface name this broadcast records in scope rows and failure lanes.
    const SURFACE: &str = "action_transition";
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "action_transitions": [op],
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
        let target_id = op.action_id.clone();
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
                const M_BC01: &str = "federation: action-transition peer";
                let id = &op.action_id;
                tracing::warn!("{M_BC01} {peer_id} failed for {id}: {reason}");
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: action-transition peer join error: {e}");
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
                    const M_BC02: &str = "federation: post-quorum action-transition peer";
                    const M_NOACK: &str = "did not ack:";
                    tracing::debug!("{M_BC02} {peer_id} {M_NOACK} {reason}");
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    // #2667 — PER-TRANSITION key: the action state machine is NON-monotonic
    // (CAS-guarded on `from_state`), so a last-wins `action_id` key would drop
    // an intermediate transition and strand a peer whose CAS then never matches.
    // Keying on (action_id, to_state, updated_at) preserves every distinct
    // transition while idempotently coalescing retries of the same one.
    land_push_failures(
        config,
        &tracker,
        &plan,
        explicit_failures,
        &format!(
            "action_transition:{}:{}:{}",
            op.action_id,
            op.to_state.as_str(),
            op.updated_at
        ),
        SURFACE,
    )
    .await;
    Ok(tracker)
}

/// FED-RQ-01 (#1936) — fan out a resolved commit-checkpoint to peers via the
/// `/sync/push` envelope's `checkpoints` subcollection and collect W-of-N acks.
/// Mirrors [`broadcast_action_transition_quorum`] exactly (reusing `AckTracker`
/// + `finalise_quorum`); only the subcollection key + target id differ. The
/// `Checkpoint` model already carries its Ed25519 resolution `signature` +
/// `resolver_pubkey`, so the receiver
/// (`receive_auth::authorize_remote_checkpoint_resolution`) can verify the
/// resolution's authorship against the resolver's enrolled key end-to-end;
/// checkpoints dedupe on their id under the first-resolution-wins apply
/// (`checkpoints::apply_inbound_resolution`). The `EpochAdvance` epoch-freeze
/// checkpoint rides this transport (§25.2). Format spine votes: `4d3ea1c5` +
/// #1947 decision `00d599ec`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on the pathological detach race
/// where the tracker `Arc` is still referenced after fan-out.
pub async fn broadcast_checkpoint_resolution_quorum(
    config: &FederationConfig,
    checkpoint: &crate::models::Checkpoint,
) -> Result<AckTracker, QuorumError> {
    /// The surface name this broadcast records in scope rows and failure lanes.
    const SURFACE: &str = "checkpoint_resolution";
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "checkpoints": [checkpoint],
        "dry_run": false,
    });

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
        let target_id = checkpoint.id.clone();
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
                const M_BC03: &str = "federation: checkpoint-resolution peer";
                let id = &checkpoint.id;
                tracing::warn!("{M_BC03} {peer_id} failed for {id}: {reason}");
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: checkpoint-resolution peer join error: {e}");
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
                    const M_BC04: &str = "federation: post-quorum checkpoint-resolution peer";
                    const M_NOACK: &str = "did not ack:";
                    tracing::debug!("{M_BC04} {peer_id} {M_NOACK} {reason}");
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
        &format!("checkpoint:{}", checkpoint.id),
        SURFACE,
    )
    .await;
    Ok(tracker)
}

/// #1718 Commit B — fan out a freshly-created signal to peers via the
/// `/sync/push` envelope's `signals` subcollection and collect W-of-N acks.
/// Mirrors [`broadcast_pending_quorum`] exactly. The `Signal` model already
/// carries its Ed25519 `signature` + `sender_pubkey`, so the receiver
/// (Commit A) can verify authorship end-to-end; signals dedupe on their
/// UUID `id` (idempotent `INSERT … ON CONFLICT(id) DO NOTHING`). Wired into
/// the `signal_send` write path by Commit C.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on the pathological detach race.
pub async fn broadcast_signal_create_quorum(
    config: &FederationConfig,
    signal: &crate::models::signal::Signal,
) -> Result<AckTracker, QuorumError> {
    /// The surface name this broadcast records in scope rows and failure lanes.
    const SURFACE: &str = "signal";
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "signals": [signal],
        "dry_run": false,
    });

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
        let target_id = signal.id.clone();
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
                const M_BC05: &str = "federation: signal peer";
                let id = &signal.id;
                tracing::warn!("{M_BC05} {peer_id} failed for {id}: {reason}");
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: signal peer join error: {e}");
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
                    const M_BC06: &str = "federation: post-quorum signal peer";
                    const M_NOACK: &str = "did not ack:";
                    tracing::debug!("{M_BC06} {peer_id} {M_NOACK} {reason}");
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
        &format!("signal:{}", signal.id),
        SURFACE,
    )
    .await;
    Ok(tracker)
}

/// v0.6.2 (S35): fan out a `namespace_meta` row (the `(namespace,
/// standard_id, parent_namespace)` tuple set by `set_namespace_standard`)
/// to peers via `sync_push.namespace_meta`. Without this, peers see the
/// standard memory (already fanned out via `broadcast_store_quorum`) but
/// not the meta row tying it to a namespace + parent — so the
/// parent-chain walk on the peer falls through to `auto_detect_parent`
/// and can return a different ancestor than the originator.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on pathological detach race.
pub async fn broadcast_namespace_meta_quorum(
    config: &FederationConfig,
    entry: &NamespaceMetaEntry,
) -> Result<AckTracker, QuorumError> {
    /// The surface name this broadcast records in scope rows and failure lanes.
    const SURFACE: &str = "namespace_meta";
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "namespace_meta": [entry],
        "dry_run": false,
    });

    let target_id = entry.namespace.clone();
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
        let target = target_id.clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target,
                Some(&target),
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
                const M_BC07: &str = "federation: namespace_meta peer";
                let ns = &entry.namespace;
                tracing::warn!("{M_BC07} {peer_id} failed for {ns}: {reason}");
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: namespace_meta peer join error: {e}");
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
                    const M_BC08: &str = "federation: post-quorum namespace_meta peer";
                    const M_NOACK: &str = "did not ack:";
                    tracing::debug!("{M_BC08} {peer_id} {M_NOACK} {reason}");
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
        &format!("namespace_meta:{}", entry.namespace),
        SURFACE,
    )
    .await;
    Ok(tracker)
}

/// v0.6.2 (S35 follow-up): fan out a namespace-standard *clear* to peers
/// via `sync_push.namespace_meta_clears`. PR #363 shipped set-side fanout
/// via `broadcast_namespace_meta_quorum` but left the clear path local-only
/// — alice clearing on node-1 didn't propagate to bob on node-2, so the
/// scenario-35 cross-peer clear assertion failed.
///
/// Same quorum contract as the set broadcast: local-write pre-counted, one
/// POST per peer, `sync_push` bodies stuffed with the list of cleared
/// namespaces, first W-of-N acks win.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on pathological detach race.
pub async fn broadcast_namespace_meta_clear_quorum(
    config: &FederationConfig,
    namespaces: &[String],
) -> Result<AckTracker, QuorumError> {
    /// The surface name this broadcast records in scope rows and failure lanes.
    const SURFACE: &str = "namespace_meta_clear";
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "namespace_meta_clears": namespaces,
        "dry_run": false,
    });

    // Use the joined namespace list as the ack-classifier's `target_id` so
    // post-quorum logs carry enough context to trace back to the operation.
    let target_id = namespaces.join(",");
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
        let target = target_id.clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target,
                Some(&target),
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
                const M_BC09: &str = "federation: namespace_meta_clear peer";
                tracing::warn!("{M_BC09} {peer_id} failed for [{target_id}]: {reason}");
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: namespace_meta_clear peer join error: {e}");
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
                    const M_BC10: &str = "federation: post-quorum namespace_meta_clear peer";
                    const M_NOACK: &str = "did not ack:";
                    tracing::debug!("{M_BC10} {peer_id} {M_NOACK} {reason}");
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
        &format!("namespace_meta_clear:{target_id}"),
        SURFACE,
    )
    .await;
    Ok(tracker)
}

/// v0.6.2 Patch 2 (S40): post-fanout catchup for `bulk_create`.
///
/// After the per-row `broadcast_store_quorum` fanouts complete, issue a
/// single batched `sync_push` per peer with *every* row the leader just
/// committed. Peer-side `insert_if_newer` is idempotent, so rows that
/// already landed via the per-row fanout are no-ops on the peer; rows
/// that a peer missed (post-quorum detach failure + retry both failed,
/// or post-quorum detach timed out on that peer) are applied.
///
/// ## Why a catchup batch in addition to retry-once?
///
/// v3r26 hermes-tls S40 and v3r27 ironclaw-off S40 both showed a
/// single row missing on one specific peer (499/500) despite the
/// retry-once fix in [`post_and_classify`]. Retry-once is a probability
/// improver, not a guarantee: a peer under sustained SQLite-mutex
/// contention can drop two consecutive POSTs inside the ~250ms retry
/// window. A terminal batched catchup closes that last gap at O(1)
/// extra POST per peer instead of O(N) retries per row.
///
/// ## Safety
///
/// - Idempotent: peer's `insert_if_newer` matches on `id` + `updated_at`
///   and no-ops on already-applied rows.
/// - Quorum contract unchanged: the catchup runs AFTER quorum has been
///   met and the HTTP response shape decided. It cannot weaken any
///   guarantee; it only strengthens eventual consistency.
/// - Non-blocking for caller semantics: errors are logged and returned
///   but the leader still returns 200 to the client. The `bulk_create`
///   HTTP contract only promises local commit + W-1 peer acks, and
///   those have already landed by the time this is called.
///
/// Returns a map of `peer_id -> error string` for peers where the
/// catchup POST itself failed (logged by the caller). A successful
/// catchup POST appears in the map as an empty string or is omitted.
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
    // #9996 — catch-up obeys the same outbound scope as the live lanes.
    let plan = crate::federation::outbound_scope::dispatch::DispatchPlan::new(
        config,
        &body,
        "bulk_catchup",
    );
    let mut joins: PeerTasks<(String, Result<(), String>)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let url = peer.sync_push_url.clone();
        let id = peer.id.clone();
        let payload = scoped.body().clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            // #3148 — the catch-up batch is a FULL memory-content egress, so
            // it goes through the SAME `build_governed_peer_post` builder the
            // per-row fanout uses: the `NetworkRequest` governance gate runs
            // BEFORE any byte leaves the process (an operator refuse-rule for
            // this peer host now blocks the batch lane too, and the daemon
            // hook emits the `governance.check` signed_events row), and the
            // FED-P3a credential / FED-P4d chain headers ride along with the
            // signature / nonce / api-key / peer-id set. Pre-fix this lane
            // open-coded its own request and honoured NEITHER.
            let mut req = match build_governed_peer_post(
                &client,
                &url,
                &payload,
                api_key.as_deref(),
                signing_key.as_deref(),
            ) {
                Ok(req) => req,
                Err(reason) => {
                    // #3654 — a local refusal before any byte left is still a
                    // failed push to this peer.
                    crate::federation::freshness::record(
                        &id,
                        crate::federation::freshness::Direction::Push,
                        crate::federation::freshness::Observation::Failure(
                            crate::federation::freshness::FailureClass::Other,
                        ),
                    );
                    return (id, Err(reason));
                }
            };
            // No Idempotency-Key on the batch — the batch is itself an
            // idempotent replay, and the peer's `insert_if_newer`
            // dedupes per row by (id, updated_at).
            req = req.header(CATCHUP_HEADER, CATCHUP_HEADER_VALUE_BULK);
            use crate::federation::freshness::{FailureClass, Observation};
            let (outcome, observation) = match req.send().await {
                Ok(resp) if resp.status().is_success() => {
                    // #1579 B5 — drain the (success) body so the
                    // connection returns to the keep-alive pool.
                    // #3654 — and read the receiver's own report while doing
                    // so: the peer's push freshness counts a batch as a
                    // success only when the peer applied it (#2341). #9996
                    // (vote V2-9996 C-2) — an unreadable 2xx body is no proof
                    // of apply, as in `post_once`, so it is not a success.
                    // #4033 — through the ONE capped reader. An OVERSIZE
                    // report is a failed push to this peer.
                    match crate::federation::capped_body::read_body_capped(
                        resp,
                        crate::federation::capped_body::push_response_cap(),
                    )
                    .await
                    {
                        Err(e @ crate::federation::capped_body::BodyReadError::TooLarge { .. }) => {
                            (
                                Err(push_response_too_large_reason(&e)),
                                Observation::Failure(FailureClass::NotApplied),
                            )
                        }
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
                    // #1579 B5 — same drain on the error arm; see
                    // `post_once` for the fresh-handshake rationale.
                    let status = resp.status();
                    drain_push_response_capped(resp).await;
                    // #3148 — reuse the canonical `http {status}` shape helper
                    // rather than re-inlining the literal (pm-v3.1).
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
            crate::federation::freshness::record(
                &id,
                crate::federation::freshness::Direction::Push,
                observation,
            );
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
                // #3654 — the failed task keeps its peer (pre-#3654 this
                // pushed the literal "unknown").
                tracing::warn!("bulk_catchup_push: join error: {e}");
                let reason = e.error.to_string();
                errors.push((e.peer_id, reason));
            }
        }
    }
    errors
}
