// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Bounded per-peer outbound fanout concurrency (`Semaphore`), tracked
//! post-quorum background task draining (`TaskTracker`), and cooperative
//! `SIGTERM`/`SIGINT` cancellation (`CancellationToken`) (`#10830` `PERF-P0-4`).

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::runtime_context::{CancellationToken, RuntimeContext, TaskTracker};

/// Env override for the maximum number of concurrent outbound fanout requests
/// permitted per federation peer.
pub const ENV_FED_MAX_IN_FLIGHT_PER_PEER: &str = "AI_MEMORY_FED_MAX_IN_FLIGHT_PER_PEER";

/// Default per-peer outbound fanout concurrency ceiling. Prevents a single
/// slow or partitioned peer from accumulating unbounded detached tasks during
/// write bursts.
pub const DEFAULT_MAX_IN_FLIGHT_PER_PEER: usize = 32;

/// Reason stamped onto a push-DLQ row when the per-peer outbound fanout
/// semaphore is saturated and backpressure diverts the write directly to DLQ.
pub const PEER_FANOUT_SATURATED_REASON: &str = "peer_fanout_saturated";

/// Reason stamped onto a push-DLQ row when an in-flight post-quorum fanout is
/// interrupted by daemon graceful shutdown (`SIGTERM`/`SIGINT`).
pub const SHUTDOWN_INTERRUPTED_REASON: &str = "shutdown_interrupted";

/// Resolve the per-peer outbound fanout concurrency cap from
/// [`ENV_FED_MAX_IN_FLIGHT_PER_PEER`] or [`DEFAULT_MAX_IN_FLIGHT_PER_PEER`].
#[must_use]
pub fn max_in_flight_per_peer() -> usize {
    std::env::var(ENV_FED_MAX_IN_FLIGHT_PER_PEER)
        .ok()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(DEFAULT_MAX_IN_FLIGHT_PER_PEER)
}

/// Shared concurrency bound and shutdown-drain coordinator for federation
/// outbound fanout tasks.
pub struct FanoutControl {
    tracker: TaskTracker,
    cancel: CancellationToken,
    max_in_flight_per_peer: usize,
    peer_semaphores: Mutex<HashMap<String, Arc<Semaphore>>>,
}

tokio::task_local! {
    static SCOPED_CONTROL: Arc<FanoutControl>;
}

impl FanoutControl {
    /// Build an isolated [`FanoutControl`] instance with a custom per-peer
    /// concurrency ceiling and its own [`TaskTracker`] + [`CancellationToken`].
    #[must_use]
    pub fn new(max_in_flight_per_peer: usize) -> Self {
        Self::with_runtime(
            TaskTracker::new(),
            CancellationToken::new(),
            max_in_flight_per_peer.max(1),
        )
    }

    /// Build a [`FanoutControl`] wired to a specific [`TaskTracker`] and
    /// [`CancellationToken`].
    #[must_use]
    pub fn with_runtime(
        tracker: TaskTracker,
        cancel: CancellationToken,
        max_in_flight_per_peer: usize,
    ) -> Self {
        Self {
            tracker,
            cancel,
            max_in_flight_per_peer: max_in_flight_per_peer.max(1),
            peer_semaphores: Mutex::new(HashMap::new()),
        }
    }

    /// Process-global coordinator wired to [`RuntimeContext::global`]'s
    /// `background_tasks` and `shutdown_token`.
    #[must_use]
    pub fn global() -> &'static Arc<Self> {
        static GLOBAL: OnceLock<Arc<FanoutControl>> = OnceLock::new();
        GLOBAL.get_or_init(|| {
            let rt = RuntimeContext::global();
            Arc::new(Self::with_runtime(
                rt.background_tasks.clone(),
                rt.shutdown_token.clone(),
                max_in_flight_per_peer(),
            ))
        })
    }

    /// Return the active task-local [`FanoutControl`] if inside
    /// [`with_fanout_control`], otherwise [`Self::global`].
    #[must_use]
    pub fn current() -> Arc<Self> {
        SCOPED_CONTROL
            .try_with(Arc::clone)
            .unwrap_or_else(|_| Arc::clone(Self::global()))
    }

    /// Run `fut` with `control` installed as the active task-local fanout
    /// coordinator (used by tests to isolate per-peer semaphores and shutdown
    /// tokens from the process singleton).
    pub async fn scope<F: Future>(control: Arc<Self>, fut: F) -> F::Output {
        SCOPED_CONTROL.scope(control, fut).await
    }

    /// Background task tracker for detached post-quorum fanout drainers.
    #[must_use]
    pub fn tracker(&self) -> &TaskTracker {
        &self.tracker
    }

    /// Cooperative shutdown cancellation token.
    #[must_use]
    pub fn cancel_token(&self) -> &CancellationToken {
        &self.cancel
    }

    /// Configured per-peer in-flight cap.
    #[must_use]
    pub fn max_in_flight_per_peer(&self) -> usize {
        self.max_in_flight_per_peer
    }

    /// Try to acquire an outbound concurrency permit for `peer_id` without
    /// blocking. Returns `None` when `peer_id` already has
    /// `max_in_flight_per_peer` requests in flight (caller diverts to push DLQ).
    #[must_use]
    pub fn try_acquire_peer_permit(&self, peer_id: &str) -> Option<OwnedSemaphorePermit> {
        let sem = {
            let mut map = self
                .peer_semaphores
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            Arc::clone(
                map.entry(peer_id.to_string())
                    .or_insert_with(|| Arc::new(Semaphore::new(self.max_in_flight_per_peer))),
            )
        };
        sem.try_acquire_owned().ok()
    }
}

/// Reason string stamped when a peer fanout task fails to join (`#10830`).
const TASK_FAILED_REASON: &str = "task_failed";

/// `#10830` (`PERF-P0-4`) / `#2667` — unified bounded quorum fan-out,
/// push-DLQ landing, and post-quorum drain helper shared by every
/// `broadcast_*_quorum` lane and control-plane broadcast (`rewind_intent`,
/// `fleet_record_stop`).
///
/// ## DLQ key contract (`dlq_key` -> `federation_push_dlq.memory_id`)
///
/// The DLQ row upserts on `(memory_id, peer_id)` (last-failure-wins) and the
/// replay worker's `#2716` restore-race guard consults `row.memory_id` as a
/// LIVE-memory lookup ONLY for delete-shaped payloads (`payload_is_delete`):
/// - `store` + `delete` pass the bare memory id so store-then-delete collisions
///   remain intentional and the delete restore-race guard finds the live row.
/// - Every other lane passes a lane-prefixed key (`archive:{id}`,
///   `link:{s}:{t}:{rel}`, `namespace_meta:{ns}`, `rewind_intent:{id}`, …) so
///   distinct pending operations never clobber one another or trip the delete
///   guard on consolidation payloads.
///
/// Guarantees:
/// 1. Each peer POST acquires a non-blocking permit from its per-peer
///    [`super::fanout_control::FanoutControl`] `Semaphore`; saturated peers
///    divert directly to the push DLQ without spawning unbounded tasks.
/// 2. When quorum is met early, still-in-flight healthy stragglers are NOT
///    pre-enqueued into the push DLQ; instead, a `TaskTracker`-tracked drainer
///    awaits them and enqueues to DLQ ONLY on actual failure, post-quorum
///    timeout, or `SIGTERM`/`SIGINT` shutdown cancellation.
/// 3. When the quorum deadline expires or shutdown cancellation fires before
///    quorum is met, unfinished peers land synchronously in the push DLQ
///    (`deadline_exceeded` on timeout preserving `#2498`/`#2667`, or
///    `shutdown_interrupted` on cancel).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_quorum_fanout(
    config: &crate::config_fed::FederationConfig,
    plan: &crate::outbound_scope::dispatch::DispatchPlan,
    expected_id: &str,
    idempotency_key: Option<&str>,
    mut dlq_entries_by_peer: std::collections::HashMap<String, Vec<(String, serde_json::Value)>>,
    lane: &str,
    emit_drop_metrics: bool,
) -> Result<crate::replication::AckTracker, crate::replication::QuorumError> {
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::ack::TRACKER_ARC_STILL_REFERENCED;

    use crate::peer_tasks::PeerTasks;
    use crate::replication::QuorumError;

    let control = FanoutControl::current();
    let now = Instant::now();
    let tracker = Arc::new(tokio::sync::Mutex::new(
        crate::replication::AckTracker::new(config.policy.clone(), now),
    ));
    {
        let mut guard = tracker.lock().await;
        guard.record_local();
        plan.record_quorum_scope(&mut guard, lane);
    }

    let mut joins: PeerTasks<(String, super::ack::AckOutcome)> = PeerTasks::new();
    let mut explicit_failures: Vec<(String, String)> = Vec::new();
    let mut in_flight_peers: HashSet<String> = HashSet::new();

    for (peer, scoped) in plan.admitted() {
        let Some(permit) = control.try_acquire_peer_permit(&peer.id) else {
            const M_SAT: &str = "federation: per-peer outbound fanout semaphore saturated; diverting directly to push DLQ";
            tracing::warn!(target: crate::constants::SYNC_TRACE_TARGET, peer_id = %peer.id, lane = %lane, expected_id = %expected_id, "{M_SAT}");
            explicit_failures.push((peer.id.clone(), PEER_FANOUT_SATURATED_REASON.to_string()));
            continue;
        };
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let target = expected_id.to_string();
        let idem = idempotency_key.map(str::to_string);
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        in_flight_peers.insert(peer.id.clone());
        joins.spawn(peer.id.clone(), async move {
            let _permit = permit;
            let outcome = super::transport::post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target,
                idem.as_deref(),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    let quorum_cancel = control.cancel_token().clone();
    let mut exited_early_on_quorum = false;
    let mut cancelled_before_quorum = false;
    loop {
        if quorum_cancel.is_cancelled() {
            cancelled_before_quorum = true;
            joins.abort_all();
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        tokio::select! {
            biased;
            () = quorum_cancel.cancelled() => {
                cancelled_before_quorum = true;
                joins.abort_all();
                break;
            }
            res = tokio::time::timeout(remaining, joins.join_next()) => {
                match res {
                    Ok(Some(Ok((peer_id, super::ack::AckOutcome::Ack)))) => {
                        in_flight_peers.remove(&peer_id);
                        dlq_entries_by_peer.remove(&peer_id);
                        tracker.lock().await.record_peer_ack(peer_id);
                    }
                    Ok(Some(Ok((peer_id, super::ack::AckOutcome::IdDrift)))) => {
                        in_flight_peers.remove(&peer_id);
                        explicit_failures.push((
                            peer_id.clone(),
                            crate::dlq_class::DlqErrorClass::IdDrift
                                .stamp("fanout observed id_drift on peer ack"),
                        ));
                        tracker.lock().await.record_id_drift(peer_id);
                    }
                    Ok(Some(Ok((peer_id, super::ack::AckOutcome::Fail(reason) | super::ack::AckOutcome::Throttled(reason))))) => {
                        in_flight_peers.remove(&peer_id);
                        const M_PEER_FAIL: &str = "federation: peer failed during quorum fanout";
                        tracing::warn!(peer_id = %peer_id, lane = %lane, expected_id = %expected_id, reason = %reason, "{M_PEER_FAIL}");
                        explicit_failures.push((peer_id, reason));
                    }
                    Ok(Some(Err(e))) => {
                        in_flight_peers.remove(&e.peer_id);
                        const M_JOIN_ERR: &str = "federation: peer join error during quorum fanout";
                        tracing::warn!(lane = %lane, error = %e, "{M_JOIN_ERR}");
                        explicit_failures.push((e.peer_id, TASK_FAILED_REASON.to_string()));
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            exited_early_on_quorum = true;
            break;
        }
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();

    // Always land failures already observed inside the quorum window.
    if let Some(sink) = config.dlq_sink.as_ref() {
        for (peer_id, reason) in explicit_failures {
            if let Some(entries) = dlq_entries_by_peer.remove(&peer_id) {
                super::transport::enqueue_dlq_entries_for_peer(
                    sink.as_ref(),
                    &peer_id,
                    &entries,
                    &reason,
                    lane,
                )
                .await;
            }
        }
        // When quorum timed out or shutdown cancelled before quorum was met,
        // land unfinished peers synchronously before returning so callers/tests
        // observe durable DLQ rows.
        if !exited_early_on_quorum {
            let sync_reason = if cancelled_before_quorum {
                SHUTDOWN_INTERRUPTED_REASON
            } else {
                super::ack::DEADLINE_EXCEEDED_REASON
            };
            for peer_id in &in_flight_peers {
                if let Some(entries) = dlq_entries_by_peer.remove(peer_id) {
                    super::transport::enqueue_dlq_entries_for_peer(
                        sink.as_ref(),
                        peer_id,
                        &entries,
                        sync_reason,
                        lane,
                    )
                    .await;
                }
            }
        }
    }

    // Track remaining post-quorum stragglers on the `TaskTracker` so shutdown
    // drains them cleanly and DLQ rows are enqueued ONLY on actual failure,
    // post-quorum timeout, or shutdown cancellation.
    if !joins.is_empty() {
        let dlq_sink = config.dlq_sink.clone();
        let pending_dlq: std::collections::HashMap<String, Vec<(String, serde_json::Value)>> =
            if exited_early_on_quorum {
                dlq_entries_by_peer
                    .into_iter()
                    .filter(|(peer_id, _)| in_flight_peers.contains(peer_id))
                    .collect()
            } else {
                std::collections::HashMap::new()
            };
        let cancel = control.cancel_token().clone();
        let drain_budget = config.policy.ack_timeout.max(Duration::from_secs(5));
        let lane_owned = lane.to_string();
        let target_owned = expected_id.to_string();
        let _drain_handle = control.tracker().spawn(async move {
            let mut pending_dlq = pending_dlq;
            let drain_deadline = Instant::now() + drain_budget;
            let mut terminal_reason: Option<&'static str> = None;
            loop {
                if joins.is_empty() {
                    break;
                }
                let remaining = drain_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    joins.abort_all();
                    terminal_reason = Some(super::ack::DEADLINE_EXCEEDED_REASON);
                    break;
                }
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        joins.abort_all();
                        terminal_reason = Some(SHUTDOWN_INTERRUPTED_REASON);
                        break;
                    }
                    res = tokio::time::timeout(remaining, joins.join_next()) => {
                        match res {
                            Ok(Some(Ok((peer_id, super::ack::AckOutcome::Ack)))) => {
                                pending_dlq.remove(&peer_id);
                                tracing::debug!(peer_id = %peer_id, lane = %lane_owned, "federation: post-quorum ack");
                            }
                            Ok(Some(Ok((peer_id, super::ack::AckOutcome::IdDrift)))) => {
                                const M_PQ_DRIFT: &str = "federation: post-quorum id-drift";
                                tracing::warn!(peer_id = %peer_id, lane = %lane_owned, "{M_PQ_DRIFT}");
                                if emit_drop_metrics {
                                    crate::metrics::registry()
                                        .federation_fanout_dropped_total
                                        .with_label_values(&["id_drift"])
                                        .inc();
                                }
                                if let Some(sink) = dlq_sink.as_ref()
                                    && let Some(entries) = pending_dlq.remove(&peer_id)
                                {
                                    let reason = crate::dlq_class::DlqErrorClass::IdDrift
                                        .stamp("post-quorum id_drift on peer ack");
                                    super::transport::enqueue_dlq_entries_for_peer(sink.as_ref(), &peer_id, &entries, &reason, &lane_owned).await;
                                }
                            }
                            Ok(Some(Ok((peer_id, super::ack::AckOutcome::Fail(reason) | super::ack::AckOutcome::Throttled(reason))))) => {
                                const M_PQ_FAIL: &str = "federation: post-quorum peer did not ack";
                                tracing::warn!(peer_id = %peer_id, lane = %lane_owned, expected_id = %target_owned, reason = %reason, "{M_PQ_FAIL}");
                                if emit_drop_metrics {
                                    crate::metrics::registry()
                                        .federation_fanout_dropped_total
                                        .with_label_values(&["peer_fail"])
                                        .inc();
                                }
                                if let Some(sink) = dlq_sink.as_ref()
                                    && let Some(entries) = pending_dlq.remove(&peer_id)
                                {
                                    super::transport::enqueue_dlq_entries_for_peer(sink.as_ref(), &peer_id, &entries, &reason, &lane_owned).await;
                                }
                            }
                            Ok(Some(Err(e))) => {
                                const M_PQ_JOIN: &str = "federation: post-quorum join error";
                                tracing::warn!(lane = %lane_owned, expected_id = %target_owned, error = %e, "{M_PQ_JOIN}");
                                if emit_drop_metrics {
                                    crate::metrics::registry()
                                        .federation_fanout_dropped_total
                                        .with_label_values(&["join_error"])
                                        .inc();
                                }
                                if let Some(sink) = dlq_sink.as_ref()
                                    && let Some(entries) = pending_dlq.remove(&e.peer_id)
                                {
                                    super::transport::enqueue_dlq_entries_for_peer(sink.as_ref(), &e.peer_id, &entries, TASK_FAILED_REASON, &lane_owned).await;
                                }
                            }
                            Ok(None) => break,
                            Err(_) => {
                                joins.abort_all();
                                terminal_reason = Some(super::ack::DEADLINE_EXCEEDED_REASON);
                                break;
                            }
                        }
                    }
                }
            }
            if let (Some(reason), Some(sink)) = (terminal_reason, dlq_sink.as_ref()) {
                for (peer_id, entries) in pending_dlq {
                    super::transport::enqueue_dlq_entries_for_peer(
                        sink.as_ref(),
                        &peer_id,
                        &entries,
                        reason,
                        &lane_owned,
                    )
                    .await;
                }
            }
        });
    }

    Ok(tracker)
}
