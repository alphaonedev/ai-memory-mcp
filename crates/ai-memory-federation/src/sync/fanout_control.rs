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
