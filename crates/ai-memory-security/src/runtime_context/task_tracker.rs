// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency graceful-shutdown primitives ([`CancellationToken`] and
//! [`TaskTracker`]) for bounding and draining background async tasks on
//! `SIGTERM`/`SIGINT` (`#10830` `PERF-P0-4`).

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::Notify;

#[derive(Debug, Default)]
struct CancellationInner {
    cancelled: AtomicBool,
    notify: Notify,
}

/// Cooperative cancellation signal shared across daemon background workers
/// (post-quorum fanout drainers, deferred embedding refresh tasks, DLQ replay
/// loops, and batch delivery drivers).
#[derive(Clone, Debug, Default)]
pub struct CancellationToken {
    inner: Arc<CancellationInner>,
}

impl CancellationToken {
    /// Create a fresh, uncancelled token.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Signal cancellation and wake every task awaiting [`Self::cancelled`].
    pub fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::Release);
        self.inner.notify.notify_waiters();
    }

    /// Return `true` once [`Self::cancel`] has been called.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    /// Future that resolves immediately once cancelled. Uses pinned, enabled
    /// subscribe-first notification (CONCURRENCY-17) so a concurrent
    /// [`Self::cancel`] cannot lose a wakeup between the check and `.await`.
    pub async fn cancelled(&self) {
        loop {
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

#[derive(Debug, Default)]
struct TaskTrackerInner {
    in_flight: AtomicUsize,
    closed: AtomicBool,
    idle_notify: Notify,
}

/// RAII guard decrementing [`TaskTracker`] on drop (including panic or task
/// cancellation) and waking waiters when the last tracked task finishes.
#[derive(Debug)]
pub struct TaskGuard {
    inner: Arc<TaskTrackerInner>,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        let prev = self.inner.in_flight.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            self.inner.idle_notify.notify_waiters();
        }
    }
}

/// Tracks spawned background tasks so graceful shutdown (`SIGTERM`/`SIGINT`)
/// can wait for all in-flight post-quorum fanouts, batch drivers, deferred
/// embedding refreshes, and retry tasks to drain before final WAL checkpoint.
#[derive(Clone, Debug, Default)]
pub struct TaskTracker {
    inner: Arc<TaskTrackerInner>,
}

impl TaskTracker {
    /// Create a new open tracker with zero in-flight tasks.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Acquire a RAII [`TaskGuard`] incrementing the in-flight count
    /// immediately (before any spawn).
    #[must_use]
    pub fn track_guard(&self) -> TaskGuard {
        self.inner.in_flight.fetch_add(1, Ordering::AcqRel);
        TaskGuard {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Spawn `future` onto the current Tokio runtime while holding a
    /// [`TaskGuard`] for its entire lifetime.
    pub fn spawn<F>(&self, future: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let guard = self.track_guard();
        tokio::spawn(async move {
            let _guard = guard;
            future.await
        })
    }

    /// Mark the tracker closed (idempotent).
    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        if self.is_empty() {
            self.inner.idle_notify.notify_waiters();
        }
    }

    /// Return `true` after [`Self::close`] has been called.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    /// Current number of tracked in-flight tasks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.in_flight.load(Ordering::Acquire)
    }

    /// Return `true` when zero tracked tasks are currently in flight.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Wait until all currently tracked tasks have completed (`len() == 0`).
    /// Uses pinned, enabled subscribe-first notification so a concurrent last
    /// guard drop cannot lose a wakeup between `is_empty()` and `.await`.
    pub async fn wait(&self) {
        loop {
            let notified = self.inner.idle_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_empty() {
                return;
            }
            notified.await;
        }
    }

    /// Close the tracker and wait up to `timeout` for all tracked tasks to
    /// drain. Returns `true` if `len() == 0`, `false` if the deadline elapsed
    /// with tasks still in flight.
    pub async fn close_and_wait(&self, timeout: Duration) -> bool {
        self.close();
        tokio::time::timeout(timeout, self.wait()).await.is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancellation_token_wakes_waiters_and_is_idempotent() {
        let token = CancellationToken::new();
        assert!(!token.is_cancelled());
        let cloned = token.clone();
        let waiter = tokio::spawn(async move {
            cloned.cancelled().await;
            cloned.is_cancelled()
        });
        tokio::task::yield_now().await;
        token.cancel();
        assert!(token.is_cancelled());
        assert!(waiter.await.expect("waiter completed"));
        // Calling cancelled() after cancel returns immediately.
        token.cancelled().await;
    }

    #[tokio::test]
    async fn task_tracker_drains_spawned_tasks_and_recovers_from_panic() {
        let tracker = TaskTracker::new();
        assert!(tracker.is_empty());

        let token = CancellationToken::new();
        let t_clone = token.clone();
        let _h = tracker.spawn(async move {
            t_clone.cancelled().await;
        });
        let panic_h = tracker.spawn(async move {
            panic!("intentional panic to verify RAII TaskGuard drop");
        });
        let _ = panic_h.await;
        assert_eq!(tracker.len(), 1);

        // Close before cancel times out cleanly.
        assert!(!tracker.close_and_wait(Duration::from_millis(20)).await);
        assert!(tracker.is_closed());

        // Cancelling lets the tracked task finish and drain.
        token.cancel();
        assert!(tracker.close_and_wait(Duration::from_secs(2)).await);
        assert!(tracker.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancellation_and_tracker_wait_never_lose_concurrent_wakeup() {
        for _ in 0..200 {
            let token = CancellationToken::new();
            let tracker = TaskTracker::new();
            let guard = tracker.track_guard();

            let t_wait = token.clone();
            let tr_wait = tracker.clone();
            let waiter = tokio::spawn(async move {
                t_wait.cancelled().await;
                tr_wait.wait().await;
            });
            token.cancel();
            drop(guard);
            tokio::time::timeout(Duration::from_secs(2), waiter)
                .await
                .expect("waiter must not deadlock on concurrent wakeup")
                .expect("waiter task ok");
        }
    }
}
