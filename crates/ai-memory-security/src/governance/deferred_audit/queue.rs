// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Producer queue handle, drainer task, and supervised restart loop.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use tokio::sync::{
    mpsc::{self, UnboundedReceiver, UnboundedSender},
    oneshot,
};
use tokio::task::JoinHandle;

use crate::governance::agent_action::{AgentAction, Decision};

use super::journal::DeferredAuditJournal;
use super::sink::{AppendOutcome, DeferredAuditSink};
use super::sink_retry::panic_retry_backoff;
use super::types::{DeferredAuditEvent, DeferredAuditMetrics, DrainError, DrainFlushError};

/// Producer-side handle. Cloneable so multiple callsites (HTTP
/// handler, MCP handler, internal substrate writer) all share one
/// queue.
#[derive(Clone)]
pub struct DeferredAuditQueue {
    sender: UnboundedSender<DeferredAuditEvent>,
    metrics: DeferredAuditMetrics,
    /// v0.8.0 PE-4 (#1732) — crash-durable shadow. When `Some`, every
    /// `submit` durably journals the event before the mpsc send.
    pub(super) journal: Option<Arc<DeferredAuditJournal>>,
}

impl DeferredAuditQueue {
    /// Create a fresh queue + uninstalled receiver. The receiver
    /// MUST be passed to [`spawn_drainer_task`] (or
    /// [`spawn_supervised_drainer`]) for events to land — submits
    /// against an unspawned receiver accumulate in the channel
    /// buffer indefinitely until the receiver is consumed or
    /// dropped.
    #[must_use]
    pub fn new() -> (Self, UnboundedReceiver<DeferredAuditEvent>) {
        Self::new_with_journal(None)
    }

    /// v0.8.0 PE-4 (#1732) — construct with an optional crash-durable
    /// [`DeferredAuditJournal`]. When `Some`, every [`Self::submit`]
    /// durably journals the event before the mpsc send so a SIGKILL
    /// before drain does not lose it (recovered by
    /// [`recover_deferred_audit`] on next boot). `None` reproduces the
    /// pre-#1732 in-memory-only behaviour (the `new()` default + the
    /// test path).
    #[must_use]
    pub fn new_with_journal(
        journal: Option<Arc<DeferredAuditJournal>>,
    ) -> (Self, UnboundedReceiver<DeferredAuditEvent>) {
        let (sender, receiver) = mpsc::unbounded_channel();
        let queue = Self {
            sender,
            metrics: DeferredAuditMetrics::default(),
            journal,
        };
        (queue, receiver)
    }

    /// Submit a refusal event.
    ///
    /// **Blocking semantics (#1912 — doc corrected to match behaviour):**
    /// when a crash-durable journal is configured
    /// (`new_with_journal(Some(_))`), this performs a durable `write_all`
    /// + `sync_all` (fsync) on the CALLING thread BEFORE the channel send.
    /// That is the #1732 PE-4 durability contract: the event must be on
    /// stable storage before it is observable to the drainer, so a SIGKILL
    /// after `submit` returns cannot lose it. The fsync can block for the
    /// duration of the disk sync, and on the storage-refusal path this
    /// runs inside the `GOVERNANCE_PRE_WRITE` hook while the substrate's
    /// writer `Mutex<Connection>` is held, so a slow disk stalls the
    /// shared writer for that window. It is therefore NOT non-blocking
    /// when a journal is attached; without a journal (the `new()` / test
    /// default) it only does the channel send and never blocks on IO.
    /// Moving the fsync off this thread is intentionally NOT done — it
    /// would break the durable-before-observable guarantee above.
    ///
    /// The delivery channel is an unbounded mpsc; the per-event fsync
    /// self-throttles the producer, applying implicit backpressure rather
    /// than growing without bound in practice.
    ///
    /// Returns `true` only when durable admission (when configured) and channel
    /// delivery both succeed. Returns `false`, increments `send_failures`, and
    /// emits a warning when journal admission fails or the receiver is closed.
    /// Direct callers must handle `false`; governed production wrappers convert
    /// it to a fail-closed admission error.
    pub fn submit(&self, mut event: DeferredAuditEvent) -> bool {
        // Identity belongs to the delivery occurrence, not to the cloneable
        // payload. Reassign on every submit so two submissions of the same
        // DeferredAuditEvent remain two independently durable chain rows.
        event.occurrence_id = Some(uuid::Uuid::new_v4().to_string());
        self.metrics.submitted.fetch_add(1, Ordering::Relaxed);
        // v0.8.0 PE-4 (#1732) — durability point: journal the event
        // (write+fsync, NO DB Connection — re-entrancy-safe) BEFORE the
        // mpsc send, so a SIGKILL before the drainer processes it is
        // recoverable at next boot. Fail closed if durability cannot be
        // established: enqueueing an unjournaled event would silently reopen
        // the crash-loss window and let a hostile refusal stream exhaust disk.
        if let Some(journal) = &self.journal
            && let Err(e) = journal.append(&event)
        {
            self.metrics.send_failures.fetch_add(1, Ordering::Relaxed);
            const M_DAQ_JRN: &str =
                "deferred_audit_queue: journal append failed; refusing unjournaled delivery:";
            tracing::warn!("{M_DAQ_JRN} {e:#}");
            return false;
        }
        match self.sender.send(event) {
            Ok(()) => true,
            Err(_) => {
                self.metrics.send_failures.fetch_add(1, Ordering::Relaxed);
                if self.journal.is_some() {
                    const M_DAQ_02: &str = "deferred_audit_queue: submit failed (drainer receiver closed); refusal remains durably journaled for boot recovery";
                    tracing::warn!("{M_DAQ_02}");
                } else {
                    const M_DAQ_03: &str = "deferred_audit_queue: submit failed (drainer receiver closed); audit chain row LOST for this journal-less refusal";
                    tracing::warn!("{M_DAQ_03}");
                }
                false
            }
        }
    }

    /// Convenience: build + submit a refusal from the three hook inputs.
    /// Returns `true` only for a refusal that passed durable admission and was
    /// delivered. Returns `false` for a non-refusal, journal-admission failure,
    /// or closed receiver.
    pub fn submit_refusal(
        &self,
        agent_id: &str,
        action: &AgentAction,
        decision: &Decision,
    ) -> bool {
        let Some(event) = DeferredAuditEvent::from_refusal(agent_id, action, decision) else {
            return false;
        };
        self.submit(event)
    }

    /// Observability handle. Clone-cheap; safe to expose to readers
    /// (Prometheus scrape, MCP `governance_state` tool, etc.).
    #[must_use]
    pub fn metrics(&self) -> DeferredAuditMetrics {
        self.metrics.clone()
    }

    /// True when the drainer receiver is still attached. False when
    /// the supervisor task and its receiver have both terminated
    /// (shutdown complete).
    #[must_use]
    pub fn is_open(&self) -> bool {
        !self.sender.is_closed()
    }
}

pub fn spawn_drainer_task<S: DeferredAuditSink + 'static>(
    mut receiver: UnboundedReceiver<DeferredAuditEvent>,
    mut sink: S,
    metrics: DeferredAuditMetrics,
) -> JoinHandle<UnboundedReceiver<DeferredAuditEvent>> {
    tokio::spawn(async move {
        while let Some(event) = receiver.recv().await {
            match sink.append(&event) {
                Ok(AppendOutcome::Appended) => {
                    metrics.appended.fetch_add(1, Ordering::Relaxed);
                    metrics.completed.fetch_add(1, Ordering::Relaxed);
                }
                Ok(AppendOutcome::DlqLanded) => {
                    // Cluster-C SEC-3: the sink established the event's
                    // residence in `signed_events_dlq`; a fresh insert also
                    // bumped its own dlq_landed metric (if wired). We bump
                    // `append_failures` here so existing dashboards that
                    // alert on a non-zero append_failures count
                    // still surface DLQ landings — operators read
                    // the SAME signal regardless of which bucket
                    // the row went into.
                    metrics.append_failures.fetch_add(1, Ordering::Relaxed);
                    metrics.completed.fetch_add(1, Ordering::Relaxed);
                    const M_DAQ_04: &str = "deferred_audit drainer: event landed in DLQ (audit chain row NOT advanced; chain-aware operator disposition needed; no automatic replay)";
                    tracing::warn!("{M_DAQ_04}");
                }
                Err(e) => {
                    metrics.append_failures.fetch_add(1, Ordering::Relaxed);
                    panic!(
                        "deferred_audit drainer: sink.append failed; refusing to advance \
                         beyond the unresolved prefix occurrence: {e:#}"
                    );
                }
            }
        }
        // Sender dropped + channel drained → graceful shutdown. Return
        // the receiver so the supervisor (which owns the sender
        // ultimately via the queue handle) can drop it cleanly.
        receiver
    })
}

/// Supervisor: drains events while retaining ownership of the
/// receiver across sink panics. A caught panic rebuilds a FRESH sink
/// (`make_sink()`) and retries the in-flight event, preserving both
/// the receiver and the metrics handle.
///
/// The supervisor task returns when either:
///   - The channel sender is dropped and the channel is fully
///     drained (graceful shutdown).
///   - A sink exhausts `max_restarts` while retrying one in-flight event, in
///     which case the supervisor returns a typed [`DrainError`] so
///     [`close_and_flush`] fails instead of falsely reporting a complete
///     drain — and, unlike the `panic!` this replaced (v1.0.0 #3164), the
///     terminal state is published on [`DeferredAuditMetrics::terminal_state`]
///     and the `ai_memory_deferred_audit_drainer_terminal_state` gauge the
///     INSTANT it happens, so a dead drainer is visible while the daemon is
///     still serving.
///
/// Panic retries use capped exponential backoff. This gives Tokio a
/// suspension point even under a persistently panicking sink and prevents a
/// tight panic-hook/log-amplification loop from monopolizing a runtime worker.
///
/// The returned `JoinHandle` resolves when the supervisor exits, carrying
/// `Ok(())` for a graceful drain and a typed [`DrainError`] for a terminal
/// give-up (v1.0.0 #3164 — this used to be a `panic!`, which killed only the
/// supervisor task and left the daemon serving with a silently dead drainer).
#[must_use]
pub fn spawn_supervised_drainer<F, S>(
    receiver: UnboundedReceiver<DeferredAuditEvent>,
    make_sink: F,
    metrics: DeferredAuditMetrics,
    max_restarts: u32,
) -> JoinHandle<std::result::Result<(), DrainError>>
where
    F: Fn() -> S + Send + 'static,
    S: DeferredAuditSink + 'static,
{
    spawn_supervised_drainer_inner(receiver, make_sink, metrics, max_restarts, None)
}

pub(super) fn spawn_supervised_drainer_inner<F, S>(
    mut receiver: UnboundedReceiver<DeferredAuditEvent>,
    make_sink: F,
    metrics: DeferredAuditMetrics,
    max_restarts: u32,
    mut shutdown: Option<oneshot::Receiver<()>>,
) -> JoinHandle<std::result::Result<(), DrainError>>
where
    F: Fn() -> S + Send + 'static,
    S: DeferredAuditSink + 'static,
{
    tokio::spawn(async move {
        let mut sink = Some(make_sink());
        let mut consecutive_restarts = 0_u32;

        loop {
            let event = if let Some(shutdown_rx) = shutdown.as_mut() {
                tokio::select! {
                    biased;
                    _ = shutdown_rx => {
                        receiver.close();
                        shutdown = None;
                        receiver.recv().await
                    }
                    event = receiver.recv() => event,
                }
            } else {
                receiver.recv().await
            };
            let Some(event) = event else { break };
            let mut is_retry = false;
            loop {
                // #10830 (DATA-P1-5) — run blocking SQLite / fsync / flock sink
                // calls on Tokio's blocking pool (CONCURRENCY-22) rather than
                // stalling async worker threads. `spawn_blocking` also catches
                // panics into `JoinError::is_panic()`, preserving the exact
                // supervisor restart/terminal-state semantics.
                let mut active_sink = sink.take().unwrap_or_else(&make_sink);
                let event_for_task = event.clone();
                let join_res = tokio::task::spawn_blocking(move || {
                    let outcome = if is_retry {
                        active_sink.append_retry(&event_for_task)
                    } else {
                        active_sink.append(&event_for_task)
                    };
                    (active_sink, outcome)
                })
                .await;

                match join_res {
                    Ok((returned_sink, Ok(AppendOutcome::Appended))) => {
                        sink = Some(returned_sink);
                        metrics.appended.fetch_add(1, Ordering::Relaxed);
                        metrics.completed.fetch_add(1, Ordering::Relaxed);
                        consecutive_restarts = 0;
                        break;
                    }
                    Ok((returned_sink, Ok(AppendOutcome::DlqLanded))) => {
                        sink = Some(returned_sink);
                        metrics.append_failures.fetch_add(1, Ordering::Relaxed);
                        metrics.completed.fetch_add(1, Ordering::Relaxed);
                        const M_DAQ_05: &str = "deferred_audit drainer: event landed in DLQ (audit chain row NOT advanced; chain-aware operator disposition needed; no automatic replay)";
                        tracing::warn!("{M_DAQ_05}");
                        consecutive_restarts = 0;
                        break;
                    }
                    Ok((_returned_sink, Err(e))) => {
                        metrics.append_failures.fetch_add(1, Ordering::Relaxed);
                        if consecutive_restarts == max_restarts {
                            // #3164 — fail-loud, but as a TYPED terminal state
                            // instead of a panic that only this task observes.
                            let err = DrainError::SinkUnresolved {
                                max_restarts,
                                detail: format!("{e:#}"),
                            };
                            metrics.record_terminal_state(err.terminal_state());
                            let ts = err.terminal_state().as_str();
                            tracing::error!(terminal_state = ts, max_restarts, "{err}");
                            return Err(err);
                        }
                        consecutive_restarts += 1;
                        is_retry = true;
                        const M_DAQ_SINK: &str = "deferred_audit supervisor: sink append unresolved; rebuilding sink and retrying the same in-flight occurrence:";
                        let r = consecutive_restarts;
                        tracing::error!(retry = r, max_restarts, "{M_DAQ_SINK} {e:#}");
                        sink = Some(make_sink());
                        tokio::time::sleep(panic_retry_backoff(consecutive_restarts)).await;
                    }
                    Err(join_err) if join_err.is_panic() => {
                        metrics.drainer_panics.fetch_add(1, Ordering::Relaxed);
                        if consecutive_restarts == max_restarts {
                            metrics.append_failures.fetch_add(1, Ordering::Relaxed);
                            let err = DrainError::SinkPanicked { max_restarts };
                            metrics.record_terminal_state(err.terminal_state());
                            let ts = err.terminal_state().as_str();
                            tracing::error!(terminal_state = ts, max_restarts, "{err}");
                            return Err(err);
                        }

                        consecutive_restarts += 1;
                        is_retry = true;
                        const M_DAQ_09: &str = "deferred_audit supervisor: sink panicked; rebuilding sink and retrying the in-flight event";
                        tracing::error!(restart = consecutive_restarts, max_restarts, "{M_DAQ_09}");
                        sink = Some(make_sink());
                        tokio::time::sleep(panic_retry_backoff(consecutive_restarts)).await;
                    }
                    Err(join_err) => {
                        // Blocking task cancelled (runtime shutting down);
                        // leave any crash-spool evidence intact and exit cleanly.
                        tracing::warn!(err = %join_err, "deferred_audit supervisor: blocking sink task cancelled");
                        return Ok(());
                    }
                }
            }
        }
        // Sender dropped + channel drained → graceful shutdown.
        Ok(())
    })
}

/// Production shutdown capability for a journal-backed deferred-audit
/// supervisor. Closing is receiver-owned, so process-global sender clones do
/// not prevent the already-admitted channel prefix from draining to `None`.
pub struct DeferredAuditShutdown {
    pub(super) close: Option<oneshot::Sender<()>>,
    pub(super) supervisor: JoinHandle<std::result::Result<(), DrainError>>,
}

impl DeferredAuditShutdown {
    /// Construct a shutdown handle from an external receiver-owned async
    /// drainer task (used by the PostgreSQL deferred-audit drainer, `#10830`
    /// `STD5-P1-1`).
    #[must_use]
    pub fn from_parts(
        close: Option<oneshot::Sender<()>>,
        supervisor: JoinHandle<std::result::Result<(), DrainError>>,
    ) -> Self {
        Self { close, supervisor }
    }

    /// Close receiver admission, drain the accepted prefix, and await the
    /// supervisor. Late journal-backed submissions fail closed and remain in
    /// the spool for boot recovery.
    pub async fn close_and_flush(
        mut self,
        timeout: std::time::Duration,
    ) -> std::result::Result<bool, DrainFlushError> {
        if let Some(close) = self.close.take() {
            let _ = close.send(());
        }
        match tokio::time::timeout(timeout, &mut self.supervisor).await {
            // #3164 — a typed terminal give-up is now distinguishable from a
            // supervisor join failure; both remain hard, fail-loud errors.
            Ok(Ok(Ok(()))) => Ok(true),
            Ok(Ok(Err(drain))) => Err(DrainFlushError::Drain(drain)),
            Ok(Err(join)) => Err(DrainFlushError::Join(join)),
            Err(_) => {
                self.supervisor.abort();
                // Do not await after abort: a synchronous SQLite/fsync/lock
                // operation cannot observe Tokio cancellation and could block
                // forever. The production caller treats this outcome as
                // process-fatal and performs no later witness/checkpoint work.
                Ok(false)
            }
        }
    }
}

/// Close the queue and wait for every pending event to reach acknowledged
/// terminal chain/DLQ residence. An unresolved occurrence never counts as
/// drained merely because its failed attempts were observed.
///
/// # Errors
///
/// Returns [`DrainFlushError::Join`] if the supervisor task itself fails to
/// join, and [`DrainFlushError::Drain`] if the sink exhausted its configured
/// restart budget (v1.0.0 #3164 — previously this arrived as a `JoinError`
/// wrapping a panic, which carried no machine-readable cause). An `Ok(())`
/// result therefore continues to mean that the queue drained completely.
pub async fn close_and_flush(
    queue: DeferredAuditQueue,
    supervisor: JoinHandle<std::result::Result<(), DrainError>>,
) -> std::result::Result<(), DrainFlushError> {
    // Drop the producer-side sender — once every clone is dropped,
    // the receiver's `recv().await` returns None and the drainer
    // exits gracefully.
    drop(queue);
    supervisor.await??;
    Ok(())
}
