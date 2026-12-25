// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10830` (`PERF-P1-4`) — bounded asynchronous batcher for
//! `recall_observations` ledger inserts.
//!
//! Coalesces recall-time observation writes off the HTTP request hot path into
//! single SQLite write transactions (or batched SAL store writes), with a
//! bounded `mpsc` queue for backpressure and cooperative drain-and-flush on
//! shutdown via [`crate::runtime_context::TaskTracker`] +
//! [`crate::runtime_context::CancellationToken`].

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

use crate::runtime_context::{CancellationToken, TaskTracker};
use crate::transport::{DB_OP_TRACE_TARGET, Db, db_op};

/// Default bounded channel capacity (in recall batches) before non-blocking
/// backpressure drops excess observations.
pub const RECALL_OBS_QUEUE_CAPACITY: usize = 1024;

/// Maximum recall records coalesced into a single flush transaction.
pub const RECALL_OBS_MAX_BATCH: usize = 64;

/// Maximum coalesce delay after the first record arrives before flushing a
/// partial batch.
pub const RECALL_OBS_FLUSH_INTERVAL: Duration = Duration::from_millis(25);

/// Tracing target for async `recall_observations` batcher diagnostics.
const TRACE_TARGET: &str = "ai_memory::handlers::recall_obs_batcher";

/// One recall request's surviving candidate rows queued for durable append to
/// `recall_observations`.
#[derive(Debug, Clone)]
pub struct RecallObsRecord {
    pub recall_id: String,
    /// `(memory_id, retriever, rank, score)` tuples in returned order.
    pub candidates: Vec<(String, String, i64, f64)>,
    pub agent_id: Option<String>,
    pub namespace: Option<String>,
}

enum RecallObsMsg {
    Record(RecallObsRecord),
    Flush(oneshot::Sender<()>),
}

/// Bounded producer handle held on [`crate::handlers::AppState`]. Cheap to
/// clone (`mpsc::Sender` + `Arc<AtomicU64>`).
#[derive(Clone, Debug)]
pub struct RecallObsQueue {
    tx: mpsc::Sender<RecallObsMsg>,
    dropped: Arc<AtomicU64>,
}

impl RecallObsQueue {
    /// Non-blocking enqueue onto the bounded queue. Returns `true` when
    /// accepted, or `false` if the queue is full (backpressure drop) or closed
    /// (shutdown). Never blocks the recall hot path.
    pub fn try_enqueue(&self, record: RecallObsRecord) -> bool {
        if record.candidates.is_empty() {
            return true;
        }
        match self.tx.try_send(RecallObsMsg::Record(record)) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                let total_dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                if total_dropped == 1 || total_dropped.is_multiple_of(100) {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        total_dropped,
                        "recall_observations batcher queue full; dropping observation batch"
                    );
                }
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                tracing::debug!(
                    target: TRACE_TARGET,
                    "recall_observations batcher queue closed; skipping enqueue"
                );
                false
            }
        }
    }

    /// Cumulative count of batches dropped due to queue saturation.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Deterministic flush barrier: waits until every observation enqueued
    /// before this call has been flushed to storage (or until the worker exits).
    pub async fn flush(&self) {
        let (ack_tx, ack_rx) = oneshot::channel();
        if self.tx.send(RecallObsMsg::Flush(ack_tx)).await.is_ok() {
            let _ = ack_rx.await;
        }
    }
}

enum RecallObsSink {
    Sqlite(Db),
    #[cfg(feature = "sal")]
    Store(Arc<dyn crate::store::MemoryStore>),
}

/// Spawn the SQLite `recall_observations` batcher tracked on `tracker` and
/// cooperatively drained on `cancel`.
#[must_use]
pub fn spawn_sqlite(db: Db, tracker: &TaskTracker, cancel: &CancellationToken) -> RecallObsQueue {
    spawn_sqlite_with_config(
        db,
        tracker,
        cancel,
        RECALL_OBS_QUEUE_CAPACITY,
        RECALL_OBS_MAX_BATCH,
        RECALL_OBS_FLUSH_INTERVAL,
    )
}

/// Spawn the SQLite `recall_observations` batcher with explicit capacity,
/// batch-size, and coalesce-interval knobs (used by tests and custom tunings).
#[must_use]
pub fn spawn_sqlite_with_config(
    db: Db,
    tracker: &TaskTracker,
    cancel: &CancellationToken,
    capacity: usize,
    max_batch: usize,
    flush_interval: Duration,
) -> RecallObsQueue {
    spawn_with_sink(
        RecallObsSink::Sqlite(db),
        tracker,
        cancel,
        capacity,
        max_batch,
        flush_interval,
    )
}

/// Spawn the SAL [`crate::store::MemoryStore`] `recall_observations` batcher
/// (PostgreSQL daemons) tracked on `tracker` and cooperatively drained on
/// `cancel`.
#[cfg(feature = "sal")]
#[must_use]
pub fn spawn_store(
    store: Arc<dyn crate::store::MemoryStore>,
    tracker: &TaskTracker,
    cancel: &CancellationToken,
) -> RecallObsQueue {
    spawn_with_sink(
        RecallObsSink::Store(store),
        tracker,
        cancel,
        RECALL_OBS_QUEUE_CAPACITY,
        RECALL_OBS_MAX_BATCH,
        RECALL_OBS_FLUSH_INTERVAL,
    )
}

fn spawn_with_sink(
    sink: RecallObsSink,
    tracker: &TaskTracker,
    cancel: &CancellationToken,
    capacity: usize,
    max_batch: usize,
    flush_interval: Duration,
) -> RecallObsQueue {
    let cap = capacity.max(1);
    let batch_cap = max_batch.max(1);
    let (tx, rx) = mpsc::channel(cap);
    let dropped = Arc::new(AtomicU64::new(0));
    let cancel_token = cancel.clone();
    let _handle = tracker.spawn(run_batcher_loop(
        sink,
        rx,
        cancel_token,
        batch_cap,
        flush_interval,
    ));
    RecallObsQueue { tx, dropped }
}

fn push_msg(
    msg: RecallObsMsg,
    batch: &mut Vec<RecallObsRecord>,
    flush_waiters: &mut Vec<oneshot::Sender<()>>,
) {
    match msg {
        RecallObsMsg::Record(rec) => batch.push(rec),
        RecallObsMsg::Flush(ack) => flush_waiters.push(ack),
    }
}

fn drain_ready(
    rx: &mut mpsc::Receiver<RecallObsMsg>,
    batch: &mut Vec<RecallObsRecord>,
    flush_waiters: &mut Vec<oneshot::Sender<()>>,
    max_batch: usize,
) {
    while batch.len() < max_batch {
        match rx.try_recv() {
            Ok(msg) => push_msg(msg, batch, flush_waiters),
            Err(_) => break,
        }
    }
}

fn drain_all_on_shutdown(
    rx: &mut mpsc::Receiver<RecallObsMsg>,
    batch: &mut Vec<RecallObsRecord>,
    flush_waiters: &mut Vec<oneshot::Sender<()>>,
) {
    rx.close();
    while let Ok(msg) = rx.try_recv() {
        push_msg(msg, batch, flush_waiters);
    }
}

async fn run_batcher_loop(
    sink: RecallObsSink,
    mut rx: mpsc::Receiver<RecallObsMsg>,
    cancel: CancellationToken,
    max_batch: usize,
    flush_interval: Duration,
) {
    let mut batch: Vec<RecallObsRecord> = Vec::with_capacity(max_batch);
    let mut flush_waiters: Vec<oneshot::Sender<()>> = Vec::new();

    loop {
        let first = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                drain_all_on_shutdown(&mut rx, &mut batch, &mut flush_waiters);
                flush_batch(&sink, &mut batch, &mut flush_waiters).await;
                return;
            }
            maybe_msg = rx.recv() => match maybe_msg {
                Some(msg) => msg,
                None => {
                    flush_batch(&sink, &mut batch, &mut flush_waiters).await;
                    return;
                }
            }
        };
        push_msg(first, &mut batch, &mut flush_waiters);

        if !flush_waiters.is_empty() || batch.len() >= max_batch {
            drain_ready(&mut rx, &mut batch, &mut flush_waiters, max_batch);
            flush_batch(&sink, &mut batch, &mut flush_waiters).await;
            continue;
        }

        let deadline = tokio::time::Instant::now() + flush_interval;
        while batch.len() < max_batch && flush_waiters.is_empty() {
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    drain_all_on_shutdown(&mut rx, &mut batch, &mut flush_waiters);
                    flush_batch(&sink, &mut batch, &mut flush_waiters).await;
                    return;
                }
                () = tokio::time::sleep_until(deadline) => break,
                maybe_msg = rx.recv() => match maybe_msg {
                    Some(msg) => push_msg(msg, &mut batch, &mut flush_waiters),
                    None => {
                        flush_batch(&sink, &mut batch, &mut flush_waiters).await;
                        return;
                    }
                }
            }
        }
        flush_batch(&sink, &mut batch, &mut flush_waiters).await;
    }
}

async fn flush_batch(
    sink: &RecallObsSink,
    batch: &mut Vec<RecallObsRecord>,
    flush_waiters: &mut Vec<oneshot::Sender<()>>,
) {
    if !batch.is_empty() {
        let records = std::mem::take(batch);
        match sink {
            RecallObsSink::Sqlite(db) => flush_sqlite_batch(db, records).await,
            #[cfg(feature = "sal")]
            RecallObsSink::Store(store) => flush_store_batch(store, records).await,
        }
    }
    for ack in flush_waiters.drain(..) {
        let _ = ack.send(());
    }
}

async fn flush_sqlite_batch(db: &Db, records: Vec<RecallObsRecord>) {
    if let Err(e) = db_op(db.clone(), move |guard| {
        if !crate::observations::table_exists(&guard.0) {
            return;
        }
        let txn = match crate::storage::connection::WriteTxn::begin(&guard.0) {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    error = %e,
                    "recall_observations batcher: failed to begin SQLite write transaction"
                );
                return;
            }
        };
        for rec in &records {
            let candidates: Vec<crate::observations::Candidate<'_>> = rec
                .candidates
                .iter()
                .map(
                    |(id, retriever, rank, score)| crate::observations::Candidate {
                        memory_id: id.as_str(),
                        retriever: retriever.as_str(),
                        rank: *rank,
                        score: *score,
                    },
                )
                .collect();
            if let Err(e) = crate::observations::record_recall_with_identity(
                &guard.0,
                &rec.recall_id,
                &candidates,
                rec.agent_id.as_deref(),
                rec.namespace.as_deref(),
            ) {
                tracing::warn!(
                    target: TRACE_TARGET,
                    recall_id = %rec.recall_id,
                    error = %e,
                    "recall_observations batcher: SQLite record_recall failed (non-fatal)"
                );
            }
        }
        if let Err(e) = txn.commit() {
            tracing::warn!(
                target: TRACE_TARGET,
                error = %e,
                "recall_observations batcher: failed to commit SQLite observation batch"
            );
        }
    })
    .await
    {
        tracing::warn!(
            target: DB_OP_TRACE_TARGET,
            error = %e,
            "recall_observations batcher: db_op dispatch failed"
        );
    }
}

#[cfg(feature = "sal")]
async fn flush_store_batch(
    store: &Arc<dyn crate::store::MemoryStore>,
    records: Vec<RecallObsRecord>,
) {
    for rec in records {
        if let Err(e) = store
            .record_recall_observation(
                &rec.recall_id,
                &rec.candidates,
                rec.agent_id.as_deref(),
                rec.namespace.as_deref(),
            )
            .await
        {
            tracing::warn!(
                target: TRACE_TARGET,
                recall_id = %rec.recall_id,
                error = %e,
                "recall_observations batcher: store record_recall_observation failed (non-fatal)"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ResolvedTtl;
    use tokio::sync::Mutex;

    fn test_db() -> Db {
        let conn = crate::db::open(std::path::Path::new(":memory:")).expect("open :memory:");
        conn.execute(
            "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at) \
             VALUES ('m-batch-1', 'long', 'ns-batch', 'title-1', 'content-1', \
                     '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
            [],
        )
        .expect("seed m-batch-1");
        Arc::new(Mutex::new((
            conn,
            std::path::PathBuf::from(":memory:"),
            ResolvedTtl::default(),
            false,
        )))
    }

    fn obs_count(db: &Db) -> i64 {
        let guard = db.blocking_lock();
        guard
            .0
            .query_row("SELECT COUNT(*) FROM recall_observations", [], |r| r.get(0))
            .expect("count observations")
    }

    fn sample_record(recall_id: &str) -> RecallObsRecord {
        RecallObsRecord {
            recall_id: recall_id.to_string(),
            candidates: vec![("m-batch-1".to_string(), "hybrid".to_string(), 1, 0.9)],
            agent_id: Some("ai:batch-tester".to_string()),
            namespace: Some("ns-batch".to_string()),
        }
    }

    #[tokio::test]
    async fn batches_and_flushes_deterministically_on_shutdown() {
        let db = test_db();
        let tracker = TaskTracker::new();
        let cancel = CancellationToken::new();
        // Long flush interval so records stay buffered until shutdown cancel.
        let queue = spawn_sqlite_with_config(
            db.clone(),
            &tracker,
            &cancel,
            32,
            64,
            Duration::from_secs(30),
        );
        assert_eq!(tracker.len(), 1);

        for i in 0..10 {
            assert!(queue.try_enqueue(sample_record(&format!("r-shut-{i}"))));
        }
        assert_eq!(queue.dropped_count(), 0);

        // Cancel shutdown token while `queue` is STILL alive (matching live
        // daemon `AppState` holding clones during graceful shutdown).
        cancel.cancel();
        assert!(
            tracker.close_and_wait(Duration::from_secs(3)).await,
            "batcher must drain and exit cleanly on shutdown cancel"
        );
        assert!(tracker.is_empty());

        let count = tokio::task::spawn_blocking(move || obs_count(&db))
            .await
            .expect("join");
        assert_eq!(count, 10, "all 10 queued recalls must flush on shutdown");
    }

    #[tokio::test]
    async fn bounded_queue_drops_cleanly_under_backpressure_and_flush_barrier_works() {
        let db = test_db();
        let tracker = TaskTracker::new();
        let cancel = CancellationToken::new();
        // Hold the DB lock so the worker blocks on the first flush while we
        // saturate the bounded channel (cap=2).
        let held = db.lock().await;
        let queue = spawn_sqlite_with_config(
            db.clone(),
            &tracker,
            &cancel,
            2,
            1,
            Duration::from_millis(1),
        );
        let mut accepted = 0_usize;
        let mut rejected = 0_usize;
        for i in 0..20 {
            if queue.try_enqueue(sample_record(&format!("r-bp-{i}"))) {
                accepted += 1;
            } else {
                rejected += 1;
            }
        }
        assert!(rejected > 0, "bounded queue must drop when saturated");
        assert_eq!(
            queue.dropped_count(),
            u64::try_from(rejected).unwrap_or(u64::MAX)
        );
        drop(held);

        queue.flush().await;
        let db_check = db.clone();
        let persisted = tokio::task::spawn_blocking(move || obs_count(&db_check))
            .await
            .expect("join");
        assert_eq!(
            usize::try_from(persisted).unwrap_or(0),
            accepted,
            "every accepted observation must be persisted after flush()"
        );

        cancel.cancel();
        assert!(tracker.close_and_wait(Duration::from_secs(3)).await);
    }
}
