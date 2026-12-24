// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Federation push-DLQ replay worker (`spawn_replay_federation_push_dlq`,
//! `replay_once`, `replay_once_with_backoff`, `redrive_out_of_scope_once`)
//! with per-peer fair concurrent replay, exponential short-circuit backoff,
//! continuous backlog draining, and batched replay acknowledgement (`#10830`
//! `PERF-P0-2`).

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::task::Poll;
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use super::classify::{
    CAUSE_OUTBOUND_SCOPE, DLQ_DEPTH_OVER_THRESHOLD, LEGACY_PEER_ID_MARKER, LEGACY_PEER_ID_WARNED,
    MAX_REPLAY_ATTEMPTS, REPLAY_BATCH_SIZE, REPLAY_LANE, REPLAYED_DLQ_RETENTION_SECS,
    already_marked_legacy, classify_quarantine_cause, dlq_depth_warn_threshold,
    out_of_scope_like_prefix, replay_max_batch,
};
use super::erased::{ERASED_STORE_ROW_REASON, ErasedStrip, payload_is_delete, replay_erased_guard};
use super::sink::{FederationDlqSink, FederationPushDlqRow, SentinelExpansion};
use crate::config_fed::{FederationConfig, PeerEndpoint};
use crate::constants::PUSH_DLQ_TRACE_TARGET;
use crate::dlq_class::DlqErrorClass;
use crate::peer_id::is_legacy_positional_peer_id;
use crate::sync::ack::AckOutcome;
use crate::sync::transport::post_once;

/// Maximum peers replayed concurrently in a single DLQ pass.
const MAX_CONCURRENT_PEER_REPLAYS: usize = 16;

/// Flush chunk size for batched `mark_dlq_rows_replayed_batch` updates.
const REPLAY_ACK_FLUSH_BATCH: usize = 64;

/// Initial exponential backoff duration when a peer returns 429, 5xx, or is
/// unreachable.
const PEER_BACKOFF_BASE: Duration = Duration::from_secs(5);

/// Maximum per-peer exponential backoff cap.
const PEER_BACKOFF_MAX: Duration = Duration::from_secs(300);

/// Maximum consecutive continuous-drain iterations per worker wake to guarantee
/// periodic housekeeping (`reset_throttled_quarantine`, `prune_replayed_dlq_rows`).
const MAX_CONTINUOUS_DRAIN_ROUNDS: usize = 64;

/// Per-peer exponential backoff tracker for the push-DLQ replay worker
/// (`#10830` `PERF-P0-2`).
#[derive(Debug)]
pub struct PeerBackoffTracker {
    base: Duration,
    max: Duration,
    state: StdMutex<HashMap<String, (u32, Instant)>>,
}

impl Default for PeerBackoffTracker {
    fn default() -> Self {
        Self::new(PEER_BACKOFF_BASE, PEER_BACKOFF_MAX)
    }
}

impl PeerBackoffTracker {
    /// Construct a tracker with explicit `base` and `max` backoff durations.
    #[must_use]
    pub fn new(base: Duration, max: Duration) -> Self {
        Self {
            base,
            max: max.max(base),
            state: StdMutex::new(HashMap::new()),
        }
    }

    /// Record a transient/throttle/unreachable failure for `peer_id` and return
    /// the applied exponential backoff duration (`base * 2^(failures - 1)`,
    /// capped at `max`).
    pub fn record_failure(&self, peer_id: &str, now: Instant) -> Duration {
        let mut map = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = map.entry(peer_id.to_string()).or_insert((0, now));
        entry.0 = entry.0.saturating_add(1);
        let shift = entry.0.saturating_sub(1).min(16);
        let factor = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        let dur = self.base.saturating_mul(factor).min(self.max);
        entry.1 = now + dur;
        dur
    }

    /// Clear backoff state for `peer_id` after any successful delivery.
    pub fn record_success(&self, peer_id: &str) {
        let mut map = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        map.remove(peer_id);
    }

    /// Return peer IDs whose backoff window has not yet elapsed at `now`.
    ///
    /// Read-only filtering: failure counts are preserved across expired backoff
    /// windows and cleared ONLY by [`Self::record_success`] (or after an idle
    /// TTL far beyond `max`) so repeated failures escalate exponentially
    /// (`5s -> 10s -> 20s -> ...`) instead of resetting to `base` (`#10830`).
    #[must_use]
    pub fn backed_off_peers(&self, now: Instant) -> Vec<String> {
        let mut map = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let idle_ttl = self.max.saturating_mul(4);
        map.retain(|_, (_, until)| now.saturating_duration_since(*until) < idle_ttl);
        map.iter()
            .filter(|(_, (_, until))| *until > now)
            .map(|(peer_id, _)| peer_id.clone())
            .collect()
    }

    /// Return `true` when `peer_id` is currently in backoff at `now`.
    #[must_use]
    pub fn is_backed_off(&self, peer_id: &str, now: Instant) -> bool {
        let map = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        map.get(peer_id).is_some_and(|(_, until)| *until > now)
    }
}

/// Summary statistics from one replay pass, driving the continuous drain loop.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplayPassStats {
    /// Number of rows fetched in this pass.
    pub taken: usize,
    /// Number of rows acked or cleared (making forward progress).
    pub acked: usize,
    /// Effective batch limit requested from the sink.
    pub batch_limit: usize,
}

impl ReplayPassStats {
    /// Whether the worker should immediately run another drain pass without
    /// waiting on the idle tick interval.
    #[must_use]
    pub fn should_continue_draining(self) -> bool {
        self.batch_limit > 0 && self.taken >= self.batch_limit && self.acked > 0
    }
}

/// Spawn the federation push DLQ replay worker.
///
/// Continuously drains backlogs while batches are full and making forward
/// progress, sleeps `interval` when caught up or stalled, and exits cleanly
/// when `RuntimeContext::global().shutdown_token` is cancelled.
#[must_use]
pub fn spawn_replay_federation_push_dlq(
    config: FederationConfig,
    sink: Arc<dyn FederationDlqSink>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let cancel = crate::runtime_context::RuntimeContext::global()
            .shutdown_token
            .clone();
        tokio::select! {
            () = cancel.cancelled() => return,
            () = tokio::time::sleep(Duration::from_secs(5)) => {}
        }
        redrive_out_of_scope_once(sink.as_ref()).await;
        let backoff = PeerBackoffTracker::default();
        loop {
            if cancel.is_cancelled() {
                break;
            }
            for round in 0..MAX_CONTINUOUS_DRAIN_ROUNDS {
                if cancel.is_cancelled() {
                    return;
                }
                let run_housekeeping = round == 0;
                let stats =
                    replay_pass(&config, sink.as_ref(), &backoff, &cancel, run_housekeeping).await;
                if !stats.should_continue_draining() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            tokio::select! {
                () = cancel.cancelled() => break,
                () = tokio::time::sleep(interval) => {}
            }
        }
    })
}

/// #9996 (vote V2-9996 C-3) — re-drive the out-of-scope quarantine once,
/// at replay-worker start.
pub async fn redrive_out_of_scope_once(sink: &dyn FederationDlqSink) {
    match sink
        .redrive_out_of_scope_quarantine(&out_of_scope_like_prefix())
        .await
    {
        Ok(0) => {}
        Ok(n) => tracing::info!(target: T, "{M_01A}{n}{M_01B}"),
        Err(e) => tracing::warn!(target: T, "{M_02}{e}"),
    }
}

/// Drive one replay pass with a fresh per-call backoff tracker. Public so
/// integration tests can advance the worker manually without waiting on
/// `tokio::time::sleep`.
pub async fn replay_once(config: &FederationConfig, sink: &dyn FederationDlqSink) {
    let backoff = PeerBackoffTracker::default();
    let cancel = crate::runtime_context::CancellationToken::new();
    let _ = replay_pass(config, sink, &backoff, &cancel, true).await;
}

/// Drive one replay pass using a caller-owned [`PeerBackoffTracker`], returning
/// [`ReplayPassStats`] for continuous-drain decisions and test assertions.
pub async fn replay_once_with_backoff(
    config: &FederationConfig,
    sink: &dyn FederationDlqSink,
    backoff: &PeerBackoffTracker,
) -> ReplayPassStats {
    let cancel = crate::runtime_context::CancellationToken::new();
    replay_pass(config, sink, backoff, &cancel, true).await
}

async fn replay_pass(
    config: &FederationConfig,
    sink: &dyn FederationDlqSink,
    backoff: &PeerBackoffTracker,
    cancel: &crate::runtime_context::CancellationToken,
    run_housekeeping: bool,
) -> ReplayPassStats {
    if run_housekeeping {
        match sink.reset_throttled_quarantine().await {
            Ok(0) => {}
            Ok(n) => tracing::info!(target: T, "{M_03A}{n}{M_03B}"),
            Err(e) => tracing::warn!(target: T, "{M_04}{e}"),
        }
        let prune_cutoff =
            chrono::Utc::now() - chrono::Duration::seconds(REPLAYED_DLQ_RETENTION_SECS);
        match sink.prune_replayed_dlq_rows(prune_cutoff).await {
            Ok(0) => {}
            Ok(n) => {
                let (pruned, retention_secs) = (n, REPLAYED_DLQ_RETENTION_SECS);
                let s = retention_secs;
                tracing::info!(target: T, pruned, retention_secs, "{M_05A}{n}{M_05B}{s}{M_05C}");
            }
            Err(e) => tracing::warn!(target: T, "{M_06}{e}"),
        }
    }

    let batch = match sink.pending_dlq_count().await {
        Ok(backlog) => usize::try_from(backlog)
            .unwrap_or(REPLAY_BATCH_SIZE)
            .clamp(REPLAY_BATCH_SIZE, replay_max_batch()),
        Err(e) => {
            tracing::warn!(target: T, "{M_07A}{e}{M_07B}{REPLAY_BATCH_SIZE}");
            REPLAY_BATCH_SIZE
        }
    };

    let excluded_peers = backoff.backed_off_peers(Instant::now());
    let rows = match sink
        .take_pending_dlq_rows_excluding_peers(batch, &excluded_peers)
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(target: T, "{M_08}{e}");
            return ReplayPassStats {
                taken: 0,
                acked: 0,
                batch_limit: batch,
            };
        }
    };

    if rows.is_empty() {
        refresh_depth_gauge(sink).await;
        return ReplayPassStats {
            taken: 0,
            acked: 0,
            batch_limit: batch,
        };
    }

    let taken = rows.len();
    tracing::info!(target: T, rows = taken, "{M_09A}{taken}{M_09B}");

    let mut per_peer: BTreeMap<String, Vec<FederationPushDlqRow>> = BTreeMap::new();
    let mut acked = 0usize;

    for row in rows {
        if row.attempt_count >= MAX_REPLAY_ATTEMPTS {
            crate::metrics::registry()
                .federation_push_dlq_quarantined
                .inc();
            let cause = classify_quarantine_cause(&row.last_error);
            crate::metrics::registry()
                .federation_push_dlq_quarantined_by_cause
                .with_label_values(&[cause])
                .inc();
            log_quarantined(&row, cause);
            continue;
        }
        if row.peer_id == crate::erasure_outbox::ALL_PEERS_SENTINEL_PEER_ID {
            expand_erasure_sentinel_row(config, sink, &row).await;
            acked += 1;
            continue;
        }
        if config.peers.iter().any(|p| p.id == row.peer_id) {
            per_peer.entry(row.peer_id.clone()).or_default().push(row);
        } else {
            handle_missing_peer_row(sink, &row).await;
        }
    }

    // `#10830` (`PERF-P0-2`) — replay each peer's slice concurrently (bounded
    // by `MAX_CONCURRENT_PEER_REPLAYS`), preserving per-peer FIFO order and
    // short-circuiting a peer immediately on 429 / 5xx / unreachable errors.
    let sem = Semaphore::new(MAX_CONCURRENT_PEER_REPLAYS);
    let mut peer_futures = Vec::with_capacity(per_peer.len());
    for (peer_id, peer_rows) in per_peer {
        if let Some(peer) = config.peers.iter().find(|p| p.id == peer_id) {
            peer_futures.push(replay_peer_batch(
                config, sink, peer, peer_rows, backoff, cancel, &sem,
            ));
        }
    }
    for peer_acked in join_all_futures(peer_futures).await {
        acked += peer_acked;
    }

    refresh_depth_gauge(sink).await;
    ReplayPassStats {
        taken,
        acked,
        batch_limit: batch,
    }
}

async fn join_all_futures<F, T>(futs: Vec<F>) -> Vec<T>
where
    F: Future<Output = T>,
{
    let mut slots: Vec<(Option<Pin<Box<F>>>, Option<T>)> = futs
        .into_iter()
        .map(|f| (Some(Box::pin(f)), None))
        .collect();
    std::future::poll_fn(|cx| {
        let mut all_done = true;
        for (fut_slot, out_slot) in &mut slots {
            if let Some(fut) = fut_slot.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(val) => {
                        *fut_slot = None;
                        *out_slot = Some(val);
                    }
                    Poll::Pending => {
                        all_done = false;
                    }
                }
            }
        }
        if all_done {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    slots.into_iter().filter_map(|(_, out)| out).collect()
}

fn should_short_circuit_peer(outcome: &AckOutcome) -> bool {
    match outcome {
        AckOutcome::Ack | AckOutcome::IdDrift => false,
        AckOutcome::Throttled(_) => true,
        AckOutcome::Fail(reason) => match crate::dlq_class::class_of(reason) {
            DlqErrorClass::Throttle | DlqErrorClass::Network => true,
            DlqErrorClass::Other => crate::dlq_class::detail_of(reason).starts_with("http 5"),
            DlqErrorClass::UnenrolledPeer
            | DlqErrorClass::Permanent
            | DlqErrorClass::PeerUnsupported
            | DlqErrorClass::PeerRefused
            | DlqErrorClass::IdDrift
            | DlqErrorClass::PeerRemoved
            | DlqErrorClass::Queued => false,
        },
    }
}

async fn flush_replayed_batch(
    sink: &dyn FederationDlqSink,
    peer_id: &str,
    pending_acks: &mut Vec<(i64, i32)>,
) -> usize {
    if pending_acks.is_empty() {
        return 0;
    }
    let batch = std::mem::take(pending_acks);
    let requested = batch.len();
    match sink.mark_dlq_rows_replayed_batch(&batch).await {
        Ok(marked) => {
            let count = marked.len();
            if count < requested {
                let stale = requested - count;
                tracing::warn!(target: T, %peer_id, stale, "replay: peer {peer_id} had {stale} acked row(s) concurrently refreshed mid-tick — leaving pending");
            }
            count
        }
        Err(e) => {
            tracing::warn!(target: T, %peer_id, "{M_PEER}{peer_id}{M_23B}{e}");
            0
        }
    }
}

async fn replay_peer_batch(
    config: &FederationConfig,
    sink: &dyn FederationDlqSink,
    peer: &PeerEndpoint,
    rows: Vec<FederationPushDlqRow>,
    backoff: &PeerBackoffTracker,
    cancel: &crate::runtime_context::CancellationToken,
    sem: &Semaphore,
) -> usize {
    let Ok(_permit) = sem.acquire().await else {
        return 0;
    };
    let mut acked_count = 0usize;
    let mut pending_acks: Vec<(i64, i32)> = Vec::with_capacity(REPLAY_ACK_FLUSH_BATCH);

    for row in rows {
        if cancel.is_cancelled() {
            break;
        }
        if payload_is_delete(&row.payload_json) {
            match sink
                .erasure_delete_superseded_by_restore(&row.memory_id, &row.failed_at)
                .await
            {
                Ok(true) => {
                    crate::metrics::registry()
                        .federation_erasure_superseded
                        .inc();
                    pending_acks.push((row.id, row.attempt_count));
                    if pending_acks.len() >= REPLAY_ACK_FLUSH_BATCH {
                        acked_count +=
                            flush_replayed_batch(sink, &peer.id, &mut pending_acks).await;
                    }
                    let (row_id, memory_id, peer_id, failed_at) =
                        (row.id, &row.memory_id, &row.peer_id, &row.failed_at);
                    tracing::warn!(target: T, row_id, %memory_id, %peer_id, %failed_at, "{M_16A}{memory_id}{M_16B}{failed_at}{M_16C}{peer_id}{M_16D}");
                    continue;
                }
                Ok(false) => {}
                Err(e) => {
                    let (row_id, memory_id) = (row.id, &row.memory_id);
                    let m = memory_id;
                    tracing::warn!(target: T, row_id, %memory_id, "{M_17A}{m}{M_LP}{e}{M_17C}");
                    continue;
                }
            }
        }

        let stripped;
        let body = match replay_erased_guard(sink, &row).await {
            Ok(ErasedStrip::Unchanged) => &row.payload_json,
            Ok(ErasedStrip::Stripped(b)) => {
                stripped = b;
                &stripped
            }
            Ok(ErasedStrip::AllErased) => {
                pending_acks.push((row.id, row.attempt_count));
                if pending_acks.len() >= REPLAY_ACK_FLUSH_BATCH {
                    acked_count += flush_replayed_batch(sink, &peer.id, &mut pending_acks).await;
                }
                let (row_id, memory_id, peer_id) = (row.id, &row.memory_id, &row.peer_id);
                let r = ERASED_STORE_ROW_REASON;
                tracing::warn!(target: T, row_id, %memory_id, %peer_id, "{M_19}{r}");
                continue;
            }
            Err(e) => {
                let (row_id, memory_id) = (row.id, &row.memory_id);
                let m = memory_id;
                tracing::warn!(target: T, row_id, %memory_id, "{M_20A}{m}{M_LP}{e}{M_20C}");
                continue;
            }
        };

        let scoped = match crate::outbound_scope::policy::admit_recorded(
            &row.peer_id,
            &peer.outbound_scope,
            body,
        ) {
            Ok(scoped) => scoped,
            Err(refusal) => {
                crate::outbound_scope::policy::note_refusal(&row.peer_id, REPLAY_LANE, &refusal);
                quarantine_out_of_scope_row(sink, &row, refusal.reason()).await;
                continue;
            }
        };

        let outcome = post_once(
            &config.client,
            peer,
            &scoped,
            &row.memory_id,
            Some(&row.memory_id),
            config.api_key.as_deref(),
            config.signing_key.as_deref(),
        )
        .await;

        let short_circuit = should_short_circuit_peer(&outcome);
        match outcome {
            AckOutcome::Ack => {
                backoff.record_success(&peer.id);
                pending_acks.push((row.id, row.attempt_count));
                if pending_acks.len() >= REPLAY_ACK_FLUSH_BATCH {
                    acked_count += flush_replayed_batch(sink, &peer.id, &mut pending_acks).await;
                }
            }
            AckOutcome::IdDrift => {
                let _ = sink
                    .bump_dlq_attempt(
                        row.id,
                        &DlqErrorClass::IdDrift.stamp("replay observed id_drift on peer ack"),
                    )
                    .await;
                let (r, p) = (row.id, &row.peer_id);
                tracing::warn!(target: T, row_id = r, "{M_PEER}{p}{M_24B}{r}{M_24C}");
            }
            AckOutcome::Fail(reason) => {
                let _ = sink.bump_dlq_attempt(row.id, &reason).await;
                let (r, p) = (row.id, &row.peer_id);
                tracing::debug!(target: T, row_id = r, "{M_PEER}{p}{M_25B}{r}{M_COL}{reason}");
            }
            AckOutcome::Throttled(reason) => {
                let _ = sink.note_dlq_throttled(row.id, &reason).await;
                let (r, p) = (row.id, &row.peer_id);
                tracing::debug!(target: T, row_id = r, "{M_PEER}{p}{M_26B}{r}{M_26C}{reason}");
            }
        }

        if short_circuit {
            let delay = backoff.record_failure(&peer.id, Instant::now());
            const M_SC: &str =
                "replay: short-circuiting remaining batch for peer after transient/throttle error";
            tracing::debug!(target: T, peer_id = %peer.id, backoff_ms = delay.as_millis(), "{M_SC}");
            break;
        }
    }

    acked_count += flush_replayed_batch(sink, &peer.id, &mut pending_acks).await;
    acked_count
}

async fn handle_missing_peer_row(sink: &dyn FederationDlqSink, row: &FederationPushDlqRow) {
    if is_legacy_positional_peer_id(&row.peer_id) {
        crate::metrics::registry()
            .federation_push_dlq_legacy_positional
            .inc();
        let reason = if already_marked_legacy(&row.last_error) {
            row.last_error.clone()
        } else {
            crate::dlq_class::class_of(&row.last_error).stamp(&format!(
                "{LEGACY_PEER_ID_MARKER} original enqueue reason: {}",
                crate::dlq_class::detail_of(&row.last_error)
            ))
        };
        let _ = sink.bump_dlq_attempt(row.id, &reason).await;
        if !LEGACY_PEER_ID_WARNED.swap(true, Ordering::Relaxed) {
            let (row_id, peer_id, memory_id) = (row.id, &row.peer_id, &row.memory_id);
            tracing::warn!(target: T, row_id, %peer_id, %memory_id, "{M_12A}{row_id}{M_12B}{peer_id}{M_12C}{MAX_REPLAY_ATTEMPTS}{M_12D}");
        } else {
            let (row_id, peer_id, memory_id) = (row.id, &row.peer_id, &row.memory_id);
            tracing::debug!(target: T, row_id, %peer_id, %memory_id, "{M_13A}{row_id}{M_13B}{peer_id}{M_13C}");
        }
    } else {
        let _ = sink
            .bump_dlq_attempt(
                row.id,
                &DlqErrorClass::PeerRemoved.stamp("peer no longer in FederationConfig"),
            )
            .await;
        let (row_id, peer_id) = (row.id, &row.peer_id);
        tracing::warn!(target: T, row_id, %peer_id, "{M_PEER}{peer_id}{M_14B}");
    }
}

async fn quarantine_out_of_scope_row(
    sink: &dyn FederationDlqSink,
    row: &FederationPushDlqRow,
    reason: &str,
) {
    let stamped = DlqErrorClass::Permanent.stamp(&format!("{CAUSE_OUTBOUND_SCOPE}: {reason}"));
    if let Err(e) = sink.quarantine_dlq_row(row.id, &stamped).await {
        let (row_id, peer_id) = (row.id, &row.peer_id);
        tracing::warn!(target: T, row_id, %peer_id, "{M_27A}{row_id}{M_27B}{e}{M_27C}");
        return;
    }
    crate::metrics::registry()
        .federation_push_dlq_quarantined
        .inc();
    crate::metrics::registry()
        .federation_push_dlq_quarantined_by_cause
        .with_label_values(&[classify_quarantine_cause(&stamped)])
        .inc();
    let (row_id, r, peer_id, memory_id) = (row.id, row.id, &row.peer_id, &row.memory_id);
    tracing::warn!(target: T, row_id, %peer_id, %memory_id, "{M_ROW}{r}{M_28B}{reason}{M_28C}");
}

const ERASURE_EXPANDED_LAST_ERROR: &str =
    "queued erasure expanded to this peer (#2446); not yet attempted";

async fn expand_erasure_sentinel_row(
    config: &FederationConfig,
    sink: &dyn FederationDlqSink,
    row: &FederationPushDlqRow,
) {
    let sentinel = crate::erasure_outbox::ALL_PEERS_SENTINEL_PEER_ID;
    if config.peers.iter().any(|p| p.id == sentinel) {
        let _ = sink
            .bump_dlq_attempt(
                row.id,
                "erasure sentinel collides with a configured peer id; refusing to fan out",
            )
            .await;
        let (row_id, memory_id) = (row.id, &row.memory_id);
        tracing::error!(target: T, row_id, %memory_id, "{M_29A}{sentinel}{M_29B}{row_id}{M_29C}");
        return;
    }
    let mut body = crate::erasure_outbox::deletion_body(&config.sender_agent_id, &row.memory_id);
    crate::outbound_scope::policy::ItemNamespaces::from_body(&row.payload_json).annotate(&mut body);
    let peer_ids: Vec<String> = config
        .peers
        .iter()
        .filter(|p| crate::outbound_scope::policy::admit(&p.outbound_scope, &body).is_ok())
        .map(|p| p.id.clone())
        .collect();
    if peer_ids.is_empty() {
        quarantine_out_of_scope_row(
            sink,
            row,
            crate::outbound_scope::policy::REASON_NOTHING_IN_SCOPE,
        )
        .await;
        return;
    }
    match sink
        .expand_erasure_sentinel(
            row.id,
            row.attempt_count,
            &row.memory_id,
            &peer_ids,
            &body,
            ERASURE_EXPANDED_LAST_ERROR,
        )
        .await
    {
        Ok(SentinelExpansion::Expanded(n)) => {
            let (row_id, memory_id) = (row.id, &row.memory_id);
            let m = memory_id;
            tracing::info!(target: T, row_id, %memory_id, peers = n, "{M_30A}{m}{M_30B}{n}{M_30C}");
        }
        Ok(SentinelExpansion::SupersededByLiveRow) => {
            crate::metrics::registry()
                .federation_erasure_superseded
                .inc();
            let (row_id, memory_id) = (row.id, &row.memory_id);
            let m = memory_id;
            tracing::warn!(target: T, row_id, %memory_id, "{M_31A}{m}{M_31B}");
        }
        Ok(SentinelExpansion::Contended) => {
            let r = row.id;
            tracing::debug!(target: T, row_id = r, "{M_32A}{r}{M_32B}");
        }
        Err(e) => {
            let _ = sink
                .bump_dlq_attempt(
                    row.id,
                    &DlqErrorClass::Other.stamp(&format!("erasure sentinel expansion failed: {e}")),
                )
                .await;
            let (row_id, memory_id) = (row.id, &row.memory_id);
            tracing::warn!(target: T, row_id, %memory_id, "{M_33A}{row_id}{M_COL}{e}");
        }
    }
}

async fn refresh_depth_gauge(sink: &dyn FederationDlqSink) {
    match sink.pending_dlq_count().await {
        Ok(depth) => {
            crate::metrics::registry()
                .federation_push_dlq_depth
                .set(depth);
            let threshold = dlq_depth_warn_threshold();
            let now_over = i64::from(depth >= threshold);
            let was_over = DLQ_DEPTH_OVER_THRESHOLD.swap(now_over, Ordering::Relaxed);
            if now_over == 1 && was_over == 0 {
                let (d, t) = (depth, threshold);
                tracing::warn!(target: T, depth, threshold, "{M_34A}{d}{M_34B}{t}{M_34C}");
            } else if now_over == 0 && was_over == 1 {
                let (d, t) = (depth, threshold);
                tracing::info!(target: T, depth, threshold, "{M_35A}{t}{M_35B}{d}{M_35C}");
            }
        }
        Err(e) => {
            tracing::warn!(target: T, "{M_36}{e}");
        }
    }
    match sink.pending_dlq_backlog_by_peer().await {
        Ok(backlog) => crate::freshness::record_push_dlq_backlog(&backlog),
        Err(e) => tracing::debug!(target: T, "{M_37}{e}"),
    }
}

const T: &str = PUSH_DLQ_TRACE_TARGET;

fn log_quarantined(row: &FederationPushDlqRow, cause: &str) {
    let (row_id, peer_id, memory_id) = (row.id, &row.peer_id, &row.memory_id);
    if cause == "quota" {
        tracing::warn!(target: T, row_id, %peer_id, %memory_id, cause, "{M_ROW}{row_id}{M_10B}");
    } else {
        let attempt_count = row.attempt_count;
        tracing::warn!(target: T, row_id, %peer_id, %memory_id, attempt_count, cause, "{M_ROW}{row_id}{M_11B}{attempt_count}{M_11C}{MAX_REPLAY_ATTEMPTS}{M_11D}{cause}{M_11E}");
    }
}

const M_PEER: &str = "replay: peer ";
const M_ROW: &str = "replay: row ";
const M_LP: &str = " (";
const M_COL: &str = ": ";
const M_01A: &str = "replay: re-driving ";
const M_01B: &str = " out-of-scope DLQ row(s) under the current outbound scope";
const M_02: &str = "replay: redrive_out_of_scope_quarantine failed; the rows stay quarantined: ";
const M_03A: &str = "replay: un-quarantined ";
const M_03B: &str = " throttle-stalled (429) DLQ row(s) for retry";
const M_04: &str = "replay: reset_throttled_quarantine failed (non-fatal): ";
const M_05A: &str = "replay: pruned ";
const M_05B: &str = " acknowledged push-DLQ row(s) older than ";
const M_05C: &str = "s (#9624)";
const M_06: &str = "replay: prune_replayed_dlq_rows failed (non-fatal): ";
const M_07A: &str = "replay_federation_push_dlq: pending count failed (";
const M_07B: &str = "); using fixed batch ";
const M_08: &str = "replay_federation_push_dlq: failed to load pending rows: ";
const M_09A: &str = "federation: replay_federation_push_dlq draining ";
const M_09B: &str = " row(s)";
const M_10B: &str = " quarantined with a QUOTA (429) cause — raise AI_MEMORY_MAX_MEMORIES_PER_DAY \
    on the peer or wait for the daily quota window to reset; the row will converge once admitted \
    (#1544)";
const M_11B: &str = " quarantined after ";
const M_11C: &str = " attempts (ceiling ";
const M_11D: &str = ", cause=";
const M_11E: &str = "); no CLI drain surface ships at v0.7.0 — see docs/TROUBLESHOOTING.md \
    §federation-push-DLQ for the data-layer drain procedure (#1578)";
const M_12A: &str = "replay: DLQ row ";
const M_12B: &str = " is keyed by a PRE-#2442 POSITIONAL peer id (";
const M_12C: &str = ") — the --quorum-peers flag INDEX, written by an older binary. This binary \
    keys by stable peer identity, so the row has no live endpoint. It will NOT be auto-remapped: \
    `peer-N` -> peers[N] is only correct if your peer list never changed, and an upgrade is \
    exactly when it does, so guessing would deliver this write to the WRONG HOST (that is #2442 \
    itself). WHAT IS LOST IF YOU DO NOTHING: after ";
const M_12D: &str = " attempts these rows stop being retried; the payloads are RETAINED, never \
    deleted, but the writes stay undelivered until the peer's own /sync/since catch-up carries \
    them. REMEDIATION: see docs/TROUBLESHOOTING.md §federation-push-DLQ — it gives the \
    operator-gated re-key (which MUST also reset attempt_count) and the one-liner that computes a \
    peer's stable id from its URL. This warning fires ONCE per process; the per-row detail is at \
    debug level and the ai_memory_federation_push_dlq_legacy_positional_total counter tracks the \
    volume.";
const M_13A: &str = "replay: skipping DLQ row ";
const M_13B: &str = " — pre-#2442 positional peer id ";
const M_13C: &str = " (see the once-per-process WARN above)";
const M_14B: &str = " not in FederationConfig — leaving row pending";
const M_16A: &str = "replay: pending DELETE for ";
const M_16B: &str = " SUPERSEDED — the id is LIVE again locally with a restore/re-store that \
    POST-DATES the queued erasure (";
const M_16C: &str = "), so the delete was NOT sent to peer ";
const M_16D: &str = " (it would have destroyed a just-restored replica — #2666/#2716). Re-issue \
    the erasure if it is still intended";
const M_17A: &str = "replay: could not evaluate the restore-race guard for ";
const M_17C: &str = "); leaving the pending delete UNSENT this tick (fail-safe: never destroy a \
    possibly-restored replica) — retrying next tick (#2716)";
const M_19: &str = "replay: ";
const M_20A: &str = "replay: could not evaluate the erased-id guard for ";
const M_20C: &str = "); leaving the row UNSENT this tick (fail-safe: never re-create an erased \
    row) (#8744)";
const M_23B: &str = " acked but mark_dlq_row_replayed failed: ";
const M_24B: &str = " returned id_drift on row ";
const M_24C: &str = " — leaving pending";
const M_25B: &str = " still failing on row ";
const M_26B: &str = " throttled (429) on row ";
const M_26C: &str = " — leaving pending without burning a quarantine attempt: ";
const M_27A: &str = "replay: out-of-scope row ";
const M_27B: &str = " could not be quarantined (";
const M_27C: &str = "); it stays pending and is refused again next tick (never sent)";
const M_28B: &str = " quarantined: outside the peer's outbound scope (";
const M_28C: &str = "); kept, never sent, re-drivable after the scope is widened";
const M_29A: &str = "replay: a configured peer id equals the reserved erasure sentinel ";
const M_29B: &str = " — REFUSING to expand row ";
const M_29C: &str = " (rename the peer; the erasure stays queued, not lost)";
const M_30A: &str = "replay: expanded queued erasure for ";
const M_30B: &str = " into ";
const M_30C: &str = " per-peer delete row(s) (#2446)";
const M_31A: &str = "replay: queued erasure for ";
const M_31B: &str = " SUPERSEDED — the id is LIVE again locally with an `updated_at` that \
    POST-DATES the erasure (an archive restore or an authorized re-store), so the delete was NOT \
    fanned out. An LWW resurrection (older `updated_at`) would instead PROCEED. Re-issue the \
    erasure if it is still intended (#2446/#2716)";
const M_32A: &str = "replay: erasure sentinel row ";
const M_32B: &str = " changed mid-tick — retrying next tick";
const M_33A: &str = "replay: failed to expand erasure sentinel row ";
const M_34A: &str = "federation push-DLQ depth ";
const M_34B: &str = " crossed the alert threshold ";
const M_34C: &str = " — pushes are backing up. Common cause: a peer-side per-agent quota (429) \
    throttle on a corpus-scale federation; the replayer drains automatically once admitted, or \
    raise AI_MEMORY_MAX_MEMORIES_PER_DAY (tune the alarm via \
    AI_MEMORY_FED_DLQ_DEPTH_WARN_THRESHOLD). #1544";
const M_35A: &str = "federation push-DLQ depth recovered below the alert threshold ";
const M_35B: &str = " (now ";
const M_35C: &str = ")";
const M_36: &str = "replay: failed to refresh federation_push_dlq_depth: ";
const M_37: &str = "replay: per-peer federation_push_dlq backlog not refreshed: ";
