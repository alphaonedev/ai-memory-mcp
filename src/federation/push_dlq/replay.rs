// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Federation push-DLQ replay worker (`spawn_replay_federation_push_dlq`,
//! `replay_once`, `redrive_out_of_scope_once`) and sentinel expansion.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::classify::{
    CAUSE_OUTBOUND_SCOPE, DLQ_DEPTH_OVER_THRESHOLD, LEGACY_PEER_ID_MARKER, LEGACY_PEER_ID_WARNED,
    MAX_REPLAY_ATTEMPTS, REPLAY_BATCH_SIZE, REPLAY_LANE, REPLAYED_DLQ_RETENTION_SECS,
    already_marked_legacy, classify_quarantine_cause, dlq_depth_warn_threshold,
    out_of_scope_like_prefix, replay_max_batch,
};
use super::erased::{ERASED_STORE_ROW_REASON, ErasedStrip, payload_is_delete, replay_erased_guard};
use super::sink::{FederationDlqSink, FederationPushDlqRow, SentinelExpansion};
use crate::federation::config::FederationConfig;
use crate::federation::constants::PUSH_DLQ_TRACE_TARGET;
use crate::federation::peer_id::is_legacy_positional_peer_id;
use crate::federation::sync::ack::AckOutcome;
use crate::federation::sync::transport::post_once;

/// Spawn the federation push DLQ replay worker.
///
/// Runs alongside the catchup loop (also in `daemon_runtime`). Every
/// `interval` ticks it:
///
/// 1. Reads up to `backlog.clamp(REPLAY_BATCH_SIZE, replay_max_batch())`
///    pending rows from the sink (#1579 B5 adaptive batch — the
///    fixed-64 take capped bulk drains at 128 rows/min/peer).
/// 2. For each row, attempts `post_once` against the matching peer's
///    `sync_push_url`. On `AckOutcome::Ack` it stamps `replayed_at`
///    via `mark_dlq_row_replayed`. On any other outcome it bumps the
///    row's `attempt_count` so operators alerting on the
///    `federation_push_dlq_depth` gauge can tell which rows are
///    repeatedly failing.
/// 3. Updates the `ai_memory_federation_push_dlq_depth` Prometheus
///    gauge to the current pending count.
///
/// Errors are logged at `tracing::warn` but never propagated — the
/// worker is best-effort by design (same posture as the catchup
/// loop).
///
/// Returns a `JoinHandle` so the bootstrap can hold it for the
/// lifetime of the daemon (it intentionally never terminates).
#[must_use]
pub fn spawn_replay_federation_push_dlq(
    config: FederationConfig,
    sink: Arc<dyn FederationDlqSink>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // Same upfront delay as the catchup loop so the first replay
        // tick doesn't fire before the daemon's HTTP server has bound
        // — avoids spurious "connection refused" on a fresh cluster
        // boot if the peer is also coming up.
        tokio::time::sleep(Duration::from_secs(5)).await;
        redrive_out_of_scope_once(sink.as_ref()).await;
        loop {
            replay_once(&config, sink.as_ref()).await;
            tokio::time::sleep(interval).await;
        }
    })
}

/// #9996 (vote V2-9996 C-3) — re-drive the out-of-scope quarantine once,
/// at replay-worker start: the outbound scope is read at boot, so a scope
/// widened by a restart re-admits the rows it now covers. Public so tests
/// drive it without the worker's start delay. Best-effort like the worker.
pub async fn redrive_out_of_scope_once(sink: &dyn FederationDlqSink) {
    match sink
        .redrive_out_of_scope_quarantine(&out_of_scope_like_prefix())
        .await
    {
        Ok(0) => {}
        Ok(n) => tracing::info!(
            target: PUSH_DLQ_TRACE_TARGET,
            "replay: re-driving {n} out-of-scope DLQ row(s) under the current outbound scope"
        ),
        Err(e) => tracing::warn!(
            target: PUSH_DLQ_TRACE_TARGET,
            "replay: redrive_out_of_scope_quarantine failed; the rows stay quarantined: {e}"
        ),
    }
}

/// Drive one replay pass. Public so the integration test in
/// `tests/federation_dlq_replay.rs` can advance the worker manually
/// without waiting on the `tokio::time::sleep` cadence.
pub async fn replay_once(config: &FederationConfig, sink: &dyn FederationDlqSink) {
    // #1544 — before draining, un-quarantine rows that were quarantined
    // SOLELY because a 429 throttle (per-agent / federation quota window)
    // burned their attempt budget past MAX_REPLAY_ATTEMPTS before the
    // window rolled (the #1535 atlas-corpus burst stalled ~75k valid
    // rows this way). Throttle-scoped, so genuinely-systematic failures
    // stay quarantined. Cheap bounded UPDATE that no-ops when nothing is
    // throttle-quarantined.
    match sink.reset_throttled_quarantine().await {
        Ok(0) => {}
        Ok(n) => tracing::info!(
            target: PUSH_DLQ_TRACE_TARGET,
            "replay: un-quarantined {n} throttle-stalled (429) DLQ row(s) for retry"
        ),
        Err(e) => tracing::warn!(
            target: PUSH_DLQ_TRACE_TARGET,
            "replay: reset_throttled_quarantine failed (non-fatal): {e}"
        ),
    }
    // #9624 — bounded retention sweep for acknowledged (`replayed_at IS NOT NULL`)
    // rows so `federation_push_dlq` cannot grow without bound on long-lived nodes.
    let prune_cutoff = chrono::Utc::now() - chrono::Duration::seconds(REPLAYED_DLQ_RETENTION_SECS);
    match sink.prune_replayed_dlq_rows(prune_cutoff).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(
            target: PUSH_DLQ_TRACE_TARGET,
            pruned = n,
            retention_secs = REPLAYED_DLQ_RETENTION_SECS,
            "replay: pruned {n} acknowledged push-DLQ row(s) older than \
             {REPLAYED_DLQ_RETENTION_SECS}s (#9624)"
        ),
        Err(e) => tracing::warn!(
            target: PUSH_DLQ_TRACE_TARGET,
            "replay: prune_replayed_dlq_rows failed (non-fatal): {e}"
        ),
    }
    // #1579 B5 — adaptive drain batch. Scale the per-tick take with
    // the live backlog (`min(backlog, configurable cap)`, floored at
    // the historical REPLAY_BATCH_SIZE) so a bulk backlog drains at
    // thousands of rows/min instead of the fixed-64 ceiling of
    // 128/min, while an idle queue keeps paying exactly one small
    // SELECT per tick. A count error degrades to the legacy fixed
    // batch — the worker stays best-effort.
    let batch = match sink.pending_dlq_count().await {
        Ok(backlog) => usize::try_from(backlog)
            .unwrap_or(REPLAY_BATCH_SIZE)
            .clamp(REPLAY_BATCH_SIZE, replay_max_batch()),
        Err(e) => {
            tracing::warn!(
                target: PUSH_DLQ_TRACE_TARGET,
                "replay_federation_push_dlq: pending count failed ({e}); \
                 using fixed batch {REPLAY_BATCH_SIZE}"
            );
            REPLAY_BATCH_SIZE
        }
    };
    let rows = match sink.take_pending_dlq_rows(batch).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(
                target: PUSH_DLQ_TRACE_TARGET,
                "replay_federation_push_dlq: failed to load pending rows: {e}"
            );
            return;
        }
    };

    if rows.is_empty() {
        // Still refresh the gauge — operators alert on it sitting at
        // 0 long-term; an unreachable sink would otherwise leave the
        // gauge stale.
        refresh_depth_gauge(sink).await;
        return;
    }

    tracing::info!(
        target: PUSH_DLQ_TRACE_TARGET,
        rows = rows.len(),
        "federation: replay_federation_push_dlq draining {} row(s)",
        rows.len(),
    );

    for row in rows {
        // #1032 — skip rows that have exceeded the replay-attempt
        // ceiling. The row stays in the DLQ (operator can inspect /
        // drain manually) but the worker no longer wastes network
        // bandwidth re-issuing POSTs that systematically fail.
        if row.attempt_count >= MAX_REPLAY_ATTEMPTS {
            crate::metrics::registry()
                .federation_push_dlq_quarantined
                .inc();
            // #1544 — cause-labeled sibling counter (closed-set label).
            let cause = classify_quarantine_cause(&row.last_error);
            crate::metrics::registry()
                .federation_push_dlq_quarantined_by_cause
                .with_label_values(&[cause])
                .inc();
            if cause == "quota" {
                // Operator-actionable: name the remediation explicitly.
                // (Post-#1544 a 429 is a Throttle that never burns an
                // attempt, so reaching quarantine via a quota cause means
                // a peer-side throttle the leader cannot classify — still
                // recoverable by raising the cap or waiting for the reset.)
                tracing::warn!(
                    target: PUSH_DLQ_TRACE_TARGET,
                    row_id = row.id,
                    peer_id = %row.peer_id,
                    memory_id = %row.memory_id,
                    cause,
                    "replay: row {} quarantined with a QUOTA (429) cause — raise \
                     AI_MEMORY_MAX_MEMORIES_PER_DAY on the peer or wait for the daily \
                     quota window to reset; the row will converge once admitted (#1544)",
                    row.id,
                );
            } else {
                tracing::warn!(
                    target: PUSH_DLQ_TRACE_TARGET,
                    row_id = row.id,
                    peer_id = %row.peer_id,
                    memory_id = %row.memory_id,
                    attempt_count = row.attempt_count,
                    cause,
                    "replay: row {} quarantined after {} attempts (ceiling {MAX_REPLAY_ATTEMPTS}, \
                     cause={cause}); no CLI drain surface ships at v0.7.0 — see \
                     docs/TROUBLESHOOTING.md §federation-push-DLQ for the data-layer drain \
                     procedure (#1578)",
                    row.id,
                    row.attempt_count,
                );
            }
            continue;
        }

        // #2446 — erasure-outbox sentinel expansion. This MUST run BEFORE
        // the peer-resolution branch below: the sentinel is not a peer id,
        // so `find(|p| p.id == row.peer_id)` would miss it and the row
        // would be bumped every tick under the LIE `peer_removed` (a real
        // `classify_quarantine_cause` label) until quarantine — an erasure
        // silently converted into an operator-drain chore. It runs AFTER
        // the quarantine ceiling above so a sentinel whose expansion is
        // systematically failing still quarantines (its `last_error` is
        // then a backend error, which classifies as the honest catch-all
        // `other`, never a fabricated cause).
        if row.peer_id == crate::federation::erasure_outbox::ALL_PEERS_SENTINEL_PEER_ID {
            expand_erasure_sentinel_row(config, sink, &row).await;
            continue;
        }

        // Resolve the peer URL via the live FederationConfig. If the
        // peer has been removed from the config since the DLQ row was
        // written, log + bump attempt_count + leave the row for the
        // operator to drain manually.
        //
        // #2442 — this `find` is EXACTLY where the positional-id defect
        // detonated: with `id = peer-{i}`, decommissioning one peer shifted
        // every higher index down, so this lookup SUCCEEDED against the wrong
        // host, POSTed another tenant's content there, and stamped the row
        // `replayed_at`. Peer ids are now derived from peer identity, so a
        // surviving peer is never re-keyed and this lookup can only fail —
        // never succeed against the wrong endpoint. What remains is
        // classifying WHY it failed.
        let Some(peer) = config.peers.iter().find(|p| p.id == row.peer_id) else {
            // #2442 — a row written by a PRE-fix binary carries a positional
            // routing key that this binary can no longer resolve. We refuse
            // to remap `peer-N` -> `config.peers[N]`: that mapping is only
            // correct if the peer list has not changed since the row was
            // written, and a binary upgrade is precisely when operators DO
            // change it. Guessing would reintroduce the misdelivery this
            // issue exists to close. DEGRADE (loud, actionable quarantine)
            // beats CORRUPT (content to the wrong host). The cost is stated
            // in the message: these rows stop retrying and need an
            // operator-supplied re-key.
            if is_legacy_positional_peer_id(&row.peer_id) {
                crate::metrics::registry()
                    .federation_push_dlq_legacy_positional
                    .inc();
                // Annotate `last_error` EXACTLY ONCE, preserving the original
                // enqueue reason verbatim after the marker. `bump_dlq_attempt`
                // overwrites `last_error`, so a naive constant reason would
                // permanently destroy the forensic record of why this write
                // was undelivered — the row IS that record.
                //
                // The attempt bump itself is not optional, and this is the
                // one place the cost is genuinely unavoidable: pending rows
                // are drained `ORDER BY failed_at ASC` and legacy rows are by
                // construction the OLDEST, so a row that never burns its
                // budget sits at the head of every batch forever and STARVES
                // live rows out of the replay window. Bumping lets these
                // converge to take-exclusion and hands the queue back.
                let reason = if already_marked_legacy(&row.last_error) {
                    row.last_error.clone()
                } else {
                    // #2672 — re-stamp the row's ORIGINAL class so the tag
                    // stays leading (the anchored SQL predicates and the
                    // classifier both read a PREFIX) while the forensic
                    // enqueue reason is preserved verbatim after the marker.
                    crate::federation::dlq_class::class_of(&row.last_error).stamp(&format!(
                        "{LEGACY_PEER_ID_MARKER} original enqueue reason: {}",
                        crate::federation::dlq_class::detail_of(&row.last_error)
                    ))
                };
                let _ = sink.bump_dlq_attempt(row.id, &reason).await;
                if !LEGACY_PEER_ID_WARNED.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        target: PUSH_DLQ_TRACE_TARGET,
                        row_id = row.id,
                        peer_id = %row.peer_id,
                        memory_id = %row.memory_id,
                        "replay: DLQ row {} is keyed by a PRE-#2442 POSITIONAL peer id ({}) — \
                         the --quorum-peers flag INDEX, written by an older binary. This binary \
                         keys by stable peer identity, so the row has no live endpoint. It will \
                         NOT be auto-remapped: `peer-N` -> peers[N] is only correct if your peer \
                         list never changed, and an upgrade is exactly when it does, so guessing \
                         would deliver this write to the WRONG HOST (that is #2442 itself). \
                         WHAT IS LOST IF YOU DO NOTHING: after {MAX_REPLAY_ATTEMPTS} attempts \
                         these rows stop being retried; the payloads are RETAINED, never \
                         deleted, but the writes stay undelivered until the peer's own \
                         /sync/since catch-up carries them. REMEDIATION: see \
                         docs/TROUBLESHOOTING.md §federation-push-DLQ — it gives the \
                         operator-gated re-key (which MUST also reset attempt_count) and the \
                         one-liner that computes a peer's stable id from its URL. This warning \
                         fires ONCE per process; the per-row detail is at debug level and the \
                         ai_memory_federation_push_dlq_legacy_positional_total counter tracks \
                         the volume.",
                        row.id,
                        row.peer_id,
                    );
                } else {
                    tracing::debug!(
                        target: PUSH_DLQ_TRACE_TARGET,
                        row_id = row.id,
                        peer_id = %row.peer_id,
                        memory_id = %row.memory_id,
                        "replay: skipping DLQ row {} — pre-#2442 positional peer id {} \
                         (see the once-per-process WARN above)",
                        row.id,
                        row.peer_id,
                    );
                }
            } else {
                let _ = sink
                    .bump_dlq_attempt(
                        row.id,
                        // #2672 — typed class (the peer set is LOCAL config,
                        // so this classification was never steerable, but the
                        // tag keeps every row this binary writes tagged).
                        &crate::federation::dlq_class::DlqErrorClass::PeerRemoved
                            .stamp("peer no longer in FederationConfig"),
                    )
                    .await;
                tracing::warn!(
                    target: PUSH_DLQ_TRACE_TARGET,
                    row_id = row.id,
                    peer_id = %row.peer_id,
                    "replay: peer {} not in FederationConfig — leaving row pending",
                    row.peer_id,
                );
            }
            continue;
        };

        // #2716 (CB-12) F9 — restore-race guard on the replay POST path.
        // A pending DELETE (an erasure-outbox per-peer row OR a #2498
        // delete-lane DLQ landing) that would replay AFTER the id was
        // legitimately restored / re-stored locally must be SUPERSEDED,
        // never POSTed — else it destroys the peer's just-restored copy
        // (the #2666 hazard the one-shot expand-time probe cannot see,
        // since the restore happens AFTER expansion). Delete-shaped
        // payloads only; every other lane falls straight through.
        if payload_is_delete(&row.payload_json) {
            match sink
                .erasure_delete_superseded_by_restore(&row.memory_id, &row.failed_at)
                .await
            {
                Ok(true) => {
                    crate::metrics::registry()
                        .federation_erasure_superseded
                        .inc();
                    // Clear the superseded row (guarded by the take-time
                    // attempt snapshot, same contract as the Ack path). A
                    // 0-row no-op (a concurrent bump) just leaves it
                    // pending — the next tick re-checks and still will not
                    // POST while the restore stands.
                    if let Err(e) = sink.mark_dlq_row_replayed(row.id, row.attempt_count).await {
                        tracing::warn!(
                            target: PUSH_DLQ_TRACE_TARGET,
                            row_id = row.id,
                            "replay: superseded erasure row {} could not be cleared \
                             (non-fatal; stays pending, re-checked next tick): {e}",
                            row.id,
                        );
                    }
                    tracing::warn!(
                        target: PUSH_DLQ_TRACE_TARGET,
                        row_id = row.id,
                        memory_id = %row.memory_id,
                        peer_id = %row.peer_id,
                        failed_at = %row.failed_at,
                        "replay: pending DELETE for {} SUPERSEDED — the id is LIVE again \
                         locally with a restore/re-store that POST-DATES the queued erasure \
                         ({}), so the delete was NOT sent to peer {} (it would have destroyed \
                         a just-restored replica — #2666/#2716). Re-issue the erasure if it \
                         is still intended",
                        row.memory_id,
                        row.failed_at,
                        row.peer_id,
                    );
                    continue;
                }
                Ok(false) => {}
                Err(e) => {
                    // FAIL SAFE — an undeterminable liveness must NOT let
                    // the delete fly (it could destroy a restored replica).
                    // Leave the row pending for the next tick WITHOUT
                    // burning the attempt budget (this is not a delivery
                    // failure): "never cause unintentional data loss"
                    // OUTRANKS "purged content must not resurrect".
                    tracing::warn!(
                        target: PUSH_DLQ_TRACE_TARGET,
                        row_id = row.id,
                        memory_id = %row.memory_id,
                        "replay: could not evaluate the restore-race guard for {} ({e}); \
                         leaving the pending delete UNSENT this tick (fail-safe: never \
                         destroy a possibly-restored replica) — retrying next tick (#2716)",
                        row.memory_id,
                    );
                    continue;
                }
            }
        }

        // #8744 — erased-id guard on the replay POST path. A store body taken
        // in this batch may name an id whose delete committed AFTER the take
        // (the delete purges the DLQ row, not this in-memory snapshot) or
        // whose row was queued across the delete. Re-check the tombstones at
        // send time: a body that would re-create an erased row is cleared,
        // never POSTed. A read error fails safe: unsent, no attempt burned.
        let stripped;
        let body = match replay_erased_guard(sink, &row).await {
            Ok(ErasedStrip::Unchanged) => &row.payload_json,
            Ok(ErasedStrip::Stripped(b)) => {
                stripped = b;
                &stripped
            }
            Ok(ErasedStrip::AllErased) => {
                if let Err(e) = sink.mark_dlq_row_replayed(row.id, row.attempt_count).await {
                    tracing::warn!(
                        target: PUSH_DLQ_TRACE_TARGET,
                        row_id = row.id,
                        "replay: erased store row {} could not be cleared (stays pending, \
                         re-checked next tick): {e}",
                        row.id,
                    );
                }
                tracing::warn!(
                    target: PUSH_DLQ_TRACE_TARGET,
                    row_id = row.id,
                    memory_id = %row.memory_id,
                    peer_id = %row.peer_id,
                    "replay: {ERASED_STORE_ROW_REASON}",
                );
                continue;
            }
            Err(e) => {
                tracing::warn!(
                    target: PUSH_DLQ_TRACE_TARGET,
                    row_id = row.id,
                    memory_id = %row.memory_id,
                    "replay: could not evaluate the erased-id guard for {} ({e}); leaving \
                     the row UNSENT this tick (fail-safe: never re-create an erased row) (#8744)",
                    row.memory_id,
                );
                continue;
            }
        };

        // #9996 — a queued row is re-admitted under the peer's CURRENT
        // outbound scope: a row queued before the scope narrowed, or by an
        // older binary, is never sent. It moves to the terminal state.
        let scoped = match crate::federation::outbound_scope::policy::admit_recorded(
            &row.peer_id,
            &peer.outbound_scope,
            body,
        ) {
            Ok(scoped) => scoped,
            Err(refusal) => {
                crate::federation::outbound_scope::policy::note_refusal(
                    &row.peer_id,
                    REPLAY_LANE,
                    &refusal,
                );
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

        match outcome {
            AckOutcome::Ack => {
                // Guard the clear with the `attempt_count` snapshot taken
                // when this row was drained: if a concurrent
                // `enqueue_push_failure` bumped the counter (and refreshed
                // `payload_json`) between the take and now, the guarded
                // UPDATE matches 0 rows and we leave the row pending so the
                // next tick re-POSTs the newest body — never lose the
                // concurrent failure.
                match sink.mark_dlq_row_replayed(row.id, row.attempt_count).await {
                    Ok(true) => {
                        tracing::info!(
                            target: PUSH_DLQ_TRACE_TARGET,
                            row_id = row.id,
                            memory_id = %row.memory_id,
                            peer_id = %row.peer_id,
                            "replay: peer {} acked for {} (DLQ row {} cleared)",
                            row.peer_id,
                            row.memory_id,
                            row.id,
                        );
                    }
                    Ok(false) => {
                        tracing::warn!(
                            target: PUSH_DLQ_TRACE_TARGET,
                            row_id = row.id,
                            peer_id = %row.peer_id,
                            attempt_count = row.attempt_count,
                            "replay: peer {} acked stale body for DLQ row {} but a \
                             concurrent failure refreshed it mid-tick — leaving pending \
                             so the newest body is re-delivered next tick",
                            row.peer_id,
                            row.id,
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            target: PUSH_DLQ_TRACE_TARGET,
                            row_id = row.id,
                            "replay: peer {} acked but mark_dlq_row_replayed failed: {e}",
                            row.peer_id,
                        );
                    }
                }
            }
            AckOutcome::IdDrift => {
                // Peer received the row but rewrote the id —
                // operator-visible divergence. Bump and keep row so
                // the audit trail captures the drift.
                let _ = sink
                    .bump_dlq_attempt(
                        row.id,
                        // #2672 — typed class, not a token the classifier
                        // greps out of the sentence.
                        &crate::federation::dlq_class::DlqErrorClass::IdDrift
                            .stamp("replay observed id_drift on peer ack"),
                    )
                    .await;
                tracing::warn!(
                    target: PUSH_DLQ_TRACE_TARGET,
                    row_id = row.id,
                    "replay: peer {} returned id_drift on row {} — leaving pending",
                    row.peer_id,
                    row.id,
                );
            }
            AckOutcome::Fail(reason) => {
                let _ = sink.bump_dlq_attempt(row.id, &reason).await;
                tracing::debug!(
                    target: PUSH_DLQ_TRACE_TARGET,
                    row_id = row.id,
                    "replay: peer {} still failing on row {}: {reason}",
                    row.peer_id,
                    row.id,
                );
            }
            // #1544 — a THROTTLE (peer 429: per-agent / federation quota
            // window) is retryable on its own once the window rolls. Do
            // NOT call `bump_dlq_attempt` — burning a `MAX_REPLAY_ATTEMPTS`
            // attempt on a throttle is exactly what quarantined ~75k valid
            // rows before the daily quota reset (#1544). Refresh
            // `last_error` for operator visibility (so the cause-label
            // classifier + un-quarantine sweep can see it) but leave the
            // attempt budget intact so the row keeps retrying until it
            // lands.
            AckOutcome::Throttled(reason) => {
                let _ = sink.note_dlq_throttled(row.id, &reason).await;
                tracing::debug!(
                    target: PUSH_DLQ_TRACE_TARGET,
                    row_id = row.id,
                    "replay: peer {} throttled (429) on row {} — leaving pending without \
                     burning a quarantine attempt: {reason}",
                    row.peer_id,
                    row.id,
                );
            }
        }
    }

    refresh_depth_gauge(sink).await;
}

/// #9996 — move a refused row to the terminal state and count it under its
/// quarantine cause. A sink error leaves the row pending; the next tick
/// re-admits it and refuses it again, so nothing is sent meanwhile.
async fn quarantine_out_of_scope_row(
    sink: &dyn FederationDlqSink,
    row: &FederationPushDlqRow,
    reason: &str,
) {
    let stamped = crate::federation::dlq_class::DlqErrorClass::Permanent
        .stamp(&format!("{CAUSE_OUTBOUND_SCOPE}: {reason}"));
    if let Err(e) = sink.quarantine_dlq_row(row.id, &stamped).await {
        tracing::warn!(
            target: PUSH_DLQ_TRACE_TARGET,
            row_id = row.id,
            peer_id = %row.peer_id,
            "replay: out-of-scope row {} could not be quarantined ({e}); it stays \
             pending and is refused again next tick (never sent)",
            row.id,
        );
        return;
    }
    crate::metrics::registry()
        .federation_push_dlq_quarantined
        .inc();
    crate::metrics::registry()
        .federation_push_dlq_quarantined_by_cause
        .with_label_values(&[classify_quarantine_cause(&stamped)])
        .inc();
    tracing::warn!(
        target: PUSH_DLQ_TRACE_TARGET,
        row_id = row.id,
        peer_id = %row.peer_id,
        memory_id = %row.memory_id,
        "replay: row {} quarantined: outside the peer's outbound scope ({reason}); \
         kept, never sent, re-drivable after the scope is widened",
        row.id,
    );
}

/// #2446 — `last_error` stamped on a per-peer row minted by expanding an
/// erasure-outbox sentinel.
///
/// Load-bearing beyond observability, for the same reason as the queued
/// sentinel's own text: it must contain NONE of
/// [`classify_quarantine_cause`]'s tokens so a row that later quarantines
/// classifies as the honest catch-all rather than a fabricated cause.
const ERASURE_EXPANDED_LAST_ERROR: &str =
    "queued erasure expanded to this peer (#2446); not yet attempted";

/// #2446 — expand ONE erasure-outbox sentinel row into per-peer delete
/// rows. Best-effort: every failure leaves the sentinel pending for the
/// next tick, and a sentinel no configured peer's outbound scope admits is
/// quarantined (kept, re-drivable); the erasure is never dropped.
async fn expand_erasure_sentinel_row(
    config: &FederationConfig,
    sink: &dyn FederationDlqSink,
    row: &FederationPushDlqRow,
) {
    let sentinel = crate::federation::erasure_outbox::ALL_PEERS_SENTINEL_PEER_ID;
    // Fail-closed collision guard. The sentinel token is not a producible
    // `PeerEndpoint::id` under the historical positional derivation nor
    // the #2442 successor, but a mis-fan-out would be silent and
    // unrecoverable, so verify against the LIVE peer set rather than
    // trusting the derivation to stay that way.
    if config.peers.iter().any(|p| p.id == sentinel) {
        let _ = sink
            .bump_dlq_attempt(
                row.id,
                "erasure sentinel collides with a configured peer id; refusing to fan out",
            )
            .await;
        tracing::error!(
            target: PUSH_DLQ_TRACE_TARGET,
            row_id = row.id,
            memory_id = %row.memory_id,
            "replay: a configured peer id equals the reserved erasure sentinel {sentinel} — \
             REFUSING to expand row {} (rename the peer; the erasure stays queued, not lost)",
            row.id,
        );
        return;
    }
    // The DAEMON owns the federation identity, so the canonical delete
    // body is built HERE, not by the MCP / CLI writer (which has none).
    let mut body =
        crate::federation::erasure_outbox::deletion_body(&config.sender_agent_id, &row.memory_id);
    // #9996 (vote V2-9996 C-1) — the queued payload carries the erased
    // memory's namespace; a row with none (queued before the upgrade)
    // stays unresolved and expands only to an all-namespaces peer.
    crate::federation::outbound_scope::policy::ItemNamespaces::from_body(&row.payload_json)
        .annotate(&mut body);
    // #9996 — the erasure fans out only to peers whose outbound scope
    // admits the delete (a peer with no outbound scope gets nothing).
    let peer_ids: Vec<String> = config
        .peers
        .iter()
        .filter(|p| {
            crate::federation::outbound_scope::policy::admit(&p.outbound_scope, &body).is_ok()
        })
        .map(|p| p.id.clone())
        .collect();
    if peer_ids.is_empty() {
        // Review #10026 C-F2: every configured peer refuses this namespace
        // (or has no outbound scope). Left pending, the sentinel would be
        // retaken every tick forever and, in a backlog, starve the replay
        // window. Quarantine it instead: the row is kept (never dropped),
        // stamped with the outbound-scope cause, and re-driven by the
        // outbound-scope redrive once a peer's scope admits the namespace.
        quarantine_out_of_scope_row(
            sink,
            row,
            crate::federation::outbound_scope::policy::REASON_NOTHING_IN_SCOPE,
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
        Ok(SentinelExpansion::Expanded(n)) => tracing::info!(
            target: PUSH_DLQ_TRACE_TARGET,
            row_id = row.id,
            memory_id = %row.memory_id,
            peers = n,
            "replay: expanded queued erasure for {} into {n} per-peer delete row(s) (#2446)",
            row.memory_id,
        ),
        Ok(SentinelExpansion::SupersededByLiveRow) => {
            // #2716 (CB-12) — a supersede is a data-integrity event, never
            // silent: it CANCELS an erasure the caller requested. LOUD
            // (WARN) + OBSERVABLE (metric) so an operator can tell an
            // authorized restore (correct cancel) from a case that needs
            // the erasure re-issued.
            crate::metrics::registry()
                .federation_erasure_superseded
                .inc();
            tracing::warn!(
                target: PUSH_DLQ_TRACE_TARGET,
                row_id = row.id,
                memory_id = %row.memory_id,
                "replay: queued erasure for {} SUPERSEDED — the id is LIVE again locally with \
                 an `updated_at` that POST-DATES the erasure (an archive restore or an \
                 authorized re-store), so the delete was NOT fanned out. An LWW resurrection \
                 (older `updated_at`) would instead PROCEED. Re-issue the erasure if it is \
                 still intended (#2446/#2716)",
                row.memory_id,
            );
        }
        Ok(SentinelExpansion::Contended) => tracing::debug!(
            target: PUSH_DLQ_TRACE_TARGET,
            row_id = row.id,
            "replay: erasure sentinel row {} changed mid-tick — retrying next tick",
            row.id,
        ),
        Err(e) => {
            let _ = sink
                .bump_dlq_attempt(
                    row.id,
                    // #2672 — a LOCAL store error, but its text is not ours to
                    // predict. Class it structurally so no digit sequence
                    // inside a backend error message can ever be read as a
                    // `429` throttle by the legacy untagged arm.
                    &crate::federation::dlq_class::DlqErrorClass::Other
                        .stamp(&format!("erasure sentinel expansion failed: {e}")),
                )
                .await;
            tracing::warn!(
                target: PUSH_DLQ_TRACE_TARGET,
                row_id = row.id,
                memory_id = %row.memory_id,
                "replay: failed to expand erasure sentinel row {}: {e}",
                row.id,
            );
        }
    }
}

/// Refresh the `ai_memory_federation_push_dlq_depth` Prometheus gauge
/// from the sink's live pending count.
async fn refresh_depth_gauge(sink: &dyn FederationDlqSink) {
    match sink.pending_dlq_count().await {
        Ok(depth) => {
            crate::metrics::registry()
                .federation_push_dlq_depth
                .set(depth);
            // #1544 — edge-triggered, rate-limited depth alarm. Fire ONE
            // WARN when the backlog crosses UP through the threshold and
            // ONE INFO when it recovers below it; never per-tick (the
            // pre-#1544 stall was silent — operators only saw a growing
            // gauge, never an alert).
            let threshold = dlq_depth_warn_threshold();
            let now_over = i64::from(depth >= threshold);
            let was_over = DLQ_DEPTH_OVER_THRESHOLD.swap(now_over, Ordering::Relaxed);
            if now_over == 1 && was_over == 0 {
                tracing::warn!(
                    target: PUSH_DLQ_TRACE_TARGET,
                    depth,
                    threshold,
                    "federation push-DLQ depth {depth} crossed the alert threshold \
                     {threshold} — pushes are backing up. Common cause: a peer-side \
                     per-agent quota (429) throttle on a corpus-scale federation; the \
                     replayer drains automatically once admitted, or raise \
                     AI_MEMORY_MAX_MEMORIES_PER_DAY (tune the alarm via \
                     AI_MEMORY_FED_DLQ_DEPTH_WARN_THRESHOLD). #1544",
                );
            } else if now_over == 0 && was_over == 1 {
                tracing::info!(
                    target: PUSH_DLQ_TRACE_TARGET,
                    depth,
                    threshold,
                    "federation push-DLQ depth recovered below the alert threshold \
                     {threshold} (now {depth})"
                );
            }
        }
        Err(e) => {
            tracing::warn!(
                target: PUSH_DLQ_TRACE_TARGET,
                "replay: failed to refresh federation_push_dlq_depth: {e}"
            );
        }
    }
    // #3654 — the same tick refreshes the per-peer backlog. On error the
    // per-peer series are left as they were (last measurement) rather than
    // zeroed, and the aggregate gauge above still carries the total.
    match sink.pending_dlq_backlog_by_peer().await {
        Ok(backlog) => crate::federation::freshness::record_push_dlq_backlog(&backlog),
        Err(e) => tracing::debug!(
            target: PUSH_DLQ_TRACE_TARGET,
            "replay: per-peer federation_push_dlq backlog not refreshed: {e}"
        ),
    }
}
