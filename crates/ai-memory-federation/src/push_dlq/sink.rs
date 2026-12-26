// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Durable push-DLQ row model, backlog snapshot, and backend-agnostic
//! [`FederationDlqSink`] trait.
//!
//! Leaf module with zero imports from sibling federation modules.

/// Per-peer DLQ backlog as read from the sink.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerDlqBacklog {
    /// `federation_push_dlq.peer_id`.
    pub peer_id: String,
    /// Pending rows for the peer.
    pub pending: i64,
    /// Unix seconds of the oldest pending row's `failed_at`, when parseable.
    pub oldest_failed_unix: Option<i64>,
}

/// A single pending DLQ row, surfaced to the replay worker.
///
/// `payload_json` is the **newest failed push body** for this
/// `(memory_id, peer_id)` pair. `enqueue_push_failure` REFRESHES it on
/// every conflict (a re-failed push replaces the stale first-failure
/// body), so the replay re-POSTs the freshest attempted shape rather
/// than an outdated first snapshot; the receiver-side LWW
/// `insert_if_newer` makes replaying newer content safe. `attempt_count`
/// is the persisted retry counter — advisory for the worker's retry
/// loop, but ALSO the optimistic-concurrency token the Ack path uses
/// (`mark_dlq_row_replayed(id, attempt_count)`) so a concurrent failure
/// that upserts a fresher body between take-time and mark-time is not
/// lost.
#[derive(Debug, Clone)]
pub struct FederationPushDlqRow {
    pub id: i64,
    pub memory_id: String,
    pub peer_id: String,
    pub payload_json: serde_json::Value,
    pub attempt_count: i32,
    pub last_error: String,
    /// #2716 (CB-12) — the RFC3339 UTC instant this row's erasure /
    /// failed push was recorded (`federation_push_dlq.failed_at`). Read
    /// into the struct so the DB-less [`replay_once`] orchestrator can run
    /// the F9 restore-race guard on the POST path: a pending DELETE whose
    /// id is LIVE again locally with an `updated_at` at/after this instant
    /// is an AUTHORIZED restore that must SUPERSEDE the delete (never
    /// destroy the just-restored replica, #2666). Both backends normalise
    /// to RFC3339 (sqlite stores TEXT; postgres decodes `TIMESTAMPTZ` and
    /// `to_rfc3339()`s it here) so [`restore_supersedes`] compares
    /// backend-identically.
    pub failed_at: String,
}

/// Abstract dead-letter-queue interface backing the
/// `federation_push_dlq` table.
///
/// Concrete impls live in `src/db.rs` (sqlite legacy path) and
/// `src/store/postgres.rs` (postgres SAL path). Both adapters were
/// extended at v48 with the migration that ships this table.
///
/// The trait is intentionally small — three methods cover the full
/// happy path (enqueue on failure, list pending for replay, mark
/// success). No CLI surface ships at v0.7.0 (#1578); operator
/// inspection/drain is direct SQL per docs/TROUBLESHOOTING.md
/// §federation-push-DLQ.
#[async_trait::async_trait]
pub trait FederationDlqSink: Send + Sync {
    /// Insert a new pending row OR bump `attempt_count` + refresh
    /// `last_error` on an existing pending row for the same
    /// `(memory_id, peer_id)`. Implementations MUST be safe to call
    /// concurrently (the production call path inside
    /// `broadcast_store_quorum` runs in a per-fanout task).
    async fn enqueue_push_failure(
        &self,
        memory_id: &str,
        peer_id: &str,
        payload_json: &serde_json::Value,
        last_error: &str,
    ) -> Result<(), String>;

    /// Return up to `limit` pending rows fairly partitioned across peers
    /// (`ROW_NUMBER() OVER (PARTITION BY peer_id ORDER BY failed_at ASC, id ASC)`)
    /// so one dead peer cannot head-of-line starve healthy peers (`#10830` `PERF-P0-2`).
    async fn take_pending_dlq_rows(
        &self,
        limit: usize,
    ) -> Result<Vec<FederationPushDlqRow>, String>;

    /// Like [`Self::take_pending_dlq_rows`], excluding peers currently in
    /// exponential backoff so backed-off peers consume zero batch slots.
    async fn take_pending_dlq_rows_excluding_peers(
        &self,
        limit: usize,
        excluded_peers: &[String],
    ) -> Result<Vec<FederationPushDlqRow>, String> {
        let rows = self.take_pending_dlq_rows(limit).await?;
        if excluded_peers.is_empty() {
            return Ok(rows);
        }
        Ok(rows
            .into_iter()
            .filter(|r| !excluded_peers.iter().any(|p| p == &r.peer_id))
            .collect())
    }

    /// Mark a DLQ row as replayed (the peer Acked), GUARDED by the
    /// `attempt_count` observed at take-time so a concurrent failure that
    /// upserted a fresher body between the take and this call is not
    /// clobbered. Implementations stamp `replayed_at` (or DELETE) ONLY
    /// when the persisted row still carries `expected_attempt_count` and
    /// is still pending. Returns `Ok(true)` when exactly the observed row
    /// was marked, `Ok(false)` when 0 rows matched (a concurrent
    /// `enqueue_push_failure` bumped `attempt_count` mid-tick) — the
    /// caller then leaves the row pending for the next tick (fail-closed:
    /// re-deliver the newest body rather than lose the concurrent
    /// failure).
    async fn mark_dlq_row_replayed(
        &self,
        id: i64,
        expected_attempt_count: i32,
    ) -> Result<bool, String>;

    /// `#10830` (`PERF-P0-2`) — batched CAS-guarded replay acknowledgement.
    /// Marks every `(id, expected_attempt_count)` pair whose persisted
    /// `attempt_count` still matches and returns the list of row IDs that were
    /// actually marked replayed.
    async fn mark_dlq_rows_replayed_batch(&self, rows: &[(i64, i32)]) -> Result<Vec<i64>, String> {
        let mut marked = Vec::with_capacity(rows.len());
        for &(id, expected) in rows {
            if self.mark_dlq_row_replayed(id, expected).await? {
                marked.push(id);
            }
        }
        Ok(marked)
    }

    /// Bump `attempt_count` + refresh `last_error` on an existing
    /// pending row. Used by the replay worker when a retry attempt
    /// itself fails (so operators can tell from `attempt_count` how
    /// long the row has been stuck).
    async fn bump_dlq_attempt(&self, id: i64, last_error: &str) -> Result<(), String>;

    /// #9996 — move one pending row to the terminal state: `attempt_count`
    /// is raised to at least [`MAX_REPLAY_ATTEMPTS`] and `last_error` is
    /// replaced, so the row is never taken for replay again. The row and its
    /// payload are kept (never a delete); it stays counted by
    /// `pending_dlq_count` and the per-peer backlog.
    async fn quarantine_dlq_row(&self, id: i64, last_error: &str) -> anyhow::Result<()>;

    /// Return the current number of pending DLQ rows. Used by the
    /// replay worker to maintain the `federation_push_dlq_depth`
    /// Prometheus gauge.
    async fn pending_dlq_count(&self) -> Result<i64, String>;

    /// #3654 — the pending backlog per peer: row count and the oldest
    /// pending `failed_at` (unix seconds), over the same
    /// `replayed_at IS NULL` predicate as [`Self::pending_dlq_count`].
    ///
    /// The default is an honest `Err`: a sink that cannot measure this leaves
    /// the per-peer series absent rather than publishing a guessed `0`.
    async fn pending_dlq_backlog_by_peer(&self) -> Result<Vec<PeerDlqBacklog>, String> {
        Err("per-peer backlog is not measured by this DLQ sink".to_string())
    }

    /// #1544 — refresh `last_error` on a pending row WITHOUT bumping
    /// `attempt_count`. Called when a replay attempt is THROTTLED (peer
    /// 429): the row is left pending so it converges once the quota
    /// window rolls, and the attempt budget is preserved so a transient
    /// throttle never quarantines a valid row. Recording the throttle
    /// reason lets the cause-label classifier + the un-quarantine sweep
    /// recognise the row.
    async fn note_dlq_throttled(&self, id: i64, last_error: &str) -> Result<(), String>;

    /// #1544 — un-quarantine rows that were quarantined SOLELY because a
    /// 429 throttle burned their `attempt_count` past
    /// [`MAX_REPLAY_ATTEMPTS`] before the quota window rolled. Resets
    /// `attempt_count = 0` for pending rows at/over the ceiling whose
    /// `last_error` indicates a throttle (429) — scoped to throttles so
    /// genuinely-systematic failures (signature/schema refusals) stay
    /// quarantined (resetting those would resume infinite no-op POST
    /// amplification). Returns the number of rows un-quarantined.
    async fn reset_throttled_quarantine(&self) -> Result<u64, String>;

    /// #9996 (vote V2-9996 C-3) — re-drive the rows quarantined because they
    /// were outside the peer's outbound scope: reset `attempt_count = 0` for
    /// unreplayed rows whose `last_error` starts with `stamped_prefix` (the
    /// sender-stamped permanent `outbound_scope:` reason, a `LIKE` prefix).
    /// The replay worker calls it once per process start, so each row is
    /// re-admitted under the scope this boot loaded: a row the wider scope
    /// admits is sent, the rest return to the terminal state. Returns the
    /// number of rows re-driven. Nothing is deleted.
    async fn redrive_out_of_scope_quarantine(&self, stamped_prefix: &str) -> Result<u64, String>;

    /// #2446 — expand ONE erasure-outbox sentinel row (a row whose
    /// `peer_id` is [`crate::erasure_outbox::ALL_PEERS_SENTINEL_PEER_ID`])
    /// into per-peer delete rows, then clear the sentinel — all in ONE
    /// transaction.
    ///
    /// The MCP / CLI erasure funnels cannot key a row per peer (they never
    /// construct a `FederationConfig` — see the `erasure_outbox` module
    /// docs), so they queue ONE sentinel meaning "fan out to every
    /// currently-configured peer". The DAEMON owns the live peer set, so
    /// the expansion happens here on the first drain tick. After it,
    /// everything downstream — attempt budget, quarantine, cause labels,
    /// depth gauge, operator drain — is the existing per-peer machinery,
    /// unchanged.
    ///
    /// ## The restore-after-delete guard (data integrity)
    ///
    /// Implementations MUST first check whether `memory_id` is LIVE in
    /// `memories` and, if so, return
    /// [`SentinelExpansion::SupersededByLiveRow`] WITHOUT writing any
    /// per-peer row (the sentinel is still cleared). A queued erasure that
    /// replays AFTER the id was legitimately restored locally would
    /// DESTROY the peer's copy of a row this node currently holds — the
    /// highest-order harm under the repo's North Star. The outbox has a
    /// drain delay the inline broadcast does not, so it can and must
    /// re-check.
    ///
    /// `expected_attempt_count` is the optimistic-concurrency token
    /// observed at take-time (same contract as [`Self::mark_dlq_row_replayed`]):
    /// when the persisted row no longer carries it, implementations MUST
    /// write nothing and return [`SentinelExpansion::Contended`] so the
    /// next tick re-reads the row.
    ///
    /// # Errors
    ///
    /// Returns the formatted backend error when the transaction fails. The
    /// caller leaves the sentinel pending and retries on the next tick.
    async fn expand_erasure_sentinel(
        &self,
        row_id: i64,
        expected_attempt_count: i32,
        memory_id: &str,
        peer_ids: &[String],
        per_peer_payload: &serde_json::Value,
        per_peer_last_error: &str,
    ) -> Result<SentinelExpansion, String>;

    /// #2716 (CB-12) F9 — the replay-POST-path restore-race guard.
    ///
    /// Returns `true` when the local `memories` row for `memory_id` is
    /// LIVE **and** its `updated_at` is at or after `erasure_failed_at` —
    /// i.e. an AUTHORIZED restore / re-store (which stamps `updated_at =
    /// now`) POST-DATES the queued erasure. In that case the pending
    /// DELETE (an erasure-outbox per-peer row OR a #2498 delete-lane DLQ
    /// landing) MUST be SUPERSEDED — never POSTed — or it would destroy
    /// the just-restored copy on the peer (the #2666 hazard, narrowed but
    /// not closed by the one-shot liveness probe inside
    /// [`Self::expand_erasure_sentinel`]).
    ///
    /// Returns `false` when the id is not live locally, or when the live
    /// row's `updated_at` PRE-dates the erasure (an LWW resurrection
    /// carries the peer's original pre-delete `updated_at`) — so a
    /// legitimate erasure still propagates.
    ///
    /// The comparison is [`restore_supersedes`] (parsed RFC3339 instants,
    /// fail-safe toward supersede). `erasure_failed_at` is the pending
    /// row's own [`FederationPushDlqRow::failed_at`]; because the
    /// authorized-restore branch (the only one that can classify a LIVE
    /// row as superseded) stamps `updated_at` from the SAME node that
    /// queued `failed_at`, the dangerous "silent-delete a restored row"
    /// direction cannot arise from clock skew.
    ///
    /// # Errors
    ///
    /// Returns the formatted backend error on a read failure. The caller
    /// FAILS SAFE: it leaves the pending delete UNSENT for the tick rather
    /// than risk destroying a possibly-restored replica.
    async fn erasure_delete_superseded_by_restore(
        &self,
        memory_id: &str,
        erasure_failed_at: &str,
    ) -> Result<bool, String>;

    /// #8744 — which of `memory_ids` are ERASED locally (carry a
    /// forget-tombstone)? A store body for an erased id must never be
    /// queued or replayed to a peer: it would re-create the deleted row
    /// there. Only `insert_restore_same_id` clears a tombstone, so a
    /// legitimate restore is not reported; a re-create mints a new id.
    ///
    /// # Errors
    ///
    /// Returns the formatted backend error on a read failure. The replay
    /// caller FAILS SAFE (leaves the row unsent this tick, no attempt
    /// burned); the enqueue caller propagates it.
    async fn erased_memory_ids(&self, memory_ids: &[String]) -> Result<Vec<String>, String>;

    /// #9624 — prune acknowledged (`replayed_at IS NOT NULL`) push-DLQ rows
    /// whose `replayed_at` is strictly older than `older_than`, bounded per
    /// sweep by [`REPLAYED_DLQ_PRUNE_BATCH_LIMIT`]. Pending rows
    /// (`replayed_at IS NULL`, including quarantined rows) are never deleted.
    /// Returns the number of rows pruned.
    async fn prune_replayed_dlq_rows(
        &self,
        older_than: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, String> {
        let _ = older_than;
        Ok(0)
    }
}

/// #2446 — outcome of one erasure-outbox sentinel expansion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SentinelExpansion {
    /// The sentinel was expanded into `n` per-peer rows and cleared.
    Expanded(u64),
    /// The memory id is LIVE again locally — a legitimate restore
    /// superseded the queued erasure, so NO delete was fanned out and the
    /// sentinel was cleared. Never propagating a stale erasure over a
    /// restored row is the fail-safe direction: it leaves data intact
    /// rather than destroying a replica.
    SupersededByLiveRow,
    /// A concurrent writer changed the row between take-time and now; the
    /// sentinel is left pending for the next tick.
    Contended,
}
