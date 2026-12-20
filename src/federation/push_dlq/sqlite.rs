// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite [`FederationDlqSink`] implementation backed by a dedicated WAL
//! connection (#1580 / F5.11).

use super::classify::{
    MAX_PENDING_DLQ_ROWS_PER_PEER, MAX_REPLAY_ATTEMPTS, REASON_DLQ_PEER_CAP,
    REPLAYED_DLQ_PRUNE_BATCH_LIMIT,
};
use super::erased::{
    ErasedStrip, payload_is_delete, payload_memory_ids, restore_supersedes, strip_erased_memories,
    warn_enqueue_erased_skip,
};
use super::sink::{FederationDlqSink, FederationPushDlqRow, PeerDlqBacklog, SentinelExpansion};

/// Sqlite implementation of [`FederationDlqSink`] backed by a
/// **dedicated** writable `rusqlite::Connection` (#1580 / F5.11).
///
/// Previously the sink wrapped the shared `handlers::Db` writer mutex
/// and `take_pending_dlq_rows` held that mutex across its SELECT — so a
/// DLQ poll blocked every concurrent HTTP request at the coarse tokio
/// mutex (Reviewer-5 F5.11). The sink now owns a private connection to
/// the same database file: its reads run WAL-concurrently with the HTTP
/// writer, and its brief writes serialize with the writer only at
/// SQLite's fine-grained WAL lock (`busy_timeout`), never the process
/// mutex. The DLQ table lives in the same DB, so a second WAL connection
/// is consistent with whatever the HTTP path commits.
pub struct SqliteDlqSink {
    conn: std::sync::Arc<tokio::sync::Mutex<rusqlite::Connection>>,
}

impl SqliteDlqSink {
    /// Open a dedicated writable connection for the DLQ worker, learning
    /// the on-disk path from the daemon's shared [`crate::handlers::Db`]
    /// (so callers keep passing the same handle they already hold).
    ///
    /// # Errors
    ///
    /// Returns the formatted open-error string when the dedicated
    /// connection cannot be opened (e.g. the path is unwritable). The
    /// shared handle was already opened successfully by the caller, so
    /// this is not expected in practice.
    pub async fn new(db: crate::federation::db_handle::Db) -> Result<Self, String> {
        let db_path = {
            let guard = db.lock().await;
            guard.1.clone()
        };
        let conn = crate::storage::open(&db_path)
            .map_err(|e| format!("SqliteDlqSink: open dedicated connection: {e}"))?;
        Ok(Self {
            conn: std::sync::Arc::new(tokio::sync::Mutex::new(conn)),
        })
    }
}

#[async_trait::async_trait]
impl FederationDlqSink for SqliteDlqSink {
    async fn enqueue_push_failure(
        &self,
        memory_id: &str,
        peer_id: &str,
        payload_json: &serde_json::Value,
        last_error: &str,
    ) -> Result<(), String> {
        let now = chrono::Utc::now().to_rfc3339();
        let mut conn = self.conn.lock().await;
        // #8744 — the tombstone probe and the upsert run in ONE `BEGIN
        // IMMEDIATE` transaction, so a delete committing on the writer
        // connection lands either before the probe (its tombstone is seen and
        // the erased store body is not queued) or after the upsert (its
        // DLQ purge removes the row). A store body can no longer be queued
        // across a committed delete, nor overwrite that delete's pending row.
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("sqlite enqueue_push_failure begin: {e}"))?;
        let ids = payload_memory_ids(payload_json);
        let erased = sqlite_erased_ids(&tx, &ids)?;
        let stripped;
        let payload_json = match strip_erased_memories(payload_json, &erased) {
            ErasedStrip::Unchanged => payload_json,
            ErasedStrip::Stripped(b) => {
                stripped = b;
                &stripped
            }
            ErasedStrip::AllErased => {
                warn_enqueue_erased_skip(memory_id, peer_id);
                return Ok(());
            }
        };
        let payload_str = payload_json.to_string();
        // Use `ON CONFLICT(memory_id, peer_id) WHERE replayed_at IS
        // NULL DO UPDATE` so a flapping peer doesn't stack duplicate
        // pending rows — bumps attempt_count + refreshes last_error
        // instead. The conflict path ALSO refreshes `payload_json` +
        // `failed_at` to the newest failed push so the pending row
        // always carries the freshest attempted body (a later failure
        // must not coalesce onto the stale first-failure snapshot); the
        // receiver-side LWW `insert_if_newer` makes replaying newer
        // content safe. Partial unique index from the v48 migration
        // backs this conflict target. #9996: a NEW non-delete pair past the
        // per-peer bound inserts nothing (n == 0), is refused and counted
        // (review #10026 C-F3); a deletion (`?7`) is exempt.
        let n = tx
            .execute(
                "INSERT INTO federation_push_dlq \
                 (memory_id, peer_id, payload_json, attempt_count, last_error, failed_at) \
                 SELECT ?1, ?2, ?3, 1, ?4, ?5 \
                 WHERE (SELECT COUNT(*) FROM federation_push_dlq \
                        WHERE peer_id = ?2 AND replayed_at IS NULL) < ?6 \
                    OR EXISTS (SELECT 1 FROM federation_push_dlq \
                        WHERE memory_id = ?1 AND peer_id = ?2 AND replayed_at IS NULL) \
                    OR ?7 \
                 ON CONFLICT(memory_id, peer_id) WHERE replayed_at IS NULL \
                 DO UPDATE SET \
                   attempt_count = CASE \
                     WHEN ?7 OR federation_push_dlq.payload_json <> excluded.payload_json THEN \
                       CASE WHEN federation_push_dlq.attempt_count = 1 THEN 2 ELSE 1 END \
                     ELSE federation_push_dlq.attempt_count + 1 \
                   END, \
                   last_error    = excluded.last_error, \
                   payload_json  = excluded.payload_json, \
                   failed_at     = excluded.failed_at",
                rusqlite::params![
                    memory_id,
                    peer_id,
                    payload_str,
                    last_error,
                    now,
                    MAX_PENDING_DLQ_ROWS_PER_PEER,
                    payload_is_delete(payload_json)
                ],
            )
            .map_err(|e| format!("sqlite enqueue_push_failure: {e}"))?;
        tx.commit()
            .map_err(|e| format!("sqlite enqueue_push_failure commit: {e}"))?;
        if n == 0 {
            crate::federation::push_dlq_cap::record_cap_refusal(peer_id);
            return Err(format!(
                "{REASON_DLQ_PEER_CAP} ({MAX_PENDING_DLQ_ROWS_PER_PEER})"
            ));
        }
        Ok(())
    }

    async fn take_pending_dlq_rows(
        &self,
        limit: usize,
    ) -> Result<Vec<FederationPushDlqRow>, String> {
        let conn = self.conn.lock().await;
        let mut stmt = conn
            .prepare(
                "SELECT id, memory_id, peer_id, payload_json, attempt_count, last_error, \
                        failed_at \
                 FROM federation_push_dlq \
                 WHERE replayed_at IS NULL AND attempt_count < ?2 \
                 ORDER BY failed_at ASC \
                 LIMIT ?1",
            )
            .map_err(|e| format!("sqlite take_pending_dlq_rows prepare: {e}"))?;
        let rows = stmt
            .query_map(
                rusqlite::params![limit as i64, MAX_REPLAY_ATTEMPTS],
                |row| {
                    let payload_str: String = row.get(3)?;
                    let payload_json =
                        serde_json::from_str(&payload_str).unwrap_or(serde_json::json!({}));
                    Ok(FederationPushDlqRow {
                        id: row.get(0)?,
                        memory_id: row.get(1)?,
                        peer_id: row.get(2)?,
                        payload_json,
                        attempt_count: row.get(4)?,
                        last_error: row.get(5)?,
                        // #2716 — RFC3339 TEXT column, used verbatim by the
                        // F9 restore-race guard.
                        failed_at: row.get(6)?,
                    })
                },
            )
            .map_err(|e| format!("sqlite take_pending_dlq_rows query: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("sqlite take_pending_dlq_rows collect: {e}"))?;
        Ok(rows)
    }

    async fn mark_dlq_row_replayed(
        &self,
        id: i64,
        expected_attempt_count: i32,
    ) -> Result<bool, String> {
        let now = chrono::Utc::now().to_rfc3339();
        let conn = self.conn.lock().await;
        // Optimistic-concurrency guard: only clear the row the worker
        // actually drained (same `attempt_count`, still pending). A
        // concurrent `enqueue_push_failure` that bumped the counter
        // mid-tick fails this match (0 rows) and the row stays pending.
        let n = conn
            .execute(
                "UPDATE federation_push_dlq SET replayed_at = ?1 \
                 WHERE id = ?2 AND attempt_count = ?3 AND replayed_at IS NULL",
                rusqlite::params![now, id, expected_attempt_count],
            )
            .map_err(|e| format!("sqlite mark_dlq_row_replayed: {e}"))?;
        Ok(n == 1)
    }

    async fn bump_dlq_attempt(&self, id: i64, last_error: &str) -> Result<(), String> {
        let conn = self.conn.lock().await;
        conn.execute(
            "UPDATE federation_push_dlq \
                 SET attempt_count = attempt_count + 1, last_error = ?1 \
                 WHERE id = ?2 AND replayed_at IS NULL",
            rusqlite::params![last_error, id],
        )
        .map_err(|e| format!("sqlite bump_dlq_attempt: {e}"))?;
        Ok(())
    }

    async fn quarantine_dlq_row(&self, id: i64, last_error: &str) -> anyhow::Result<()> {
        let conn = self.conn.lock().await;
        conn.execute(
            "UPDATE federation_push_dlq \
                 SET attempt_count = MAX(attempt_count, ?3), last_error = ?1 \
                 WHERE id = ?2 AND replayed_at IS NULL",
            rusqlite::params![last_error, id, MAX_REPLAY_ATTEMPTS],
        )
        .map_err(|e| anyhow::anyhow!("sqlite quarantine_dlq_row: {e}"))?;
        Ok(())
    }

    async fn pending_dlq_count(&self) -> Result<i64, String> {
        let conn = self.conn.lock().await;
        conn.query_row(
            "SELECT COUNT(*) FROM federation_push_dlq WHERE replayed_at IS NULL",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map_err(|e| format!("sqlite pending_dlq_count: {e}"))
    }

    async fn pending_dlq_backlog_by_peer(&self) -> Result<Vec<PeerDlqBacklog>, String> {
        // `failed_at` is RFC3339 TEXT whose offset spelling has varied across
        // releases (see `restore_supersedes`), so the minimum is taken over
        // the PARSED instant, never over the raw string. `strftime('%s')` is
        // exact integer seconds; the float `julianday` arithmetic it replaces
        // truncated to one second early on most instants. A row whose
        // `failed_at` does not parse yields NULL, so it still counts toward
        // the depth and simply cannot be the oldest.
        let conn = self.conn.lock().await;
        let mut stmt = conn
            .prepare(
                "SELECT peer_id, COUNT(*), \
                 MIN(CAST(strftime('%s', failed_at) AS INTEGER)) \
                 FROM federation_push_dlq WHERE replayed_at IS NULL GROUP BY peer_id",
            )
            .map_err(|e| format!("sqlite pending_dlq_backlog_by_peer prepare: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(PeerDlqBacklog {
                    peer_id: r.get(0)?,
                    pending: r.get(1)?,
                    oldest_failed_unix: r.get(2)?,
                })
            })
            .map_err(|e| format!("sqlite pending_dlq_backlog_by_peer query: {e}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("sqlite pending_dlq_backlog_by_peer collect: {e}"))
    }

    async fn note_dlq_throttled(&self, id: i64, last_error: &str) -> Result<(), String> {
        // #1544 — refresh last_error ONLY; do NOT touch attempt_count.
        let conn = self.conn.lock().await;
        conn.execute(
            "UPDATE federation_push_dlq SET last_error = ?1 \
             WHERE id = ?2 AND replayed_at IS NULL",
            rusqlite::params![last_error, id],
        )
        .map_err(|e| format!("sqlite note_dlq_throttled: {e}"))?;
        Ok(())
    }

    async fn reset_throttled_quarantine(&self) -> Result<u64, String> {
        // #1544 — un-quarantine rows quarantined SOLELY by a 429 throttle.
        // Scoped to throttle rows so genuinely systematic failures stay
        // quarantined.
        //
        // v1.0.0 #2672 — the scope is now the ANCHORED typed class tag
        // (`[ai-memory:class=throttle]%`) this binary writes from the REAL
        // HTTP status, not the steerable `LIKE '%429%'` substring. Under the
        // old predicate a peer answering 200 with `{"skipped": 429}` had its
        // rows' attempt budget reset on EVERY sweep, so they could never
        // quarantine — the unbounded no-op POST amplification #1544 exists to
        // stop. The second arm keeps pre-#2672 (UNTAGGED) rows healing on the
        // historical substring rule. It cannot launder a peer-steered row:
        // every reason that can carry peer bytes is class-stamped at mint
        // time, so such a row is always TAGGED and excluded from this arm by
        // the `NOT LIKE` guard; the only untagged reasons this binary still
        // writes are fixed local literals with no digits.
        let conn = self.conn.lock().await;
        let n = conn
            .execute(
                "UPDATE federation_push_dlq SET attempt_count = 0 \
                 WHERE replayed_at IS NULL \
                   AND attempt_count >= ?1 \
                   AND ( last_error LIKE ?2 \
                         OR ( last_error NOT LIKE ?3 AND last_error LIKE '%429%' ) )",
                rusqlite::params![
                    MAX_REPLAY_ATTEMPTS,
                    crate::federation::dlq_class::SQL_LIKE_CLASS_THROTTLE,
                    crate::federation::dlq_class::SQL_LIKE_ANY_CLASS_TAG
                ],
            )
            .map_err(|e| format!("sqlite reset_throttled_quarantine: {e}"))?;
        Ok(n as u64)
    }

    async fn redrive_out_of_scope_quarantine(&self, stamped_prefix: &str) -> Result<u64, String> {
        // #9996 — byte-for-byte the postgres predicate; the prefix is
        // LIKE-escaped with `\` (review #10026 L3).
        let conn = self.conn.lock().await;
        let n = conn
            .execute(
                "UPDATE federation_push_dlq SET attempt_count = 0 \
                 WHERE replayed_at IS NULL AND last_error LIKE ?1 ESCAPE '\\'",
                rusqlite::params![stamped_prefix],
            )
            .map_err(|e| format!("sqlite redrive_out_of_scope_quarantine: {e}"))?;
        Ok(n as u64)
    }

    async fn expand_erasure_sentinel(
        &self,
        row_id: i64,
        expected_attempt_count: i32,
        memory_id: &str,
        peer_ids: &[String],
        per_peer_payload: &serde_json::Value,
        per_peer_last_error: &str,
    ) -> Result<SentinelExpansion, String> {
        let now = chrono::Utc::now().to_rfc3339();
        let payload_str = per_peer_payload.to_string();
        let conn = self.conn.lock().await;
        // BEGIN IMMEDIATE (not DEFERRED): the body both reads and writes,
        // and a deferred read-then-upgrade is the classic SQLITE_BUSY
        // deadlock shape against the HTTP writer on the same file.
        let write_txn = crate::storage::connection::WriteTxn::begin(&conn)
            .map_err(|e| format!("sqlite expand_erasure_sentinel begin: {e}"))?;
        let outcome = (|| -> rusqlite::Result<SentinelExpansion> {
            // Optimistic-concurrency guard, same token as
            // `mark_dlq_row_replayed`.
            use rusqlite::OptionalExtension as _;
            // Optimistic-concurrency guard + the sentinel's own `failed_at`
            // in ONE read: absent row => contended.
            let failed_at: Option<String> = conn
                .query_row(
                    "SELECT failed_at FROM federation_push_dlq \
                     WHERE id = ?1 AND attempt_count = ?2 AND replayed_at IS NULL",
                    rusqlite::params![row_id, expected_attempt_count],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(failed_at) = failed_at else {
                return Ok(SentinelExpansion::Contended);
            };
            // #2446/#2716 restore-after-delete guard — see the trait doc.
            // SUPERSEDE only when the id is LIVE **and** its `updated_at`
            // POST-DATES the erasure (an authorized restore/re-store). An
            // LWW resurrection carries the peer's older pre-delete
            // `updated_at`, so the legitimate erasure PROCEEDS (fans out) —
            // closing the F10 silent-cancel.
            let live_updated_at: Option<String> = conn
                .query_row(
                    "SELECT updated_at FROM memories WHERE id = ?1",
                    rusqlite::params![memory_id],
                    |r| r.get(0),
                )
                .optional()?;
            let superseded = live_updated_at
                .as_deref()
                .is_some_and(|u| restore_supersedes(u, &failed_at));
            let expansion = if superseded {
                SentinelExpansion::SupersededByLiveRow
            } else {
                let mut written = 0u64;
                for peer_id in peer_ids {
                    // On conflict with an EXISTING pending per-peer row (a
                    // #2498/#2662 delete-lane landing, or a #933 store-lane
                    // failure for the same memory), the delete body
                    // SUPERSEDES: the erasure is the newer intent and
                    // replaying a superseded store would resurrect a row the
                    // origin erased. #9623: reset quarantined rows (`>= 1`)
                    // back to `0` so the erasure is eligible for take, while
                    // toggling an already-`0` row (`0 -> 1`) so any in-flight
                    // worker holding `expected_attempt_count = 0` fails its
                    // `mark_dlq_row_replayed` CAS instead of retiring the
                    // newer deletion. `failed_at` is NOT refreshed, so an older
                    // pending row keeps its place in the `ORDER BY failed_at
                    // ASC` drain queue instead of being starved by fresh
                    // erasures.
                    conn.execute(
                        "INSERT INTO federation_push_dlq \
                             (memory_id, peer_id, payload_json, attempt_count, last_error, \
                              failed_at) \
                         VALUES (?1, ?2, ?3, 0, ?4, ?5) \
                         ON CONFLICT(memory_id, peer_id) WHERE replayed_at IS NULL \
                         DO UPDATE SET \
                           attempt_count = CASE WHEN federation_push_dlq.attempt_count = 0 THEN 1 ELSE 0 END, \
                           last_error    = excluded.last_error, \
                           payload_json  = excluded.payload_json",
                        rusqlite::params![
                            memory_id,
                            peer_id,
                            payload_str,
                            per_peer_last_error,
                            now
                        ],
                    )?;
                    written += 1;
                }
                SentinelExpansion::Expanded(written)
            };
            // Clear the sentinel in the SAME transaction so the expansion
            // and the clear are atomic.
            conn.execute(
                "UPDATE federation_push_dlq SET replayed_at = ?1 \
                 WHERE id = ?2 AND attempt_count = ?3 AND replayed_at IS NULL",
                rusqlite::params![now, row_id, expected_attempt_count],
            )?;
            Ok(expansion)
        })();
        match outcome {
            Ok(v) => {
                write_txn
                    .commit()
                    .map_err(|e| format!("sqlite expand_erasure_sentinel commit: {e}"))?;
                Ok(v)
            }
            Err(e) => {
                write_txn.rollback();
                Err(format!("sqlite expand_erasure_sentinel: {e}"))
            }
        }
    }

    async fn erasure_delete_superseded_by_restore(
        &self,
        memory_id: &str,
        erasure_failed_at: &str,
    ) -> Result<bool, String> {
        use rusqlite::OptionalExtension as _;
        let conn = self.conn.lock().await;
        let live_updated_at: Option<String> = conn
            .query_row(
                "SELECT updated_at FROM memories WHERE id = ?1",
                rusqlite::params![memory_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("sqlite erasure_delete_superseded_by_restore: {e}"))?;
        Ok(live_updated_at
            .as_deref()
            .is_some_and(|u| restore_supersedes(u, erasure_failed_at)))
    }

    async fn erased_memory_ids(&self, memory_ids: &[String]) -> Result<Vec<String>, String> {
        let conn = self.conn.lock().await;
        sqlite_erased_ids(&conn, memory_ids)
    }

    async fn prune_replayed_dlq_rows(
        &self,
        older_than: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, String> {
        let cutoff = older_than.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
        let batch = i64::try_from(REPLAYED_DLQ_PRUNE_BATCH_LIMIT).unwrap_or(i64::MAX);
        let conn = self.conn.lock().await;
        let n = conn
            .execute(
                "DELETE FROM federation_push_dlq \
                 WHERE id IN ( \
                   SELECT id FROM federation_push_dlq \
                   WHERE replayed_at IS NOT NULL \
                     AND strftime('%Y-%m-%dT%H:%M:%fZ', replayed_at) < ?1 \
                   ORDER BY id ASC \
                   LIMIT ?2 \
                 )",
                rusqlite::params![cutoff, batch],
            )
            .map_err(|e| format!("sqlite prune_replayed_dlq_rows: {e}"))?;
        Ok(n as u64)
    }
}

/// #8744 — the tombstoned subset of `memory_ids` on one sqlite connection
/// (one indexed probe per id; `memory_id` is the tombstone primary key).
fn sqlite_erased_ids(
    conn: &rusqlite::Connection,
    memory_ids: &[String],
) -> Result<Vec<String>, String> {
    let mut erased = Vec::new();
    for id in memory_ids {
        if crate::storage::memory_is_tombstoned(conn, id)
            .map_err(|e| format!("sqlite erased_memory_ids: {e}"))?
        {
            erased.push(id.clone());
        }
    }
    Ok(erased)
}
