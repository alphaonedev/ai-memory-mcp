// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL [`FederationDlqSink`] implementation backed by `PostgresStore`.

#[cfg(feature = "sal-postgres")]
use std::collections::HashMap;
#[cfg(feature = "sal-postgres")]
use std::sync::Mutex as StdMutex;

use super::classify::{
    MAX_PENDING_DLQ_ROWS_PER_PEER, MAX_REPLAY_ATTEMPTS, REASON_DLQ_PEER_CAP,
    REPLAYED_DLQ_PRUNE_BATCH_LIMIT, classify_quarantine_cause,
};
use super::erased::{
    ErasedStrip, payload_is_delete, payload_memory_ids, restore_supersedes, strip_erased_memories,
    warn_enqueue_erased_skip,
};
use super::sink::{FederationDlqSink, FederationPushDlqRow, PeerDlqBacklog, SentinelExpansion};

/// Postgres implementation of [`FederationDlqSink`] backed by the
/// `PostgresStore`'s connection pool.
///
/// Only available under `--features sal-postgres` (which transitively
/// enables `sal`).
#[cfg(feature = "sal-postgres")]
pub struct PostgresDlqSink {
    store: std::sync::Arc<crate::store::postgres::PostgresStore>,
    peer_pending_counts: StdMutex<HashMap<String, i64>>,
}

#[cfg(feature = "sal-postgres")]
impl PostgresDlqSink {
    /// Build a new sink over the daemon's `PostgresStore` handle.
    #[must_use]
    pub fn new(store: std::sync::Arc<crate::store::postgres::PostgresStore>) -> Self {
        Self {
            store,
            peer_pending_counts: StdMutex::new(HashMap::new()),
        }
    }

    fn note_peer_count(&self, peer_id: &str, count: i64) {
        let mut map = self
            .peer_pending_counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.insert(peer_id.to_string(), count.max(0));
    }

    fn cached_peer_count(&self, peer_id: &str) -> Option<i64> {
        let map = self
            .peer_pending_counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(peer_id).copied()
    }

    fn bump_cached_peer_count(&self, peer_id: &str, delta: i64) {
        let mut map = self
            .peer_pending_counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(v) = map.get_mut(peer_id) {
            *v = v.saturating_add(delta).max(0);
        }
    }

    fn invalidate_peer_counts(&self) {
        let mut map = self
            .peer_pending_counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.clear();
    }
}

#[cfg(feature = "sal-postgres")]
#[async_trait::async_trait]
impl FederationDlqSink for PostgresDlqSink {
    async fn enqueue_push_failure(
        &self,
        memory_id: &str,
        peer_id: &str,
        payload_json: &serde_json::Value,
        last_error: &str,
    ) -> Result<(), String> {
        let pool = self.store.pool();
        // #8744 — never queue a store body for a locally erased id: strip the
        // erased memories, and make the final upsert itself conditional on
        // the remaining ids carrying no tombstone (one statement, so the
        // window against a concurrent delete is that statement's snapshot;
        // the replay-time guard and the receiver tombstone cover the rest).
        let ids = payload_memory_ids(payload_json);
        let erased = self.erased_memory_ids(&ids).await?;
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
        let remaining = payload_memory_ids(payload_json);
        let is_delete = payload_is_delete(payload_json);
        // `#10830` (`PERF-P0-2`) — replace inline `SELECT COUNT(*)` per enqueue
        // with an O(1) cached per-peer count, re-checking exact count only on
        // cold peer start or when at/above `MAX_PENDING_DLQ_ROWS_PER_PEER`.
        if !is_delete {
            let current = match self.cached_peer_count(peer_id) {
                Some(c) if c < MAX_PENDING_DLQ_ROWS_PER_PEER => c,
                _ => {
                    let (exact,): (i64,) = sqlx::query_as(
                        "SELECT COUNT(*) FROM federation_push_dlq \
                         WHERE peer_id = $1 AND replayed_at IS NULL",
                    )
                    .bind(peer_id)
                    .fetch_one(pool)
                    .await
                    .map_err(|e| format!("postgres enqueue_push_failure count: {e}"))?;
                    self.note_peer_count(peer_id, exact);
                    exact
                }
            };
            if current >= MAX_PENDING_DLQ_ROWS_PER_PEER {
                let exists: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM federation_push_dlq \
                     WHERE memory_id = $1 AND peer_id = $2 AND replayed_at IS NULL)",
                )
                .bind(memory_id)
                .bind(peer_id)
                .fetch_one(pool)
                .await
                .map_err(|e| format!("postgres enqueue_push_failure exists: {e}"))?;
                if !exists {
                    crate::push_dlq_cap::record_cap_refusal(peer_id);
                    return Err(format!(
                        "{REASON_DLQ_PEER_CAP} ({MAX_PENDING_DLQ_ROWS_PER_PEER})"
                    ));
                }
            }
        }
        let inserted_opt: Option<(bool,)> = sqlx::query_as(
            "INSERT INTO federation_push_dlq \
             (memory_id, peer_id, payload_json, attempt_count, last_error) \
             SELECT $1, $2, $3::jsonb, 1, $4 \
             WHERE NOT EXISTS \
               (SELECT 1 FROM forget_tombstones WHERE memory_id = ANY($5)) \
             ON CONFLICT (memory_id, peer_id) WHERE replayed_at IS NULL \
             DO UPDATE SET \
               attempt_count = CASE \
                 WHEN $6 OR federation_push_dlq.payload_json IS DISTINCT FROM EXCLUDED.payload_json THEN \
                   CASE WHEN federation_push_dlq.attempt_count = 1 THEN 2 ELSE 1 END \
                 ELSE federation_push_dlq.attempt_count + 1 \
               END, \
               last_error    = EXCLUDED.last_error, \
               payload_json  = EXCLUDED.payload_json, \
               failed_at     = EXCLUDED.failed_at \
             RETURNING (xmax = 0)",
        )
        .bind(memory_id)
        .bind(peer_id)
        .bind(payload_json.to_string())
        .bind(last_error)
        .bind(&remaining)
        .bind(is_delete)
        .fetch_optional(pool)
        .await
        .map_err(|e| format!("postgres enqueue_push_failure: {e}"))?;
        match inserted_opt {
            Some((true,)) => {
                self.bump_cached_peer_count(peer_id, 1);
            }
            Some((false,)) => {}
            None => {
                warn_enqueue_erased_skip(memory_id, peer_id);
            }
        }
        Ok(())
    }

    async fn take_pending_dlq_rows(
        &self,
        limit: usize,
    ) -> Result<Vec<FederationPushDlqRow>, String> {
        self.take_pending_dlq_rows_excluding_peers(limit, &[]).await
    }

    async fn take_pending_dlq_rows_excluding_peers(
        &self,
        limit: usize,
        excluded_peers: &[String],
    ) -> Result<Vec<FederationPushDlqRow>, String> {
        let pool = self.store.pool();
        let limit_i64: i64 = limit.try_into().unwrap_or(i64::MAX);
        // `#10830` (`PERF-P0-2`) — fair per-peer round-robin window so one
        // dead peer cannot starve healthy peers.
        let rows: Vec<(
            i64,
            String,
            String,
            serde_json::Value,
            i32,
            String,
            chrono::DateTime<chrono::Utc>,
        )> = sqlx::query_as(
            "WITH ranked AS ( \
               SELECT id, memory_id, peer_id, payload_json, attempt_count, last_error, \
                      failed_at, \
                      ROW_NUMBER() OVER (PARTITION BY peer_id ORDER BY failed_at ASC, id ASC) AS rn \
               FROM federation_push_dlq \
               WHERE replayed_at IS NULL AND attempt_count < $2 \
                 AND NOT (peer_id = ANY($3)) \
             ) \
             SELECT id, memory_id, peer_id, payload_json, attempt_count, last_error, failed_at \
             FROM ranked \
             ORDER BY rn ASC, failed_at ASC, id ASC \
             LIMIT $1",
        )
        .bind(limit_i64)
        .bind(MAX_REPLAY_ATTEMPTS)
        .bind(excluded_peers)
        .fetch_all(pool)
        .await
        .map_err(|e| format!("postgres take_pending_dlq_rows: {e}"))?;
        Ok(rows
            .into_iter()
            .map(
                |(id, memory_id, peer_id, payload_json, attempt_count, last_error, failed_at)| {
                    FederationPushDlqRow {
                        id,
                        memory_id,
                        peer_id,
                        payload_json,
                        attempt_count,
                        last_error,
                        failed_at: failed_at.to_rfc3339(),
                    }
                },
            )
            .collect())
    }

    async fn mark_dlq_row_replayed(
        &self,
        id: i64,
        expected_attempt_count: i32,
    ) -> Result<bool, String> {
        let pool = self.store.pool();
        let peer: Option<(String,)> = sqlx::query_as(
            "UPDATE federation_push_dlq SET replayed_at = now() \
             WHERE id = $1 AND attempt_count = $2 AND replayed_at IS NULL \
             RETURNING peer_id",
        )
        .bind(id)
        .bind(expected_attempt_count)
        .fetch_optional(pool)
        .await
        .map_err(|e| format!("postgres mark_dlq_row_replayed: {e}"))?;
        if let Some((peer_id,)) = peer {
            self.bump_cached_peer_count(&peer_id, -1);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn mark_dlq_rows_replayed_batch(&self, rows: &[(i64, i32)]) -> Result<Vec<i64>, String> {
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let pool = self.store.pool();
        let ids: Vec<i64> = rows.iter().map(|&(id, _)| id).collect();
        let attempts: Vec<i32> = rows.iter().map(|&(_, a)| a).collect();
        let updated: Vec<(i64, String)> = sqlx::query_as(
            "UPDATE federation_push_dlq d SET replayed_at = now() \
             FROM UNNEST($1::bigint[], $2::int[]) AS v(id, expected_attempt) \
             WHERE d.id = v.id AND d.attempt_count = v.expected_attempt \
               AND d.replayed_at IS NULL \
             RETURNING d.id, d.peer_id",
        )
        .bind(&ids)
        .bind(&attempts)
        .fetch_all(pool)
        .await
        .map_err(|e| format!("postgres mark_dlq_rows_replayed_batch: {e}"))?;
        let mut marked = Vec::with_capacity(updated.len());
        let mut dec_by_peer: HashMap<String, i64> = HashMap::new();
        for (id, peer_id) in updated {
            marked.push(id);
            *dec_by_peer.entry(peer_id).or_insert(0) += 1;
        }
        for (peer_id, dec) in dec_by_peer {
            self.bump_cached_peer_count(&peer_id, -dec);
        }
        Ok(marked)
    }

    async fn bump_dlq_attempt(&self, id: i64, last_error: &str) -> Result<(), String> {
        let pool = self.store.pool();
        let updated: Option<(i32,)> = sqlx::query_as(
            "UPDATE federation_push_dlq \
             SET attempt_count = attempt_count + 1, last_error = $1 \
             WHERE id = $2 AND replayed_at IS NULL \
             RETURNING attempt_count",
        )
        .bind(last_error)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| format!("postgres bump_dlq_attempt: {e}"))?;
        if updated.is_some_and(|(c,)| c == MAX_REPLAY_ATTEMPTS) {
            let cause = classify_quarantine_cause(last_error);
            crate::metrics::registry()
                .federation_push_dlq_quarantined
                .inc();
            crate::metrics::registry()
                .federation_push_dlq_quarantined_by_cause
                .with_label_values(&[cause])
                .inc();
        }
        Ok(())
    }

    async fn quarantine_dlq_row(&self, id: i64, last_error: &str) -> anyhow::Result<()> {
        let pool = self.store.pool();
        sqlx::query(
            "UPDATE federation_push_dlq \
             SET attempt_count = GREATEST(attempt_count, $3), last_error = $1 \
             WHERE id = $2 AND replayed_at IS NULL",
        )
        .bind(last_error)
        .bind(id)
        .bind(MAX_REPLAY_ATTEMPTS)
        .execute(pool)
        .await
        .map_err(|e| anyhow::anyhow!("postgres quarantine_dlq_row: {e}"))?;
        Ok(())
    }

    async fn pending_dlq_count(&self) -> Result<i64, String> {
        let pool = self.store.pool();
        let row: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM federation_push_dlq WHERE replayed_at IS NULL")
                .fetch_one(pool)
                .await
                .map_err(|e| format!("postgres pending_dlq_count: {e}"))?;
        Ok(row.0)
    }

    async fn pending_dlq_backlog_by_peer(&self) -> Result<Vec<PeerDlqBacklog>, String> {
        let pool = self.store.pool();
        let rows: Vec<(String, i64, Option<i64>)> = sqlx::query_as(
            "SELECT peer_id, COUNT(*), EXTRACT(EPOCH FROM MIN(failed_at))::BIGINT \
             FROM federation_push_dlq WHERE replayed_at IS NULL GROUP BY peer_id",
        )
        .fetch_all(pool)
        .await
        .map_err(|e| format!("postgres pending_dlq_backlog_by_peer: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|(peer_id, pending, oldest_failed_unix)| PeerDlqBacklog {
                peer_id,
                pending,
                oldest_failed_unix,
            })
            .collect())
    }

    async fn note_dlq_throttled(&self, id: i64, last_error: &str) -> Result<(), String> {
        // #1544 — refresh last_error ONLY; do NOT touch attempt_count.
        let pool = self.store.pool();
        sqlx::query(
            "UPDATE federation_push_dlq SET last_error = $1 \
             WHERE id = $2 AND replayed_at IS NULL",
        )
        .bind(last_error)
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| format!("postgres note_dlq_throttled: {e}"))?;
        Ok(())
    }

    async fn reset_throttled_quarantine(&self) -> Result<u64, String> {
        // #1544 — un-quarantine 429-throttled rows only (see trait doc).
        // #2672 — byte-for-byte the sqlite predicate: anchored typed class
        // tag, plus an UNTAGGED-only legacy arm. The two adapters MUST stay
        // identical here (#2488/#2491 precedent: the same intent failing in
        // inverse directions on the two backends).
        let pool = self.store.pool();
        let res = sqlx::query(
            "UPDATE federation_push_dlq SET attempt_count = 0 \
             WHERE replayed_at IS NULL \
               AND attempt_count >= $1 \
               AND ( last_error LIKE $2 \
                     OR ( last_error NOT LIKE $3 AND last_error LIKE '%429%' ) )",
        )
        .bind(MAX_REPLAY_ATTEMPTS)
        .bind(crate::dlq_class::SQL_LIKE_CLASS_THROTTLE)
        .bind(crate::dlq_class::SQL_LIKE_ANY_CLASS_TAG)
        .execute(pool)
        .await
        .map_err(|e| format!("postgres reset_throttled_quarantine: {e}"))?;
        Ok(res.rows_affected())
    }

    async fn redrive_out_of_scope_quarantine(&self, stamped_prefix: &str) -> Result<u64, String> {
        // #9996 — byte-for-byte the sqlite predicate; the prefix is
        // LIKE-escaped with `\` (review #10026 L3).
        let pool = self.store.pool();
        let res = sqlx::query(
            "UPDATE federation_push_dlq SET attempt_count = 0 \
             WHERE replayed_at IS NULL AND last_error LIKE $1 ESCAPE '\\'",
        )
        .bind(stamped_prefix)
        .execute(pool)
        .await
        .map_err(|e| format!("postgres redrive_out_of_scope_quarantine: {e}"))?;
        Ok(res.rows_affected())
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
        // Backend PARITY implementation. Today nothing writes an erasure
        // sentinel into the POSTGRES `federation_push_dlq`: the MCP stdio
        // surface is structurally sqlite-only (CLAUDE.md #1675/n24) and the
        // CLI erasure verbs open a local rusqlite connection, so the write
        // side is sqlite-by-construction. The DRAIN side must still be
        // backend-blind — a postgres-backed `serve` drains the postgres
        // table, and the moment any postgres-side writer queues a sentinel
        // (a future pg CLI, or a peer relaying one) it MUST expand
        // identically rather than quarantining as an unknown peer.
        let pool = self.store.pool();
        let mut tx = pool
            .begin()
            .await
            .map_err(|e| format!("postgres expand_erasure_sentinel begin: {e}"))?;
        // Optimistic-concurrency guard + the sentinel's own `failed_at` in
        // ONE read: absent row => contended.
        let sentinel: Option<(chrono::DateTime<chrono::Utc>,)> = sqlx::query_as(
            "SELECT failed_at FROM federation_push_dlq \
             WHERE id = $1 AND attempt_count = $2 AND replayed_at IS NULL",
        )
        .bind(row_id)
        .bind(expected_attempt_count)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("postgres expand_erasure_sentinel guard: {e}"))?;
        let Some((failed_at,)) = sentinel else {
            return Ok(SentinelExpansion::Contended);
        };
        // #2446/#2716 restore-after-delete guard — see the trait doc.
        // SUPERSEDE only when the id is LIVE **and** its `updated_at`
        // POST-DATES the erasure (an authorized restore). An LWW
        // resurrection carries an older `updated_at`, so the legitimate
        // erasure PROCEEDS — closing the F10 silent-cancel. Both columns
        // are `TIMESTAMPTZ`, so the comparison is a typed instant compare
        // (no parse, no fail-safe branch needed here).
        let live: Option<(chrono::DateTime<chrono::Utc>,)> =
            sqlx::query_as("SELECT updated_at FROM memories WHERE id = $1")
                .bind(memory_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| format!("postgres expand_erasure_sentinel liveness probe: {e}"))?;
        let superseded = live.is_some_and(|(u,)| u >= failed_at);
        let expansion = if superseded {
            SentinelExpansion::SupersededByLiveRow
        } else {
            let mut written = 0u64;
            for peer_id in peer_ids {
                sqlx::query(
                    "INSERT INTO federation_push_dlq \
                         (memory_id, peer_id, payload_json, attempt_count, last_error) \
                     VALUES ($1, $2, $3::jsonb, 0, $4) \
                     ON CONFLICT (memory_id, peer_id) WHERE replayed_at IS NULL \
                     DO UPDATE SET \
                       attempt_count = CASE WHEN federation_push_dlq.attempt_count = 0 THEN 1 ELSE 0 END, \
                       last_error    = EXCLUDED.last_error, \
                       payload_json  = EXCLUDED.payload_json",
                )
                .bind(memory_id)
                .bind(peer_id)
                .bind(per_peer_payload.to_string())
                .bind(per_peer_last_error)
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("postgres expand_erasure_sentinel insert: {e}"))?;
                written += 1;
            }
            SentinelExpansion::Expanded(written)
        };
        sqlx::query(
            "UPDATE federation_push_dlq SET replayed_at = now() \
             WHERE id = $1 AND attempt_count = $2 AND replayed_at IS NULL",
        )
        .bind(row_id)
        .bind(expected_attempt_count)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("postgres expand_erasure_sentinel clear: {e}"))?;
        tx.commit()
            .await
            .map_err(|e| format!("postgres expand_erasure_sentinel commit: {e}"))?;
        self.invalidate_peer_counts();
        Ok(expansion)
    }

    async fn erasure_delete_superseded_by_restore(
        &self,
        memory_id: &str,
        erasure_failed_at: &str,
    ) -> Result<bool, String> {
        let pool = self.store.pool();
        let live: Option<(chrono::DateTime<chrono::Utc>,)> =
            sqlx::query_as("SELECT updated_at FROM memories WHERE id = $1")
                .bind(memory_id)
                .fetch_optional(pool)
                .await
                .map_err(|e| format!("postgres erasure_delete_superseded_by_restore: {e}"))?;
        // Normalise the typed `TIMESTAMPTZ` to RFC3339 and run the shared
        // fail-safe comparator so both backends agree byte-for-byte.
        Ok(live.is_some_and(|(u,)| restore_supersedes(&u.to_rfc3339(), erasure_failed_at)))
    }

    async fn erased_memory_ids(&self, memory_ids: &[String]) -> Result<Vec<String>, String> {
        if memory_ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows: Vec<(String,)> =
            sqlx::query_as("SELECT memory_id FROM forget_tombstones WHERE memory_id = ANY($1)")
                .bind(memory_ids)
                .fetch_all(self.store.pool())
                .await
                .map_err(|e| format!("postgres erased_memory_ids: {e}"))?;
        Ok(rows.into_iter().map(|(id,)| id).collect())
    }

    async fn prune_replayed_dlq_rows(
        &self,
        older_than: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, String> {
        let pool = self.store.pool();
        let batch = i64::try_from(REPLAYED_DLQ_PRUNE_BATCH_LIMIT).unwrap_or(i64::MAX);
        let res = sqlx::query(
            "DELETE FROM federation_push_dlq \
             WHERE id IN ( \
               SELECT id FROM federation_push_dlq \
               WHERE replayed_at IS NOT NULL \
                 AND replayed_at < $1 \
               ORDER BY id ASC \
               LIMIT $2 \
             )",
        )
        .bind(older_than)
        .bind(batch)
        .execute(pool)
        .await
        .map_err(|e| format!("postgres prune_replayed_dlq_rows: {e}"))?;
        Ok(res.rows_affected())
    }
}
