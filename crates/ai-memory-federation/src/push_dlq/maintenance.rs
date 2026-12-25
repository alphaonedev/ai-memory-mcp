// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Maintenance and `#2716`/`#8744` erasure-guard helpers shared by the SQLite
//! and PostgreSQL push-DLQ sinks.

use super::classify::{MAX_REPLAY_ATTEMPTS, REPLAYED_DLQ_PRUNE_BATCH_LIMIT};
use super::erased::restore_supersedes_with_epoch;
use super::sink::PeerDlqBacklog;

pub(super) fn sqlite_quarantine_dlq_row(
    conn: &rusqlite::Connection,
    id: i64,
    last_error: &str,
) -> anyhow::Result<()> {
    conn.execute(
        "UPDATE federation_push_dlq \
             SET attempt_count = MAX(attempt_count, ?3), last_error = ?1 \
             WHERE id = ?2 AND replayed_at IS NULL",
        rusqlite::params![last_error, id, MAX_REPLAY_ATTEMPTS],
    )
    .map_err(|e| anyhow::anyhow!("sqlite quarantine_dlq_row: {e}"))?;
    Ok(())
}

pub(super) fn sqlite_pending_dlq_count(conn: &rusqlite::Connection) -> Result<i64, String> {
    conn.query_row(
        "SELECT COUNT(*) FROM federation_push_dlq WHERE replayed_at IS NULL",
        [],
        |r| r.get::<_, i64>(0),
    )
    .map_err(|e| format!("sqlite pending_dlq_count: {e}"))
}

pub(super) fn sqlite_pending_dlq_backlog_by_peer(
    conn: &rusqlite::Connection,
) -> Result<Vec<PeerDlqBacklog>, String> {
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

pub(super) fn sqlite_note_dlq_throttled(
    conn: &rusqlite::Connection,
    id: i64,
    last_error: &str,
) -> Result<(), String> {
    conn.execute(
        "UPDATE federation_push_dlq SET last_error = ?1 \
         WHERE id = ?2 AND replayed_at IS NULL",
        rusqlite::params![last_error, id],
    )
    .map_err(|e| format!("sqlite note_dlq_throttled: {e}"))?;
    Ok(())
}

/// SQLite `#2716` + `#10830` (`DIST-P1-3`) guard: returns `true` only when a
/// live row's local restore epoch (or non-tombstoned, non-skewed `updated_at`)
/// genuinely supersedes the queued erasure's `failed_at`.
pub(super) fn sqlite_erasure_delete_superseded_by_restore(
    conn: &rusqlite::Connection,
    memory_id: &str,
    erasure_failed_at: &str,
) -> Result<bool, String> {
    use rusqlite::OptionalExtension as _;
    let live: Option<(String, Option<String>)> = conn
        .query_row(
            &format!(
                "SELECT updated_at, json_extract(metadata, '$.{}') FROM memories WHERE id = ?1",
                crate::models::field_names::LOCAL_RESTORED_AT
            ),
            rusqlite::params![memory_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| format!("sqlite erasure_delete_superseded_by_restore: {e}"))?;
    let Some((live_updated_at, local_restored_at)) = live else {
        return Ok(false);
    };
    let tombstoned_at: Option<String> = conn
        .query_row(
            "SELECT forgotten_at FROM forget_tombstones WHERE memory_id = ?1",
            rusqlite::params![memory_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| format!("sqlite erasure_delete_superseded_by_restore tombstone: {e}"))?;
    Ok(restore_supersedes_with_epoch(
        &live_updated_at,
        erasure_failed_at,
        local_restored_at.as_deref(),
        tombstoned_at.as_deref(),
        chrono::Utc::now(),
    ))
}

/// `#8744` — the tombstoned subset of `memory_ids` on one sqlite connection
/// (one indexed probe per id; `memory_id` is the tombstone primary key).
pub(super) fn sqlite_erased_ids(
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

/// Bounded prune of replayed SQLite push-DLQ rows older than `older_than`.
pub(super) fn sqlite_prune_replayed_dlq_rows(
    conn: &rusqlite::Connection,
    older_than: chrono::DateTime<chrono::Utc>,
) -> Result<u64, String> {
    let cutoff = older_than.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
    let batch = i64::try_from(REPLAYED_DLQ_PRUNE_BATCH_LIMIT).unwrap_or(i64::MAX);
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

/// PostgreSQL `#2716` + `#10830` (`DIST-P1-3`) guard: returns `true` only when
/// a live row's local restore epoch (or non-tombstoned, non-skewed `updated_at`)
/// genuinely supersedes the queued erasure's `failed_at`.
#[cfg(feature = "sal-postgres")]
pub(super) async fn pg_erasure_delete_superseded_by_restore(
    pool: &sqlx::PgPool,
    memory_id: &str,
    erasure_failed_at: &str,
) -> Result<bool, String> {
    let live: Option<(chrono::DateTime<chrono::Utc>, Option<String>)> = sqlx::query_as(&format!(
        "SELECT updated_at, metadata->>'{}' FROM memories WHERE id = $1",
        crate::models::field_names::LOCAL_RESTORED_AT
    ))
    .bind(memory_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("postgres erasure_delete_superseded_by_restore: {e}"))?;
    let Some((updated_at, local_restored_at)) = live else {
        return Ok(false);
    };
    let tombstoned_at: Option<(String,)> =
        sqlx::query_as("SELECT forgotten_at FROM forget_tombstones WHERE memory_id = $1")
            .bind(memory_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| format!("postgres erasure_delete_superseded_by_restore tombstone: {e}"))?;
    Ok(restore_supersedes_with_epoch(
        &updated_at.to_rfc3339(),
        erasure_failed_at,
        local_restored_at.as_deref(),
        tombstoned_at.as_ref().map(|(t,)| t.as_str()),
        chrono::Utc::now(),
    ))
}

/// `#8744` — the tombstoned subset of `memory_ids` on PostgreSQL.
#[cfg(feature = "sal-postgres")]
pub(super) async fn pg_erased_memory_ids(
    pool: &sqlx::PgPool,
    memory_ids: &[String],
) -> Result<Vec<String>, String> {
    if memory_ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT memory_id FROM forget_tombstones WHERE memory_id = ANY($1)")
            .bind(memory_ids)
            .fetch_all(pool)
            .await
            .map_err(|e| format!("postgres erased_memory_ids: {e}"))?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

/// Bounded prune of replayed PostgreSQL push-DLQ rows older than `older_than`.
#[cfg(feature = "sal-postgres")]
pub(super) async fn pg_prune_replayed_dlq_rows(
    pool: &sqlx::PgPool,
    older_than: chrono::DateTime<chrono::Utc>,
) -> Result<u64, String> {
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
