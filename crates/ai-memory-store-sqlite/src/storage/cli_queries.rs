// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Typed SQLite query helpers consumed by L6 CLI operational/diagnostic
//! subcommands (`doctor`, `backup`, `boot`, `epoch-apply`, `keys`,
//! `schema-init`, `sync`, `export-reflections`, `audit`) so `src/cli/` does
//! not embed scattered raw SQLite SQL statements (`#10830` `ARCH-10`).

use anyhow::{Context, Result};
use rusqlite::{Connection, params};
use std::path::Path;

use crate::models::{AGENTS_NAMESPACE, TITLE_SLOT_INDEX_PREDICATE};
use crate::signed_events::{CHAIN_HEAD_SQL, event_types};
use crate::storage::{
    connection::{PRAGMA_SYNCHRONOUS, SQL_FN_RFC3339_EPOCH_MICROS, WriteTxn},
    index_coverage::SQL_TOTAL_MEMORIES,
    migrations::SELECT_SCHEMA_VERSION_SQL,
};
use ai_memory_core::SQL_COUNT_EMBEDDED_MEMORIES;

/// Outbound `reflects_on` edge returned by [`collect_outbound_reflects_on_edges`].
#[derive(Debug, Clone)]
pub struct OutboundReflectsOnEdge {
    pub target_id: String,
    pub attest_level: String,
    pub created_at: String,
}

/// Snapshot `conn` into `dest_path` using a parameterized `VACUUM INTO ?1`.
pub fn vacuum_into_path(conn: &Connection, dest_path: &Path) -> rusqlite::Result<usize> {
    conn.execute("VACUUM INTO ?1", params![dest_path.to_string_lossy()])
}

/// Count rows in `memories` that have a non-NULL embedding.
pub fn count_embedded_memories(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row(SQL_COUNT_EMBEDDED_MEMORIES, [], |r| r.get(0))
}

/// Count total rows in `memories`.
pub fn count_total_memories(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row(SQL_TOTAL_MEMORIES, [], |r| r.get(0))
}

/// Count live (non-expired) memories as of `now_rfc3339`.
pub fn count_live_memories(conn: &Connection, now_rfc3339: &str) -> rusqlite::Result<i64> {
    conn.query_row(
        "SELECT COUNT(*) FROM memories WHERE expires_at IS NULL OR expires_at > ?1",
        params![now_rfc3339],
        |r| r.get(0),
    )
}

/// Count expired memories whose `expires_at < now_rfc3339` awaiting GC.
pub fn count_expired_memories(conn: &Connection, now_rfc3339: &str) -> rusqlite::Result<i64> {
    conn.query_row(
        "SELECT COUNT(*) FROM memories WHERE expires_at IS NOT NULL AND expires_at < ?1",
        params![now_rfc3339],
        |r| r.get(0),
    )
}

/// Return `(namespace, bytes)` for the single namespace with the largest
/// live `title + content + metadata` byte footprint, if any rows exist.
pub fn largest_namespace_bytes(conn: &Connection) -> rusqlite::Result<Option<(String, i64)>> {
    match conn.query_row(
        "SELECT namespace, \
         SUM(length(title) + length(content) + length(metadata)) AS bytes \
         FROM memories GROUP BY namespace ORDER BY bytes DESC LIMIT 1",
        [],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
    ) {
        Ok(pair) => Ok(Some(pair)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Count configured webhook subscriptions using plaintext `http://` URLs.
pub fn count_plaintext_http_subscriptions(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row(
        "SELECT COUNT(*) FROM subscriptions WHERE lower(substr(url, 1, 7)) = 'http://'",
        [],
        |r| r.get(0),
    )
}

/// Read the current `schema_version` integer.
pub fn read_schema_version(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row(SELECT_SCHEMA_VERSION_SQL, [], |r| r.get(0))
}

/// Atomically replace the `schema_version` table stamp with `target` inside a
/// write transaction.
pub fn restamp_schema_version(conn: &Connection, target: i64) -> Result<()> {
    let tx = WriteTxn::begin(conn).context("begin schema-version restamp transaction")?;
    conn.execute("DELETE FROM schema_version", [])
        .context("clear schema_version")?;
    conn.execute(
        "INSERT INTO schema_version (version) VALUES (?1)",
        params![target],
    )
    .context("write the repaired schema_version")?;
    tx.commit().context("commit schema-version restamp")?;
    Ok(())
}

/// Enumerate non-system `sqlite_master` object names of `kind` (`"table"`, `"view"`, etc.).
pub fn list_sqlite_objects(conn: &Connection, kind: &str) -> Result<Vec<String>> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master \
             WHERE type = ?1 AND name NOT LIKE 'sqlite_%' \
             ORDER BY name",
        )
        .context("prepare sqlite_master scan")?;
    let rows = stmt
        .query_map([kind], |row| row.get::<_, String>(0))
        .context("query sqlite_master")?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.context("read sqlite_master row")?);
    }
    Ok(out)
}

/// Enumerate non-system `sqlite_master` index names.
pub fn list_sqlite_indices(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master \
             WHERE type = 'index' \
               AND name NOT LIKE 'sqlite_%' \
             ORDER BY name",
        )
        .context("prepare sqlite_master index scan")?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .context("query sqlite_master indices")?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.context("read sqlite_master index row")?);
    }
    Ok(out)
}

/// Count applied `epoch.manifest_applied` rows in `signed_events`.
pub fn count_applied_epochs(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row(
        "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
        [event_types::EPOCH_APPLIED],
        |row| row.get(0),
    )
}

/// Read the `signed_events` chain head sequence number.
pub fn read_chain_head(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row(CHAIN_HEAD_SQL, [], |row| row.get(0))
}

/// Read all outbound `reflects_on` edges from `memory_id` in chronological order.
pub fn collect_outbound_reflects_on_edges(
    conn: &Connection,
    memory_id: &str,
) -> rusqlite::Result<Vec<OutboundReflectsOnEdge>> {
    let mut stmt = conn.prepare(
        "SELECT target_id, COALESCE(attest_level, 'unsigned'), created_at \
         FROM memory_links \
         WHERE source_id = ?1 AND relation = 'reflects_on' \
         ORDER BY created_at ASC",
    )?;
    let rows = stmt.query_map(params![memory_id], |row| {
        Ok(OutboundReflectsOnEdge {
            target_id: row.get(0)?,
            attest_level: row.get(1)?,
            created_at: row.get(2)?,
        })
    })?;
    rows.collect()
}

/// Set `PRAGMA synchronous = FULL` and execute `PRAGMA wal_checkpoint(TRUNCATE)`,
/// returning `(busy, log_frames, checkpointed_frames)`.
pub fn wal_checkpoint_truncate_full(conn: &Connection) -> rusqlite::Result<(i64, i64, i64)> {
    conn.pragma_update(None, PRAGMA_SYNCHRONOUS, "FULL")?;
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    })
}

/// Read raw JSON metadata strings for every agent registration row in `_agents`.
pub fn list_registered_agent_metadata(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn.prepare("SELECT metadata FROM memories WHERE namespace = ?1")?;
    let rows = stmt.query_map([AGENTS_NAMESPACE], |row| row.get::<_, String>(0))?;
    rows.collect()
}

/// Check whether `dest` already holds a newer-or-tiebreaking row for the same
/// memory id or live `(title, namespace)` slot as an incoming sync record.
pub fn sync_destination_is_newer(
    dest: &Connection,
    id: &str,
    title: &str,
    namespace: &str,
    incoming_micros: i64,
) -> rusqlite::Result<bool> {
    dest.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM memories \
             WHERE (id = ?1 OR (title = ?2 AND namespace = ?3 AND {TITLE_SLOT_INDEX_PREDICATE})) \
             AND ({SQL_FN_RFC3339_EPOCH_MICROS}(updated_at) > ?4 OR ({SQL_FN_RFC3339_EPOCH_MICROS}(updated_at) = ?4 AND id >= ?1)))"
        ),
        params![id, title, namespace, incoming_micros],
        |r| r.get(0),
    )
}
