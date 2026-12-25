// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10830 (`S3-NHI-P1-4` + `NHI-P1-5`) — idempotent post-ladder SQLite schema
//! upgrades applied on `db::open`:
//! 1. `signed_events.key_id TEXT` for multi-year daemon / recorder / operator
//!    key rotation continuity (`NHI-P1-5`).
//! 2. `offloaded_blobs` composite PK `(agent_id, namespace, ref_id)` so one
//!    agent cannot hijack another agent's `ref_id` via `ON CONFLICT` (`S3-NHI-P1-4`).

use anyhow::{Context, Result};
use rusqlite::Connection;

use crate::storage::connection::WriteTxn;

fn offload_needs_composite_pk(conn: &Connection) -> Result<bool> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(offloaded_blobs)")
        .context("prepare pragma table_info(offloaded_blobs)")?;
    let mut rows = stmt
        .query([])
        .context("query pragma table_info(offloaded_blobs)")?;
    let mut pk_cols: Vec<String> = Vec::new();
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        let pk_rank: i64 = row.get(5)?;
        if pk_rank > 0 {
            pk_cols.push(name);
        }
    }
    Ok(pk_cols.len() != 3)
}

/// Apply Patch 5 Wave 2E idempotent post-ladder SQLite schema upgrades.
///
/// Cheap `PRAGMA table_info` probes take no write lock once already applied.
pub(crate) fn ensure_w2e_schema_upgrades(conn: &Connection) -> Result<()> {
    let signed_events_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'signed_events')",
            [],
            |r| r.get::<_, i64>(0).map(|n| n != 0),
        )
        .context("probe signed_events table existence")?;
    let need_key_id = signed_events_exists && !crate::signed_events::signed_events_has_key_id(conn);

    let offload_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'offloaded_blobs')",
            [],
            |r| r.get::<_, i64>(0).map(|n| n != 0),
        )
        .context("probe offloaded_blobs table existence")?;
    let need_offload_pk = if offload_exists {
        offload_needs_composite_pk(conn)?
    } else {
        false
    };

    if !need_key_id && !need_offload_pk {
        return Ok(());
    }

    let write_txn = WriteTxn::begin(conn)?;
    let result = (|| -> Result<()> {
        if need_key_id && !crate::signed_events::signed_events_has_key_id(conn) {
            conn.execute("ALTER TABLE signed_events ADD COLUMN key_id TEXT", [])
                .context("add signed_events.key_id column")?;
        }
        if need_offload_pk && offload_needs_composite_pk(conn)? {
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS offloaded_blobs_v110_shadow (
                     ref_id           TEXT NOT NULL,
                     namespace        TEXT NOT NULL,
                     content_zstd     BLOB NOT NULL,
                     content_sha256   TEXT NOT NULL,
                     stored_at        INTEGER NOT NULL,
                     ttl_seconds      INTEGER,
                     agent_id         TEXT NOT NULL,
                     signature_b64    TEXT NOT NULL,
                     PRIMARY KEY (agent_id, namespace, ref_id)
                 );
                 INSERT OR IGNORE INTO offloaded_blobs_v110_shadow
                     (ref_id, namespace, content_zstd, content_sha256,
                      stored_at, ttl_seconds, agent_id, signature_b64)
                 SELECT ref_id, namespace, content_zstd, content_sha256,
                        stored_at, ttl_seconds, agent_id, signature_b64
                 FROM offloaded_blobs;
                 DROP TABLE offloaded_blobs;
                 ALTER TABLE offloaded_blobs_v110_shadow RENAME TO offloaded_blobs;
                 CREATE INDEX IF NOT EXISTS idx_offloaded_blobs_namespace
                     ON offloaded_blobs(namespace);
                 CREATE INDEX IF NOT EXISTS idx_offloaded_blobs_ttl
                     ON offloaded_blobs(stored_at, ttl_seconds)
                     WHERE ttl_seconds IS NOT NULL;
                 CREATE INDEX IF NOT EXISTS idx_offloaded_blobs_ref_id
                     ON offloaded_blobs(ref_id);",
            )
            .context("upgrade offloaded_blobs to composite PK (agent_id, namespace, ref_id)")?;
        }
        Ok(())
    })();
    match result {
        Ok(()) => {
            write_txn.commit()?;
            Ok(())
        }
        Err(e) => {
            write_txn.rollback();
            Err(e)
        }
    }
}
