// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10816` doctor query helpers surfacing live, undemoted targets of
//! `supersedes` edges (`lifecycle_state IN ('open','active','blocked') AND
//! (priority > 1 OR confidence > 0.2)`).

use anyhow::Result;
use chrono::Utc;
use rusqlite::{Connection, params};

/// Sample row for a live, undemoted target of a `supersedes` edge.
#[derive(Debug, Clone, PartialEq)]
pub struct SupersessionDriftRow {
    pub winner_id: String,
    pub target_id: String,
    pub priority: i32,
    pub confidence: f64,
    pub lifecycle_state: String,
}

fn drift_now_iso() -> String {
    crate::models::write_clock::WriteClock::now().map_or_else(
        |_| Utc::now().to_rfc3339(),
        crate::models::write_clock::WriteClock::canonical,
    )
}

/// Count `supersedes` edges whose target memory remains live (`open`, `active`,
/// or `blocked`, and not past `expires_at`) and undemoted (`priority > 1 OR
/// confidence > 0.2`).
///
/// # Errors
///
/// Returns `Err` on SQLite query failure.
pub fn count_supersession_drift(conn: &Connection) -> Result<usize> {
    let now = drift_now_iso();
    let count: i64 = conn.query_row(
        "SELECT COUNT(*)
         FROM memory_links ml
         INNER JOIN memories m ON m.id = ml.target_id
         WHERE ml.relation = 'supersedes'
           AND m.lifecycle_state IN ('open', 'active', 'blocked')
           AND (m.expires_at IS NULL OR m.expires_at > ?1)
           AND (m.priority > 1 OR m.confidence > 0.2)",
        params![now],
        |r| r.get(0),
    )?;
    Ok(usize::try_from(count.max(0)).unwrap_or(0))
}

/// Return up to `limit` sample rows of live, undemoted `supersedes` targets,
/// ordered deterministically by `(ml.source_id, ml.target_id)`.
///
/// # Errors
///
/// Returns `Err` on SQLite query failure.
pub fn list_supersession_drift_sample(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<SupersessionDriftRow>> {
    let now = drift_now_iso();
    let cap = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare(
        "SELECT ml.source_id, ml.target_id, m.priority, m.confidence, m.lifecycle_state
         FROM memory_links ml
         INNER JOIN memories m ON m.id = ml.target_id
         WHERE ml.relation = 'supersedes'
           AND m.lifecycle_state IN ('open', 'active', 'blocked')
           AND (m.expires_at IS NULL OR m.expires_at > ?1)
           AND (m.priority > 1 OR m.confidence > 0.2)
         ORDER BY ml.source_id, ml.target_id
         LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![now, cap], |r| {
        Ok(SupersessionDriftRow {
            winner_id: r.get(0)?,
            target_id: r.get(1)?,
            priority: r.get(2)?,
            confidence: r.get(3)?,
            lifecycle_state: r.get(4)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}
