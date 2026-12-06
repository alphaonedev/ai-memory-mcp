// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 G-06 (#3930) — SQLite `fold_recall_accesses` inner implementation
//! (per-DISTINCT-reader trust weighting + single-agent TTL floor-extension cap).
//! Extracted from `src/storage/mod.rs` to stay well under `qual_10_module_size_ceiling`.

use anyhow::Result;
use chrono::Utc;
use rusqlite::{Connection, params};

use super::{FOLD_CHUNK_MEMORIES, connection};

/// Run the chunked `recall_observations -> memories` fold on SQLite.
///
/// Wave-2 B10 — mid->long promote is a record-plane mutation; the
/// kill switch freezes it via `record_stop::gate_storage_conn(conn)`.
/// Callers treat fold errors as WARN so recall/reads stay live under stop.
///
/// # Errors
///
/// Returns the underlying `rusqlite` or record-stop error on failure; any
/// in-flight chunk rolls back (no partial fold survives).
pub fn fold_recall_accesses(
    conn: &Connection,
    short_extend: i64,
    mid_extend: i64,
) -> Result<usize> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    if !crate::observations::table_exists(conn) {
        return Ok(0);
    }
    let has_unfolded = |conn: &Connection| -> Result<bool> {
        use rusqlite::OptionalExtension;
        Ok(conn
            .query_row(
                "SELECT 1 FROM recall_observations WHERE folded = 0 LIMIT 1",
                [],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .is_some())
    };
    if !has_unfolded(conn)? {
        return Ok(0);
    }

    let decay = crate::confidence::decay::decay_enabled();
    let mut total = 0_usize;
    loop {
        let write_txn = connection::WriteTxn::begin(conn)?;
        let chunk = (|| -> Result<usize> {
            // ≤ FOLD_CHUNK_MEMORIES distinct memories per transaction.
            // #10646 G-06 (#3930) — per-DISTINCT-reader trust weighting:
            //   - `new_distinct_readers`: distinct attributed (non-anonymous)
            //     `agent_id`s in unfolded rows that have NEVER been folded for
            //     this `memory_id` before (so 1 agent recalling 50x contributes
            //     at most +1, and anonymous/NULL reads contribute 0).
            //   - `total_distinct_readers`: total distinct attributed readers
            //     seen across all ledger rows (folded + unfolded) for this
            //     `memory_id`, gating multi-reader TTL extension beyond the
            //     single-reader window.
            //   - `batch_attributed_readers`: distinct attributed readers in
            //     this unfolded batch (0 ⇒ anonymous-only batch ⇒ no TTL bump).
            #[allow(clippy::type_complexity)]
            let agg: Vec<(String, i64, i64, i64, String, Option<String>)> = conn
                .prepare_cached(
                    "SELECT u.memory_id,
                            COUNT(DISTINCT CASE
                                WHEN u.agent_id IS NOT NULL
                                     AND TRIM(u.agent_id) <> ''
                                     AND LOWER(TRIM(u.agent_id)) <> 'anonymous'
                                     AND LOWER(TRIM(u.agent_id)) NOT LIKE 'anonymous:%'
                                     AND NOT EXISTS (
                                         SELECT 1 FROM recall_observations prev
                                          WHERE prev.memory_id = u.memory_id
                                            AND prev.folded = 1
                                            AND prev.agent_id = u.agent_id
                                     )
                                THEN u.agent_id
                            END) AS new_distinct_readers,
                            (SELECT COUNT(DISTINCT all_ro.agent_id)
                               FROM recall_observations all_ro
                              WHERE all_ro.memory_id = u.memory_id
                                AND all_ro.agent_id IS NOT NULL
                                AND TRIM(all_ro.agent_id) <> ''
                                AND LOWER(TRIM(all_ro.agent_id)) <> 'anonymous'
                                AND LOWER(TRIM(all_ro.agent_id)) NOT LIKE 'anonymous:%')
                                AS total_distinct_readers,
                            COUNT(DISTINCT CASE
                                WHEN u.agent_id IS NOT NULL
                                     AND TRIM(u.agent_id) <> ''
                                     AND LOWER(TRIM(u.agent_id)) <> 'anonymous'
                                     AND LOWER(TRIM(u.agent_id)) NOT LIKE 'anonymous:%'
                                THEN u.agent_id
                            END) AS batch_attributed_readers,
                            MAX(u.observed_at) AS t_max,
                            m.created_at
                       FROM recall_observations u
                       LEFT JOIN memories m ON m.id = u.memory_id
                      WHERE u.folded = 0
                      GROUP BY u.memory_id
                      ORDER BY u.memory_id
                      LIMIT ?1",
                )?
                .query_map(params![FOLD_CHUNK_MEMORIES], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            if agg.is_empty() {
                return Ok(0);
            }
            let mut bump_stmt = conn.prepare_cached(
                "UPDATE memories SET
                    access_count = MIN(access_count + ?1, 1000000),
                    last_accessed_at = CASE
                        WHEN last_accessed_at IS NULL OR last_accessed_at < ?2 THEN ?2
                        ELSE last_accessed_at
                    END,
                    expires_at = CASE
                        WHEN tier = 'long' THEN expires_at
                        WHEN tier = 'short' AND expires_at IS NOT NULL AND ?3 IS NOT NULL
                            THEN MAX(expires_at, ?3)
                        WHEN tier = 'mid' AND expires_at IS NOT NULL AND ?4 IS NOT NULL
                            THEN MAX(expires_at, ?4)
                        ELSE expires_at
                    END
                 WHERE id = ?5",
            )?;
            let mut mark_stmt = conn.prepare_cached(
                "UPDATE recall_observations SET folded = 1
                 WHERE folded = 0 AND memory_id = ?1",
            )?;
            for (id, new_distinct, total_distinct, batch_attributed, t_max_raw, created_at_raw) in
                &agg
            {
                let t_max = chrono::DateTime::parse_from_rfc3339(t_max_raw)
                    .map(|dt| dt.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now());
                let t_max_str = t_max.to_rfc3339();
                let created_dt = created_at_raw
                    .as_deref()
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .map_or(t_max, |dt| dt.with_timezone(&Utc));

                let (short_exp, mid_exp): (Option<String>, Option<String>) =
                    if *batch_attributed > 0 {
                        let short_cap_secs = if *total_distinct >= 2 {
                            crate::models::SHORT_TTL_MAX_LIFETIME_SECS.max(short_extend)
                        } else {
                            short_extend
                        };
                        let mid_cap_secs = if *total_distinct >= 2 {
                            crate::models::MID_TTL_MAX_LIFETIME_SECS.max(mid_extend)
                        } else {
                            mid_extend
                        };
                        let short_target = (t_max + chrono::Duration::seconds(short_extend))
                            .min(created_dt + chrono::Duration::seconds(short_cap_secs));
                        let mid_target = (t_max + chrono::Duration::seconds(mid_extend))
                            .min(created_dt + chrono::Duration::seconds(mid_cap_secs));
                        (
                            Some(crate::validate::render_canonical_utc(short_target)),
                            Some(crate::validate::render_canonical_utc(mid_target)),
                        )
                    } else {
                        (None, None)
                    };
                bump_stmt.execute(params![new_distinct, t_max_str, short_exp, mid_exp, id])?;
                if decay && let Err(e) = crate::confidence::decay::apply_decay_touch(conn, id) {
                    tracing::warn!("fold: confidence decay touch failed for {id}: {e}");
                }
                mark_stmt.execute(params![id])?;
            }
            Ok(agg.len())
        })()?;
        write_txn.commit()?;
        total += chunk;
        if chunk < FOLD_CHUNK_MEMORIES {
            break;
        }
    }
    Ok(total)
}
