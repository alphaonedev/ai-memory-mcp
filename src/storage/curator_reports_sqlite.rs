// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SQLite curator self-report rollup and backlog collapse helpers lifted
//! from `src/curator/reports.rs` so `store::sqlite` (L3) stays within L3.

use anyhow::Result;
use chrono::{DateTime, Utc};
use rusqlite::{Connection, params};
use serde_json::Value;

use crate::models::Tier;
use crate::models::layer_consts::CURATOR_REPORTS_NAMESPACE;
use crate::store::sal_curator_reports::{
    CURATOR_REPORT_TTL_HOURS, PRUNE_CHUNK_ROWS, PRUNE_MAX_CHUNKS, PRUNE_MAX_DAYS, PruneReport,
    ROLLUP_MAX_ROWS_PER_DAY, daily_rollup_memory,
};

/// Read the live per-sweep report bodies for one UTC day, bounded by
/// [`ROLLUP_MAX_ROWS_PER_DAY`].
///
/// # Errors
///
/// Propagates the underlying SQLite error.
pub fn report_bodies_for_day(conn: &Connection, date: &str) -> Result<Vec<Value>> {
    let mut stmt = conn.prepare_cached(
        "SELECT content FROM memories \
         WHERE namespace = ?1 AND substr(created_at, 1, 10) = ?2 \
         ORDER BY created_at ASC LIMIT ?3",
    )?;
    let rows = stmt.query_map(
        params![
            CURATOR_REPORTS_NAMESPACE,
            date,
            i64::try_from(ROLLUP_MAX_ROWS_PER_DAY).unwrap_or(i64::MAX)
        ],
        |row| row.get::<_, String>(0),
    )?;
    let mut out = Vec::new();
    for row in rows {
        // A body that will not parse is skipped, not fatal: one malformed
        // report must never stop the day from being summarised.
        if let Ok(value) = serde_json::from_str::<Value>(&row?) {
            out.push(value);
        }
    }
    Ok(out)
}

/// Fold one UTC day into its daily summary row. Returns the number of
/// per-sweep rows folded (0 = nothing to summarise, nothing written).
///
/// # Errors
///
/// Propagates SQLite read/write errors.
pub fn roll_up_day(conn: &Connection, date: &str, now: DateTime<Utc>) -> Result<usize> {
    let bodies = report_bodies_for_day(conn, date)?;
    if bodies.is_empty() {
        return Ok(0);
    }
    let mem = daily_rollup_memory(date, &bodies, now);
    // The upsert key is `(title, namespace)`, so the returned id is the
    // EXISTING summary row's when this day has already been folded — which is
    // exactly what makes a re-fold replace rather than append.
    let _rolled_up_id = crate::db::insert(conn, &mem)?;
    Ok(bodies.len())
}

/// Fold TODAY's cycles into today's summary. Called once per curator cycle.
///
/// Recomputing the whole day (rather than incrementing yesterday's summary) is
/// what makes this safe to run on every cycle: it is idempotent, it self-heals
/// a cycle that failed to fold, and because a day is always folded while ALL of
/// its rows are still live (they live [`CURATOR_REPORT_TTL_HOURS`]), the last
/// fold of a day is complete and stays frozen once the date rolls over.
///
/// # Errors
///
/// Propagates SQLite read/write errors.
pub fn roll_up_today(conn: &Connection) -> Result<usize> {
    let now = Utc::now();
    let today = now.format("%Y-%m-%d").to_string();
    roll_up_day(conn, &today, now)
}

/// What makes a per-sweep report row "backlog": it is NOT yet under the #3345
/// retention.
///
/// **The marker is the TIER, and that is a measured decision, not a
/// convenience.** The obvious predicate — `expires_at IS NULL` — finds nothing
/// on a real store: `db::insert` backfills the tier default through
/// [`crate::models::Memory::effective_expires_at`] (#1466), so the pre-#3345
/// writer's `Tier::Mid` rows were stamped `created_at + 7 days` on the way in.
/// The 24,930 rows on the certified f1 tier were therefore not
/// missing-an-expiry, they were **expired-and-never-reaped** (the missing
/// reaper), and a NULL-expiry prune would have reported "nothing to do" while
/// the whole backlog sat there.
///
/// The fixed writer stamps `Tier::Short`; every legacy row is `Tier::Mid` (or
/// an older tier). So the tier IS the exact, cheap, backend-portable marker —
/// no date arithmetic in SQL, no RFC3339-vs-`datetime()` format drift, and the
/// collapse is idempotent because it rewrites the tier as it goes.
fn backlog_marker_tier() -> &'static str {
    Tier::Short.as_str()
}

/// Count per-sweep report rows not yet under the #3345 retention.
///
/// # Errors
///
/// Propagates the underlying SQLite error.
pub fn backlog_count(conn: &Connection) -> Result<usize> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM memories WHERE namespace = ?1 AND tier <> ?2",
        params![CURATOR_REPORTS_NAMESPACE, backlog_marker_tier()],
        |r| r.get(0),
    )?;
    Ok(usize::try_from(n).unwrap_or(0))
}

/// Distinct UTC days present in the backlog, oldest first, bounded by
/// [`PRUNE_MAX_DAYS`].
///
/// # Errors
///
/// Propagates the underlying SQLite error.
pub fn backlog_days(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT substr(created_at, 1, 10) AS d FROM memories \
         WHERE namespace = ?1 AND tier <> ?2 ORDER BY d ASC LIMIT ?3",
    )?;
    let rows = stmt.query_map(
        params![
            CURATOR_REPORTS_NAMESPACE,
            backlog_marker_tier(),
            i64::try_from(PRUNE_MAX_DAYS).unwrap_or(i64::MAX)
        ],
        |row| row.get::<_, String>(0),
    )?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

/// Stamp the retention the rows of ONE already-folded day should have had.
/// Returns the number of rows stamped (0 = that day is drained).
///
/// Scoped to a single day ON PURPOSE. `backlog_days` is capped at
/// [`PRUNE_MAX_DAYS`], so an unscoped stamp would set an expiry on rows whose
/// day had not been summarised yet — the one way this collapse could lose
/// information. Pairing "fold day D" with "stamp only day D" makes that
/// structurally impossible: a row's retention is stamped only after its day's
/// aggregate is durable.
///
/// The retention is derived PER ROW from its own `created_at`, never a blanket
/// `now`: a report written five minutes ago keeps its full
/// [`CURATOR_REPORT_TTL_HOURS`] window, while a report from June is already
/// past its window and becomes GC-eligible on the next tick. The write only
/// ever moves an expiry EARLIER — a row whose expiry is already inside the
/// window keeps its own, so the collapse can shorten over-long substrate
/// retention (which is its entire purpose) but can never extend the life of a
/// row the store was already going to reap.
///
/// # Errors
///
/// Propagates SQLite read/write errors.
pub fn stamp_backlog_chunk(conn: &Connection, date: &str, chunk: usize) -> Result<usize> {
    // B7 (LESSON-5) — a store under a record-stop accepts NO writes, and this
    // is a write path that does not funnel through `db::insert`. Gate it here
    // rather than allowlist it: a frozen store must refuse the collapse, not
    // quietly re-target retention behind the freeze.
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let mut stmt = conn.prepare_cached(
        "SELECT id, created_at, expires_at FROM memories \
         WHERE namespace = ?1 AND tier <> ?2 AND substr(created_at, 1, 10) = ?3 \
         ORDER BY id LIMIT ?4",
    )?;
    let rows = stmt
        .query_map(
            params![
                CURATOR_REPORTS_NAMESPACE,
                backlog_marker_tier(),
                date,
                i64::try_from(chunk).unwrap_or(i64::MAX)
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if rows.is_empty() {
        return Ok(0);
    }
    let mut stamped = 0usize;
    for (id, created_at, current) in rows {
        let target = backlog_expiry_for(&created_at);
        // Earliest-wins: never lengthen.
        let expiry = match current {
            Some(existing) if existing < target => existing,
            _ => target,
        };
        stamped += conn.execute(
            "UPDATE memories SET tier = ?1, expires_at = ?2 \
             WHERE id = ?3 AND namespace = ?4 AND tier <> ?1",
            params![backlog_marker_tier(), expiry, id, CURATOR_REPORTS_NAMESPACE],
        )?;
    }
    Ok(stamped)
}

/// The expiry a backlog row should have carried: its own `created_at` plus
/// [`CURATOR_REPORT_TTL_HOURS`], rendered in the SAME canonical form the write
/// funnels stamp so string-ordered `expires_at` comparisons stay correct. An
/// unparseable `created_at` falls back to `now` + the window — never to a NULL
/// or a malformed value.
pub(crate) fn backlog_expiry_for(created_at: &str) -> String {
    let base = DateTime::parse_from_rfc3339(created_at)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let stamp = (base + chrono::Duration::hours(CURATOR_REPORT_TTL_HOURS)).to_rfc3339();
    crate::validate::canonical_valid_time_opt(Some(&stamp)).unwrap_or(stamp)
}

/// Collapse the historical `_curator/reports` backlog.
///
/// `apply == false` (the default the CLI exposes) writes NOTHING and returns
/// the counts a real run would act on. `apply == true` walks the backlog DAY BY
/// DAY: fold the day into its summary, then — and only then — re-target that
/// day's rows onto the #3345 retention in [`PRUNE_CHUNK_ROWS`] chunks.
/// Deletion is never performed here: the rows become ordinary expired rows that
/// the audited GC path reaps (and archives, under `archive_on_gc`), so the
/// collapse is reversible up to the archive's own retention.
///
/// Shortening over-long retention on substrate bookkeeping IS the operation —
/// see [`backlog_marker_tier`] for why the legacy rows carry a 7-day tier
/// default rather than no expiry at all. It only ever moves an expiry earlier,
/// never later, and it touches no namespace but `_curator/reports`.
///
/// A backlog deeper than [`PRUNE_MAX_DAYS`] is collapsed by running the command
/// again — each invocation is bounded, and no row is ever stamped ahead of its
/// day's summary.
///
/// # Errors
///
/// Propagates SQLite read/write errors. A failure part-way through leaves a
/// partially-collapsed store, which the next invocation completes: every step
/// is idempotent and predicated on its own remaining work.
pub fn prune_reports(conn: &Connection, apply: bool) -> Result<PruneReport> {
    let backlog = backlog_count(conn)?;
    let mut report = PruneReport {
        backlog,
        dry_run: !apply,
        ..PruneReport::default()
    };
    if !apply || backlog == 0 {
        return Ok(report);
    }
    let now = Utc::now();
    let mut chunk_budget = PRUNE_MAX_CHUNKS;
    for day in backlog_days(conn)? {
        // Fold FIRST. A day whose fold found nothing is left entirely alone —
        // its rows keep their NULL expiry rather than being stamped with no
        // summary standing behind them.
        if roll_up_day(conn, &day, now)? == 0 {
            continue;
        }
        report.days_rolled_up += 1;
        while chunk_budget > 0 {
            chunk_budget -= 1;
            let stamped = stamp_backlog_chunk(conn, &day, PRUNE_CHUNK_ROWS)?;
            if stamped == 0 {
                break;
            }
            report.stamped += stamped;
        }
    }
    Ok(report)
}
