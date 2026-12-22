// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3345 — curator self-report retention: the daily rollup and the
//! historical-backlog collapse.
//!
//! ## The defect
//!
//! Every curator sweep wrote its cycle report to `_curator/reports` as a
//! `Tier::Mid`, never-expiring, first-class memory. On the certified f1 tier
//! (`curator --daemon --interval-secs 300`) that is 287 rows/day: **24,930
//! rows, 24,801 of them carrying a paid embedding, against 512 real
//! memories** — 97% of the store was the curator talking about itself.
//!
//! ## The posture this module implements
//!
//! A self-report is bookkeeping ABOUT the store, not knowledge IN it. So:
//!
//! 1. the per-sweep row is `Tier::Short` with an explicit
//!    [`CURATOR_REPORT_TTL_HOURS`] expiry (in
//!    [`crate::autonomy::persist_self_report`]);
//! 2. **before** any of a day's rows can reach that TTL, every cycle folds the
//!    day into ONE summary row in [`CURATOR_REPORTS_DAILY_NAMESPACE`], so the
//!    day's aggregate outlives its per-sweep detail — bounded retention with
//!    no information loss, which is the whole point of rolling up rather than
//!    simply deleting;
//! 3. the pre-existing backlog is collapsed by
//!    [`prune_reports`], which is a **dry run by default**, rolls each affected
//!    day up before touching anything, and then re-targets those rows onto the
//!    #3345 retention (`Tier::Short`, `created_at + CURATOR_REPORT_TTL_HOURS`,
//!    earliest-wins). It never deletes: reaping stays with the audited GC path,
//!    which archives what it reaps when `archive_on_gc` is on.
//!
//! Nothing here is destructive and every step is idempotent, chunked and
//! resumable — re-running the prune on a collapsed store stamps zero rows.
//!
//! The no-embedding half of #3345 is NOT here: it lives in the visibility
//! SSOT ([`crate::visibility::SQL_AND_NOT_SUBSTRATE`]) because it has to hold
//! for every substrate namespace, not just this one.

pub use crate::storage::curator_reports_sqlite::{
    backlog_count, backlog_days, prune_reports, report_bodies_for_day, roll_up_day, roll_up_today,
    stamp_backlog_chunk,
};
pub use crate::store::sal_curator_reports::{
    PRUNE_CHUNK_ROWS, PRUNE_MAX_CHUNKS, PRUNE_MAX_DAYS, PruneReport, ROLLUP_KEY_CYCLES,
    ROLLUP_KEY_DATE, ROLLUP_MAX_ROWS_PER_DAY, daily_rollup_memory, fold_reports, utc_date_prefix,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autonomy::CURATOR_REPORT_TTL_HOURS;
    use crate::storage::curator_reports_sqlite::backlog_expiry_for;
    use chrono::DateTime;
    use serde_json::Value;

    fn body(ts: &str, tagged: i64, degraded: bool) -> Value {
        serde_json::json!({
            "cycle_ts": ts,
            "cycle_duration_ms": 10,
            "auto_tagged": tagged,
            "rollback_log_degraded": degraded,
        })
    }

    #[test]
    fn fold_sums_numbers_ors_flags_and_windows_timestamps() {
        let bodies = vec![
            body("2026-09-01T00:05:00+00:00", 3, false),
            body("2026-09-01T23:55:00+00:00", 4, true),
        ];
        let folded = fold_reports("2026-09-01", &bodies);
        assert_eq!(
            folded[ROLLUP_KEY_CYCLES], 2,
            "one summary must count every folded cycle"
        );
        assert_eq!(
            folded["totals"]["auto_tagged"], 7,
            "numeric counters are summed across the day"
        );
        assert_eq!(
            folded["flags"]["rollback_log_degraded"], true,
            "a degraded cycle must never be OR-ed away by a healthy one"
        );
        assert_eq!(folded["first_cycle_ts"], "2026-09-01T00:05:00+00:00");
        assert_eq!(folded["last_cycle_ts"], "2026-09-01T23:55:00+00:00");
    }

    #[test]
    fn fold_of_no_bodies_is_an_empty_day() {
        let folded = fold_reports("2026-09-02", &[]);
        assert_eq!(folded[ROLLUP_KEY_CYCLES], 0);
        assert_eq!(folded[ROLLUP_KEY_DATE], "2026-09-02");
    }

    #[test]
    fn backlog_expiry_is_created_at_plus_the_retention_window() {
        let got = backlog_expiry_for("2026-06-06T00:00:00+00:00");
        let parsed = DateTime::parse_from_rfc3339(&got).expect("canonical RFC3339");
        let base = DateTime::parse_from_rfc3339("2026-06-06T00:00:00+00:00").unwrap();
        assert_eq!(
            (parsed - base).num_hours(),
            CURATOR_REPORT_TTL_HOURS,
            "a backlog row must get the window it should have had, not `now`"
        );
    }

    #[test]
    fn utc_date_prefix_takes_the_calendar_day() {
        assert_eq!(utc_date_prefix("2026-09-01T12:00:00+00:00"), "2026-09-01");
        assert_eq!(utc_date_prefix("2026"), "2026");
    }
}
