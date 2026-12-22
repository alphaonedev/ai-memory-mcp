// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic curator self-report retention constants, rollup DTO,
//! and pure day-fold helpers lifted from `src/autonomy.rs` and
//! `src/curator/reports.rs` so `store` (L3) stays within L3.

use chrono::{DateTime, Utc};
use serde_json::{Map, Value};

use crate::models::{ConfidenceSource, Memory, Tier};

/// v1.0.0 #3345 — the namespace the DAILY rollup lands in.
pub const CURATOR_REPORTS_DAILY_NAMESPACE: &str = "_curator/reports/daily";

/// v1.0.0 #3345 — how long a PER-SWEEP curator self-report stays live (hours).
pub const CURATOR_REPORT_TTL_HOURS: i64 = 24;

/// v1.0.0 #3345 — how long a DAILY rollup row stays live (days).
pub const CURATOR_REPORT_ROLLUP_TTL_DAYS: i64 = 90;

/// Source label stamped on curator-authored autonomy/report rows.
pub(crate) const CURATOR_SOURCE_LABEL: &str = "ai-memory curator (autonomy)";

/// Upper bound on per-sweep rows folded into ONE day's summary in a single
/// pass. A 60-second sweep interval — four times faster than the fastest
/// interval observed in the fleet — produces 1,440 rows/day, so this leaves
/// headroom while keeping the fold's working set provably bounded on a store
/// whose backlog is pathological.
pub const ROLLUP_MAX_ROWS_PER_DAY: usize = 4_096;

/// Rows the backlog collapse stamps per transaction. Chunked so a prune over a
/// 25k-row backlog holds a short write lock repeatedly rather than one long
/// one, and so an interrupted run resumes exactly where it stopped.
pub const PRUNE_CHUNK_ROWS: usize = 2_000;

/// Upper bound on distinct days the backlog collapse rolls up in one
/// invocation. ~3 months of daily buckets; a deeper backlog simply needs the
/// command run again (it is idempotent and resumable by construction).
pub const PRUNE_MAX_DAYS: usize = 128;

/// Defensive ceiling on chunk iterations in one prune call, so a backend that
/// somehow reports progress without making any cannot spin. Shared with the
/// postgres arm so both backends bound the collapse identically.
pub const PRUNE_MAX_CHUNKS: usize = 10_000;

/// The wire/JSON key carrying the rolled-up UTC date (`YYYY-MM-DD`).
pub const ROLLUP_KEY_DATE: &str = "rollup_date";
/// The wire/JSON key carrying the number of cycles folded into a summary.
pub const ROLLUP_KEY_CYCLES: &str = "cycles";

/// Outcome of a [`prune_reports`] pass. Every field is a count so the caller
/// can print an operator-legible ledger in either mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
pub struct PruneReport {
    /// Per-sweep report rows carrying NO expiry (the unbounded backlog) at the
    /// start of the pass.
    pub backlog: usize,
    /// Distinct UTC days folded into a daily summary. Zero on a dry run.
    pub days_rolled_up: usize,
    /// Rows whose expiry this pass stamped. Zero on a dry run.
    pub stamped: usize,
    /// `true` when nothing was written (the default mode).
    pub dry_run: bool,
}

/// Fold a day's per-sweep report bodies into ONE summary object.
///
/// Pure and backend-free, so the sqlite daemon path and the backlog collapse
/// share the identical aggregation.
///
/// The fold is deliberately GENERIC over the report's keys — every numeric key
/// is summed, every boolean key is OR-ed, and `cycle_ts` is tracked as a
/// first/last window. A counter added to the self-report body therefore
/// appears in the rollup with no change here, which is what stops the summary
/// from silently going stale against the thing it summarises.
#[must_use]
pub fn fold_reports(date: &str, bodies: &[Value]) -> Value {
    let mut totals: Map<String, Value> = Map::new();
    let mut flags: Map<String, Value> = Map::new();
    let mut first_ts: Option<String> = None;
    let mut last_ts: Option<String> = None;
    let mut max_duration_ms: i64 = 0;

    for body in bodies {
        let Some(obj) = body.as_object() else {
            continue;
        };
        for (key, value) in obj {
            match value {
                Value::Bool(b) => {
                    let prior = flags.get(key).and_then(Value::as_bool).unwrap_or(false);
                    flags.insert(key.clone(), Value::Bool(prior || *b));
                }
                Value::Number(n) => {
                    // Reports carry integral counters; a non-integral value is
                    // folded through `as_f64`'s truncation rather than dropped,
                    // so an unexpected shape degrades the precision of ONE
                    // summed field instead of losing the field.
                    #[allow(clippy::cast_possible_truncation)]
                    let delta = n
                        .as_i64()
                        .unwrap_or_else(|| n.as_f64().unwrap_or(0.0) as i64);
                    if key == KEY_CYCLE_DURATION_MS {
                        max_duration_ms = max_duration_ms.max(delta);
                    }
                    let prior = totals.get(key).and_then(Value::as_i64).unwrap_or(0);
                    totals.insert(key.clone(), Value::from(prior.saturating_add(delta)));
                }
                Value::String(s) if key == KEY_CYCLE_TS => {
                    if first_ts.as_ref().is_none_or(|f| s < f) {
                        first_ts = Some(s.clone());
                    }
                    if last_ts.as_ref().is_none_or(|l| s > l) {
                        last_ts = Some(s.clone());
                    }
                }
                _ => {}
            }
        }
    }

    serde_json::json!({
        ROLLUP_KEY_DATE: date,
        ROLLUP_KEY_CYCLES: bodies.len(),
        "first_cycle_ts": first_ts,
        "last_cycle_ts": last_ts,
        "cycle_duration_ms_max": max_duration_ms,
        "totals": Value::Object(totals),
        "flags": Value::Object(flags),
    })
}

/// Report-body key carrying the cycle's wall-clock timestamp.
const KEY_CYCLE_TS: &str = "cycle_ts";
/// Report-body key carrying the cycle's duration.
const KEY_CYCLE_DURATION_MS: &str = "cycle_duration_ms";

/// Build the daily-summary [`Memory`] for `date`.
///
/// The `(title, namespace)` pair is stable per date and `db::insert` upserts on
/// exactly that key, so re-folding a day REPLACES its summary rather than
/// appending a second one — the property that makes both the per-cycle rollup
/// and the backlog collapse idempotent.
#[must_use]
pub fn daily_rollup_memory(date: &str, bodies: &[Value], now: DateTime<Utc>) -> Memory {
    let ts = now.to_rfc3339();
    let body = fold_reports(date, bodies);
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: CURATOR_REPORTS_DAILY_NAMESPACE.to_string(),
        title: format!("curator daily @ {date}"),
        content: serde_json::to_string_pretty(&body).unwrap_or_else(|_| body.to_string()),
        tags: vec!["_curator".to_string(), "_report".to_string()],
        priority: 2,
        confidence: 1.0,
        source: CURATOR_SOURCE_LABEL.to_string(),
        created_at: ts.clone(),
        updated_at: ts,
        expires_at: Some(
            (now + chrono::Duration::days(CURATOR_REPORT_ROLLUP_TTL_DAYS)).to_rfc3339(),
        ),
        // #2110 — substrate-authored write through a direct `db::insert`.
        metadata: serde_json::json!({
            "agent_id": crate::identity::sentinels::AI_CURATOR,
            "why_trace": crate::models::vocab::WHY_TRACE_SUBSTRATE_SYSTEM,
        }),
        confidence_source: ConfidenceSource::CallerProvided,
        version: 1,
        ..Memory::default()
    }
}

/// The UTC date (`YYYY-MM-DD`) prefix of an RFC3339 timestamp.
///
/// Report rows are written by the substrate with `Utc::now().to_rfc3339()`, so
/// the first ten bytes ARE the UTC date; the SQL side groups on the same
/// `substr(created_at, 1, 10)` so the Rust and SQL views of "which day is this
/// row in" cannot disagree.
#[must_use]
pub fn utc_date_prefix(rfc3339: &str) -> &str {
    rfc3339.get(..DATE_PREFIX_LEN).unwrap_or(rfc3339)
}

/// Length of a `YYYY-MM-DD` date prefix.
const DATE_PREFIX_LEN: usize = 10;
