// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10817` (v1.1.0) — deterministic, zero-LLM proactive parked-note review
//! trigger sweep.
//!
//! Scans live (`Open`, `Active`, `Blocked`) memories carrying a
//! `WriteClock`-validated `metadata.review_due_at <= now` that have not yet
//! been notified for that exact canonical due timestamp, emits content-free
//! [`ReviewDueEvent`] records (safe for both webhook and `#10813` A2A delivery
//! sinks), and stamps idempotent `metadata.review_notified_at` +
//! `metadata.review_notified_for` markers.
//!
//! - **Idempotent:** repeating a sweep at a later instant emits zero duplicate
//!   events for the same `review_due_at`.
//! - **Auto re-arm:** updating `review_due_at` to a new timestamp changes the
//!   canonical value so the next sweep past that due date fires automatically.
//! - **Terminal suppression:** `Done`, `Abandoned`, `Tombstoned`,
//!   `Quarantined`, and `Contaminated` rows never notify, and any stale
//!   notification markers on them are cleared automatically.
//! - **Content-free egress:** [`ReviewDueEvent`] never carries `Memory.content`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::models::Memory;
use crate::models::review_due::{
    DEFAULT_STALLED_BLOCKED_AFTER_SECS, EVENT_MEMORY_REVIEW_DUE, clear_review_notified,
    due_review_timestamp, is_memory_expired, is_review_eligible_state, is_review_overdue,
    is_stalled_blocked, read_review_due_at, stamp_review_notified,
};

/// Configuration bounding one deterministic [`run_review_due_sweep`] cycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewDueSweepConfig {
    /// Age threshold (seconds) after which an untouched `Blocked` note counts
    /// as stalled in `stalled_blocked_count`.
    pub stalled_blocked_after_secs: i64,
    /// Hard cap on notifications emitted in a single sweep cycle.
    pub max_per_cycle: usize,
    /// When `true`, compute counts without invoking `on_event` or mutating
    /// `metadata`.
    pub dry_run: bool,
}

impl Default for ReviewDueSweepConfig {
    fn default() -> Self {
        Self {
            stalled_blocked_after_secs: DEFAULT_STALLED_BLOCKED_AFTER_SECS,
            max_per_cycle: 100,
            dry_run: false,
        }
    }
}

/// Content-free structured event emitted onto webhook + A2A delivery sinks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewDueEvent {
    /// Always [`EVENT_MEMORY_REVIEW_DUE`] (`"memory_review_due"`).
    pub event_type: String,
    /// Memory ID whose review due date has passed.
    pub memory_id: String,
    /// Namespace containing the memory.
    pub namespace: String,
    /// Owner agent ID when recorded in `metadata.agent_id`.
    pub owner_agent_id: Option<String>,
    /// Lifecycle state slug (`"open"`, `"active"`, or `"blocked"`).
    pub lifecycle_state: String,
    /// Canonical `review_due_at` RFC 3339 timestamp that triggered this event.
    pub review_due_at: String,
    /// Canonical UTC timestamp when the notification was stamped.
    pub notified_at: String,
}

/// Lightweight parked-note counts surfaced by `ai-memory doctor` and
/// `memory_session_start`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParkedNoteSummary {
    /// Eligible live notes whose `review_due_at <= now` (notified or not).
    pub overdue_count: usize,
    /// Live `Blocked` notes untouched for at least `stalled_blocked_after_secs`.
    pub stalled_blocked_count: usize,
    /// Notes carrying an unparseable/invalid `review_due_at` timestamp.
    pub invalid_due_at: usize,
}

/// Structured report returned by [`run_review_due_sweep`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewDueSweepReport {
    pub scanned: usize,
    pub due_found: usize,
    pub notified: usize,
    pub suppressed: usize,
    pub cleared_markers: usize,
    pub invalid_due_at: usize,
    pub overdue_count: usize,
    pub stalled_blocked_count: usize,
    pub events: Vec<ReviewDueEvent>,
}

/// Compute parked-note summary counts without mutating any memory row.
#[must_use]
pub fn summarize_parked_notes(
    memories: &[Memory],
    now: DateTime<Utc>,
    stalled_blocked_after_secs: i64,
) -> ParkedNoteSummary {
    let mut summary = ParkedNoteSummary::default();
    for mem in memories {
        match is_review_overdue(mem, now) {
            Ok(true) => summary.overdue_count += 1,
            Ok(false) => {}
            Err(_) => summary.invalid_due_at += 1,
        }
        if is_stalled_blocked(mem, now, stalled_blocked_after_secs) {
            summary.stalled_blocked_count += 1;
        }
    }
    summary
}

/// Run one deterministic, zero-LLM parked-note review sweep over `candidates`.
///
/// Eligible overdue rows not yet notified for their canonical `review_due_at`
/// trigger `on_event` (up to `config.max_per_cycle`) and receive idempotent
/// `metadata.review_notified_at` + `metadata.review_notified_for` stamps unless
/// `config.dry_run` is `true`. Terminal or security-hidden rows (`Done`,
/// `Abandoned`, `Tombstoned`, `Quarantined`, `Contaminated`) are suppressed and
/// have any stale notification markers cleared.
pub fn run_review_due_sweep(
    candidates: &mut [Memory],
    now: DateTime<Utc>,
    config: &ReviewDueSweepConfig,
    mut on_event: impl FnMut(&ReviewDueEvent),
) -> ReviewDueSweepReport {
    let mut report = ReviewDueSweepReport::default();

    for mem in candidates.iter_mut() {
        report.scanned += 1;
        if is_stalled_blocked(mem, now, config.stalled_blocked_after_secs) {
            report.stalled_blocked_count += 1;
        }

        if !is_review_eligible_state(mem.lifecycle_state) || is_memory_expired(mem, now) {
            if read_review_due_at(&mem.metadata).is_some() {
                report.suppressed += 1;
            }
            if !config.dry_run && clear_review_notified(&mut mem.metadata) {
                report.cleared_markers += 1;
            }
            continue;
        }

        match is_review_overdue(mem, now) {
            Ok(true) => report.overdue_count += 1,
            Ok(false) => continue,
            Err(_) => {
                report.invalid_due_at += 1;
                continue;
            }
        }

        let canonical_due = match due_review_timestamp(mem, now) {
            Ok(Some(ts)) => ts,
            Ok(None) => {
                report.suppressed += 1;
                continue;
            }
            Err(_) => {
                report.invalid_due_at += 1;
                continue;
            }
        };

        report.due_found += 1;
        if report.notified >= config.max_per_cycle {
            continue;
        }
        if config.dry_run {
            continue;
        }

        let notified_at = stamp_review_notified(&mut mem.metadata, &canonical_due, now);
        let owner_agent_id = mem
            .metadata
            .get("agent_id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        let event = ReviewDueEvent {
            event_type: EVENT_MEMORY_REVIEW_DUE.to_string(),
            memory_id: mem.id.clone(),
            namespace: mem.namespace.clone(),
            owner_agent_id,
            lifecycle_state: mem.lifecycle_state.as_str().to_string(),
            review_due_at: canonical_due,
            notified_at,
        };
        on_event(&event);
        report.notified += 1;
        report.events.push(event);
    }

    report
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone as _;
    use serde_json::json;

    use crate::models::LifecycleState;
    use crate::models::review_due::{
        META_REVIEW_DUE_AT, META_REVIEW_NOTIFIED_AT, META_REVIEW_NOTIFIED_FOR,
        validate_review_due_at,
    };

    use super::*;

    fn ts(year: i32, month: u32, day: u32, hour: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(year, month, day, hour, 0, 0)
            .single()
            .expect("valid utc instant")
    }

    fn make_mem(id: &str, state: LifecycleState, due: Option<&str>, updated_at: &str) -> Memory {
        let mut metadata = json!({"agent_id": "nhi-alpha"});
        if let Some(d) = due {
            metadata[META_REVIEW_DUE_AT] = json!(d);
        }
        Memory {
            id: id.into(),
            namespace: "ops".into(),
            title: format!("title-{id}"),
            content: "sensitive-body-never-emitted".into(),
            lifecycle_state: state,
            updated_at: updated_at.into(),
            created_at: updated_at.into(),
            metadata,
            ..Memory::default()
        }
    }

    #[test]
    fn validate_review_due_at_uses_write_clock_10817() {
        assert_eq!(
            validate_review_due_at("2026-12-22T02:00:00+02:00").expect("valid offset"),
            "2026-12-22T00:00:00+00:00"
        );
        assert_eq!(
            validate_review_due_at("2016-12-31T23:59:60.123456789Z").expect("leap fold"),
            "2017-01-01T00:00:00.123456+00:00"
        );
        assert!(validate_review_due_at("").is_err());
        assert!(validate_review_due_at("not-a-date").is_err());
        assert!(validate_review_due_at(&"9".repeat(65)).is_err());
    }

    #[test]
    fn sweep_fires_once_rearms_on_reschedule_and_suppresses_terminals_10817() {
        let now = ts(2026, 12, 22, 12);
        let due_old = "2026-12-20T00:00:00+00:00";
        let due_future = "2026-12-30T00:00:00+00:00";
        let stale_updated = "2026-12-01T00:00:00+00:00";

        let mut rows = vec![
            make_mem(
                "open-due",
                LifecycleState::Open,
                Some(due_old),
                stale_updated,
            ),
            make_mem(
                "active-due",
                LifecycleState::Active,
                Some(due_old),
                stale_updated,
            ),
            make_mem(
                "blocked-due",
                LifecycleState::Blocked,
                Some(due_old),
                stale_updated,
            ),
            make_mem(
                "future",
                LifecycleState::Open,
                Some(due_future),
                stale_updated,
            ),
            make_mem("done", LifecycleState::Done, Some(due_old), stale_updated),
            make_mem(
                "abandoned",
                LifecycleState::Abandoned,
                Some(due_old),
                stale_updated,
            ),
            make_mem(
                "tomb",
                LifecycleState::Tombstoned,
                Some(due_old),
                stale_updated,
            ),
            make_mem(
                "quar",
                LifecycleState::Quarantined,
                Some(due_old),
                stale_updated,
            ),
            make_mem(
                "cont",
                LifecycleState::Contaminated,
                Some(due_old),
                stale_updated,
            ),
            make_mem(
                "bad-ts",
                LifecycleState::Open,
                Some("garbage"),
                stale_updated,
            ),
        ];
        // Pre-populate a stale notification marker on Done to verify cleanup.
        rows[4].metadata[META_REVIEW_NOTIFIED_AT] = json!("2026-12-21T00:00:00+00:00");
        rows[4].metadata[META_REVIEW_NOTIFIED_FOR] = json!(due_old);

        let mut expired = make_mem(
            "expired",
            LifecycleState::Open,
            Some(due_old),
            stale_updated,
        );
        expired.expires_at = Some("2026-12-21T00:00:00+00:00".into());
        rows.push(expired);

        let mut emitted = Vec::new();
        let report = run_review_due_sweep(&mut rows, now, &ReviewDueSweepConfig::default(), |e| {
            emitted.push(e.clone());
        });

        assert_eq!(report.scanned, 11);
        assert_eq!(report.due_found, 3);
        assert_eq!(report.notified, 3);
        assert_eq!(report.overdue_count, 3);
        assert_eq!(report.stalled_blocked_count, 1);
        assert_eq!(report.invalid_due_at, 1);
        assert_eq!(report.suppressed, 6);
        assert_eq!(report.cleared_markers, 1);
        assert!(rows[4].metadata.get(META_REVIEW_NOTIFIED_AT).is_none());
        assert!(rows[4].metadata.get(META_REVIEW_NOTIFIED_FOR).is_none());
        assert_eq!(emitted.len(), 3);
        for evt in &emitted {
            assert_eq!(evt.event_type, EVENT_MEMORY_REVIEW_DUE);
            let wire = serde_json::to_string(evt).expect("serialize event");
            assert!(!wire.contains("sensitive-body-never-emitted"));
        }

        // Second sweep is strictly idempotent: 0 duplicate notifications.
        let mut second_emitted = Vec::new();
        let second = run_review_due_sweep(
            &mut rows,
            ts(2026, 12, 22, 13),
            &ReviewDueSweepConfig::default(),
            |e| second_emitted.push(e.clone()),
        );
        assert_eq!(second.notified, 0);
        assert_eq!(second.due_found, 0);
        assert_eq!(second.overdue_count, 3);
        assert!(second_emitted.is_empty());

        // Rescheduling review_due_at automatically re-arms once new due passes.
        rows[0].metadata[META_REVIEW_DUE_AT] = json!("2026-12-23T00:00:00+00:00");
        let rearmed = run_review_due_sweep(
            &mut rows,
            ts(2026, 12, 23, 1),
            &ReviewDueSweepConfig::default(),
            |_| {},
        );
        assert_eq!(rearmed.notified, 1);
        assert_eq!(rearmed.events[0].memory_id, "open-due");
    }

    #[test]
    fn dry_run_max_per_cycle_and_summary_counts_10817() {
        let now = ts(2026, 12, 22, 12);
        let old = "2026-12-01T00:00:00+00:00";
        let mut rows = vec![
            make_mem("a", LifecycleState::Open, Some(old), old),
            make_mem("b", LifecycleState::Blocked, Some(old), old),
        ];

        let dry = run_review_due_sweep(
            &mut rows,
            now,
            &ReviewDueSweepConfig {
                stalled_blocked_after_secs: 3600,
                max_per_cycle: 10,
                dry_run: true,
            },
            |_| panic!("dry_run must not emit"),
        );
        assert_eq!(dry.due_found, 2);
        assert_eq!(dry.notified, 0);
        assert!(rows[0].metadata.get(META_REVIEW_NOTIFIED_AT).is_none());

        let capped = run_review_due_sweep(
            &mut rows,
            now,
            &ReviewDueSweepConfig {
                stalled_blocked_after_secs: 3600,
                max_per_cycle: 1,
                dry_run: false,
            },
            |_| {},
        );
        assert_eq!(capped.due_found, 2);
        assert_eq!(capped.notified, 1);
        assert!(rows[0].metadata.get(META_REVIEW_NOTIFIED_AT).is_some());
        assert!(rows[1].metadata.get(META_REVIEW_NOTIFIED_AT).is_none());

        let summary = summarize_parked_notes(&rows, now, 3600);
        assert_eq!(summary.overdue_count, 2);
        assert_eq!(summary.stalled_blocked_count, 1);
        assert_eq!(summary.invalid_due_at, 0);
    }
}
