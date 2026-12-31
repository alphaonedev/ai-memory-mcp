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
//! `metadata.review_notified_for` markers **only after** `on_event` succeeds.
//!
//! - **Idempotent:** repeating a sweep emits zero duplicate events for the
//!   same canonical `review_due_at` (`Z` and `+00:00` compare equal).
//! - **Auto re-arm:** updating `review_due_at` to a new timestamp changes the
//!   canonical value so the next sweep past that due date fires automatically.
//! - **Forensic immutability (`10817-S1/C2`):** `Tombstoned`, `Quarantined`,
//!   and `Contaminated` rows are suppressed read-only; their metadata is never
//!   mutated. Only non-forensic terminal rows (`Done`, `Abandoned`) or expired
//!   live rows clear stale notification markers, and their IDs are recorded in
//!   [`ReviewDueSweepReport::cleared_memory_ids`].
//! - **Fail-closed private ownership (`10817-S2/C3`):** `owner_agent_id` is
//!   resolved through `#3124` [`OwnerStamp::of`]; private-scope rows without a
//!   valid non-blank owner are suppressed and never emitted.
//! - **Content-free egress:** [`ReviewDueEvent`] never carries `Memory.content`.

use ai_memory_security::identity::owner_stamp::OwnerStamp;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::models::review_due::{
    DEFAULT_STALLED_BLOCKED_AFTER_SECS, EVENT_MEMORY_REVIEW_DUE, ReviewDueStatus,
    canonical_notified_at, clear_review_notified, evaluate_review_due, has_review_due_at_field,
    is_frozen_forensic_state, is_memory_expired, is_review_eligible_state, is_review_overdue,
    is_stalled_blocked, stamp_review_notified,
};
use crate::models::{Memory, MemoryScope};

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
    /// Visibility scope parsed from `metadata.scope` (fail-closed `Private`).
    pub scope: MemoryScope,
    /// `true` when `scope == MemoryScope::Private`.
    pub is_private: bool,
    /// Owner agent ID resolved via `#3124` [`OwnerStamp::of`] (blank rejected).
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
    /// Notes carrying a blank, non-string, or unparseable `review_due_at`.
    pub invalid_due_at: usize,
}

/// Structured report returned by [`run_review_due_sweep`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewDueSweepReport {
    pub scanned: usize,
    pub due_found: usize,
    pub notified: usize,
    pub delivery_failures: usize,
    pub suppressed: usize,
    pub cleared_markers: usize,
    pub cleared_memory_ids: Vec<String>,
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

/// Resolve visibility scope fail-closed: absent, non-string, or unrecognized
/// `metadata.scope` values default to [`MemoryScope::Private`].
fn resolve_event_scope(metadata: &serde_json::Value) -> MemoryScope {
    metadata
        .get(ai_memory_core::META_KEY_SCOPE)
        .and_then(serde_json::Value::as_str)
        .and_then(MemoryScope::from_str)
        .unwrap_or(MemoryScope::Private)
}

/// Extract owner agent ID through `#3124` [`OwnerStamp::of`], rejecting empty,
/// whitespace-only, missing, or malformed values.
fn resolve_owner_agent_id(metadata: &serde_json::Value) -> Option<String> {
    match OwnerStamp::of(metadata) {
        OwnerStamp::Stamped(owner) if !owner.trim().is_empty() => Some(owner.to_string()),
        OwnerStamp::Stamped(_) | OwnerStamp::Unstamped | OwnerStamp::Malformed => None,
    }
}

/// Run one deterministic, zero-LLM parked-note review sweep over `candidates`.
///
/// Eligible overdue rows not yet notified for their canonical `review_due_at`
/// invoke `on_event` (up to `config.max_per_cycle`). Notification markers are
/// stamped **only after** `on_event` returns `Ok(())`; on `Err(_)` the row is
/// left unstamped for retry and `report.delivery_failures` is incremented.
///
/// Frozen forensic/audit rows (`Tombstoned`, `Quarantined`, `Contaminated`) are
/// strictly read-only and never have metadata cleared. Only non-forensic
/// terminal rows (`Done`, `Abandoned`) or expired live rows clear stale
/// markers, recording each mutated ID in `report.cleared_memory_ids`.
pub fn run_review_due_sweep<E>(
    candidates: &mut [Memory],
    now: DateTime<Utc>,
    config: &ReviewDueSweepConfig,
    mut on_event: impl FnMut(&ReviewDueEvent) -> Result<(), E>,
) -> ReviewDueSweepReport {
    let mut report = ReviewDueSweepReport::default();

    for mem in candidates.iter_mut() {
        report.scanned += 1;
        if is_stalled_blocked(mem, now, config.stalled_blocked_after_secs) {
            report.stalled_blocked_count += 1;
        }

        if is_frozen_forensic_state(mem.lifecycle_state) {
            if has_review_due_at_field(&mem.metadata) {
                report.suppressed += 1;
            }
            continue;
        }

        if !is_review_eligible_state(mem.lifecycle_state) || is_memory_expired(mem, now) {
            if has_review_due_at_field(&mem.metadata) {
                report.suppressed += 1;
            }
            if !config.dry_run && clear_review_notified(&mut mem.metadata) {
                report.cleared_markers += 1;
                report.cleared_memory_ids.push(mem.id.clone());
            }
            continue;
        }

        // Single-pass evaluation: parses `WriteClock::from_caller` at most once.
        let canonical_due = match evaluate_review_due(mem, now) {
            Ok(ReviewDueStatus::Due { canonical_due }) => {
                report.overdue_count += 1;
                canonical_due
            }
            Ok(ReviewDueStatus::OverdueAlreadyNotified { .. }) => {
                report.overdue_count += 1;
                report.suppressed += 1;
                continue;
            }
            Ok(ReviewDueStatus::Ineligible | ReviewDueStatus::Absent | ReviewDueStatus::NotDue) => {
                continue;
            }
            Err(_) => {
                report.invalid_due_at += 1;
                continue;
            }
        };

        report.due_found += 1;
        if report.notified >= config.max_per_cycle || config.dry_run {
            continue;
        }

        let scope = resolve_event_scope(&mem.metadata);
        let is_private = scope == MemoryScope::Private;
        let owner_agent_id = resolve_owner_agent_id(&mem.metadata);
        // Fail closed: never emit an unowned private review-due event.
        if is_private && owner_agent_id.is_none() {
            report.suppressed += 1;
            continue;
        }

        let Ok(notified_at) = canonical_notified_at(now) else {
            report.delivery_failures += 1;
            continue;
        };
        let event = ReviewDueEvent {
            event_type: EVENT_MEMORY_REVIEW_DUE.to_string(),
            memory_id: mem.id.clone(),
            namespace: mem.namespace.clone(),
            scope,
            is_private,
            owner_agent_id,
            lifecycle_state: mem.lifecycle_state.as_str().to_string(),
            review_due_at: canonical_due.clone(),
            notified_at,
        };
        if on_event(&event).is_err() {
            report.delivery_failures += 1;
            continue;
        }
        if stamp_review_notified(&mut mem.metadata, &canonical_due, now).is_err() {
            report.delivery_failures += 1;
            continue;
        }
        report.notified += 1;
        report.events.push(event);
    }

    report
}

/// Build the content-free webhook details JSON for a [`ReviewDueEvent`].
#[must_use]
pub fn review_due_event_details(ev: &ReviewDueEvent) -> serde_json::Value {
    serde_json::json!({
        "review_due_at": ev.review_due_at,
        "lifecycle_state": ev.lifecycle_state,
        "notified_at": ev.notified_at,
        "scope": ev.scope.as_str(),
        "is_private": ev.is_private,
    })
}

/// Deterministic A2A task id used for `#10813` delivery-event emission on a
/// parked-note review trigger (`review_due:{memory_id}`).
#[must_use]
pub fn review_due_a2a_task_id(memory_id: &str) -> String {
    format!("review_due:{memory_id}")
}

/// Best-effort SQLite append of a content-free `#10813` `a2a_delivery_events`
/// row for an emitted [`ReviewDueEvent`]. Creates the parent `a2a_tasks` row
/// idempotently (`INSERT OR IGNORE`) so FK integrity holds.
fn emit_review_due_a2a_sqlite(
    conn: &rusqlite::Connection,
    ev: &ReviewDueEvent,
) -> anyhow::Result<()> {
    ai_memory_store_sqlite::storage::record_stop::gate_storage_conn_rusqlite(conn)?;
    let Some(ref owner) = ev.owner_agent_id else {
        return Ok(());
    };
    let task_id = review_due_a2a_task_id(&ev.memory_id);
    let context_id = format!("review_due:{}", ev.namespace);
    let _ = conn.execute(
        "INSERT OR IGNORE INTO a2a_tasks \
             (id, context_id, agent_id, state, status_timestamp, history_json, \
              artifacts_json, metadata_json, created_at, updated_at) \
         VALUES (?1, ?2, ?3, 'working', ?4, '[]', '[]', '{}', ?4, ?4)",
        rusqlite::params![task_id, context_id, owner, ev.notified_at],
    );
    let msg_id = format!("review-due:{}:{}", ev.memory_id, ev.review_due_at);
    let delivery = ai_memory_sal::sal_a2a::NewA2aDeliveryEvent {
        message_id: msg_id,
        task_id,
        recipient_agent_id: owner.clone(),
        namespace: ev.namespace.clone(),
        event_kind: ai_memory_sal::sal_a2a::A2aDeliveryEventKind::TaskUpdated,
        created_at: ev.notified_at.clone(),
    };
    if let Err(e) =
        ai_memory_store_sqlite::storage::a2a_delivery_events::a2a_delivery_append(conn, &delivery)
    {
        tracing::debug!(
            memory_id = %ev.memory_id,
            error = %e,
            "review_due: sqlite a2a_delivery_append skipped"
        );
    }
    Ok(())
}

/// Execute a full SQLite parked-note review sweep (`#10817`):
/// 1. Loads candidate rows carrying `review_due_at IS NOT NULL` or `lifecycle_state = 'blocked'`.
/// 2. Runs [`run_review_due_sweep`], emitting real `memory_review_due` webhook
///    deliveries via [`crate::subscriptions::dispatch_event_with_details`] and
///    content-free `#10813` `a2a_delivery_events` push rows for each due note.
/// 3. Persists updated `metadata` (`review_notified_at` / `review_notified_for`
///    or cleared stale markers) back into SQLite when `!config.dry_run`.
///
/// # Errors
/// Propagates SQLite read or metadata persistence errors.
pub fn execute_review_due_sweep_sqlite(
    conn: &rusqlite::Connection,
    db_path: &std::path::Path,
    now: DateTime<Utc>,
    config: &ReviewDueSweepConfig,
) -> anyhow::Result<ReviewDueSweepReport> {
    if !config.dry_run {
        ai_memory_store_sqlite::storage::record_stop::gate_storage_conn_rusqlite(conn)?;
    }
    let scan_limit =
        i64::try_from(config.max_per_cycle.saturating_mul(10).max(500)).unwrap_or(i64::MAX);
    let sql = format!(
        "SELECT {cols} FROM memories \
         WHERE review_due_at IS NOT NULL OR lifecycle_state = 'blocked' \
         ORDER BY review_due_at ASC, updated_at ASC \
         LIMIT ?1",
        cols = Memory::READ_COLUMNS
    );
    let mut candidates: Vec<Memory> = {
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(
            rusqlite::params![scan_limit],
            ai_memory_store_sqlite::storage::row_to_memory_scan,
        )?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect()
    };

    let report = run_review_due_sweep(&mut candidates, now, config, |ev| -> Result<(), String> {
        let details = review_due_event_details(ev);
        crate::subscriptions::dispatch_event_with_details(
            conn,
            &ev.event_type,
            &ev.memory_id,
            &ev.namespace,
            ev.owner_agent_id.as_deref(),
            db_path,
            Some(details),
        );
        emit_review_due_a2a_sqlite(conn, ev).map_err(|e| e.to_string())?;
        Ok(())
    });

    if !config.dry_run {
        let mut mutated_ids: std::collections::HashSet<&str> =
            report.events.iter().map(|e| e.memory_id.as_str()).collect();
        for id in &report.cleared_memory_ids {
            mutated_ids.insert(id.as_str());
        }
        for mem in &candidates {
            if mutated_ids.contains(mem.id.as_str()) {
                let meta_json = serde_json::to_string(&mem.metadata)?;
                ai_memory_store_sqlite::storage::set_row_metadata(conn, &mem.id, &meta_json)?;
            }
        }
    }
    Ok(report)
}

/// Execute a SAL-backed (PostgreSQL or SQLite) parked-note review sweep (`#10817`):
/// loads overdue candidates via `Filter::review_due_before`, runs
/// [`run_review_due_sweep`], appends content-free `#10813` `a2a_delivery_events`
/// push rows via `MemoryStore::a2a_delivery_append`, and persists updated
/// `metadata` via `MemoryStore::update`.
///
/// Callers with HTTP webhook dispatch state (e.g. `daemon_runtime`) can iterate
/// `report.events` to fire `dispatch_event_postgres`.
///
/// # Errors
/// Propagates `MemoryStore` read/update errors.
#[cfg(feature = "sal")]
pub async fn execute_review_due_sweep_sal(
    store: &dyn ai_memory_sal::MemoryStore,
    now: DateTime<Utc>,
    config: &ReviewDueSweepConfig,
) -> anyhow::Result<ReviewDueSweepReport> {
    let admin =
        ai_memory_sal::CallerContext::for_admin(crate::identity::sentinels::DAEMON_PRINCIPAL);
    let now_canon = canonical_notified_at(now).unwrap_or_else(|_| now.to_rfc3339());
    let mut filter = ai_memory_sal::Filter::default();
    filter.review_due_before = Some(now_canon);
    filter.limit = config.max_per_cycle.saturating_mul(4).max(200);
    let mut candidates = store
        .list(&admin, &filter)
        .await
        .map_err(|e| anyhow::anyhow!("review_due SAL list failed: {e}"))?;

    let report = run_review_due_sweep(&mut candidates, now, config, |_ev| -> Result<(), String> {
        Ok(())
    });

    if !config.dry_run {
        for ev in &report.events {
            if let Some(ref owner) = ev.owner_agent_id {
                let task_id = review_due_a2a_task_id(&ev.memory_id);
                let task_row = ai_memory_sal::sal_a2a::A2aTaskRow {
                    id: task_id.clone(),
                    context_id: format!("review_due:{}", ev.namespace),
                    agent_id: owner.clone(),
                    state: "working".to_string(),
                    status_timestamp: ev.notified_at.clone(),
                    history: serde_json::Value::Array(Vec::new()),
                    artifacts: serde_json::Value::Array(Vec::new()),
                    metadata: serde_json::json!({}),
                    created_at: ev.notified_at.clone(),
                    updated_at: ev.notified_at.clone(),
                };
                // Ignore duplicate-key when task already exists for this memory.
                let _ = store.a2a_task_insert(&task_row).await;
                let delivery = ai_memory_sal::sal_a2a::NewA2aDeliveryEvent {
                    message_id: format!("review-due:{}:{}", ev.memory_id, ev.review_due_at),
                    task_id,
                    recipient_agent_id: owner.clone(),
                    namespace: ev.namespace.clone(),
                    event_kind: ai_memory_sal::sal_a2a::A2aDeliveryEventKind::TaskUpdated,
                    created_at: ev.notified_at.clone(),
                };
                if let Err(e) = store.a2a_delivery_append(&delivery).await {
                    tracing::debug!(
                        memory_id = %ev.memory_id,
                        error = %e,
                        "review_due: SAL a2a_delivery_append skipped"
                    );
                }
            }
        }
        let mut mutated_ids: std::collections::HashSet<&str> =
            report.events.iter().map(|e| e.memory_id.as_str()).collect();
        for id in &report.cleared_memory_ids {
            mutated_ids.insert(id.as_str());
        }
        for mem in &candidates {
            if mutated_ids.contains(mem.id.as_str()) {
                let patch = ai_memory_sal::UpdatePatch {
                    metadata: Some(mem.metadata.clone()),
                    ..ai_memory_sal::UpdatePatch::default()
                };
                store
                    .update(&admin, &mem.id, patch)
                    .await
                    .map_err(|e| anyhow::anyhow!("review_due SAL metadata persist failed: {e}"))?;
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
#[path = "review_due_tests.rs"]
mod tests;
