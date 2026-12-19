// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 (`ai-memory-core`) math, timestamp, string, canonicalization, and
//! validation helpers lifted from `store-sqlite` so both storage backends and
//! higher layers share a single dependency-free source of truth.
//!
//! Zero SQL, zero `rusqlite`/`sqlx`/`axum`/`tokio`, zero L1+ imports.

use std::collections::HashSet;

use chrono::{DateTime, Duration, SecondsFormat, SubsecRound, Timelike, Utc};
use serde_json::Value;

use crate::models::ActionState;
use crate::models::vocab::{
    A2A_ACTIVE_TASK_MAX_AGE_SECS, FIND_PATHS_MAX_PREFIXES, LINEAGE_MAX_DEPTH, META_KEY_WHY_TRACE,
    SOFT_LOSER_SCORE_FACTOR,
};

/// Current UTC instant truncated to microsecond precision for SQLite/Postgres
/// round-trip parity (#8542).
#[must_use]
pub fn utc_now_micros() -> DateTime<Utc> {
    Utc::now().trunc_subsecs(6)
}

/// Format `ts` with exact microsecond UTC precision (`...Z`).
#[must_use]
pub fn format_utc_micros(ts: DateTime<Utc>) -> String {
    ts.trunc_subsecs(6)
        .to_rfc3339_opts(SecondsFormat::Micros, true)
}

/// Truncate a UTC timestamp to microsecond precision (floor).
#[must_use]
pub fn truncate_to_microseconds(t: DateTime<Utc>) -> DateTime<Utc> {
    let micros = t.nanosecond() / 1_000;
    t.with_nanosecond(micros * 1_000).unwrap_or(t)
}

/// RFC 3339 (millisecond, `Z`) cutoff before which an active A2A task is
/// abandoned, relative to `now`.
#[must_use]
pub fn abandoned_cutoff(now: DateTime<Utc>) -> String {
    (now - Duration::seconds(A2A_ACTIVE_TASK_MAX_AGE_SECS))
        .to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Keep only A2A history entries whose inbox memory is still linked to the
/// task. Entries without a readable `memoryId` are dropped (fail closed).
#[must_use]
pub fn filter_linked_history(history: &Value, linked: &HashSet<String>) -> Value {
    let kept = history
        .as_array()
        .map(|entries| {
            entries
                .iter()
                .filter(|e| {
                    e.get("memoryId")
                        .and_then(Value::as_str)
                        .is_some_and(|m| linked.contains(m))
                })
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Value::Array(kept)
}

/// Clamp an optional subtree decontamination depth into `1..=LINEAGE_MAX_DEPTH`.
#[must_use]
pub fn clamp_subtree_depth(max_depth: Option<usize>) -> usize {
    max_depth
        .filter(|&d| d >= 1)
        .unwrap_or(LINEAGE_MAX_DEPTH)
        .min(LINEAGE_MAX_DEPTH)
}

/// Shared error text for a negative `after_seq` request.
#[must_use]
pub fn negative_after_seq_detail(after_seq: i64) -> String {
    format!("after_seq must be >= 0, got {after_seq}")
}

/// Maximum page size for `sync_seq` walks.
pub const SEQ_PAGE_LIMIT_MAX: usize = 10_000;

/// Clamp a `sync_seq` walk page limit into `1..=SEQ_PAGE_LIMIT_MAX`.
#[must_use]
pub fn clamp_seq_limit(limit: usize) -> usize {
    limit.clamp(1, SEQ_PAGE_LIMIT_MAX)
}

/// `true` when `metadata.why_trace` is present and non-blank.
#[must_use]
pub fn why_trace_present(metadata: &Value) -> bool {
    metadata
        .get(META_KEY_WHY_TRACE)
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

/// Multiplicative recall-score penalty for a contradiction-conserved soft loser.
#[must_use]
pub fn soft_loser_penalty(metadata: &Value) -> f64 {
    let loser = metadata
        .get(crate::models::field_names::CONTRADICTION_SOFT_LOSER)
        .and_then(Value::as_bool)
        == Some(true);
    if loser { SOFT_LOSER_SCORE_FACTOR } else { 1.0 }
}

/// Operator-facing error detail for a non-BLOB `encrypted_envelope` column.
#[must_use]
pub(crate) fn malformed_envelope_detail(kind: &str) -> String {
    format!("encrypted_envelope holds a non-BLOB {kind} value (corrupt or tampered row)")
}

/// Operator-facing refusal detail when `find_paths` exceeds its prefix budget.
#[must_use]
pub fn find_paths_budget_exceeded_message() -> String {
    format!(
        "path traversal exceeded the materialised-prefix budget \
         (FIND_PATHS_MAX_PREFIXES={FIND_PATHS_MAX_PREFIXES}); narrow the request \
         (lower max_depth, or choose a less densely connected source/target pair)"
    )
}

/// Operator-facing error detail when `swarm_rewind` cannot find its root row.
#[must_use]
pub(crate) fn rewind_root_not_found(root_id: &str) -> String {
    format!("swarm_rewind: root memory {root_id} not found")
}

/// Shared error text for an illegal action state transition.
#[must_use]
pub fn illegal_transition_detail(from: ActionState, to: ActionState) -> String {
    format!(
        "illegal action transition: {} -> {}",
        from.as_str(),
        to.as_str()
    )
}
