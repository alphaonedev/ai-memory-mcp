// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10817` (v1.1.0) — pure `review_due_at` metadata contract, `WriteClock`
//! validator, eligibility filter, and idempotent notification-stamp helpers for
//! proactive parked-note review triggers.
//!
//! Designed so both the optional metadata contract today and a future additive
//! `memories.review_due_at` column share one canonical validation and
//! re-arming rule:
//!
//! - Only live, non-terminal states (`Open`, `Active`, `Blocked`) are eligible.
//! - Frozen forensic/audit states (`Tombstoned`, `Quarantined`, `Contaminated`)
//!   are suppressed strictly read-only — their metadata is never mutated.
//! - Non-forensic terminal states (`Done`, `Abandoned`) and expired live rows
//!   are suppressed and may have stale notification markers cleared.
//! - Non-null non-string or blank `review_due_at` values fail closed as
//!   [`WriteClockError`] (counted under `invalid_due_at`).
//! - Notification is idempotent per canonical `review_due_at` instant via
//!   `metadata.review_notified_for` (canonicalized before comparison so `Z` vs
//!   `+00:00` match) + `metadata.review_notified_at`.

use chrono::{DateTime, Utc};
use serde_json::{Map, Value};

use crate::models::memory::{LifecycleState, Memory};
use crate::models::write_clock::{WriteClock, WriteClockError};

/// Metadata key holding the optional RFC 3339 parked-note review timestamp.
pub const META_REVIEW_DUE_AT: &str = "review_due_at";
/// Metadata key holding the canonical UTC timestamp of the last notification.
pub const META_REVIEW_NOTIFIED_AT: &str = "review_notified_at";
/// Metadata key holding the canonical `review_due_at` value already notified.
pub const META_REVIEW_NOTIFIED_FOR: &str = "review_notified_for";
/// Webhook / A2A push event type emitted when a parked note passes review due.
/// Re-exported from the single SSOT in [`crate::models::config_defaults::webhook_events`].
pub const EVENT_MEMORY_REVIEW_DUE: &str =
    crate::models::config_defaults::webhook_events::MEMORY_REVIEW_DUE;
/// Default age threshold (7 days) after which an untouched `Blocked` note is
/// counted as stalled for `doctor` / `memory_session_start`.
pub const DEFAULT_STALLED_BLOCKED_AFTER_SECS: i64 = 7 * 24 * 3600;

/// Single-pass classification returned by [`evaluate_review_due`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReviewDueStatus {
    /// Terminal, security-hidden, or expired row.
    Ineligible,
    /// Eligible row without `metadata.review_due_at` (absent or JSON `null`).
    Absent,
    /// Eligible row whose valid `review_due_at` is still in the future.
    NotDue,
    /// Eligible overdue row already notified for this canonical instant.
    OverdueAlreadyNotified { canonical_due: String },
    /// Eligible overdue row requiring notification for `canonical_due`.
    Due { canonical_due: String },
}

/// Validate and canonicalize a caller-supplied `review_due_at` timestamp
/// through the shared [`WriteClock`] contract (RFC 3339, 0000..=9999,
/// 64-byte cap, leap-second folding, microsecond UTC truncation).
///
/// # Errors
///
/// Returns [`WriteClockError`] if `raw` is empty, overlong, malformed, or out
/// of the supported RFC 3339 year range.
pub fn validate_review_due_at(raw: &str) -> Result<String, WriteClockError> {
    Ok(WriteClock::from_caller(META_REVIEW_DUE_AT, raw)?.canonical())
}

/// Return `true` only for live, non-terminal lifecycle states eligible for
/// proactive review triggers (`Open`, `Active`, `Blocked`).
#[must_use]
pub const fn is_review_eligible_state(state: LifecycleState) -> bool {
    matches!(
        state,
        LifecycleState::Open | LifecycleState::Active | LifecycleState::Blocked
    )
}

/// Return `true` for frozen forensic/audit lifecycle states whose metadata
/// MUST NEVER be mutated by the sweep (`Tombstoned`, `Quarantined`,
/// `Contaminated`).
#[must_use]
pub const fn is_frozen_forensic_state(state: LifecycleState) -> bool {
    matches!(
        state,
        LifecycleState::Tombstoned | LifecycleState::Quarantined | LifecycleState::Contaminated
    )
}

/// Read `metadata.review_due_at` strictly:
/// - absent or JSON `null` -> `Ok(None)`
/// - non-empty string -> `Ok(Some(trimmed))`
/// - empty/whitespace string or non-string (`number`, `bool`, `object`, `array`)
///   -> `Err(WriteClockError::Unparseable)` (fail-closed)
///
/// # Errors
///
/// Returns [`WriteClockError::Unparseable`] for blank or non-string values.
pub fn read_review_due_at_strict(metadata: &Value) -> Result<Option<&str>, WriteClockError> {
    match metadata.get(META_REVIEW_DUE_AT) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Err(WriteClockError::Unparseable {
                    text: s.clone(),
                    reason: format!("{META_REVIEW_DUE_AT} must not be empty"),
                })
            } else {
                Ok(Some(trimmed))
            }
        }
        Some(other) => Err(WriteClockError::Unparseable {
            text: other.to_string(),
            reason: format!("{META_REVIEW_DUE_AT} must be an RFC 3339 string"),
        }),
    }
}

/// Return `true` when `metadata.review_due_at` is present and not JSON `null`
/// (including malformed/non-string values so suppression counts stay truthful).
#[must_use]
pub fn has_review_due_at_field(metadata: &Value) -> bool {
    metadata
        .get(META_REVIEW_DUE_AT)
        .is_some_and(|v| !v.is_null())
}

/// Read `metadata.review_due_at` when present as a non-empty string.
#[must_use]
pub fn read_review_due_at(metadata: &Value) -> Option<&str> {
    read_review_due_at_strict(metadata).ok().flatten()
}

/// Read `metadata.review_notified_for` when present as a non-empty string.
#[must_use]
pub fn read_review_notified_for(metadata: &Value) -> Option<&str> {
    metadata
        .get(META_REVIEW_NOTIFIED_FOR)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Canonicalize `metadata.review_notified_for` via [`WriteClock`] so equivalent
/// RFC 3339 spellings (e.g. `Z` vs `+00:00`) compare equal and do not
/// duplicate-fire. Malformed markers return `None`.
#[must_use]
pub fn canonical_review_notified_for(metadata: &Value) -> Option<String> {
    let raw = read_review_notified_for(metadata)?;
    WriteClock::from_caller(META_REVIEW_NOTIFIED_FOR, raw)
        .ok()
        .map(WriteClock::canonical)
}

/// Return `true` when `memory.expires_at` is present and already `<= now`.
#[must_use]
pub fn is_memory_expired(memory: &Memory, now: DateTime<Utc>) -> bool {
    memory
        .expires_at
        .as_deref()
        .is_some_and(|ts| DateTime::parse_from_rfc3339(ts).is_ok_and(|dt| dt.to_utc() <= now))
}

/// Single-pass evaluation of `memory`'s review-due status, parsing
/// `metadata.review_due_at` through [`WriteClock`] at most once.
///
/// # Errors
///
/// Returns [`WriteClockError`] when `metadata.review_due_at` is present and
/// non-null but blank, non-string, or invalid RFC 3339.
pub fn evaluate_review_due(
    memory: &Memory,
    now: DateTime<Utc>,
) -> Result<ReviewDueStatus, WriteClockError> {
    if !is_review_eligible_state(memory.lifecycle_state) || is_memory_expired(memory, now) {
        return Ok(ReviewDueStatus::Ineligible);
    }
    let Some(raw_due) = read_review_due_at_strict(&memory.metadata)? else {
        return Ok(ReviewDueStatus::Absent);
    };
    let clock = WriteClock::from_caller(META_REVIEW_DUE_AT, raw_due)?;
    if clock.instant() > now {
        return Ok(ReviewDueStatus::NotDue);
    }
    let canonical_due = clock.canonical();
    if canonical_review_notified_for(&memory.metadata).as_deref() == Some(canonical_due.as_str()) {
        return Ok(ReviewDueStatus::OverdueAlreadyNotified { canonical_due });
    }
    Ok(ReviewDueStatus::Due { canonical_due })
}

/// Evaluate whether `memory` has a valid `review_due_at <= now` that is
/// eligible for proactive review notification.
///
/// # Errors
///
/// Returns [`WriteClockError`] when `metadata.review_due_at` is present and
/// non-null but fails strict [`WriteClock`] validation.
pub fn due_review_timestamp(
    memory: &Memory,
    now: DateTime<Utc>,
) -> Result<Option<String>, WriteClockError> {
    match evaluate_review_due(memory, now)? {
        ReviewDueStatus::Due { canonical_due } => Ok(Some(canonical_due)),
        ReviewDueStatus::Ineligible
        | ReviewDueStatus::Absent
        | ReviewDueStatus::NotDue
        | ReviewDueStatus::OverdueAlreadyNotified { .. } => Ok(None),
    }
}

/// Return `true` when `memory` is eligible, live, and overdue (`review_due_at <= now`),
/// regardless of whether a notification has already been emitted.
///
/// # Errors
///
/// Returns [`WriteClockError`] when `metadata.review_due_at` is blank,
/// non-string, or malformed.
pub fn is_review_overdue(memory: &Memory, now: DateTime<Utc>) -> Result<bool, WriteClockError> {
    Ok(matches!(
        evaluate_review_due(memory, now)?,
        ReviewDueStatus::Due { .. } | ReviewDueStatus::OverdueAlreadyNotified { .. }
    ))
}

/// Return `true` when `memory` is live, in `LifecycleState::Blocked`, and
/// untouched (`now - updated_at >= stalled_after_secs`).
#[must_use]
pub fn is_stalled_blocked(memory: &Memory, now: DateTime<Utc>, stalled_after_secs: i64) -> bool {
    if memory.lifecycle_state != LifecycleState::Blocked || is_memory_expired(memory, now) {
        return false;
    }
    let Ok(updated) = DateTime::parse_from_rfc3339(&memory.updated_at) else {
        return false;
    };
    now.signed_duration_since(updated.to_utc()).num_seconds() >= stalled_after_secs.max(0)
}

/// Canonicalize `notified_at` through [`WriteClock`] without any raw fallback.
///
/// # Errors
///
/// Returns [`WriteClockError`] if `notified_at` falls outside the supported
/// RFC 3339 range.
pub fn canonical_notified_at(notified_at: DateTime<Utc>) -> Result<String, WriteClockError> {
    let shown = notified_at.to_rfc3339();
    Ok(WriteClock::from_instant(notified_at, META_REVIEW_NOTIFIED_AT, &shown)?.canonical())
}

/// Stamp idempotent notification markers on `metadata` for `canonical_due`.
///
/// Returns the canonical `review_notified_at` string written.
///
/// # Errors
///
/// Returns [`WriteClockError`] if `notified_at` cannot be canonicalized by
/// [`WriteClock`]; metadata is left untouched on error.
pub fn stamp_review_notified(
    metadata: &mut Value,
    canonical_due: &str,
    notified_at: DateTime<Utc>,
) -> Result<String, WriteClockError> {
    let notified_str = canonical_notified_at(notified_at)?;
    if !metadata.is_object() {
        *metadata = Value::Object(Map::new());
    }
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert(
            META_REVIEW_NOTIFIED_AT.to_string(),
            Value::String(notified_str.clone()),
        );
        obj.insert(
            META_REVIEW_NOTIFIED_FOR.to_string(),
            Value::String(canonical_due.to_string()),
        );
    }
    Ok(notified_str)
}

/// Remove `review_notified_at` and `review_notified_for` from `metadata`.
/// Returns `true` if any marker was present and removed.
pub fn clear_review_notified(metadata: &mut Value) -> bool {
    let Some(obj) = metadata.as_object_mut() else {
        return false;
    };
    let a = obj.remove(META_REVIEW_NOTIFIED_AT).is_some();
    let b = obj.remove(META_REVIEW_NOTIFIED_FOR).is_some();
    a || b
}
