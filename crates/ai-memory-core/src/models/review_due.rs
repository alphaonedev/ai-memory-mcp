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
//!   Terminal / security-hidden states (`Done`, `Abandoned`, `Tombstoned`,
//!   `Quarantined`, `Contaminated`) are suppressed and clear stale notification
//!   markers.
//! - Expired memories (`expires_at <= now`) are suppressed.
//! - Notification is idempotent per canonical `review_due_at` instant via
//!   `metadata.review_notified_for` + `metadata.review_notified_at`; updating
//!   `review_due_at` to a new timestamp automatically re-arms the trigger.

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
pub const EVENT_MEMORY_REVIEW_DUE: &str = "memory_review_due";
/// Default age threshold (7 days) after which an untouched `Blocked` note is
/// counted as stalled for `doctor` / `memory_session_start`.
pub const DEFAULT_STALLED_BLOCKED_AFTER_SECS: i64 = 7 * 24 * 3600;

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

/// Read `metadata.review_due_at` when present as a non-empty string.
#[must_use]
pub fn read_review_due_at(metadata: &Value) -> Option<&str> {
    metadata
        .get(META_REVIEW_DUE_AT)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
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

/// Return `true` when `memory.expires_at` is present and already `<= now`.
#[must_use]
pub fn is_memory_expired(memory: &Memory, now: DateTime<Utc>) -> bool {
    memory
        .expires_at
        .as_deref()
        .is_some_and(|ts| DateTime::parse_from_rfc3339(ts).is_ok_and(|dt| dt.to_utc() <= now))
}

/// Evaluate whether `memory` has a valid `review_due_at <= now` that is
/// eligible for proactive review notification.
///
/// Returns:
/// - `Ok(None)` when absent, future, ineligible state, expired, or already
///   notified for the same canonical `review_due_at`.
/// - `Ok(Some(canonical_due))` when notification should fire.
///
/// # Errors
///
/// Returns [`WriteClockError`] when `metadata.review_due_at` is present but
/// fails [`WriteClock`] validation.
pub fn due_review_timestamp(
    memory: &Memory,
    now: DateTime<Utc>,
) -> Result<Option<String>, WriteClockError> {
    if !is_review_eligible_state(memory.lifecycle_state) || is_memory_expired(memory, now) {
        return Ok(None);
    }
    let Some(raw_due) = read_review_due_at(&memory.metadata) else {
        return Ok(None);
    };
    let clock = WriteClock::from_caller(META_REVIEW_DUE_AT, raw_due)?;
    if clock.instant() > now {
        return Ok(None);
    }
    let canonical = clock.canonical();
    if read_review_notified_for(&memory.metadata) == Some(canonical.as_str()) {
        return Ok(None);
    }
    Ok(Some(canonical))
}

/// Return `true` when `memory` is eligible, live, and overdue (`review_due_at <= now`),
/// regardless of whether a notification has already been emitted.
///
/// # Errors
///
/// Returns [`WriteClockError`] when `metadata.review_due_at` is malformed.
pub fn is_review_overdue(memory: &Memory, now: DateTime<Utc>) -> Result<bool, WriteClockError> {
    if !is_review_eligible_state(memory.lifecycle_state) || is_memory_expired(memory, now) {
        return Ok(false);
    }
    let Some(raw_due) = read_review_due_at(&memory.metadata) else {
        return Ok(false);
    };
    let clock = WriteClock::from_caller(META_REVIEW_DUE_AT, raw_due)?;
    Ok(clock.instant() <= now)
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

/// Stamp idempotent notification markers on `metadata` for `canonical_due`.
///
/// Returns the canonical `review_notified_at` string written.
#[must_use]
pub fn stamp_review_notified(
    metadata: &mut Value,
    canonical_due: &str,
    notified_at: DateTime<Utc>,
) -> String {
    let fallback = notified_at.to_rfc3339();
    let notified_str = WriteClock::from_instant(notified_at, META_REVIEW_NOTIFIED_AT, &fallback)
        .map_or(fallback, WriteClock::canonical);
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
    notified_str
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
