// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pillar 13 (`#10874`): Pure Replay Nonce In-Flight Settling, Exponential
//! Auth-Failure Backoff, and Per-(Agent, Namespace) Quota Enforcement Kernel.
//!
//! Called directly by `ai-memory-security::identity::replay::nonce_cache_state`,
//! `ai-memory-http::auth_backoff`, and `ai-memory-security::quotas`.

/// Pure replay nonce `leave` step:
/// - Decrements active caller count saturating at `0` (zero underflow).
/// - Returns `(remaining_count, should_promote_to_claimed)` where
///   `should_promote_to_claimed == (remaining_count == 0)`.
#[must_use]
pub const fn evaluate_nonce_leave(current_in_flight: usize) -> (usize, bool) {
    let remaining = current_in_flight.saturating_sub(1);
    (remaining, remaining == 0)
}

/// Pure replay `has_other_in_flight` check:
/// returns `true` iff `in_flight_count > usize::from(caller_counted)`.
#[must_use]
pub const fn evaluate_has_other_in_flight(in_flight_count: usize, caller_counted: bool) -> bool {
    let threshold = if caller_counted { 1 } else { 0 };
    in_flight_count > threshold
}

/// Pure overflow-free exponential auth-failure backoff calculation in seconds:
/// `clamp(base_secs * 2^(min(failures_past_free, max_doublings)), 1, max_secs.max(1))`.
///
/// Guarantees:
/// 1. Shift amount is capped at `min(max_doublings, 63)` so `1u64 << shift` NEVER overflows.
/// 2. Saturating multiplication + upper clamp keeps result `<= max_secs.max(1)`.
/// 3. Lower floor guarantees result `>= 1` second (never 0-second spin bypass).
#[must_use]
pub const fn compute_auth_backoff_secs(
    failures_past_free: u32,
    base_secs: u64,
    max_doublings: u32,
    max_secs: u64,
) -> u64 {
    let cap_shift = if max_doublings > 63 {
        63
    } else {
        max_doublings
    };
    let shift = if failures_past_free > cap_shift {
        cap_shift
    } else {
        failures_past_free
    };
    let upper = if max_secs < 1 { 1 } else { max_secs };
    let mult = 1u64 << shift;
    let raw = base_secs.saturating_mul(mult);
    let clamped = if raw > upper { upper } else { raw };
    if clamped < 1 { 1 } else { clamped }
}

/// Pure fail-closed per-(agent, namespace) quota admission predicate:
/// - Negative `current_used`, negative `delta`, or negative `limit` ALWAYS refuse (`false`).
/// - Integer overflow on `current_used + delta` ALWAYS refuses (`false`).
/// - Admits iff `current_used + delta <= limit`.
#[must_use]
pub const fn evaluate_quota_admission(current_used: i64, delta: i64, limit: i64) -> bool {
    if current_used < 0 || delta < 0 || limit < 0 {
        return false;
    }
    match current_used.checked_add(delta) {
        Some(next) => next <= limit,
        None => false,
    }
}
