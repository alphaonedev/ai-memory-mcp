// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Private TTL/GC evaluation clock for `ai-memory-store-sqlite` (TEST-01).
//! Ordinary builds always use real time; no feature or public API exposes
//! any offset control.

use chrono::{DateTime, Utc};

#[cfg(test)]
const ENV_CLOCK_OFFSET_SECS: &str = "AI_MEMORY_TEST_CLOCK_OFFSET_SECS";

#[cfg(test)]
fn configured_shift(real: DateTime<Utc>) -> Option<DateTime<Utc>> {
    use chrono::Datelike as _;
    const FIRST_SUPPORTED_YEAR: i32 = 1;
    const LAST_SUPPORTED_YEAR: i32 = 9999;
    let seconds = std::env::var(ENV_CLOCK_OFFSET_SECS)
        .ok()?
        .trim()
        .parse::<i64>()
        .ok()?;
    let shifted = real.checked_add_signed(chrono::Duration::try_seconds(seconds)?)?;
    (FIRST_SUPPORTED_YEAR..=LAST_SUPPORTED_YEAR)
        .contains(&shifted.year())
        .then_some(shifted)
}

pub(crate) fn now() -> DateTime<Utc> {
    at(Utc::now())
}

pub(crate) fn at(real: DateTime<Utc>) -> DateTime<Utc> {
    #[cfg(test)]
    let real = configured_shift(real).unwrap_or(real);
    #[cfg(all(not(test), feature = "test-support"))]
    let real = crate::test_hooks::eval_clock_at(real);
    real
}
