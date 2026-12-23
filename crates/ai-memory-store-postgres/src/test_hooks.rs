// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Test-only hook slots so root's `#[cfg(test)]` fault/clock harnesses
//! (`recover::in_tx_fault`, `recover::durability`, `eval_clock`) drive the
//! extracted `ai-memory-store-postgres` crate without adding any environment
//! variable reads or production runtime hooks to shipped artifacts.

use std::sync::OnceLock;

use chrono::{DateTime, Utc};

type InTxFaultHook = fn(&str);
type FailBeforeSignedCommitHook = fn(&str) -> bool;
type EvalClockAtHook = fn(DateTime<Utc>) -> DateTime<Utc>;
type EvalClockPgNowSqlHook = fn() -> String;

static IN_TX_FAULT_HOOK: OnceLock<InTxFaultHook> = OnceLock::new();
static FAIL_BEFORE_SIGNED_COMMIT_HOOK: OnceLock<FailBeforeSignedCommitHook> = OnceLock::new();
static INJECTED_BEFORE_SIGNED_COMMIT_MSG: OnceLock<&'static str> = OnceLock::new();
static EVAL_CLOCK_AT_HOOK: OnceLock<EvalClockAtHook> = OnceLock::new();
static EVAL_CLOCK_PG_NOW_SQL_HOOK: OnceLock<EvalClockPgNowSqlHook> = OnceLock::new();

/// Install the `#3152` in-transaction fault hook (first-writer-wins).
pub fn set_in_tx_fault_hook(hook: InTxFaultHook) {
    let _ = IN_TX_FAULT_HOOK.set(hook);
}

/// Invoke the `#3152` in-transaction fault point if installed.
pub fn patched_before_lifecycle(id: &str) {
    if let Some(hook) = IN_TX_FAULT_HOOK.get() {
        hook(id);
    }
}

/// Install the `#7029` (H1) fail-before-signed-commit hook (first-writer-wins).
pub fn set_fail_before_signed_commit_hook(hook: FailBeforeSignedCommitHook, msg: &'static str) {
    let _ = INJECTED_BEFORE_SIGNED_COMMIT_MSG.set(msg);
    let _ = FAIL_BEFORE_SIGNED_COMMIT_HOOK.set(hook);
}

/// Evaluate the `#7029` (H1) fail-before-signed-commit decision if installed.
#[must_use]
pub fn fail_before_signed_commit_decision(memory_id: &str) -> bool {
    FAIL_BEFORE_SIGNED_COMMIT_HOOK
        .get()
        .is_some_and(|hook| hook(memory_id))
}

/// Detail message paired with [`fail_before_signed_commit_decision`].
#[must_use]
pub fn injected_before_signed_commit_msg() -> &'static str {
    INJECTED_BEFORE_SIGNED_COMMIT_MSG
        .get()
        .copied()
        .unwrap_or("injected before signed commit")
}

/// Install the `#7103` (H2) eval clock hooks (first-writer-wins).
pub fn set_eval_clock_hooks(at_hook: EvalClockAtHook, pg_now_sql_hook: EvalClockPgNowSqlHook) {
    let _ = EVAL_CLOCK_AT_HOOK.set(at_hook);
    let _ = EVAL_CLOCK_PG_NOW_SQL_HOOK.set(pg_now_sql_hook);
}

/// Derive an evaluation cutoff through the installed test clock hook, or real
/// time when unset.
#[must_use]
pub fn eval_clock_at(real: DateTime<Utc>) -> DateTime<Utc> {
    EVAL_CLOCK_AT_HOOK.get().map_or(real, |hook| hook(real))
}

/// Return the SQL `NOW()` expression through the installed test clock hook, or
/// `"NOW()"` when unset.
#[must_use]
pub fn eval_clock_pg_now_sql() -> String {
    EVAL_CLOCK_PG_NOW_SQL_HOOK
        .get()
        .map_or_else(|| "NOW()".to_string(), |hook| hook())
}
