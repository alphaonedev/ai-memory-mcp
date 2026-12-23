// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Test-only hook slots so root's `#[cfg(test)]` fault/clock harnesses
//! (`recover::in_tx_fault`, `recover::durability`, `eval_clock`) drive the
//! extracted `ai-memory-store-sqlite` crate without adding any environment
//! variable reads or production runtime hooks to shipped artifacts.

use std::sync::OnceLock;

use chrono::{DateTime, Utc};

type InTxFaultHook = fn(&str);
type FailBeforeSignedCommitHook = fn(&str) -> bool;
type EvalClockAtHook = fn(DateTime<Utc>) -> DateTime<Utc>;

/// Combined first-writer-wins hook bundle held in the single `IN_TX_FAULT_HOOK`
/// `OnceLock` slot (zero extra statics).
#[derive(Clone, Copy, Default)]
pub struct SqliteTestHooks {
    pub in_tx_fault: Option<InTxFaultHook>,
    pub fail_before_signed_commit: Option<(FailBeforeSignedCommitHook, &'static str)>,
    pub eval_clock_at: Option<EvalClockAtHook>,
}

static IN_TX_FAULT_HOOK: OnceLock<SqliteTestHooks> = OnceLock::new();

/// Install the combined SQLite test-only hooks (first-writer-wins).
pub fn set_sqlite_test_hooks(hooks: SqliteTestHooks) {
    let _ = IN_TX_FAULT_HOOK.set(hooks);
}

/// Install the `#3152` in-transaction fault hook (first-writer-wins).
pub fn set_in_tx_fault_hook(hook: InTxFaultHook) {
    set_sqlite_test_hooks(SqliteTestHooks {
        in_tx_fault: Some(hook),
        ..SqliteTestHooks::default()
    });
}

/// Invoke the `#3152` in-transaction fault point if installed.
pub fn patched_before_lifecycle(id: &str) {
    if let Some(hook) = IN_TX_FAULT_HOOK.get().and_then(|h| h.in_tx_fault) {
        hook(id);
    }
}

/// Install the `#7029` (H1) fail-before-signed-commit hook (first-writer-wins).
pub fn set_fail_before_signed_commit_hook(hook: FailBeforeSignedCommitHook, msg: &'static str) {
    set_sqlite_test_hooks(SqliteTestHooks {
        fail_before_signed_commit: Some((hook, msg)),
        ..SqliteTestHooks::default()
    });
}

/// Evaluate the `#7029` (H1) fail-before-signed-commit decision if installed.
#[must_use]
pub fn fail_before_signed_commit_decision(memory_id: &str) -> bool {
    IN_TX_FAULT_HOOK
        .get()
        .and_then(|h| h.fail_before_signed_commit)
        .is_some_and(|(hook, _)| hook(memory_id))
}

/// Detail message paired with [`fail_before_signed_commit_decision`].
#[must_use]
pub fn injected_before_signed_commit_msg() -> &'static str {
    IN_TX_FAULT_HOOK
        .get()
        .and_then(|h| h.fail_before_signed_commit)
        .map_or("injected before signed commit", |(_, msg)| msg)
}

/// Install the `#7103` (H2) eval clock hook (first-writer-wins).
pub fn set_eval_clock_at_hook(hook: EvalClockAtHook) {
    set_sqlite_test_hooks(SqliteTestHooks {
        eval_clock_at: Some(hook),
        ..SqliteTestHooks::default()
    });
}

/// Derive an evaluation cutoff through the installed test clock hook, or real
/// time when unset.
#[must_use]
pub fn eval_clock_at(real: DateTime<Utc>) -> DateTime<Utc> {
    IN_TX_FAULT_HOOK
        .get()
        .and_then(|h| h.eval_clock_at)
        .map_or(real, |hook| hook(real))
}
