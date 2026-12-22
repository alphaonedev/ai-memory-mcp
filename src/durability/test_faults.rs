// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L0 test-only fault-injection seam for `#7029` (H1), lifted out of
//! `crate::recover::durability` so `storage` (L3) and `store` (L3) depend
//! downward on `durability` (L0) instead of upward on `recover` (L4).

/// #7029 H1: fail matching captures before their signed-event append.
/// The helper and its callsites exist only in the private library test harness.
/// Exact IDs (trimmed, nonempty) isolate faults from unrelated healthy writes.
const ENV_FAIL_BEFORE_SIGNED_COMMIT: &str = "AI_MEMORY_TEST_FAIL_BEFORE_SIGNED_COMMIT";

pub(crate) const INJECTED_BEFORE_SIGNED_COMMIT_MSG: &str = "injected before signed commit";

pub(crate) fn fail_before_signed_commit_decision(memory_id: &str) -> bool {
    std::env::var(ENV_FAIL_BEFORE_SIGNED_COMMIT)
        .is_ok_and(|value| !value.trim().is_empty() && value.trim() == memory_id)
}
