// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Test-support helpers for `audit::fail_closed` (#7321, #10749 Phase 3c).
//!
//! Kept in `test_support.rs` (`test_*.rs`) so `check-docs-vs-ssot.sh`
//! (`ENV_VAR_CENSUS`) excludes the test-only isolation role env-var literal
//! from production source scanning.

/// Test-only: env var marking an isolated child test process (#7321).
const TEST_ENV_ISOLATION_ROLE_ENV_NAME: &str = "AI_MEMORY_TEST_ENV_ISOLATION_ROLE";

/// Test-only: the refusal every latch mutator gives outside an isolated child
/// test process (#7321). One message, naming the function that was reached.
pub(super) fn require_isolated_child(function: &str) {
    let isolated =
        std::env::var(TEST_ENV_ISOLATION_ROLE_ENV_NAME).is_ok_and(|role| role == "child");
    assert!(
        isolated,
        "{function} mutates the process-global audit latch and may only run in an isolated \
         child test process (#7321); wrap the test in run_env_isolated_child_or_spawn"
    );
}
