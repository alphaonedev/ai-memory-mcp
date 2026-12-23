// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::ledger::*;

/// #2588 — per-row detail is bounded, but the COUNTERS never are: the
/// summary must report every rejection even when most detail lines were
/// suppressed, or the log would understate the loss.
#[test]
fn per_row_logging_is_bounded_but_counters_are_not() {
    let n = BULK_ROW_LOG_LIMIT * 3;
    let mut l = BulkLedger::new(n);
    for i in 0..n {
        l.reject(i, "create", "title cannot be empty");
    }
    assert_eq!(l.rejected(), n, "every rejection is counted");
    assert_eq!(l.logged, n, "and every one is accounted for");
    assert_eq!(l.errors.len(), n, "and every one reaches the caller");
}
