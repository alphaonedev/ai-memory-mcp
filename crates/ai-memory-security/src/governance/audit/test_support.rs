// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Narrow `test-support` seam for integration tests moved out of
//! `governance::audit` (#10749 Phase 3c).

use anyhow::Result;

use super::{ForensicTailUnreadable, RollbackWire, WitnessDualHead};

pub fn emit_forensic_sink_unavailable_on(
    conn: &rusqlite::Connection,
    err: &ForensicTailUnreadable,
    day: &str,
) -> Result<bool> {
    super::tail::emit_forensic_sink_unavailable_on(conn, err, day)
}

#[must_use]
pub fn witness_resolution_json(
    dual: &WitnessDualHead,
    rollback: Option<RollbackWire>,
    db_id: Option<String>,
) -> String {
    super::roles::witness_resolution_json(dual, rollback, db_id)
}

#[must_use]
pub fn scan_head_anchor_log_is_budget_exceeded_no_tail(db_id: Option<&str>) -> bool {
    matches!(
        super::rollback::scan_head_anchor_log(db_id),
        super::rollback::AnchorScan::BudgetExceeded { tail_high: None }
    )
}
