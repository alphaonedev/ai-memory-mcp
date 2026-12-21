// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 webhook delivery-audit stage enum lifted from
//! `src/subscriptions/audit_status.rs` so `metrics` (L1) registers labels
//! without an upward edge into `subscriptions` (L4).
//!
//! `src/subscriptions/audit_status.rs` retains a `pub use` shim.

/// Which bookkeeping step failed during webhook delivery audit settlement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditStage {
    /// `Connection::open` on the daemon database failed, so neither the
    /// status row nor the dispatch counters could be touched.
    Open,
    /// The `subscription_events.delivery_status` UPDATE errored.
    StatusUpdate,
    /// The status UPDATE ran but matched NO row: the `pending` audit row
    /// this delivery was supposed to settle does not exist (its INSERT
    /// failed earlier, or the row was pruned). Distinct from an error —
    /// the database is fine; the history has a hole.
    StatusNoRow,
    /// The `subscriptions` dispatch/failure counter UPDATE errored.
    DispatchCounter,
}

impl AuditStage {
    /// Every stage, for pre-touching the labelled metric family.
    pub const ALL: [Self; 4] = [
        Self::Open,
        Self::StatusUpdate,
        Self::StatusNoRow,
        Self::DispatchCounter,
    ];

    /// Stable label / JSON spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::StatusUpdate => "status_update",
            Self::StatusNoRow => "status_no_row",
            Self::DispatchCounter => "dispatch_counter",
        }
    }

    pub(crate) const fn slot(self) -> usize {
        match self {
            Self::Open => 0,
            Self::StatusUpdate => 1,
            Self::StatusNoRow => 2,
            Self::DispatchCounter => 3,
        }
    }
}
