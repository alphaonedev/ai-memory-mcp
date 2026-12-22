// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic A2A task persistence DTOs (`ai-memory-sal` L3 leaf).
//!
//! Zero `rusqlite`/`sqlx` dependencies; re-exported from `crate::storage::a2a_tasks`
//! so existing callers compile unchanged during Phase 3A.

use serde_json::Value;

pub use ai_memory_a2a::{
    A2A_DELIVERY_DEFAULT_LIMIT, A2A_DELIVERY_DEFAULT_RETENTION, A2A_DELIVERY_MAX_LIMIT,
    A2A_HISTORY_ENTRY_MAX_BYTES, A2aDeliveryEvent, A2aDeliveryEventKind, A2aDeliveryPage,
    A2aHistoryEntry, A2aTaskRow, NewA2aDeliveryEvent,
};

/// Shared SQL query reading the single-row bounded-retention watermark for
/// `a2a_delivery_events` (identical on SQLite and PostgreSQL).
pub const SQL_SELECT_MIN_RETAINED_SEQ: &str =
    "SELECT min_retained_seq FROM a2a_delivery_meta WHERE singleton = 1";

/// `ListTasks` filter. `limit` is already clamped by the caller (1..=100).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct A2aTaskFilter {
    /// Only tasks in this context.
    pub context_id: Option<String>,
    /// Only tasks in this `TASK_STATE_*` state.
    pub state: Option<String>,
    /// RFC 3339 lower bound (exclusive) on `status_timestamp`.
    pub status_timestamp_after: Option<String>,
    /// Rows to skip.
    pub offset: usize,
    /// Page size (already clamped).
    pub limit: usize,
}

/// One page of `ListTasks` plus the total number of matching rows.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct A2aTaskPage {
    /// The rows of this page, newest update first.
    pub rows: Vec<A2aTaskRow>,
    /// Number of rows matching the filter across all pages.
    pub total: usize,
}

/// What a state transition writes together with the new state.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct A2aTaskUpdate {
    /// New `status_timestamp` (also the new `updated_at`).
    pub status_timestamp: String,
    /// `Some` appends one content-free entry to `history_json` and links its
    /// inbox memory to the task, in the same transaction.
    pub history_append: Option<A2aHistoryEntry>,
    /// `Some` appends one artifact to `artifacts_json`.
    pub artifact_append: Option<Value>,
}

/// Decode one JSON column. A corrupt column is an error, never replaced by a
/// default (a silent default would present fabricated state to the caller).
///
/// # Errors
///
/// Fails when `raw` is not valid JSON.
pub fn parse_json_column(raw: &str, column: &str) -> anyhow::Result<Value> {
    use anyhow::Context as _;
    serde_json::from_str(raw).with_context(|| format!("a2a_tasks.{column} holds corrupt JSON"))
}
