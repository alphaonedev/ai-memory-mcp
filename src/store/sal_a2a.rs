// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic A2A task persistence DTOs (`ai-memory-sal` L3 leaf).
//!
//! Zero `rusqlite`/`sqlx` dependencies; re-exported from `crate::storage::a2a_tasks`
//! so existing callers compile unchanged during Phase 3A.

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One persisted A2A Task. `state` is the A2A TaskState wire string
/// (`TASK_STATE_*`); `history` is the content-free entry array and
/// `artifacts` / `metadata` are the Task's JSON columns.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct A2aTaskRow {
    /// Task id (primary key, chosen by the server).
    pub id: String,
    /// A2A context id the task belongs to.
    pub context_id: String,
    /// The AUTHENTICATED agent that owns the task.
    pub agent_id: String,
    /// `TASK_STATE_*` wire string.
    pub state: String,
    /// RFC 3339 timestamp of the last state change.
    pub status_timestamp: String,
    /// JSON array of [`A2aHistoryEntry`] values (ids only, never content).
    pub history: Value,
    /// JSON array of the task's artifacts.
    pub artifacts: Value,
    /// JSON object of task metadata.
    pub metadata: Value,
    /// RFC 3339 creation timestamp.
    pub created_at: String,
    /// RFC 3339 timestamp of the last write (the `ListTasks` sort key).
    pub updated_at: String,
}

/// One content-free history entry: which message was exchanged and which
/// inbox memory holds its content. Serialised camelCase.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A2aHistoryEntry {
    /// The caller-chosen A2A `messageId`.
    pub message_id: String,
    /// The remote-chosen role label (`ROLE_USER` / `ROLE_AGENT`).
    pub role: String,
    /// The A2A `contextId` of the message.
    pub context_id: String,
    /// The A2A `taskId` of the message.
    pub task_id: String,
    /// Id of the inbox memory that holds the message content.
    pub memory_id: String,
}

/// Largest serialised size of one history entry.
pub const A2A_HISTORY_ENTRY_MAX_BYTES: usize = 2048;

impl A2aHistoryEntry {
    /// The entry as bounded JSON.
    ///
    /// # Errors
    ///
    /// Fails when the serialised entry exceeds [`A2A_HISTORY_ENTRY_MAX_BYTES`].
    pub fn to_bounded_json(&self) -> Result<String> {
        let text = serde_json::to_string(self)?;
        if text.len() > A2A_HISTORY_ENTRY_MAX_BYTES {
            return Err(anyhow!("a2a history entry exceeds its size bound"));
        }
        Ok(text)
    }
}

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
