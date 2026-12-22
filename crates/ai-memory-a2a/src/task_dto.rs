// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic A2A task row and history entry DTOs shared between
//! `ai-memory-a2a` and `ai-memory`'s SAL layer (#10749 Phase 3C Wave 0).

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One persisted A2A Task. `state` is the A2A `TaskState` wire string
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
