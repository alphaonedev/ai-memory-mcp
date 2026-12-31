// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10813 (v1.1.0, CV-A3 Option B) — content-free delivery event DTOs for the
//! A2A SSE push plane (`GET /api/v1/a2a/stream`).
//!
//! Delivery events carry routing identifiers and a monotonic sequence cursor
//! (`seq`) ONLY — never message content, titles, or payloads.

use serde::{Deserialize, Serialize};

/// Default page limit when replaying delivery events from `a2a_delivery_events`.
pub const A2A_DELIVERY_DEFAULT_LIMIT: usize = 100;
/// Hard ceiling on a single delivery-event replay batch.
pub const A2A_DELIVERY_MAX_LIMIT: usize = 500;
/// Default bounded retention window (number of most recent events retained).
pub const A2A_DELIVERY_DEFAULT_RETENTION: i64 = 10_000;

/// Kind of content-free A2A delivery event recorded in `a2a_delivery_events`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum A2aDeliveryEventKind {
    /// A new message was delivered to the recipient's inbox and linked to a task.
    MessageDelivered,
    /// A task state changed (e.g. completed, canceled, failed).
    TaskUpdated,
    /// A delivery event was acknowledged by the recipient.
    MessageAcknowledged,
}

impl A2aDeliveryEventKind {
    /// Stable wire/database text representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MessageDelivered => "message_delivered",
            Self::TaskUpdated => "task_updated",
            Self::MessageAcknowledged => "message_acknowledged",
        }
    }

    /// Parse a stored database string back into a typed kind.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "message_delivered" => Some(Self::MessageDelivered),
            "task_updated" => Some(Self::TaskUpdated),
            "message_acknowledged" => Some(Self::MessageAcknowledged),
            _ => None,
        }
    }
}

/// Content-free input passed to `a2a_delivery_append`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewA2aDeliveryEvent {
    /// A2A `messageId` (identifier only, never message body).
    pub message_id: String,
    /// Owning `a2a_tasks.id` (FK with `ON DELETE CASCADE`).
    pub task_id: String,
    /// Authenticated recipient agent id for strict stream isolation.
    pub recipient_agent_id: String,
    /// Target namespace (e.g. `default`).
    pub namespace: String,
    /// Event kind wire string (`message_delivered`, `task_updated`, etc.).
    pub event_kind: A2aDeliveryEventKind,
    /// RFC 3339 UTC timestamp.
    pub created_at: String,
}

/// One persisted, content-free delivery event row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A2aDeliveryEvent {
    /// Monotonic server-assigned sequence number (SSE `id:`).
    pub seq: i64,
    /// A2A `messageId`.
    pub message_id: String,
    /// Owning `a2a_tasks.id`.
    pub task_id: String,
    /// Authenticated recipient agent id.
    pub recipient_agent_id: String,
    /// Namespace containing the event.
    pub namespace: String,
    /// Event kind string.
    pub event_kind: String,
    /// RFC 3339 UTC timestamp.
    pub created_at: String,
}

/// One replay page returned by `a2a_delivery_query_since`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct A2aDeliveryPage {
    /// Events strictly after `since_seq` belonging to the caller, ascending by `seq`.
    pub events: Vec<A2aDeliveryEvent>,
    /// Lowest retained sequence watermark (`0` when nothing has been evicted).
    pub min_retained_seq: i64,
    /// `true` when the caller's cursor was older than `min_retained_seq`
    /// (`since_seq < min_retained_seq`), indicating evicted events may have been missed.
    pub lagged: bool,
}
