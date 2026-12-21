// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L0 digest-only notification event DTO (lifted from `src/write_events.rs`
//! so `store` (L3) names it without an upward type dependency on L4).

/// [`Self::content`] is the notification BODY. It is passed in so the
/// emitter can DIGEST it, and it is the only place a body is ever
/// handed to this module: neither the wake frame nor the webhook
/// details block can carry it, because neither struct has a field for
/// it. That is the control — "never the body" is a property of the
/// types, not of every call site remembering.
#[derive(Debug, Clone, Copy)]
pub struct AgentNotified<'a> {
    /// Inbox owner the notification was delivered to.
    pub recipient_agent_id: &'a str,
    /// Authenticated sender, as resolved by the originating surface.
    pub sender_agent_id: &'a str,
    /// Id of the durable inbox row that was just committed.
    pub inbox_row_id: &'a str,
    /// Namespace the row landed in (`_messages/<agent>` on the MCP
    /// lane, `_inbox/<agent>` on the SAL lane).
    pub namespace: &'a str,
    /// The notification body — digested here, never emitted.
    pub content: &'a str,
}
