// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Per-tool request schemas and `McpTool` implementations for `memory_signal_*`.

use crate::mcp::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

// --- per-tool McpTool impls (v0.8.0 Pillar 1, #1709) ---

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_signal_send`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct SignalSendRequest {
    pub namespace: String,

    /// Optional and **IGNORED** for authorship (#2996 / #10786): authorship is
    /// resolved server-side from the signing keypair's own `agent_id` (or the
    /// durable process identity when no keypair is loaded), so a caller can
    /// never forge `from_agent`. Omit this field (on HTTP forwarding #8496, a
    /// mismatching value is refused).
    #[serde(default)]
    pub from_agent: Option<String>,

    pub subject: String,

    /// Recipient agent id. Omit for a namespace-wide broadcast.
    #[serde(default)]
    pub to_agent: Option<String>,

    #[serde(default)]
    pub body: Value,

    /// Signal kind (`authorize` / `notify` / `request` / `response` /
    /// `broadcast`). Defaults to `notify`.
    #[serde(default)]
    #[schemars(schema_with = "crate::mcp::schema_enum::signal_type_optional")]
    pub signal_type: Option<String>,

    /// Threads a `response` back onto its `request` signal id.
    #[serde(default)]
    pub in_reply_to: Option<String>,

    /// Correlation id grouping a thread of signals.
    #[serde(default)]
    pub correlation_id: Option<String>,

    /// JSON array of related signal / memory ids.
    #[serde(default)]
    pub reference_ids: Value,

    // #3011 — wire `signals.expires_at`. The doc comment must NOT be a `///`
    // one: schemars turns a `#`-leading doc line into a JSON-Schema `title`
    // (not a `description`), and the wire trimmer strips `description` but not
    // property `title`, so a `///` here would leak a truncated fragment onto
    // the public tools/list surface. Use `#[schemars(description = ...)]` so a
    // clean description is emitted and then trimmed off the bare wire.
    #[schemars(description = "Optional retention TTL in seconds. When set, the \
                             signal expires at now + ttl_secs and the gc pruner \
                             reaps it once past.")]
    #[serde(default)]
    pub ttl_secs: Option<i64>,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_signal_read`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct SignalReadRequest {
    pub id: String,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_signal_inbox`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct SignalInboxRequest {
    pub namespace: String,

    /// Recipient agent id. When set, returns direct messages to this agent
    /// plus namespace broadcasts; when omitted, returns every signal in the
    /// namespace.
    #[serde(default)]
    pub to_agent: Option<String>,

    #[schemars(
        description = "When true, return only unread signals (read_at IS NULL). Acknowledged signals remain excluded."
    )]
    #[serde(default)]
    pub unread_only: Option<bool>,

    #[serde(default)]
    pub limit: Option<i64>,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_signal_thread`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct SignalThreadRequest {
    pub correlation_id: String,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_signal_ack`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct SignalAckRequest {
    pub id: String,
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_signal_send`.
#[allow(dead_code)]
pub struct SignalSendTool;

impl McpTool for SignalSendTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_SIGNAL_SEND
    }
    fn description() -> &'static str {
        "Send a typed, optionally Ed25519-signed inter-agent signal (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): create a signal; self-signed when a signing keypair is available."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<SignalSendRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_signal_read`.
#[allow(dead_code)]
pub struct SignalReadTool;

impl McpTool for SignalReadTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_SIGNAL_READ
    }
    fn description() -> &'static str {
        "Read one signal by id, mark it read, and report verify status (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): fetch a signal, stamp read_at, and verify its Ed25519 signature."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<SignalReadRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_signal_inbox`.
#[allow(dead_code)]
pub struct SignalInboxTool;

impl McpTool for SignalInboxTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_SIGNAL_INBOX
    }
    fn description() -> &'static str {
        "List UNACKED signals for a namespace/recipient — direct + broadcast (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): the recipient inbox — direct messages plus namespace broadcasts, \
         newest-first. #3171: UNACKED ONLY (`acknowledged_at IS NULL`); an acked signal never \
         reappears here — read it back with memory_signal_thread or memory_signal_read. \
         #10785: set `unread_only: true` to exclude signals already stamped with `read_at`."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<SignalInboxRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_signal_thread`.
#[allow(dead_code)]
pub struct SignalThreadTool;

impl McpTool for SignalThreadTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_SIGNAL_THREAD
    }
    fn description() -> &'static str {
        "List a signal correlation thread, oldest-first (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): return every signal sharing a correlation_id in thread order."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<SignalThreadRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_signal_ack`.
#[allow(dead_code)]
pub struct SignalAckTool;

impl McpTool for SignalAckTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_SIGNAL_ACK
    }
    fn description() -> &'static str {
        "Acknowledge a signal by id (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): stamp acknowledged_at on a signal; reports whether this call set it."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<SignalAckRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}
