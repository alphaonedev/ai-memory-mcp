// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Schema and `McpTool` metadata definitions for MCP `memory_update`.

use crate::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

// --- D1.6 (#987): per-tool McpTool impl for `memory_update` (lifecycle family) ---

/// v0.7.0 #972 D1.6 (#987) — request body for `memory_update`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct UpdateRequest {
    /// Memory ID.
    pub id: String,

    #[serde(default)]
    pub title: Option<String>,

    #[serde(default)]
    pub content: Option<String>,

    #[schemars(
        description = "#1974 patch: raw text appended to the end of current content (verbatim, no separator). Mutually exclusive with `content` and `content_replace_*`; empty is rejected."
    )]
    #[serde(default)]
    pub content_append: Option<String>,

    #[schemars(
        description = "#1974 patch: substring to replace in current content. MUST occur exactly once (0 or >1 matches → typed error, never a silent first-match). Requires `content_replace_to`; mutually exclusive with `content`/`content_append`."
    )]
    #[serde(default)]
    pub content_replace_from: Option<String>,

    #[schemars(
        description = "#1974 patch: replacement text for the unique `content_replace_from` match (may be empty = deletion). Requires `content_replace_from`."
    )]
    #[serde(default)]
    pub content_replace_to: Option<String>,

    #[serde(default)]
    pub tier: Option<String>,

    #[serde(default)]
    pub namespace: Option<String>,

    #[serde(default)]
    pub tags: Option<Vec<String>>,

    #[serde(default)]
    pub priority: Option<i64>,

    #[serde(default)]
    pub confidence: Option<f64>,

    /// RFC3339 or null to clear.
    #[serde(default)]
    pub expires_at: Option<String>,

    /// JSON metadata.
    ///
    /// **#1009 fix:** typed as `Map<String, Value>` (same as
    /// StoreRequest::metadata — emits `type: "object"` on the wire,
    /// aligns the implementation with the pinned F15 #859/#912 discovery
    /// contract).
    #[serde(default)]
    pub metadata: Option<serde_json::Map<String, Value>>,

    #[schemars(description = "#884 If-Match; mismatch → 409 envelope.")]
    #[serde(default)]
    pub expected_version: Option<i64>,

    #[schemars(
        description = "#888/#1600 'human'/'agent'=in-place; 'llm'/'hook'=archive+supersede; omitted derives from caller id (ai:* => agent)."
    )]
    #[serde(default)]
    pub edit_source: Option<String>,

    #[schemars(description = "#906 update source_uri.")]
    #[serde(default)]
    pub source_uri: Option<String>,

    #[schemars(
        description = "#1834 claim-bitemporal: close/move the claim's valid_until (RFC3339). valid_from is immutable."
    )]
    #[serde(default)]
    pub valid_until: Option<String>,

    #[schemars(
        description = "#1709 Pillar-2 lifecycle transition target (open|active|blocked|done|abandoned). Illegal transitions are rejected; terminals go nowhere."
    )]
    #[serde(default)]
    pub lifecycle_state: Option<String>,

    #[schemars(
        description = "Authority origin (operator_directive|verified_evidence|agent_inference|peer_agent|external_untrusted)"
    )]
    #[serde(default)]
    pub authority_origin: Option<String>,

    #[schemars(
        description = "Full-replacement falsifiers (max 16 objects: {condition, evidence_kind?, check_uri?, status?, source_ref?})"
    )]
    #[serde(default)]
    pub falsifiers: Option<Vec<serde_json::Map<String, serde_json::Value>>>,

    // v0.9.0 G10.1 (#1827) — optional macaroon capability token. Plain `//`
    // so schemars emits only the concise attribute description.
    #[serde(default)]
    #[schemars(
        description = "#1827 capability token (cap1:..) — may flip a governance Deny/Pending on this update to Allow within its caveats."
    )]
    pub capability: Option<String>,

    /// #3171 — operator-as-actor: the id recorded as the ACTOR of this
    /// operation (audit / provenance). Honoured since before v1.0.0 but
    /// undeclared until the tool-contract audit. Under the multi-tenant
    /// posture (`AI_MEMORY_AGENT_ID` set) it is BOUND to the caller.
    #[serde(default)]
    pub agent_id: Option<String>,

    #[serde(default)]
    #[schemars(description = "#10817 RFC3339 parked-note review timestamp (empty clears).")]
    pub review_due_at: Option<String>,
}

/// v0.7.0 #972 D1.6 (#987) — `McpTool` impl for `memory_update`.
#[allow(dead_code)]
pub struct UpdateTool;

impl McpTool for UpdateTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_UPDATE
    }
    fn description() -> &'static str {
        "Update an existing memory by ID (only provided fields change)."
    }
    fn docs() -> &'static str {
        "Partial update by id. Omitted fields preserved. Tier monotone-only. metadata.agent_id preserved. Receipt carries embed_status (skipped|failed) and embed_status_reason (e.g. embedding_failed, no embedder configured) only when a title/content change ends with no vector stored; both are absent otherwise."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<UpdateRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Lifecycle.name()
    }
}
