// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Request DTOs and `McpTool` trait implementations for `memory_checkpoint_*`
//! (v0.8.0 Pillar 1, #1709; re-exported by `checkpoint.rs`).

use crate::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_checkpoint_create`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct CheckpointCreateRequest {
    pub namespace: String,

    pub title: String,

    /// Condition type (`approval` / `external_signal` /
    /// `condition_predicate` / `deadline`). Defaults to `approval`.
    #[serde(default)]
    #[schemars(schema_with = "crate::schema_enum::condition_type_caller_mintable_optional")]
    pub condition_type: Option<String>,

    /// JSON condition spec for the gate. Defaults to `{}`.
    #[serde(default)]
    pub condition: Value,

    /// Agent id that created the checkpoint.
    #[serde(default)]
    pub created_by: Option<String>,

    /// Epoch-seconds deadline after which the checkpoint may expire.
    #[serde(default)]
    pub deadline_at: Option<i64>,

    /// Arbitrary JSON metadata. Defaults to `{}`.
    #[serde(default)]
    pub metadata: Value,

    /// Optional lossless chat-compaction snapshot payload (`#10842`). When set,
    /// creates an immediately-resolved, Ed25519-signed compaction snapshot
    /// anchor (`anchor_id`) capturing `session_id`, `exact_ids`, `paths`,
    /// `decisions`, `approvals`, `active_limits`, and `open_obligations`.
    #[serde(default)]
    pub compaction_snapshot: Option<Value>,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_checkpoint_resolve`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct CheckpointResolveRequest {
    pub id: String,

    /// Resolution state — one of `resolved` / `rejected`.
    #[schemars(schema_with = "crate::schema_enum::checkpoint_resolution_state")]
    pub state: String,

    pub resolved_by: String,

    /// Structured resolution payload (free-form string).
    #[serde(default)]
    pub resolution: Option<String>,

    /// Human-readable note explaining the resolution.
    #[serde(default)]
    pub resolution_note: Option<String>,

    /// #3171 / #3007 — the resolver's DETACHED Ed25519 signature over the
    /// canonical resolution, URL-safe base64. Consumed only on the
    /// `epoch_advance` freeze-anchor lane under the certified / asi-hard
    /// posture, where an absent or unverifiable signature DEGRADES the
    /// resolution to `verify:false` instead of daemon-signing it. Honoured
    /// but undeclared until the tool-contract audit, so an operator had no
    /// documented way to supply it.
    #[serde(default)]
    pub signature: Option<String>,

    /// #3171 / #3007 — the exact `resolved_at` (epoch seconds) the
    /// `signature` above was computed over; ignored on every other lane.
    #[serde(default)]
    pub resolved_at: Option<i64>,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_checkpoint_query`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct CheckpointQueryRequest {
    pub namespace: String,

    /// Narrow to a single condition type when set.
    #[serde(default)]
    #[schemars(schema_with = "crate::schema_enum::condition_type_optional")]
    pub condition_type: Option<String>,

    /// Narrow to a single lifecycle state when set.
    #[serde(default)]
    #[schemars(schema_with = "crate::schema_enum::checkpoint_state_optional")]
    pub state: Option<String>,

    #[serde(default)]
    pub limit: Option<i64>,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_checkpoint_verify`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct CheckpointVerifyRequest {
    pub id: String,
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_checkpoint_create`.
#[allow(dead_code)]
pub struct CheckpointCreateTool;

impl McpTool for CheckpointCreateTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_CHECKPOINT_CREATE
    }
    fn description() -> &'static str {
        "Create a pending attested-checkpoint coordination gate (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): create a checkpoint in the pending state, gated on an external condition. When compaction_snapshot (#10842) is supplied, creates an immediately-resolved, signed lossless chat-compaction anchor (anchor_id) with fingerprinted memory digests and signed_events head."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<CheckpointCreateRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_checkpoint_resolve`.
#[allow(dead_code)]
pub struct CheckpointResolveTool;

impl McpTool for CheckpointResolveTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_CHECKPOINT_RESOLVE
    }
    fn description() -> &'static str {
        "Resolve a checkpoint (resolved/rejected), Ed25519-attested when signing (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): resolve a checkpoint; the resolution self-signs when a signing keypair is available."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<CheckpointResolveRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_checkpoint_query`.
#[allow(dead_code)]
pub struct CheckpointQueryTool;

impl McpTool for CheckpointQueryTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_CHECKPOINT_QUERY
    }
    fn description() -> &'static str {
        "Query checkpoints by namespace/condition_type/state, newest-first (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): list a namespace's checkpoints, optionally narrowed by condition_type and state."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<CheckpointQueryRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_checkpoint_verify`.
#[allow(dead_code)]
pub struct CheckpointVerifyTool;

impl McpTool for CheckpointVerifyTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_CHECKPOINT_VERIFY
    }
    fn description() -> &'static str {
        "Fetch a checkpoint by id and verify its attested resolution (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): fetch a checkpoint and verify its Ed25519 attested-resolution signature."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<CheckpointVerifyRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

#[cfg(test)]
mod d1_6_1709_tests {
    //! D1.6 (#987) parity tests for the Pillar-1 `memory_checkpoint_*` tools.
    use super::*;

    #[test]
    fn checkpoint_create_tool_metadata() {
        assert_eq!(CheckpointCreateTool::name(), "memory_checkpoint_create");
        assert_eq!(CheckpointCreateTool::family(), "power");
        assert!(!CheckpointCreateTool::description().is_empty());
        assert!(!CheckpointCreateTool::docs().is_empty());
    }

    #[test]
    fn checkpoint_resolve_tool_metadata() {
        assert_eq!(CheckpointResolveTool::name(), "memory_checkpoint_resolve");
        assert_eq!(CheckpointResolveTool::family(), "power");
        assert!(!CheckpointResolveTool::description().is_empty());
        assert!(!CheckpointResolveTool::docs().is_empty());
    }

    #[test]
    fn checkpoint_query_tool_metadata() {
        assert_eq!(CheckpointQueryTool::name(), "memory_checkpoint_query");
        assert_eq!(CheckpointQueryTool::family(), "power");
        assert!(!CheckpointQueryTool::description().is_empty());
        assert!(!CheckpointQueryTool::docs().is_empty());
    }

    #[test]
    fn checkpoint_verify_tool_metadata() {
        assert_eq!(CheckpointVerifyTool::name(), "memory_checkpoint_verify");
        assert_eq!(CheckpointVerifyTool::family(), "power");
        assert!(!CheckpointVerifyTool::description().is_empty());
        assert!(!CheckpointVerifyTool::docs().is_empty());
    }

    #[test]
    fn checkpoint_create_schema_requires_core_fields() {
        let schema = CheckpointCreateTool::input_schema();
        let obj = schema.as_object().expect("schema is an object");
        assert!(
            obj.contains_key("properties"),
            "schema must advertise properties"
        );
        let required = obj
            .get("required")
            .and_then(Value::as_array)
            .expect("required is an array");
        let required_names: Vec<&str> = required.iter().filter_map(Value::as_str).collect();
        for name in &["namespace", "title"] {
            assert!(
                required_names.contains(name),
                "required must include {name}"
            );
        }
    }
}
