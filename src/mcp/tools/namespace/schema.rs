// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! D1.4 (#985) request schemas and `McpTool` implementations for the three
//! namespace-standard governance tools.

use crate::mcp::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

// --- D1.4 (#985): per-tool McpTool impls for the three namespace-
// standard governance tools ---

/// v0.7.0 #972 D1.4 (#985) — request body for `memory_namespace_set_standard`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct NamespaceSetStandardRequest {
    /// Namespace.
    pub namespace: String,

    /// Standard memory id.
    pub id: String,

    /// Inherit-from namespace.
    #[serde(default)]
    pub parent: Option<String>,

    /// Task 1.8 policy in metadata.governance.
    #[serde(default)]
    pub governance: Option<serde_json::Value>,

    /// #3171 — the principal the #929/#2541 ownership gate compares against
    /// the bound standard's (and declared parent's) recorded owner. A
    /// reserved sentinel is never honoured from the wire (#2721).
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// v0.7.0 #972 D1.4 (#985) — `McpTool` impl for `memory_namespace_set_standard`.
#[allow(dead_code)]
pub struct NamespaceSetStandardTool;

impl McpTool for NamespaceSetStandardTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_NAMESPACE_SET_STANDARD
    }
    fn description() -> &'static str {
        "Set a memory as the standard/policy for a namespace."
    }
    fn docs() -> &'static str {
        "Standard memory auto-prepended to recall + session_start. Rule layering: global '*' + parent chain + namespace. Task 1.8: governance policy merged into metadata. P4/G1: inherit flag."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<NamespaceSetStandardRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Governance.name()
    }
}

/// v0.7.0 #972 D1.4 (#985) — request body for `memory_namespace_get_standard`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct NamespaceGetStandardRequest {
    /// Namespace.
    pub namespace: String,

    /// Task 1.6: return full inheritance chain.
    #[serde(default)]
    pub inherit: Option<bool>,
}

/// v0.7.0 #972 D1.4 (#985) — `McpTool` impl for `memory_namespace_get_standard`.
#[allow(dead_code)]
pub struct NamespaceGetStandardTool;

impl McpTool for NamespaceGetStandardTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_NAMESPACE_GET_STANDARD
    }
    fn description() -> &'static str {
        "Get the standard/policy memory for a namespace."
    }
    fn docs() -> &'static str {
        "Returns the standard. inherit=true (Task 1.6) returns the resolved chain (global '*' -> ancestors -> namespace)."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<NamespaceGetStandardRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Governance.name()
    }
}

/// v0.7.0 #972 D1.4 (#985) — request body for `memory_namespace_clear_standard`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct NamespaceClearStandardRequest {
    /// Namespace.
    pub namespace: String,

    /// #3171 — the principal the #1777 ownership gate compares against the
    /// bound standard's recorded owner. The gate is UNCONDITIONAL: omitting
    /// this no longer skips it (the caller is resolved from the environment
    /// instead), it only makes the refusal name the resolved id.
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// v0.7.0 #972 D1.4 (#985) — `McpTool` impl for `memory_namespace_clear_standard`.
#[allow(dead_code)]
pub struct NamespaceClearStandardTool;

impl McpTool for NamespaceClearStandardTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_NAMESPACE_CLEAR_STANDARD
    }
    fn description() -> &'static str {
        "Clear the standard/policy for a namespace."
    }
    fn docs() -> &'static str {
        "Clear the namespace standard."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<NamespaceClearStandardRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Governance.name()
    }
}
