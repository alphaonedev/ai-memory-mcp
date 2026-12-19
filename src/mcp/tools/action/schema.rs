// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Request DTOs and `McpTool` impls for `memory_action_*` / `memory_lease_*`
//! split from `src/mcp/tools/action.rs`.

use serde_json::Value;

// --- per-tool McpTool impls (v0.8.0 Pillar 1, #1709) ---

use crate::mcp::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_action_create`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ActionCreateRequest {
    pub namespace: String,

    pub kind: String,

    pub title: String,

    #[serde(default)]
    pub payload: Value,

    #[serde(default)]
    pub priority: i64,

    #[serde(default)]
    pub agent_id: Option<String>,

    #[serde(default)]
    pub metadata: Value,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_action_get`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ActionGetRequest {
    pub id: String,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_action_transition`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ActionTransitionRequest {
    pub id: String,

    /// Target state name (`pending` / `claimed` / `in_progress` /
    /// `done` / `failed` / `abandoned`).
    #[schemars(schema_with = "crate::mcp::schema_enum::action_state")]
    pub to: String,

    #[serde(default)]
    pub claimed_by: Option<String>,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_action_list`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ActionListRequest {
    #[serde(default)]
    pub namespace: Option<String>,

    /// Optional state-name filter.
    #[serde(default)]
    #[schemars(schema_with = "crate::mcp::schema_enum::action_state_optional")]
    pub state: Option<String>,

    #[serde(default)]
    pub limit: Option<i64>,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_action_add_edge`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ActionAddEdgeRequest {
    pub from_action: String,

    pub to_action: String,

    /// Edge kind (`requires` / `unlocks` / `blocks` / `gated_by` /
    /// `sibling`).
    #[schemars(schema_with = "crate::mcp::schema_enum::edge_type")]
    pub edge_type: String,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_action_edges`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ActionEdgesRequest {
    pub id: String,
}

/// v0.8.0 Pillar 1 (#1709 §11.4) — request body for `memory_action_frontier`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ActionFrontierRequest {
    pub namespace: String,

    /// Max rows to return (default 20).
    #[serde(default)]
    pub limit: Option<i64>,
}

/// v0.8.0 Pillar 1 (#1709 §11.4) — request body for `memory_action_next`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ActionNextRequest {
    pub namespace: String,

    /// When set, narrow the candidate set to actions with no owner OR owned
    /// by this agent.
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_lease_acquire`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct LeaseAcquireRequest {
    pub action_id: String,

    pub holder: String,

    /// Lease lifetime in seconds (default 60). `expires_at` is computed
    /// internally as `now + ttl_secs`.
    #[serde(default)]
    pub ttl_secs: Option<i64>,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_lease_renew`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct LeaseRenewRequest {
    pub action_id: String,

    pub holder: String,

    /// New lease lifetime in seconds (default 60). `expires_at` is computed
    /// internally as `now + ttl_secs`.
    #[serde(default)]
    pub ttl_secs: Option<i64>,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_lease_release`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct LeaseReleaseRequest {
    pub action_id: String,

    pub holder: String,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_lease_get`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct LeaseGetRequest {
    pub action_id: String,
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_action_create`.
#[allow(dead_code)]
pub struct ActionCreateTool;

impl McpTool for ActionCreateTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_ACTION_CREATE
    }
    fn description() -> &'static str {
        "Create a coordination action (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): insert a pending coordination action into the action DAG."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<ActionCreateRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_action_get`.
#[allow(dead_code)]
pub struct ActionGetTool;

impl McpTool for ActionGetTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_ACTION_GET
    }
    fn description() -> &'static str {
        "Fetch a coordination action by id (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): return one coordination action by id, or null when absent."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<ActionGetRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_action_transition`.
#[allow(dead_code)]
pub struct ActionTransitionTool;

impl McpTool for ActionTransitionTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_ACTION_TRANSITION
    }
    fn description() -> &'static str {
        "State-guarded transition of a coordination action (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): move an action to a new state if the transition is legal."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<ActionTransitionRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_action_list`.
#[allow(dead_code)]
pub struct ActionListTool;

impl McpTool for ActionListTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_ACTION_LIST
    }
    fn description() -> &'static str {
        "List coordination actions by namespace/state (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): query the action DAG, filtered by namespace/state, newest-first."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<ActionListRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_action_add_edge`.
#[allow(dead_code)]
pub struct ActionAddEdgeTool;

impl McpTool for ActionAddEdgeTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_ACTION_ADD_EDGE
    }
    fn description() -> &'static str {
        "Add a typed DAG edge between two coordination actions (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): insert a typed dependency edge into the action DAG."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<ActionAddEdgeRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_action_edges`.
#[allow(dead_code)]
pub struct ActionEdgesTool;

impl McpTool for ActionEdgesTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_ACTION_EDGES
    }
    fn description() -> &'static str {
        "List DAG edges for a coordination action (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): return every typed edge touching an action."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<ActionEdgesRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709 §11.4) — `McpTool` impl for `memory_action_frontier`.
#[allow(dead_code)]
pub struct ActionFrontierTool;

impl McpTool for ActionFrontierTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_ACTION_FRONTIER
    }
    fn description() -> &'static str {
        "Rank the UNBLOCKED coordination-action frontier (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709 §11.4): the ranked frontier of pending actions whose prerequisites/gates are done and that no active blocker holds. \
         Recovery contract (#2419): the frontier lists PENDING actions only, so an action a worker claimed is deliberately absent while that worker holds it. \
         If the worker dies, its lease expires and the background lease sweep transitions the action `claimed` -> `pending` over the existing legal edge (clearing `claimed_by`) — \
         it then re-appears here on its own and no work is stranded. \
         An action already advanced to `in_progress` is NOT auto-requeued (there is no legal `in_progress` -> `pending` edge); use `memory_action_list` with state=`in_progress` to census those, \
         and `memory_action_transition` to resolve them explicitly."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<ActionFrontierRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709 §11.4) — `McpTool` impl for `memory_action_next`.
#[allow(dead_code)]
pub struct ActionNextTool;

impl McpTool for ActionNextTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_ACTION_NEXT
    }
    fn description() -> &'static str {
        "Return the top UNBLOCKED coordination action to do next (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709 §11.4): the single highest-ranked unblocked action; optionally narrowed to the caller's owned/unowned work."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<ActionNextRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_lease_acquire`.
#[allow(dead_code)]
pub struct LeaseAcquireTool;

impl McpTool for LeaseAcquireTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_LEASE_ACQUIRE
    }
    fn description() -> &'static str {
        "Acquire a single-holder lease on a coordination action (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): take an exclusive, TTL-bounded lease on an action; conflicts if held. \
         The TTL is a liveness contract (#2419): when it lapses the background sweep reclaims the lease AND, if the action is still `claimed`, \
         returns it to `pending` so it re-appears on `memory_action_frontier` instead of being stranded. Heartbeat via `memory_lease_renew` to keep it."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<LeaseAcquireRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_lease_renew`.
#[allow(dead_code)]
pub struct LeaseRenewTool;

impl McpTool for LeaseRenewTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_LEASE_RENEW
    }
    fn description() -> &'static str {
        "Heartbeat-renew an owned lease on a coordination action (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): extend a lease's TTL; errors if no lease matches the supplied \
         `holder`. #3361: `holder` is BOUND to the resolved caller — with \
         AI_MEMORY_AGENT_ID set, a `holder` naming anyone else is refused, so a \
         non-holder cannot keep another agent's lease alive; unset (single-operator), \
         the validated value is used as-is. \
         Renew before expiry (#2419): a lapsed lease is reclaimed by the background sweep, which also returns a still-`claimed` action to `pending` for another holder."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<LeaseRenewRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_lease_release`.
#[allow(dead_code)]
pub struct LeaseReleaseTool;

impl McpTool for LeaseReleaseTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_LEASE_RELEASE
    }
    fn description() -> &'static str {
        "Release an owned lease on a coordination action (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): release a lease; reports whether a row was removed. #3361: \
         `holder` is BOUND to the resolved caller — with AI_MEMORY_AGENT_ID set, a \
         `holder` naming anyone else is refused, so publishing the holder via \
         memory_lease_get no longer lets a non-holder release that lease."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<LeaseReleaseRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_lease_get`.
#[allow(dead_code)]
pub struct LeaseGetTool;

impl McpTool for LeaseGetTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_LEASE_GET
    }
    fn description() -> &'static str {
        "Read the lease on a coordination action (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): return the lease on an action, or null when none is held."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<LeaseGetRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}
