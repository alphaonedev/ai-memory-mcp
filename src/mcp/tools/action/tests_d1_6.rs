// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! D1.6 (#987) parity tests for the Pillar-1 `memory_action_*` tools.
//! Shared helpers live at [`crate::mcp::parity_test_helpers`].
use super::*;
use crate::mcp::tool_schema::McpTool;

#[test]
fn action_create_tool_metadata() {
    assert_eq!(ActionCreateTool::name(), "memory_action_create");
    assert_eq!(ActionCreateTool::family(), "power");
    assert!(!ActionCreateTool::description().is_empty());
    assert!(!ActionCreateTool::docs().is_empty());
}

#[test]
fn action_get_tool_metadata() {
    assert_eq!(ActionGetTool::name(), "memory_action_get");
    assert_eq!(ActionGetTool::family(), "power");
    assert!(!ActionGetTool::description().is_empty());
    assert!(!ActionGetTool::docs().is_empty());
}

#[test]
fn action_transition_tool_metadata() {
    assert_eq!(ActionTransitionTool::name(), "memory_action_transition");
    assert_eq!(ActionTransitionTool::family(), "power");
    assert!(!ActionTransitionTool::description().is_empty());
    assert!(!ActionTransitionTool::docs().is_empty());
}

#[test]
fn action_list_tool_metadata() {
    assert_eq!(ActionListTool::name(), "memory_action_list");
    assert_eq!(ActionListTool::family(), "power");
    assert!(!ActionListTool::description().is_empty());
    assert!(!ActionListTool::docs().is_empty());
}

#[test]
fn action_add_edge_tool_metadata() {
    assert_eq!(ActionAddEdgeTool::name(), "memory_action_add_edge");
    assert_eq!(ActionAddEdgeTool::family(), "power");
    assert!(!ActionAddEdgeTool::description().is_empty());
    assert!(!ActionAddEdgeTool::docs().is_empty());
}

#[test]
fn action_edges_tool_metadata() {
    assert_eq!(ActionEdgesTool::name(), "memory_action_edges");
    assert_eq!(ActionEdgesTool::family(), "power");
    assert!(!ActionEdgesTool::description().is_empty());
    assert!(!ActionEdgesTool::docs().is_empty());
}

#[test]
fn action_frontier_tool_metadata() {
    assert_eq!(ActionFrontierTool::name(), "memory_action_frontier");
    assert_eq!(ActionFrontierTool::family(), "power");
    assert!(!ActionFrontierTool::description().is_empty());
    assert!(!ActionFrontierTool::docs().is_empty());
}

#[test]
fn action_next_tool_metadata() {
    assert_eq!(ActionNextTool::name(), "memory_action_next");
    assert_eq!(ActionNextTool::family(), "power");
    assert!(!ActionNextTool::description().is_empty());
    assert!(!ActionNextTool::docs().is_empty());
}

#[test]
fn lease_acquire_tool_metadata() {
    assert_eq!(LeaseAcquireTool::name(), "memory_lease_acquire");
    assert_eq!(LeaseAcquireTool::family(), "power");
    assert!(!LeaseAcquireTool::description().is_empty());
    assert!(!LeaseAcquireTool::docs().is_empty());
}

#[test]
fn lease_renew_tool_metadata() {
    assert_eq!(LeaseRenewTool::name(), "memory_lease_renew");
    assert_eq!(LeaseRenewTool::family(), "power");
    assert!(!LeaseRenewTool::description().is_empty());
    assert!(!LeaseRenewTool::docs().is_empty());
}

#[test]
fn lease_release_tool_metadata() {
    assert_eq!(LeaseReleaseTool::name(), "memory_lease_release");
    assert_eq!(LeaseReleaseTool::family(), "power");
    assert!(!LeaseReleaseTool::description().is_empty());
    assert!(!LeaseReleaseTool::docs().is_empty());
}

#[test]
fn lease_get_tool_metadata() {
    assert_eq!(LeaseGetTool::name(), "memory_lease_get");
    assert_eq!(LeaseGetTool::family(), "power");
    assert!(!LeaseGetTool::description().is_empty());
    assert!(!LeaseGetTool::docs().is_empty());
}

#[test]
fn action_create_schema_requires_core_fields() {
    let schema = ActionCreateTool::input_schema();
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
    for name in &["namespace", "kind", "title"] {
        assert!(
            required_names.contains(name),
            "required must include {name}"
        );
    }
}
