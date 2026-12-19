// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! D1.6 (#987) — schema parity for `memory_update`.
use super::*;
use crate::mcp::parity_test_helpers::{
    assert_descriptions_match, assert_property_set_parity, derived_props_for,
};
use crate::mcp::tool_schema::McpTool;

#[test]
fn update_parity_987() {
    let derived = derived_props_for::<UpdateRequest>();
    assert_property_set_parity("memory_update", &derived);
    assert_descriptions_match("memory_update", &derived);
}

#[test]
fn update_tool_metadata_987() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    assert_eq!(UpdateTool::name(), "memory_update");
    assert_eq!(UpdateTool::family(), "lifecycle");
}
