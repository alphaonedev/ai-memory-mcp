// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! D1.5 (#986) — schema parity for `memory_reflect`.
//! Shared helpers live at [`crate::mcp::parity_test_helpers`].

use super::*;
use crate::mcp::parity_test_helpers::{
    assert_descriptions_match, assert_property_set_parity, derived_props_for,
};
use crate::mcp::tool_schema::McpTool;

#[test]
fn reflect_parity_986() {
    let derived = derived_props_for::<ReflectRequest>();
    assert_property_set_parity("memory_reflect", &derived);
    assert_descriptions_match("memory_reflect", &derived);
}

#[test]
fn reflect_tool_metadata_986() {
    assert_eq!(ReflectTool::name(), "memory_reflect");
    assert_eq!(ReflectTool::family(), "power");
}
