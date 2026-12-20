// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! D1.4 (#985) — schema-parity for `memory_namespace_set_standard`,
//! `memory_namespace_get_standard`, `memory_namespace_clear_standard`.

use super::*;
use crate::mcp::d1_4_985_helpers::{
    assert_descriptions_match, assert_property_set_parity, derived_props_for,
};
use crate::mcp::tool_schema::McpTool;

#[test]
fn memory_namespace_set_standard_parity_985() {
    let derived = derived_props_for::<NamespaceSetStandardRequest>();
    assert_property_set_parity("memory_namespace_set_standard", &derived);
    assert_descriptions_match("memory_namespace_set_standard", &derived);
}

#[test]
fn memory_namespace_set_standard_tool_metadata_985() {
    assert_eq!(
        NamespaceSetStandardTool::name(),
        "memory_namespace_set_standard"
    );
    assert_eq!(NamespaceSetStandardTool::family(), "governance");
}

#[test]
fn memory_namespace_get_standard_parity_985() {
    let derived = derived_props_for::<NamespaceGetStandardRequest>();
    assert_property_set_parity("memory_namespace_get_standard", &derived);
    assert_descriptions_match("memory_namespace_get_standard", &derived);
}

#[test]
fn memory_namespace_get_standard_tool_metadata_985() {
    assert_eq!(
        NamespaceGetStandardTool::name(),
        "memory_namespace_get_standard"
    );
    assert_eq!(NamespaceGetStandardTool::family(), "governance");
}

#[test]
fn memory_namespace_clear_standard_parity_985() {
    let derived = derived_props_for::<NamespaceClearStandardRequest>();
    assert_property_set_parity("memory_namespace_clear_standard", &derived);
    assert_descriptions_match("memory_namespace_clear_standard", &derived);
}

#[test]
fn memory_namespace_clear_standard_tool_metadata_985() {
    assert_eq!(
        NamespaceClearStandardTool::name(),
        "memory_namespace_clear_standard"
    );
    assert_eq!(NamespaceClearStandardTool::family(), "governance");
}
