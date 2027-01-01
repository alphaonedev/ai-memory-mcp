// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10874` Pillar 8 — unfiltered live MCP registry bijection against the
//! formally verified Trust Kernel 8-family partition.

use std::collections::BTreeSet;

use ai_memory_core::profile::{ALWAYS_ON_TOOLS, Family, Profile};
use ai_memory_core::trust_kernel::global_posture_and_tools::PROFILE_MASK_FULL;

use super::super::registry_wire::tool_definitions;
use super::tool_definitions_for_profile;

#[test]
fn live_mcp_registry_full_profile_bijects_with_trust_kernel_8_families() {
    let full = Profile::full();
    assert_eq!(full.family_bitmask(), PROFILE_MASK_FULL);

    // Compare UNFILTERED live registry (`tool_definitions()`) against
    // `tool_definitions_for_profile(&Profile::full())` AND the exact
    // Trust Kernel 8-family union (`BTreeSet` bijection, zero duplicates,
    // zero orphan tools silently dropped by `retain`).
    let raw_defs = tool_definitions();
    let raw_tools = raw_defs["tools"]
        .as_array()
        .expect("tool_definitions() must return a JSON object with a tools array");
    let full_defs = tool_definitions_for_profile(&full);
    let full_tools = full_defs["tools"]
        .as_array()
        .expect("tool_definitions_for_profile must return a JSON object with a tools array");

    let mut raw_names: BTreeSet<&str> = BTreeSet::new();
    for def in raw_tools {
        let name = def["name"]
            .as_str()
            .expect("every live MCP tool definition must carry a string name");
        assert!(
            raw_names.insert(name),
            "duplicate live MCP tool name {name:?} in unfiltered registry"
        );
        assert!(
            ALWAYS_ON_TOOLS.contains(&name) || Family::for_tool(name).is_some(),
            "unfiltered live MCP tool {name:?} is orphaned outside Trust Kernel 8-family partition"
        );
    }

    let mut full_names: BTreeSet<&str> = BTreeSet::new();
    for def in full_tools {
        let name = def["name"]
            .as_str()
            .expect("every full-profile MCP tool definition must carry a string name");
        assert!(
            full_names.insert(name),
            "duplicate live MCP tool name {name:?} in Profile::full()"
        );
    }

    let mut expected_names: BTreeSet<&str> = BTreeSet::new();
    for fam in [
        Family::Core,
        Family::Lifecycle,
        Family::Graph,
        Family::Governance,
        Family::Power,
        Family::Meta,
        Family::Archive,
        Family::Other,
    ] {
        for &t in fam.tool_names() {
            expected_names.insert(t);
        }
    }
    assert_eq!(
        raw_names, expected_names,
        "unfiltered live MCP registry must biject 1:1 with the Trust Kernel 8-family partition"
    );
    assert_eq!(
        full_names, expected_names,
        "Profile::full() must expose the exact unfiltered MCP registry with zero dropped orphans"
    );
    assert_eq!(full_names.len(), full.expected_tool_count());
}
