// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! D1.6 (#987) — schema parity for `memory_gc`.
use super::*;
use crate::mcp::parity_test_helpers::{
    assert_descriptions_match, assert_property_set_parity, derived_props_for,
};

#[test]
fn gc_parity_987() {
    let derived = derived_props_for::<GcRequest>();
    assert_property_set_parity("memory_gc", &derived);
    assert_descriptions_match("memory_gc", &derived);
}

#[test]
fn gc_tool_metadata_987() {
    assert_eq!(GcTool::name(), "memory_gc");
    assert_eq!(GcTool::family(), "lifecycle");
}

/// #3397 — GcTool docs claimed the sweep was ungated (#3204 gated it)
/// and that archive-path edges were lost (#3161 snapshots them). Pin
/// both the denied (stale) phrasing and the allowed (current) contract.
#[test]
fn gc_docs_match_gated_snapshot_contract_3397() {
    let docs = GcTool::docs();
    assert!(
        !docs.contains("SUBSTRATE-WIDE and ungated"),
        "stale ungated-sweep claim must not survive, got: {docs}"
    );
    assert!(
        !docs.contains("does not archive link edges"),
        "stale #3161 loss claim must not survive, got: {docs}"
    );
    assert!(
        docs.contains("#3204") && docs.contains("GATED"),
        "docs must disclose the #3204 real-sweep gates, got: {docs}"
    );
    assert!(
        docs.contains("archived_memory_links"),
        "docs must disclose the #3161 edge snapshot, got: {docs}"
    );
    assert!(
        docs.contains("dry_run") && docs.contains("ungated"),
        "docs must still say dry_run stays ungated, got: {docs}"
    );
}
