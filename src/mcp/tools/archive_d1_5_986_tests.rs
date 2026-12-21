// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! D1.5 (#986) — schema parity for the 4 archive-family tools.
//! Shared helpers live at [`crate::mcp::parity_test_helpers`].
use super::*;
use crate::mcp::parity_test_helpers::{
    assert_descriptions_match, assert_property_set_parity, derived_props_for,
};

#[test]
fn archive_list_parity_986() {
    let derived = derived_props_for::<ArchiveListRequest>();
    assert_property_set_parity("memory_archive_list", &derived);
    assert_descriptions_match("memory_archive_list", &derived);
}

#[test]
fn archive_list_tool_metadata_986() {
    assert_eq!(ArchiveListTool::name(), "memory_archive_list");
    assert_eq!(ArchiveListTool::family(), "archive");
}

#[test]
fn archive_purge_parity_986() {
    let derived = derived_props_for::<ArchivePurgeRequest>();
    assert_property_set_parity("memory_archive_purge", &derived);
    assert_descriptions_match("memory_archive_purge", &derived);
}

#[test]
fn archive_purge_tool_metadata_986() {
    assert_eq!(ArchivePurgeTool::name(), "memory_archive_purge");
    assert_eq!(ArchivePurgeTool::family(), "archive");
}

#[test]
fn archive_restore_parity_986() {
    let derived = derived_props_for::<ArchiveRestoreRequest>();
    assert_property_set_parity("memory_archive_restore", &derived);
    assert_descriptions_match("memory_archive_restore", &derived);
}

#[test]
fn archive_restore_tool_metadata_986() {
    assert_eq!(ArchiveRestoreTool::name(), "memory_archive_restore");
    assert_eq!(ArchiveRestoreTool::family(), "archive");
}

/// #3397 — restore docs must disclose that #3161/#1771 re-inserts
/// snapshotted edges. The pre-fix one-liner ("Restore archived row;
/// expires_at cleared.") contradicted the gc docs and the restore path.
#[test]
fn archive_restore_docs_disclose_link_restore_3397() {
    let docs = ArchiveRestoreTool::docs();
    assert!(
        docs.contains("memory_links"),
        "restore docs must name the restored edge table, got: {docs}"
    );
    assert!(
        docs.contains("#3161") || docs.contains("#1771"),
        "restore docs must cite the snapshot/restore contract, got: {docs}"
    );
}

#[test]
fn archive_stats_parity_986() {
    let derived = derived_props_for::<ArchiveStatsRequest>();
    assert_property_set_parity("memory_archive_stats", &derived);
    assert_descriptions_match("memory_archive_stats", &derived);
}

#[test]
fn archive_stats_tool_metadata_986() {
    assert_eq!(ArchiveStatsTool::name(), "memory_archive_stats");
    assert_eq!(ArchiveStatsTool::family(), "archive");
}
