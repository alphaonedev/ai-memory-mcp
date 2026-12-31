// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared test fixtures and non-env-mutating unit tests for MCP `memory_link`
//! and `memory_get_links`.

use super::helpers::SUPERSEDES;
use super::{GetLinksRequest, GetLinksTool, LinkRequest, LinkTool, handle_link, parse_link_id};
use crate::models::{Memory, Tier};
use crate::storage as db;
use crate::tool_schema::McpTool;
use serde_json::json;

pub(super) fn fresh_conn() -> rusqlite::Connection {
    db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

pub(super) fn db_path() -> std::path::PathBuf {
    std::path::PathBuf::from(":memory:")
}

pub(super) fn make_mem(title: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "test".to_string(),
        title: title.to_string(),
        content: format!("body {title}"),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({"agent_id": "ai:alice"}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

pub(super) fn insert_two(conn: &rusqlite::Connection) -> (String, String) {
    let a = make_mem("a");
    let b = make_mem("b");
    let a_id = db::insert(conn, &a).unwrap();
    let b_id = db::insert(conn, &b).unwrap();
    (a_id, b_id)
}

// C. K9 Ask path — only path the MCP layer evaluates locally (Allow/Deny
// are deferred to storage). Drive an Ask rule and assert envelope shape.
// The scope holds BOTH the rules and mode locks (see delete.rs docs).
fn lock_rules() -> std::sync::MutexGuard<'static, ()> {
    crate::SHARED_PERMISSION_RULES_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) struct RulesScope {
    _rules: std::sync::MutexGuard<'static, ()>,
    _mode: std::sync::MutexGuard<'static, ()>,
}

impl Drop for RulesScope {
    fn drop(&mut self) {
        crate::permissions::clear_active_permission_rules_for_test();
        crate::config::clear_permissions_mode_override_for_test();
    }
}

pub(super) fn rules_scope() -> RulesScope {
    let mode = crate::config::lock_permissions_mode_for_test();
    let rules = lock_rules();
    crate::permissions::clear_active_permission_rules_for_test();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Advisory,
    );
    RulesScope {
        _rules: rules,
        _mode: mode,
    }
}

// ─────────────────────────────────────────────────────────────────
// Coverage C-2 — additional tests added for the cycle-refusal
// (L1-2) and supersedes-invalidation (L2-3) paths, plus quota
// refund-on-failure and event_namespace fallback when the source
// disappears mid-call.

pub(super) fn make_reflection(title: &str, ns: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: format!("reflection body {title}"),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({"agent_id": "ai:reflective"}),
        reflection_depth: 1,
        memory_kind: crate::models::MemoryKind::Reflection,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

// parse_link_id — happy
#[test]
fn parse_link_id_happy() {
    let parsed = parse_link_id("src-id--related_to-->tgt-id").expect("some");
    assert_eq!(parsed.0, "src-id");
    assert_eq!(parsed.1, "tgt-id");
    assert_eq!(parsed.2, "related_to");
}

// parse_link_id — wrong shape
#[test]
fn parse_link_id_wrong_shape_returns_none() {
    assert!(parse_link_id("plain-string").is_none());
    assert!(parse_link_id("src-id-->tgt-id").is_none(), "missing -- ");
    assert!(parse_link_id("--rel-->tgt").is_none(), "empty source");
    assert!(parse_link_id("src--rel-->").is_none(), "empty target");
    assert!(parse_link_id("src---->tgt").is_none(), "empty relation");
}

/// Store a row's `tags` as a BLOB so `db::get` fails decoding it (a real
/// read error on a row that exists).
fn corrupt_row_9466(conn: &rusqlite::Connection, id: &str) {
    let changed = conn
        .execute(
            "UPDATE memories SET tags = X'00' WHERE id = ?1",
            rusqlite::params![id],
        )
        .unwrap();
    assert_eq!(changed, 1);
    assert!(db::get(conn, id).is_err(), "the row must give a read error");
}

fn link_count_9466(conn: &rusqlite::Connection, src: &str, tgt: &str) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM memory_links WHERE source_id = ?1 AND target_id = ?2",
        [src, tgt],
        |r| r.get(0),
    )
    .unwrap_or(-1)
}

/// #9466 sibling (#1929 target gate) — a failed TARGET read refuses
/// with the named lookup error and creates no edge. Pre-fix the read
/// error was folded into "no target row" and the owner gate skipped.
#[test]
fn link_target_read_error_refuses_9466() {
    let conn = fresh_conn();
    let mut src = make_reflection("attacker-src-9466", "attacker-ns");
    src.metadata = json!({"agent_id": "ai:attacker"});
    let mut tgt = make_reflection("victim-tgt-9466", "victim-ns");
    tgt.metadata = json!({"agent_id": "ai:victim"});
    let src_id = db::insert(&conn, &src).unwrap();
    let tgt_id = db::insert(&conn, &tgt).unwrap();
    corrupt_row_9466(&conn, &tgt_id);
    let caller = crate::identity::test_agent_id::AgentIdOverride::set("ai:attacker");
    let res = handle_link(
        &conn,
        &db_path(),
        &json!({"source_id": src_id, "target_id": tgt_id, "relation": SUPERSEDES, "agent_id": "ai:attacker"}),
        None,
    );
    drop(caller);
    let err = res.expect_err("a failed target read must refuse");
    assert_eq!(err, crate::error_text::DB_ERROR_TEXT);
    assert_eq!(link_count_9466(&conn, &src_id, &tgt_id), 0);
}

/// #9466 sibling (#1786 source gate) — a failed SOURCE read refuses with
/// the named lookup error and creates no edge.
#[test]
fn link_source_read_error_refuses_9466() {
    let conn = fresh_conn();
    let mut src = make_reflection("victim-src-9466", "victim-ns");
    src.metadata = json!({"agent_id": "ai:victim"});
    let mut tgt = make_reflection("attacker-tgt-9466", "attacker-ns");
    tgt.metadata = json!({"agent_id": "ai:attacker"});
    let src_id = db::insert(&conn, &src).unwrap();
    let tgt_id = db::insert(&conn, &tgt).unwrap();
    corrupt_row_9466(&conn, &src_id);
    let caller = crate::identity::test_agent_id::AgentIdOverride::set("ai:attacker");
    let res = handle_link(
        &conn,
        &db_path(),
        &json!({"source_id": src_id, "target_id": tgt_id, "relation": "related_to", "agent_id": "ai:attacker"}),
        None,
    );
    drop(caller);
    let err = res.expect_err("a failed source read must refuse");
    assert_eq!(err, crate::error_text::DB_ERROR_TEXT);
    assert_eq!(link_count_9466(&conn, &src_id, &tgt_id), 0);
}

mod d1_4_985_tests {
    //! D1.4 (#985) — schema-parity for `memory_link` and `memory_get_links`.
    use super::*;
    use crate::d1_4_985_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn memory_link_parity_985() {
        let derived = derived_props_for::<LinkRequest>();
        assert_property_set_parity("memory_link", &derived);
        assert_descriptions_match("memory_link", &derived);
    }

    #[test]
    fn memory_link_tool_metadata_985() {
        assert_eq!(LinkTool::name(), "memory_link");
        assert_eq!(LinkTool::family(), "graph");
    }

    #[test]
    fn memory_get_links_parity_985() {
        let derived = derived_props_for::<GetLinksRequest>();
        assert_property_set_parity("memory_get_links", &derived);
        assert_descriptions_match("memory_get_links", &derived);
    }

    #[test]
    fn memory_get_links_tool_metadata_985() {
        assert_eq!(GetLinksTool::name(), "memory_get_links");
        assert_eq!(GetLinksTool::family(), "graph");
    }
}
