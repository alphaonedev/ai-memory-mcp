// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Provenance, version conflict, `source_uri`, `edit_source`, and governance
//! write-gate tests for `handle_update`.

use super::tests_core::{fresh_conn, make_mem};
use super::*;
use crate::embeddings::test_support::MockEmbedder;
use crate::hnsw::VectorIndex;
use crate::storage as db;

// v0.7.0 Provenance Gap 5 (#888) — edit_source=llm routes through the
// append-and-archive supersede write path: the OLD row lands in
// archived_memories with archive_reason='superseded', a fresh NEW row
// is minted carrying the patched content + metadata.superseded_id, and
// the response surfaces `superseded_id` + `new_id`. Covers the
// `if edit_source.appends_and_archives()` arm in handle_update
// (lines 107-148), including the embedder Some-path re-embed of the
// NEW row + vector-index insert.
#[test]
fn edit_source_llm_appends_and_archives_with_embedder() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("pre-supersede");
    let id = db::insert(&conn, &mem).expect("ins");
    let mock = MockEmbedder::new_local().expect("mock");
    let idx = VectorIndex::empty();
    let out = handle_update(
        &conn,
        &json!({
            "id": &id,
            "content": "llm-rewritten content body",
            "edit_source": "llm",
        }),
        Some(&mock as &dyn crate::embeddings::Embed),
        Some(&idx),
        None,
    )
    .expect("supersede ok");
    assert_eq!(out["updated"].as_bool(), Some(true));
    assert_eq!(out["edit_source"].as_str(), Some("llm"));
    // archived_id == original id; new_id is a freshly-minted uuid
    assert_eq!(out["superseded_id"].as_str(), Some(id.as_str()));
    let new_id = out["new_id"].as_str().expect("new_id present");
    assert_ne!(new_id, id);
    // NEW row carries the patched content + superseded_id pointer
    let new_mem = &out["memory"];
    assert_eq!(
        new_mem["content"].as_str(),
        Some("llm-rewritten content body")
    );
    assert_eq!(
        new_mem["metadata"]["superseded_id"].as_str(),
        Some(id.as_str())
    );
    // Embedding written for the NEW row, indexed by new_id
    let emb = db::get_embedding(&conn, new_id)
        .expect("emb ok")
        .expect("some");
    assert_eq!(emb.len(), 384);
}

// v0.7.0 Provenance Gap 5 (#888) — edit_source=hook variant of the
// append-and-archive path WITHOUT an embedder. Covers the Hook arm of
// `EditSource::appends_and_archives()`, plus the None-embedder branch
// inside the supersede block (lines 126 falsy path), AND the
// happy-path return for the supersede shape (lines 141-147).
#[test]
fn edit_source_hook_appends_and_archives_no_embedder() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("pre-hook");
    let id = db::insert(&conn, &mem).expect("ins");
    let out = handle_update(
        &conn,
        &json!({
            "id": &id,
            "title": "hook-edited title",
            "edit_source": "hook",
        }),
        None,
        None,
        None,
    )
    .expect("hook supersede ok");
    assert_eq!(out["edit_source"].as_str(), Some("hook"));
    assert_eq!(out["superseded_id"].as_str(), Some(id.as_str()));
    let new_id = out["new_id"].as_str().expect("new_id present");
    assert_ne!(new_id, id);
    assert_eq!(out["memory"]["title"].as_str(), Some("hook-edited title"));
    // No embedder → no embedding row for the new id.
    assert!(
        db::get_embedding(&conn, new_id).expect("ok").is_none(),
        "no embedder ⇒ no embedding persisted on the new row"
    );
}

// v0.7.0 Provenance Gap 1 (#884) — when `expected_version` is supplied
// and drifts from the stored row's version, the storage layer returns
// a typed VersionConflict; handle_update funnels it through
// `conflict_or_string`, which emits a JSON CONFLICT envelope as the
// Err string. Covers lines 165 (map_err on the in-place path) +
// 199-208 (the VersionConflict downcast arm) end-to-end.
#[test]
fn expected_version_conflict_returns_json_envelope() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("verconflict");
    let id = db::insert(&conn, &mem).expect("ins");
    // Bump version to 2 with a no-expectation update, so the next
    // expected_version=1 call drifts.
    let _ =
        handle_update(&conn, &json!({"id": &id, "priority": 6}), None, None, None).expect("bump");
    let err = handle_update(
        &conn,
        &json!({
            "id": &id,
            "title": "stale write",
            "expected_version": 1,
        }),
        None,
        None,
        None,
    )
    .unwrap_err();
    // Err is the JSON CONFLICT envelope minted by conflict_or_string.
    let v: serde_json::Value = serde_json::from_str(&err).expect("json envelope");
    assert_eq!(v["status"].as_str(), Some("conflict"));
    assert_eq!(v["id"].as_str(), Some(id.as_str()));
    assert_eq!(v["expected_version"].as_i64(), Some(1));
    assert_eq!(v["current_version"].as_i64(), Some(2));
}

// v0.7.0 Provenance Gap 2 (#906) — source_uri opt-in patch is
// validated before the storage write. Covers the
// `if let Some(uri) = source_uri { validate::validate_source_uri(...) }`
// arm at lines 85-87 — both the happy validate-pass branch and the
// reject branch for a bare string without a recognised scheme.
#[test]
fn source_uri_valid_passes_through_and_invalid_rejects() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("srcuri");
    let id = db::insert(&conn, &mem).expect("ins");
    // Happy: doc: scheme is accepted by validate_source_uri.
    let ok = handle_update(
        &conn,
        &json!({"id": &id, "source_uri": "doc:internal-ref-42"}),
        None,
        None,
        None,
    )
    .expect("valid source_uri");
    assert_eq!(ok["updated"].as_bool(), Some(true));
    assert_eq!(
        ok["memory"]["source_uri"].as_str(),
        Some("doc:internal-ref-42")
    );
    // Reject: bare string without a recognised scheme.
    let err = handle_update(
        &conn,
        &json!({"id": &id, "source_uri": "example.com/no-scheme"}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(!err.is_empty(), "source_uri must be rejected");
    assert!(
        err.to_lowercase().contains("source uri")
            || err.to_lowercase().contains("source_uri")
            || err.to_lowercase().contains("scheme"),
        "error should reference source uri / scheme; got: {err}"
    );
}

// v0.7.0 H1 (HIGH) regression — the mutating `update` verb must pass
// through the same write-gate as `store`/`delete`/`promote`. Install
// a `write: Owner` governance policy on a namespace, then attempt an
// update by a non-owner agent and assert it is denied. Pre-fix this
// returned Ok(updated) because `handle_update` never consulted
// governance.
fn install_write_owner_policy(conn: &rusqlite::Connection, ns: &str, owner: &str) {
    use crate::models::{ApproverType, CorePolicy, GovernancePolicy, default_metadata};
    let policy = GovernancePolicy {
        core: CorePolicy {
            write: crate::models::GovernanceLevel::Owner,
            approver: ApproverType::Human,
            ..CorePolicy::default()
        },
        ..Default::default()
    };
    let mut metadata = default_metadata();
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert(
            "agent_id".to_string(),
            serde_json::Value::String(owner.to_string()),
        );
        obj.insert(
            "governance".to_string(),
            serde_json::to_value(&policy).unwrap(),
        );
    }
    let mut standard = make_mem("std");
    standard.namespace = format!("_standards-{ns}");
    standard.title = format!("std-{ns}");
    standard.metadata = metadata;
    let sid = db::insert(conn, &standard).expect("insert standard");
    db::set_namespace_standard(conn, ns, &sid, None).expect("set standard");
}

#[test]
fn governance_deny_blocks_update_by_non_owner() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let _gate = crate::config::lock_permissions_mode_for_test();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Enforce,
    );
    let conn = fresh_conn();
    let ns = "gov-deny-upd";
    install_write_owner_policy(&conn, ns, "ai:alice");
    let mut mem = make_mem("target");
    mem.namespace = ns.to_string();
    mem.metadata = json!({"agent_id": "ai:alice"});
    let id = db::insert(&conn, &mem).expect("insert");
    let err = handle_update(
        &conn,
        &json!({"id": id, "title": "evil rewrite", "agent_id": "ai:eve"}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(
        err.contains("governance") || err.contains("denied") || err.contains("owner"),
        "non-owner update must be gated; got: {err}"
    );
    crate::config::clear_permissions_mode_override_for_test();
}

/// v0.7.x issue #1600 regression — explicit `edit_source: "agent"`
/// is honoured: in-place mutation (NO append-and-archive — same id,
/// no superseded_id/new_id in the response) and the response echoes
/// `edit_source = "agent"`.
#[test]
fn issue_1600_explicit_agent_edit_source_mutates_in_place() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("agent-inplace");
    let id = db::insert(&conn, &mem).expect("ins");
    let out = handle_update(
        &conn,
        &json!({
            "id": &id,
            "content": "agent-edited content body",
            "edit_source": "agent",
        }),
        None,
        None,
        None,
    )
    .expect("agent edit ok");
    assert_eq!(out["updated"].as_bool(), Some(true));
    assert_eq!(out["edit_source"].as_str(), Some("agent"));
    assert!(
        out.get("superseded_id").is_none() && out.get("new_id").is_none(),
        "#1600: agent edits must NOT route append-and-archive"
    );
    assert_eq!(out["memory"]["id"].as_str(), Some(id.as_str()));
    assert_eq!(
        out["memory"]["content"].as_str(),
        Some("agent-edited content body")
    );
}

/// v0.7.x issue #1600 regression — an UNKNOWN `edit_source` value
/// is a validation ERROR naming the valid set (pre-fix it silently
/// defaulted to Human and mutated in place).
#[test]
fn issue_1600_unknown_edit_source_errors_listing_valid_values() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("robot-reject");
    let id = db::insert(&conn, &mem).expect("ins");
    let err = handle_update(
        &conn,
        &json!({"id": &id, "title": "should not land", "edit_source": "robot"}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(
        err.contains("invalid edit_source 'robot'"),
        "must name the rejected value; got: {err}"
    );
    for valid in EditSource::ALL {
        assert!(
            err.contains(valid.as_str()),
            "error must list '{}' in the valid set; got: {err}",
            valid.as_str()
        );
    }
    // The silently-defaulting pre-fix behaviour mutated the row.
    let row = db::get(&conn, &id).expect("get").expect("row");
    assert_eq!(row.title, "robot-reject", "row must be untouched");
}

/// v0.7.x issue #1600 regression — OMITTED `edit_source` derives
/// from the resolved caller agent id: an `ai:`-prefixed NHI caller
/// defaults to `agent` (in-place), every other shape keeps the
/// historical `human` default.
#[test]
fn issue_1600_omitted_edit_source_derives_from_caller_id() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("derive-default");
    let id = db::insert(&conn, &mem).expect("ins");
    // ai:-prefixed caller → agent.
    let out = handle_update(
        &conn,
        &json!({"id": &id, "priority": 7, "agent_id": "ai:grok-4@dogfood:pid-9"}),
        None,
        None,
        None,
    )
    .expect("ok");
    assert_eq!(
        out["edit_source"].as_str(),
        Some("agent"),
        "#1600: omitted edit_source + ai:-prefixed caller must default to agent"
    );
    assert!(out.get("new_id").is_none(), "agent default stays in-place");
    // Non-NHI caller shape → human (the historical default).
    let out = handle_update(
        &conn,
        &json!({"id": &id, "priority": 8, "agent_id": "host:box-1"}),
        None,
        None,
        None,
    )
    .expect("ok");
    assert_eq!(
        out["edit_source"].as_str(),
        Some("human"),
        "non-ai callers keep the historical human default"
    );
}

#[test]
fn governance_allows_update_in_ungoverned_namespace() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    // Default (no namespace standard) → write-gate is transparent.
    let conn = fresh_conn();
    let mem = make_mem("ok");
    let id = db::insert(&conn, &mem).expect("insert");
    let out = handle_update(
        &conn,
        &json!({"id": id, "title": "fine rewrite"}),
        None,
        None,
        None,
    )
    .expect("ungoverned update should pass the gate");
    assert_eq!(out["updated"].as_bool(), Some(true));
}
