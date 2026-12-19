// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Lifecycle transition and `#1974` content-patch tests for `handle_update`.

use super::tests_core::{fresh_conn, make_mem};
use super::*;
use crate::storage as db;

// v0.8.0 Pillar 2 (#1709) — lifecycle transition enforcement on the
// `memory_update` path. A legal advance persists; an illegal one is
// rejected with a typed error; a no-op (same state) succeeds silently.

#[test]
fn lifecycle_legal_open_to_active_to_done_persists() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("lc-legal");
    let id = db::insert(&conn, &mem).expect("insert");
    // Fresh row is `open`.
    let stored = db::get(&conn, &id).unwrap().unwrap();
    assert_eq!(stored.lifecycle_state, LifecycleState::Open);
    // open -> active (legal).
    let out = handle_update(
        &conn,
        &json!({"id": &id, "lifecycle_state": "active"}),
        None,
        None,
        None,
    )
    .expect("open->active is legal");
    assert_eq!(out["updated"].as_bool(), Some(true));
    assert_eq!(
        db::get(&conn, &id).unwrap().unwrap().lifecycle_state,
        LifecycleState::Active
    );
    // active -> done (legal).
    handle_update(
        &conn,
        &json!({"id": &id, "lifecycle_state": "done"}),
        None,
        None,
        None,
    )
    .expect("active->done is legal");
    assert_eq!(
        db::get(&conn, &id).unwrap().unwrap().lifecycle_state,
        LifecycleState::Done
    );
}

#[test]
fn lifecycle_illegal_open_to_done_is_rejected() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("lc-skip");
    let id = db::insert(&conn, &mem).expect("insert");
    let err = handle_update(
        &conn,
        &json!({"id": &id, "lifecycle_state": "done"}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(
        err.contains("illegal lifecycle transition")
            && err.contains("open")
            && err.contains("done"),
        "open->done must be rejected; got: {err}"
    );
    // Stored state is unchanged.
    assert_eq!(
        db::get(&conn, &id).unwrap().unwrap().lifecycle_state,
        LifecycleState::Open
    );
}

#[test]
fn lifecycle_illegal_terminal_done_to_active_is_rejected() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("lc-terminal");
    let id = db::insert(&conn, &mem).expect("insert");
    // Drive to terminal `done` via the legal path.
    handle_update(
        &conn,
        &json!({"id": &id, "lifecycle_state": "active"}),
        None,
        None,
        None,
    )
    .expect("open->active");
    handle_update(
        &conn,
        &json!({"id": &id, "lifecycle_state": "done"}),
        None,
        None,
        None,
    )
    .expect("active->done");
    // done -> active (illegal: terminals go nowhere).
    let err = handle_update(
        &conn,
        &json!({"id": &id, "lifecycle_state": "active"}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(
        err.contains("illegal lifecycle transition"),
        "done->active must be rejected; got: {err}"
    );
}

#[test]
fn lifecycle_unknown_value_is_rejected() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("lc-bogus");
    let id = db::insert(&conn, &mem).expect("insert");
    let err = handle_update(
        &conn,
        &json!({"id": &id, "lifecycle_state": "frobnicated"}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(
        err.contains("invalid lifecycle_state"),
        "unknown lifecycle_state must be rejected; got: {err}"
    );
}

#[test]
fn lifecycle_same_state_is_noop_not_error() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("lc-noop");
    let id = db::insert(&conn, &mem).expect("insert");
    // open -> open is a no-op (no self-loop, but also no error).
    let out = handle_update(
        &conn,
        &json!({"id": &id, "lifecycle_state": "open"}),
        None,
        None,
        None,
    )
    .expect("open->open must be a silent no-op");
    assert_eq!(out["updated"].as_bool(), Some(true));
    assert_eq!(
        db::get(&conn, &id).unwrap().unwrap().lifecycle_state,
        LifecycleState::Open
    );
}

// ---- #1974 content patch primitive (append / unique-match replace) ----

fn patch_conn_with(content: &str) -> (rusqlite::Connection, String) {
    let conn = fresh_conn();
    let mut mem = make_mem("patch");
    mem.content = content.to_string();
    let id = db::insert(&conn, &mem).expect("ins");
    (conn, id)
}

#[test]
fn content_append_concatenates_onto_current() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("base");
    let out = handle_update(
        &conn,
        &json!({"id": id, "content_append": " tail"}),
        None,
        None,
        None,
    )
    .expect("append ok");
    assert_eq!(out["memory"]["content"].as_str(), Some("base tail"));
    // Auto-captured version threaded → CAS bumped 1 → 2.
    assert_eq!(out["memory"]["version"].as_i64(), Some(2));
}

#[test]
fn content_append_empty_rejected() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("base");
    let err = handle_update(
        &conn,
        &json!({"id": id, "content_append": ""}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(
        err.contains("content_append must not be empty"),
        "got: {err}"
    );
}

#[test]
fn content_replace_unique_ok() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("alpha beta gamma");
    let out = handle_update(
        &conn,
        &json!({"id": id, "content_replace_from": "beta", "content_replace_to": "BETA"}),
        None,
        None,
        None,
    )
    .expect("replace ok");
    assert_eq!(out["memory"]["content"].as_str(), Some("alpha BETA gamma"));
}

#[test]
fn content_replace_not_found_errors() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("alpha beta");
    let err = handle_update(
        &conn,
        &json!({"id": id, "content_replace_from": "zzz", "content_replace_to": "x"}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("not found in current content"), "got: {err}");
    // Fail-closed: no bytes changed.
    let after = db::get(&conn, &id).unwrap().unwrap();
    assert_eq!(after.content, "alpha beta");
    assert_eq!(after.version, 1);
}

#[test]
fn content_replace_multiple_errors_no_write() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("x x x");
    let err = handle_update(
        &conn,
        &json!({"id": id, "content_replace_from": "x", "content_replace_to": "y"}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("matched 3 times"), "got: {err}");
    // No partial write: the row is unchanged (fail-closed on non-unique).
    let after = db::get(&conn, &id).unwrap().unwrap();
    assert_eq!(after.content, "x x x");
    assert_eq!(after.version, 1);
}

#[test]
fn content_and_patch_mutually_exclusive() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("base");
    let err = handle_update(
        &conn,
        &json!({"id": id, "content": "full", "content_append": " tail"}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("mutually exclusive"), "got: {err}");
}

#[test]
fn append_plus_replace_is_rejected() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("a b");
    let err = handle_update(
        &conn,
        &json!({
            "id": id,
            "content_append": " tail",
            "content_replace_from": "a",
            "content_replace_to": "z",
        }),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("mutually exclusive"), "got: {err}");
}

#[test]
fn empty_patched_result_rejected() {
    // Replacing the entire content with "" assembles an empty result,
    // which validate_content refuses (proves the RESULT is re-validated,
    // not the fragment).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("solo");
    let err = handle_update(
        &conn,
        &json!({"id": id, "content_replace_from": "solo", "content_replace_to": ""}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("content cannot be empty"), "got: {err}");
    // Fail-closed: the original bytes survive the refused delete-to-empty.
    assert_eq!(db::get(&conn, &id).unwrap().unwrap().content, "solo");
}

#[test]
fn patch_version_fail_close_on_stale_expected() {
    // A caller-supplied expected_version that disagrees with the observed
    // version is refused BEFORE any write (TOCTOU fail-close).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("base"); // version == 1
    let err = handle_update(
        &conn,
        &json!({"id": id, "content_append": " tail", "expected_version": 999}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("conflict"), "got: {err}");
    let after = db::get(&conn, &id).unwrap().unwrap();
    assert_eq!(after.content, "base", "no write on version conflict");
}

#[test]
fn patch_matching_expected_version_succeeds() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("base"); // version == 1
    let out = handle_update(
        &conn,
        &json!({"id": id, "content_append": " tail", "expected_version": 1}),
        None,
        None,
        None,
    )
    .expect("matching version ok");
    assert_eq!(out["memory"]["content"].as_str(), Some("base tail"));
}

#[test]
fn patch_preserves_all_non_content_fields() {
    // Data-integrity: a content patch mutates ONLY the durable TEXT; every
    // other field (tags, priority, namespace, confidence, provenance
    // agent_id) is preserved byte-for-byte — identical to what a full
    // `content` replacement does.
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("keep-fields");
    let before = db::get(&conn, &id).unwrap().unwrap();
    let out = handle_update(
        &conn,
        &json!({"id": id, "content_append": " +"}),
        None,
        None,
        None,
    )
    .expect("append ok");
    assert_eq!(out["memory"]["content"].as_str(), Some("keep-fields +"));
    let after = db::get(&conn, &id).unwrap().unwrap();
    assert_eq!(after.tags, before.tags);
    assert_eq!(after.priority, before.priority);
    assert_eq!(after.namespace, before.namespace);
    assert!((after.confidence - before.confidence).abs() < f64::EPSILON);
    assert_eq!(after.tier, before.tier);
    assert_eq!(
        after.metadata.get("agent_id"),
        before.metadata.get("agent_id"),
        "immutable provenance agent_id preserved across patch"
    );
}

#[test]
fn patch_leaves_genesis_cid_consistent() {
    // #1825 — the content-id is a GENESIS/immutable content-address that
    // sits ALONGSIDE the UUID; the in-place update path (which the patch
    // threads through) does NOT re-stamp it, so the stored cid stays a
    // stable reference and its cid_genesis pre-image stays consistent (no
    // corruption). This asserts the patch inherits that behaviour exactly.
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("genesis body");
    let cid_before = db::get(&conn, &id).unwrap().unwrap().cid;
    assert!(cid_before.is_some(), "insert stamps a genesis cid");
    handle_update(
        &conn,
        &json!({"id": id, "content_append": " edit"}),
        None,
        None,
        None,
    )
    .expect("append ok");
    let after = db::get(&conn, &id).unwrap().unwrap();
    assert_eq!(after.content, "genesis body edit");
    assert_eq!(
        after.cid, cid_before,
        "genesis cid is stable across an in-place content patch"
    );
}

#[test]
fn patch_snapshots_prior_content_for_undo() {
    // #1727 composition: a content-changing patch archives the prior
    // content under archive_reason='in_place_edit' (because it threads
    // through the SAME update_with_expected_version path), so undo-edit
    // can recover the pre-patch text — the durable prior TEXT is never
    // lost. Verified via the archive snapshot slot (encryption off in
    // tests → content column holds plaintext).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("original");
    handle_update(
        &conn,
        &json!({"id": id, "content_replace_from": "original", "content_replace_to": "revised"}),
        None,
        None,
        None,
    )
    .expect("replace ok");
    assert_eq!(db::get(&conn, &id).unwrap().unwrap().content, "revised");
    // The pre-patch content is retrievable from the in_place_edit snapshot.
    let snapshot_content: Option<String> = conn
        .query_row(
            "SELECT content FROM archived_memories \
             WHERE id = ?1 AND archive_reason = ?2",
            rusqlite::params![id, crate::models::field_names::ARCHIVE_REASON_IN_PLACE_EDIT],
            |r| r.get(0),
        )
        .ok();
    assert_eq!(
        snapshot_content.as_deref(),
        Some("original"),
        "prior TEXT preserved in in_place_edit snapshot for undo"
    );
}
