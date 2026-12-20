// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Guarded MCP checkpoint handler tests split from `checkpoint.rs`.

use super::*;

fn fresh() -> rusqlite::Connection {
    crate::storage::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

#[test]
fn create_query_resolve_verify_roundtrips_over_mcp() {
    // #8759 — resolve binds `resolved_by` to the MCP principal; pin the
    // single-operator posture on this thread.
    let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh();
    // Create a pending checkpoint.
    let created = handle_checkpoint_create(
        &conn,
        &json!({
            "namespace": "_cp",
            "title": "ship the release",
            "condition_type": "approval",
            "condition": {"who": "operator"},
            "created_by": "agent-a",
        }),
    )
    .expect("create ok");
    let id = created[param_names::ID]
        .as_str()
        .expect("id present")
        .to_string();
    assert_eq!(created["checkpoint"]["state"].as_str(), Some("pending"));
    assert_eq!(
        created["checkpoint"]["condition_type"].as_str(),
        Some("approval")
    );

    // Query for the namespace finds it.
    let queried = handle_checkpoint_query(&conn, &json!({ "namespace": "_cp" })).expect("query ok");
    let arr = queried["checkpoints"]
        .as_array()
        .expect("checkpoints array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"].as_str(), Some(id.as_str()));

    // Query narrowed by state=pending still finds it.
    let pending =
        handle_checkpoint_query(&conn, &json!({ "namespace": "_cp", "state": "pending" }))
            .expect("query ok");
    assert_eq!(pending["checkpoints"].as_array().expect("array").len(), 1);

    // Resolve it (unsigned — no keypair).
    let resolved = handle_checkpoint_resolve(
        &conn,
        &json!({
            "id": id,
            "state": "resolved",
            "resolved_by": "agent-b",
            "resolution": "approved",
            "resolution_note": "looks good",
        }),
        None,
    )
    .expect("resolve ok");
    assert_eq!(resolved["attest_level"].as_str(), Some("unsigned"));
    assert_eq!(resolved["checkpoint"]["state"].as_str(), Some("resolved"));
    assert_eq!(
        resolved["checkpoint"]["resolved_by"].as_str(),
        Some("agent-b")
    );

    // Verify reports false for the unsigned resolution.
    let verified = handle_checkpoint_verify(&conn, &json!({ "id": id })).expect("verify ok");
    assert_eq!(verified["verified"].as_bool(), Some(false));
    assert_eq!(verified["checkpoint"]["state"].as_str(), Some("resolved"));
}

#[test]
fn resolve_rejects_invalid_state() {
    // #8759 — resolve binds `resolved_by` to the MCP principal; pin the
    // single-operator posture on this thread.
    let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh();
    let created = handle_checkpoint_create(&conn, &json!({ "namespace": "_cp", "title": "t" }))
        .expect("create ok");
    let id = created[param_names::ID].as_str().expect("id present");
    let err = handle_checkpoint_resolve(
        &conn,
        &json!({ "id": id, "state": "pending", "resolved_by": "x" }),
        None,
    )
    .expect_err("invalid state must error");
    assert!(err.contains("resolved"), "error names valid states: {err}");
}

#[test]
fn resolve_missing_id_errors() {
    // #8759 — resolve binds `resolved_by` to the MCP principal; pin the
    // single-operator posture on this thread.
    let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh();
    let err = handle_checkpoint_resolve(
        &conn,
        &json!({ "id": "nope", "state": "resolved", "resolved_by": "x" }),
        None,
    )
    .expect_err("missing id must error");
    assert!(err.contains("not found"), "error reports absence: {err}");
}

/// #3171 Fable MED (3) — blank/absent schema-REQUIRED strings refuse.
#[test]
fn resolve_refuses_blank_id_and_resolved_by_3171() {
    // #8759 — resolve binds `resolved_by` to the MCP principal; pin the
    // single-operator posture on this thread.
    let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh();
    let created = handle_checkpoint_create(&conn, &json!({ "namespace": "_cp", "title": "t" }))
        .expect("create ok");
    let id = created[param_names::ID].as_str().expect("id present");
    let err = handle_checkpoint_resolve(
        &conn,
        &json!({ "state": "resolved", "resolved_by": "x" }),
        None,
    )
    .expect_err("absent id must refuse");
    assert!(err.contains("id is required"), "got: {err}");
    let err = handle_checkpoint_resolve(
        &conn,
        &json!({ "id": "  ", "state": "resolved", "resolved_by": "x" }),
        None,
    )
    .expect_err("blank id must refuse");
    assert!(err.contains("id is required"), "got: {err}");
    let err = handle_checkpoint_resolve(&conn, &json!({ "id": id, "state": "resolved" }), None)
        .expect_err("absent resolved_by must refuse");
    assert!(err.contains("resolved_by is required"), "got: {err}");
    let err = handle_checkpoint_resolve(
        &conn,
        &json!({ "id": id, "state": "resolved", "resolved_by": "" }),
        None,
    )
    .expect_err("blank resolved_by must refuse");
    assert!(err.contains("resolved_by is required"), "got: {err}");
}

/// #3368 — a `resolved_by` carrying control characters / injected text is
/// REFUSED before any state change or audit emit; a clean id still
/// resolves (denied AND allowed path).
#[test]
fn resolve_refuses_malformed_resolved_by_3368() {
    let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh();
    let created = handle_checkpoint_create(
        &conn,
        &json!({ "namespace": "_cp", "title": "t", "created_by": "agent-a" }),
    )
    .expect("create ok");
    let id = created[param_names::ID]
        .as_str()
        .expect("id present")
        .to_string();
    let audit_rows = |conn: &rusqlite::Connection| -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            rusqlite::params![crate::coordination_audit::CHECKPOINT_RESOLVE],
            |r| r.get(0),
        )
        .expect("count audit rows")
    };

    // One byte over the 128-byte agent-id ceiling.
    let long_id = "a".repeat(129);
    for bad in [
        "ai:x\nINJECTED",
        "ai:x\r\nforged line",
        "ai:x\u{0}nul",
        "has spaces;DROP",
        "../x",
        "daemon",
        "system",
        long_id.as_str(),
    ] {
        let err = handle_checkpoint_resolve(
            &conn,
            &json!({ "id": id, "state": "resolved", "resolved_by": bad }),
            None,
        )
        .expect_err("a malformed resolved_by must be refused");
        assert!(err.contains("invalid agent_id"), "got: {err}");
        let cp = crate::checkpoints::get(&conn, &id)
            .expect("get ok")
            .expect("row present");
        assert_eq!(cp.state, crate::models::CheckpointState::Pending);
        assert!(cp.resolved_by.is_none(), "no state change on refusal");
        assert_eq!(audit_rows(&conn), 0, "no audit row on refusal");
    }

    // A bad resolver on an UNKNOWN id is refused as invalid input, not
    // reported as "not found" (validation precedes the lookup).
    let err = handle_checkpoint_resolve(
        &conn,
        &json!({ "id": "no-such-id", "state": "resolved", "resolved_by": "ai:x\nINJECTED" }),
        None,
    )
    .expect_err("malformed resolved_by on an unknown id is refused");
    assert!(err.contains("invalid agent_id"), "got: {err}");

    // #8759 / #8773 — the legacy lane now binds `resolved_by` to the
    // enforced caller: a differing well-formed resolver is refused with
    // the named error (this line used to pin the forgery as accepted),
    // and the caller resolving as itself succeeds.
    let _bound = crate::identity::test_agent_id::AgentIdOverride::set("ai:node");
    let err = handle_checkpoint_resolve(
        &conn,
        &json!({ "id": id, "state": "resolved", "resolved_by": "ai:worker-1" }),
        None,
    )
    .expect_err("a foreign resolved_by is refused");
    assert_eq!(
        err,
        "acting_identity_mismatch: caller 'ai:node' may only resolve a checkpoint \
         as itself (resolved_by 'ai:worker-1')"
    );
    assert_eq!(audit_rows(&conn), 0, "no audit row on the refusal");
    let ok = handle_checkpoint_resolve(
        &conn,
        &json!({ "id": id, "state": "resolved", "resolved_by": "ai:node" }),
        None,
    )
    .expect("the caller resolving as itself succeeds");
    assert_eq!(ok["checkpoint"]["resolved_by"].as_str(), Some("ai:node"));
    assert_eq!(audit_rows(&conn), 1, "exactly one audit row on success");
}

/// #3368 — the pre-existing `require_str` trim stays in force: a padded
/// but otherwise valid resolver is stored trimmed (never with the padding),
/// and an all-whitespace one is refused as missing.
#[test]
fn resolve_trims_padded_resolved_by_3368() {
    let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh();
    let created = handle_checkpoint_create(
        &conn,
        &json!({ "namespace": "_cp", "title": "t", "created_by": "agent-a" }),
    )
    .expect("create ok");
    let id = created[param_names::ID]
        .as_str()
        .expect("id present")
        .to_string();
    let err = handle_checkpoint_resolve(
        &conn,
        &json!({ "id": id, "state": "resolved", "resolved_by": "   " }),
        None,
    )
    .expect_err("blank resolved_by refused");
    assert!(err.contains("resolved_by is required"), "got: {err}");
    let ok = handle_checkpoint_resolve(
        &conn,
        &json!({ "id": id, "state": "resolved", "resolved_by": "  ai:pad  " }),
        None,
    )
    .expect("padded valid id resolves");
    assert_eq!(ok["checkpoint"]["resolved_by"].as_str(), Some("ai:pad"));
}

/// #1722 — resolving a checkpoint appends one
/// `coordination.checkpoint_resolve` audit row attributed to the
/// resolving agent; the append-only chain stays intact.
#[test]
fn resolve_emits_signed_events_audit_row_1722() {
    // #8759 — resolve binds `resolved_by` to the MCP principal; pin the
    // single-operator posture on this thread.
    let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh();
    let created = handle_checkpoint_create(
        &conn,
        &json!({ "namespace": "_cp", "title": "t", "created_by": "agent-a" }),
    )
    .expect("create ok");
    let id = created[param_names::ID]
        .as_str()
        .expect("id present")
        .to_string();

    handle_checkpoint_resolve(
        &conn,
        &json!({ "id": id, "state": "resolved", "resolved_by": "agent-b" }),
        None,
    )
    .expect("resolve ok");

    let (count, agent): (i64, String) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(MAX(agent_id), '') FROM signed_events \
             WHERE event_type = ?1",
            rusqlite::params![crate::coordination_audit::CHECKPOINT_RESOLVE],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("query audit row");
    assert_eq!(count, 1, "one coordination.checkpoint_resolve row");
    assert_eq!(agent, "agent-b", "row attributed to the resolver");

    let report = crate::signed_events::verify_audit_trail(&conn, None, None).expect("verify");
    assert!(report.chain_intact, "chain must verify; report={report:?}");
}

#[test]
fn create_driver_fault_renders_closed_3766() {
    let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
    let conn = fresh();
    conn.execute_batch("DROP TABLE checkpoints")
        .expect("drop checkpoints");
    let err = handle_checkpoint_create(
        &conn,
        &json!({
            "namespace": "_cp",
            "title": "ship the release",
            "condition_type": "approval",
            "condition": {"who": "operator"},
            "created_by": "agent-a",
        }),
    )
    .expect_err("a dropped checkpoints table must fail the create");
    assert_eq!(
        err,
        crate::mcp::error_text::DB_ERROR_TEXT,
        "the caller gets the class, got: {err}"
    );
    assert!(
        !err.contains("no such table") && !err.contains("checkpoints"),
        "#3766: driver text must not cross to the caller: {err}"
    );
}

#[test]
fn create_validation_refusal_passes_through_3766() {
    let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
    let conn = fresh();
    let err = handle_checkpoint_create(&conn, &json!({ "namespace": "", "title": "t" }))
        .expect_err("an empty namespace must be refused");
    assert_ne!(
        err,
        crate::mcp::error_text::DB_ERROR_TEXT,
        "an own-vocabulary refusal must not be flattened to the class: {err}"
    );
    assert!(
        err.contains("namespace"),
        "the refusal must still name the bad field: {err}"
    );
}
