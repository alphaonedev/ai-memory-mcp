// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Focused unit tests for the namespace-standard MCP handlers and the
//! governance/hierarchy helpers split from `src/mcp/tools/namespace.rs`.

use super::*;
use crate::models::{Memory, Tier};
use crate::storage as db;
use serde_json::json;

fn fresh_conn() -> rusqlite::Connection {
    db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

fn insert_one(conn: &rusqlite::Connection, ns: &str, title: &str) -> String {
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: format!("body for {title}"),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        // #2541 — unowned fixtures used as namespace standards must be
        // explicitly scope=shared (silent claim/downgrade is forbidden).
        metadata: json!({ "scope": "shared" }),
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
    };
    db::insert(conn, &mem).expect("insert")
}

fn insert_owned(conn: &rusqlite::Connection, ns: &str, title: &str, owner: &str) -> String {
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: format!("body for {title}"),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({ "agent_id": owner }),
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
    };
    db::insert(conn, &mem).expect("insert")
}

#[test]
fn clear_standard_owner_gate_1777() {
    // #1777 — clearing a namespace standard mirrors the SET #929 owner gate:
    // a cross-owner caller is refused; the owner may clear. (#3171 made the
    // gate unconditional — an UNCLAIMED caller no longer skips it; see
    // `clear_standard_omitted_agent_id_still_gates_owned_row_3171`.)
    // Single-operator posture: a sibling `_3171` test that sets
    // `AI_MEMORY_AGENT_ID=ai:bob` must not leak a multi-tenant mismatch
    // into this assertion (macos-fed flake on #3221).
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let id = insert_owned(&conn, "ns-clear-1777", "standard", "ai:alice");
    handle_namespace_set_standard(
        &conn,
        &json!({"namespace": "ns-clear-1777", "id": id, "agent_id": "ai:alice"}),
    )
    .expect("alice sets the standard");

    // ai:bob (claimed, ≠ owner) is refused; the standard remains.
    let err = handle_namespace_clear_standard(
        &conn,
        &json!({"namespace": "ns-clear-1777", "agent_id": "ai:bob"}),
    )
    .expect_err("cross-owner clear must be refused");
    assert!(err.contains("does not own"), "got: {err}");
    assert!(
        db::get_namespace_standard(&conn, "ns-clear-1777")
            .unwrap()
            .is_some(),
        "standard must survive a refused cross-owner clear"
    );

    // The owner ai:alice CAN clear it.
    let ok = handle_namespace_clear_standard(
        &conn,
        &json!({"namespace": "ns-clear-1777", "agent_id": "ai:alice"}),
    );
    assert!(ok.is_ok(), "owner clear must succeed: {ok:?}");
    assert!(
        db::get_namespace_standard(&conn, "ns-clear-1777")
            .unwrap()
            .is_none(),
        "owner clear removes the standard"
    );
}

/// #2545 — claimed non-owner must not clear a SEVERED/dangling binding.
#[test]
fn clear_standard_refuses_unresolvable_binding_2545() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let id = insert_owned(&conn, "ns-clear-2545", "standard", "ai:alice");
    handle_namespace_set_standard(
        &conn,
        &json!({"namespace": "ns-clear-2545", "id": id, "agent_id": "ai:alice"}),
    )
    .expect("alice sets");
    db::delete(&conn, &id).expect("delete standard memory");

    let err = handle_namespace_clear_standard(
        &conn,
        &json!({"namespace": "ns-clear-2545", "agent_id": "ai:bob"}),
    )
    .expect_err("claimed non-owner clear of unresolvable binding must refuse");
    assert!(
        err.contains("unresolvable") || err.contains("does not own"),
        "got: {err}"
    );
    let still: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM namespace_meta WHERE namespace = ?1",
            ["ns-clear-2545"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(still, 1, "namespace_meta row must survive refused clear");
}

/// #3171 — omitting `agent_id` must NOT skip the CLEAR ownership gate,
/// exactly as #2541 established for SET. Pre-fix the gate was
/// caller-opt-in: an `identity_claimed` probe on an UNDECLARED optional
/// param, so omitting it disarmed authz on the one op that disarms every
/// other gate in the namespace (clearing the standard reverts the
/// namespace to permissive allow-on-silence).
#[test]
fn clear_standard_omitted_agent_id_still_gates_owned_row_3171() {
    // Single-operator posture (env unset): a sibling `_3171` test that
    // mutates `AI_MEMORY_AGENT_ID` must not leak a multi-tenant caller
    // into this assertion.
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let id = insert_owned(&conn, "ns-clear-3171", "std", "ai:alice-3171");
    handle_namespace_set_standard(
        &conn,
        &json!({"namespace": "ns-clear-3171", "id": id, "agent_id": "ai:alice-3171"}),
    )
    .expect("alice sets the standard");

    let err = handle_namespace_clear_standard(&conn, &json!({"namespace": "ns-clear-3171"}))
        .expect_err("no agent_id must still refuse clearing an alice-owned standard");
    assert!(err.contains("does not own"), "got: {err}");
    assert!(
        db::get_namespace_standard(&conn, "ns-clear-3171")
            .unwrap()
            .is_some(),
        "the standard must survive the refused unclaimed clear"
    );

    // The trusted in-process (CLI) entry still clears it — the operator
    // remediation path #3171 preserved, mirroring `set_standard_trusted`.
    handle_namespace_clear_standard_trusted(
        &conn,
        &json!({"namespace": "ns-clear-3171"}),
        sentinels::DAEMON_PRINCIPAL,
    )
    .expect("the trusted daemon principal may still clear");
    assert!(
        db::get_namespace_standard(&conn, "ns-clear-3171")
            .unwrap()
            .is_none(),
        "trusted clear removes the standard"
    );
}

/// #3171 — an UNOWNED / `system` standard is still clearable by an
/// unclaimed caller (unowned-pass), so first-clear + fixture flows and the
/// zero-config single-operator posture are byte-unchanged.
#[test]
fn clear_standard_unowned_still_passes_unclaimed_3171() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let id = insert_one(&conn, "ns-clear-unowned-3171", "std");
    handle_namespace_set_standard(
        &conn,
        &json!({"namespace": "ns-clear-unowned-3171", "id": id}),
    )
    .expect("unowned bind ok");
    let ok = handle_namespace_clear_standard(&conn, &json!({"namespace": "ns-clear-unowned-3171"}))
        .expect("unowned standard clears for an unclaimed caller");
    assert_eq!(ok["cleared"], true);
}

/// #2541 hole 1 — omitting agent_id must NOT skip ownership gate.
#[test]
fn set_standard_omitted_agent_id_still_gates_owned_row_2541() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let id = insert_owned(&conn, "ns-opt-in", "std", "ai:alice");
    let err = handle_namespace_set_standard(&conn, &json!({"namespace": "ns-opt-in", "id": id}))
        .expect_err("no agent_id must still refuse binding alice-owned memory");
    assert!(err.contains("does not own"), "got: {err}");
}

/// #2541 hole 2 — unowned bind must NOT rewrite agent_id/scope.
#[test]
fn set_standard_unowned_bind_does_not_claim_rewrite_2541() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "ns-priv".to_string(),
        title: "priv-std".to_string(),
        content: "body".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({}), // unowned, no scope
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
    };
    let id = db::insert(&conn, &mem).expect("insert");
    handle_namespace_set_standard(
        &conn,
        &json!({"namespace": "ns-priv", "id": id, "agent_id": "ai:bob"}),
    )
    .expect("unowned bind allowed without mutation");
    let after = db::get(&conn, &id).unwrap().unwrap();
    assert!(
        after.metadata.get("agent_id").is_none(),
        "must not rewrite agent_id on unowned bind"
    );
    assert!(
        after.metadata.get("scope").is_none(),
        "must not stamp scope=shared on unowned bind"
    );
}

// set_standard: happy path without governance.
#[test]
fn set_standard_happy_path() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let id = insert_one(&conn, "ns-a", "standard");
    let resp =
        handle_namespace_set_standard(&conn, &json!({"namespace": "ns-a", "id": id})).expect("ok");
    assert_eq!(resp["set"], true);
}

// set_standard: with parent.
#[test]
fn set_standard_with_parent_echoed() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    // Seed the parent standard first.
    let parent_id = insert_one(&conn, "parent", "p-standard");
    db::set_namespace_standard(&conn, "parent", &parent_id, None).unwrap();
    let id = insert_one(&conn, "child", "c-standard");
    let resp = handle_namespace_set_standard(
        &conn,
        &json!({"namespace": "child", "id": id, "parent": "parent"}),
    )
    .expect("ok");
    assert_eq!(resp["parent"].as_str(), Some("parent"));
}

// set_standard: missing namespace → typed error.
#[test]
fn set_standard_missing_namespace_errors() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let err = handle_namespace_set_standard(&conn, &json!({"id": "x"})).unwrap_err();
    assert!(err.contains("namespace"), "got: {err}");
}

// set_standard: missing id → typed error.
#[test]
fn set_standard_missing_id_errors() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let err = handle_namespace_set_standard(&conn, &json!({"namespace": "x"})).unwrap_err();
    assert!(err.contains("id"), "got: {err}");
}

// set_standard: invalid namespace rejected (validate_namespace).
#[test]
fn set_standard_invalid_namespace_rejected() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let err = handle_namespace_set_standard(&conn, &json!({"namespace": "has spaces", "id": "x"}))
        .unwrap_err();
    assert!(!err.is_empty());
}

// set_standard: invalid parent namespace rejected.
#[test]
fn set_standard_invalid_parent_rejected() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let id = insert_one(&conn, "ns-parent-bad", "p");
    let err = handle_namespace_set_standard(
        &conn,
        &json!({"namespace": "ns-parent-bad", "id": id, "parent": "has spaces"}),
    )
    .unwrap_err();
    assert!(!err.is_empty());
}

// set_standard: with governance — merged into metadata + echoed.
#[test]
fn set_standard_with_governance_merged() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let id = insert_one(&conn, "ns-gov", "p");
    // GovernancePolicy schema requires `write`; other fields default.
    let governance = json!({"write": "any"});
    let resp = handle_namespace_set_standard(
        &conn,
        &json!({"namespace": "ns-gov", "id": id, "governance": governance.clone()}),
    )
    .expect("ok");
    assert_eq!(resp["governance"], governance);
    // The merged metadata must round-trip through db::get.
    let mem = db::get(&conn, &id).unwrap().unwrap();
    assert!(mem.metadata.get("governance").is_some());
}

// set_standard: invalid governance (deserialization fails).
#[test]
fn set_standard_with_invalid_governance_rejected() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let id = insert_one(&conn, "ns-bad-gov", "p");
    let err = handle_namespace_set_standard(
        &conn,
        &json!({
            "namespace": "ns-bad-gov",
            "id": id,
            "governance": "this is not an object",
        }),
    )
    .unwrap_err();
    assert!(err.contains("invalid governance"), "got: {err}");
}

// set_standard: governance specified but memory id does not exist.
#[test]
fn set_standard_with_governance_unknown_id_errors() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let err = handle_namespace_set_standard(
        &conn,
        &json!({
            "namespace": "ns-missing-id",
            "id": "11111111-2222-3333-4444-555555555555",
            "governance": {"write": "any"},
        }),
    )
    .unwrap_err();
    assert!(err.contains("memory not found"), "got: {err}");
}

// get_standard: missing namespace → typed error.
#[test]
fn get_standard_missing_namespace_errors() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let err = handle_namespace_get_standard(&conn, &json!({}), None).unwrap_err();
    assert!(err.contains("namespace"), "got: {err}");
}

// get_standard: unknown namespace → standard_id null.
#[test]
fn get_standard_unknown_namespace_returns_null() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let resp =
        handle_namespace_get_standard(&conn, &json!({"namespace": "no-such"}), None).expect("ok");
    assert!(resp["standard_id"].is_null());
}

// get_standard: happy path.
#[test]
fn get_standard_happy_path() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let id = insert_one(&conn, "ns-get", "got");
    db::set_namespace_standard(&conn, "ns-get", &id, None).unwrap();
    let resp =
        handle_namespace_get_standard(&conn, &json!({"namespace": "ns-get"}), None).expect("ok");
    assert_eq!(resp["standard_id"].as_str(), Some(id.as_str()));
    assert_eq!(resp["title"].as_str(), Some("got"));
    // #3395: NoGovernance standard memory returns governance: null.
    assert!(resp["governance"].is_null(), "got: {resp}");
}

// get_standard: standard_id present but memory deleted — warning surfaced.
#[test]
fn get_standard_dangling_id_surfaces_warning() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let id = insert_one(&conn, "ns-dangling", "g");
    db::set_namespace_standard(&conn, "ns-dangling", &id, None).unwrap();
    // Now physically delete the memory row.
    conn.execute("DELETE FROM memories WHERE id = ?1", rusqlite::params![&id])
        .unwrap();
    let resp = handle_namespace_get_standard(&conn, &json!({"namespace": "ns-dangling"}), None)
        .expect("ok");
    assert!(resp["warning"].is_string());
}

// get_standard: --inherit returns chain + standards array.
#[test]
fn get_standard_inherit_returns_chain() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let global_id = insert_one(&conn, "*", "global");
    db::set_namespace_standard(&conn, "*", &global_id, None).unwrap();
    let leaf_id = insert_one(&conn, "leaf-ns", "leaf");
    db::set_namespace_standard(&conn, "leaf-ns", &leaf_id, None).unwrap();
    let resp = handle_namespace_get_standard(
        &conn,
        &json!({"namespace": "leaf-ns", "inherit": true}),
        None,
    )
    .expect("ok");
    assert!(resp["chain"].is_array());
    assert!(resp["count"].as_u64().unwrap() >= 1);
}

// clear_standard: happy.
#[test]
fn clear_standard_happy() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let id = insert_one(&conn, "ns-clear", "c");
    db::set_namespace_standard(&conn, "ns-clear", &id, None).unwrap();
    let resp =
        handle_namespace_clear_standard(&conn, &json!({"namespace": "ns-clear"})).expect("ok");
    assert_eq!(resp["cleared"], true);
}

// clear_standard: missing namespace → error.
#[test]
fn clear_standard_missing_namespace_errors() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let err = handle_namespace_clear_standard(&conn, &json!({})).unwrap_err();
    assert!(err.contains("namespace"), "got: {err}");
}

// clear_standard: invalid namespace rejected.
#[test]
fn clear_standard_invalid_namespace_rejected() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let err =
        handle_namespace_clear_standard(&conn, &json!({"namespace": "has spaces"})).unwrap_err();
    assert!(!err.is_empty());
}

// extract_governance: #3395 empty/absent metadata returns null.
#[test]
fn extract_governance_default_when_missing_metadata() {
    let val = json!({"id": "x"});
    let gov = extract_governance(&val);
    assert!(
        gov.is_null(),
        "expected null for absent metadata; got: {gov}"
    );
}

// extract_governance: full metadata with valid governance.
#[test]
fn extract_governance_round_trips_valid_policy() {
    let val = json!({
        "metadata": {
            "governance": {"min_priority": 0}
        }
    });
    let gov = extract_governance(&val);
    assert!(
        gov.is_object(),
        "expected default-or-resolved policy object"
    );
}

// auto_register_path_hierarchy: no-op when parent already set.
#[test]
fn auto_register_noop_when_parent_already_set() {
    let conn = fresh_conn();
    // Seed parent_namespace via direct SQL to bypass auto-detect.
    conn.execute(
        "INSERT INTO namespace_meta (namespace, standard_id, updated_at, parent_namespace)
         VALUES ('child-ns', NULL, '2026-01-01T00:00:00Z', 'set-parent')",
        [],
    )
    .unwrap();
    // Should be a no-op: assert the function does not panic and the
    // parent_namespace value survives.
    auto_register_path_hierarchy(&conn, "child-ns");
    let p: Option<String> = conn
        .query_row(
            "SELECT parent_namespace FROM namespace_meta WHERE namespace = 'child-ns'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(p.as_deref(), Some("set-parent"));
}

// auto_register_path_hierarchy: no namespace_meta row → no-op (no panic).
#[test]
fn auto_register_handles_missing_row_gracefully() {
    let conn = fresh_conn();
    // Should not panic when nothing is set up.
    auto_register_path_hierarchy(&conn, "non-existent-ns");
}

/// #3758 — the REBIND gate at the MCP funnel: the standard CURRENTLY
/// bound decides. bob may not replace alice's binding with a memory of
/// his own (refused with the bare SSOT const — the owner is never named
/// and the binding is untouched); alice replaces her own (PRESENCE); an
/// UNBOUND namespace binds for anyone; the daemon principal, supplied
/// out of band, bypasses.
#[test]
fn issue_3758_rebind_is_gated_on_the_currently_bound_standards_owner() {
    // The reader token (check-test-env-lock arm (h)): the lock, not the
    // unset guard, so this is not an arm (e) helper-routed write either;
    // every caller in this cell is passed explicitly, never read from env.
    let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
    let conn = fresh_conn();
    let ns = "ns-3758";
    let alice_std = insert_owned(&conn, ns, "alice-standard", "ai:alice-3758");
    let alice_std_2 = insert_owned(&conn, ns, "alice-standard-2", "ai:alice-3758");
    let bob_std = insert_owned(&conn, ns, "bob-standard", "ai:bob-3758");

    // UNBOUND namespace: anyone binds their own memory (control).
    handle_namespace_set_standard(
        &conn,
        &json!({"namespace": ns, "id": alice_std, "agent_id": "ai:alice-3758"}),
    )
    .expect("alice binds her standard to an unbound namespace");
    assert_eq!(
        db::get_namespace_standard(&conn, ns).unwrap().as_deref(),
        Some(alice_std.as_str())
    );

    // ABSENCE: bob may not REPLACE alice's binding with his own memory.
    let err = handle_namespace_set_standard(
        &conn,
        &json!({"namespace": ns, "id": bob_std, "agent_id": "ai:bob-3758"}),
    )
    .expect_err("#3758: a rebind of another agent's namespace standard is refused");
    assert_eq!(
        err,
        crate::errors::msg::CALLER_DOES_NOT_OWN_NAMESPACE_STANDARD,
        "the refusal is the bare SSOT const — it names neither the caller nor the owner"
    );
    assert!(
        !err.contains("alice"),
        "the owner must never be named: {err}"
    );
    assert_eq!(
        db::get_namespace_standard(&conn, ns).unwrap().as_deref(),
        Some(alice_std.as_str()),
        "a refused rebind leaves the binding untouched"
    );

    // PRESENCE: the owner replaces her own standard through the same door.
    handle_namespace_set_standard(
        &conn,
        &json!({"namespace": ns, "id": alice_std_2, "agent_id": "ai:alice-3758"}),
    )
    .expect("alice rebinds her own namespace");
    assert_eq!(
        db::get_namespace_standard(&conn, ns).unwrap().as_deref(),
        Some(alice_std_2.as_str())
    );

    // The daemon principal (out of band, never from the wire) bypasses.
    handle_namespace_set_standard_trusted(
        &conn,
        &json!({"namespace": ns, "id": bob_std}),
        sentinels::DAEMON_PRINCIPAL,
    )
    .expect("the trusted daemon principal may rebind any namespace");
    assert_eq!(
        db::get_namespace_standard(&conn, ns).unwrap().as_deref(),
        Some(bob_std.as_str())
    );
}
