// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure and thread-local-principal handler tests split from `src/mcp/tools/action.rs`.
//! Tests holding the process-global env guard/mutation sites remain in `action.rs`.

use super::*;

fn fresh() -> rusqlite::Connection {
    crate::storage::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

#[test]
fn create_then_get_roundtrips_over_mcp() {
    let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh();
    let created = handle_action_create(
        &conn,
        &json!({
            "namespace": "_act",
            "kind": "test.kind",
            "title": "t",
            "payload": {"a": 1},
            "priority": 5,
            "agent_id": "agent-x",
        }),
    )
    .expect("create ok");
    let id = created[param_names::ID].as_str().expect("id present");
    assert_eq!(created["action"]["state"].as_str(), Some("pending"));

    let got = handle_action_get(&conn, &json!({ "id": id })).expect("get ok");
    assert_eq!(got["action"]["namespace"].as_str(), Some("_act"));
    assert_eq!(got["action"]["kind"].as_str(), Some("test.kind"));
    assert_eq!(got["action"]["priority"].as_i64(), Some(5));
    assert_eq!(got["action"]["agent_id"].as_str(), Some("agent-x"));
}

#[test]
fn get_absent_returns_null_action() {
    let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh();
    let got = handle_action_get(&conn, &json!({ "id": "missing" })).expect("get ok");
    assert!(got["action"].is_null());
}

/// #1807 (SECURITY) — coordination create-paths must be quota'd + payload-
/// bounded. (a) An action whose metadata exceeds the memory-write metadata
/// size limit is refused. (b) Once the owning agent's per-namespace storage
/// cap is reached, a further create is refused with the quota error — while
/// a fresh-namespace create under the default 100 MiB cap still succeeds
/// (the gate rejects ONLY at the cap, so normal coordination is unaffected).
#[test]
fn action_create_enforces_metadata_size_and_storage_quota_1807() {
    let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh();

    // (a) oversized metadata is refused (>65_536 serialized bytes).
    let huge = "x".repeat(70_000);
    let r = handle_action_create(
        &conn,
        &json!({
            "namespace": "_act", "kind": "k", "title": "t", "agent_id": "a",
            "metadata": { "big": huge },
        }),
    );
    assert!(
        r.is_err(),
        "#1807: oversized metadata must be rejected, got {r:?}"
    );

    // Blast-radius: a normal create on a fresh DB (default cap) succeeds.
    handle_action_create(
        &conn,
        &json!({ "namespace": "_act", "kind": "k", "title": "t", "agent_id": "a",
                 "payload": {"x": 1} }),
    )
    .expect("#1807: normal create under default cap must succeed");

    // (b) drop the agent's per-namespace cap to its current usage, then the
    // next non-empty create exceeds it and is refused by the storage quota.
    conn.execute(
        "UPDATE agent_quotas SET max_storage_bytes = current_storage_bytes
         WHERE agent_id = 'a' AND namespace = '_act'",
        [],
    )
    .expect("pin cap to current usage");
    let over = handle_action_create(
        &conn,
        &json!({ "namespace": "_act", "kind": "k", "title": "t", "agent_id": "a",
                 "payload": {"more": "data-past-the-cap"} }),
    );
    assert!(
        over.is_err(),
        "#1807: over-cap create must be refused, got {over:?}"
    );

    // Unowned action (no agent_id) is never charged — still creates fine
    // even with the (different) default-keyed quota row.
    handle_action_create(
        &conn,
        &json!({ "namespace": "_act", "kind": "k", "title": "t" }),
    )
    .expect("#1807: unowned create is uncharged and succeeds");
}

#[test]
fn transition_list_edges_roundtrip_over_mcp() {
    // #8759 — the transition binds `claimed_by` to the MCP principal;
    // pin the single-operator posture on this thread.
    let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh();
    let created = handle_action_create(
        &conn,
        &json!({ "namespace": "_act", "kind": "k", "title": "t" }),
    )
    .expect("create ok");
    let id = created[param_names::ID]
        .as_str()
        .expect("id present")
        .to_string();

    // Legal transition pending -> claimed.
    let moved = handle_action_transition(
        &conn,
        &json!({ "id": id, "to": "claimed", "claimed_by": "holder-1" }),
    )
    .expect("transition ok");
    assert_eq!(moved["action"]["state"].as_str(), Some("claimed"));
    assert_eq!(moved["action"]["claimed_by"].as_str(), Some("holder-1"));

    // Illegal transition claimed -> done is reported as an error.
    let illegal = handle_action_transition(&conn, &json!({ "id": id, "to": "done" }));
    assert!(illegal.is_err());

    // Unknown id is an error.
    let absent = handle_action_transition(&conn, &json!({ "id": "missing", "to": "claimed" }));
    assert!(absent.is_err());

    // List filtered by state.
    let listed = handle_action_list(&conn, &json!({ "state": "claimed" })).expect("list ok");
    let arr = listed["actions"].as_array().expect("actions array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"].as_str(), Some(id.as_str()));

    // Add a second action + an edge between them.
    let other = handle_action_create(
        &conn,
        &json!({ "namespace": "_act", "kind": "k", "title": "t2" }),
    )
    .expect("create ok");
    let other_id = other[param_names::ID].as_str().expect("id present");
    let added = handle_action_add_edge(
        &conn,
        &json!({ "from_action": id, "to_action": other_id, "edge_type": "requires" }),
    )
    .expect("add_edge ok");
    assert_eq!(added["ok"].as_bool(), Some(true));

    let edges = handle_action_edges(&conn, &json!({ "id": id })).expect("edges ok");
    let edge_arr = edges["edges"].as_array().expect("edges array");
    assert_eq!(edge_arr.len(), 1);
    assert_eq!(edge_arr[0]["edge_type"].as_str(), Some("requires"));
}

#[test]
fn transition_invalid_state_name_errors() {
    // #8759 — the transition binds `claimed_by` to the MCP principal;
    // pin the single-operator posture on this thread.
    let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh();
    let created = handle_action_create(
        &conn,
        &json!({ "namespace": "_act", "kind": "k", "title": "t" }),
    )
    .expect("create ok");
    let id = created[param_names::ID].as_str().expect("id present");
    let bad = handle_action_transition(&conn, &json!({ "id": id, "to": "bogus" }));
    assert!(bad.is_err());

    let bad_edge = handle_action_add_edge(
        &conn,
        &json!({ "from_action": id, "to_action": id, "edge_type": "bogus" }),
    );
    assert!(bad_edge.is_err());
}

/// #3008 — the add-edge handler refuses a self-edge and an ordering cycle
/// with a descriptive error (instead of silently wedging the frontier).
#[test]
fn add_edge_handler_refuses_self_edge_and_cycle_3008() {
    let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh();
    for t in ["a", "b"] {
        handle_action_create(
            &conn,
            &json!({ "namespace": "_act", "kind": "k", "title": t, "agent_id": "ai:w" }),
        )
        .expect("create ok");
    }
    // Fetch ids by listing (create returns them, but list is simpler here).
    let listed = handle_action_list(&conn, &json!({ "namespace": "_act" })).expect("list");
    let ids: Vec<String> = listed["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap().to_string())
        .collect();
    let (a_id, b_id) = (&ids[0], &ids[1]);

    // Self-edge refused with a descriptive message.
    let self_err = handle_action_add_edge(
        &conn,
        &json!({ "from_action": a_id, "to_action": a_id, "edge_type": "requires" }),
    )
    .expect_err("self-edge refused");
    assert!(self_err.contains("self-edge"), "{self_err}");

    // a requires b is fine; b requires a would cycle → refused.
    handle_action_add_edge(
        &conn,
        &json!({ "from_action": a_id, "to_action": b_id, "edge_type": "requires" }),
    )
    .expect("a requires b ok");
    let cycle_err = handle_action_add_edge(
        &conn,
        &json!({ "from_action": b_id, "to_action": a_id, "edge_type": "requires" }),
    )
    .expect_err("cycle refused");
    assert!(cycle_err.contains("cycle"), "{cycle_err}");
}

/// #2997 — on an MCP-stdio-only deployment (no background sweep), the
/// coordination read/lease surfaces piggyback the lease-expiry sweep: a dead
/// worker's expired lease is reclaimed and its stranded `claimed` action is
/// requeued to `pending`, so `memory_action_frontier` surfaces it again
/// instead of stranding it forever.
#[test]
fn frontier_sweeps_expired_leases_and_requeues_stranded_action_2997() {
    // #8759 — the transition binds `claimed_by` to the MCP principal;
    // pin the single-operator posture on this thread.
    let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh();
    let created = handle_action_create(
        &conn,
        &json!({ "namespace": "_act", "kind": "k", "title": "t" }),
    )
    .expect("create ok");
    let id = created[param_names::ID].as_str().expect("id").to_string();

    // A dead worker claims the action, holding a lease that is ALREADY
    // expired (inserted directly to bypass the ttl>0 clamp).
    handle_action_transition(
        &conn,
        &json!({ "id": id, "to": "claimed", "claimed_by": "ai:dead-worker" }),
    )
    .expect("claim ok");
    let now = chrono::Utc::now().timestamp();
    crate::actions::lease_acquire(&conn, &id, "ai:dead-worker", now - 100, now - 1)
        .expect("acquire an already-expired lease");

    // The claimed action is stranded (absent from the frontier); the
    // frontier handler's piggybacked sweep reclaims + requeues it.
    let f = handle_action_frontier(&conn, &json!({ "namespace": "_act" })).expect("frontier ok");
    let ids: Vec<&str> = f["actions"]
        .as_array()
        .expect("actions array")
        .iter()
        .filter_map(|a| a["id"].as_str())
        .collect();
    assert!(
        ids.contains(&id.as_str()),
        "the stranded action is requeued and back on the frontier"
    );

    // It is pending again with the dead holder's claim cleared.
    let got = crate::actions::get(&conn, &id)
        .expect("get")
        .expect("present");
    assert_eq!(got.state, crate::models::ActionState::Pending);
    assert!(
        got.claimed_by.is_none(),
        "the dead worker's claim is cleared"
    );
}

#[test]
fn create_defaults_unspecified_optionals() {
    let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh();
    let created = handle_action_create(
        &conn,
        &json!({ "namespace": "_act", "kind": "k", "title": "t" }),
    )
    .expect("create ok");
    assert_eq!(created["action"]["priority"].as_i64(), Some(0));
    // #2998 — an omitted agent_id no longer stores NULL: the create resolves
    // the durable ambient actor so every action is attributed + quota-charged.
    assert!(
        created["action"]["agent_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "omitted agent_id resolves to a non-empty ambient actor"
    );
    // created_at/updated_at are populated, non-zero unix seconds.
    let created_at = created["action"]["created_at"]
        .as_i64()
        .expect("created_at present");
    assert!(created_at > 0);
}

/// #2998 — the create surface validates its inputs and ALWAYS attributes a
/// resolved actor: a path-traversal namespace, an empty title, an oversized
/// payload, and a control-char `agent_id` (log-injection into the audit
/// identity fields) are all refused; an omitted `agent_id` resolves to a
/// non-empty ambient actor so the write is charged rather than uncharged.
#[test]
fn action_create_validates_inputs_and_attributes_actor_2998() {
    let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh();
    assert!(
        handle_action_create(
            &conn,
            &json!({ "namespace": "../../etc/passwd", "kind": "k", "title": "t" })
        )
        .is_err(),
        "path-traversal namespace refused"
    );
    assert!(
        handle_action_create(
            &conn,
            &json!({ "namespace": "_act", "kind": "k", "title": "  " })
        )
        .is_err(),
        "empty title refused"
    );
    let big = "x".repeat(70_000);
    assert!(
        handle_action_create(
            &conn,
            &json!({ "namespace": "_act", "kind": "k", "title": "t", "payload": { "b": big } })
        )
        .is_err(),
        "oversized payload refused"
    );
    assert!(
        handle_action_create(
            &conn,
            &json!({ "namespace": "_act", "kind": "k", "title": "t", "agent_id": "bad\nid" })
        )
        .is_err(),
        "control-char agent_id refused (log-injection guard)"
    );
    let ok = handle_action_create(
        &conn,
        &json!({ "namespace": "_act", "kind": "k", "title": "t" }),
    )
    .expect("benign create ok");
    assert!(
        ok["action"]["agent_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "omitted agent_id resolves to a non-empty ambient actor"
    );
}

#[test]
fn frontier_and_next_over_mcp() {
    let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh();
    // A pending action with no blocking edges is on the frontier; a
    // second action requiring a still-pending prerequisite is not.
    let a = handle_action_create(
        &conn,
        &json!({ "namespace": "_act", "kind": "k", "title": "ready", "priority": 9 }),
    )
    .expect("create A ok");
    let a_id = a[param_names::ID].as_str().expect("id A").to_string();

    let blocked = handle_action_create(
        &conn,
        &json!({ "namespace": "_act", "kind": "k", "title": "blocked", "priority": 5 }),
    )
    .expect("create blocked ok");
    let blocked_id = blocked[param_names::ID]
        .as_str()
        .expect("id blocked")
        .to_string();
    let prereq = handle_action_create(
        &conn,
        &json!({ "namespace": "_act", "kind": "k", "title": "prereq", "priority": 1 }),
    )
    .expect("create prereq ok");
    let prereq_id = prereq[param_names::ID].as_str().expect("id prereq");
    handle_action_add_edge(
        &conn,
        &json!({ "from_action": blocked_id, "to_action": prereq_id, "edge_type": "requires" }),
    )
    .expect("add requires edge ok");

    // Frontier finds the ready action, not the blocked one.
    let f = handle_action_frontier(&conn, &json!({ "namespace": "_act" })).expect("frontier ok");
    let ids: Vec<&str> = f["actions"]
        .as_array()
        .expect("actions array")
        .iter()
        .filter_map(|a| a["id"].as_str())
        .collect();
    assert!(
        ids.contains(&a_id.as_str()),
        "the ready action is on the frontier"
    );
    assert!(
        !ids.contains(&blocked_id.as_str()),
        "the blocked action is absent from the frontier"
    );

    // next returns the top frontier row (A, priority 9).
    let n = handle_action_next(&conn, &json!({ "namespace": "_act" })).expect("next ok");
    assert_eq!(n["action"]["id"].as_str(), Some(a_id.as_str()));

    // An empty namespace yields a null next action.
    let empty = handle_action_next(&conn, &json!({ "namespace": "_empty" })).expect("next ok");
    assert!(empty["action"].is_null());
}

/// #1722 — a legal action transition appends one
/// `coordination.action_transition` audit row attributed to the claiming
/// agent; the append-only chain stays intact.
#[test]
fn transition_emits_signed_events_audit_row_1722() {
    // #8759 — the transition binds `claimed_by` to the MCP principal;
    // pin the single-operator posture on this thread.
    let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh();
    let created = handle_action_create(
        &conn,
        &json!({ "namespace": "_act", "kind": "k", "title": "t" }),
    )
    .expect("create ok");
    let id = created[param_names::ID]
        .as_str()
        .expect("id present")
        .to_string();

    handle_action_transition(
        &conn,
        &json!({ "id": id, "to": "claimed", "claimed_by": "holder-1" }),
    )
    .expect("transition ok");

    let (count, agent): (i64, String) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(MAX(agent_id), '') FROM signed_events \
             WHERE event_type = ?1",
            rusqlite::params![crate::coordination_audit::ACTION_TRANSITION],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("query audit row");
    assert_eq!(count, 1, "one coordination.action_transition row");
    assert_eq!(agent, "holder-1", "row attributed to the claiming agent");

    let report = crate::signed_events::verify_audit_trail(&conn, None, None).expect("verify");
    assert!(report.chain_intact, "chain must verify; report={report:?}");
}

// -----------------------------------------------------------------
// #3171 — schema-REQUIRED `namespace` must be refused when
// missing/blank, never silently queried as "".
// -----------------------------------------------------------------

/// A missing / blank / non-string `namespace` is REFUSED on both
/// frontier and next. Pre-#3171 `unwrap_or_default()` answered the
/// malformed call with an EMPTY-SUCCESS frontier (`actions: []` /
/// `action: null`), indistinguishable from "there is no work" — a
/// worker fleet would idle forever on a typo'd argument.
#[test]
fn frontier_and_next_refuse_missing_or_blank_namespace_3171() {
    let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh();
    for bad in [
        json!({}),
        json!({ "namespace": "" }),
        json!({ "namespace": "   " }),
        json!({ "namespace": 7 }),
    ] {
        let e = handle_action_frontier(&conn, &bad).expect_err("frontier refuses");
        assert_eq!(e, "namespace is required", "frontier: {bad}");
        let e = handle_action_next(&conn, &bad).expect_err("next refuses");
        assert_eq!(e, "namespace is required", "next: {bad}");
    }
    // CONTROL: a well-formed call still succeeds (and is empty here).
    let ok = handle_action_frontier(&conn, &json!({ "namespace": "_act" })).expect("ok");
    assert_eq!(ok["actions"].as_array().expect("array").len(), 0);
}
