// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

fn fresh() -> rusqlite::Connection {
    crate::storage::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

/// #3722 — resolve the caller as if `AI_MEMORY_AGENT_ID` were ABSENT on
/// THIS thread, whatever a sibling test writes into the process
/// environment. Every handler in this module resolves the caller
/// (`create` through `coordination_guard::resolve_actor`, `run` through
/// `authorize_run`, twice), and this module installed no isolation while
/// twelve sibling lib modules `set_var` that variable process-wide under
/// the crate lock: a mutator's window landing inside a run here made
/// `authorize_run` refuse `agent-a` as the foreign caller (the chain-12
/// gate's `agent_id mismatch: caller 'ai:cert-fed-proxy'`). The #3523
/// seam is thread-local, so it needs no global lock and cannot be raced.
fn unset_caller() -> crate::identity::test_agent_id::AgentIdOverride {
    crate::identity::test_agent_id::AgentIdOverride::unset()
}

#[test]
fn run_guard_failures_are_atomic_and_arguments_are_bounded_3359() {
    let _id = unset_caller();
    let conn = fresh();
    let created = handle_routine_create(
        &conn,
        &json!({
            "namespace": "routine3359", "name": "guards", "created_by": "routine3359",
            "template": {"actions": [
                {"kind": "work", "title": "first"},
                {"kind": "work", "title": "{{title}}"}
            ]}
        }),
    )
    .expect("create");
    let id = created["id"].as_str().expect("id");
    handle_routine_freeze(&conn, &json!({"id": id}), None).expect("freeze");
    let error = handle_routine_run(
        &conn,
        &json!({"routine_id": id, "arguments": {"title": "x".repeat(65_536)}}),
    )
    .expect_err("arguments cap");
    assert!(error.contains("arguments exceeds"), "{error}");
    let failed = handle_routine_run(
        &conn,
        &json!({"routine_id": id, "arguments": {"title": ""}}),
    )
    .expect("failed run recorded");
    assert_eq!(failed["run"]["state"], "failed");
    assert_eq!(failed["run"]["created_action_ids"], json!([]));
    let counts: (i64, i64) = conn.query_row("SELECT (SELECT count(*) FROM actions), (SELECT coalesce(sum(current_storage_bytes),0) FROM agent_quotas)", [], |row| Ok((row.get(0)?, row.get(1)?))).expect("counts");
    assert_eq!(counts, (0, 0));
    let allowed = handle_routine_run(
        &conn,
        &json!({"routine_id": id, "arguments": {"title": "second"}}),
    )
    .expect("run");
    assert_eq!(allowed["run"]["state"], "completed");
}

/// Create -> freeze (unsigned) -> run with arguments {{what}} -> assert the
/// single materialised action's title is the SUBSTITUTED value, the run is
/// Completed, status returns it, and list finds the routine.
#[test]
fn create_freeze_run_status_list_roundtrips_over_mcp() {
    let _id = unset_caller();
    let conn = fresh();
    // Create a routine whose one action's title is a `{{what}}` placeholder.
    let created = handle_routine_create(
        &conn,
        &json!({
            "namespace": "_rt",
            "name": "deploy",
            "template": {"actions": [{"kind": "task.do", "title": "{{what}}"}]},
            "parameters": ["what"],
            "created_by": "agent-a",
        }),
    )
    .expect("create ok");
    let routine_id = created[param_names::ID]
        .as_str()
        .expect("id present")
        .to_string();
    assert_eq!(created["routine"]["state"].as_str(), Some("draft"));

    // Freeze (no keypair -> unsigned).
    let frozen =
        handle_routine_freeze(&conn, &json!({ "id": routine_id }), None).expect("freeze ok");
    assert_eq!(frozen["attest_level"].as_str(), Some("unsigned"));
    assert_eq!(frozen["routine"]["state"].as_str(), Some("frozen"));

    // Run with arguments {{what}} = "ship it".
    let ran = handle_routine_run(
        &conn,
        &json!({ "routine_id": routine_id, "arguments": {"what": "ship it"} }),
    )
    .expect("run ok");
    // #3722 — the handler answers in TWO shapes: `{run, created_action_ids}`
    // on success and `{run, error}` when materialisation failed (the run
    // row persists as `failed` in that arm). Read the arm before reaching
    // for a success-only key, and fail NAMING the error the daemon had
    // ready, never with a shape panic that hides it.
    assert_eq!(
        ran["run"]["state"].as_str(),
        Some("completed"),
        "run did not complete; daemon error: {}",
        ran["error"].as_str().unwrap_or("<no error field>")
    );
    let action_ids = ran["created_action_ids"]
        .as_array()
        .expect("created_action_ids is present on the completed arm");
    assert_eq!(action_ids.len(), 1, "one action materialised: {ran}");
    let run_id = ran["run"]["id"].as_str().expect("run id").to_string();

    // The created action's title is the SUBSTITUTED value (proves
    // `{{param}}` substitution worked).
    let action_id = action_ids[0].as_str().expect("action id");
    let action = crate::actions::get(&conn, action_id)
        .expect("get action")
        .expect("action present");
    assert_eq!(action.title, "ship it", "{{what}} substituted to argument");

    // Status returns the run.
    let status = handle_routine_status(&conn, &json!({ "run_id": run_id })).expect("status ok");
    assert_eq!(status["run"]["state"].as_str(), Some("completed"));
    assert_eq!(status["run"]["id"].as_str(), Some(run_id.as_str()));

    // List finds the routine.
    let listed = handle_routine_list(&conn, &json!({ "namespace": "_rt" })).expect("list ok");
    let arr = listed["routines"].as_array().expect("routines array");
    // #3722 — a SET assertion, not a count: name the routine that must be
    // there and everything else that is, so an extra row is diagnostic.
    let ids: Vec<&str> = arr.iter().filter_map(|r| r["id"].as_str()).collect();
    assert!(ids.contains(&routine_id.as_str()), "listed ids: {ids:?}");
    assert_eq!(
        ids,
        vec![routine_id.as_str()],
        "unexpected extra routines listed: {ids:?}"
    );
}

/// #3722 P1 — the contamination MECHANISM, pinned deterministically. With
/// the caller resolved as a FOREIGN principal (what a sibling test's
/// process-wide env-var install of the caller identity — the variable
/// `AI_MEMORY_AGENT_ID` holding `ai:cert-fed-proxy` — did to this thread
/// in the chain-12 gate), running a routine owned by `agent-a` is
/// refused with the exact string the gate captured — at the first
/// `authorize_run` (an `Err`) or, if the window opens later, in the
/// failure envelope (`run.state == failed`, top-level `error`). Either
/// arm carries the message; neither is a shape panic.
#[test]
fn run_under_a_foreign_caller_is_an_agent_id_mismatch_not_a_shape_panic_3722() {
    let conn = fresh();
    let routine_id = {
        let _id = unset_caller();
        let created = handle_routine_create(
            &conn,
            &json!({
                "namespace": "_rt3722",
                "name": "deploy",
                "template": {"actions": [{"kind": "task.do", "title": "{{what}}"}]},
                "parameters": ["what"],
                "created_by": "agent-a",
            }),
        )
        .expect("create ok");
        let id = created[param_names::ID].as_str().expect("id").to_string();
        handle_routine_freeze(&conn, &json!({ "id": id }), None).expect("freeze ok");
        id
    };
    let _foreign = crate::identity::test_agent_id::AgentIdOverride::set("ai:cert-fed-proxy");
    let outcome = handle_routine_run(
        &conn,
        &json!({ "routine_id": routine_id, "arguments": {"what": "ship it"} }),
    );
    let message = match outcome {
        Err(e) => e,
        Ok(ran) => {
            assert_eq!(ran["run"]["state"].as_str(), Some("failed"), "{ran}");
            ran["error"]
                .as_str()
                .expect("failure arm carries error")
                .to_string()
        }
    };
    assert!(message.contains("agent_id mismatch"), "{message}");
    assert!(
        message.contains(
            "caller 'ai:cert-fed-proxy' may only run routine as itself (requested 'agent-a')"
        ),
        "{message}"
    );
}

/// #3722 P2 — the control: the same routine, caller resolved as ABSENT
/// (the single-operator posture this module's tests assume), completes
/// with exactly one materialised action.
#[test]
fn run_with_the_caller_unset_completes_with_one_action_3722() {
    let _id = unset_caller();
    let conn = fresh();
    let created = handle_routine_create(
        &conn,
        &json!({
            "namespace": "_rt3722",
            "name": "deploy",
            "template": {"actions": [{"kind": "task.do", "title": "{{what}}"}]},
            "parameters": ["what"],
            "created_by": "agent-a",
        }),
    )
    .expect("create ok");
    let routine_id = created[param_names::ID].as_str().expect("id").to_string();
    handle_routine_freeze(&conn, &json!({ "id": routine_id }), None).expect("freeze ok");
    let ran = handle_routine_run(
        &conn,
        &json!({ "routine_id": routine_id, "arguments": {"what": "ship it"} }),
    )
    .expect("run ok");
    assert_eq!(
        ran["run"]["state"].as_str(),
        Some("completed"),
        "daemon error: {}",
        ran["error"].as_str().unwrap_or("<none>")
    );
    assert_eq!(
        ran["created_action_ids"].as_array().map(Vec::len),
        Some(1),
        "{ran}"
    );
}

/// #1722 — running a frozen routine appends one `coordination.routine_run`
/// audit row attributed to the routine's owning agent; the append-only
/// chain stays intact.
#[test]
fn run_emits_signed_events_audit_row_1722() {
    let _id = unset_caller();
    let conn = fresh();
    let created = handle_routine_create(
        &conn,
        &json!({
            "namespace": "_rt",
            "name": "deploy",
            "template": {"actions": [{"kind": "task.do", "title": "{{what}}"}]},
            "created_by": "agent-a",
        }),
    )
    .expect("create ok");
    let routine_id = created[param_names::ID]
        .as_str()
        .expect("id present")
        .to_string();
    handle_routine_freeze(&conn, &json!({ "id": routine_id }), None).expect("freeze ok");

    handle_routine_run(
        &conn,
        &json!({ "routine_id": routine_id, "arguments": {"what": "ship it"} }),
    )
    .expect("run ok");

    let (count, agent): (i64, String) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(MAX(agent_id), '') FROM signed_events \
             WHERE event_type = ?1",
            rusqlite::params![crate::coordination_audit::ROUTINE_RUN],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("query audit row");
    assert_eq!(count, 1, "one coordination.routine_run row");
    assert_eq!(agent, "agent-a", "row attributed to the routine owner");

    let report = crate::signed_events::verify_audit_trail(&conn, None, None).expect("verify");
    assert!(report.chain_intact, "chain must verify; report={report:?}");
}

#[test]
fn run_unfrozen_routine_errors() {
    let _id = unset_caller();
    let conn = fresh();
    let created =
        handle_routine_create(&conn, &json!({ "namespace": "_rt", "name": "draft-only" }))
            .expect("create ok");
    let routine_id = created[param_names::ID].as_str().expect("id present");
    let err = handle_routine_run(&conn, &json!({ "routine_id": routine_id, "arguments": {} }))
        .expect_err("running a draft routine must error");
    assert!(
        err.contains("frozen"),
        "error explains the freeze requirement: {err}"
    );
}

#[test]
fn run_malformed_template_records_failed_run_not_panic() {
    let _id = unset_caller();
    let conn = fresh();
    // `actions` is a string, not an array — materialisation must fail
    // gracefully and record the run as Failed (not panic, not lose the run).
    let created = handle_routine_create(
        &conn,
        &json!({
            "namespace": "_rt",
            "name": "broken",
            "template": {"actions": "not-an-array"},
        }),
    )
    .expect("create ok");
    let routine_id = created[param_names::ID].as_str().expect("id present");
    handle_routine_freeze(&conn, &json!({ "id": routine_id }), None).expect("freeze ok");

    let ran = handle_routine_run(&conn, &json!({ "routine_id": routine_id, "arguments": {} }))
        .expect("run returns Ok carrying the failed run, never a hard Err");
    assert_eq!(ran["run"]["state"].as_str(), Some("failed"));
    assert!(
        ran["error"].as_str().unwrap_or_default().contains("array"),
        "failure records the parse error: {:?}",
        ran["error"]
    );
    // The run record persisted with the error string.
    let run_id = ran["run"]["id"].as_str().expect("run id");
    let status = handle_routine_status(&conn, &json!({ "run_id": run_id })).expect("status ok");
    assert_eq!(status["run"]["state"].as_str(), Some("failed"));
    assert!(status["run"]["error"].as_str().is_some());
}

/// #3010 — an unrecognized top-level template key is REJECTED (atomically,
/// no partial materialisation) and the run is recorded as Failed, instead of
/// silently dropping the key and reporting completed/error:null.
#[test]
fn run_unknown_template_key_records_failed_run_3010() {
    let _id = unset_caller();
    let conn = fresh();
    let created = handle_routine_create(
        &conn,
        &json!({
            "namespace": "_rt",
            "name": "steps-routine",
            "template": { "steps": [{ "do": "x" }] },
        }),
    )
    .expect("create ok");
    let routine_id = created[param_names::ID].as_str().expect("id").to_string();
    handle_routine_freeze(&conn, &json!({ "id": routine_id }), None).expect("freeze ok");

    let ran = handle_routine_run(&conn, &json!({ "routine_id": routine_id, "arguments": {} }))
        .expect("run returns Ok carrying the failed run");
    assert_eq!(ran["run"]["state"].as_str(), Some("failed"));
    assert!(
        ran["error"]
            .as_str()
            .unwrap_or_default()
            .contains("unrecognized template key"),
        "the failure names the unrecognized key: {:?}",
        ran["error"]
    );
    // No actions were materialised (atomic reject).
    assert!(
        crate::actions::list(&conn, Some("_rt"), None, 16)
            .expect("list")
            .is_empty(),
        "an unrecognized-key template materialises no actions"
    );
}

/// #3191 F-3 — a REJECTED edge strands NO actions. The template's `actions`
/// materialise first, then a self-edge is rejected. Pre-fix each
/// `actions::create` auto-committed, so the earlier actions were left
/// ORPHANED in the frontier while the run was recorded Failed. Post-fix the
/// whole materialisation is ONE transaction, so a rejected edge rolls the
/// inserted actions back — the frontier is empty.
#[test]
fn run_rejected_edge_strands_no_actions_3191() {
    let _id = unset_caller();
    let conn = fresh();
    let created = handle_routine_create(
        &conn,
        &json!({
            "namespace": "_rt",
            "name": "two-then-bad-edge",
            // Two valid actions materialise, then a self-edge (from == to)
            // is rejected by `add_edge`.
            "template": {
                "actions": [
                    {"kind": "task.a", "title": "step-a"},
                    {"kind": "task.b", "title": "step-b"}
                ],
                "edges": [{"from": 0, "to": 0, "type": "requires"}]
            },
        }),
    )
    .expect("create ok");
    let routine_id = created[param_names::ID].as_str().expect("id").to_string();
    handle_routine_freeze(&conn, &json!({ "id": routine_id }), None).expect("freeze ok");

    let ran = handle_routine_run(&conn, &json!({ "routine_id": routine_id, "arguments": {} }))
        .expect("run returns Ok carrying the failed run");
    assert_eq!(ran["run"]["state"].as_str(), Some("failed"));
    assert!(
        ran["error"]
            .as_str()
            .unwrap_or_default()
            .contains("self-edge"),
        "the failure names the rejected edge: {:?}",
        ran["error"]
    );
    // The two already-inserted actions were rolled back — NO orphans.
    assert!(
        crate::actions::list(&conn, Some("_rt"), None, 16)
            .expect("list")
            .is_empty(),
        "a rejected edge must strand no inserted actions (#3191 F-3)"
    );
}

/// #3010 — a template that materialises ZERO actions is a distinct FAILED
/// outcome, not `state:completed, error:null` (the silent-no-op #2444 shape).
#[test]
fn run_zero_materialized_actions_is_failed_3010() {
    let _id = unset_caller();
    let conn = fresh();
    let created = handle_routine_create(
        &conn,
        &json!({ "namespace": "_rt", "name": "empty", "template": { "actions": [] } }),
    )
    .expect("create ok");
    let routine_id = created[param_names::ID].as_str().expect("id").to_string();
    handle_routine_freeze(&conn, &json!({ "id": routine_id }), None).expect("freeze ok");

    let ran = handle_routine_run(&conn, &json!({ "routine_id": routine_id, "arguments": {} }))
        .expect("run returns Ok carrying the failed run");
    assert_eq!(ran["run"]["state"].as_str(), Some("failed"));
    assert!(
        ran["error"]
            .as_str()
            .unwrap_or_default()
            .contains("zero actions"),
        "the failure explains the zero-materialisation: {:?}",
        ran["error"]
    );
}

/// #2998 — the routine create surface validates its namespace and ALWAYS
/// attributes a resolved actor (an omitted `created_by` no longer stores "").
#[test]
fn create_validates_namespace_and_attributes_actor_2998() {
    let _id = unset_caller();
    let conn = fresh();
    assert!(
        handle_routine_create(&conn, &json!({ "namespace": "../x", "name": "n" })).is_err(),
        "path-traversal namespace refused"
    );
    let ok = handle_routine_create(&conn, &json!({ "namespace": "_rt", "name": "n" }))
        .expect("benign create ok");
    assert!(
        ok["routine"]["created_by"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "omitted created_by resolves to a non-empty ambient actor"
    );
}

#[test]
fn status_absent_returns_null_run() {
    let _id = unset_caller();
    let conn = fresh();
    let got = handle_routine_status(&conn, &json!({ "run_id": "missing" })).expect("status ok");
    assert!(got["run"].is_null());
}

#[test]
fn list_filters_by_state() {
    let _id = unset_caller();
    let conn = fresh();
    let a = handle_routine_create(&conn, &json!({ "namespace": "_rt", "name": "a" }))
        .expect("create a");
    handle_routine_create(&conn, &json!({ "namespace": "_rt", "name": "b" })).expect("create b");
    // Freeze only `a`.
    handle_routine_freeze(&conn, &json!({ "id": a[param_names::ID] }), None).expect("freeze a");

    let frozen = handle_routine_list(&conn, &json!({ "namespace": "_rt", "state": "frozen" }))
        .expect("list frozen");
    assert_eq!(frozen["routines"].as_array().expect("array").len(), 1);
    let drafts = handle_routine_list(&conn, &json!({ "namespace": "_rt", "state": "draft" }))
        .expect("list drafts");
    assert_eq!(drafts["routines"].as_array().expect("array").len(), 1);
}

/// #3171 — an UNKNOWN `state` filter is REFUSED. Pre-fix it dropped
/// the filter and returned FROZEN routines to a caller that asked
/// for `draft` only — routines it must not treat as editable.
#[test]
fn routine_list_refuses_unknown_state_3171() {
    let _id = unset_caller();
    let conn = fresh();
    handle_routine_create(&conn, &json!({ "namespace": "_rt", "name": "a" })).expect("create a");
    let e = handle_routine_list(&conn, &json!({ "namespace": "_rt", "state": "frozenn" }))
        .expect_err("unknown state refused");
    assert_eq!(e, "invalid state: frozenn");
    let e = handle_routine_list(&conn, &json!({ "namespace": "_rt", "state": true }))
        .expect_err("non-string state refused");
    assert_eq!(e, "invalid state: expected a string");
    let e = handle_routine_list(&conn, &json!({})).expect_err("ns required");
    assert_eq!(e, "namespace is required");
    // CONTROL: absent filter still lists everything.
    let all = handle_routine_list(&conn, &json!({ "namespace": "_rt" })).expect("all");
    assert_eq!(all["routines"].as_array().expect("array").len(), 1);
}
