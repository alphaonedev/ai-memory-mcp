// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.8.0 Pillar 1 (#1709) — `memory_action_create` + `memory_action_get`
//! MCP stdio tools. Thin wrappers over the `crate::actions` sqlite
//! free-functions that expose the coordination-action substrate to MCP
//! callers. Mirrors the `crate::observations` /
//! `mcp::tools::recall_observations` split: the handlers hold a bare
//! `rusqlite::Connection` (not a SAL store), so they call the
//! free-functions directly.

use crate::mcp::param_names;
use serde_json::{Value, json};

#[path = "action/handlers.rs"]
mod handlers;
#[path = "action/lease.rs"]
mod lease;
#[path = "action/schema.rs"]
mod schema;

/// #3361 (SECURITY) — bind lease `holder` to the authenticated caller
/// principal (`resolve_governance_subject`, wire-strict in both postures).
/// Kept directly in `action.rs` so `check-test-env-lock.sh` arm (h) monitors
/// all 12 `handle_*` entry points defined in this module. Full rationale in
/// `action/lease.rs`.
fn resolve_lease_holder(params: &Value, op: &str) -> Result<String, String> {
    let requested = crate::mcp::param_guard::require_str(params, param_names::HOLDER)?;
    crate::identity::resolve_governance_subject(Some(requested), None, op)
        .map_err(|e| e.to_string())
}

/// Thin MCP wrapper for `memory_action_create` (body in `action/handlers.rs`).
pub fn handle_action_create(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    handlers::action_create(conn, params).map_err(lease::HandlerError::into_string)
}

/// Thin MCP wrapper for `memory_action_get` (body in `action/handlers.rs`).
pub fn handle_action_get(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    handlers::action_get(conn, params).map_err(lease::HandlerError::into_string)
}

/// Thin MCP wrapper for `memory_action_list` (body in `action/handlers.rs`).
pub fn handle_action_list(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    handlers::action_list(conn, params).map_err(lease::HandlerError::into_string)
}

/// Thin MCP wrapper for `memory_action_add_edge` (body in `action/handlers.rs`).
pub fn handle_action_add_edge(
    conn: &rusqlite::Connection,
    params: &Value,
) -> Result<Value, String> {
    handlers::action_add_edge(conn, params).map_err(lease::HandlerError::into_string)
}

/// Thin MCP wrapper for `memory_action_edges` (body in `action/handlers.rs`).
pub fn handle_action_edges(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    handlers::action_edges(conn, params).map_err(lease::HandlerError::into_string)
}

/// Thin MCP wrapper for `memory_action_frontier` (body in `action/handlers.rs`).
pub fn handle_action_frontier(
    conn: &rusqlite::Connection,
    params: &Value,
) -> Result<Value, String> {
    handlers::action_frontier(conn, params).map_err(lease::HandlerError::into_string)
}

/// Thin MCP wrapper for `memory_action_next` (body in `action/handlers.rs`).
pub fn handle_action_next(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    handlers::action_next(conn, params).map_err(lease::HandlerError::into_string)
}

/// Thin MCP wrapper for `memory_lease_acquire` (body in `action/lease.rs`).
pub fn handle_lease_acquire(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    // #2997 sweep, then #3171 action_id before holder, then #3361 principal bind.
    lease::sweep_expired_leases_best_effort(conn);
    let action_id = crate::mcp::param_guard::require_str(params, param_names::ACTION_ID)?;
    let holder = resolve_lease_holder(params, "acquire a lease")?;
    lease::lease_acquire(conn, params, action_id, &holder).map_err(lease::HandlerError::into_string)
}

/// Thin MCP wrapper for `memory_lease_renew` (body in `action/lease.rs`).
pub fn handle_lease_renew(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    let action_id = crate::mcp::param_guard::require_str(params, param_names::ACTION_ID)?;
    let holder = resolve_lease_holder(params, "renew a lease")?;
    lease::lease_renew(conn, params, action_id, &holder).map_err(lease::HandlerError::into_string)
}

/// Thin MCP wrapper for `memory_lease_release` (body in `action/lease.rs`).
pub fn handle_lease_release(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    let action_id = crate::mcp::param_guard::require_str(params, param_names::ACTION_ID)?;
    let holder = resolve_lease_holder(params, "release a lease")?;
    lease::lease_release(conn, action_id, &holder).map_err(lease::HandlerError::into_string)
}

/// Thin MCP wrapper for `memory_lease_get` (body in `action/lease.rs`).
pub fn handle_lease_get(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    lease::lease_get(conn, params).map_err(lease::HandlerError::into_string)
}
#[allow(unused_imports)]
pub use schema::{
    ActionAddEdgeRequest, ActionCreateRequest, ActionEdgesRequest, ActionFrontierRequest,
    ActionGetRequest, ActionListRequest, ActionNextRequest, ActionTransitionRequest,
    LeaseAcquireRequest, LeaseGetRequest, LeaseReleaseRequest, LeaseRenewRequest,
};
pub use schema::{
    ActionAddEdgeTool, ActionCreateTool, ActionEdgesTool, ActionFrontierTool, ActionGetTool,
    ActionListTool, ActionNextTool, ActionTransitionTool, LeaseAcquireTool, LeaseGetTool,
    LeaseReleaseTool, LeaseRenewTool,
};

/// MCP handler for `memory_action_transition`. State-guarded transition
/// of one action via [`crate::actions::transition`]. Returns the updated
/// action; errors on a missing row, an invalid target state name, or an
/// illegal transition.
///
/// # Errors
/// - `action not found: <id>` when no row matches.
/// - `illegal action transition: <from> -> <to>` on a guard refusal.
/// - `invalid state` when `to` is not a known [`crate::models::ActionState`].
/// - The stringified `rusqlite` error on query failure.
pub fn handle_action_transition(
    conn: &rusqlite::Connection,
    params: &Value,
) -> Result<Value, String> {
    let id = params
        .get(param_names::ID)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    let to_name = params
        .get(param_names::TO)
        .and_then(Value::as_str)
        .unwrap_or_default();
    let to =
        crate::models::ActionState::from_str(to_name).ok_or_else(|| "invalid state".to_string())?;
    let claimed_by = params
        .get(param_names::CLAIMED_BY)
        .and_then(Value::as_str)
        .map(str::to_string);

    let now = chrono::Utc::now().timestamp();

    // #3009 — the LOCAL transition lane took `claimed_by` verbatim, consulted no
    // lease and checked no identity, so two agents could each believe they own
    // an action and a `claimed_by` with embedded newlines flowed into the
    // coordination_audit identity fields. Mirror the federation lane's
    // actor→lease binding on the local lane: (1) shape-validate a caller-
    // supplied `claimed_by`; (2) BIND it to the live lease holder — a
    // transition whose `claimed_by` is not the current (non-expired) lease
    // holder is refused. Actions coordinated without a lease are unbound
    // (leases are the ownership primitive), so this never blocks the
    // lease-free flow.
    //
    // #3360 — the bind was OPT-IN: this consulted the lease only when the
    // caller supplied `claimed_by`, so simply OMITTING the field skipped the
    // holder check, let a non-holder drive another agent's leased action to
    // any legal state, and NULLed `actions.claimed_by` on the way through
    // (`transition` writes the literal `SET claimed_by = ?`). The lease is now
    // consulted UNCONDITIONALLY and the shared control decides — it takes
    // `Option<&str>` precisely so no funnel can forget to ask.
    let lease = crate::actions::lease_get(conn, id)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("lease_get", e))?;
    //
    // #8759 — the acting identity is the authenticated MCP principal
    // (`AI_MEMORY_AGENT_ID`), never the request field: `claimed_by` naming
    // anyone else is refused inside the shared control (fail closed on a
    // malformed principal). With no `claimed_by` there is no claimed identity
    // to compare, so the principal is not resolved and the lease disposition
    // alone decides (pre-#8759 behaviour, byte-identical).
    let authorize = |principal: crate::coordination_guard::ActingPrincipal<'_>| {
        crate::actions::authorize_claimed_by(
            claimed_by.as_deref(),
            principal,
            lease.as_ref(),
            now,
            id,
        )
    };
    if claimed_by.is_some() {
        crate::coordination_guard::with_mcp_principal(authorize)?;
    } else {
        authorize(crate::coordination_guard::ActingPrincipal::SingleOperator)?;
    }

    match crate::actions::transition(conn, id, to, claimed_by.as_deref(), now)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("transition", e))?
    {
        crate::actions::TransitionOutcome::NotFound => Err(format!("action not found: {id}")),
        crate::actions::TransitionOutcome::Illegal { from, to } => {
            Err(crate::actions::illegal_transition_detail(from, to))
        }
        crate::actions::TransitionOutcome::Updated(a) => {
            // #1722 — coordination observability: best-effort audit row for
            // the transition, attributed to the claiming agent (`claimed_by`,
            // "" when none was supplied). Identity = action id / target state
            // / claimer.
            let actor = claimed_by.as_deref().unwrap_or_default();
            crate::coordination_audit::emit(
                conn,
                crate::coordination_audit::ACTION_TRANSITION,
                actor,
                &[id, to_name, actor],
            );
            Ok(json!({
                "action": serde_json::to_value(&a).map_err(|e| e.to_string())?,
            }))
        }
    }
}

#[cfg(test)]
#[path = "action/tests_d1_6.rs"]
mod d1_6_1709_tests;

#[cfg(test)]
#[path = "action_principal_8759_tests.rs"]
mod action_principal_8759_tests;

#[cfg(test)]
#[path = "action/tests_handlers.rs"]
mod tests_handlers;

#[cfg(test)]
mod handler_tests {
    use super::*;

    fn fresh() -> rusqlite::Connection {
        crate::storage::open(std::path::Path::new(":memory:")).expect("open in-memory db")
    }

    /// #3171 — an OMITTED `holder` must be refused, because
    /// `unwrap_or_default()` collapsed every anonymous holder to `""` and
    /// that DOUBLE-GRANTS a single-holder coordination lease.
    ///
    /// `crate::actions::lease_acquire`'s upsert guard is
    /// `WHERE leases.expires_at <= ?now OR leases.holder = ?holder`. With two
    /// distinct agents both defaulting to `""`, the second acquire matched the
    /// same-holder arm and SUCCEEDED — both workers then believed they held
    /// exclusive coordination authority over the action, which that function's
    /// own contract calls a correctness/safety violation ("the worst case is a
    /// spurious Conflict a caller retries, never two winners"). Refusing the
    /// blank at the MCP boundary is what keeps that invariant true.
    #[test]
    fn lease_handlers_refuse_blank_required_args_3171() {
        // #3361 — the lease handlers now resolve the caller principal from
        // `AI_MEMORY_AGENT_ID`, so a sibling test that sets it process-wide
        // would turn these self-asserted holders into caller mismatches.
        // Pin the single-operator posture for the duration (#1874 fixture).
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let conn = fresh();
        let created = handle_action_create(
            &conn,
            &json!({"namespace": "_act", "kind": "k", "title": "t", "payload": {}}),
        )
        .expect("create ok");
        let id = created[param_names::ID]
            .as_str()
            .expect("id present")
            .to_string();

        // Two DIFFERENT agents, each omitting `holder`, must not both win.
        let first = handle_lease_acquire(&conn, &json!({ "action_id": id }));
        assert_eq!(
            first.expect_err("blank holder refused"),
            "holder is required"
        );
        for bad in [
            json!({ "action_id": id.clone(), "holder": "" }),
            json!({ "action_id": id.clone(), "holder": "   " }),
            json!({ "action_id": id.clone(), "holder": 7 }),
        ] {
            assert_eq!(
                handle_lease_acquire(&conn, &bad).expect_err("refused"),
                "holder is required",
                "{bad}"
            );
        }
        assert_eq!(
            handle_lease_acquire(&conn, &json!({ "holder": "w1" })).expect_err("refused"),
            "action_id is required"
        );

        // renew / release / get refuse the same blanks rather than answering
        // "no lease held" / "released: false" / "lease: null".
        assert_eq!(
            handle_lease_renew(&conn, &json!({ "action_id": id.clone() })).expect_err("refused"),
            "holder is required"
        );
        assert_eq!(
            handle_lease_release(&conn, &json!({ "action_id": id.clone() })).expect_err("refused"),
            "holder is required"
        );
        assert_eq!(
            handle_lease_get(&conn, &json!({})).expect_err("refused"),
            "action_id is required"
        );

        // CONTROL: a well-formed acquire still wins, and a DIFFERENT named
        // holder is then correctly refused as a conflict rather than granted.
        handle_lease_acquire(&conn, &json!({ "action_id": id.clone(), "holder": "w1" }))
            .expect("named holder acquires");
        let conflict = handle_lease_acquire(&conn, &json!({ "action_id": id, "holder": "w2" }))
            .expect_err("a second distinct holder must NOT be granted");
        assert!(conflict.contains("conflict"), "got: {conflict}");
    }

    /// #3361 (SECURITY) — the lease `holder` must be an AUTHENTICATED caller
    /// principal, not a caller-asserted string.
    ///
    /// Repro: `memory_lease_get` publishes `holder: "ai:alice"`; a co-located
    /// `ai:bob` replays that string into `memory_lease_release` and gets
    /// `released: true`. The same trick renews and re-acquires. Both
    /// directions are pinned under the multi-tenant posture
    /// (`AI_MEMORY_AGENT_ID` set): DENIED for a forged holder on
    /// acquire/renew/release, ALLOWED for the real holder.
    #[test]
    fn lease_holder_is_bound_to_the_caller_principal_3361() {
        // #1874 crate-wide lock: this test MUTATES AI_MEMORY_AGENT_ID.
        let _envg = crate::identity::agent_id_env_test_lock();
        let conn = fresh();
        // The caller is ai:alice for the whole setup — #3363 also binds
        // `memory_action_create`'s actor to the enforced caller, so the env
        // must be pinned BEFORE the create, not just before the acquire.
        // SAFETY: process-global env mutation serialized on the crate-wide
        // `agent_id_env_test_lock` held for this test's whole body.
        unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", "ai:alice") };
        let created = handle_action_create(
            &conn,
            &json!({ "namespace": "_act", "kind": "k", "title": "t", "agent_id": "ai:alice" }),
        )
        .expect("create ok");
        let id = created[param_names::ID].as_str().expect("id").to_string();

        // ai:alice acquires her own lease.
        handle_lease_acquire(
            &conn,
            &json!({ "action_id": id.clone(), "holder": "ai:alice", "ttl_secs": 600 }),
        )
        .expect("the caller may acquire a lease as itself");

        // The holder is discoverable — that is exactly what made the forgery
        // trivial before this fix.
        let seen = handle_lease_get(&conn, &json!({ "action_id": id.clone() })).expect("lease_get");
        assert_eq!(seen["lease"]["holder"].as_str(), Some("ai:alice"));

        // Caller is now ai:bob.
        // SAFETY: as above — still under the crate-wide lock.
        unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", "ai:bob") };

        // DENIED: release someone else's lease.
        let err = handle_lease_release(
            &conn,
            &json!({ "action_id": id.clone(), "holder": "ai:alice" }),
        )
        .expect_err("a non-holder must not release another agent's lease");
        assert!(err.contains("may only"), "caller-bind refusal, got: {err}");

        // DENIED: renew someone else's lease.
        let err = handle_lease_renew(
            &conn,
            &json!({ "action_id": id.clone(), "holder": "ai:alice", "ttl_secs": 600 }),
        )
        .expect_err("a non-holder must not renew another agent's lease");
        assert!(err.contains("may only"), "caller-bind refusal, got: {err}");

        // DENIED: re-acquire under the victim's name.
        let err = handle_lease_acquire(
            &conn,
            &json!({ "action_id": id.clone(), "holder": "ai:alice", "ttl_secs": 600 }),
        )
        .expect_err("a non-holder must not acquire under another agent's name");
        assert!(err.contains("may only"), "caller-bind refusal, got: {err}");

        // The lease is intact: alice still holds it.
        let still =
            handle_lease_get(&conn, &json!({ "action_id": id.clone() })).expect("lease_get");
        assert_eq!(
            still["lease"]["holder"].as_str(),
            Some("ai:alice"),
            "a refused release must leave the lease with its real holder"
        );

        // ALLOWED: bob may still take a lease as HIMSELF on his own action.
        let other = handle_action_create(
            &conn,
            &json!({ "namespace": "_act", "kind": "k", "title": "t2", "agent_id": "ai:bob" }),
        )
        .expect("create ok");
        let other_id = other[param_names::ID].as_str().expect("id").to_string();
        handle_lease_acquire(
            &conn,
            &json!({ "action_id": other_id.clone(), "holder": "ai:bob", "ttl_secs": 600 }),
        )
        .expect("the caller may acquire a lease as itself");
        handle_lease_renew(
            &conn,
            &json!({ "action_id": other_id.clone(), "holder": "ai:bob", "ttl_secs": 600 }),
        )
        .expect("the holder may renew its own lease");
        let released =
            handle_lease_release(&conn, &json!({ "action_id": other_id, "holder": "ai:bob" }))
                .expect("the holder may release its own lease");
        assert_eq!(released["released"].as_bool(), Some(true));

        // ALLOWED (restore): alice releases her own lease.
        // SAFETY: as above — still under the crate-wide lock.
        unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", "ai:alice") };
        let released =
            handle_lease_release(&conn, &json!({ "action_id": id, "holder": "ai:alice" }))
                .expect("the real holder may release");
        assert_eq!(released["released"].as_bool(), Some(true));

        // SAFETY: as above — restore the ambient (unset) posture.
        unsafe { std::env::remove_var("AI_MEMORY_AGENT_ID") };
    }

    /// #3361 — a `holder` carrying control characters / spaces / a reserved
    /// sentinel is refused in EVERY posture, not merely when a caller identity
    /// happens to be configured. Pre-fix only `require_str` ran, so such a
    /// value reached `coordination_audit` (log injection) and wedged
    /// `claimed_by`-bound transitions, which DO validate.
    #[test]
    fn lease_holder_shape_is_validated_in_the_single_operator_posture_3361() {
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let conn = fresh();
        let created = handle_action_create(
            &conn,
            &json!({ "namespace": "_act", "kind": "k", "title": "t", "agent_id": "ai:solo" }),
        )
        .expect("create ok");
        let id = created[param_names::ID].as_str().expect("id").to_string();

        for bad in [
            "holder with spaces",
            "bad\nid",
            "../../etc/passwd",
            "daemon",
        ] {
            let err = handle_lease_acquire(
                &conn,
                &json!({ "action_id": id.clone(), "holder": bad, "ttl_secs": 60 }),
            )
            .expect_err("a malformed holder must be refused");
            assert!(!err.is_empty(), "holder {bad:?} must be refused");
            assert!(
                handle_lease_get(&conn, &json!({ "action_id": id.clone() })).expect("lease_get")
                    ["lease"]
                    .is_null(),
                "a refused acquire must mint no lease (holder {bad:?})"
            );
        }

        // CONTROL: a well-formed coordination label still works with no
        // AI_MEMORY_AGENT_ID configured — zero-config coordination is
        // byte-identical to pre-#3361.
        handle_lease_acquire(
            &conn,
            &json!({ "action_id": id.clone(), "holder": "w1", "ttl_secs": 60 }),
        )
        .expect("single-operator posture keeps the legacy holder label");
        let released = handle_lease_release(&conn, &json!({ "action_id": id, "holder": "w1" }))
            .expect("release");
        assert_eq!(released["released"].as_bool(), Some(true));
    }

    /// #3360 (SECURITY) — the lease bind must not be OPT-IN.
    ///
    /// Repro: `ai:alice` holds a live lease on an action; `ai:bob` calls
    /// `memory_action_transition {id, to}` with NO `claimed_by`. Pre-fix the
    /// handler consulted the lease only inside `if let Some(cb)`, so the call
    /// SUCCEEDED, returned `claimed_by: null` (erasing alice's recorded
    /// ownership) and let bob drive the action onward while alice's lease was
    /// still live. Both directions are pinned: the unbound transition is
    /// REFUSED and leaves the row untouched; the holder's own transition
    /// still succeeds; and once the action is lease-free the unbound flow is
    /// unchanged.
    #[test]
    fn transition_without_claimed_by_is_refused_while_a_lease_is_live_3360() {
        // #3363 bound `memory_action_create`'s actor to the enforced caller,
        // so pin the single-operator posture (#1874 fixture) — otherwise a
        // sibling test that sets AI_MEMORY_AGENT_ID process-wide turns these
        // self-attributed creates into caller mismatches.
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let conn = fresh();
        let created = handle_action_create(
            &conn,
            &json!({ "namespace": "_act", "kind": "k", "title": "t", "agent_id": "ai:alice" }),
        )
        .expect("create ok");
        let id = created[param_names::ID]
            .as_str()
            .expect("id present")
            .to_string();

        handle_lease_acquire(
            &conn,
            &json!({ "action_id": id.clone(), "holder": "ai:alice", "ttl_secs": 600 }),
        )
        .expect("alice acquires the lease");
        handle_action_transition(
            &conn,
            &json!({ "id": id.clone(), "to": "claimed", "claimed_by": "ai:alice" }),
        )
        .expect("the holder may claim its own action");

        // DENIED: bob omits `claimed_by` entirely.
        let err =
            handle_action_transition(&conn, &json!({ "id": id.clone(), "to": "in_progress" }))
                .expect_err("an unbound transition on a leased action must be refused");
        assert!(
            err.contains("is held by lease holder 'ai:alice'"),
            "must name the blocking holder, got: {err}"
        );

        // The refusal is inert: state AND the recorded owner are untouched.
        let after = handle_action_get(&conn, &json!({ "id": id.clone() })).expect("get ok");
        assert_eq!(after["action"]["state"].as_str(), Some("claimed"));
        assert_eq!(
            after["action"][param_names::CLAIMED_BY].as_str(),
            Some("ai:alice"),
            "the refused transition must not NULL the recorded owner"
        );

        // DENIED: naming a non-holder is still refused (the #3009 pin).
        let err = handle_action_transition(
            &conn,
            &json!({ "id": id.clone(), "to": "in_progress", "claimed_by": "ai:bob" }),
        )
        .expect_err("a non-holder must be refused");
        assert!(err.contains("not the live lease holder"), "got: {err}");

        // ALLOWED: the holder drives its own action onward.
        handle_action_transition(
            &conn,
            &json!({ "id": id.clone(), "to": "in_progress", "claimed_by": "ai:alice" }),
        )
        .expect("the holder must still transition");

        // ALLOWED: once the lease is released the action is unbound again, so
        // the lease-free flow (no `claimed_by`) is byte-identical to pre-fix.
        handle_lease_release(
            &conn,
            &json!({ "action_id": id.clone(), "holder": "ai:alice" }),
        )
        .expect("release");
        handle_action_transition(&conn, &json!({ "id": id.clone(), "to": "done" }))
            .expect("a lease-free transition must still be unbound");
    }

    /// #3360 — an action that never had a lease keeps the legacy unbound
    /// behaviour end-to-end (no lease read turns into a refusal).
    #[test]
    fn lease_free_transition_remains_unbound_3360() {
        // #3363 bound `memory_action_create`'s actor to the enforced caller,
        // so pin the single-operator posture (#1874 fixture) — otherwise a
        // sibling test that sets AI_MEMORY_AGENT_ID process-wide turns these
        // self-attributed creates into caller mismatches.
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let conn = fresh();
        let created = handle_action_create(
            &conn,
            &json!({ "namespace": "_act", "kind": "k", "title": "t", "agent_id": "ai:solo" }),
        )
        .expect("create ok");
        let id = created[param_names::ID].as_str().expect("id").to_string();
        handle_action_transition(&conn, &json!({ "id": id.clone(), "to": "claimed" }))
            .expect("lease-free transition is unbound");
        handle_action_transition(&conn, &json!({ "id": id, "to": "in_progress" }))
            .expect("lease-free transition is unbound");
    }

    /// #1806 (SECURITY) — lease TTL must be clamped: an unbounded / negative /
    /// over-1-year ttl_secs is refused (no overflow panic, no never-reclaimed
    /// forever-lease starvation), mirroring the memory-write validate path.
    #[test]
    fn lease_acquire_rejects_unbounded_and_negative_ttl_1806() {
        // #3361 — the lease handlers now resolve the caller principal from
        // `AI_MEMORY_AGENT_ID`, so a sibling test that sets it process-wide
        // would turn these self-asserted holders into caller mismatches.
        // Pin the single-operator posture for the duration (#1874 fixture).
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let conn = fresh();
        let created = handle_action_create(
            &conn,
            &json!({ "namespace": "_act", "kind": "k", "title": "t", "agent_id": "a" }),
        )
        .expect("create ok");
        let id = created[param_names::ID].as_str().expect("id").to_string();

        for bad in [i64::MAX, -1, 400i64 * 24 * 3600] {
            let r = handle_lease_acquire(
                &conn,
                &json!({ "action_id": id, "holder": "h", "ttl_secs": bad }),
            );
            assert!(
                r.is_err(),
                "#1806: ttl_secs={bad} must be rejected, got {r:?}"
            );
            let rn = handle_lease_renew(
                &conn,
                &json!({ "action_id": id, "holder": "h", "ttl_secs": bad }),
            );
            assert!(
                rn.is_err(),
                "#1806: renew ttl_secs={bad} must be rejected, got {rn:?}"
            );
        }
    }

    /// #3009 — the transition lane binds `claimed_by` to the live lease holder:
    /// a caller transitioning with a `claimed_by` that is not the current lease
    /// holder is refused (so two agents cannot each believe they own the
    /// action); a control-char `claimed_by` is refused (log-injection guard).
    #[test]
    fn transition_binds_claimed_by_to_live_lease_holder_3009() {
        // #3361 — the lease handlers now resolve the caller principal from
        // `AI_MEMORY_AGENT_ID`, so a sibling test that sets it process-wide
        // would turn these self-asserted holders into caller mismatches.
        // Pin the single-operator posture for the duration (#1874 fixture).
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let conn = fresh();
        let created = handle_action_create(
            &conn,
            &json!({ "namespace": "_act", "kind": "k", "title": "t" }),
        )
        .expect("create ok");
        let id = created[param_names::ID].as_str().expect("id").to_string();

        // Worker w1 acquires the lease.
        handle_lease_acquire(
            &conn,
            &json!({ "action_id": id, "holder": "ai:w1", "ttl_secs": 120 }),
        )
        .expect("acquire ok");

        // w2 (not the lease holder) is refused.
        let err = handle_action_transition(
            &conn,
            &json!({ "id": id, "to": "claimed", "claimed_by": "ai:w2" }),
        )
        .expect_err("a non-holder transition must be refused");
        assert!(err.contains("not the live lease holder"), "{err}");

        // The lease holder w1 can transition.
        handle_action_transition(
            &conn,
            &json!({ "id": id, "to": "claimed", "claimed_by": "ai:w1" }),
        )
        .expect("the lease holder transitions ok");

        // A control-char claimed_by is refused (audit log-injection guard).
        assert!(
            handle_action_transition(
                &conn,
                &json!({ "id": id, "to": "in_progress", "claimed_by": "bad\nid" })
            )
            .is_err(),
            "control-char claimed_by refused"
        );
    }

    /// A6-13 — acquiring a lease on a MISSING action returns a typed not-found,
    /// not the raw `leases.action_id` FK-constraint error.
    #[test]
    fn lease_acquire_missing_action_is_typed_not_found() {
        // #3361 — the lease handlers now resolve the caller principal from
        // `AI_MEMORY_AGENT_ID`, so a sibling test that sets it process-wide
        // would turn these self-asserted holders into caller mismatches.
        // Pin the single-operator posture for the duration (#1874 fixture).
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let conn = fresh();
        let err = handle_lease_acquire(&conn, &json!({ "action_id": "nope", "holder": "h" }))
            .expect_err("a lease on a missing action must be a typed not-found");
        assert!(err.contains("action not found"), "{err}");
    }

    #[test]
    fn lease_acquire_renew_release_get_roundtrip_over_mcp() {
        // #3361 — the lease handlers now resolve the caller principal from
        // `AI_MEMORY_AGENT_ID`, so a sibling test that sets it process-wide
        // would turn these self-asserted holders into caller mismatches.
        // Pin the single-operator posture for the duration (#1874 fixture).
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let conn = fresh();
        // A lease references a real action row, so create one first.
        let created = handle_action_create(
            &conn,
            &json!({ "namespace": "_act", "kind": "k", "title": "t" }),
        )
        .expect("create ok");
        let id = created[param_names::ID]
            .as_str()
            .expect("id present")
            .to_string();

        // Acquire by holder-a.
        let acquired = handle_lease_acquire(
            &conn,
            &json!({ "action_id": id, "holder": "holder-a", "ttl_secs": 120 }),
        )
        .expect("acquire ok");
        assert_eq!(acquired["lease"]["holder"].as_str(), Some("holder-a"));
        assert_eq!(acquired["lease"]["action_id"].as_str(), Some(id.as_str()));

        // A different holder hits the conflict error path.
        let conflict =
            handle_lease_acquire(&conn, &json!({ "action_id": id, "holder": "holder-b" }));
        assert!(conflict.is_err());

        // get returns the held lease.
        let got = handle_lease_get(&conn, &json!({ "action_id": id })).expect("get ok");
        assert_eq!(got["lease"]["holder"].as_str(), Some("holder-a"));

        // Renew by the owner succeeds.
        let renewed = handle_lease_renew(
            &conn,
            &json!({ "action_id": id, "holder": "holder-a", "ttl_secs": 90 }),
        )
        .expect("renew ok");
        assert_eq!(renewed["lease"]["holder"].as_str(), Some("holder-a"));

        // Renew by a non-owner is the no-lease error path.
        let no_lease = handle_lease_renew(&conn, &json!({ "action_id": id, "holder": "holder-b" }));
        assert!(no_lease.is_err());

        // Release by a non-owner removes nothing.
        let not_released =
            handle_lease_release(&conn, &json!({ "action_id": id, "holder": "holder-b" }))
                .expect("release ok");
        assert_eq!(not_released["released"].as_bool(), Some(false));

        // Release by the owner removes it; get then reports null.
        let released =
            handle_lease_release(&conn, &json!({ "action_id": id, "holder": "holder-a" }))
                .expect("release ok");
        assert_eq!(released["released"].as_bool(), Some(true));
        let absent = handle_lease_get(&conn, &json!({ "action_id": id })).expect("get ok");
        assert!(absent["lease"].is_null());
    }

    #[test]
    fn lease_get_reports_expired_lease_as_absent_3367() {
        // #3367 — an EXPIRED lease must not read as LIVE. `lease_get` returns the
        // row regardless of expiry; a lapsed lease now reads as `null`.
        let _agent_env = crate::identity::agent_id_env_unset_guard();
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
        handle_lease_acquire(
            &conn,
            &json!({ "action_id": id, "holder": "holder-a", "ttl_secs": 120 }),
        )
        .expect("acquire ok");
        // CONTROL — a live lease still reads as held.
        let live = handle_lease_get(&conn, &json!({ "action_id": id })).expect("get ok");
        assert_eq!(
            live["lease"]["holder"].as_str(),
            Some("holder-a"),
            "#3367: a live lease still reads as held"
        );
        // Expire it in place (deterministic — no sleep).
        conn.execute(
            "UPDATE leases SET expires_at = 1 WHERE action_id = ?1",
            [&id],
        )
        .expect("expire the lease");
        let got = handle_lease_get(&conn, &json!({ "action_id": id })).expect("get ok");
        assert!(
            got["lease"].is_null(),
            "#3367: an EXPIRED lease must read as null, not as a live lease"
        );
    }

    /// #1722 — a lease acquire appends one `coordination.lease_acquire` audit
    /// row attributed to the holder; the append-only chain stays intact.
    #[test]
    fn lease_acquire_emits_signed_events_audit_row_1722() {
        // #3361 — the lease handlers now resolve the caller principal from
        // `AI_MEMORY_AGENT_ID`, so a sibling test that sets it process-wide
        // would turn these self-asserted holders into caller mismatches.
        // Pin the single-operator posture for the duration (#1874 fixture).
        let _agent_env = crate::identity::agent_id_env_unset_guard();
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

        handle_lease_acquire(
            &conn,
            &json!({ "action_id": id, "holder": "holder-a", "ttl_secs": 120 }),
        )
        .expect("acquire ok");

        let (count, agent): (i64, String) = conn
            .query_row(
                "SELECT COUNT(*), COALESCE(MAX(agent_id), '') FROM signed_events \
                 WHERE event_type = ?1",
                rusqlite::params![crate::coordination_audit::LEASE_ACQUIRE],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("query audit row");
        assert_eq!(count, 1, "one coordination.lease_acquire row");
        assert_eq!(agent, "holder-a", "row attributed to the lease holder");

        let report = crate::signed_events::verify_audit_trail(&conn, None, None).expect("verify");
        assert!(report.chain_intact, "chain must verify; report={report:?}");
    }
}
