// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Coordination-action MCP handlers split from `src/mcp/tools/action.rs`.
//! `handle_action_transition` remains in `action.rs` to keep the pinned
//! `operator_log_context_8205` source check intact.

use super::lease::HandlerError;
use crate::mcp::param_names;
use serde_json::{Value, json};

/// MCP handler for `memory_action_create`. Builds an [`crate::models::Action`]
/// from the request params and inserts it, returning the created action
/// as JSON.
///
/// # Errors
/// Returns the caller-safe MCP error text on guard or insert failure: a
/// driver fault renders as the storage class, while own-vocabulary refusals
/// (validation, quota) pass through unchanged.
pub(super) fn action_create(
    conn: &rusqlite::Connection,
    params: &Value,
) -> Result<Value, HandlerError> {
    let namespace = params
        .get(param_names::NAMESPACE)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let kind = params
        .get(param_names::KIND)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let title = params
        .get(param_names::TITLE)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let payload = params
        .get(param_names::PAYLOAD)
        .cloned()
        .unwrap_or(Value::Null);
    // #3374 — `priority` is an `i64`-declared OPTIONAL read with
    // `as_i64().unwrap_or(0)`, so a float (`7.5`) or a stringy number read as
    // ABSENT and silently stored priority `0` — the LOWEST rank. The frontier
    // orders `priority DESC`, so an action the caller marked urgent sorted
    // LAST, and nothing in the response said so. Refuse the wrong type.
    let priority =
        crate::mcp::param_guard::optional_i64(params, param_names::PRIORITY)?.unwrap_or(0);
    let agent_id = params
        .get(param_names::AGENT_ID)
        .and_then(Value::as_str)
        .map(str::to_string);
    let metadata = params
        .get(param_names::METADATA)
        .cloned()
        .unwrap_or(Value::Null);

    let now = chrono::Utc::now().timestamp();
    let action = crate::models::Action {
        id: uuid::Uuid::new_v4().to_string(),
        namespace,
        kind,
        state: crate::models::ActionState::Pending,
        title,
        payload,
        priority,
        agent_id,
        claimed_by: None,
        vector_clock: json!({}),
        metadata,
        created_at: now,
        updated_at: now,
    };

    let action = crate::actions::create_guarded(conn, action)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("action_create", e))?;
    let id = &action.id;

    // #1722 — coordination observability: best-effort audit row for the
    // create, attributed to the action's owning agent (`agent_id`, "" when
    // unowned). Identity = action id / kind / "create".
    let actor = action.agent_id.as_deref().unwrap_or_default();
    crate::coordination_audit::emit(
        conn,
        crate::coordination_audit::ACTION_CREATE,
        actor,
        &[&id, &action.kind, "create"],
    );

    Ok(json!({
        (param_names::ID): id,
        "action": serde_json::to_value(&action).map_err(|e| crate::mcp::error_text::mcp_foreign_err("to_value", e))?,
    }))
}

/// MCP handler for `memory_action_get`. Fetches an action by id. The
/// `action` field is `null` when no row matches, mirroring how
/// `memory_get` reports an absent row.
///
/// # Errors
/// Returns `"id is required"` when the schema-required `id` is missing,
/// blank, or not a JSON string (#3365), or the stringified `rusqlite` error
/// on query failure.
pub(super) fn action_get(
    conn: &rusqlite::Connection,
    params: &Value,
) -> Result<Value, HandlerError> {
    // #3365 (#3171 residue) — `id` is schema-REQUIRED. Pre-fix a missing /
    // blank / non-string id degraded to `""`, which matches no row, so the
    // caller got a plausible `{"action": null}` SUCCESS: "you sent a malformed
    // id" was indistinguishable from "no such action". Refuse (ERRORS-08); a
    // well-formed id that names no row still reports `null`.
    let id = crate::mcp::param_guard::require_str(params, param_names::ID)?;
    let found = crate::actions::get(conn, id)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("get", e))?;
    let action = match found {
        Some(a) => serde_json::to_value(&a).map_err(|e| e.to_string())?,
        None => Value::Null,
    };
    Ok(json!({ "action": action }))
}

/// MCP handler for `memory_action_list`. Lists actions filtered by
/// optional `namespace` / `state`, newest-first, capped at `limit`
/// (default 50).
///
/// # Errors
/// Returns `"invalid namespace: .."` / `"invalid state: .."` when a filter is
/// present but is not a JSON string, or names no known variant (#3365), or
/// the stringified `rusqlite` error on query failure.
pub(super) fn action_list(
    conn: &rusqlite::Connection,
    params: &Value,
) -> Result<Value, HandlerError> {
    // #3365 (#3171 residue) — a PRESENT-but-contradictory `namespace` /
    // `state` used to DROP the filter, so the caller got strictly MORE rows
    // than it asked for: `{state: 5}` handed back `done` / `failed` actions to
    // a worker polling for `pending` work, and a non-string `namespace`
    // widened the query across EVERY namespace. Refuse the contradictory
    // filter instead (the `checkpoint_query` / `routine_list` shape); an
    // ABSENT filter still means "all".
    let namespace = crate::mcp::param_guard::optional_str(params, param_names::NAMESPACE)?;
    let state = crate::mcp::param_guard::optional_enum(
        params,
        param_names::STATE,
        crate::models::ActionState::from_str,
    )?;
    let limit = params
        .get(param_names::LIMIT)
        .and_then(Value::as_i64)
        .unwrap_or(50);
    let limit = usize::try_from(limit).unwrap_or(50);

    let actions = crate::actions::list(conn, namespace, state, limit)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("list", e))?;
    Ok(json!({
        "actions": serde_json::to_value(&actions).map_err(|e| e.to_string())?,
    }))
}

/// MCP handler for `memory_action_add_edge`. Inserts a typed DAG edge
/// between two actions via [`crate::actions::add_edge`].
///
/// # Errors
/// - `invalid edge_type` when `edge_type` is not a known
///   [`crate::models::EdgeType`].
/// - The stringified `rusqlite` error on insert failure.
pub(super) fn action_add_edge(
    conn: &rusqlite::Connection,
    params: &Value,
) -> Result<Value, HandlerError> {
    let from_action = params
        .get(param_names::FROM_ACTION)
        .and_then(Value::as_str)
        .unwrap_or_default();
    let to_action = params
        .get(param_names::TO_ACTION)
        .and_then(Value::as_str)
        .unwrap_or_default();
    let edge_type_name = params
        .get(param_names::EDGE_TYPE)
        .and_then(Value::as_str)
        .unwrap_or_default();
    let edge_type = crate::models::EdgeType::from_str(edge_type_name)
        .ok_or_else(|| "invalid edge_type".to_string())?;

    // #8790 — the process principal must own both existing endpoints.
    crate::identity::object_owner::authorize_action_edge(
        conn,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        from_action,
        to_action,
    )
    .map_err(|e| crate::mcp::error_text::mcp_foreign_err("add_edge", e))?;
    let now = chrono::Utc::now().timestamp();
    // #3008 — refuse a self-edge / ordering-cycle edge (both permanently wedge
    // the frontier) instead of silently accepting it.
    match crate::actions::add_edge(conn, from_action, to_action, edge_type, now)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("add_edge", e))?
    {
        crate::actions::AddEdgeOutcome::SelfEdge => {
            return Err(HandlerError(format!(
                "refused self-edge {from_action} --{edge_type_name}--> {from_action}: an action \
                 cannot depend on itself"
            )));
        }
        crate::actions::AddEdgeOutcome::WouldCycle => {
            return Err(HandlerError(format!(
                "refused edge {from_action} --{edge_type_name}--> {to_action}: it would close a \
                 cycle in the action ordering DAG (mutual deadlock)"
            )));
        }
        crate::actions::AddEdgeOutcome::Added => {}
    }

    // #1722 — coordination observability: best-effort audit row for the edge
    // insert. The add-edge handler carries NO actor/principal field, so the
    // row records the event + payload hash with an empty actor; identity =
    // from_action / to_action / edge_type so the specific edge is committed.
    crate::coordination_audit::emit(
        conn,
        crate::coordination_audit::ACTION_ADD_EDGE,
        "",
        &[from_action, to_action, edge_type_name],
    );

    Ok(json!({ "ok": true }))
}

/// MCP handler for `memory_action_edges`. Lists every edge touching the
/// given action via [`crate::actions::edges_for`].
///
/// # Errors
/// Returns `"id is required"` when the schema-required `id` is missing,
/// blank, or not a JSON string (#3365), or the stringified `rusqlite` error
/// on query failure.
pub(super) fn action_edges(
    conn: &rusqlite::Connection,
    params: &Value,
) -> Result<Value, HandlerError> {
    // #3365 (#3171 residue) — `id` is schema-REQUIRED; the `""` fallback
    // answered a malformed call with an EMPTY `edges` array, which reads as
    // "this action has no dependencies" — the one answer a DAG scheduler must
    // never be given wrongly. Refuse instead.
    let action_id = crate::mcp::param_guard::require_str(params, param_names::ID)?;
    let edges = crate::actions::edges_for(conn, action_id)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("edges_for", e))?;
    Ok(json!({
        "edges": serde_json::to_value(&edges).map_err(|e| e.to_string())?,
    }))
}

/// MCP handler for `memory_action_frontier`. Returns the ranked UNBLOCKED
/// frontier (#1709 §11.4) for a namespace: pending actions whose
/// `requires` / `gated_by` prerequisites are all `done` and that no active
/// `blocks` edge holds, ordered `priority DESC, created_at ASC`, capped at
/// `limit` (default 20).
///
/// # Recovery of stranded work (#2419)
///
/// This surface is PENDING-only by design and #2419 did NOT change it. What
/// changed is that work can no longer get stuck outside it: when a holder's
/// lease expires, [`crate::actions::sweep_expired_leases`] returns a still-
/// `claimed` action to `pending` over the already-legal state-machine edge, so
/// the node re-appears here by itself. An `in_progress` action is deliberately
/// NOT auto-requeued (no legal `in_progress -> pending` edge — re-offering work
/// a live worker may still be executing would risk double execution); it stays
/// reachable via `memory_action_list { state: "in_progress" }`.
///
/// # Errors
/// Returns `"namespace is required"` when the schema-required `namespace`
/// is missing/blank (#3171), or the stringified `rusqlite` error on query
/// failure.
pub(super) fn action_frontier(
    conn: &rusqlite::Connection,
    params: &Value,
) -> Result<Value, HandlerError> {
    // #2997 — reclaim expired leases + requeue stranded claimed actions before
    // computing the frontier, so a dead worker's action re-appears here.
    super::lease::sweep_expired_leases_best_effort(conn);
    // #3171 — `namespace` is schema-REQUIRED. Pre-fix it was read with
    // `unwrap_or_default()`, so a malformed call queried the `""` namespace
    // and got a plausible EMPTY-SUCCESS frontier instead of an error — a
    // worker fleet would read "no work" and idle. Refuse instead (ERRORS-08).
    let namespace = crate::mcp::param_guard::require_str(params, param_names::NAMESPACE)?;
    let limit = params
        .get(param_names::LIMIT)
        .and_then(Value::as_i64)
        .unwrap_or(20);
    let limit = usize::try_from(limit).unwrap_or(20);
    let actions = crate::actions::frontier(conn, namespace, limit)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("frontier", e))?;
    Ok(json!({
        "actions": serde_json::to_value(&actions).map_err(|e| e.to_string())?,
    }))
}

/// MCP handler for `memory_action_next`. Returns the single highest-ranked
/// UNBLOCKED action a caller should pick up next (#1709 §11.4) — the top of
/// the frontier query. When `agent_id` is supplied, the candidate set is
/// narrowed to actions with no owner OR owned by the caller. The `action`
/// field is `null` when the frontier is empty.
///
/// # Errors
/// Returns `"namespace is required"` when the schema-required `namespace`
/// is missing/blank (#3171), or the stringified `rusqlite` error on query
/// failure.
pub(super) fn action_next(
    conn: &rusqlite::Connection,
    params: &Value,
) -> Result<Value, HandlerError> {
    // #2997 — sweep before selecting the next action (see handle_action_frontier).
    super::lease::sweep_expired_leases_best_effort(conn);
    // #3171 — see `handle_action_frontier`: `namespace` is schema-REQUIRED and
    // must not degrade into an empty-namespace query that answers `action:
    // null` (indistinguishable from "the frontier is empty").
    let namespace = crate::mcp::param_guard::require_str(params, param_names::NAMESPACE)?;
    let agent_id = params
        .get(param_names::AGENT_ID)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let found = crate::actions::next_action(conn, namespace, agent_id)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("next_action", e))?;
    let action = match found {
        Some(a) => serde_json::to_value(&a).map_err(|e| e.to_string())?,
        None => Value::Null,
    };
    Ok(json!({ "action": action }))
}
