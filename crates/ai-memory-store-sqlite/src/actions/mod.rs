// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.8.0 Pillar 1 (#1709) — coordination-action sqlite free-functions.
//!
//! These operate on a raw [`rusqlite::Connection`] so BOTH the SAL
//! [`crate::store::sqlite::SqliteStore`] adapter (which delegates here) AND
//! the MCP stdio `memory_action_*` tool handlers (which hold a bare
//! `Connection`, not a SAL store) share one implementation — the same split
//! the recall-observations ledger uses (`crate::observations`). The postgres
//! adapter keeps its own sqlx-native path in `crate::store::postgres`.

use crate::models::Action;
use rusqlite::{Connection, OptionalExtension, params};

mod leases;
mod remote_cas;

pub use crate::store::sal_workflows::{LeasedTransitionOutcome, RequeuedLeaseAction};
use leases::lease_audit_in_tx;
pub use leases::{
    LEASE_SELECT_BY_ID_SQL, LeaseAcquire, authorize_claimed_by, lease_acquire, lease_get,
    lease_release, lease_renew, row_to_lease,
};
pub use remote_cas::{
    OP_NONCE_LEN, OpDigest, OpNonce, RemoteCasOutcome, RemoteTransition, count_transition_nonces,
    identity_signer, transition_cas_once,
};

/// Wave-2 B6 — record-stop fence for the coordination-action sqlite
/// free-fn SSOT. Reads (`get` / `list` / `frontier`) stay live.
fn gate_record_stop_actions(conn: &Connection) -> rusqlite::Result<()> {
    crate::storage::record_stop::gate_storage_conn_rusqlite(conn)
}

/// Outcome of a state-guarded transition (free-fn shared by SAL + MCP).
///
/// The SAL adapter maps these to its `StoreError` variants; the MCP
/// handler maps them to caller-facing error strings. Both share the
/// single sqlite implementation in [`transition`].
pub enum TransitionOutcome {
    /// No `actions` row matched the id.
    NotFound,
    /// `from → to` is not a legal coordination transition.
    Illegal {
        from: crate::models::ActionState,
        to: crate::models::ActionState,
    },
    /// The transition applied; carries the re-fetched action.
    Updated(Action),
}

/// SELECT column list for the `actions` table, in the canonical order
/// [`row_to_action`] expects. One definition shared by every action read.
pub const ACTION_SELECT_SQL: &str = "SELECT id, namespace, kind, state, title, payload, \
     priority, agent_id, claimed_by, vector_clock, metadata, created_at, updated_at \
     FROM actions";

/// The single-row-by-id action SELECT, built from [`ACTION_SELECT_SQL`] with a
/// `WHERE id = ?1` tail. Hoisted into one helper so the read paths
/// (`get` / `transition` / `transition_cas`) share one spelling of the
/// template rather than duplicating it (pm-v3.1 hardcoded-literal gate).
#[must_use]
fn action_select_by_id_sql() -> String {
    format!("{ACTION_SELECT_SQL} WHERE id = ?1")
}

/// Scalar `state`-only by-id probe shared by the [`transition`] /
/// [`transition_cas`] compare-and-swap disambiguation reads — one spelling of
/// the literal, not three (pm-v3.1 hardcoded-literal gate).
const SELECT_ACTION_STATE_BY_ID_SQL: &str = "SELECT state FROM actions WHERE id = ?1";

/// Map a `rusqlite` row (the [`ACTION_SELECT_SQL`] column order) to an
/// [`Action`].
///
/// # Errors
/// Propagates the `rusqlite` column-access error.
pub fn row_to_action(r: &rusqlite::Row<'_>) -> rusqlite::Result<Action> {
    Ok(Action {
        id: r.get(0)?,
        namespace: r.get(1)?,
        kind: r.get(2)?,
        state: crate::models::ActionState::from_str(&r.get::<_, String>(3)?).unwrap_or_default(),
        title: r.get(4)?,
        payload: serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or(serde_json::Value::Null),
        priority: r.get(6)?,
        agent_id: r.get(7)?,
        claimed_by: r.get(8)?,
        vector_clock: serde_json::from_str(&r.get::<_, String>(9)?)
            .unwrap_or(serde_json::Value::Null),
        metadata: serde_json::from_str(&r.get::<_, String>(10)?).unwrap_or(serde_json::Value::Null),
        created_at: r.get(11)?,
        updated_at: r.get(12)?,
    })
}

/// Insert a coordination action. Returns the action id.
///
/// # Errors
/// Propagates the `rusqlite` insert error.
pub fn create(conn: &Connection, action: &Action) -> rusqlite::Result<String> {
    gate_record_stop_actions(conn)?;
    let tx = conn
        .is_autocommit()
        .then(|| crate::storage::connection::WriteTxn::begin(conn))
        .transpose()?;
    conn.execute(
        "INSERT INTO actions \
            (id, namespace, kind, state, title, payload, priority, agent_id, \
             claimed_by, vector_clock, metadata, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            action.id,
            action.namespace,
            action.kind,
            action.state.as_str(),
            action.title,
            action.payload.to_string(),
            action.priority,
            action.agent_id,
            action.claimed_by,
            action.vector_clock.to_string(),
            action.metadata.to_string(),
            action.created_at,
            action.updated_at,
        ],
    )?;
    // #10830 (`S3-P1-2`) — atomic in-tx `coordination.action_create` audit row.
    let actor = action.agent_id.as_deref().unwrap_or_default();
    crate::storage::coordination_audit::emit_in_tx_rusqlite(
        conn,
        crate::coordination_audit::ACTION_CREATE,
        actor,
        &[&action.id, &action.kind, "create"],
    )?;
    if let Some(t) = tx {
        t.commit()?;
    }
    Ok(action.id.clone())
}

/// Create an action with the shared coordination guards and atomic quota charge.
///
/// # Errors
/// Refuses invalid input, exhausted quota, record-stop, or persistence
/// failure as a typed [`crate::errors::MemoryError`]: own-vocabulary
/// refusals (validation, quota) keep their message, while driver failures
/// classify as the foreign `DatabaseError` the MCP funnel renders closed.
pub fn create_guarded(
    conn: &Connection,
    action: Action,
) -> Result<Action, crate::errors::MemoryError> {
    // BEGIN IMMEDIATE (#5084, the #2250 class): the record-stop gate and the
    // quota-row read precede the INSERT, so a DEFERRED upgrade could fail with
    // SQLITE_BUSY_SNAPSHOT (not retried by busy_timeout) when another
    // connection committed in between.
    let map_sql = |e: rusqlite::Error| crate::errors::MemoryError::from(anyhow::Error::from(e));
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)
        .map_err(map_sql)?;
    let action = create_guarded_in_transaction(&tx, action)?;
    tx.commit().map_err(map_sql)?;
    Ok(action)
}

/// Shared insertion funnel for direct creates and a whole routine transaction.
pub fn create_guarded_in_transaction(
    tx: &rusqlite::Transaction<'_>,
    action: Action,
) -> Result<Action, crate::errors::MemoryError> {
    use crate::errors::MemoryError;
    let map_sql = |e: rusqlite::Error| MemoryError::from(anyhow::Error::from(e));
    gate_record_stop_actions(tx).map_err(map_sql)?;
    let (action, bytes) =
        crate::coordination_guard::prepare_action(action).map_err(MemoryError::ValidationFailed)?;
    crate::storage::quotas_sqlite::check_and_record_storage_only_in_transaction(
        tx,
        action.agent_id.as_deref().unwrap_or_default(),
        &action.namespace,
        bytes,
    )
    .map_err(|e| match e {
        crate::quotas::QuotaCheckError::Quota(quota) => MemoryError::QuotaExceeded(quota),
        crate::quotas::QuotaCheckError::Sql(sql) => {
            MemoryError::DatabaseError(format!("quota check substrate error: {sql}"))
        }
    })?;
    create(tx, &action).map_err(map_sql)?;
    Ok(action)
}

/// Fetch an action by id. `None` when absent.
///
/// # Errors
/// Propagates the `rusqlite` query error.
pub fn get(conn: &Connection, id: &str) -> rusqlite::Result<Option<Action>> {
    conn.query_row(&action_select_by_id_sql(), params![id], row_to_action)
        .optional()
}

/// Canonical wire-message for an illegal coordination transition,
/// shared byte-for-byte by the SAL sqlite + postgres adapters and the
/// MCP handler (pm-v3.1: one spelling of the magic string, not three).
pub use crate::models::sal_pure::illegal_transition_detail;

/// State-guarded transition of one action. Fetches the current state,
/// validates `from → to` via [`crate::models::ActionState::can_transition_to`],
/// then updates `state` / `claimed_by` / `updated_at` and re-fetches.
///
/// # Errors
/// Propagates the `rusqlite` query/update error.
pub fn transition(
    conn: &Connection,
    id: &str,
    to: crate::models::ActionState,
    claimed_by: Option<&str>,
    now: i64,
) -> rusqlite::Result<TransitionOutcome> {
    gate_record_stop_actions(conn)?;
    let tx = conn
        .is_autocommit()
        .then(|| crate::storage::connection::WriteTxn::begin(conn))
        .transpose()?;
    let current: Option<String> = conn
        .query_row(SELECT_ACTION_STATE_BY_ID_SQL, params![id], |r| r.get(0))
        .optional()?;
    let Some(cs) = current else {
        if let Some(t) = tx {
            t.commit()?;
        }
        return Ok(TransitionOutcome::NotFound);
    };
    let from = crate::models::ActionState::from_str(&cs).unwrap_or_default();
    if !from.can_transition_to(to) {
        if let Some(t) = tx {
            t.commit()?;
        }
        return Ok(TransitionOutcome::Illegal { from, to });
    }
    // #3191 F-2 — GUARDED compare-and-swap. Pre-fix the UPDATE was UNGUARDED
    // (`WHERE id = ?`), so the read-then-write across the `SELECT state` above
    // and this UPDATE was a TOCTOU: two concurrent transitions both read the
    // same `from`, both validated `from -> to` legal, and both wrote — "one
    // action, many winners". The `AND state = ?5` predicate binds the exact
    // state we read, so the compare and the swap are a single atomic statement
    // and exactly ONE racer's UPDATE affects a row (mirrors `transition_cas`).
    // #10830 (`DIST-P1-4`) — transitioning to `Pending` releases ownership:
    // never clobber or leave a stale `claimed_by` on a `Pending` action.
    let effective_claimed_by = if to == crate::models::ActionState::Pending {
        None
    } else {
        claimed_by
    };
    let changed = conn.execute(
        "UPDATE actions SET state = ?1, claimed_by = ?2, updated_at = ?3 \
         WHERE id = ?4 AND state = ?5",
        params![to.as_str(), effective_claimed_by, now, id, from.as_str()],
    )?;
    if changed == 0 {
        // Lost the race: the row moved out of `from` between the SELECT and the
        // UPDATE (or was deleted). Re-read and reclassify into an existing
        // non-success outcome — NEVER report `Updated` for a transition that did
        // not apply (that was the "many winners" bug). No row -> NotFound; a row
        // in some other state -> the `from -> to` edge we validated is now stale,
        // reported as Illegal against the actual current state.
        let latest: Option<String> = conn
            .query_row(SELECT_ACTION_STATE_BY_ID_SQL, params![id], |r| r.get(0))
            .optional()?;
        if let Some(t) = tx {
            t.commit()?;
        }
        return Ok(match latest {
            None => TransitionOutcome::NotFound,
            Some(ls) => TransitionOutcome::Illegal {
                from: crate::models::ActionState::from_str(&ls).unwrap_or_default(),
                to,
            },
        });
    }
    // #10830 (`S3-P1-2`) — atomic in-tx `coordination.action_transition` audit row.
    let actor = claimed_by.unwrap_or_default();
    crate::storage::coordination_audit::emit_in_tx_rusqlite(
        conn,
        crate::coordination_audit::ACTION_TRANSITION,
        actor,
        &[id, to.as_str(), actor],
    )?;
    let action = conn.query_row(&action_select_by_id_sql(), params![id], row_to_action)?;
    if let Some(t) = tx {
        t.commit()?;
    }
    Ok(TransitionOutcome::Updated(action))
}

/// Outcome of a compare-and-swap [`transition_cas`]. Unlike
/// [`TransitionOutcome`], a `from`-state mismatch is a first-class
/// **non-error** variant ([`CasOutcome::StateMismatch`]) because a CAS miss on
/// the federation receive path is a normal, safe no-op — a stale re-broadcast
/// of a transition that local state has already moved past (#1718 hazard H1:
/// the action state machine is non-monotonic, so the target state alone is not
/// a safe idempotency key — the *expected source* state is the guard).
pub use crate::store::sal_workflows::CasOutcome;

/// Compare-and-swap transition: apply `from → to` **only** when the action is
/// still in `from`. The state guard lives in the `UPDATE ... WHERE id = ?
/// AND state = ?` predicate so the compare and the swap are a single atomic
/// statement — there is no read-then-write TOCTOU window for a concurrent
/// transition (or a duplicate federated re-broadcast) to slip through, unlike
/// composing [`get`] + [`transition`] across two statements (#1718 H1).
///
/// Returns [`CasOutcome::Applied`] when the swap held, [`CasOutcome::StateMismatch`]
/// when the row exists but has moved on (a safe federation no-op),
/// [`CasOutcome::NotFound`] when no row matches, and [`CasOutcome::Illegal`]
/// when `from → to` is not a legal edge.
///
/// # Errors
/// Propagates the `rusqlite` query/update error.
pub fn transition_cas(
    conn: &Connection,
    id: &str,
    from: crate::models::ActionState,
    to: crate::models::ActionState,
    claimed_by: Option<&str>,
    now: i64,
) -> rusqlite::Result<CasOutcome> {
    gate_record_stop_actions(conn)?;
    // Legality is a static property of the edge — reject illegal edges before
    // touching the row (cheap, and keeps an illegal op from racing a legal one).
    if !from.can_transition_to(to) {
        return Ok(CasOutcome::Illegal { from, to });
    }
    // #10830 (`DIST-P1-4`) — transitioning to `Pending` releases ownership:
    // never clobber or leave a stale `claimed_by` on a `Pending` action.
    let effective_claimed_by = if to == crate::models::ActionState::Pending {
        None
    } else {
        claimed_by
    };
    let tx = conn
        .is_autocommit()
        .then(|| crate::storage::connection::WriteTxn::begin(conn))
        .transpose()?;
    // Atomic compare-and-swap: the `AND state = ?5` predicate is the guard.
    let changed = conn.execute(
        "UPDATE actions SET state = ?1, claimed_by = ?2, updated_at = ?3 \
         WHERE id = ?4 AND state = ?5",
        params![to.as_str(), effective_claimed_by, now, id, from.as_str()],
    )?;
    if changed == 0 {
        // Either the row does not exist, or it was no longer in `from`
        // (lost the CAS). Disambiguate for the caller's causal decision.
        let current: Option<String> = conn
            .query_row(SELECT_ACTION_STATE_BY_ID_SQL, params![id], |r| r.get(0))
            .optional()?;
        if let Some(t) = tx {
            t.commit()?;
        }
        return Ok(match current {
            None => CasOutcome::NotFound,
            Some(cs) => CasOutcome::StateMismatch {
                current: crate::models::ActionState::from_str(&cs).unwrap_or_default(),
            },
        });
    }
    // #10830 (`S3-P1-2`) — atomic in-tx `coordination.action_transition` audit row.
    let actor = claimed_by.unwrap_or_default();
    crate::storage::coordination_audit::emit_in_tx_rusqlite(
        conn,
        crate::coordination_audit::ACTION_TRANSITION,
        actor,
        &[id, to.as_str(), actor],
    )?;
    let action = conn.query_row(&action_select_by_id_sql(), params![id], row_to_action)?;
    if let Some(t) = tx {
        t.commit()?;
    }
    Ok(CasOutcome::Applied(action))
}

/// `#10830` (`DIST-P1-4`) — atomic single-transaction leased transition on
/// SQLite (mirrors the fused PostgreSQL `action_transition_leased_inner` tx):
/// checks the live lease, verifies `claimed_by` against `principal` + lease
/// holder, reads the current state & namespace, and applies the CAS in ONE
/// `BEGIN IMMEDIATE` write transaction.
///
/// # Errors
/// Propagates `rusqlite` errors.
pub fn transition_leased(
    conn: &Connection,
    action_id: &str,
    principal: crate::coordination_guard::ActingPrincipal<'_>,
    to: crate::models::ActionState,
    claimed_by: Option<&str>,
    now: i64,
) -> rusqlite::Result<crate::store::sal_workflows::LeasedTransitionOutcome> {
    use crate::store::sal_workflows::LeasedTransitionOutcome;
    gate_record_stop_actions(conn)?;
    let run = || -> rusqlite::Result<LeasedTransitionOutcome> {
        let lease = lease_get(conn, action_id)?;
        if let Err(msg) =
            authorize_claimed_by(claimed_by, principal, lease.as_ref(), now, action_id)
        {
            return Ok(LeasedTransitionOutcome::LeaseUnauthorized(msg));
        }
        let Some(current) = get(conn, action_id)? else {
            return Ok(LeasedTransitionOutcome::NotFound);
        };
        let from_state = current.state;
        let namespace = current.namespace;
        match transition_cas(conn, action_id, from_state, to, claimed_by, now)? {
            CasOutcome::Applied(action) => Ok(LeasedTransitionOutcome::Applied {
                action,
                from_state,
                namespace,
            }),
            CasOutcome::NotFound => Ok(LeasedTransitionOutcome::NotFound),
            CasOutcome::Illegal { from, to } => Ok(LeasedTransitionOutcome::Illegal { from, to }),
            CasOutcome::StateMismatch { current } => {
                Ok(LeasedTransitionOutcome::Illegal { from: current, to })
            }
        }
    };
    if !conn.is_autocommit() {
        return run();
    }
    let tx = crate::storage::connection::WriteTxn::begin(conn)?;
    let out = run()?;
    if matches!(out, LeasedTransitionOutcome::Applied { .. }) {
        tx.commit()?;
    }
    Ok(out)
}

/// List actions filtered by optional `namespace` / `state`, newest-first,
/// capped at `limit`.
///
/// # Errors
/// Propagates the `rusqlite` query error.
pub fn list(
    conn: &Connection,
    namespace: Option<&str>,
    state: Option<crate::models::ActionState>,
    limit: usize,
) -> rusqlite::Result<Vec<Action>> {
    let lim = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut sql = format!("{ACTION_SELECT_SQL} WHERE 1 = 1");
    let mut binds: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
    if let Some(ns) = namespace {
        sql.push_str(" AND namespace = ?");
        binds.push(Box::new(ns.to_string()));
    }
    if let Some(st) = state {
        sql.push_str(" AND state = ?");
        binds.push(Box::new(st.as_str().to_string()));
    }
    sql.push_str(" ORDER BY updated_at DESC LIMIT ?");
    binds.push(Box::new(lim));
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(
        rusqlite::params_from_iter(binds.iter().map(|b| &**b)),
        row_to_action,
    )?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// The FRONTIER `WHERE`-tail shared by [`frontier`] and [`next_action`]
/// (#1709 §11.4 Pillar-1 frontier surface). A pending action is UNBLOCKED iff
/// every `requires` / `gated_by` prerequisite is `done` AND no `blocks` edge
/// from a still-active blocker targets it. The two `NOT EXISTS` sub-queries
/// encode that predicate (directionality per the `EdgeType` docs in
/// `src/models/action.rs`):
/// - prerequisites/gates: an edge FROM the candidate TO a target that is not
///   `done` keeps the candidate blocked;
/// - blockers: a `blocks` edge whose `to_action` is the candidate, from a
///   blocker that is not yet terminal (`done`/`failed`/`abandoned`), keeps it
///   blocked.
/// - unlockers (#3008): an `unlocks` edge whose `to_action` is the candidate
///   ("`from` unlocks `to` on completion"), from an unlocker that is not yet
///   `done`, keeps the candidate blocked. Pre-#3008 `EdgeType::Unlocks` had
///   ZERO effect on the frontier — a caller modelling a dependency via
///   `unlocks` got silent no-ordering, even though the edge documents one.
///
/// `?1` is the namespace; the caller appends the ordering + limit binds.
///
/// v1.0.0 #3179 — the predicate BODY lives in [`frontier_where_tail_with`],
/// which the postgres adapter formats with its own `$1` placeholder, so
/// neither backend can carry a clause the other lacks.
fn frontier_where_tail() -> String {
    frontier_where_tail_with(SQLITE_NS_PLACEHOLDER)
}

/// The sqlite namespace bind placeholder for [`frontier_where_tail_with`].
const SQLITE_NS_PLACEHOLDER: &str = "?1";

/// v1.0.0 #3179 — the ONE definition of the FRONTIER unblocked predicate,
/// parameterized by the backend's namespace bind placeholder (`?1` on
/// sqlite, `$1` on postgres).
///
/// This exists because the postgres adapter had a HAND-COPIED twin
/// (`pg_frontier_where_tail`) that carried only TWO of the three
/// `NOT EXISTS` clauses: the #3008 `unlocks` clause was added to the sqlite
/// original and never mirrored, so on a postgres-backed coordination plane
/// an action whose only dependency was an `EdgeType::Unlocks` edge was
/// dispatched to agents while sqlite correctly held it back — out-of-order
/// execution, under a doc comment that claimed the two were "byte-for-byte
/// the same predicate". Formatting BOTH backends from this one fragment
/// makes that class of drift structurally impossible: a future `EdgeType`
/// clause lands on both backends or neither.
///
/// The caller appends the ordering + limit binds.
pub use crate::store::sal_workflows::frontier_where_tail_with;

/// #1709 §11.4 — the ranked UNBLOCKED frontier: every pending action in
/// `namespace` whose prerequisites/gates are all `done` and that no active
/// blocker holds, ordered `priority DESC, created_at ASC` and capped at
/// `limit`. This is the FRONTIER query — see [`frontier_where_tail`] for the
/// exact UNBLOCKED predicate.
///
/// # Errors
/// Propagates the `rusqlite` query error.
pub fn frontier(conn: &Connection, namespace: &str, limit: usize) -> rusqlite::Result<Vec<Action>> {
    let lim = i64::try_from(limit).unwrap_or(i64::MAX);
    let sql = format!(
        "{ACTION_SELECT_SQL} a WHERE {} ORDER BY a.priority DESC, a.created_at ASC LIMIT ?2",
        frontier_where_tail()
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![namespace, lim], row_to_action)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// #1709 §11.4 — the single highest-ranked UNBLOCKED action a caller should
/// pick up next: the top row of the [`frontier`] query (`LIMIT 1`). When
/// `agent_id` is `Some`, the candidate set is narrowed to actions with no
/// owner OR owned by the caller (`agent_id IS NULL OR agent_id = ?agent`) so
/// each agent only sees work it may claim. `None` when the frontier is empty.
///
/// # Errors
/// Propagates the `rusqlite` query error.
pub fn next_action(
    conn: &Connection,
    namespace: &str,
    agent_id: Option<&str>,
) -> rusqlite::Result<Option<Action>> {
    let mut sql = format!("{ACTION_SELECT_SQL} a WHERE {}", frontier_where_tail());
    if agent_id.is_some() {
        sql.push_str(" AND (a.agent_id = ?2 OR a.agent_id IS NULL)");
    }
    sql.push_str(" ORDER BY a.priority DESC, a.created_at ASC LIMIT 1");
    let mut binds: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(namespace.to_string())];
    if let Some(a) = agent_id {
        binds.push(Box::new(a.to_string()));
    }
    let mut stmt = conn.prepare(&sql)?;
    stmt.query_row(
        rusqlite::params_from_iter(binds.iter().map(|b| &**b)),
        row_to_action,
    )
    .optional()
}

/// Disposition of an [`add_edge`] attempt (#3008). A self-edge or a cycle in
/// the ordering DAG permanently wedges the frontier (the node can never satisfy
/// its own prerequisite), so both are refused BEFORE the insert rather than
/// silently accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddEdgeOutcome {
    /// The edge was inserted (or already existed — `INSERT OR IGNORE`).
    Added,
    /// Refused: `from_action == to_action`. A self-edge (e.g. `A requires A`)
    /// keeps `A` off its own frontier forever.
    SelfEdge,
    /// Refused: the edge would close a cycle in the ordering DAG (e.g.
    /// `A requires B` with `B requires A` — mutual deadlock; both wedge the
    /// frontier). Sibling edges impose no ordering and are never cycle-checked.
    WouldCycle,
}

/// Whether adding an ordering arc `(from_action, to_action, edge_type)` would
/// close a cycle in the canonical dependency DAG (`#10830` `DIST-P1-1`).
///
/// Edge direction normalization (matching the frontier query):
/// - `requires` / `gated_by`: `from_action` waits on `to_action` (`waiter = from`, `prereq = to`)
/// - `blocks` / `unlocks`: `to_action` waits on `from_action` (`waiter = to`, `prereq = from`)
///
/// Adding `(new_waiter -> new_prereq)` closes a cycle iff `new_prereq` already
/// transitively waits on `new_waiter`. Sibling arcs impose no ordering and are
/// excluded.
///
/// # Errors
/// Propagates the `rusqlite` query error (the caller MUST fail closed — an
/// unresolvable reachability probe cannot be treated as "no cycle").
fn ordering_edge_would_cycle(
    conn: &Connection,
    from_action: &str,
    to_action: &str,
    edge_type: crate::models::EdgeType,
) -> rusqlite::Result<bool> {
    use crate::models::EdgeType;
    let (new_waiter, new_prereq) = match edge_type {
        EdgeType::Requires | EdgeType::GatedBy => (from_action, to_action),
        EdgeType::Blocks | EdgeType::Unlocks => (to_action, from_action),
        EdgeType::Sibling => return Ok(false),
    };
    let sql = format!(
        "WITH RECURSIVE reach(node) AS ( \
             SELECT ?1 \
             UNION \
             SELECT CASE \
                      WHEN e.edge_type IN ('{requires}', '{gated_by}') THEN e.to_action \
                      ELSE e.from_action \
                    END \
             FROM action_edges e \
             JOIN reach r ON r.node = CASE \
                      WHEN e.edge_type IN ('{requires}', '{gated_by}') THEN e.from_action \
                      ELSE e.to_action \
                    END \
             WHERE e.edge_type <> '{sibling}') \
         SELECT 1 FROM reach WHERE node = ?2 LIMIT 1",
        requires = EdgeType::Requires.as_str(),
        gated_by = EdgeType::GatedBy.as_str(),
        sibling = EdgeType::Sibling.as_str(),
    );
    let reachable: Option<i64> = conn
        .query_row(&sql, params![new_prereq, new_waiter], |r| r.get(0))
        .optional()?;
    Ok(reachable.is_some())
}

/// Insert a typed DAG edge between two actions. `INSERT OR IGNORE` so a
/// duplicate `(from, to, type)` triple is a no-op.
///
/// #3008 / #10830 (`DIST-P1-1`) — a self-edge or an ordering cycle (normalized
/// across `requires`/`gated_by` vs `blocks`/`unlocks`) is REFUSED (returns
/// [`AddEdgeOutcome::SelfEdge`] / [`AddEdgeOutcome::WouldCycle`], no insert)
/// inside an atomic `BEGIN IMMEDIATE` transaction (`WriteTxn::begin`) so two
/// concurrent `add_edge` calls cannot race past each other's cycle check.
///
/// # Errors
/// Propagates the `rusqlite` insert / reachability-query error.
pub fn add_edge(
    conn: &Connection,
    from_action: &str,
    to_action: &str,
    edge_type: crate::models::EdgeType,
    now: i64,
) -> rusqlite::Result<AddEdgeOutcome> {
    gate_record_stop_actions(conn)?;
    if from_action == to_action {
        return Ok(AddEdgeOutcome::SelfEdge);
    }
    let body = || -> rusqlite::Result<AddEdgeOutcome> {
        if edge_type != crate::models::EdgeType::Sibling
            && ordering_edge_would_cycle(conn, from_action, to_action, edge_type)?
        {
            return Ok(AddEdgeOutcome::WouldCycle);
        }
        conn.execute(
            "INSERT OR IGNORE INTO action_edges (from_action, to_action, edge_type, created_at) \
             VALUES (?1, ?2, ?3, ?4)",
            params![from_action, to_action, edge_type.as_str(), now],
        )?;
        // #10830 (`S3-P1-2`) — atomic in-tx `coordination.action_add_edge` audit row.
        crate::storage::coordination_audit::emit_in_tx_rusqlite(
            conn,
            crate::coordination_audit::ACTION_ADD_EDGE,
            "",
            &[from_action, to_action, edge_type.as_str()],
        )?;
        Ok(AddEdgeOutcome::Added)
    };
    if !conn.is_autocommit() {
        return body();
    }
    let tx = crate::storage::connection::WriteTxn::begin(conn)?;
    let outcome = body()?;
    tx.commit()?;
    Ok(outcome)
}

/// List every edge touching `action_id` (as either endpoint), oldest-first.
///
/// # Errors
/// Propagates the `rusqlite` query error.
pub fn edges_for(
    conn: &Connection,
    action_id: &str,
) -> rusqlite::Result<Vec<crate::models::ActionEdge>> {
    let mut stmt = conn.prepare(
        "SELECT from_action, to_action, edge_type, created_at FROM action_edges \
          WHERE from_action = ?1 OR to_action = ?1 ORDER BY created_at ASC",
    )?;
    let rows = stmt.query_map(params![action_id], |r| {
        Ok(crate::models::ActionEdge {
            from_action: r.get(0)?,
            to_action: r.get(1)?,
            edge_type: crate::models::EdgeType::from_str(&r.get::<_, String>(2)?)
                .unwrap_or(crate::models::EdgeType::Sibling),
            created_at: r.get(3)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// `tracing` target for the lease-expiry reclaim/requeue sweep. Hoisted here
/// (the lowest layer that logs under it) so the background loop
/// [`crate::background::lease_sweep`] and this module share ONE spelling of
/// the target rather than scattering the literal (pm-v3.1 hardcoded-literal
/// gate).
pub use crate::models::vocab::LEASE_SWEEP_TRACE_TARGET;

/// Requeue an action stranded in `claimed` whose lease has just been reclaimed
/// by the expiry sweep (#2419).
///
/// **Why this exists.** `memory_action_frontier` returns only actions in
/// `pending`. Before #2419 the sweep DELETEd the expired lease row and left the
/// action in `claimed`, so a node whose holder died was simultaneously (a) not
/// leased by anyone and (b) invisible to `frontier` FOREVER — the work was
/// neither done nor surfaceable. The lease and the state had DIVERGED: the
/// substrate already considered the action free (any caller could
/// [`lease_acquire`] it) while the state machine still said "claimed". This
/// reconverges the two in the same transaction as the lease reclaim.
///
/// **No new state, no migration.** `claimed -> pending` is ALREADY a legal edge
/// in [`crate::models::ActionState::can_transition_to`], so this reuses
/// [`transition_cas`] — the state guard lives in the `UPDATE ... WHERE state = ?`
/// predicate, so an action a live worker concurrently advanced to `in_progress`
/// loses the CAS and is left ALONE (never yanked out from under a worker that
/// is genuinely progressing). `claimed_by` is cleared (`None`) exactly as a
/// caller-driven `claimed -> pending` transition would.
///
/// **Scope (documented residual).** Only `claimed` is requeued. `in_progress`
/// has NO legal edge back to `pending` in the state machine, so an
/// `in_progress` node whose lease expired is NOT auto-requeued here — adding
/// that edge would be a state-machine change, not a sweep fix. Such a node is
/// still surfaced: the sweep emits its
/// [`crate::coordination_audit::LEASE_SWEEP_RECLAIM`] audit row, and the node
/// remains listable via `memory_action_list { state: "in_progress" }`.
///
/// Returns `true` when the requeue applied.
///
/// # Errors
/// Propagates the `rusqlite` update/query error.
fn requeue_claimed_after_lease_expiry(
    conn: &Connection,
    action_id: &str,
    now: i64,
) -> rusqlite::Result<Option<String>> {
    use crate::models::ActionState;
    Ok(
        match transition_cas(
            conn,
            action_id,
            ActionState::Claimed,
            ActionState::Pending,
            None,
            now,
        )? {
            CasOutcome::Applied(action) => Some(action.namespace),
            _ => None,
        },
    )
}

/// Reclaim (delete) every lease whose `expires_at <= now`, releasing the
/// action for a fresh holder, AND requeue any action left stranded in `claimed`
/// back to `pending` (#2419) so it re-appears on `memory_action_frontier`.
/// Returns the reclaimed `(action_id, holder, requeued_namespace)` triples.
///
/// # Errors
/// Propagates the `rusqlite` delete/update/query error.
fn sweep_expired_leases_reclaim(
    conn: &Connection,
    now: i64,
) -> rusqlite::Result<Vec<(String, String, Option<String>)>> {
    // BEGIN IMMEDIATE (#5084): write-first, but one rule for every write path.
    let tx = crate::storage::connection::WriteTxn::begin(conn)?;
    let expired = {
        let mut stmt =
            conn.prepare("DELETE FROM leases WHERE expires_at <= ?1 RETURNING action_id, holder")?;
        stmt.query_map(params![now], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<(String, String)>>>()?
    };
    let mut out = Vec::with_capacity(expired.len());
    for (action_id, holder) in expired {
        let requeued_ns = requeue_claimed_after_lease_expiry(conn, &action_id, now)?;
        // #7098 - the FORCED-revocation audit rows ride the same transaction
        // as the DELETE and the requeue, failing closed: an append error
        // returns `Err` here and the guard rolls the whole sweep back.
        lease_audit_in_tx(
            conn,
            crate::coordination_audit::LEASE_SWEEP_RECLAIM,
            &action_id,
            &holder,
        )?;
        if requeued_ns.is_some() {
            lease_audit_in_tx(
                conn,
                crate::coordination_audit::ACTION_LEASE_EXPIRE_REQUEUE,
                &action_id,
                &holder,
            )?;
        }
        out.push((action_id, holder, requeued_ns));
    }
    tx.commit()?;
    Ok(out)
}

/// Reclaim (delete) every lease whose `expires_at <= now`, releasing the
/// action for a fresh holder. Returns the reclaimed `(action_id, holder)`
/// pairs so the caller can emit one coordination-audit `signed_events` row per
/// FORCED reclamation (#2371) — the asymmetric twin of the voluntary
/// [`lease_release`], which is the ONE lease op that previously left no
/// forensic trace.
///
/// Since #2419 this ALSO requeues any action left stranded in `claimed` back to
/// `pending` (see [`requeue_claimed_after_lease_expiry`]) in the same
/// transaction as the lease delete — the requeue lives at THIS primitive, not
/// only in the audited wrapper, so no caller can reclaim a lease without
/// reconverging the action state and re-stranding the work.
///
/// # Errors
/// Propagates the `rusqlite` delete/update/query error.
pub fn sweep_expired_leases(
    conn: &Connection,
    now: i64,
) -> rusqlite::Result<Vec<(String, String)>> {
    gate_record_stop_actions(conn)?;
    Ok(sweep_expired_leases_reclaim(conn, now)?
        .into_iter()
        .map(|(action_id, holder, _requeued)| (action_id, holder))
        .collect())
}

/// Reclaim expired leases via [`sweep_expired_leases`] AND emit one
/// coordination-audit `signed_events` row per reclaimed lease
/// ([`crate::coordination_audit::LEASE_SWEEP_RECLAIM`]), attributed to the
/// reclaimed `holder` (the entity losing coordination authority) with the same
/// `[action_id, holder]` identity the voluntary lease ops use. Returns the
/// reclaimed count. Since #7098 the audit append is FAIL-CLOSED: the rows are
/// written inside the reclaim transaction, so an append failure rolls the
/// DELETE and the requeue back and the error is propagated (the lease stays
/// reclaimable on the next sweep).
///
/// #2419 — an action that the reclaim also requeued `claimed -> pending`
/// additionally emits [`crate::coordination_audit::ACTION_LEASE_EXPIRE_REQUEUE`].
/// It is a SEPARATE slug from the lease row (and from the caller-driven
/// [`crate::coordination_audit::ACTION_TRANSITION`]) for the same reason
/// `LEASE_SWEEP_RECLAIM` is separate from `LEASE_RELEASE`: a FORCED state
/// reversion an operator never requested must be distinguishable in the audit
/// trail from one a caller asked for.
///
/// # Errors
/// Propagates the `rusqlite` delete/update/query error.
pub fn sweep_expired_leases_audited(conn: &Connection, now: i64) -> rusqlite::Result<usize> {
    let (reclaimed, _requeued) = sweep_expired_leases_audited_requeued(conn, now)?;
    Ok(reclaimed)
}

/// `#10830` (`DIST-P1-4`) — audited lease-expiry reclaim returning both the
/// reclaimed count AND the `#2419`-requeued `(action_id, namespace)` list so
/// callers can broadcast signed `ActionTransitionOp` (`Claimed -> Pending`)
/// updates across federation peers.
///
/// # Errors
/// Propagates the `rusqlite` delete/update/query error.
pub fn sweep_expired_leases_audited_requeued(
    conn: &Connection,
    now: i64,
) -> rusqlite::Result<(usize, Vec<crate::store::sal_workflows::RequeuedLeaseAction>)> {
    // Wave-2 B9 — pg `lease_sweep_expired` already gates; the sqlite
    // audited wrapper used to skip `gate_record_stop_actions` and go
    // straight to reclaim (coordination read surfaces piggybacked an
    // ungated lease-reclaim DELETE). ERRORS-09.
    gate_record_stop_actions(conn)?;
    let reclaimed = sweep_expired_leases_reclaim(conn, now)?;
    let requeued: Vec<crate::store::sal_workflows::RequeuedLeaseAction> = reclaimed
        .iter()
        .filter_map(|(action_id, _, ns)| {
            ns.as_ref().map(
                |namespace| crate::store::sal_workflows::RequeuedLeaseAction {
                    action_id: action_id.clone(),
                    namespace: namespace.clone(),
                },
            )
        })
        .collect();
    if !requeued.is_empty() {
        tracing::info!(
            target: LEASE_SWEEP_TRACE_TARGET,
            requeued = requeued.len(),
            reclaimed = reclaimed.len(),
            "lease sweep requeued stranded claimed actions to pending"
        );
    }
    Ok((reclaimed.len(), requeued))
}

#[cfg(test)]
mod actions_tests;
