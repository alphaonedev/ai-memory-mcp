// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// #1709 Pillar 1 — `leases` by-action-id SELECT (canonical column order for
/// [`row_to_lease`]). One definition shared by every lease read (the SAL
/// adapter + the MCP `memory_lease_*` handlers).
pub const LEASE_SELECT_BY_ID_SQL: &str = "SELECT action_id, holder, acquired_at, expires_at, heartbeat_at \
     FROM leases WHERE action_id = ?1";

/// Map a `rusqlite` row (the [`LEASE_SELECT_BY_ID_SQL`] column order) to a
/// [`crate::models::Lease`].
///
/// # Errors
/// Propagates the `rusqlite` column-access error.
pub fn row_to_lease(r: &rusqlite::Row<'_>) -> rusqlite::Result<crate::models::Lease> {
    Ok(crate::models::Lease {
        action_id: r.get(0)?,
        holder: r.get(1)?,
        acquired_at: r.get(2)?,
        expires_at: r.get(3)?,
        heartbeat_at: r.get(4)?,
    })
}

/// Outcome of a lease acquisition (free-fn shared by SAL + MCP).
///
/// The SAL adapter maps `Conflict` to `StoreError::Conflict`; the MCP
/// handler maps it to a caller-facing error string. Both share the single
/// sqlite implementation in [`lease_acquire`].
pub enum LeaseAcquire {
    /// A non-expired lease held by a different holder blocks acquisition.
    Conflict,
    /// The lease was acquired (or re-acquired by the same holder); carries
    /// the re-fetched lease row.
    Acquired(crate::models::Lease),
}

/// Acquire a single-holder lease on an action. A non-expired lease held by a
/// different holder blocks acquisition (`Conflict`); otherwise the lease is
/// inserted-or-replaced and re-fetched (`Acquired`).
///
/// # Concurrency (v1.0.0 FBL-06)
/// The whole acquire is ONE atomic `INSERT ... ON CONFLICT ... DO UPDATE`
/// statement, NOT a `SELECT`-then-`INSERT OR REPLACE` check-then-act. The
/// prior two-statement form ran as two independent autocommit statements
/// with no enclosing transaction, so under WAL two connections sharing one
/// DB (two MCP stdio processes, or an MCP client + the HTTP daemon — both
/// documented supported topologies) could interleave the conflict `SELECT`
/// and each observe "no live conflicting lease", then each `INSERT OR
/// REPLACE` and BOTH be granted the same single-holder lease. SQLite
/// executes an upsert as a single statement under the write lock, so
/// exactly one racer wins (the SQLite analogue of the postgres twin's
/// `SELECT ... FOR UPDATE`, and the same TOCTOU-closing discipline as
/// `crate::quotas::check_and_record`'s `BEGIN IMMEDIATE`). The
/// single-conditional-statement form is used here in preference to a
/// `BEGIN IMMEDIATE` transaction because both production callers pass a
/// bare `&Connection` (no outer tx), so a nested `BEGIN` is unavailable —
/// the atomic upsert is the minimal, allocation-free fix. Data-integrity
/// note (North Star): a double-grant of a single-holder lease is a
/// correctness/safety violation (two writers believe they hold exclusive
/// coordination authority); making the grant atomic fails closed — the
/// worst case is a spurious `Conflict` a caller retries, never two winners.
///
/// # Errors
/// Propagates the `rusqlite` query/insert error.
pub fn lease_acquire(
    conn: &Connection,
    action_id: &str,
    holder: &str,
    now: i64,
    expires_at: i64,
) -> rusqlite::Result<LeaseAcquire> {
    crate::storage::record_stop::gate_storage_conn_rusqlite(conn)?;
    // The `DO UPDATE` arm's `WHERE` re-derives the acquire predicate against
    // the EXISTING row (`leases.*` = pre-update values): acquisition is
    // permitted only when the current lease is EXPIRED (`expires_at <= now`)
    // OR held by the SAME holder (re-acquire / renew). A live lease held by a
    // DIFFERENT holder fails the guard, the update is a no-op, and
    // `changes()` is 0 — the same disposition the old `exp > now && h != holder`
    // branch produced, now evaluated atomically inside the single statement.
    // #7098 - one write transaction: the upsert and its audit row commit or
    // roll back together (`in_write_txn` joins a caller's transaction).
    in_lease_txn(conn, || {
        let changed = conn.execute(
            "INSERT INTO leases \
                (action_id, holder, acquired_at, expires_at, heartbeat_at) \
             VALUES (?1, ?2, ?3, ?4, ?3) \
             ON CONFLICT(action_id) DO UPDATE SET \
                holder = excluded.holder, \
                acquired_at = excluded.acquired_at, \
                expires_at = excluded.expires_at, \
                heartbeat_at = excluded.heartbeat_at \
             WHERE leases.expires_at <= ?3 OR leases.holder = ?2",
            params![action_id, holder, now, expires_at],
        )?;
        if changed == 0 {
            // A non-expired lease is held by a different holder: the `DO UPDATE`
            // guard rejected the acquire (no row inserted, no row updated).
            return Ok(LeaseAcquire::Conflict);
        }
        let lease = conn.query_row(LEASE_SELECT_BY_ID_SQL, params![action_id], row_to_lease)?;
        lease_audit_in_tx(
            conn,
            crate::coordination_audit::LEASE_ACQUIRE,
            action_id,
            holder,
        )?;
        Ok(LeaseAcquire::Acquired(lease))
    })
}

/// #7098 - run one lease mutation and its audit row in a single write
/// transaction. Opens `BEGIN IMMEDIATE` when the connection is in autocommit;
/// joins the caller's transaction otherwise (sqlite has no nested
/// transactions). An `Err` from `unit` drops the guard, which rolls back.
pub(super) fn in_lease_txn<T>(
    conn: &Connection,
    unit: impl FnOnce() -> rusqlite::Result<T>,
) -> rusqlite::Result<T> {
    if !conn.is_autocommit() {
        return unit();
    }
    let tx = crate::storage::connection::WriteTxn::begin(conn)?;
    let out = unit()?;
    tx.commit()?;
    Ok(out)
}

/// #7098 - append the lease-lifecycle audit row inside the open lease
/// transaction, failing closed: an append error rolls the lease mutation back.
pub(super) fn lease_audit_in_tx(
    conn: &Connection,
    event_type: &str,
    action_id: &str,
    holder: &str,
) -> rusqlite::Result<()> {
    crate::storage::coordination_audit::emit_in_tx(conn, event_type, holder, &[action_id, holder])
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))
}

/// Heartbeat-renew an owned lease (`expires_at` + `heartbeat_at` bump). Returns
/// `None` when no lease matches `(action_id, holder)` (missing or owned by a
/// different holder); otherwise the re-fetched lease.
///
/// # Errors
/// Propagates the `rusqlite` update/query error.
pub fn lease_renew(
    conn: &Connection,
    action_id: &str,
    holder: &str,
    now: i64,
    expires_at: i64,
) -> rusqlite::Result<Option<crate::models::Lease>> {
    crate::storage::record_stop::gate_storage_conn_rusqlite(conn)?;
    in_lease_txn(conn, || {
        // #10830 (`DIST-P1-4`) — guard `AND expires_at > ?2` so an already-expired
        // lease awaiting sweep cannot be zombie-renewed by its dead/stale holder.
        let n = conn.execute(
            "UPDATE leases SET expires_at = ?1, heartbeat_at = ?2 \
              WHERE action_id = ?3 AND holder = ?4 AND expires_at > ?2",
            params![expires_at, now, action_id, holder],
        )?;
        if n == 0 {
            return Ok(None);
        }
        let lease = conn.query_row(LEASE_SELECT_BY_ID_SQL, params![action_id], row_to_lease)?;
        lease_audit_in_tx(
            conn,
            crate::coordination_audit::LEASE_RENEW,
            action_id,
            holder,
        )?;
        Ok(Some(lease))
    })
}

/// Release an owned lease. Returns `true` when a row was deleted, `false` when
/// no lease matched `(action_id, holder)`.
///
/// # Errors
/// Propagates the `rusqlite` delete error.
pub fn lease_release(conn: &Connection, action_id: &str, holder: &str) -> rusqlite::Result<bool> {
    crate::storage::record_stop::gate_storage_conn_rusqlite(conn)?;
    in_lease_txn(conn, || {
        let n = conn.execute(
            "DELETE FROM leases WHERE action_id = ?1 AND holder = ?2",
            params![action_id, holder],
        )?;
        if n == 0 {
            return Ok(false);
        }
        lease_audit_in_tx(
            conn,
            crate::coordination_audit::LEASE_RELEASE,
            action_id,
            holder,
        )?;
        Ok(true)
    })
}

/// Read the lease on an action. `None` when no lease row exists.
///
/// # Errors
/// Propagates the `rusqlite` query error.
pub fn lease_get(
    conn: &Connection,
    action_id: &str,
) -> rusqlite::Result<Option<crate::models::Lease>> {
    conn.query_row(LEASE_SELECT_BY_ID_SQL, params![action_id], row_to_lease)
        .optional()
}

/// #3009 / #3226 / #3360 — shape-validate an OPTIONAL caller-supplied
/// `claimed_by` and bind it to the live lease holder.
///
/// This is the ONE shared control every transition funnel consults (the MCP
/// `memory_action_transition` handler and both HTTP local-write lanes,
/// sqlite and postgres). It takes `Option<&str>` deliberately: #3360 found
/// that every funnel called it inside an `if let Some(cb)`, which made the
/// lease bind **opt-in** — a caller that simply OMITTED `claimed_by` skipped
/// the holder check entirely, drove another agent's leased action to any
/// legal state, and (because `transition`'s `SET claimed_by = ?` writes the
/// literal `NULL`) erased the recorded owner on the way through. Taking the
/// `Option` here makes the decision structural: a funnel cannot forget to
/// ask, because there is no longer a shape in which it does not.
///
/// Dispositions:
/// - `claimed_by = Some(cb)`: `cb` is shape-validated (audit log-injection
///   guard), must equal the authenticated `principal` (#8759, via
///   [`crate::coordination_guard::bind_claimed_identity`]; the single-operator
///   posture names any worker) and must equal the holder of a live
///   (non-expired) lease, so two agents cannot each believe they own the
///   action.
/// - `claimed_by = None` with a LIVE lease: REFUSED. Leases are the
///   ownership primitive, so a transition on a leased action must name its
///   holder.
/// - `claimed_by = None` with no lease (or an expired one): allowed — the
///   unbound / lease-free flow, unchanged. The background lease sweep
///   reclaims an expired lease and requeues its action through its own
///   internal path, so a dead holder never wedges the action here.
///
/// # Errors
/// Returns a caller-facing string on a shape mismatch, an acting-identity
/// mismatch, a holder mismatch, or an unbound transition attempted against a
/// live lease.
pub fn authorize_claimed_by(
    claimed_by: Option<&str>,
    principal: crate::coordination_guard::ActingPrincipal<'_>,
    lease: Option<&crate::models::Lease>,
    now: i64,
    action_id: &str,
) -> Result<(), String> {
    let live_holder = lease
        .filter(|l| l.expires_at > now)
        .map(|l| l.holder.as_str());
    let Some(claimed_by) = claimed_by else {
        return match live_holder {
            Some(holder) => Err(format!(
                "action {action_id} is held by lease holder '{holder}': a transition on a leased \
                 action must supply claimed_by matching the holder"
            )),
            None => Ok(()),
        };
    };
    crate::validate::validate_agent_id(claimed_by).map_err(|e| e.to_string())?;
    // #8759 — the acting identity is the authenticated principal, never the
    // request field: a `claimed_by` naming anyone else is refused BEFORE the
    // lease bind, so naming the live holder no longer lets a non-holder drive
    // the holder's action (and be audited as the holder).
    crate::coordination_guard::bind_claimed_identity(
        crate::models::mcp_names::CLAIMED_BY,
        claimed_by,
        principal,
        crate::coordination_guard::TRANSITION_ACTION_OP,
    )?;
    if let Some(holder) = live_holder
        && holder != claimed_by
    {
        return Err(format!(
            "claimed_by '{claimed_by}' is not the live lease holder '{holder}' on action {action_id}"
        ));
    }
    Ok(())
}
