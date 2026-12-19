// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Immediate / exclusive SQLite write transaction guards (`WriteTxn`,
//! `NoWaitWriteTxn`, `in_write_txn`, `ensure_autocommit`).

use anyhow::Result;
use rusqlite::Connection;

/// Manual-transaction SQL fragments (#1558 batch 5) — shared by every
/// site that drives an explicit immediate write transaction on a
/// rusqlite connection (`execute_batch(SQL_BEGIN_IMMEDIATE)` …
/// `execute_batch(SQL_COMMIT)` / `execute_batch(SQL_ROLLBACK)`).
/// `BEGIN IMMEDIATE` takes the write lock up front so lock contention
/// surfaces at BEGIN (retryable) instead of mid-transaction.
pub const SQL_BEGIN_IMMEDIATE: &str = "BEGIN IMMEDIATE";
pub const SQL_COMMIT: &str = "COMMIT";
pub const SQL_ROLLBACK: &str = "ROLLBACK";

/// v1.0.0 #3163 — the migration ladder's exclusive-lock BEGIN, hoisted out
/// of `migrations.rs` as an inline literal so every transaction verb in the
/// substrate is spelled once, here (pm-v3.1 no-hardcoded-literals).
/// `BEGIN EXCLUSIVE` additionally blocks READERS for the whole ladder, which
/// is what keeps a concurrent process from observing a half-migrated schema.
pub const SQL_BEGIN_EXCLUSIVE: &str = "BEGIN EXCLUSIVE";

/// v1.0.0 #3163 — the RAII drop-guard for the explicit-`BEGIN IMMEDIATE`
/// write-transaction pattern.
///
/// # Why this type exists
///
/// The substrate drives write transactions manually — `execute_batch(`
/// [`SQL_BEGIN_IMMEDIATE`]`)` … `execute_batch(`[`SQL_COMMIT`]`)`, with a
/// hand-written `execute_batch(`[`SQL_ROLLBACK`]`)` on each `Err` arm.
/// That shape is correct on the happy path and on the arms someone
/// remembered to write, but it is NOT unwind-safe: `Cargo.toml` keeps
/// `panic = "unwind"`, and a panic between the BEGIN and the COMMIT skips
/// every hand-written ROLLBACK.
///
/// That matters because the daemon's writer is a SINGLE
/// `rusqlite::Connection` shared behind a `tokio::sync::Mutex`, and a
/// `tokio` mutex does **not** poison. An unwind therefore releases the
/// mutex with the connection still inside an open write transaction, and
/// the next writer inherits it: its own `BEGIN IMMEDIATE` fails with
/// "cannot start a transaction within a transaction", or its statements
/// silently join the orphaned transaction and become visible on someone
/// else's COMMIT. Both outcomes are mixed state, which the project's prime
/// directive forbids outright.
///
/// `WriteTxn` closes that hole structurally rather than by discipline: the
/// transaction is ended by [`Drop`], which runs on an unwind exactly as it
/// runs on an early `?` return. The worst case after a panic is a
/// ROLLED-BACK transaction on a usable connection — degrade, never corrupt.
///
/// # Contract
///
/// - [`WriteTxn::begin`] issues `BEGIN IMMEDIATE` (write lock taken up
///   front, so contention surfaces at BEGIN and is retryable).
/// - [`WriteTxn::commit`] is the ONLY way to keep the work. A failed
///   COMMIT still leaves the guard armed, so the drop rolls back.
/// - Every other exit — an early `?`, an explicit [`WriteTxn::rollback`],
///   or a panic unwind — rolls back.
/// - The guard borrows the connection SHAREDLY (`&'c Connection`), so the
///   surrounding code keeps using `conn` verbatim; adopting the guard is a
///   line-for-line swap at the BEGIN/COMMIT/ROLLBACK statements, not a
///   restructure of the transaction body.
///
/// # Panics in `Drop`
///
/// Never. A failing ROLLBACK is logged at ERROR and swallowed
/// (rust-1.98 OWNERSHIP-25: a panic in a destructor during an unwind
/// aborts the process). The connection is left for the next
/// [`ensure_autocommit`] sweep, which fails the request closed rather than
/// writing into a foreign transaction.
#[must_use = "dropping the guard rolls the transaction back immediately"]
pub struct WriteTxn<'c> {
    conn: &'c Connection,
    /// `true` once the transaction has been terminated (committed or
    /// rolled back), which makes [`Drop`] a no-op.
    finished: bool,
    /// #4116 — this transaction's frame (see `storage::escalation_deferral`).
    frame_id: u64,
}

/// #10141 / PR #10207 item 5 — named refusal text when `WriteTxn::begin`
/// hits `SQLITE_BUSY` or `SQLITE_LOCKED` on a succession path.
pub const SUCCESSION_ERR_STORE_BUSY: &str =
    "store write lock is busy — retry succession once the concurrent writer finishes";

/// #10141 / PR #10207 item 5 — typed refusal wrapping `SQLITE_BUSY` /
/// `SQLITE_LOCKED` from `WriteTxn::begin`.
#[derive(Debug)]
pub struct StoreBusyRefusal {
    /// Underlying SQLite busy/locked error.
    pub source: rusqlite::Error,
}

impl std::fmt::Display for StoreBusyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{SUCCESSION_ERR_STORE_BUSY}: {}", self.source)
    }
}

impl std::error::Error for StoreBusyRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Whether `err` is `SQLITE_BUSY` or `SQLITE_LOCKED`.
#[must_use]
pub fn is_sqlite_busy_or_locked(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(f, _)
            if matches!(
                f.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            )
    )
}

/// Own the BEGIN until frame registration can transfer it to `WriteTxn`.
/// Like the existing transaction drop guard, this covers panic unwinds
/// without catching them (OWNERSHIP-24/25).
struct OpeningTxnRollback<'c>(Option<&'c Connection>);

impl Drop for OpeningTxnRollback<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.0
            && !conn.is_autocommit()
            && let Err(error) = conn.execute_batch(SQL_ROLLBACK)
        {
            // Registration can panic inside a subscriber. Do not invoke
            // that subscriber again while unwinding (OWNERSHIP-25).
            let _ = std::io::Write::write_fmt(
                &mut std::io::stderr(),
                format_args!(
                    "ERROR #6541: ROLLBACK after WriteTxn frame registration failed: {error}\n"
                ),
            );
        }
    }
}

impl<'c> WriteTxn<'c> {
    /// Open an immediate write transaction on `conn`.
    ///
    /// # Errors
    ///
    /// Propagates the `rusqlite` error from `BEGIN IMMEDIATE` — most
    /// commonly `SQLITE_BUSY` when another connection holds the write
    /// lock (retryable), or a nested-transaction error when the caller is
    /// already inside one. No guard is constructed on failure, so nothing
    /// is left to roll back.
    pub fn begin(conn: &'c Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(SQL_BEGIN_IMMEDIATE)?;
        Ok(Self::opened(conn))
    }

    /// Open an EXCLUSIVE write transaction on `conn` — the schema-migration
    /// ladder's boundary, which must also exclude readers.
    ///
    /// # Errors
    ///
    /// Propagates the `rusqlite` error from `BEGIN EXCLUSIVE`. As with
    /// [`WriteTxn::begin`], no guard is constructed on failure.
    pub fn begin_exclusive(conn: &'c Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(SQL_BEGIN_EXCLUSIVE)?;
        Ok(Self::opened(conn))
    }

    /// Borrow the underlying SQLite connection bound to this open write
    /// transaction (#10141).
    #[must_use]
    pub const fn conn(&self) -> &'c Connection {
        self.conn
    }

    /// Commit the transaction, consuming the guard.
    ///
    /// # Errors
    ///
    /// Propagates the `rusqlite` error from `COMMIT`. The guard stays
    /// ARMED on failure, so the drop that follows this call rolls the
    /// transaction back — a half-committed connection is never handed on.
    pub fn commit(mut self) -> rusqlite::Result<()> {
        self.commit_in_place()
    }

    /// #10141 / PR #10207 item 4 — commit in place for [`TxnArmed`] so
    /// `TxnArmed` holds `WriteTxn` directly without `Option` or `.expect()`.
    pub(crate) fn commit_in_place(&mut self) -> rusqlite::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.conn.execute_batch(SQL_COMMIT)?;
        // Only a SUCCESSFUL commit disarms the guard. On the error path we
        // fall through with `finished == false` so `rollback_in_place` / `Drop`
        // rolls back.
        self.finished = true;
        let _settled =
            crate::storage::escalation_deferral::settle_frame(self.conn, self.frame_id, true);
        Ok(())
    }

    /// #10141 / PR #10207 item 4 — roll back in place for [`TxnArmed`].
    pub(crate) fn rollback_in_place(&mut self) {
        let _settled = self.finish();
    }

    /// #7241 - commit, then record the off-table audit anchors that the
    /// signed-event appends of this transaction produced. A failed COMMIT
    /// returns its error with the guard still armed (the drop rolls back) and
    /// drops the anchors unrecorded, so a rolled-back append never anchors.
    ///
    /// # Errors
    ///
    /// Propagates the `rusqlite` error from `COMMIT`, as [`WriteTxn::commit`].
    pub fn commit_and_emit(
        self,
        anchor: crate::governance::audit::PendingAuditAnchor,
    ) -> rusqlite::Result<()> {
        self.commit()?;
        anchor.emit_after_commit();
        Ok(())
    }

    /// Register a freshly-opened transaction's #4116 escalation frame.
    fn opened(conn: &'c Connection) -> Self {
        let mut opening = OpeningTxnRollback(Some(conn));
        let frame_id = crate::storage::escalation_deferral::open_frame(conn);
        opening.0 = None;
        Self {
            conn,
            finished: false,
            frame_id,
        }
    }

    /// Roll the transaction back explicitly, consuming the guard.
    ///
    /// Equivalent to dropping the guard; provided so call sites that used
    /// to write `let _ = conn.execute_batch(SQL_ROLLBACK);` keep saying
    /// what they mean instead of relying on an invisible drop.
    pub fn rollback(mut self) {
        let _settled = self.finish();
    }

    /// #4116 (vote D, item 2) — roll back a FUNNEL-OWNED transaction whose
    /// body failed with `err`, settle its deferred escalations FIRST, and
    /// return `err` rewritten to their REAL outcome: the queued text naming
    /// `pending_id=<id>` (the row exists) or `escalation NOT queued: <err>`.
    /// A funnel that owns its `WriteTxn` ends it with this, so its caller is
    /// never handed a pending id that was not written.
    #[must_use]
    pub fn rollback_resolving(mut self, mut err: anyhow::Error) -> anyhow::Error {
        let outcomes = self.finish();
        crate::storage::escalation_deferral::resolve_refusal(&mut err, &outcomes);
        err
    }

    /// Terminate the transaction with a ROLLBACK unless it is already
    /// terminated. Infallible by construction — see the type-level
    /// "Panics in `Drop`" note.
    fn finish(&mut self) -> Vec<crate::storage::escalation_deferral::SettledEscalation> {
        if self.finished {
            return Vec::new();
        }
        self.finished = true;
        // A connection already back in autocommit has nothing open: the
        // COMMIT landed, or SQLite auto-rolled the transaction back after
        // a fatal statement error. Issuing ROLLBACK there would only log a
        // spurious "cannot rollback - no transaction is active".
        if self.conn.is_autocommit() {
            return crate::storage::escalation_deferral::settle_frame(
                self.conn,
                self.frame_id,
                false,
            );
        }
        let rolled_back = self.conn.execute_batch(SQL_ROLLBACK);
        // #4116 — queue deferred escalations (refused unless the lock is released).
        let outcomes =
            crate::storage::escalation_deferral::settle_frame(self.conn, self.frame_id, false);
        if let Err(e) = rolled_back {
            tracing::error!(
                target: TXN_GUARD_TRACE_TARGET,
                error = %e,
                "#3163 WriteTxn: ROLLBACK failed while unwinding a write \
                 transaction; the shared writer connection is still inside a \
                 transaction and the next ensure_autocommit sweep will fail \
                 the request closed rather than write into it"
            );
        }
        outcomes
    }
}

impl Drop for WriteTxn<'_> {
    fn drop(&mut self) {
        let _settled = self.finish();
    }
}

/// #8662 / #8707 - `busy_timeout` (ms) for [`NoWaitWriteTxn::try_begin`]:
/// never wait for the write lock.
const NOWAIT_BUSY_TIMEOUT_MS: i64 = 0;
/// SQLite pragma [`NoWaitWriteTxn::try_begin`] saves, zeroes and restores.
pub(super) const PRAGMA_BUSY_TIMEOUT: &str = "busy_timeout";

/// #8707 - restores a connection's `busy_timeout` when dropped, including on
/// a panic unwind between the zeroing and the restore.
struct RestoreBusyTimeout<'c> {
    conn: &'c Connection,
    prior: i64,
}

impl Drop for RestoreBusyTimeout<'_> {
    fn drop(&mut self) {
        if let Err(error) = self
            .conn
            .pragma_update(None, PRAGMA_BUSY_TIMEOUT, self.prior)
        {
            // Degrades only contention handling on this connection (it now
            // fails fast instead of retrying); never panics (OWNERSHIP-25).
            tracing::error!(%error, prior = self.prior, "#8707: busy_timeout not restored after a no-wait BEGIN");
        }
    }
}

/// #8662 / #8707 - the RAII guard for a NO-WAIT `BEGIN IMMEDIATE`: the
/// write-lock liveness probe of `storage::escalation_deferral`.
///
/// [`NoWaitWriteTxn::try_begin`] issues `BEGIN IMMEDIATE` with `busy_timeout`
/// set to 0 and restores the prior `busy_timeout` before it returns, on every
/// path. `Ok(None)` means another connection holds the write lock.
///
/// The guard keeps the [`WriteTxn`] contract except for the frame: it does
/// NOT register a #4116 escalation frame, because its only work is the one
/// pending-row INSERT the probe exists for, and nothing may be deferred into
/// it. [`NoWaitWriteTxn::commit`] is the only way to keep that work; every
/// other exit (an early `?`, a failed COMMIT, a panic unwind) rolls back in
/// [`Drop`], which never panics.
#[must_use = "dropping the guard rolls the transaction back immediately"]
pub struct NoWaitWriteTxn<'c> {
    conn: &'c Connection,
    finished: bool,
}

impl<'c> NoWaitWriteTxn<'c> {
    /// Try to open an immediate write transaction on `conn` without waiting.
    ///
    /// # Errors
    ///
    /// Propagates a `busy_timeout` read or write failure, and any `BEGIN`
    /// failure other than `SQLITE_BUSY` / `SQLITE_LOCKED` (for example a
    /// nested BEGIN). No guard is constructed on failure, and the prior
    /// `busy_timeout` is restored on every path once it was changed.
    pub fn try_begin(conn: &'c Connection) -> rusqlite::Result<Option<Self>> {
        let prior: i64 = conn.pragma_query_value(None, PRAGMA_BUSY_TIMEOUT, |r| r.get(0))?;
        conn.pragma_update(None, PRAGMA_BUSY_TIMEOUT, NOWAIT_BUSY_TIMEOUT_MS)?;
        let restore = RestoreBusyTimeout { conn, prior };
        let begun = conn.execute_batch(SQL_BEGIN_IMMEDIATE);
        // Restore before the guard exists, so the caller's work inside the
        // transaction already runs with the connection's own busy_timeout.
        drop(restore);
        match begun {
            Ok(()) => Ok(Some(Self {
                conn,
                finished: false,
            })),
            Err(rusqlite::Error::SqliteFailure(failure, _))
                if matches!(
                    failure.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Commit the transaction, consuming the guard.
    ///
    /// # Errors
    ///
    /// Propagates the `rusqlite` error from `COMMIT`. The guard stays ARMED
    /// on failure, so its drop rolls the transaction back.
    pub fn commit(mut self) -> rusqlite::Result<()> {
        self.conn.execute_batch(SQL_COMMIT)?;
        self.finished = true;
        Ok(())
    }
}

impl Drop for NoWaitWriteTxn<'_> {
    fn drop(&mut self) {
        if self.finished || self.conn.is_autocommit() {
            return;
        }
        if let Err(error) = self.conn.execute_batch(SQL_ROLLBACK) {
            // Never panic in a destructor (OWNERSHIP-25); the connection is
            // left for the next `ensure_autocommit` sweep, which fails closed.
            tracing::error!(%error, "#8707: ROLLBACK of a no-wait write transaction failed");
        }
    }
}

/// v1.0.0 #3152 — run `unit` as ONE write transaction on `conn`.
///
/// Opens a [`WriteTxn`] when `conn` is in autocommit, commits it when
/// `unit` returns `Ok`, and rolls it back on `Err` (or an unwind). When the
/// caller already holds a transaction, `unit` JOINS it instead of nesting —
/// a nested `BEGIN` fails with "cannot start a transaction within a
/// transaction" — and the caller's own commit/rollback decides the outcome,
/// so an `Err` is propagated untouched for that rollback to act on.
///
/// This is how a logical write that spans several statements (a content
/// patch plus a lifecycle transition, #3152) lands all-or-nothing: no
/// intermediate COMMIT exists, so a crash or a refusal between the
/// statements leaves the row exactly as it was.
///
/// # Errors
///
/// Propagates `BEGIN IMMEDIATE` / `COMMIT` failures and `unit`'s own error.
pub fn in_write_txn<T>(conn: &Connection, unit: impl FnOnce() -> Result<T>) -> Result<T> {
    let owned = if conn.is_autocommit() {
        Some(WriteTxn::begin(conn)?)
    } else {
        None
    };
    // An `Err` rolls the owned transaction back; #4116: an OWNED transaction
    // settles its deferred escalations first and reports the real outcome.
    let out = match unit() {
        Ok(out) => out,
        Err(e) => {
            return Err(match owned {
                Some(txn) => txn.rollback_resolving(e),
                None => e,
            });
        }
    };
    if let Some(txn) = owned {
        txn.commit()?;
    }
    Ok(out)
}

/// Tracing target for the #3163 transaction-integrity guards.
const TXN_GUARD_TRACE_TARGET: &str = "ai_memory::storage::txn_guard";

/// v1.0.0 #3163 — the mutex-boundary integrity sweep for a SHARED writer
/// connection.
///
/// [`WriteTxn`] makes it structurally impossible for an unwind to leave one
/// of the substrate's OWN write transactions open. This is the
/// defense-in-depth layer behind it: called on both sides of every closure
/// that borrows the daemon's shared writer connection
/// (`crate::handlers::transport::db_op`), it guarantees the connection is in
/// autocommit before another caller is allowed to touch it — no matter which
/// code opened the transaction or how it was abandoned.
///
/// Returns `Ok(true)` when an orphaned transaction was found and rolled
/// back (the caller should log that as a defect), `Ok(false)` when the
/// connection was already clean.
///
/// # Errors
///
/// Returns the `rusqlite` error when the connection is inside a transaction
/// that could NOT be rolled back. That is the fail-closed case: the caller
/// must refuse the operation rather than run new statements inside an
/// unknown transaction. The check is retried on the next acquisition, so a
/// transient failure self-heals without any poison flag or reopen.
pub fn ensure_autocommit(conn: &Connection) -> rusqlite::Result<bool> {
    if conn.is_autocommit() {
        return Ok(false);
    }
    conn.execute_batch(SQL_ROLLBACK)?;
    Ok(true)
}
