// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Connection setup for the SQLite substrate. v0.7.0 L0.5-3 extracted
//! `open` + the SQLCipher passphrase helper out of `src/db.rs` into
//! this sub-module. Pure refactor — semantics unchanged.

use anyhow::{Context, Result};
use rusqlite::Connection;
use std::path::Path;

use super::migrations::{SCHEMA, migrate};
use super::schema_guard::{BACKEND_SQLITE, SchemaBehindReadOnly, SchemaStamp};

/// Shared `anyhow` context for the valid-time UDF registration, referenced by
/// name at every open funnel (`open`, `open_read_only`, `open_unmigrated`)
/// rather than repeated as a literal — pm-v3.1 no-hardcoded-literals.
const MSG_REGISTER_VALID_TIME_FNS: &str = "register valid-time SQL functions";

/// Shared `anyhow` context when opening the SQLite connection fails,
/// referenced by name at every writer open funnel (`open_unmigrated`,
/// `open_armed`, `open`) — pm-v3.1 no-hardcoded-literals (#10083 M1).
const MSG_FAILED_OPEN_DB: &str = "failed to open database";

/// v1.0.0 #2445 — probe for the presence of the `schema_version` relation.
///
/// A missing relation is a genuinely FRESH database; a relation that is
/// present but unreadable is damage. Separating the two is what lets
/// [`probe_schema_stamp`] be tri-state instead of coercing every failure to
/// zero — see the [`super::schema_guard`] module docs for why that
/// distinction is load-bearing.
const SQL_SCHEMA_VERSION_TABLE_PRESENT: &str =
    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_version'";

/// v1.0.0 #2564 — STRUCTURAL corroboration that a database claiming version 0
/// is not actually fresh.
///
/// Reads as `1` only when `memories` holds at least one row AND carries the
/// `confidence` column, which the **v2** ladder arm adds
/// (`ALTER TABLE memories ADD COLUMN confidence …`). Both halves are load
/// bearing and neither can be dropped:
///
/// * the ROW test rules out a fresh install — `db::open` runs the bootstrap
///   DDL *before* `migrate` writes the first stamp, so between those two steps
///   a brand-new database legitimately has every table and a stamp of 0. What
///   it does not have is data;
/// * the COLUMN test rules out a legacy pre-v2 database mid-upgrade — that one
///   legitimately has rows AND a stamp of 0, and must keep migrating. It
///   cannot have `confidence`, because acquiring it IS the v2 step.
///
/// `pragma_table_info` is used rather than a `SELECT confidence …` probe so
/// the check never depends on statement-preparation error text, and the whole
/// query is one round trip against a table SQLite already has open.
///
/// Run ONLY after [`sqlite_table_present`] has proven `memories` exists.
/// SQLite resolves relation references at PREPARE time, so this statement
/// errors on a database with no `memories` — which is the ordinary fresh
/// case, not damage. The table-presence probe is what makes that case
/// structurally `Fresh`; a failure of THIS statement after the table has
/// been shown to exist is damage and must propagate (never `unwrap_or`
/// into [`SchemaStamp::Fresh`]).
const SQL_SCHEMA_STAMP_ZERO_IS_IMPOSSIBLE: &str = "SELECT EXISTS(SELECT 1 FROM memories LIMIT 1) \
     AND EXISTS(SELECT 1 FROM pragma_table_info('memories') WHERE name = 'confidence')";

/// Catalogue-only presence probe. Parameterised so [`sqlite_table_present`]
/// and the pre-migration snapshot gate name the same tables as data rather
/// than baking them into SQL. `sqlite_master` is always readable; a failure
/// here is I/O / lock / corruption, not "the table is absent".
const SQL_SQLITE_TABLE_PRESENT: &str =
    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1";

/// Context label for a failed zeroed-stamp corroboration probe (#2564).
/// Twin of `store::postgres::MSG_PROBE_SCHEMA_STAMP_CORROBORATION`.
const MSG_PROBE_SCHEMA_STAMP_CORROBORATION: &str =
    "probe whether a zero schema stamp is structurally impossible";
/// #2266 — exact, parse-tolerant RFC3339 instant projection for SQLite KG
/// predicates. Returning NULL for malformed text makes comparisons fail
/// closed without modifying the H2-signed source bytes.
pub const SQL_FN_RFC3339_EPOCH_MICROS: &str = "rfc3339_epoch_micros";

fn register_valid_time_functions(conn: &Connection) -> rusqlite::Result<()> {
    use rusqlite::functions::FunctionFlags;

    conn.create_scalar_function(
        SQL_FN_RFC3339_EPOCH_MICROS,
        1,
        FunctionFlags::SQLITE_DETERMINISTIC | FunctionFlags::SQLITE_INNOCUOUS,
        |ctx| {
            let raw = ctx.get::<Option<String>>(0)?;
            // #10403: the ONE ordering key every newer-wins comparison
            // uses, shared with the Rust side.
            Ok(raw.and_then(|value| crate::models::write_clock::clock_key(&value)))
        },
    )
}

/// v0.7.0 fix campaign R1-M2 (#690) — defense-in-depth CHECK
/// constraints applied as `CREATE TRIGGER IF NOT EXISTS` statements
/// after the schema-version migration ladder runs. Sourced from
/// `migrations/sqlite/0023_v07_check_constraints.sql`.
///
/// We deliberately apply this OUTSIDE the version-bumped migration
/// ladder in [`super::migrations::migrate`] because that file is owned
/// by a parallel L0.7-2 stream during the v0.7.0 fix campaign. Running
/// the triggers from here keeps the substrate guard in place without
/// requiring a coordinated `CURRENT_SCHEMA_VERSION` bump. Both the
/// triggers and the surrounding bootstrap are idempotent — re-running
/// `open` (which happens on every fresh `db::open` call) is a no-op
/// after the first apply.
const CHECK_CONSTRAINT_TRIGGERS_SQLITE: &str =
    include_str!("../../migrations/sqlite/0023_v07_check_constraints.sql");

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
        let _settled = super::escalation_deferral::settle_frame(self.conn, self.frame_id, true);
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
        let frame_id = super::escalation_deferral::open_frame(conn);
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
        super::escalation_deferral::resolve_refusal(&mut err, &outcomes);
        err
    }

    /// Terminate the transaction with a ROLLBACK unless it is already
    /// terminated. Infallible by construction — see the type-level
    /// "Panics in `Drop`" note.
    fn finish(&mut self) -> Vec<super::escalation_deferral::SettledEscalation> {
        if self.finished {
            return Vec::new();
        }
        self.finished = true;
        // A connection already back in autocommit has nothing open: the
        // COMMIT landed, or SQLite auto-rolled the transaction back after
        // a fatal statement error. Issuing ROLLBACK there would only log a
        // spurious "cannot rollback - no transaction is active".
        if self.conn.is_autocommit() {
            return super::escalation_deferral::settle_frame(self.conn, self.frame_id, false);
        }
        let rolled_back = self.conn.execute_batch(SQL_ROLLBACK);
        // #4116 — queue deferred escalations (refused unless the lock is released).
        let outcomes = super::escalation_deferral::settle_frame(self.conn, self.frame_id, false);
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
const PRAGMA_BUSY_TIMEOUT: &str = "busy_timeout";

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

/// #1579 B7 — default `PRAGMA mmap_size` in bytes (256 MiB).
///
/// The P1 perf-audit PRAGMA A/B on the 100k-row corpus found
/// `mmap_size=256MB` the only across-the-board winner (15-30% on
/// large-corpus reads: list p50 137 ms → 101 ms, recall-FTS p50
/// 658 ms → 569 ms; `temp_store=MEMORY` was a wash and
/// `cache_size=64MB` a regression). Memory-mapped I/O lets SQLite read
/// pages straight from the OS page cache instead of `read(2)` copies;
/// the value is an address-space reservation cap, NOT an allocation,
/// so idle databases pay nothing.
///
/// Operator override ladder (resolved by
/// `AppConfig::resolve_storage()` at boot and seeded here via
/// [`set_db_mmap_size`]): `AI_MEMORY_DB_MMAP_SIZE` env >
/// `[storage].db_mmap_size_bytes` config > this compiled default.
/// `0` disables memory-mapped I/O entirely (the stock SQLite
/// semantics); negative / unparseable values fall through to the next
/// ladder layer.
pub const DEFAULT_DB_MMAP_SIZE_BYTES: i64 = 256 * 1024 * 1024;

/// Process-wide resolved `PRAGMA mmap_size`, seeded once at boot from
/// `AppConfig::resolve_storage()` (the `crate::quotas::QuotaDefaults`
/// OnceLock precedent — `open` is called deep in paths where no
/// `AppConfig` is in scope). Unseeded processes (unit tests, library
/// embedders that bypass the CLI boot path) fall through to
/// [`DEFAULT_DB_MMAP_SIZE_BYTES`].
static DB_MMAP_SIZE_BYTES: std::sync::OnceLock<i64> = std::sync::OnceLock::new();

/// Seed the process-wide mmap size for every subsequent [`open`].
/// Idempotent — first writer wins; later calls are no-ops (matches
/// `crate::quotas::set_quota_defaults`).
pub fn set_db_mmap_size(bytes: i64) {
    let _ = DB_MMAP_SIZE_BYTES.set(bytes);
}

/// Operator-set SQLCipher passphrase env var (`AI_MEMORY_DB_PASSPHRASE`).
///
/// Direct caller use leaks via `ps -E`. `--db-passphrase-file` does **not**
/// export this (#3213 / the #2905 env-leak class); it seeds
/// [`set_db_passphrase`] instead. Operators who want the env channel may
/// still set this themselves — that documented fallback is unchanged.
pub const ENV_DB_PASSPHRASE: &str = "AI_MEMORY_DB_PASSPHRASE";

/// Process-private SQLCipher passphrase seeded from `--db-passphrase-file`.
/// Never re-published to the environment (#3213).
///
/// Production: [`OnceLock`] first-writer-wins, never-clearable
/// (CONCURRENCY-16). Tests: [`RwLock<Option<String>>`] so a seeding
/// test cannot poison later store-open tests in the same process
/// (B11 / `coverage.yml` `--test-threads=1`). The S1 gate
/// [`refuse_at_rest_requested_without_sqlcipher`] is unchanged.
#[cfg(not(test))]
static DB_PASSPHRASE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

#[cfg(test)]
static DB_PASSPHRASE: std::sync::RwLock<Option<String>> = std::sync::RwLock::new(None);

/// Seed the process-private SQLCipher passphrase. First writer wins
/// (production [`OnceLock::set`], CONCURRENCY-16; tests keep the same
/// fail-closed second-seed error).
///
/// # Errors
///
/// A passphrase was already seeded this process (a second
/// `--db-passphrase-file` — fail-closed rather than silently swapping
/// the key).
pub fn set_db_passphrase(passphrase: String) -> Result<()> {
    #[cfg(not(test))]
    {
        DB_PASSPHRASE.set(passphrase).map_err(|_| {
            anyhow::anyhow!("--db-passphrase-file: DB passphrase already set this process")
        })
    }
    #[cfg(test)]
    {
        let mut slot = DB_PASSPHRASE
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner); // CONCURRENCY-18
        if slot.is_some() {
            anyhow::bail!("--db-passphrase-file: DB passphrase already set this process");
        }
        *slot = Some(passphrase);
        Ok(())
    }
}

/// The process-private SQLCipher passphrase, if `--db-passphrase-file`
/// seeded one. `None` when the file channel was not used (operators
/// may still set [`ENV_DB_PASSPHRASE`] themselves).
///
/// Returns an owned [`String`] (OWNERSHIP-03) so the `cfg(test)`
/// [`RwLock`] path does not need a `'static` borrow. The production
/// reader is [`apply_sqlcipher_key`]. Wave-1 S1 also reads this on the
/// default (non-`sqlcipher`) build so a passphrase request cannot
/// silently fall through to plaintext.
#[must_use]
pub(crate) fn db_passphrase() -> Option<String> {
    #[cfg(not(test))]
    {
        DB_PASSPHRASE.get().cloned()
    }
    #[cfg(test)]
    {
        DB_PASSPHRASE
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner) // CONCURRENCY-18
            .clone()
    }
}

/// B11 — clear the test-only passphrase slot. Production [`OnceLock`]
/// stays never-clearable (CONCURRENCY-16).
#[cfg(test)]
fn reset_db_passphrase_for_tests() {
    *DB_PASSPHRASE
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None; // CONCURRENCY-18
}

/// B11 — RAII reset of the test-only passphrase slot (OWNERSHIP-24).
/// [`Self::enter`] clears any prior seed; [`Drop`] clears again so a
/// seeding test cannot poison later store-open tests in the same
/// process. Production has no equivalent: [`OnceLock`] is
/// never-clearable. Drop is infallible (OWNERSHIP-25).
///
/// # #3539 — reset is not exclusion
///
/// Clearing on enter and on drop bounds the seed to one test body but
/// excludes NO ONE: [`refuse_at_rest_requested_without_sqlcipher`] runs on
/// EVERY sqlite open and reads this same process-global slot, so any
/// concurrently-running lib test that opened a plain sqlite store inside a
/// live seed window took the sqlcipher refusal (`macos-fed,sqlite`,
/// 2026-09-08 — the #3517/#3523 defect class with the passphrase slot as the
/// process-global). [`Self::enter`] therefore now REQUIRES a borrow of
/// [`crate::test_support::PassphraseEnvIsolation`], the crate-wide passphrase
/// window: seeding the slot without holding the shared env mutex is no longer
/// expressible (ERRORS-09), and the readers enter the same window through
/// [`crate::test_support::no_passphrase_guard`].
#[cfg(test)]
#[must_use = "dropping this guard resets the test passphrase slot"]
pub(crate) struct DbPassphraseGuard {
    _private: (),
}

#[cfg(test)]
impl DbPassphraseGuard {
    /// Clear the slot and hold it cleared until drop.
    ///
    /// `_iso` is unused at runtime: it is a compile-time WITNESS that the
    /// caller holds the crate-wide passphrase window, so no seeder can race a
    /// plain-sqlite open (#3539). Take the isolation ONCE per test body and
    /// pass it by reference — [`crate::test_support::env_lock`] is a
    /// `std::sync::Mutex` and is not re-entrant.
    pub(crate) fn enter(_iso: &crate::test_support::PassphraseEnvIsolation) -> Self {
        reset_db_passphrase_for_tests();
        Self { _private: () }
    }
}

#[cfg(test)]
impl Drop for DbPassphraseGuard {
    fn drop(&mut self) {
        reset_db_passphrase_for_tests();
    }
}

/// Operator asked for whole-DB encryption: `--db-passphrase-file` or
/// [`ENV_DB_PASSPHRASE`] is non-empty.
#[must_use]
pub fn passphrase_requested() -> bool {
    if db_passphrase().is_some_and(|s| !s.is_empty()) {
        return true;
    }
    std::env::var(ENV_DB_PASSPHRASE)
        .map(|s| !s.is_empty())
        .unwrap_or(false)
}

/// Wave-1 S1 / Wave-2 B3 — singleton-sqlite fail-closed at-rest boot gate.
///
/// On a **non-sqlcipher** build, a passphrase (`--db-passphrase-file` /
/// [`ENV_DB_PASSPHRASE`]) means the operator asked for whole-DB SQLCipher
/// that this binary cannot honour. Refuse rather than silently persist
/// plaintext (ERRORS-09).
///
/// `AI_MEMORY_ENCRYPT_AT_REST` / `[encryption].at_rest` is **not** a
/// SQLCipher request: it engages app-level ChaCha20-Poly1305 content
/// encryption, which is correct on the default build (Wave-2 B3). The
/// original fail-open (passphrase → silent plaintext) stays closed.
/// No-op on a sqlcipher build (the sqlcipher [`apply_sqlcipher_key`] arm
/// already refuses a missing key).
pub fn refuse_at_rest_requested_without_sqlcipher() -> Result<()> {
    if crate::build_features::has_feature("sqlcipher") {
        return Ok(());
    }
    if passphrase_requested() {
        anyhow::bail!(
            "you asked for whole-db sqlcipher encryption but this binary has no sqlcipher — \
             build --features sqlcipher and provide a passphrase, or unset \
             AI_MEMORY_DB_PASSPHRASE / --db-passphrase-file"
        );
    }
    Ok(())
}

/// The effective `PRAGMA mmap_size` for this process.
fn db_mmap_size() -> i64 {
    *DB_MMAP_SIZE_BYTES
        .get()
        .unwrap_or(&DEFAULT_DB_MMAP_SIZE_BYTES)
}

/// v1.0.0 #1961 (R23/R7) — env knob selecting the `PRAGMA synchronous`
/// durability level applied by every [`open`].
///
/// The compiled default is `NORMAL` (the #1579 B7 performance posture):
/// under WAL, `NORMAL` fsyncs at each checkpoint but NOT at every commit,
/// so a **power loss** (not merely a process crash) can lose the tail of
/// acknowledged commits that were in the WAL but not yet checkpoint-fsync'd.
/// A power-loss-durable deployment sets `AI_MEMORY_DB_SYNCHRONOUS=FULL`
/// (or the harder `EXTRA`), which fsyncs the WAL at every commit so an
/// acknowledged write survives a power cut — at a throughput cost. The
/// `asi-hard` hardened profile ([`crate::security_profile`]) pins `FULL`.
pub const ENV_DB_SYNCHRONOUS: &str = "AI_MEMORY_DB_SYNCHRONOUS";

/// The SQLite pragma name the durability level is applied through (#3550:
/// shared with `restore`'s pre-checkpoint `synchronous = FULL`; #3553: read
/// back by [`live_synchronous`] so the writer, reader and diagnostic sites
/// cannot name different pragmas).
pub(crate) const PRAGMA_SYNCHRONOUS: &str = "synchronous";

/// The compiled-default `PRAGMA synchronous` level. `NORMAL` keeps the
/// #1579 B7 performance posture byte-for-byte for deployments that do not
/// opt into power-loss durability.
pub const DEFAULT_DB_SYNCHRONOUS: &str = "NORMAL";

/// Resolve the effective `PRAGMA synchronous` token for this process.
///
/// Ladder: [`ENV_DB_SYNCHRONOUS`] env (case-insensitive; one of
/// `OFF` / `NORMAL` / `FULL` / `EXTRA`) > compiled
/// [`DEFAULT_DB_SYNCHRONOUS`]. An unset or unrecognised value falls
/// through to the default so a typo never silently weakens durability
/// below the compiled floor.
#[must_use]
pub fn db_synchronous() -> &'static str {
    resolved_synchronous().level.as_str()
}

/// v1.0.0 #3553 — the four `PRAGMA synchronous` levels, numbered as SQLite
/// numbers them (`PRAGMA synchronous` answers `0`/`1`/`2`/`3`). ONE SSOT for
/// the token grammar, the certified floor, and the durability class each
/// level buys, shared by the open funnels, `security_profile::KNOBS`, the
/// `doctor` Storage section and the `doctor --posture` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SynchronousLevel {
    /// `0` — no fsync at all; the OS decides when bytes reach the platter.
    Off,
    /// `1` — under WAL, fsync at each CHECKPOINT, not each commit (the
    /// compiled #1579 B7 default).
    Normal,
    /// `2` — fsync the WAL at every commit; an acknowledged write survives a
    /// power cut on honest hardware.
    Full,
    /// `3` — `FULL` plus an fsync of the directory after every commit in
    /// DELETE mode; under WAL it behaves as `FULL`.
    Extra,
}

/// The single durability class a single-node SQLite store can ever be in
/// (standard §0.2 vocabulary: `local-only` · `quorum W-of-N` ·
/// `replicated+backup`). Quorum and replicated classes are federation
/// properties (#3555), never something `PRAGMA synchronous` can raise.
pub const DURABILITY_CLASS_LOCAL_ONLY: &str = "local-only";

impl SynchronousLevel {
    /// The canonical upper-case token (`OFF` / `NORMAL` / `FULL` / `EXTRA`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "OFF",
            Self::Normal => "NORMAL",
            Self::Full => "FULL",
            Self::Extra => "EXTRA",
        }
    }

    /// Parse an operator token (case-insensitive, trimmed). `None` for
    /// anything outside the four-token grammar so a typo can never resolve
    /// to a level — callers fall through to the compiled default.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token.trim().to_ascii_uppercase().as_str() {
            "OFF" => Some(Self::Off),
            "NORMAL" => Some(Self::Normal),
            "FULL" => Some(Self::Full),
            "EXTRA" => Some(Self::Extra),
            _ => None,
        }
    }

    /// Map the integer `PRAGMA synchronous` answers back to a level. `None`
    /// for anything outside `0..=3` (never observed from SQLite; kept total
    /// rather than panicking on a hostile or future engine — ERRORS-08).
    #[must_use]
    pub const fn from_pragma(value: i64) -> Option<Self> {
        match value {
            0 => Some(Self::Off),
            1 => Some(Self::Normal),
            2 => Some(Self::Full),
            3 => Some(Self::Extra),
            _ => None,
        }
    }

    /// The certified SQLite envelope (standard §0.1 / §5; the `asi-hard`
    /// pin): `FULL` or the stronger `EXTRA`.
    #[must_use]
    pub const fn meets_certified_floor(self) -> bool {
        matches!(self, Self::Full | Self::Extra)
    }

    /// When an acknowledged commit reaches stable storage under WAL.
    #[must_use]
    pub const fn fsync_cadence(self) -> &'static str {
        match self {
            Self::Off => "never (OS write-back only)",
            Self::Normal => "per-checkpoint",
            Self::Full | Self::Extra => "per-commit",
        }
    }

    /// The recovery-point objective on a POWER LOSS (not a process crash —
    /// WAL crash-consistency holds at every level; see PERFORMANCE.md
    /// §"Power-loss durability"), stated as what an acknowledged write may
    /// lose.
    #[must_use]
    pub const fn rpo_on_power_loss(self) -> &'static str {
        match self {
            Self::Off => "every acknowledged commit not yet written back by the OS",
            Self::Normal => "acknowledged commits since the last WAL checkpoint",
            Self::Full | Self::Extra => "none (each acknowledged commit is fsync'd)",
        }
    }
}

impl std::fmt::Display for SynchronousLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where the resolved [`SynchronousLevel`] came from (the ladder rung that
/// won), so an operator-facing report can say WHY a process runs at a level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SynchronousSource {
    /// A recognised `AI_MEMORY_DB_SYNCHRONOUS` token.
    Env,
    /// The env was unset: the compiled [`DEFAULT_DB_SYNCHRONOUS`].
    CompiledDefault,
    /// The env was set to an UNRECOGNISED token and fell through to the
    /// compiled default (a typo never weakens durability below the floor).
    CompiledDefaultAfterUnrecognisedEnv,
}

impl SynchronousSource {
    /// Short operator-facing label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env AI_MEMORY_DB_SYNCHRONOUS",
            Self::CompiledDefault => "compiled default",
            Self::CompiledDefaultAfterUnrecognisedEnv => {
                "compiled default (AI_MEMORY_DB_SYNCHRONOUS set but unrecognised)"
            }
        }
    }
}

/// The resolved `PRAGMA synchronous` posture of THIS process: the level every
/// connection this binary opens ([`open`], [`open_unmigrated`],
/// [`open_read_only`]) applies, and the rung of the ladder that produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedSynchronous {
    /// The level applied at every open.
    pub level: SynchronousLevel,
    /// Which ladder rung won.
    pub source: SynchronousSource,
}

/// Pure value-level helper shared by [`resolved_synchronous`] and
/// [`crate::effective_policy::EffectivePolicy::resolve`].
#[must_use]
pub(crate) fn resolve_synchronous_value(raw: Option<&str>) -> ResolvedSynchronous {
    let compiled =
        SynchronousLevel::parse(DEFAULT_DB_SYNCHRONOUS).unwrap_or(SynchronousLevel::Normal);
    match raw {
        Some(v) => match SynchronousLevel::parse(v) {
            Some(level) => ResolvedSynchronous {
                level,
                source: SynchronousSource::Env,
            },
            None => ResolvedSynchronous {
                level: compiled,
                source: SynchronousSource::CompiledDefaultAfterUnrecognisedEnv,
            },
        },
        None => ResolvedSynchronous {
            level: compiled,
            source: SynchronousSource::CompiledDefault,
        },
    }
}

/// v1.0.0 #3553 — resolve the effective `PRAGMA synchronous` level AND its
/// provenance. Same ladder as [`db_synchronous`] (which is now a thin view
/// of this): a recognised env token > the compiled default.
#[must_use]
pub fn resolved_synchronous() -> ResolvedSynchronous {
    if let Some(resolved) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.db_synchronous)
    {
        return resolved;
    }
    let raw = std::env::var(ENV_DB_SYNCHRONOUS).ok();
    resolve_synchronous_value(raw.as_deref())
}

/// v1.0.0 #3553 — read the LIVE `PRAGMA synchronous` of `conn`.
///
/// `PRAGMA synchronous` is a per-CONNECTION setting that is never persisted
/// in the database file, so this observes the connection it is handed — the
/// posture THIS process applied at open — and can never be a statement about
/// another process's connection. Every open funnel in this module applies
/// [`db_synchronous`], so on a connection from those funnels the answer is
/// the resolved level; a disagreement is a funnel defect worth surfacing,
/// which is why the diagnostics read it rather than trusting the resolver.
///
/// # Errors
/// The PRAGMA query failing, or an answer outside SQLite's `0..=3`.
pub fn live_synchronous(conn: &Connection) -> Result<SynchronousLevel> {
    let raw: i64 = conn
        .pragma_query_value(None, PRAGMA_SYNCHRONOUS, |row| row.get(0))
        .context("read PRAGMA synchronous")?;
    SynchronousLevel::from_pragma(raw)
        .ok_or_else(|| anyhow::anyhow!("PRAGMA synchronous answered {raw}, outside SQLite's 0..=3"))
}

/// v1.0.0 #2445 — read the recorded schema version WITHOUT coercing a failure
/// into "fresh".
///
/// # Errors
///
/// Propagates the probe / read failure. A read error is NOT the same as an
/// absent relation: coercing it to `0` would send a POPULATED database
/// through the entire v1 → tip ladder with the pre-migration safety snapshot
/// suppressed (it is gated on `version > 0`). See [`super::schema_guard`].
pub fn probe_schema_stamp(conn: &Connection) -> Result<SchemaStamp> {
    let present: i64 = conn
        .query_row(SQL_SCHEMA_VERSION_TABLE_PRESENT, [], |r| r.get(0))
        .context("probe for the schema_version relation")?;
    let version: i64 = if present == 0 {
        // The relation is absent. That is the ORDINARY fresh-database case —
        // but #2564 makes it the same question as an empty/zeroed relation,
        // because `DROP TABLE schema_version` and `DELETE FROM schema_version`
        // land the guard in exactly the same place. Fall through to the
        // structural corroboration below rather than short-circuiting.
        0
    } else {
        conn.query_row(super::migrations::SELECT_SCHEMA_VERSION_SQL, [], |r| {
            r.get(0)
        })
        .context("read the recorded schema version")?
    };
    if version >= 1 {
        return Ok(SchemaStamp::Known(version));
    }
    // v1.0.0 #2564 — a stamp of 0 (absent relation, empty relation, or an
    // inserted `0`) or a NEGATIVE stamp. Distinguish a genuinely FRESH
    // database from a POPULATED one whose stamp was destroyed; the latter is
    // the strictly-better-than-#2445 attack (silent full-ladder replay with the
    // pre-migration snapshot suppressed) and must fail closed.
    //
    // A negative stamp is illegal outright — no ladder writes one, so there is
    // no legitimate database to protect and no corroboration to seek.
    if version < 0 {
        return Ok(SchemaStamp::Zeroed(version));
    }
    // Table-presence is the legitimate "no corroboration" case (a truly
    // fresh database, or a partial-schema fixture). Distinguish it
    // STRUCTURALLY: ask `sqlite_master` first (that catalogue is always
    // there), and only then run the row/column test with `?`. A probe
    // that cannot answer returns Err, never Fresh — see
    // [`super::schema_guard`] (ERRORS-19). The previous `.unwrap_or(false)`
    // collapsed I/O, lock and corruption failures into Fresh, which is
    // exactly the fail-OPEN that would replay the ladder over live data.
    if !sqlite_table_present(conn, super::TABLE_MEMORIES)? {
        return Ok(SchemaStamp::Fresh);
    }
    let impossible: bool = conn
        .query_row(SQL_SCHEMA_STAMP_ZERO_IS_IMPOSSIBLE, [], |r| {
            r.get::<_, i64>(0).map(|n| n != 0)
        })
        .context(MSG_PROBE_SCHEMA_STAMP_CORROBORATION)?;
    if impossible {
        Ok(SchemaStamp::Zeroed(version))
    } else {
        Ok(SchemaStamp::Fresh)
    }
}

/// v1.0.0 #2564 — is `table` present in `sqlite_master`?
///
/// `true` / `false` only when the catalogue answered. A catalogue that
/// cannot be read is damage and must propagate: absence is a legitimate
/// no-op, unreadability is not.
///
/// # Errors
///
/// Propagates a genuine query failure. Does not coerce one into "absent".
pub(crate) fn sqlite_table_present(conn: &Connection, table: &str) -> Result<bool> {
    let present: i64 = conn
        .query_row(SQL_SQLITE_TABLE_PRESENT, [table], |r| r.get(0))
        .with_context(|| format!("probe for the {table} relation"))?;
    Ok(present != 0)
}

/// v1.0.0 #2445 — the shared downgrade guard for EVERY sqlite funnel that
/// opens a connection this process will WRITE through.
///
/// [`open`] applies it before any bootstrap DDL, and the handful of
/// production sites that construct a raw [`Connection`] outside this module
/// (the governance hook, `governance install-defaults`, `calibrate
/// confidence`, the webhook dispatcher) call it directly — `db::open` is the
/// funnel every INTERFACE crosses, but it is not the funnel every WRITE
/// crosses, and a guard that only covers the former is the #2488 lesson
/// waiting to repeat.
///
/// # Errors
///
/// [`super::schema_guard::SchemaAheadOfBinary`] when the database is newer
/// than this binary's ladder produces; v1.0.0 #2564
/// [`super::schema_guard::SchemaStampZeroed`] when the recorded version is
/// zero / negative / deleted on a database that provably holds durable rows;
/// or the probe failure when the recorded version cannot be read.
pub fn assert_schema_not_ahead(conn: &Connection, target: &str) -> Result<()> {
    resolve_schema_posture(conn, target).map(|_| ())
}

/// v1.0.0 #2445 — the guard's verdict, for the ONE caller that must act on the
/// difference between "permitted normally" and "permitted only by the hatch".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaPosture {
    /// `observed <= supported` — the ordinary steady-state / upgrade case.
    Normal,
    /// `observed > supported`, admitted ONLY because the operator hatch names
    /// this exact version. The database must be handed back EXACTLY as found.
    AheadButAuthorised,
}

/// v1.0.0 #2445 — evaluate the guard and report WHICH way it passed.
///
/// [`assert_schema_not_ahead`] is the ergonomic wrapper for call sites that
/// only need pass/fail. [`open`] needs the distinction: under the hatch it must
/// SKIP the bootstrap DDL, the ladder and the trigger install, because
/// replaying an older binary's `CREATE … IF NOT EXISTS` set over a newer
/// database is the #2424 class — the exact window the guard exists to close. A
/// hatch that re-opened it would be worse than no guard at all.
///
/// # Errors
///
/// [`super::schema_guard::SchemaAheadOfBinary`] when the database is newer than
/// this binary's ladder produces and no matching hatch is in force; v1.0.0
/// #2564 [`super::schema_guard::SchemaStampZeroed`] when the recorded version
/// is zero / negative / deleted on a database that provably holds durable rows
/// (the LOW-end twin — the hatch cannot authorise it); or the probe failure
/// when the recorded version cannot be read.
pub fn resolve_schema_posture(conn: &Connection, target: &str) -> Result<SchemaPosture> {
    // v1.0.0 #2564 — `operable_version`, never `version()`: a ZEROED stamp has
    // no operable version, and reading it as `0` is exactly the defect (a
    // populated database replaying the whole ladder with the safety snapshot
    // suppressed). The refusal is typed and propagates through `anyhow` to the
    // diagnostic verbs, the same shape as the #2445 schema-ahead refusal.
    let observed = probe_schema_stamp(conn)?.operable_version(BACKEND_SQLITE, target)?;
    let supported = super::migrations::current_schema_version();
    // v1.0.0 #2555 — a POISONED stamp (above `MAX_SCHEMA_VERSION`) is refused
    // with its own typed error BEFORE `evaluate`: it is a fabricated ledger,
    // not a downgrade the operator hatch could authorise, and it routes to the
    // repair verb instead of "run a newer binary".
    super::schema_guard::assert_schema_not_poisoned(observed, BACKEND_SQLITE, target)?;
    super::schema_guard::evaluate(observed, supported, BACKEND_SQLITE, target)?;
    Ok(if observed > supported {
        SchemaPosture::AheadButAuthorised
    } else {
        SchemaPosture::Normal
    })
}

/// Default `busy_timeout` (ms) applied before any schema probe or write so
/// ordinary lock contention retries instead of looking like database damage.
const DEFAULT_BUSY_TIMEOUT_MS: i64 = 5_000;

/// #9942 (GA Std 2) — connection-local pre-guard pragmas applied BEFORE
/// [`resolve_schema_posture`] / [`assert_schema_not_ahead`].
///
/// Sets `busy_timeout` only — zero header writes and zero `-wal`/`-shm`
/// sidecars — so a refused open leaves any non-WAL database byte-identical.
fn apply_pre_guard_pragmas(conn: &Connection) -> Result<()> {
    conn.pragma_update(None, PRAGMA_BUSY_TIMEOUT, DEFAULT_BUSY_TIMEOUT_MS)?;
    Ok(())
}

/// Shared writer pragma application for [`open`], [`open_armed`], and
/// [`open_unmigrated`] so the funnels never drift in connection posture.
///
/// Called AFTER the schema guard passes in [`open`] and [`open_armed`] so a
/// refused open never mutates a non-WAL database header (`#9942`).
fn apply_writer_pragmas(conn: &Connection) -> Result<()> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    // v1.0.0 #1961 (R23/R7) — resolved `PRAGMA synchronous`. Default
    // `NORMAL` (perf posture); `AI_MEMORY_DB_SYNCHRONOUS=FULL` upgrades to
    // power-loss durability. The `asi-hard` profile pins `FULL`.
    conn.pragma_update(None, PRAGMA_SYNCHRONOUS, db_synchronous())?;
    // #1579 B7 — memory-mapped I/O. See DEFAULT_DB_MMAP_SIZE_BYTES for
    // the P1 A/B evidence + override ladder.
    conn.pragma_update(None, "mmap_size", db_mmap_size())?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    Ok(())
}

/// #6106 — rusqlite appends the raw path to a `CannotOpen` failure message
/// (`unable to open database file: <path>`), carries it in `InvalidPath`,
/// and keeps the path bytes of a NUL-bearing path in `NulError`, so a `db =`
/// value that holds a credential would reach every `{e:#}` / `{e:?}` sink
/// through the error chain. When the db-path funnel redacts the path, EVERY
/// variant is scrubbed (security LOW-4, ERRORS-09): a `SqliteFailure`
/// message has the raw text swapped for the funnel's rendering (a message
/// that does not carry it verbatim is dropped, fail closed); `InvalidPath`
/// and `NulError` become `InvalidPath(<rendering>)`; any other variant whose
/// `Display` or `Debug` names the raw path becomes `InvalidPath(<rendering>)`
/// too, so a variant this match does not list cannot carry the path out.
fn scrub_open_error(err: rusqlite::Error, path: &Path) -> rusqlite::Error {
    let raw = path.to_string_lossy();
    let shown = crate::url_display::db_path_display(path);
    if shown == raw {
        return err;
    }
    match err {
        rusqlite::Error::SqliteFailure(code, Some(msg)) => {
            let scrubbed =
                (!raw.is_empty() && msg.contains(&*raw)).then(|| msg.replace(&*raw, &shown));
            rusqlite::Error::SqliteFailure(code, scrubbed)
        }
        rusqlite::Error::SqliteFailure(code, None) => rusqlite::Error::SqliteFailure(code, None),
        rusqlite::Error::InvalidPath(_) | rusqlite::Error::NulError(_) => {
            rusqlite::Error::InvalidPath(shown.into())
        }
        other if names_raw_path(&other, &raw) => rusqlite::Error::InvalidPath(shown.into()),
        other => other,
    }
}

/// Does the `Display` or `Debug` form of `err` contain `raw`? An empty
/// `raw` names nothing.
fn names_raw_path(err: &rusqlite::Error, raw: &str) -> bool {
    !raw.is_empty() && (err.to_string().contains(raw) || format!("{err:?}").contains(raw))
}

/// v1.0.0 #2445 — open an EXISTING database WITHOUT applying the bootstrap
/// schema, the migration ladder, the CHECK triggers, or the downgrade guard.
///
/// This is the EGRESS / diagnostic funnel, and it GUARANTEES NO MIGRATION:
/// opening through it never changes the schema stamp, never writes a
/// pre-migration snapshot, and never appends lineage-watermark or
/// rollback-evidence state. `ai-memory backup` (and so the scheduled backup
/// timer, #4207) ALWAYS opens its source through it, so a newer binary on disk
/// cannot upgrade a live primary under a still-running older daemon, and a
/// schema-ahead or zeroed-stamp database (which [`open`] refuses) can still be
/// snapshotted: the North Star reads the memory TEXT as the source of truth
/// and the schema shape as a derived property of it. The other callers are
/// the diagnostic and repair verbs that must work on a database [`open`]
/// refuses: `doctor` schema-version repair, the `keys` registry prune, and the
/// background FTS integrity checker.
///
/// It is NOT a read-only connection: `VACUUM INTO` is refused under
/// `PRAGMA query_only = ON` (verified), so [`open_read_only`] cannot serve the
/// backup path. Callers MUST NOT use this funnel to write memory rows, and
/// since #10091 they cannot: the handle is never armed, so every insert,
/// update and delete of an attested table through it is refused before it
/// writes, with the exact reason
/// [`crate::storage::row_attest::sqlite::REFUSE_UNARMED_HANDLE`].
///
/// # Errors
///
/// Propagates connection-open failures, the SQLCipher unlock failure, any
/// PRAGMA failure, or a failure to install the refusal triggers.
pub fn open_unmigrated(path: &Path) -> Result<Connection> {
    let conn = Connection::open(path)
        .map_err(|e| scrub_open_error(e, path))
        .context(MSG_FAILED_OPEN_DB)?;
    apply_sqlcipher_key(&conn)?;
    register_valid_time_functions(&conn).context(MSG_REGISTER_VALID_TIME_FNS)?;
    apply_pre_guard_pragmas(&conn)?;
    apply_writer_pragmas(&conn)?;
    crate::storage::row_attest::sqlite::refuse_attested_writes(&conn)
        .context("row attestation refusal funnel (#10091)")?;
    Ok(test_trace_on_open(conn))
}

/// #10091 — the arming constructor for a writable connection that runs off
/// [`open`] (no bootstrap, no ladder): the webhook dispatcher, the governance
/// hook, the curator cycle, confidence calibration. It carries the same
/// funnels every [`open`] connection carries, so a write to an attested table
/// through it is attested by the session signer or refused with the exact
/// reason; no raw handle writes an attested table unseen.
///
/// # Errors
///
/// Propagates connection-open failures, the SQLCipher unlock failure, the
/// #2445 downgrade refusal (checked before anything is armed or written), or
/// the arm failure (fail closed: the caller gets no handle).
pub fn open_armed(path: &Path) -> Result<Connection> {
    let conn = Connection::open(path).context(MSG_FAILED_OPEN_DB)?;
    apply_sqlcipher_key(&conn)?;
    apply_pre_guard_pragmas(&conn)?;
    assert_schema_not_ahead(&conn, &path.display().to_string())?;
    apply_writer_pragmas(&conn)?;
    arm_session_write_seal(&conn)?;
    Ok(conn)
}

// Test seam (#5243): lets a race test trace a connection that a function under
// test opens for itself (`mine`, `doctor --repair-schema-version`), where the
// test has no handle to arm it. A no-op unless a test armed it on this thread.
#[cfg(test)]
thread_local! {
    pub(crate) static OPEN_TRACE_5084: std::cell::Cell<Option<fn(&str)>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn test_trace_on_open(mut conn: Connection) -> Connection {
    if let Some(cb) = OPEN_TRACE_5084.with(std::cell::Cell::get) {
        conn.trace(Some(cb));
    }
    conn
}

#[cfg(not(test))]
#[inline]
fn test_trace_on_open(conn: Connection) -> Connection {
    conn
}

pub fn open(path: &Path) -> Result<Connection> {
    let conn = Connection::open(path)
        .map_err(|e| scrub_open_error(e, path))
        .context(MSG_FAILED_OPEN_DB)?;
    apply_sqlcipher_key(&conn)?;
    register_valid_time_functions(&conn).context(MSG_REGISTER_VALID_TIME_FNS)?;
    apply_pre_guard_pragmas(&conn)?;
    // v1.0.0 #2445 / #9942 — the DOWNGRADE guard, deliberately placed HERE:
    // after `apply_pre_guard_pragmas` (so `busy_timeout` is already in force
    // and ordinary write-lock contention is retried rather than misread as
    // damage) and BEFORE `apply_writer_pragmas` (`journal_mode=WAL`) and
    // `execute_batch(SCHEMA)`, so a refused open leaves any non-WAL database
    // byte-identical with zero `-wal`/`-shm` sidecars. Refusing inside
    // `migrate` alone — the issue's literal suggestion — would leave this
    // binary's `CREATE … IF NOT EXISTS` bootstrap set replaying over a NEWER
    // database first, which can resurrect a table or index the newer ladder
    // deliberately removed. #2424 proved bootstrap-vs-ladder shape
    // disagreement is a live class here.
    let posture = resolve_schema_posture(&conn, &crate::url_display::db_path_display(path))?;
    apply_writer_pragmas(&conn)?;
    if posture == SchemaPosture::AheadButAuthorised {
        // The operator hatch authorised THIS database. Hand it back exactly as
        // found: no bootstrap replay, no ladder, no trigger install, and no
        // rollback-evidence check (that check APPENDS a signed evidence row,
        // and appending to `signed_events` — one of the very tables whose shape
        // is in question — is precisely what must not happen here). Skipping
        // the bootstrap is not an optimisation: replaying an older binary's
        // `CREATE … IF NOT EXISTS` set over a newer schema is the #2424 class,
        // so a hatch that ran it would re-open the window the guard closes.
        // #10012 — the write-seal funnel is connection-local (TEMP), so it is
        // armed here too: a hatch connection never writes unsealed.
        arm_session_write_seal(&conn)?;
        return Ok(conn);
    }
    conn.execute_batch(SCHEMA)
        .context("failed to initialize schema")?;
    migrate(&conn)?;
    // v1.0.0 #9082 / #9176 F6 — a restore armed a fresh sync_seq epoch for
    // this file, or a file copied back without `ai-memory restore` carries
    // another file's identity: re-mint the epoch so pullers rewalk it. The
    // open-time bind is record-stop exempt (#9176 B7), so an open completes
    // under record-stop.
    crate::storage::sync_seq::bind_at_open(&conn, path)
        .context("sync_seq open-time bind (#9082, #9176)")?;
    // v1.0.0 (#3172) — SCHEMA-masks-DATA-LOSS gate for APPEND-ONLY bootstrap
    // relations (`agent_lineage`), placed HERE in the open funnel rather than
    // inside `migrate`, and deliberately AFTER `execute_batch(SCHEMA)`. The
    // bug is steady-state: on a database already at `CURRENT_SCHEMA_VERSION`,
    // `migrate` early-returns before its tail, yet `execute_batch(SCHEMA)` just
    // re-created a DROPPED `agent_lineage` EMPTY — so a table-existence probe
    // (the #3113 core-relation gate) cannot see the loss and the gate must run
    // on EVERY open, not only on a version transition. A persisted high-water
    // mark makes an append-only regression unambiguous, so this FAILS CLOSED by
    // default (no empty-fixture brick risk — a never-observed relation has no
    // mark); `AI_MEMORY_ALLOW_LINEAGE_REGRESSION` is the explicit-intent
    // override. It reads `sqlite_master`/`COUNT(*)` and writes only the derived
    // watermark side table, so it can neither lose nor corrupt durable data.
    // `open_unmigrated` (backup egress, always) and `open_read_only` are exempt
    // for the same reason they skip `migrate`: a backup must always be
    // takeable and must never migrate, and a reader cannot issue the DDL/DML
    // this records.
    crate::storage::schema_integrity::enforce_lineage_watermarks(&conn)
        .context("agent_lineage schema-masked data-loss gate (#3172)")?;
    apply_check_constraint_triggers(&conn)
        .context("failed to apply R1-M2 CHECK-constraint triggers")?;
    // v1.0.0 #1946 (A1) — OPEN-TIME rollback-evidence head check. `db::open`
    // is the funnel every interface BOOT (CLI per-command, HTTP daemon, MCP
    // stdio) crosses — but NOT every write: #2445 catalogued the production
    // sites that construct a raw `rusqlite::Connection` and write through it
    // (`src/cli/governance_check_action.rs`, `governance_install_defaults.rs`,
    // `commands/calibrate_confidence.rs`, `src/subscriptions.rs`), which this
    // check does not reach either. `open_read_only` is exempt (the writer's
    // open already checked).
    // DEFAULT: emit evidence + WARN and CONTINUE (no self-DOS on legit DR).
    // REQUIRE-MODE (`AI_MEMORY_REQUIRE_ROLLBACK_CHECK`): refuse the open. A
    // deployment with no enrolled witness key has no off-table anchor → the
    // check withholds (Unknown) and this is a silent no-op.
    crate::governance::audit::enforce_rollback_check_at_open(&conn)
        .context("open-time rollback-evidence check")?;
    // #10012 — a process with an installed stdio session signer arms EVERY
    // connection it opens with the write-seal funnel, so no memory-row write
    // reaches storage unsealed whichever connection a tool writes through.
    // Pin: `identity::session_signer::tests::every_later_db_open_seals_session_rows_10012`
    // opens its own connection through this function and is red without this
    // line (the stdio integration tests reach it only through the server's
    // own opens).
    arm_session_write_seal(&conn)?;
    Ok(test_trace_on_open(conn))
}

/// #10012 — install the stdio session-signer write-seal funnel on `conn`
/// when a signer is installed; a no-op otherwise.
fn arm_session_write_seal(conn: &Connection) -> Result<()> {
    // #10040 — the same connections carry the row-attestation funnel: every
    // insert, covered update, transition and delete of an attested table
    // writes its signed `row_attestations` row in the same statement, or
    // the statement aborts. Fails closed: an arm failure refuses the open.
    // Installed BEFORE the #10012 seal triggers: SQLite fires the most
    // recently created trigger first, so the seal check (the more specific
    // refusal for a tampered memory row) runs before the attestation.
    match crate::storage::row_attest::sqlite::install(conn)
        .context("row attestation funnel (#10040)")?
    {
        crate::storage::row_attest::sqlite::ArmState::Armed
        | crate::storage::row_attest::sqlite::ArmState::NoSigner
        | crate::storage::row_attest::sqlite::ArmState::Refusing => {}
    }
    match crate::identity::session_signer::install_write_seal_funnel(conn)
        .context("mcp session signer write-seal funnel (#10012)")?
    {
        crate::identity::session_signer::FunnelState::Installed
        | crate::identity::session_signer::FunnelState::NoSigner => Ok(()),
    }
}

/// #1580 — open a **read-only** connection to an already-initialized
/// database for the HTTP WAL read-pool.
///
/// Unlike [`open`], this does NOT run the bootstrap `SCHEMA`, the
/// migration ladder, or the CHECK-trigger install: a read-only
/// connection cannot issue DDL, and the writer that seeded the pool
/// has already brought the on-disk schema to `CURRENT_SCHEMA_VERSION`.
/// The connection is opened with `SQLITE_OPEN_READ_ONLY`, the same WAL
/// reader pragmas the writer uses (`busy_timeout`, `mmap_size`), and a
/// belt-and-suspenders `PRAGMA query_only = ON` so a stray write on a
/// pool connection surfaces as an error instead of racing the
/// dedicated writer's `BEGIN IMMEDIATE`.
///
/// WAL multi-reader correctness: SQLite permits any number of
/// concurrent read transactions on distinct connections to the same
/// WAL database; the `-wal`/`-shm` files were created by the writer's
/// [`open`] (the pool is always seeded after the writer opens), so a
/// same-process read-only connection attaches to the existing shared
/// memory cleanly.
///
/// # Errors
///
/// Propagates connection-open failures, the SQLCipher unlock failure
/// (when built with `--features sqlcipher` and the passphrase is wrong),
/// or any PRAGMA failure.
pub fn open_read_only(path: &Path) -> Result<Connection> {
    use rusqlite::OpenFlags;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = open_keyed(path, flags, "failed to open read-only database connection")?;
    conn.pragma_update(None, "busy_timeout", 5000)?;
    // #1579 B7 — mirror the writer's memory-mapped I/O budget so the
    // read-pool shares the OS page cache reservation.
    conn.pragma_update(None, "mmap_size", db_mmap_size())?;
    // v1.0.0 #3553 — mirror the writer's resolved `PRAGMA synchronous` too.
    // A reader never fsyncs, so the level is inert here — but WITHOUT it a
    // read-only connection reports SQLite's compiled default (`FULL` = 2),
    // and `doctor` (which opens through this funnel) would print
    // `synchronous=FULL` on a `NORMAL` deployment: the exact false green
    // #3553 exists to prevent. With the mirror, every connection this binary
    // opens answers the resolved level, so a live read is the funnel's
    // output on any of them.
    conn.pragma_update(None, PRAGMA_SYNCHRONOUS, db_synchronous())?;
    // Enforce read-only at the SQL layer (defense in depth on top of
    // SQLITE_OPEN_READ_ONLY): any INSERT/UPDATE/DELETE on a pool
    // connection is rejected rather than silently contending the writer.
    conn.pragma_update(None, "query_only", "ON")?;
    Ok(conn)
}

/// #3411 / #3434 — slug for a missing database on a read-only verb
/// (`boot`, `doctor`). `Connection::open` would CREATE the file and
/// [`open`] would then migrate it; these verbs are advertised
/// read-only and must refuse instead.
pub const MISSING_DATABASE_REFUSAL: &str =
    "database does not exist; refusing to create (read-only)";

/// Open an **existing** database read-only. A missing path is a
/// typed refusal — never a create-and-migrate (the `boot` / `doctor`
/// contract: ERRORS-01, the clap docs' "never changes a memory, the
/// schema or the file set").
///
/// # Errors
///
/// Returns [`MISSING_DATABASE_REFUSAL`] when `path` does not exist,
/// [`super::schema_guard::SchemaBehindReadOnly`] when the stamp is
/// strictly behind this binary (a writer would migrate; this verb
/// must not), plus every error [`open_read_only`] / the #2445/#2555/#2564
/// guards can produce.
pub fn open_existing_read_only(path: &Path) -> Result<Connection> {
    open_existing_guarded(path, ExistingAccess::ReadOnly)
}

/// #9175 — open an **existing** database read-write for ONE caller-owned row
/// append, never creating, migrating or re-stamping it: the writable twin of
/// [`open_existing_read_only`], through the same guard
/// ([`open_existing_guarded`]). Its one caller is the audited
/// inference-egress refusal that `doctor` records
/// (`crate::egress::refuse_inference_egress_audited_existing`).
///
/// It opens without `SQLITE_OPEN_CREATE`, so a missing path stays missing (no
/// file, no `-wal`/`-shm` sidecar), applies no bootstrap DDL, no ladder, no
/// trigger install and no writer pragma (`journal_mode` is left as found), and
/// writes no lineage watermark or rollback evidence. The only write on the
/// returned connection is the one the caller makes.
///
/// # Errors
///
/// [`MISSING_DATABASE_REFUSAL`] when `path` does not exist;
/// [`super::schema_guard::SchemaAheadOfBinary`] when the stamp is ahead of
/// this binary, with or without the operator hatch (an append under the hatch
/// would not hand the database back exactly as found);
/// [`super::schema_guard::SchemaBehindReadOnly`] when the stamp is behind (the
/// row shape belongs to the current schema); plus the #2555 / #2564 guard
/// refusals, the SQLCipher unlock failure and any open failure.
pub(crate) fn open_existing_unmigrated(path: &Path) -> Result<Connection> {
    open_existing_guarded(path, ExistingAccess::Append)
}

/// #9175 — what [`open_existing_guarded`] hands back once the guard passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExistingAccess {
    /// [`open_read_only`]: `query_only`, the `boot` / `doctor` read posture.
    ReadOnly,
    /// Read-write without create, for one caller-owned row append.
    Append,
}

/// Busy wait for the one-row append on [`open_existing_unmigrated`].
const EXISTING_APPEND_BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// #3411 / #3434 / #9175 — the ONE guard for an existing database that a verb
/// must not create or migrate, shared by [`open_existing_read_only`] and
/// [`open_existing_unmigrated`]. In order: the missing-file refusal, the open,
/// the #2445 / #2555 / #2564 stamp guards, and the schema-behind refusal. It
/// writes nothing.
///
/// # Errors
///
/// See [`open_existing_read_only`] and [`open_existing_unmigrated`].
fn open_existing_guarded(path: &Path, access: ExistingAccess) -> Result<Connection> {
    match path.try_exists() {
        Ok(false) => anyhow::bail!(
            "{}: {}",
            MISSING_DATABASE_REFUSAL,
            crate::url_display::db_path_display(path)
        ),
        Ok(true) => {}
        Err(e) => anyhow::bail!(
            "cannot stat {}: {e}",
            crate::url_display::db_path_display(path)
        ),
    }
    let conn = match access {
        ExistingAccess::ReadOnly => open_read_only(path)?,
        ExistingAccess::Append => {
            use rusqlite::OpenFlags;
            let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX;
            let conn = open_keyed(path, flags, "failed to open existing database for append")?;
            conn.busy_timeout(EXISTING_APPEND_BUSY_TIMEOUT)?;
            conn
        }
    };
    let target = crate::url_display::db_path_display(path);
    // Diagnose schema-ahead / poisoned / zeroed WITHOUT migrating so
    // boot/doctor keep the #2445/#2555/#2564 typed refusals.
    let posture = resolve_schema_posture(&conn, &target)?;
    let supported = super::migrations::current_schema_version();
    // #9175 — the hatch admits a newer database on the promise that it is
    // handed back EXACTLY as found; a read keeps that promise, an append does
    // not. Refuse with the same typed verdict the unhatched guard returns.
    if access == ExistingAccess::Append && posture == SchemaPosture::AheadButAuthorised {
        let observed = probe_schema_stamp(&conn)?.version();
        return Err(super::schema_guard::SchemaAheadOfBinary {
            observed,
            supported,
            backend: BACKEND_SQLITE,
            target: target.clone(),
            detail: super::schema_guard::render(observed, supported, BACKEND_SQLITE, &target),
        }
        .into());
    }
    // #3411 / #3434 — a stamp strictly BEHIND this binary used to be a
    // silent migrate (`db::open`). After the read-only funnel, the first
    // query against a missing column failed as raw rusqlite. Probe the
    // stamp and refuse with a typed error naming both versions + the
    // repair (the clause of `schema_behind_repair_clause`).
    let stamp = probe_schema_stamp(&conn)?;
    let observed = stamp.version();
    if observed < supported {
        return Err(SchemaBehindReadOnly::new(observed, BACKEND_SQLITE, &target).into());
    }
    Ok(conn)
}

/// #9175 — the ONE raw open behind [`open_read_only`] and
/// [`open_existing_unmigrated`]: open `path` with `flags` (these callers never
/// pass `SQLITE_OPEN_CREATE`), key it as the first operation, and register
/// the valid-time SQL functions.
fn open_keyed(
    path: &Path,
    flags: rusqlite::OpenFlags,
    context: &'static str,
) -> Result<Connection> {
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|e| scrub_open_error(e, path))
        .context(context)?;
    apply_sqlcipher_key(&conn)?;
    register_valid_time_functions(&conn).context(MSG_REGISTER_VALID_TIME_FNS)?;
    Ok(conn)
}

/// Apply the defense-in-depth CHECK triggers from migration 0023.
///
/// `CREATE TRIGGER IF NOT EXISTS` is idempotent — re-running is a
/// no-op. We detect whether the triggers are already installed via a
/// single read against `sqlite_master` and skip the install entirely
/// when they exist; this keeps `db::open` lock-free on every-call-
/// after-the-first and avoids contending with concurrent writers on
/// startup (a 5-second-bounded boot path can't afford to wait on a
/// `BEGIN EXCLUSIVE` against a held writer transaction).
///
/// On the first install, we DO wrap the batch in `BEGIN IMMEDIATE`
/// (not `EXCLUSIVE`) so two parallel `open()` calls race deterministically
/// rather than dead-locking. Pre-existing rows that violate any of
/// the constraints are NOT migrated away (silent data loss is worse
/// than a known-violating row); we instead emit a `tracing::warn!`
/// count of violators so operators can surface them in their next
/// cleanup pass.
fn apply_check_constraint_triggers(conn: &Connection) -> Result<()> {
    // Cheap idempotency probe — if our sentinel trigger is present,
    // the migration already ran on this database. Pure read against
    // `sqlite_master`, no lock acquired.
    let already_installed: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
             WHERE type = 'trigger' AND name = 'memories_ck_tier_ins')",
            [],
            |r| r.get::<_, i64>(0).map(|n| n != 0),
        )
        .unwrap_or(false);
    if already_installed {
        return Ok(());
    }

    // Pre-flight: count any rows that violate the upcoming constraints.
    // Surfaces a loud warning rather than silently dropping bad data.
    // Each query is best-effort — a missing column (very old schema)
    // returns zero rather than failing the open() path.
    let count_violations =
        |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap_or(0) };
    let bad_tier = count_violations(
        "SELECT COUNT(*) FROM memories WHERE tier NOT IN ('short', 'mid', 'long')",
    );
    let bad_priority =
        count_violations("SELECT COUNT(*) FROM memories WHERE priority < 1 OR priority > 10");
    let bad_confidence = count_violations(
        "SELECT COUNT(*) FROM memories WHERE confidence < 0.0 OR confidence > 1.0",
    );
    let bad_relation = count_violations(
        "SELECT COUNT(*) FROM memory_links \
         WHERE relation NOT IN ('related_to', 'supersedes', 'contradicts', 'derived_from', 'reflects_on', 'derives_from', 'decomposes_into', 'depends_on', 'advances')",
    );
    let bad_attest = count_violations(
        "SELECT COUNT(*) FROM memory_links \
         WHERE attest_level IS NOT NULL \
           AND attest_level NOT IN ('unsigned', 'self_signed', 'peer_attested')",
    );
    let total_bad = bad_tier + bad_priority + bad_confidence + bad_relation + bad_attest;
    if total_bad > 0 {
        tracing::warn!(
            target: "ai_memory::storage::checks",
            "R1-M2 CHECK trigger install: \
             pre-existing constraint violations detected — \
             memories.tier={bad_tier}, memories.priority={bad_priority}, \
             memories.confidence={bad_confidence}, \
             memory_links.relation={bad_relation}, \
             memory_links.attest_level={bad_attest}. \
             Triggers will still install; future writes that touch these \
             rows will fail loudly until the values are repaired."
        );
    }

    let write_txn = WriteTxn::begin(conn)?;
    let result = (|| -> Result<()> {
        conn.execute_batch(CHECK_CONSTRAINT_TRIGGERS_SQLITE)
            .context("apply CHECK-constraint triggers")?;
        Ok(())
    })();
    match result {
        Ok(()) => {
            write_txn.commit()?;
            Ok(())
        }
        Err(e) => {
            write_txn.rollback();
            Err(e)
        }
    }
}

/// v0.6.0.0 — apply the SQLCipher passphrase (PRAGMA key) when the
/// `sqlcipher` cargo feature is built-in AND a passphrase has been
/// provided. Precedence: process-private state seeded by
/// `--db-passphrase-file` ([`db_passphrase`]) wins; [`ENV_DB_PASSPHRASE`]
/// is the documented operator-set fallback. The file channel does
/// **not** re-publish into the environment (#3213 / #2905 env-leak
/// class) so spawned children cannot inherit it.
///
/// When the `sqlcipher` feature is NOT enabled, refuse if the operator
/// asked for whole-DB encryption via a passphrase (Wave-1 S1 / Wave-2 B3)
/// — never silently persist plaintext while a passphrase is set.
/// `AI_MEMORY_ENCRYPT_AT_REST` is app-level ChaCha and is allowed here.
#[cfg(feature = "sqlcipher")]
pub(crate) fn apply_sqlcipher_key(conn: &Connection) -> Result<()> {
    // #6590 / #6581 (CodeQL rust/cleartext-logging) — the passphrase is
    // bound by `let … else`, never carried inside a `Result` that `?`
    // propagates: a `?` on a passphrase-bearing `Result` makes this
    // function's return value (and every error message a caller derives
    // from it) data-dependent on the secret.
    let Some(passphrase) = db_passphrase().or_else(|| std::env::var(ENV_DB_PASSPHRASE).ok()) else {
        // #962 typed envelope — fatal boot refusal.
        return Err(anyhow::Error::new(
            super::error::StorageError::SqlcipherMissingPassphrase,
        ));
    };
    // PRAGMA key must be the FIRST operation on a new connection. The
    // passphrase is quoted with SQL string-literal quoting rules.
    let escaped = passphrase.replace('\'', "''");
    conn.pragma_update(None, "key", format!("'{escaped}'"))
        .context("PRAGMA key failed (wrong passphrase or unencrypted DB?)")?;
    // Verify the key opened the database by running a cheap query.
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    })
    .context("SQLCipher unlock verification failed — wrong passphrase?")?;
    Ok(())
}

#[cfg(not(feature = "sqlcipher"))]
pub(crate) fn apply_sqlcipher_key(_conn: &Connection) -> Result<()> {
    refuse_at_rest_requested_without_sqlcipher()
}

// ---------------------------------------------------------------------------
// L0.7-6 Tier E unit coverage. The `open` path is already exercised through
// every db-related integration test; these tests pin the idempotency probe
// for the R1-M2 CHECK trigger install and the sqlcipher no-op fall-through.
// ---------------------------------------------------------------------------
#[cfg(test)]
pub(crate) use tests::open_unarmed_for_test;

#[cfg(test)]
mod tests {
    use super::*;

    /// Security LOW-4 (#6106): one row per `rusqlite::Error` shape an open
    /// can produce, plus a variant the match does not list. A credential-
    /// bearing path never survives in `Display` or `Debug`.
    #[test]
    fn scrub_open_error_scrubs_every_variant_6106() {
        const CANARY: &str = "SCRUBX6106pw";
        const SHOWN: &str = "<redacted-db-path: '@' or '=' may delimit a credential>";
        /// The Display of a `SqliteFailure` whose message was dropped.
        const NO_MESSAGE: &str = "Error code 14: Unable to open the database file";
        let path_text = format!("/srv/svc:{CANARY}@db.example/mem.db");
        let path = Path::new(&path_text);
        let cant_open = || rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CANTOPEN);
        let nul = std::ffi::CString::new(format!("{path_text}\0x").into_bytes())
            .expect_err("an interior NUL is refused");
        let rows: Vec<(&str, rusqlite::Error, String)> = vec![
            (
                "SqliteFailure with the raw path",
                rusqlite::Error::SqliteFailure(
                    cant_open(),
                    Some(format!("unable to open database file: {path_text}")),
                ),
                format!("unable to open database file: {SHOWN}"),
            ),
            (
                "SqliteFailure with a message that only partly names it",
                rusqlite::Error::SqliteFailure(cant_open(), Some(format!("x {CANARY} y"))),
                NO_MESSAGE.to_string(),
            ),
            (
                "SqliteFailure without a message",
                rusqlite::Error::SqliteFailure(cant_open(), None),
                NO_MESSAGE.to_string(),
            ),
            (
                "InvalidPath",
                rusqlite::Error::InvalidPath(path.to_path_buf()),
                format!("Invalid path: {SHOWN}"),
            ),
            (
                "NulError",
                rusqlite::Error::NulError(nul),
                format!("Invalid path: {SHOWN}"),
            ),
            (
                "an unlisted variant that names the path",
                rusqlite::Error::InvalidParameterName(path_text.clone()),
                format!("Invalid path: {SHOWN}"),
            ),
            (
                "an unlisted variant that does not name the path",
                rusqlite::Error::QueryReturnedNoRows,
                "Query returned no rows".to_string(),
            ),
        ];
        for (name, err, want) in rows {
            let scrubbed = scrub_open_error(err, path);
            assert_eq!(scrubbed.to_string(), want, "{name}: Display");
            assert!(
                !format!("{scrubbed:?}").contains(CANARY),
                "{name}: Debug {scrubbed:?}"
            );
        }
        // A path the funnel shows as written keeps the error unchanged.
        let plain = Path::new("/var/lib/ai-memory/plain.db");
        let kept = scrub_open_error(rusqlite::Error::InvalidPath(plain.to_path_buf()), plain);
        assert_eq!(
            kept.to_string(),
            "Invalid path: /var/lib/ai-memory/plain.db"
        );
    }

    /// End to end through [`open`]: a NUL-bearing credential path is refused
    /// without its bytes in the error chain.
    #[test]
    fn open_refusal_of_a_nul_path_carries_no_credential_6106() {
        const CANARY: &str = "NULX6106pw";
        let path_text = format!("svc:{CANARY}@db.example/mem\0.db");
        let err = open(Path::new(&path_text)).expect_err("a NUL path cannot open");
        assert!(!format!("{err:#}").contains(CANARY), "{err:#}");
        assert!(!format!("{err:?}").contains(CANARY), "{err:?}");
    }

    #[test]
    fn valid_time_projection_accepts_sql_null_2266() {
        let conn = Connection::open_in_memory().expect("open in-memory database");
        register_valid_time_functions(&conn).expect("register valid-time functions");

        let projected: Option<i64> = conn
            .query_row("SELECT rfc3339_epoch_micros(NULL)", [], |row| row.get(0))
            .expect("SQL NULL must project to SQL NULL");

        assert_eq!(projected, None);
    }

    #[test]
    fn read_only_connection_registers_valid_time_projection_2266() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("valid-time.sqlite3");
        let writer = open(&path).expect("create and migrate database");
        drop(writer);

        let reader = open_read_only(&path).expect("open read-only database");
        let (offset, null_value, malformed): (Option<i64>, Option<i64>, Option<i64>) = reader
            .query_row(
                "SELECT rfc3339_epoch_micros('2026-01-01T01:00:00+01:00'), \
                        rfc3339_epoch_micros(NULL), \
                        rfc3339_epoch_micros('not-rfc3339')",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .expect("read-only connection must expose valid-time projection");

        assert_eq!(offset, Some(1_767_225_600_000_000));
        assert_eq!(null_value, None);
        assert_eq!(malformed, None);
    }

    #[test]
    fn open_existing_read_only_refuses_missing_path_3411() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let missing = tmp.path().join("no-such.db");
        assert!(!missing.exists());
        let err = open_existing_read_only(&missing).expect_err("missing path must refuse");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(MISSING_DATABASE_REFUSAL),
            "refusal must name the read-only contract: {msg}"
        );
        assert!(!missing.exists(), "must not create the missing file");
    }

    #[test]
    fn open_existing_read_only_opens_a_migrated_file_3411() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("exists.db");
        drop(open(&path).expect("create"));
        let reader = open_existing_read_only(&path).expect("open existing");
        let query_only: i64 = reader
            .pragma_query_value(None, "query_only", |row| row.get(0))
            .expect("query_only");
        assert_ne!(query_only, 0, "existing open must stay query_only");
    }

    #[test]
    fn open_existing_read_only_refuses_schema_behind_3411() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("behind.db");
        drop(open(&path).expect("create"));
        let supported = crate::storage::migrations::current_schema_version();
        let behind = supported - 1;
        {
            let conn = Connection::open(&path).expect("raw reopen");
            conn.execute("DELETE FROM schema_version", [])
                .expect("clear stamp");
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                rusqlite::params![behind],
            )
            .expect("plant CURRENT-1");
        }
        let err = open_existing_read_only(&path).expect_err("behind stamp must refuse");
        let behind_err = crate::storage::schema_guard::schema_behind_read_only(&err)
            .expect("typed SCHEMA_BEHIND_READ_ONLY_REFUSAL");
        assert_eq!(behind_err.observed, behind);
        assert_eq!(behind_err.supported, supported);
        let msg = format!("{err:#}");
        assert!(
            msg.contains(crate::storage::schema_guard::SCHEMA_BEHIND_READ_ONLY_REFUSAL),
            "refusal must name the slug: {msg}"
        );
        assert!(
            msg.contains(&crate::storage::schema_guard::schema_behind_repair_clause(
                crate::storage::schema_guard::BACKEND_SQLITE
            )),
            "refusal must name the repair: {msg}"
        );
        let still: i64 = Connection::open(&path)
            .expect("raw reopen after refusal")
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_version",
                [],
                |r| r.get(0),
            )
            .expect("stamp readable");
        assert_eq!(still, behind, "read-only refusal must not migrate");
    }

    // ─── #9175 D-M1: open_existing_unmigrated, the writable twin ────────────

    /// The sorted file names in `dir` (sidecars included).
    fn listing_9175(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("read dir")
            .map(|e| {
                e.expect("dir entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    /// A migrated database in a fresh directory, re-stamped to `stamp` when
    /// given, closed.
    fn stamped_db_9175(stamp: Option<i64>) -> (tempfile::TempDir, std::path::PathBuf) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("append.db");
        drop(open(&path).expect("create"));
        if let Some(version) = stamp {
            let conn = Connection::open(&path).expect("raw reopen");
            conn.execute("DELETE FROM schema_version", [])
                .expect("clear stamp");
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                rusqlite::params![version],
            )
            .expect("plant stamp");
        }
        (tmp, path)
    }

    /// Assert the refused open left the directory and the file bytes as found.
    fn assert_untouched_9175(dir: &Path, path: &Path, bytes: &[u8], files: &[String]) {
        assert_eq!(
            std::fs::read(path).expect("re-read"),
            bytes,
            "bytes unchanged"
        );
        assert_eq!(
            listing_9175(dir),
            files,
            "no file or -wal/-shm sidecar created"
        );
    }

    #[test]
    fn open_existing_unmigrated_refuses_missing_path_without_a_file_9175() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let missing = tmp.path().join("no-such.db");
        let err = open_existing_unmigrated(&missing).expect_err("missing path must refuse");
        assert_eq!(
            format!("{err:#}"),
            format!("{MISSING_DATABASE_REFUSAL}: {}", missing.display())
        );
        assert!(
            listing_9175(tmp.path()).is_empty(),
            "no database file and no -wal/-shm sidecar: {:?}",
            listing_9175(tmp.path())
        );
    }

    #[test]
    fn open_existing_unmigrated_refuses_schema_ahead_9175() {
        crate::storage::schema_guard::with_hatch(None, || {
            let ahead = crate::storage::migrations::current_schema_version() + 1;
            let (tmp, path) = stamped_db_9175(Some(ahead));
            let (bytes, files) = (
                std::fs::read(&path).expect("read"),
                listing_9175(tmp.path()),
            );
            let err = open_existing_unmigrated(&path).expect_err("ahead stamp must refuse");
            let typed = crate::storage::schema_guard::schema_ahead_of(&err)
                .expect("typed SchemaAheadOfBinary");
            assert_eq!(typed.observed, ahead);
            assert_eq!(
                format!("{err:#}"),
                crate::storage::schema_guard::render(
                    ahead,
                    crate::storage::migrations::current_schema_version(),
                    BACKEND_SQLITE,
                    &path.display().to_string()
                )
            );
            assert_untouched_9175(tmp.path(), &path, &bytes, &files);
        });
    }

    #[test]
    fn open_existing_unmigrated_refuses_schema_ahead_under_the_hatch_9175() {
        let ahead = crate::storage::migrations::current_schema_version() + 1;
        let hatch = ahead.to_string();
        crate::storage::schema_guard::with_hatch(Some(&hatch), || {
            let (tmp, path) = stamped_db_9175(Some(ahead));
            let (bytes, files) = (
                std::fs::read(&path).expect("read"),
                listing_9175(tmp.path()),
            );
            // The read twin admits the hatched database; the append twin does not.
            drop(open_existing_read_only(&path).expect("hatch admits the read-only open"));
            let err = open_existing_unmigrated(&path).expect_err("hatched ahead must refuse");
            let typed = crate::storage::schema_guard::schema_ahead_of(&err)
                .expect("typed SchemaAheadOfBinary");
            assert_eq!(typed.observed, ahead);
            assert_eq!(
                format!("{err:#}"),
                crate::storage::schema_guard::render(
                    ahead,
                    crate::storage::migrations::current_schema_version(),
                    BACKEND_SQLITE,
                    &path.display().to_string()
                )
            );
            assert_untouched_9175(tmp.path(), &path, &bytes, &files);
        });
    }

    #[test]
    fn open_existing_unmigrated_refuses_schema_behind_9175() {
        crate::storage::schema_guard::with_hatch(None, || {
            let behind = crate::storage::migrations::current_schema_version() - 1;
            let (tmp, path) = stamped_db_9175(Some(behind));
            let (bytes, files) = (
                std::fs::read(&path).expect("read"),
                listing_9175(tmp.path()),
            );
            let err = open_existing_unmigrated(&path).expect_err("behind stamp must refuse");
            let typed = crate::storage::schema_guard::schema_behind_read_only(&err)
                .expect("typed SchemaBehindReadOnly");
            assert_eq!(typed.observed, behind);
            assert_eq!(
                format!("{err:#}"),
                SchemaBehindReadOnly::new(behind, BACKEND_SQLITE, &path.display().to_string())
                    .detail
            );
            assert_untouched_9175(tmp.path(), &path, &bytes, &files);
        });
    }

    #[test]
    fn open_existing_unmigrated_opens_a_current_file_writable_9175() {
        crate::storage::schema_guard::with_hatch(None, || {
            let (_tmp, path) = stamped_db_9175(None);
            let conn = open_existing_unmigrated(&path).expect("current stamp opens");
            let query_only: i64 = conn
                .pragma_query_value(None, "query_only", |row| row.get(0))
                .expect("query_only");
            assert_eq!(query_only, 0, "the append twin is writable");
            let stamp: i64 = conn
                .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
                .expect("stamp");
            assert_eq!(stamp, crate::storage::migrations::current_schema_version());
        });
    }

    #[test]
    fn open_round_trip_creates_db_and_runs_migrations() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let conn = open(tmp.path()).expect("open initial");
        // schema_version table must exist and be populated.
        let v: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_version",
                [],
                |r| r.get(0),
            )
            .expect("schema_version readable");
        assert!(v > 0, "expected positive schema version, got {v}");
    }

    #[test]
    fn open_twice_is_idempotent_for_check_triggers() {
        // R1-M2 doc: re-running open() is a no-op for the trigger install
        // because the sentinel `memories_ck_tier_ins` short-circuits the
        // CREATE TRIGGER batch. This test exercises both branches: first
        // open installs triggers; second open hits the already-installed
        // probe and returns early without running CREATE TRIGGER.
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        // First open.
        let _conn1 = open(tmp.path()).expect("first open");
        // Second open against the same path.
        let conn2 = open(tmp.path()).expect("re-open idempotent");
        // Sentinel trigger must exist.
        let n: i64 = conn2
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master \
                 WHERE type = 'trigger' AND name = 'memories_ck_tier_ins'",
                [],
                |r| r.get(0),
            )
            .expect("trigger query");
        assert_eq!(n, 1, "sentinel trigger must be installed exactly once");
    }

    #[test]
    fn open_applies_wal_journal_mode() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let conn = open(tmp.path()).expect("open");
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .expect("journal_mode");
        assert_eq!(mode.to_lowercase(), "wal");
    }

    #[test]
    fn open_applies_default_mmap_size() {
        // #1579 B7 — `open` must apply the compiled 256 MiB mmap
        // default when the process never seeded `set_db_mmap_size`
        // (the unit-test / library-embedder posture). The OnceLock is
        // process-global, but nothing in the test binary seeds it —
        // `daemon_runtime::run` is the only production writer — so the
        // fallback branch is the one under test.
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let conn = open(tmp.path()).expect("open");
        let mmap: i64 = conn
            .query_row("PRAGMA mmap_size", [], |r| r.get(0))
            .expect("mmap_size");
        assert_eq!(
            mmap, DEFAULT_DB_MMAP_SIZE_BYTES,
            "open() must apply the P1-proven 256 MiB mmap_size default"
        );
    }

    #[test]
    fn db_synchronous_defaults_to_normal_when_unset() {
        // v1.0.0 #1961 — with no `AI_MEMORY_DB_SYNCHRONOUS` override the
        // compiled default is `NORMAL` (the #1579 B7 perf posture). The
        // test binary never sets the var, so this exercises the
        // fall-through arm; the FULL/EXTRA arms are exercised end-to-end
        // by the power-loss integration harness (which sets the env in a
        // dedicated child process, avoiding an in-process env race).
        assert_eq!(db_synchronous(), DEFAULT_DB_SYNCHRONOUS);
        assert_eq!(DEFAULT_DB_SYNCHRONOUS, "NORMAL");
    }

    /// v1.0.0 #3553 — the resolver's typed twin agrees with the string view
    /// and names its provenance (the test binary never sets the env, so the
    /// compiled-default rung is the one under test).
    #[test]
    fn resolved_synchronous_names_compiled_default_when_unset_3553() {
        let r = resolved_synchronous();
        assert_eq!(r.level.as_str(), db_synchronous());
        assert_eq!(r.level, SynchronousLevel::Normal);
        assert_eq!(r.source, SynchronousSource::CompiledDefault);
        assert_eq!(r.level.fsync_cadence(), "per-checkpoint");
        assert!(!r.level.meets_certified_floor());
    }

    /// v1.0.0 #3553 — token grammar / pragma numbering / certified floor,
    /// pinned in one place so `security_profile::KNOBS`, `doctor` and the
    /// posture row cannot disagree about what `FULL` means.
    #[test]
    fn synchronous_level_grammar_and_floor_3553() {
        for (token, level, n) in [
            ("off", SynchronousLevel::Off, 0),
            (" Normal ", SynchronousLevel::Normal, 1),
            ("FULL", SynchronousLevel::Full, 2),
            ("extra", SynchronousLevel::Extra, 3),
        ] {
            assert_eq!(
                SynchronousLevel::parse(token),
                Some(level),
                "token {token:?}"
            );
            assert_eq!(SynchronousLevel::from_pragma(n), Some(level), "pragma {n}");
            assert_eq!(level.to_string(), level.as_str());
        }
        assert_eq!(SynchronousLevel::parse("fulll"), None);
        assert_eq!(SynchronousLevel::parse(""), None);
        assert_eq!(SynchronousLevel::from_pragma(4), None);
        assert_eq!(SynchronousLevel::from_pragma(-1), None);
        assert!(SynchronousLevel::Full.meets_certified_floor());
        assert!(SynchronousLevel::Extra.meets_certified_floor());
        assert!(!SynchronousLevel::Normal.meets_certified_floor());
        assert!(!SynchronousLevel::Off.meets_certified_floor());
        assert_eq!(SynchronousLevel::Full.fsync_cadence(), "per-commit");
        assert_eq!(
            SynchronousLevel::Off.fsync_cadence(),
            "never (OS write-back only)"
        );
        assert!(
            SynchronousLevel::Normal
                .rpo_on_power_loss()
                .contains("last WAL checkpoint")
        );
        assert!(
            SynchronousLevel::Full
                .rpo_on_power_loss()
                .starts_with("none")
        );
    }

    /// v1.0.0 #3553 — the read-only funnel MIRRORS the resolved level. Before
    /// this pin a read-only connection answered SQLite's compiled default
    /// (`FULL` = 2) on a `NORMAL` process, so `doctor` — which opens through
    /// `open_read_only` — would have attested `synchronous=FULL` for a store
    /// with per-checkpoint fsync: the false green #3553 names. The unseeded
    /// test process resolves `NORMAL`, so the reader must answer `1`.
    #[test]
    fn open_read_only_mirrors_resolved_synchronous_3553() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("ro-sync.db");
        drop(open(&path).expect("create"));
        let reader = open_read_only(&path).expect("open read-only");
        let live = live_synchronous(&reader).expect("live pragma");
        assert_eq!(live, resolved_synchronous().level);
        assert_eq!(live, SynchronousLevel::Normal);
        let writer = open(&path).expect("reopen writer");
        assert_eq!(live_synchronous(&writer).expect("writer pragma"), live);
    }

    #[test]
    fn open_applies_resolved_synchronous_pragma() {
        // `open` must apply the resolved `PRAGMA synchronous`. Unseeded /
        // no-env → NORMAL (which SQLite reports as the integer 1).
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let conn = open(tmp.path()).expect("open");
        let sync: i64 = conn
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .expect("synchronous");
        // 0=OFF, 1=NORMAL, 2=FULL, 3=EXTRA.
        assert_eq!(sync, 1, "default open() must apply synchronous=NORMAL");
    }

    #[test]
    fn open_enables_foreign_keys() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let conn = open(tmp.path()).expect("open");
        let fk: i32 = conn
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
            .expect("foreign_keys");
        assert_eq!(fk, 1, "open() must enable foreign_keys");
    }

    /// Helper: confirm a named index is registered in `sqlite_master`.
    fn index_present(conn: &Connection, name: &str) -> bool {
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1",
                rusqlite::params![name],
                |r| r.get(0),
            )
            .unwrap_or(0);
        n == 1
    }

    /// Helper: column existence on a table.
    fn column_present(conn: &Connection, table: &str, column: &str) -> bool {
        let sql = format!("PRAGMA table_info({table})");
        let mut stmt = match conn.prepare(&sql) {
            Ok(s) => s,
            Err(_) => return false,
        };
        let mut rows = stmt.query([]).expect("PRAGMA query");
        while let Some(row) = rows.next().expect("PRAGMA next") {
            let name: String = row.get(1).expect("col name");
            if name == column {
                return true;
            }
        }
        false
    }

    /// Regression for #797: a pre-v36 DB shape (no `atom_of` /
    /// `atomised_into` / `source_uri` / `confidence_source` /
    /// `mentioned_entity_id` columns on `memories`) must `open()`
    /// cleanly. Before the fix, the bootstrap SCHEMA issued
    /// `CREATE INDEX … ON memories(atom_of)` before `migrate` ran the
    /// v36 ALTER, so SQLite refused with `no such column: atom_of`.
    ///
    /// We synthesise the legacy shape by opening a fresh v42 DB, then
    /// stripping the v36+ columns and re-stamping `schema_version = 34`.
    /// Re-opening must drive the migration ladder forward to
    /// `CURRENT_SCHEMA_VERSION` and re-attach every partial index the
    /// bootstrap used to crash on.
    #[test]
    fn open_succeeds_on_legacy_pre_v36_memories_shape() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        {
            let conn = open(tmp.path()).expect("seed: fresh open");
            for ix in [
                "idx_memories_atom_of",
                "idx_memories_atomised_into",
                "idx_personas_by_entity",
                "idx_memories_source_uri",
                "idx_memories_confidence_source",
                "idx_memories_mentioned_entity",
            ] {
                conn.execute(&format!("DROP INDEX IF EXISTS {ix}"), [])
                    .expect("drop index");
            }
            // #9176 F2: the v102 `memories_sync_seq_au` trigger names listed
            // columns; drop it before reshaping (the ladder re-run below
            // recreates it from the idempotent v102 tail).
            conn.execute_batch(crate::storage::sync_seq::SQL_DROP_SYNC_SEQ_TRIGGERS)
                .expect("drop sync_seq triggers");
            for col in [
                "mentioned_entity_id",
                "confidence_decayed_at",
                "confidence_signals",
                "confidence_source",
                "source_span",
                "source_uri",
                "citations",
                "persona_version",
                "entity_id",
                "atom_of",
                "atomised_into",
            ] {
                conn.execute(&format!("ALTER TABLE memories DROP COLUMN {col}"), [])
                    .unwrap_or_else(|e| panic!("DROP COLUMN {col}: {e}"));
            }
            conn.execute("DROP TABLE IF EXISTS confidence_shadow_observations", [])
                .expect("drop shadow table");
            conn.execute("DROP TABLE IF EXISTS signed_events_dlq", [])
                .expect("drop dlq");
            conn.execute("DELETE FROM schema_version", [])
                .expect("clear version");
            conn.execute("INSERT INTO schema_version (version) VALUES (34)", [])
                .expect("stamp v34");
        }

        let conn = open(tmp.path()).expect("legacy-upgrade open must succeed");

        let v: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_version",
                [],
                |r| r.get(0),
            )
            .expect("read schema_version");
        assert!(
            v >= 42,
            "migrate ladder must reach CURRENT_SCHEMA_VERSION; got {v}"
        );

        for col in [
            "atom_of",
            "atomised_into",
            "entity_id",
            "persona_version",
            "citations",
            "source_uri",
            "source_span",
            "confidence_source",
            "confidence_signals",
            "confidence_decayed_at",
            "mentioned_entity_id",
        ] {
            assert!(
                column_present(&conn, "memories", col),
                "memories.{col} must be ALTER-added by the migrate ladder"
            );
        }

        for ix in [
            "idx_memories_atom_of",
            "idx_memories_atomised_into",
            "idx_memories_source_uri",
            "idx_memories_confidence_source",
            "idx_memories_mentioned_entity",
            "idx_shadow_obs_namespace_source_observed",
        ] {
            assert!(
                index_present(&conn, ix),
                "index {ix} must exist after legacy upgrade"
            );
        }
    }

    /// Regression for #797: a v39/v40-era shadow table (no `source`
    /// column) must also `open()` cleanly. Before the fix, the
    /// bootstrap created `idx_shadow_obs_namespace_source_observed`
    /// against the missing column.
    #[test]
    fn open_succeeds_on_legacy_pre_v41_shadow_shape() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        {
            let conn = open(tmp.path()).expect("seed: fresh open");
            conn.execute(
                "DROP INDEX IF EXISTS idx_shadow_obs_namespace_source_observed",
                [],
            )
            .expect("drop compound shadow index");
            conn.execute(
                "ALTER TABLE confidence_shadow_observations DROP COLUMN source",
                [],
            )
            .expect("drop shadow.source");
            conn.execute("DELETE FROM schema_version", [])
                .expect("clear version");
            conn.execute("INSERT INTO schema_version (version) VALUES (40)", [])
                .expect("stamp v40");
        }

        let conn = open(tmp.path()).expect("v40 legacy-upgrade open must succeed");
        assert!(
            column_present(&conn, "confidence_shadow_observations", "source"),
            "v41 migrate arm must ALTER-add shadow.source"
        );
        assert!(
            index_present(&conn, "idx_shadow_obs_namespace_source_observed"),
            "v41 compound shadow index must be re-attached"
        );
    }

    // -----------------------------------------------------------------
    // v1.0.0 #3163 — `WriteTxn` unwind/commit-failure contract
    // -----------------------------------------------------------------

    /// A bare connection with one table, deliberately NOT the full schema —
    /// these tests pin the transaction guard, not the substrate.
    fn txn_test_conn() -> Connection {
        let conn = Connection::open_in_memory().expect("open in-memory");
        conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY)")
            .expect("create t");
        conn
    }

    fn row_count(conn: &Connection) -> i64 {
        conn.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))
            .expect("count")
    }

    #[test]
    fn write_txn_commit_persists_and_returns_to_autocommit() {
        let conn = txn_test_conn();
        let write_txn = WriteTxn::begin(&conn).expect("begin");
        assert!(
            !conn.is_autocommit(),
            "BEGIN IMMEDIATE must leave the connection inside a transaction"
        );
        conn.execute("INSERT INTO t (id) VALUES (1)", [])
            .expect("insert");
        write_txn.commit().expect("commit");
        assert!(conn.is_autocommit(), "COMMIT must restore autocommit");
        assert_eq!(row_count(&conn), 1, "committed row must survive");
    }

    #[test]
    fn write_txn_explicit_rollback_discards_the_partial_write() {
        let conn = txn_test_conn();
        let write_txn = WriteTxn::begin(&conn).expect("begin");
        conn.execute("INSERT INTO t (id) VALUES (1)", [])
            .expect("insert");
        write_txn.rollback();
        assert!(conn.is_autocommit(), "ROLLBACK must restore autocommit");
        assert_eq!(row_count(&conn), 0, "rolled-back row must not be visible");
    }

    #[test]
    fn write_txn_drop_without_commit_rolls_back() {
        let conn = txn_test_conn();
        {
            let _write_txn = WriteTxn::begin(&conn).expect("begin");
            conn.execute("INSERT INTO t (id) VALUES (1)", [])
                .expect("insert");
            // No commit — the guard falls out of scope here.
        }
        assert!(conn.is_autocommit(), "drop must end the transaction");
        assert_eq!(row_count(&conn), 0, "uncommitted row must not be visible");
    }

    /// THE #3163 regression: a PANIC between BEGIN and COMMIT must leave the
    /// connection usable and the partial write invisible. Pre-fix the
    /// hand-written `match result { Err(_) => ROLLBACK }` arms were skipped by
    /// the unwind and the transaction stayed open forever.
    #[test]
    fn write_txn_rolls_back_on_panic_unwind_and_connection_stays_usable() {
        let conn = txn_test_conn();

        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _write_txn = WriteTxn::begin(&conn).expect("begin");
            conn.execute("INSERT INTO t (id) VALUES (1)", [])
                .expect("partial write");
            panic!("#3163: injected panic between BEGIN and COMMIT");
        }));
        assert!(unwound.is_err(), "the injected panic must have unwound");

        // (c) the connection is back in autocommit …
        assert!(
            conn.is_autocommit(),
            "#3163: an unwind must not leave the shared writer inside a transaction"
        );
        // (a) … the partial write is NOT visible …
        assert_eq!(
            row_count(&conn),
            0,
            "#3163: the partial write must have been rolled back by the guard"
        );
        // (b) … and the next write on the SAME connection succeeds.
        let write_txn = WriteTxn::begin(&conn).expect("#3163: next BEGIN must succeed");
        conn.execute("INSERT INTO t (id) VALUES (2)", [])
            .expect("post-unwind write");
        write_txn.commit().expect("post-unwind commit");
        assert_eq!(row_count(&conn), 1, "the post-unwind write must persist");
    }

    /// The #3163 addendum: the house pattern propagated a COMMIT failure with
    /// `?` and NEVER rolled back, stranding the shared writer mid-transaction
    /// so the next caller saw `is_autocommit() == false`, skipped its own
    /// BEGIN, and silently joined the orphaned transaction.
    ///
    /// A DEFERRED foreign-key violation is the deterministic injection: SQLite
    /// reports the violation at COMMIT time with `SQLITE_CONSTRAINT` and
    /// deliberately leaves the transaction OPEN, which is exactly the shape
    /// the guard has to survive.
    #[test]
    fn write_txn_rolls_back_when_commit_itself_fails() {
        let conn = Connection::open_in_memory().expect("open in-memory");
        conn.execute_batch(
            "CREATE TABLE parent (id INTEGER PRIMARY KEY);\n\
             CREATE TABLE t (\n\
                 id INTEGER PRIMARY KEY,\n\
                 parent_id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED\n\
             );",
        )
        .expect("create schema");
        conn.execute_batch("PRAGMA foreign_keys = ON")
            .expect("enable FK enforcement");

        let write_txn = WriteTxn::begin(&conn).expect("begin");
        conn.execute("INSERT INTO t (id, parent_id) VALUES (1, 999)", [])
            .expect("deferred FK violation is accepted until COMMIT");
        let err = write_txn
            .commit()
            .expect_err("COMMIT must fail on the deferred FK violation");
        assert!(
            format!("{err}")
                .to_ascii_lowercase()
                .contains("foreign key"),
            "expected a foreign-key COMMIT failure, got: {err}"
        );

        // The guard's drop ran on the `?`-return out of `commit()`.
        assert!(
            conn.is_autocommit(),
            "#3163 addendum: a FAILED COMMIT must not strand the writer inside \
             a transaction"
        );
        assert_eq!(row_count(&conn), 0, "the violating row must not survive");

        // And the next write on the same connection succeeds — the exact
        // property the addendum says was broken.
        conn.execute("INSERT INTO parent (id) VALUES (999)", [])
            .expect("next write must succeed");
        let write_txn = WriteTxn::begin(&conn).expect("next BEGIN must succeed");
        conn.execute("INSERT INTO t (id, parent_id) VALUES (2, 999)", [])
            .expect("insert");
        write_txn.commit().expect("second commit must succeed");
        assert_eq!(row_count(&conn), 1, "the post-failure write must persist");
    }

    /// `busy_timeout` (ms) the #8707 `NoWaitWriteTxn` tests give a connection,
    /// so a restore is distinguishable from the zero the probe sets.
    const NOWAIT_TEST_BUSY_TIMEOUT_MS: i64 = 5_000;
    /// A no-wait BEGIN that found the lock held must return well inside
    /// the connection's own `busy_timeout` (it must not have waited).
    const NOWAIT_TEST_RETURN_CEILING: std::time::Duration = std::time::Duration::from_secs(2);
    /// SQLite's text for a BEGIN issued inside an open transaction.
    const MSG_NESTED_BEGIN: &str = "cannot start a transaction within a transaction";

    /// Open an unarmed file SQLite handle with a 5 s `busy_timeout` for
    /// out-of-band lib tests (`#10091` / `#10408`).
    pub(crate) fn open_unarmed_for_test(path: &Path) -> Connection {
        let conn = Connection::open(path).expect("open file database");
        conn.pragma_update(None, PRAGMA_BUSY_TIMEOUT, NOWAIT_TEST_BUSY_TIMEOUT_MS)
            .expect("set busy_timeout");
        conn
    }

    /// A file database (two connections can contend for its write lock) with
    /// the `txn_test_conn` table and a known `busy_timeout`.
    fn nowait_test_conn(path: &Path) -> Connection {
        let conn = open_unarmed_for_test(path);
        conn.execute_batch("CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY)")
            .expect("create t");
        conn
    }

    fn busy_timeout_ms(conn: &Connection) -> i64 {
        conn.pragma_query_value(None, PRAGMA_BUSY_TIMEOUT, |r| r.get(0))
            .expect("read busy_timeout")
    }

    #[test]
    fn nowait_write_txn_commit_persists_and_restores_busy_timeout_8707() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let conn = nowait_test_conn(&tmp.path().join("nowait.db"));
        let probe = NoWaitWriteTxn::try_begin(&conn)
            .expect("try_begin")
            .expect("nothing holds the lock");
        assert!(!conn.is_autocommit(), "the guard holds an open transaction");
        assert_eq!(busy_timeout_ms(&conn), NOWAIT_TEST_BUSY_TIMEOUT_MS);
        conn.execute("INSERT INTO t (id) VALUES (1)", [])
            .expect("insert");
        probe.commit().expect("commit");
        assert!(conn.is_autocommit(), "COMMIT must restore autocommit");
        assert_eq!(row_count(&conn), 1, "committed row must survive");
    }

    /// Code F1 (#8707): a panic inside the guarded scope rolls back, leaves
    /// the connection in autocommit and keeps the restored busy_timeout.
    #[test]
    fn nowait_write_txn_rolls_back_on_panic_unwind_8707() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let conn = nowait_test_conn(&tmp.path().join("nowait.db"));
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _probe = NoWaitWriteTxn::try_begin(&conn)
                .expect("try_begin")
                .expect("nothing holds the lock");
            conn.execute("INSERT INTO t (id) VALUES (1)", [])
                .expect("partial write");
            panic!("#8707: injected panic inside the no-wait transaction");
        }));
        assert!(unwound.is_err(), "the injected panic must have unwound");
        assert!(conn.is_autocommit(), "the unwind left the transaction open");
        assert_eq!(row_count(&conn), 0, "the partial write survived the unwind");
        assert_eq!(busy_timeout_ms(&conn), NOWAIT_TEST_BUSY_TIMEOUT_MS);
    }

    /// Another connection holds the write lock: `Ok(None)` at once, nothing
    /// opened on the prober, busy_timeout restored.
    #[test]
    fn nowait_write_txn_is_none_while_another_connection_writes_8707() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("nowait.db");
        let holder = nowait_test_conn(&path);
        let prober = nowait_test_conn(&path);
        let held = WriteTxn::begin(&holder).expect("holder BEGIN IMMEDIATE");
        let started = std::time::Instant::now();
        let probe = NoWaitWriteTxn::try_begin(&prober).expect("busy is not an error");
        let elapsed = started.elapsed();
        assert!(probe.is_none(), "the lock is held by another connection");
        assert!(elapsed < NOWAIT_TEST_RETURN_CEILING, "waited {elapsed:?}");
        assert!(prober.is_autocommit(), "a refused BEGIN opened nothing");
        assert_eq!(busy_timeout_ms(&prober), NOWAIT_TEST_BUSY_TIMEOUT_MS);
        held.rollback();
    }

    /// Code F4 (#8707): a BEGIN failure other than BUSY / LOCKED (here a
    /// nested BEGIN) is `Err` with SQLite's exact text, constructs no guard,
    /// leaves the outer transaction alone and restores busy_timeout.
    #[test]
    fn nowait_write_txn_nested_begin_is_err_and_restores_busy_timeout_8707() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let conn = nowait_test_conn(&tmp.path().join("nowait.db"));
        let outer = WriteTxn::begin(&conn).expect("outer BEGIN");
        let error = NoWaitWriteTxn::try_begin(&conn).map_or_else(
            |e| e.to_string(),
            |guard| format!("unexpected Ok(is_some={})", guard.is_some()),
        );
        assert_eq!(error, MSG_NESTED_BEGIN);
        assert!(
            !conn.is_autocommit(),
            "the outer transaction must stay open"
        );
        assert_eq!(busy_timeout_ms(&conn), NOWAIT_TEST_BUSY_TIMEOUT_MS);
        outer.rollback();
        assert!(conn.is_autocommit());
    }

    #[test]
    fn ensure_autocommit_is_a_no_op_on_a_clean_connection() {
        let conn = txn_test_conn();
        assert!(
            !ensure_autocommit(&conn).expect("clean sweep"),
            "a connection already in autocommit must report nothing to do"
        );
        assert!(conn.is_autocommit());
    }

    /// The mutex-boundary sweep must clear a transaction the substrate did NOT
    /// open through [`WriteTxn`] — a future call site, or code this crate does
    /// not own. This is the defense-in-depth half of #3163.
    #[test]
    fn ensure_autocommit_rolls_back_an_unguarded_transaction() {
        let conn = txn_test_conn();
        conn.execute_batch(SQL_BEGIN_IMMEDIATE)
            .expect("raw BEGIN, deliberately unguarded");
        conn.execute("INSERT INTO t (id) VALUES (1)", [])
            .expect("partial write");

        assert!(
            ensure_autocommit(&conn).expect("sweep must succeed"),
            "the sweep must REPORT that it found and rolled back a transaction"
        );
        assert!(conn.is_autocommit(), "the connection must be usable again");
        assert_eq!(
            row_count(&conn),
            0,
            "the unguarded write must be rolled back"
        );
    }

    /// Structural pin (#3211 Fable gate): after #3115 landed `delete` /
    /// `archive_by_ids` with raw `execute_batch(SQL_BEGIN_IMMEDIATE)`, the
    /// "zero raw BEGINs outside connection.rs" claim was already false at
    /// the tip. Allow-list `connection.rs` (the primitive), `cli/backup.rs`
    /// (self-terminating exclusive-lock probe), and `handlers/transport.rs`
    /// (`db_op` sweep tests that *must* open an unguarded BEGIN).
    #[test]
    fn no_raw_sql_begin_immediate_outside_allowlisted_sites_3163() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let allow = [
            "storage/connection.rs",
            "cli/backup.rs",
            "handlers/transport.rs",
        ];
        let mut hits = Vec::new();
        fn walk(
            dir: &std::path::Path,
            hits: &mut Vec<String>,
            allow: &[&str],
            root: &std::path::Path,
        ) {
            let Ok(rd) = std::fs::read_dir(dir) else {
                return;
            };
            for ent in rd.flatten() {
                let path = ent.path();
                if path.is_dir() {
                    walk(&path, hits, allow, root);
                    continue;
                }
                if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                    continue;
                }
                let rel = path
                    .strip_prefix(root)
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_default();
                if allow.iter().any(|a| rel == *a) {
                    continue;
                }
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                for (i, line) in text.lines().enumerate() {
                    if line.contains("execute_batch")
                        && (line.contains("SQL_BEGIN_IMMEDIATE")
                            || line.contains("SQL_BEGIN_EXCLUSIVE"))
                    {
                        hits.push(format!("{rel}:{}:{line}", i + 1));
                    }
                }
            }
        }
        walk(&root, &mut hits, &allow, &root);
        assert!(
            hits.is_empty(),
            "raw execute_batch(SQL_BEGIN_*) outside allow-listed sites (#3163):\n{}",
            hits.join("\n")
        );
        // #5461: the DEFERRED verb constant was removed by #5084, so the walk
        // above can no longer match it. The primitive file is allow-listed, so
        // pin its absence directly; the needle is split so this test does not
        // match itself.
        let own = std::fs::read_to_string(root.join("storage/connection.rs"))
            .expect("read storage/connection.rs");
        let needle = ["SQL_BEGIN_", "DEFERRED"].concat();
        assert!(
            !own.contains(&needle),
            "{needle} was removed by #5084; re-introducing a DEFERRED transaction \
             verb needs a fresh allowlist decision (#3163, #5084, #5461)"
        );
    }

    #[test]
    fn check_trigger_rejects_bad_tier_insert() {
        // R1-M2 trigger contract: a write that violates the closed-set
        // CHECK on memories.tier must surface as an error. This test
        // exercises the trigger's actual rejection branch, not just the
        // install. We bypass the validator by writing directly with
        // rusqlite::execute so the trigger is the only thing standing
        // between the bad row and persistence.
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let conn = open(tmp.path()).expect("open");
        let now = chrono::Utc::now().to_rfc3339();
        let res = conn.execute(
            "INSERT INTO memories \
             (id, tier, namespace, title, content, tags, priority, confidence, \
              source, access_count, created_at, updated_at, metadata, reflection_depth) \
             VALUES (?1, 'NOT_A_TIER', 'test', 't', 'c', '[]', 5, 1.0, \
                     'src', 0, ?2, ?2, '{}', 0)",
            rusqlite::params!["bad-tier-id", now],
        );
        assert!(
            res.is_err(),
            "INSERT with bad tier must be rejected by R1-M2 trigger"
        );
    }

    /// Wave-1 S1 pin: passphrase-set + non-sqlcipher build must NOT
    /// silently open a plaintext DB.
    #[cfg(not(feature = "sqlcipher"))]
    #[test]
    fn passphrase_set_on_non_sqlcipher_refuses_open_s1() {
        if crate::config::run_env_isolated_child_or_spawn(
            "storage::connection::tests::passphrase_set_on_non_sqlcipher_refuses_open_s1",
        ) {
            return;
        }
        let _lock = crate::test_support::env_lock();
        let guard = crate::test_support::EnvGuard::capture(ENV_DB_PASSPHRASE);
        guard.set("s1-test-passphrase");
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let err = open(tmp.path()).expect_err("passphrase + non-sqlcipher must refuse");
        let msg = err.to_string();
        assert!(
            msg.contains("sqlcipher"),
            "refusal must name sqlcipher: {msg}"
        );
        assert!(
            msg.contains("AI_MEMORY_DB_PASSPHRASE") || msg.contains("passphrase"),
            "refusal must name the passphrase request: {msg}"
        );
    }

    /// Wave-2 B3: ENCRYPT_AT_REST on a non-sqlcipher build must OPEN —
    /// it is app-level ChaCha, not a SQLCipher request.
    #[cfg(not(feature = "sqlcipher"))]
    #[test]
    fn encrypt_at_rest_on_non_sqlcipher_opens_s1() {
        if crate::config::run_env_isolated_child_or_spawn(
            "storage::connection::tests::encrypt_at_rest_on_non_sqlcipher_opens_s1",
        ) {
            return;
        }
        let _lock = crate::test_support::env_lock();
        let guard = crate::test_support::EnvGuard::capture(crate::encryption::ENV_ENCRYPT_AT_REST);
        guard.set("1");
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        open(tmp.path())
            .expect("ENCRYPT_AT_REST + non-sqlcipher must open (ChaCha, not SQLCipher)");
        refuse_at_rest_requested_without_sqlcipher()
            .expect("ChaCha opt-in is not a sqlcipher request");
    }

    #[cfg(not(feature = "sqlcipher"))]
    #[test]
    fn refuse_helper_is_ok_when_at_rest_not_requested_s1() {
        if crate::config::run_env_isolated_child_or_spawn(
            "storage::connection::tests::refuse_helper_is_ok_when_at_rest_not_requested_s1",
        ) {
            return;
        }
        let _lock = crate::test_support::env_lock();
        let p = crate::test_support::EnvGuard::capture(ENV_DB_PASSPHRASE);
        let e = crate::test_support::EnvGuard::capture(crate::encryption::ENV_ENCRYPT_AT_REST);
        p.unset();
        e.unset();
        refuse_at_rest_requested_without_sqlcipher()
            .expect("default plaintext standalone must still boot");
    }

    /// B11 pin: a `set_db_passphrase` seed that is RAII-reset must not
    /// poison a later store-open in the same process. The S1 gate must
    /// still fire *while* the seed is live (do not weaken the gate).
    #[cfg(not(feature = "sqlcipher"))]
    #[test]
    fn db_passphrase_test_reset_does_not_poison_later_open_b11() {
        // #3539 — ONE window for the whole body: the env var stays cleared
        // and no other test can open sqlite while the seed below is live.
        let iso = crate::test_support::PassphraseEnvIsolation::enter();
        {
            let _pass = DbPassphraseGuard::enter(&iso);
            set_db_passphrase("b11-poison-probe".into()).expect("first seed");
            assert!(
                passphrase_requested(),
                "live seed must be visible to the S1 gate"
            );
            refuse_at_rest_requested_without_sqlcipher()
                .expect_err("seeded passphrase must still trip the S1 gate");
            assert!(
                set_db_passphrase("other".into()).is_err(),
                "first-writer-wins must still refuse a second seed"
            );
        }
        assert!(
            !passphrase_requested(),
            "RAII Drop must clear the test-only slot"
        );
        refuse_at_rest_requested_without_sqlcipher()
            .expect("cleared passphrase must not trip the S1 gate");
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        open(tmp.path()).expect("store-open after reset must succeed on non-sqlcipher");
    }
}
