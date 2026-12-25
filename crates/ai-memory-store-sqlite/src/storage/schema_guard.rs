// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #2445 — the schema DOWNGRADE guard.
//!
//! # The defect this closes
//!
//! Both migrate entrypoints treated "database newer than binary" as
//! "nothing to do" — `if version >= CURRENT_SCHEMA_VERSION { return Ok(()) }`
//! in [`crate::storage::migrations::migrate`] and in
//! `PostgresStore::migrate_locked`. An OLDER binary therefore opened a NEWER
//! database silently and proceeded to WRITE it: reading columns that moved,
//! ignoring columns it does not know, and violating invariants the newer
//! migrations established. `docs/production-deployment.md` promised a refusal
//! that did not exist — twice, once *inside the rollback runbook itself*.
//!
//! Rollback is the second half of every canary deployment, so this is among
//! the most-exercised paths in fleet operations. A newer schema written by an
//! older binary is exactly the silent-corruption class the north-star
//! directive prohibits.
//!
//! # The disposition, and why it is not simply "refuse"
//!
//! The 5-agent adversarial vote on this design (decision memory
//! `4c4789ac`, 5/5 APPROVE-WITH-CHANGES) overturned the first draft's
//! refuse-to-OPEN posture. `db::open` is the funnel for the operator's
//! EGRESS and DIAGNOSTIC verbs too — `backup`, `boot`, `doctor`. A guard
//! whose observable effect is "you may not back up your durable text, and
//! you may not find out why" INVERTS the north star it is meant to serve:
//! the memory TEXT is the source of truth, and the schema shape is a
//! derived, regenerable property of it.
//!
//! So the disposition is **refuse WRITES, preserve EGRESS**:
//!
//! * every path that can MUTATE the database refuses with
//!   [`SchemaAheadOfBinary`], BEFORE any bootstrap DDL is replayed;
//! * `backup` always opens through [`crate::db::open_unmigrated`] (it never
//!   migrates, #4207) and so still produces a snapshot;
//! * `boot` and `doctor` catch the typed error and report the schema drift
//!   instead of dying with an opaque open failure.
//!
//! # Fail-closed on an UNREADABLE stamp
//!
//! [`SchemaStamp`] is deliberately tri-state. A stamp that cannot be READ is
//! NOT the same as a fresh database, and coercing the two together is the
//! more dangerous of the two errors: [`crate::storage::migrations::migrate`]
//! gates its pre-migration safety snapshot on `version > 0`, so an
//! unreadable stamp coerced to `0` replays the entire v1 → tip ladder over a
//! POPULATED database *with the safety snapshot suppressed*. The probe
//! therefore distinguishes "the `schema_version` relation is absent" (a
//! genuinely fresh database — proceed) from "the relation is there but the
//! read failed" (refuse). The probe runs after `busy_timeout` is in force so
//! ordinary write-lock contention is retried rather than misread as damage.
//!
//! # The escape hatch
//!
//! [`ENV_ALLOW_SCHEMA_AHEAD`] takes the EXACT observed version, never a
//! boolean. A boolean gets pasted into a systemd unit during one incident and
//! then silently permits every future downgrade forever; an exact-version
//! hatch self-expires the moment the database moves again, and it is
//! greppable in a fleet audit. A malformed or mismatched value fails CLOSED
//! (the #131 FBL-14 rule: an unrecognised token must never widen).
//!
//! Crucially, the hatch does NOT re-enter the ladder or replay the bootstrap
//! DDL — it hands back the database as-is. Replaying an old binary's
//! `CREATE … IF NOT EXISTS` set over a newer database is the #2424 class and
//! is precisely the window this guard exists to close; a hatch that reopened
//! it would be worse than no guard at all.
//!
//! The hatch is registered in [`crate::security_profile`] so an `asi-hard`
//! deployment cannot be started with it set.

mod behind_and_provenance;

pub use self::behind_and_provenance::{ProvenanceReadFault, classify_provenance_read_error};
pub use self::behind_and_provenance::{
    SCHEMA_BEHIND_READ_ONLY_REFUSAL, SchemaBehindReadOnly, schema_behind_read_only,
    schema_behind_repair_clause,
};

/// Env var naming the EXACT observed schema version an operator has
/// consciously authorised this older binary to open. See the module docs for
/// why this is an exact version rather than a boolean.
pub use crate::models::vocab::ENV_ALLOW_SCHEMA_AHEAD;

/// Tracing target for downgrade-guard events. A refused open cannot write a
/// `signed_events` row — `signed_events` is one of the tables whose shape the
/// guard is protecting — so this log line is the ONLY observability channel a
/// locked-out node has. Operators shipping logs off-box (`AI_MEMORY_LOG_SINK`)
/// get the refusal in their SIEM; nothing lands in the database.
pub use crate::models::vocab::SCHEMA_GUARD_TRACE_TARGET as TRACE_TARGET;

pub use crate::store::sal_schema::{
    BACKEND_POSTGRES, BACKEND_SQLITE, COPY_SELECTOR_POSTGRES, COPY_SELECTOR_SQLITE,
    SchemaAheadOfBinary, SchemaStamp, SchemaStampZeroed, SchemaVersionPoisoned,
};

// `impl SchemaStamp::operable_version` and `render_zeroed` moved to `ai_memory_sal::sal_schema` (#10749 Wave 3).

/// v1.0.0 #2564 — the typed refusal for a ZEROED (or negative, or deleted)
/// schema stamp on a populated database.
///
/// Deliberately a separate type from [`SchemaAheadOfBinary`]: the two failures
/// need opposite operator actions (that one says "run a newer binary"; this one
/// says "your stamp row was destroyed — restore it or restore a snapshot"), and
/// the diagnostic verbs downcast on the concrete type to say which.
/// Render the operator-facing refusal for a zeroed / negative stamp.
/// v1.0.0 #2564 — recover the zeroed-stamp verdict from an `anyhow` chain, the
/// [`schema_ahead_of`] twin, so `boot` / `doctor` / `backup` can report the
/// drift instead of dying with an opaque open failure.
#[must_use]
pub fn schema_stamp_zeroed(err: &anyhow::Error) -> Option<&SchemaStampZeroed> {
    err.downcast_ref::<SchemaStampZeroed>()
}

pub use crate::store::sal_schema::render_schema_ahead as render;
pub use crate::store::sal_schema::{assert_schema_not_poisoned, evaluate_schema_guard as evaluate};

/// v1.0.0 #2445 — recover the typed verdict from an `anyhow` chain.
///
/// `db::open` returns `anyhow::Result`, so the diagnostic verbs that must keep
/// working against a schema-ahead database (`boot`, `doctor`) and the egress
/// verb that must keep working (`backup`) use this to tell "the database is
/// newer than me" apart from "the database is unreachable" — a distinction the
/// operator staring at the message needs and an opaque open failure destroys.
#[must_use]
pub fn schema_ahead_of(err: &anyhow::Error) -> Option<&SchemaAheadOfBinary> {
    err.downcast_ref::<SchemaAheadOfBinary>()
}

/// v1.0.0 #5035 — the target label every LIFETIME refusal renders in place of
/// the database path. The open-time refusal names the file because the
/// operator who ran the verb owns it; a per-write refusal reaches remote MCP /
/// HTTP callers, so the path goes to the operator WARN line only (ERRORS-12:
/// the caller learns the condition and the remedy, never host layout).
pub use crate::models::vocab::LIVE_TARGET_LABEL;

pub use crate::store::sal_schema::live_write_verdict;

/// v1.0.0 #5035 — the SQLite lifetime write gate, called from
/// [`crate::storage::record_stop::gate_storage_conn`] (the funnel every
/// mutating `db::` write and the MCP `tools/call` fence already pass).
///
/// One cached single-row read of `schema_version` per gated write. A read
/// that cannot complete (absent relation on a partial-schema fixture, a
/// transient I/O fault) is NOT a refusal: the open-time guard owns the
/// unreadable-stamp disposition (#2445/#2564), and a database that cannot
/// answer this read fails the write's own statements on the same connection.
/// The gate refuses only on the positive fact that the schema is ahead.
///
/// # Errors
///
/// [`crate::storage::StorageError::SchemaAheadOfBinary`] when the recorded
/// version moved past this binary's tip after the connection was opened and
/// no exact-version hatch authorises it.
pub fn gate_live_sqlite_write(
    conn: &rusqlite::Connection,
) -> Result<(), crate::storage::StorageError> {
    let supported = crate::storage::migrations::current_schema_version();
    let observed: i64 = match conn
        .prepare_cached(crate::storage::migrations::SELECT_SCHEMA_VERSION_SQL)
        .and_then(|mut stmt| stmt.query_row([], |r| r.get(0)))
    {
        Ok(v) => v,
        Err(rusqlite::Error::SqliteFailure(_, Some(ref msg))) if msg.contains("no such table") => {
            // STD2-P1-1 (#10830) — fail closed if `schema_version` was dropped
            // while `memories` exists; only defer on a partial-schema fixture
            // that has no `memories` table.
            let memories_exists = conn
                .prepare_cached(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'memories' LIMIT 1",
                )
                .and_then(|mut stmt| {
                    use rusqlite::OptionalExtension as _;
                    stmt.query_row([], |_| Ok(())).optional().map(|o| o.is_some())
                });
            match memories_exists {
                Ok(false) => {
                    tracing::debug!(
                        target: TRACE_TARGET,
                        error = %msg,
                        "schema lifetime gate: schema_version table absent on partial fixture without memories; deferring"
                    );
                    return Ok(());
                }
                Ok(true) => {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        error = %msg,
                        db = conn.path().unwrap_or(":memory:"),
                        "schema lifetime gate: schema_version table dropped while memories table exists; refusing write fail-closed (#10830)"
                    );
                    0
                }
                Err(probe_err) => {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        error = %probe_err,
                        db = conn.path().unwrap_or(":memory:"),
                        "schema lifetime gate failed to probe sqlite_master after missing schema_version; refusing write fail-closed (#10830)"
                    );
                    return Err(crate::storage::StorageError::RecordStopIndeterminate {
                        reason: format!(
                            "schema lifetime gate failed to probe memories table after missing schema_version: {probe_err}"
                        ),
                    });
                }
            }
        }
        Err(e) => {
            tracing::warn!(
                target: TRACE_TARGET,
                error = %e,
                db = conn.path().unwrap_or(":memory:"),
                "schema lifetime gate failed to read schema_version; refusing write fail-closed (#5035)"
            );
            return Err(crate::storage::StorageError::RecordStopIndeterminate {
                reason: format!("schema lifetime gate failed to read schema_version: {e}"),
            });
        }
    };
    live_write_verdict(observed, supported, BACKEND_SQLITE).map_err(|refusal| {
        tracing::warn!(
            target: TRACE_TARGET,
            observed,
            supported,
            db = conn.path().unwrap_or(":memory:"),
            "schema-downgrade guard REFUSED a write on an already-open connection — \
             the database schema moved ahead of this binary after open (#5035)"
        );
        crate::storage::StorageError::SchemaAheadOfBinary {
            detail: refusal.detail,
        }
    })
}

/// v1.0.0 #2555 — the typed refusal for a POISONED `schema_version` ledger: a
/// stamp ABOVE [`crate::storage::migrations::MAX_SCHEMA_VERSION`], the absolute
/// ceiling no real migration ladder can reach.
///
/// Deliberately a SEPARATE type from [`SchemaAheadOfBinary`] (the plausible
/// newer-schema downgrade the #2445 guard handles) for the same reason
/// [`SchemaStampZeroed`] is: the two failures need DIFFERENT operator actions.
/// `impl SchemaVersionPoisoned` and its renderer now live in
/// `ai_memory_sal::sal_schema` (`#10749` Wave 3).

/// v1.0.0 #2555 — recover the poisoned-ledger verdict from an `anyhow` chain,
/// the [`schema_ahead_of`] / [`schema_stamp_zeroed`] twin, so `boot` / `doctor`
/// / `backup` report the poison by name (and point at the repair verb) instead
/// of dying with an opaque open failure.
#[must_use]
pub fn schema_version_poisoned(err: &anyhow::Error) -> Option<&SchemaVersionPoisoned> {
    err.downcast_ref::<SchemaVersionPoisoned>()
}

/// Shared serialisation for tests that mutate [`ENV_ALLOW_SCHEMA_AHEAD`] —
/// process-wide state, so every in-crate test that touches it must take the
/// SAME lock or the mutations race.
#[cfg(any(test, feature = "test-support"))]
pub fn test_env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Run `f` with the schema-ahead hatch set to `value` (or removed) under the
/// shared env lock, then remove it. The one in-crate hatch mutator, so a
/// test elsewhere in the lib binary never mutates the env itself (#3475).
#[cfg(any(test, feature = "test-support"))]
pub fn with_hatch<T>(value: Option<&str>, f: impl FnOnce() -> T) -> T {
    let _g = test_env_lock();
    // SAFETY: process-wide env mutation, serialised by `_g`.
    #[allow(unsafe_code)]
    unsafe {
        match value {
            Some(v) => std::env::set_var(ENV_ALLOW_SCHEMA_AHEAD, v),
            None => std::env::remove_var(ENV_ALLOW_SCHEMA_AHEAD),
        }
    }
    let out = f();
    // SAFETY: as above.
    #[allow(unsafe_code)]
    unsafe {
        std::env::remove_var(ENV_ALLOW_SCHEMA_AHEAD)
    };
    out
}

#[cfg(any(test, feature = "test-support"))]
mod schema_guard_tests;
