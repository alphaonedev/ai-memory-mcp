// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L1 record-stop flag registry, sqlite state reader, and write-plane gate
//! (`#10749` Wave 5-2).
//!
//! Lifted from `src/storage/record_stop.rs` so L1 modules (`governance`,
//! `signed_events`) enforce the exact same per-DB record-stop flag, flat
//! audit-trail latch (`#4465`), and live schema-ahead check (`#5035`) without
//! importing upward into `crate::storage`. `crate::storage::record_stop`
//! re-exports every public type and helper and maps [`WriteGateError`] to
//! `crate::storage::StorageError`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use anyhow::{Context, Result};

use super::SIGNED_EVENTS_TRACE_TARGET;
use super::event_types;
pub use crate::models::record_stop_consts::SCOPE_RECORD_PLANE;

/// #10646 (`G-02` Wave 2A) — extended stop scope that freezes BOTH the
/// mutating record plane AND the caller read plane (`get`/`list`/`search`/
/// `recall`), while keeping admin/operator rewind & record-stop control
/// routes accessible.
pub const SCOPE_RECORD_AND_READ_PLANE: &str = "record-and-read-plane";

/// Wire JSON field name for the optional read-freeze flag (#10646 `G-02`).
pub const FREEZE_READS_FIELD: &str = "freeze_reads";

/// Returns `true` when `scope` requests read-plane freeze in addition to
/// the write-plane stop.
#[must_use]
pub fn scope_freezes_reads(scope: &str) -> bool {
    scope == SCOPE_RECORD_AND_READ_PLANE
}

/// Typed L1 write-plane refusal returned by [`gate_l1_write_conn`].
///
/// Mirrors the record-stop / audit-trail / schema-ahead variants of
/// `crate::storage::StorageError` so L1 callers (`governance::agent_action`,
/// `signed_events::checkpoint_sql`) and L3 `crate::storage::record_stop` share
/// one gate without an L1 -> L3 upward edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteGateError {
    /// Operator-engaged record-plane (or read-and-record-plane) stop (#1955).
    RecordStopped { issued_by: String, scope: String },
    /// Stop state or schema version could not be read — fail closed (#3877).
    RecordStopIndeterminate { reason: String },
    /// Database schema moved ahead of this binary after open (#5035).
    SchemaAheadOfBinary { detail: String },
    /// Flat audit trail failed under `AI_MEMORY_REQUIRE_AUDIT_TRAIL` (#4400/#4465).
    AuditTrailUnavailable { reason: String },
}

impl std::fmt::Display for WriteGateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RecordStopped { issued_by, scope } => write!(
                f,
                "substrate record plane stopped by {issued_by} (scope={scope}); \
                 mutating operations refused until resume"
            ),
            Self::RecordStopIndeterminate { reason } => write!(
                f,
                "substrate record-stop state could not be read (fail-closed; \
                 mutating operation refused, retry): {reason}"
            ),
            Self::SchemaAheadOfBinary { detail } => f.write_str(detail),
            Self::AuditTrailUnavailable { reason } => f.write_str(reason),
        }
    }
}

impl std::error::Error for WriteGateError {}

/// Metadata backing a live refusal — who engaged the stop and over what
/// scope. Read only on the (cold) refusal path.
#[derive(Debug, Clone, Default)]
struct StopMeta {
    issued_by: String,
    scope: String,
}

/// Shared, cheap-to-clone cache of the record-stop state. The
/// [`AtomicBool`] is the hot-path read; the [`Mutex`] is consulted only
/// when building a refusal.
#[derive(Debug, Clone, Default)]
pub struct RecordStopFlag(Arc<RecordStopInner>);

#[derive(Debug, Default)]
struct RecordStopInner {
    stopped: AtomicBool,
    reads_frozen: AtomicBool,
    meta: Mutex<StopMeta>,
}

/// A point-in-time view of the record-stop state, for the CLI/status
/// surface.
#[derive(Debug, Clone)]
pub struct RecordStopStatus {
    /// `true` when the record plane is stopped (mutations refuse).
    pub stopped: bool,
    /// `true` when caller reads (`get`/`list`/`search`/`recall`) are also
    /// frozen (#10646 `G-02`). Always `false` when `stopped` is `false`.
    pub freeze_reads: bool,
    /// The principal that engaged the current stop (empty when running).
    pub issued_by: String,
    /// The governed scope ([`SCOPE_RECORD_PLANE`] or
    /// [`SCOPE_RECORD_AND_READ_PLANE`]).
    pub scope: String,
}

impl RecordStopFlag {
    /// `true` when the record plane is currently stopped.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.0.stopped.load(Ordering::Acquire)
    }

    /// `true` when caller reads are currently frozen (#10646 `G-02`).
    #[must_use]
    pub fn is_reads_frozen(&self) -> bool {
        self.0.reads_frozen.load(Ordering::Acquire)
    }

    /// Flip the cache to STOPPED and record who/scope for the refusal
    /// message. Does NOT persist — the caller emits the signed
    /// attestation. Sets `reads_frozen` when `scope` is
    /// [`SCOPE_RECORD_AND_READ_PLANE`].
    pub fn engage(&self, issued_by: &str, scope: &str) {
        self.engage_with_freeze(issued_by, scope, scope_freezes_reads(scope));
    }

    /// Flip the cache to STOPPED with an explicit `freeze_reads` flag.
    pub fn engage_with_freeze(&self, issued_by: &str, scope: &str, freeze_reads: bool) {
        {
            let mut meta = self.lock_meta();
            meta.issued_by = issued_by.to_string();
            meta.scope = if freeze_reads && scope == SCOPE_RECORD_PLANE {
                SCOPE_RECORD_AND_READ_PLANE.to_string()
            } else {
                scope.to_string()
            };
        }
        self.0.reads_frozen.store(freeze_reads, Ordering::Release);
        self.0.stopped.store(true, Ordering::Release);
    }

    /// Flip the cache back to RUNNING (also clears any read-freeze).
    pub fn release(&self) {
        self.0.stopped.store(false, Ordering::Release);
        self.0.reads_frozen.store(false, Ordering::Release);
        self.lock_meta().issued_by.clear();
    }

    /// Apply a derived [`RecordStopStatus`] to the cache (used when
    /// seeding from the audit chain on open).
    pub(crate) fn apply(&self, status: &RecordStopStatus) {
        if status.stopped {
            self.engage_with_freeze(&status.issued_by, &status.scope, status.freeze_reads);
        } else {
            self.release();
        }
    }

    fn lock_meta(&self) -> std::sync::MutexGuard<'_, StopMeta> {
        self.0
            .meta
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The refusal descriptor `(issued_by, scope)` when the plane is
    /// stopped, else `None`.
    #[must_use]
    pub(crate) fn stop_refusal(&self) -> Option<(String, String)> {
        if self.is_stopped() {
            let meta = self.lock_meta();
            let scope = if meta.scope.is_empty() {
                SCOPE_RECORD_PLANE.to_string()
            } else {
                meta.scope.clone()
            };
            Some((meta.issued_by.clone(), scope))
        } else {
            None
        }
    }

    /// The refusal descriptor `(issued_by, scope)` when caller reads are
    /// frozen (#10646 `G-02`), else `None`.
    #[must_use]
    pub(crate) fn read_freeze_refusal(&self) -> Option<(String, String)> {
        if self.is_stopped() && self.is_reads_frozen() {
            let meta = self.lock_meta();
            let scope = if meta.scope.is_empty() {
                SCOPE_RECORD_AND_READ_PLANE.to_string()
            } else {
                meta.scope.clone()
            };
            Some((meta.issued_by.clone(), scope))
        } else {
            None
        }
    }

    /// A [`RecordStopStatus`] snapshot of the cache.
    #[must_use]
    pub fn status(&self) -> RecordStopStatus {
        let stopped = self.is_stopped();
        let freeze_reads = stopped && self.is_reads_frozen();
        let meta = self.lock_meta();
        RecordStopStatus {
            stopped,
            freeze_reads,
            issued_by: meta.issued_by.clone(),
            scope: if meta.scope.is_empty() {
                SCOPE_RECORD_PLANE.to_string()
            } else {
                meta.scope.clone()
            },
        }
    }
}

/// L3-registered `#5035` live schema-ahead check installed on connection open /
/// storage gate entry so L1 write gates enforce schema-ahead parity without
/// importing upward into `crate::storage::schema_guard`.
type LiveSchemaGateFn = fn(&rusqlite::Connection) -> std::result::Result<(), WriteGateError>;

#[derive(Default)]
struct SqliteGateRegistry {
    flags: HashMap<PathBuf, RecordStopFlag>,
    live_schema_gate: Option<LiveSchemaGateFn>,
}

/// Per-DB-path record-stop flags (and L3-registered `#5035` schema gate) for
/// the sqlite funnel. Keyed by the DB file path so the SAL adapter, the
/// MCP-direct `db::` path, the CLI, and L1 emitters share one truth for a
/// given DB while distinct DBs never cross-contaminate.
static SQLITE_FLAGS: LazyLock<Mutex<SqliteGateRegistry>> =
    LazyLock::new(|| Mutex::new(SqliteGateRegistry::default()));

/// Register the L3 `#5035` live schema-ahead check (idempotent).
pub(crate) fn register_live_schema_gate(gate: LiveSchemaGateFn) {
    let mut reg = flag_registry();
    if reg.live_schema_gate.is_none() {
        reg.live_schema_gate = Some(gate);
    }
}

/// Resolve a stable registry key for a `Connection`: the DB file path
/// when it has one, else a per-`Connection` sentinel (in-memory DBs) so
/// two in-memory connections in one process do not collide.
pub(crate) fn conn_key(conn: &rusqlite::Connection) -> PathBuf {
    match conn.path() {
        Some(p) if !p.is_empty() && p != ":memory:" => PathBuf::from(p),
        _ => PathBuf::from(format!("mem:{:p}", std::ptr::from_ref(conn))),
    }
}

fn flag_registry() -> std::sync::MutexGuard<'static, SqliteGateRegistry> {
    SQLITE_FLAGS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Fetch (get-or-create) the flag for a DB path without seeding it from
/// the audit chain — a never-touched DB defaults to RUNNING.
pub(crate) fn flag_for_key(key: &Path) -> RecordStopFlag {
    let mut reg = flag_registry();
    reg.flags.entry(key.to_path_buf()).or_default().clone()
}

/// Returns `true` when `key` already has a seeded entry in [`SQLITE_FLAGS`].
pub(crate) fn is_key_seeded(key: &Path) -> bool {
    flag_registry().flags.contains_key(key)
}

/// Seed (or re-seed) the flag for `conn`'s DB from the audit chain.
///
/// # Errors
/// Propagates the `signed_events` read error.
pub fn seed_from_conn(conn: &rusqlite::Connection) -> Result<()> {
    let status = read_state_sqlite(conn)?;
    let key = conn_key(conn);
    flag_for_key(&key).apply(&status);
    Ok(())
}

/// Derive the current record-stop state from the sqlite `signed_events`
/// chain: the latest (highest-`sequence`) stop/resume event wins.
///
/// # Errors
/// Propagates the underlying `rusqlite` error if the query fails.
pub fn read_state_sqlite(conn: &rusqlite::Connection) -> Result<RecordStopStatus> {
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT event_type, agent_id FROM signed_events \
             WHERE event_type IN (?1, ?2, ?3) \
             ORDER BY sequence DESC, rowid DESC LIMIT 1",
            rusqlite::params![
                event_types::SUBSTRATE_RECORD_STOP,
                event_types::SUBSTRATE_RECORD_STOP_FREEZE_READS,
                event_types::SUBSTRATE_RECORD_RESUME
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })
        .context("record_stop::read_state_sqlite")?;
    Ok(match row {
        Some((event_type, issued_by))
            if event_type == event_types::SUBSTRATE_RECORD_STOP_FREEZE_READS =>
        {
            RecordStopStatus {
                stopped: true,
                freeze_reads: true,
                issued_by,
                scope: SCOPE_RECORD_AND_READ_PLANE.to_string(),
            }
        }
        Some((event_type, issued_by)) if event_type == event_types::SUBSTRATE_RECORD_STOP => {
            RecordStopStatus {
                stopped: true,
                freeze_reads: false,
                issued_by,
                scope: SCOPE_RECORD_PLANE.to_string(),
            }
        }
        _ => RecordStopStatus {
            stopped: false,
            freeze_reads: false,
            issued_by: String::new(),
            scope: SCOPE_RECORD_PLANE.to_string(),
        },
    })
}

/// Check the per-DB record-stop flag (seeding fail-closed on first touch).
///
/// # Errors
/// Returns [`WriteGateError::RecordStopped`] or
/// [`WriteGateError::RecordStopIndeterminate`].
pub(crate) fn gate_record_stop(
    conn: &rusqlite::Connection,
) -> std::result::Result<(), WriteGateError> {
    let key = conn_key(conn);
    if let Some(flag) = flag_registry().flags.get(&key).cloned() {
        return stop_refusal_result(&flag);
    }
    match read_state_sqlite(conn) {
        Ok(status) => {
            let flag = flag_registry().flags.entry(key).or_default().clone();
            flag.apply(&status);
            stop_refusal_result(&flag)
        }
        Err(e) => {
            crate::metrics::inc_record_stop_gate_indeterminate();
            tracing::warn!(
                target: SIGNED_EVENTS_TRACE_TARGET,
                "record-stop gate could not read the audit chain; FAIL-CLOSED — \
                 refusing this mutating write and re-probing on the next (no state \
                 cached): {e}"
            );
            Err(WriteGateError::RecordStopIndeterminate {
                reason: e.to_string(),
            })
        }
    }
}

/// Check the read-plane freeze flag (#10646 `G-02`), seeding fail-closed on
/// first touch.
///
/// # Errors
/// Returns [`WriteGateError::RecordStopped`] or
/// [`WriteGateError::RecordStopIndeterminate`].
pub(crate) fn gate_read_conn_l1(
    conn: &rusqlite::Connection,
) -> std::result::Result<(), WriteGateError> {
    let key = conn_key(conn);
    if let Some(flag) = flag_registry().flags.get(&key).cloned() {
        return read_freeze_refusal_result(&flag);
    }
    match read_state_sqlite(conn) {
        Ok(status) => {
            let flag = flag_registry().flags.entry(key).or_default().clone();
            flag.apply(&status);
            read_freeze_refusal_result(&flag)
        }
        Err(e) => {
            crate::metrics::inc_record_stop_gate_indeterminate();
            Err(WriteGateError::RecordStopIndeterminate {
                reason: e.to_string(),
            })
        }
    }
}

/// L1 write-plane gate: enforces record-stop (`#1955`/`#3877`), L3-registered
/// live schema-ahead check (`#5035`, failing closed on any database carrying
/// `schema_version` if unregistered), and flat audit-trail latch (`#4465`).
///
/// # Errors
/// Returns [`WriteGateError`] when any of the three controls refuses writes.
pub(crate) fn gate_l1_write_conn(
    conn: &rusqlite::Connection,
) -> std::result::Result<(), WriteGateError> {
    // Bind on its own statement so the `SQLITE_FLAGS` MutexGuard drops BEFORE
    // `gate_record_stop` acquires `flag_registry()` again (no self-deadlock).
    let schema_gate = flag_registry().live_schema_gate;
    gate_l1_write_conn_with_schema_gate(conn, schema_gate)
}

/// Canonical L1 write-plane gate returning `rusqlite::Result<()>` by running
/// [`gate_l1_write_conn`] unconditionally and mapping any refusal via
/// `map_gate_err`.
///
/// # Errors
/// Propagates any [`WriteGateError`] refusal mapped through `map_gate_err`.
pub(crate) fn gate_storage_conn_rusqlite(
    conn: &rusqlite::Connection,
    map_gate_err: fn(WriteGateError) -> rusqlite::Error,
) -> rusqlite::Result<()> {
    gate_l1_write_conn(conn).map_err(map_gate_err)
}

fn gate_l1_write_conn_with_schema_gate(
    conn: &rusqlite::Connection,
    schema_gate: Option<LiveSchemaGateFn>,
) -> std::result::Result<(), WriteGateError> {
    gate_record_stop(conn)?;
    if let Some(schema_gate) = schema_gate {
        schema_gate(conn)?;
    } else {
        // #5035 fail-closed: when the L3 live schema-ahead gate has not been
        // registered yet, probe whether `schema_version` exists on `conn`.
        // Mirrors `schema_guard::gate_live_sqlite_write`'s partial-fixture
        // rule: a minimal test DB with no `schema_version` table defers, while
        // any database carrying `schema_version` (or an unreadable
        // `sqlite_master` probe) fails closed rather than silently admitting a
        // potentially schema-ahead write.
        let has_schema_version: bool = conn
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                 WHERE type = 'table' AND name = 'schema_version')",
            )
            .and_then(|mut stmt| stmt.query_row([], |r| r.get(0)))
            .map_err(|e| WriteGateError::RecordStopIndeterminate {
                reason: format!(
                    "live schema-ahead gate unregistered and sqlite_master probe failed: {e}"
                ),
            })?;
        if has_schema_version {
            return Err(WriteGateError::RecordStopIndeterminate {
                reason: "live schema-ahead gate unregistered on a database carrying \
                         schema_version; refusing write fail-closed (#5035)"
                    .to_string(),
            });
        }
    }
    crate::audit::audit_trail_gate()
        .map_err(|e| WriteGateError::AuditTrailUnavailable { reason: e.reason })
}

/// Map an L1 [`WriteGateError`] to a `rusqlite::Error` through
/// `ToSqlConversionFailure`.
pub(crate) fn write_gate_err_to_rusqlite(e: WriteGateError) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(e))
}

fn read_freeze_refusal_result(flag: &RecordStopFlag) -> std::result::Result<(), WriteGateError> {
    match flag.read_freeze_refusal() {
        Some((issued_by, scope)) => Err(WriteGateError::RecordStopped { issued_by, scope }),
        None => Ok(()),
    }
}

fn stop_refusal_result(flag: &RecordStopFlag) -> std::result::Result<(), WriteGateError> {
    match flag.stop_refusal() {
        Some((issued_by, scope)) => Err(WriteGateError::RecordStopped { issued_by, scope }),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_gate_error_display_covers_every_variant() {
        let stopped = WriteGateError::RecordStopped {
            issued_by: "ai:op".into(),
            scope: SCOPE_RECORD_PLANE.into(),
        };
        assert!(stopped.to_string().contains("ai:op"));
        assert!(stopped.to_string().contains(SCOPE_RECORD_PLANE));

        let indet = WriteGateError::RecordStopIndeterminate {
            reason: "io failure".into(),
        };
        assert!(indet.to_string().contains("io failure"));

        let ahead = WriteGateError::SchemaAheadOfBinary {
            detail: "schema 999 > 109".into(),
        };
        assert_eq!(ahead.to_string(), "schema 999 > 109");

        let audit = WriteGateError::AuditTrailUnavailable {
            reason: "disk full".into(),
        };
        assert_eq!(audit.to_string(), "disk full");
    }

    #[test]
    fn gate_l1_write_conn_rusqlite_wraps_stop_refusal() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let conn = crate::storage::open(&tmp.path().join("gate.db")).expect("open db");
        let key = conn_key(&conn);
        flag_for_key(&key).engage("ai:test-op", SCOPE_RECORD_AND_READ_PLANE);
        let err = gate_storage_conn_rusqlite(&conn, write_gate_err_to_rusqlite)
            .expect_err("engaged stop must refuse");
        assert!(err.to_string().contains("ai:test-op"));
        let read_err = gate_read_conn_l1(&conn).expect_err("read-freeze must refuse");
        assert_eq!(
            read_err,
            WriteGateError::RecordStopped {
                issued_by: "ai:test-op".into(),
                scope: SCOPE_RECORD_AND_READ_PLANE.into(),
            }
        );
        flag_for_key(&key).release();
    }

    #[test]
    fn gate_l1_write_conn_refuses_schema_ahead_when_registered_5035() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let conn = crate::storage::open(&tmp.path().join("ahead.db")).expect("open db");
        let ahead = crate::storage::migrations::current_schema_version() + 1;
        conn.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            rusqlite::params![ahead],
        )
        .expect("stamp ahead schema");
        let err = gate_l1_write_conn(&conn).expect_err("ahead schema must refuse");
        assert!(
            matches!(err, WriteGateError::SchemaAheadOfBinary { .. }),
            "expected SchemaAheadOfBinary, got {err:?}"
        );
    }

    #[test]
    fn gate_l1_write_conn_fails_closed_when_schema_gate_unregistered_5035() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let conn = crate::storage::open(&tmp.path().join("unreg.db")).expect("open db");
        // With `schema_version` present, an unregistered live schema gate MUST
        // fail closed rather than silently admitting the write.
        let err = gate_l1_write_conn_with_schema_gate(&conn, None)
            .expect_err("unregistered schema gate on DB with schema_version must refuse");
        match err {
            WriteGateError::RecordStopIndeterminate { reason } => {
                assert!(
                    reason.contains("live schema-ahead gate unregistered"),
                    "unexpected reason: {reason}"
                );
            }
            other => panic!("expected RecordStopIndeterminate, got {other:?}"),
        }

        // Partial-fixture parity with `schema_guard::gate_live_sqlite_write`:
        // a DB without a `schema_version` table defers.
        conn.execute("DROP TABLE schema_version", [])
            .expect("drop schema_version");
        gate_l1_write_conn_with_schema_gate(&conn, None)
            .expect("partial fixture without schema_version defers");
    }
}
