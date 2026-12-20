// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #1955 [P1][R45] — substrate **record-stop** actuator (storage layer).
//!
//! A record-plane stop primitive: when engaged, mutating record-plane
//! operations REFUSE with a typed error. Coverage is the SSOT write
//! free-fns that call [`gate_storage_conn`] (store / update / link /
//! delete / promote / consolidate / forget / archive / lineage bind /
//! pending-action / namespace-standard / embedding / entity-register /
//! quota default-row, plus the
//! federation-receive `/sync/push` chokepoint) AND the coordination
//! mutations (`crate::actions` create / transition / add_edge / lease_*;
//! `crate::signals` insert / ack / prune; `crate::checkpoints` insert /
//! resolve; `crate::routines` insert / freeze / run) AND the MCP
//! `tools/call` dispatch fence for non-read tools. On the
//! bare-`Connection` `db::` funnel that the MCP stdio path uses the refusal is
//! [`crate::storage::StorageError::RecordStopped`]; the SAL trait
//! surface maps the same stop state to `StoreError::Stopped` (see the
//! sal-gated `crate::store::record_stop` wrapper). **Reads stay live**
//! (get / list / search / recall / verify) so the record remains
//! auditable while stopped.
//!
//! This module is **not** feature-gated: it lives in the storage layer
//! (alongside [`crate::storage::StorageError`]) so record-stop compiles
//! and works in the default (non-`sal`) sqlite build — the config the
//! stdio MCP server ships. It depends only on `rusqlite`,
//! [`crate::signed_events`], and [`crate::storage::StorageError`]; it
//! has NO dependency on the SAL `StoreError` or anything under
//! `src/store/`. The SAL-surface parts (the `MemoryStore::record_stop`
//! trait method, `StoreError::Stopped`, the HTTP 503 mapping, the CLI
//! `stop` verb) live under the `sal` gate and call into this module's
//! single-source-of-truth flag registry.
//!
//! # Vocabulary binding — record-stop, NOT kill-switch (§2.3)
//!
//! Verbatim honest ceiling (ROADMAP §2.3 / the TRACT definitive doc):
//! *Stoppability is record-integrity control, NOT behavioral control of
//! a superintelligence. The Stopper can freeze the append/promote
//! boundary in under a second; it CANNOT pause, redirect, or kill the
//! cognition that uses the substrate. The veto is authority over the
//! **witness**, not the **witnessed**.* This actuator stops **this
//! substrate's own record plane** — it makes no claim over any external
//! cognition, and enumerating ungovernable copies of the substrate is a
//! permanent limit, not a bug.
//!
//! # Mechanism — the signed attestation IS the persisted flag
//!
//! There is no new table and no schema-version bump. Engaging or
//! releasing the stop appends ONE Ed25519-signable row to the
//! append-only [`crate::signed_events`] chain
//! ([`event_types::SUBSTRATE_RECORD_STOP`] /
//! [`event_types::SUBSTRATE_RECORD_RESUME`]), which exists on BOTH the
//! sqlite and postgres backends. The current stop state is *derived*
//! from the latest of those two events by chain `sequence`
//! ([`read_state_sqlite`] / the postgres twin), so the flag survives a
//! daemon restart for free — a reopened store re-derives it from the
//! audit chain.
//!
//! # Hot path — an atomic load behind a per-DB flag
//!
//! The sqlite funnel's stop state is cached in a process-global registry
//! keyed by the DB file path ([`SQLITE_FLAGS`]) so every writer of one
//! DB — the SAL adapter, the MCP-direct `db::` path, the CLI — reads ONE
//! truth, while distinct DBs (distinct test temp files) never
//! cross-contaminate. Either way the funnel gate is a single acquire
//! atomic load; engaging/releasing flips it synchronously, so the stop
//! takes effect on the *next* write (the ≤100 ms effect-latency target
//! is measured as: stop issued → next write refused).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use anyhow::{Context, Result};

use crate::signed_events::{self, SignedEvent, event_types, payload_hash};

/// The single scope this actuator governs: the substrate's whole
/// mutating record plane. Modelled as a fixed value (there is exactly
/// one record plane) so the scope is invariant across restarts and need
/// not be recovered from the attestation payload — the signed event
/// still commits to it via [`attestation_payload`].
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

/// The `action` field committed inside a `substrate.record_stop`
/// attestation payload.
const ACTION_STOP: &str = "record_stop";
/// The `action` field committed inside a `substrate.record_resume`
/// attestation payload.
const ACTION_RESUME: &str = "record_resume";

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
    fn apply(&self, status: &RecordStopStatus) {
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
    /// stopped, else `None`. This is the single stop-state read that
    /// each layer maps to its OWN error type — the storage funnel to
    /// [`crate::storage::StorageError::RecordStopped`]
    /// ([`gate_storage_conn`]) and the sal wrapper to
    /// `StoreError::Stopped` — so there is exactly one source of truth
    /// and no cross-error conversion. An empty stored scope surfaces as
    /// [`SCOPE_RECORD_PLANE`].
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

// ---------------------------------------------------------------------------
// Sqlite: process-global per-DB-path flag registry.
// ---------------------------------------------------------------------------

/// Per-DB-path record-stop flags for the sqlite funnel. Keyed by the DB
/// file path so the SAL adapter, the MCP-direct `db::` path, and the CLI
/// share one truth for a given DB while distinct DBs (distinct test temp
/// files) never cross-contaminate.
static SQLITE_FLAGS: LazyLock<Mutex<HashMap<PathBuf, RecordStopFlag>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Resolve a stable registry key for a `Connection`: the DB file path
/// when it has one, else a per-`Connection` sentinel (in-memory DBs) so
/// two in-memory connections in one process do not collide.
///
/// `conn.path()` is the pathname SQLite's VFS actually resolved — which on
/// some platforms is NOT byte-identical to the path handed to
/// [`crate::db::open`]. SQLite's `unixFullPathname` follows symlinks, so on
/// macOS (where the temp dir `/var/folders/…` sits under the `/var ->
/// /private/var` symlink) the resolved path gains the `/private` prefix. This
/// is the SINGLE source of the registry key for EVERY sqlite record-stop
/// touchpoint — the actuator ([`actuate_sqlite`]), the `db::` funnel gate
/// ([`gate_storage_conn`]), the status read ([`status_sqlite`]), the open-time
/// seed ([`seed_from_conn`]), AND the SAL adapter's write-funnel gate (which
/// caches this value at open; see `SqliteStore::open`). Keying any one of them
/// off the raw open path instead would split the map and let a gate read a
/// stale RUNNING entry while the stop is engaged under the resolved key.
pub(crate) fn conn_key(conn: &rusqlite::Connection) -> PathBuf {
    match conn.path() {
        Some(p) if !p.is_empty() && p != ":memory:" => PathBuf::from(p),
        _ => PathBuf::from(format!("mem:{:p}", std::ptr::from_ref(conn))),
    }
}

fn flag_registry() -> std::sync::MutexGuard<'static, HashMap<PathBuf, RecordStopFlag>> {
    SQLITE_FLAGS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Fetch (get-or-create) the flag for a DB path without seeding it from
/// the audit chain — a never-touched DB defaults to RUNNING. The sal
/// adapter's SAL-surface gate keys off this same registry so both
/// layers share one truth for a given DB.
pub(crate) fn flag_for_key(key: &Path) -> RecordStopFlag {
    let mut reg = flag_registry();
    reg.entry(key.to_path_buf()).or_default().clone()
}

/// Seed (or re-seed) the flag for `conn`'s DB from the audit chain. Call
/// on store open / db open so the persisted stop survives restart.
///
/// # Errors
///
/// Propagates the `signed_events` read error.
pub fn seed_from_conn(conn: &rusqlite::Connection) -> Result<()> {
    let status = read_state_sqlite(conn)?;
    let key = conn_key(conn);
    flag_for_key(&key).apply(&status);
    Ok(())
}

/// #3707 — the caller-facing text for each record-stop gate refusal, shared
/// by the HTTP chokepoint and the MCP dispatch fence (#4400). Built
/// from our own fields only: the stop names the operator principal and scope
/// it was engaged with (byte-identical to the pre-#3707 body); the
/// indeterminate refusal drops its foreign `reason`; the audit-trail latch
/// uses the one canonical refusal text.
pub fn caller_message(e: &crate::storage::StorageError) -> String {
    use crate::storage::StorageError as SE;
    match e {
        SE::RecordStopped { issued_by, scope } => format!(
            "substrate record plane stopped by {issued_by} (scope={scope}); \
             mutating operations refused until resume"
        ),
        SE::RecordStopIndeterminate { .. } => "substrate record-stop state could not be read \
             (fail-closed; mutating operation refused, retry)"
            .to_string(),
        SE::AuditTrailUnavailable { .. } => crate::audit::audit_trail_refusal_message(),
        // #5035 — our own path-free rendering (schema_guard::LIVE_TARGET_LABEL).
        SE::SchemaAheadOfBinary { detail } => detail.clone(),
        _ => "mutating operation refused".to_string(),
    }
}

/// `db::`-surface gate for the bare-`Connection` funnel (the MCP stdio
/// write path). Lazily seeds the flag from the audit chain the first
/// time a given DB is touched so a freshly-opened `Connection` that
/// never went through the SAL adapter still honors a persisted stop.
///
/// # Errors
///
/// [`crate::storage::StorageError::RecordStopped`] when stopped;
/// [`crate::storage::StorageError::RecordStopIndeterminate`] when the stop
/// state cannot be read; [`crate::storage::StorageError::AuditTrailUnavailable`]
/// when this process's audit trail failed under `AI_MEMORY_REQUIRE_AUDIT_TRAIL`
/// (#4400); [`crate::storage::StorageError::SchemaAheadOfBinary`] when the
/// recorded schema moved ahead of this binary after open (#5035). The
/// operator's stop is checked first: it outranks a health condition of this
/// process's sink.
pub fn gate_storage_conn(conn: &rusqlite::Connection) -> Result<(), crate::storage::StorageError> {
    gate_record_stop(conn)?;
    // #5035 (5-agent vote 4d3ea1c5 = A) — hold the #2445 schema-ahead refusal
    // for the connection's LIFETIME, not only at open: a newer binary may have
    // migrated this file under a long-lived daemon since `db::open` ran.
    crate::storage::schema_guard::gate_live_sqlite_write(conn)?;
    crate::audit::audit_trail_gate()
        .map_err(|e| crate::storage::StorageError::AuditTrailUnavailable { reason: e.reason })
}

/// The record-stop half of [`gate_storage_conn`].
fn gate_record_stop(conn: &rusqlite::Connection) -> Result<(), crate::storage::StorageError> {
    let key = conn_key(conn);
    // #3877 (5-agent vote 4d3ea1c5 = B, fail-closed + de-latch). DE-LATCH: probe
    // the registry WITHOUT inserting, and cache ONLY after a SUCCESSFUL read. The
    // pre-#3877 `entry(key).or_default()` inserted a RUNNING entry BEFORE the read,
    // so a single failed read left the entry present, `freshly_created` false for
    // the rest of the process, and — with no sqlite TTL refresh — disabled
    // record-stop for the life of the process, not merely the first touch.
    if let Some(flag) = flag_registry().get(&key).cloned() {
        return stop_refusal_result(&flag);
    }
    // First touch: derive the persisted state from the chain. FAIL-CLOSED (B) — a
    // read we cannot complete may be hiding an engaged stop, so refuse this mutating
    // write rather than proceed (reads stay live: the fence gates only mutating
    // tools). The error path caches NOTHING, so the very next gated write re-probes:
    // a caller-paced, self-healing retry with no loop and no TTL. (WEDGE: the
    // sibling `actuate_sqlite` fix keeps a `--resume` over a persisted stop from
    // silently no-opping under the same unreadable-chain condition.)
    match read_state_sqlite(conn) {
        Ok(status) => {
            let flag = flag_registry().entry(key).or_default().clone();
            flag.apply(&status);
            stop_refusal_result(&flag)
        }
        Err(e) => {
            crate::metrics::inc_record_stop_gate_indeterminate();
            tracing::warn!(
                target: crate::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                "record-stop gate could not read the audit chain; FAIL-CLOSED — \
                 refusing this mutating write and re-probing on the next (no state \
                 cached): {e}"
            );
            Err(crate::storage::StorageError::RecordStopIndeterminate {
                reason: e.to_string(),
            })
        }
    }
}

/// #10646 (`G-02` Wave 2A) — read-plane freeze gate for caller read
/// handlers (`get`/`list`/`search`/`recall`). Returns `Ok(())` when
/// running OR when stopped with `freeze_reads == false` (preserving
/// #1955 default read-liveness). Refuses with
/// [`crate::storage::StorageError::RecordStopped`] ONLY when the stop was
/// engaged with `freeze_reads == true`.
///
/// # Errors
///
/// [`crate::storage::StorageError::RecordStopped`] when read-freeze is active;
/// [`crate::storage::StorageError::RecordStopIndeterminate`] when the audit
/// chain cannot be read on first touch.
pub fn gate_read_conn(conn: &rusqlite::Connection) -> Result<(), crate::storage::StorageError> {
    let key = conn_key(conn);
    if let Some(flag) = flag_registry().get(&key).cloned() {
        return read_freeze_refusal_result(&flag);
    }
    match read_state_sqlite(conn) {
        Ok(status) => {
            let flag = flag_registry().entry(key).or_default().clone();
            flag.apply(&status);
            read_freeze_refusal_result(&flag)
        }
        Err(e) => {
            crate::metrics::inc_record_stop_gate_indeterminate();
            Err(crate::storage::StorageError::RecordStopIndeterminate {
                reason: e.to_string(),
            })
        }
    }
}

fn read_freeze_refusal_result(flag: &RecordStopFlag) -> Result<(), crate::storage::StorageError> {
    match flag.read_freeze_refusal() {
        Some((issued_by, scope)) => {
            Err(crate::storage::StorageError::RecordStopped { issued_by, scope })
        }
        None => Ok(()),
    }
}

/// Shared stop-refusal mapping: a cached STOPPED flag → typed
/// [`crate::storage::StorageError::RecordStopped`], else `Ok`.
fn stop_refusal_result(flag: &RecordStopFlag) -> Result<(), crate::storage::StorageError> {
    match flag.stop_refusal() {
        Some((issued_by, scope)) => {
            Err(crate::storage::StorageError::RecordStopped { issued_by, scope })
        }
        None => Ok(()),
    }
}

/// Wave-2 B6 — rusqlite-shaped twin of [`gate_storage_conn`] for the
/// coordination free-fn SSOTs (`actions` / `signals` / `checkpoints` /
/// `routines`). Maps [`crate::storage::StorageError::RecordStopped`]
/// through `ToSqlConversionFailure` so MCP + SAL callers still see a
/// typed stop in the error chain (ERRORS-09).
pub fn gate_storage_conn_rusqlite(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    gate_storage_conn(conn).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
}

/// Persist + apply a record-stop actuation on the sqlite backend:
/// appends the signed attestation to the chain AND flips the per-DB
/// cache so the very next write in this process refuses (engage) /
/// proceeds (resume). Returns `true` when the state actually changed.
///
/// # Errors
///
/// Propagates the `signed_events` append error.
pub fn actuate_sqlite(
    conn: &rusqlite::Connection,
    engage: bool,
    issued_by: &str,
    scope: &str,
) -> Result<bool> {
    let key = conn_key(conn);
    // #3877 (vote 4d3ea1c5) — seed the cache from the persisted chain FIRST,
    // FAIL-CLOSED. Without this a fresh CLI process (or a poisoned cache) actuated
    // on a default-RUNNING flag: a `--resume` over a PERSISTED stop returned
    // `Ok(false)` "already resumed", exited 0, and emitted NO attestation while
    // every write still refused — a SILENT NO-OP resume the operator could not
    // tell from a real clear. The chain is the truth; refuse to actuate on a state
    // we could not read.
    let seeded = read_state_sqlite(conn)?;
    let flag = flag_for_key(&key);
    flag.apply(&seeded);
    let freeze_reads = engage && scope_freezes_reads(scope);
    if flag.is_stopped() == engage && (!engage || flag.is_reads_frozen() == freeze_reads) {
        return Ok(false); // already in the desired state — no duplicate event
    }
    append_attestation_sqlite(conn, engage, issued_by, scope)?;
    if engage {
        flag.engage_with_freeze(issued_by, scope, freeze_reads);
    } else {
        flag.release();
    }
    Ok(true)
}

/// Current record-stop status for a sqlite `Connection` (seeds from the
/// audit chain if this DB was never touched in-process).
///
/// # Errors
///
/// Propagates the `signed_events` read error.
pub fn status_sqlite(conn: &rusqlite::Connection) -> Result<RecordStopStatus> {
    let key = conn_key(conn);
    let seeded = flag_registry().contains_key(&key);
    if !seeded {
        seed_from_conn(conn)?;
    }
    Ok(flag_for_key(&key).status())
}

// ---------------------------------------------------------------------------
// Backend-agnostic attestation helpers.
// ---------------------------------------------------------------------------

/// Canonical bytes committed by a record-stop / record-resume
/// attestation. The signed event's `payload_hash` is
/// `SHA-256(attestation_payload(..))`, binding `{action, issued_by,
/// timestamp, scope}` into the tamper-evident chain.
#[must_use]
pub fn attestation_payload(action: &str, issued_by: &str, timestamp: &str, scope: &str) -> Vec<u8> {
    let canonical = serde_json::json!({
        "action": action,
        "issued_by": issued_by,
        "timestamp": timestamp,
        "scope": scope,
    });
    // Serializing a `serde_json::Value` of plain strings is infallible.
    serde_json::to_vec(&canonical).unwrap_or_default()
}

/// Build the `SignedEvent` for a stop/resume actuation, signed through
/// the established daemon audit-key ladder
/// ([`SignedEvent::with_daemon_signature`]) — signed when an audit key
/// is installed, honestly `unsigned` otherwise. Returns the event plus
/// the `DateTime` used so the postgres append path can bind the same
/// timestamp.
#[must_use]
pub fn build_attestation(
    engage: bool,
    issued_by: &str,
    scope: &str,
) -> (SignedEvent, chrono::DateTime<chrono::Utc>) {
    let now = chrono::Utc::now();
    let ts = now.to_rfc3339();
    let (event_type, action) = if engage {
        if scope_freezes_reads(scope) {
            (event_types::SUBSTRATE_RECORD_STOP_FREEZE_READS, ACTION_STOP)
        } else {
            (event_types::SUBSTRATE_RECORD_STOP, ACTION_STOP)
        }
    } else {
        (event_types::SUBSTRATE_RECORD_RESUME, ACTION_RESUME)
    };
    let hash = payload_hash(&attestation_payload(action, issued_by, &ts, scope));
    // `cause_hash = None`: the actuation event stands on its own payload
    // (the record-stop request has no distinct triggering-cause row).
    let event = SignedEvent::with_daemon_signature(
        hash,
        issued_by.to_string(),
        event_type.to_string(),
        ts,
        None,
    );
    (event, now)
}

/// Derive the current record-stop state from the sqlite `signed_events`
/// chain: the latest (highest-`sequence`) stop/resume event wins.
///
/// # Errors
///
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

/// Append the signed record-stop attestation event to the sqlite chain.
///
/// # Errors
///
/// Propagates the `signed_events` append error.
pub fn append_attestation_sqlite(
    conn: &rusqlite::Connection,
    engage: bool,
    issued_by: &str,
    scope: &str,
) -> Result<()> {
    let (event, _now) = build_attestation(engage, issued_by, scope);
    signed_events::append_signed_event(conn, &event)
        .context("record_stop::append_attestation_sqlite")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #4400 - the caller text for a gate refusal never carries the error's
    /// foreign detail (the MCP dispatch fence renders it as an RPC error).
    #[test]
    fn caller_message_never_renders_the_foreign_reason_4400() {
        use crate::storage::StorageError as SE;
        let secret = "SQLITE_CORRUPT at /var/lib/ai-memory/x.db";
        for e in [
            SE::RecordStopIndeterminate {
                reason: secret.to_string(),
            },
            SE::AuditTrailUnavailable {
                reason: secret.to_string(),
            },
        ] {
            let msg = caller_message(&e);
            assert!(!msg.contains(secret), "{msg}");
            assert!(
                e.to_string().contains(secret),
                "the Display keeps the detail for the log"
            );
        }
        let stopped = caller_message(&SE::RecordStopped {
            issued_by: "op".to_string(),
            scope: "all".to_string(),
        });
        assert!(stopped.contains("stopped by op (scope=all)"), "{stopped}");
    }

    #[test]
    fn storage_gate_running_is_none_stopped_refuses() {
        let flag = RecordStopFlag::default();
        assert!(!flag.is_stopped());
        assert!(flag.stop_refusal().is_none(), "running plane must not gate");

        flag.engage("ai:operator", SCOPE_RECORD_PLANE);
        assert!(flag.is_stopped());
        match flag.stop_refusal() {
            Some((issued_by, scope)) => {
                assert_eq!(issued_by, "ai:operator");
                assert_eq!(scope, SCOPE_RECORD_PLANE);
            }
            None => panic!("expected a stop refusal, got None"),
        }

        flag.release();
        assert!(!flag.is_stopped());
        assert!(
            flag.stop_refusal().is_none(),
            "resume restores the running path"
        );
    }

    #[test]
    fn attestation_payload_is_stable_and_commits_fields() {
        let a = attestation_payload(
            "record_stop",
            "ai:operator",
            "2026-07-12T00:00:00+00:00",
            "record-plane",
        );
        let b = attestation_payload(
            "record_stop",
            "ai:operator",
            "2026-07-12T00:00:00+00:00",
            "record-plane",
        );
        assert_eq!(a, b, "canonical bytes are deterministic");
        let differ = attestation_payload(
            "record_resume",
            "ai:operator",
            "2026-07-12T00:00:00+00:00",
            "record-plane",
        );
        assert_ne!(a, differ, "action is committed");
    }

    #[test]
    fn build_attestation_sets_event_type_by_action() {
        let (stop, _) = build_attestation(true, "ai:operator", SCOPE_RECORD_PLANE);
        assert_eq!(stop.event_type, event_types::SUBSTRATE_RECORD_STOP);
        let (resume, _) = build_attestation(false, "ai:operator", SCOPE_RECORD_PLANE);
        assert_eq!(resume.event_type, event_types::SUBSTRATE_RECORD_RESUME);
        assert_eq!(stop.payload_hash.len(), 32, "sha256 payload hash");
    }
}
