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

use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::signed_events::{self, event_types};

pub use crate::store::sal_record_stop::{
    FREEZE_READS_FIELD, RecordStopFlag, RecordStopStatus, SCOPE_RECORD_AND_READ_PLANE,
    SCOPE_RECORD_PLANE, attestation_payload, build_attestation, caller_message,
    scope_freezes_reads,
};
pub(crate) use crate::store::sal_record_stop::{flag_for_key, flag_registry};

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

pub fn seed_from_conn(conn: &rusqlite::Connection) -> Result<()> {
    let status = read_state_sqlite(conn)?;
    let key = conn_key(conn);
    flag_for_key(&key).apply(&status);
    Ok(())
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
