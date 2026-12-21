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

use anyhow::{Context, Result};

use crate::signed_events::record_stop_gate::{self as l1_gate, WriteGateError};
use crate::signed_events::{self, SignedEvent, event_types, payload_hash};

/// The single scope this actuator governs: the substrate's whole
/// mutating record plane. Modelled as a fixed value (there is exactly
/// one record plane) so the scope is invariant across restarts and need
/// not be recovered from the attestation payload — the signed event
/// still commits to it via [`attestation_payload`].
pub use crate::models::record_stop_consts::SCOPE_RECORD_PLANE;

pub use l1_gate::{
    FREEZE_READS_FIELD, RecordStopFlag, RecordStopStatus, SCOPE_RECORD_AND_READ_PLANE,
    read_state_sqlite, scope_freezes_reads, seed_from_conn,
};
pub(crate) use l1_gate::{conn_key, flag_for_key};

/// The `action` field committed inside a `substrate.record_stop`
/// attestation payload.
const ACTION_STOP: &str = "record_stop";
/// The `action` field committed inside a `substrate.record_resume`
/// attestation payload.
const ACTION_RESUME: &str = "record_resume";

fn write_gate_err_to_storage(e: WriteGateError) -> crate::storage::StorageError {
    match e {
        WriteGateError::RecordStopped { issued_by, scope } => {
            crate::storage::StorageError::RecordStopped { issued_by, scope }
        }
        WriteGateError::RecordStopIndeterminate { reason } => {
            crate::storage::StorageError::RecordStopIndeterminate { reason }
        }
        WriteGateError::SchemaAheadOfBinary { detail } => {
            crate::storage::StorageError::SchemaAheadOfBinary { detail }
        }
        WriteGateError::AuditTrailUnavailable { reason } => {
            crate::storage::StorageError::AuditTrailUnavailable { reason }
        }
    }
}

/// Register the L3 `#5035` live schema-ahead check into L1
/// [`crate::signed_events::record_stop_gate`] (idempotent).
pub(crate) fn ensure_live_schema_gate_registered() {
    l1_gate::register_live_schema_gate(gate_live_sqlite_write_l1);
}

/// Map an L1 [`WriteGateError`] into a `rusqlite::Error` carrying
/// [`crate::storage::StorageError`] inside `ToSqlConversionFailure` (ERRORS-09).
pub(crate) fn write_gate_err_to_rusqlite(e: WriteGateError) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(write_gate_err_to_storage(e)))
}

/// L3 adapter registered into [`crate::signed_events::record_stop_gate`] so
/// L1 write gates enforce `#5035` live schema-ahead parity without importing
/// upward into `crate::storage::schema_guard`.
pub(crate) fn gate_live_sqlite_write_l1(
    conn: &rusqlite::Connection,
) -> std::result::Result<(), WriteGateError> {
    crate::storage::schema_guard::gate_live_sqlite_write(conn).map_err(|e| match e {
        crate::storage::StorageError::SchemaAheadOfBinary { detail } => {
            WriteGateError::SchemaAheadOfBinary { detail }
        }
        crate::storage::StorageError::RecordStopIndeterminate { reason } => {
            WriteGateError::RecordStopIndeterminate { reason }
        }
        other => WriteGateError::RecordStopIndeterminate {
            reason: other.to_string(),
        },
    })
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
    l1_gate::register_live_schema_gate(gate_live_sqlite_write_l1);
    l1_gate::gate_record_stop(conn).map_err(write_gate_err_to_storage)?;
    // #5035 (5-agent vote 4d3ea1c5 = A) — hold the #2445 schema-ahead refusal
    // for the connection's LIFETIME, not only at open: a newer binary may have
    // migrated this file under a long-lived daemon since `db::open` ran.
    crate::storage::schema_guard::gate_live_sqlite_write(conn)?;
    crate::audit::audit_trail_gate()
        .map_err(|e| crate::storage::StorageError::AuditTrailUnavailable { reason: e.reason })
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
    l1_gate::gate_read_conn_l1(conn).map_err(write_gate_err_to_storage)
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
    if !l1_gate::is_key_seeded(&key) {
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
