// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic substrate record-stop flag, status, attestation, and
//! per-path registry primitives (#1955 / #10646 `G-02` / #10749 Phase 3C).
//!
//! Always compiled (no `sal` or `rusqlite` dependency) so both the SAL
//! trait/Postgres layer (`crate::store::record_stop`) and the SQLite storage
//! funnel (`crate::storage::record_stop`) share one single-source-of-truth
//! flag registry. Re-exported from `crate::storage::record_stop` and
//! `crate::store::record_stop`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use crate::signed_events::{SignedEvent, event_types, payload_hash};
use crate::store::sal_types::storage_error::StorageError;

/// The single scope this actuator governs: the substrate's whole
/// mutating record plane.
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

/// Per-DB-path record-stop flags for the sqlite funnel. Keyed by the DB
/// file path so the SAL adapter, the MCP-direct `db::` path, and the CLI
/// share one truth for a given DB while distinct DBs (distinct test temp
/// files) never cross-contaminate.
static SQLITE_FLAGS: LazyLock<Mutex<HashMap<PathBuf, RecordStopFlag>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(crate) fn flag_registry() -> std::sync::MutexGuard<'static, HashMap<PathBuf, RecordStopFlag>> {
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

/// #3707 — the caller-facing text for each record-stop gate refusal, shared
/// by the HTTP chokepoint and the MCP dispatch fence (#4400).
pub fn caller_message(e: &StorageError) -> String {
    match e {
        StorageError::RecordStopped { issued_by, scope } => format!(
            "substrate record plane stopped by {issued_by} (scope={scope}); \
             mutating operations refused until resume"
        ),
        StorageError::RecordStopIndeterminate { .. } => {
            "substrate record-stop state could not be read \
             (fail-closed; mutating operation refused, retry)"
                .to_string()
        }
        StorageError::AuditTrailUnavailable { .. } => crate::audit::audit_trail_refusal_message(),
        // #5035 — our own path-free rendering (schema_guard::LIVE_TARGET_LABEL).
        StorageError::SchemaAheadOfBinary { detail } => detail.clone(),
        _ => "mutating operation refused".to_string(),
    }
}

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
