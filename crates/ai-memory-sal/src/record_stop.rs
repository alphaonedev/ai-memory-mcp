// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #1955 [P1][R45] — substrate **record-stop** actuator (SAL surface).
//!
//! The backend-agnostic flag registry + signed-attestation logic lives in
//! the NON-feature-gated [`crate::storage::record_stop`] module so
//! record-stop compiles and works in the default (non-`sal`) sqlite build
//! — the config the stdio MCP server ships. This module is the thin
//! `sal`-gated SAL surface layered on top: it re-exports the shared items
//! and adds the two gates that return the SAL-only
//! [`super::StoreError::Stopped`] (mapped to HTTP 503 via
//! `store_err_to_response`), keeping the SAL `MemoryStore::record_stop`
//! trait method, the CLI `stop` verb, and the postgres store instance flag
//! reading from the SAME single-source-of-truth registry.

use std::path::Path;

// Re-export the backend-agnostic SAL record-stop primitives so existing
// `crate::store::record_stop::*` call sites keep resolving here without
// depending on `crate::storage`.
pub use super::sal_record_stop::{
    RecordStopFlag, RecordStopStatus, SCOPE_RECORD_AND_READ_PLANE, SCOPE_RECORD_PLANE,
    build_attestation, scope_freezes_reads,
};

/// SAL write-funnel gate keyed by the store's DB path — the sqlite
/// adapter's gate. Returns [`super::StoreError::Stopped`] when the record
/// plane is stopped so the SAL surface refuses with the typed 503 rather
/// than the `db::`-layer `StorageError::RecordStopped`.
///
/// # Errors
///
/// [`super::StoreError::Stopped`] when the record plane is stopped.
pub fn gate_sqlite_path(path: &Path) -> Result<(), super::StoreError> {
    gate_flag(&super::sal_record_stop::flag_for_key(path))
}

/// SAL read-funnel gate over a shared [`RecordStopFlag`] (`#10830` `SEC-P1-5`).
/// Refuses with [`super::StoreError::Stopped`] ONLY when record-stop is engaged
/// with `freeze_reads == true`. Lock-free atomic check on the hot path.
///
/// # Errors
///
/// [`super::StoreError::Stopped`] when caller reads are frozen.
pub fn gate_read_flag(flag: &RecordStopFlag) -> Result<(), super::StoreError> {
    if let Some((issued_by, scope)) = flag.read_freeze_refusal() {
        return Err(super::StoreError::Stopped { issued_by, scope });
    }
    Ok(())
}

/// SAL read-funnel gate keyed by the store's DB path — the sqlite adapter's
/// lock-free read-freeze gate (`#10830` `SEC-P1-5` + `PERF-P1-1`).
///
/// # Errors
///
/// [`super::StoreError::Stopped`] when caller reads are frozen.
pub fn gate_read_sqlite_path(path: &Path) -> Result<(), super::StoreError> {
    gate_read_flag(&super::sal_record_stop::flag_for_key(path))
}

/// SAL write-funnel gate over a shared [`RecordStopFlag`] — the postgres
/// store instance's gate. Maps the shared stop state to the SAL-only
/// [`super::StoreError::Stopped`].
///
/// # Errors
///
/// [`super::StoreError::Stopped`] when the record plane is stopped;
/// [`super::StoreError::AuditTrailUnavailable`] when it is not but this
/// process's audit trail failed under `AI_MEMORY_REQUIRE_AUDIT_TRAIL` (#4400).
pub fn gate_flag(flag: &RecordStopFlag) -> Result<(), super::StoreError> {
    if let Some((issued_by, scope)) = flag.stop_refusal() {
        return Err(super::StoreError::Stopped { issued_by, scope });
    }
    crate::audit::audit_trail_gate()
        .map_err(|e| super::StoreError::AuditTrailUnavailable { reason: e.reason })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sal_gate_running_is_ok_stopped_refuses() {
        let flag = RecordStopFlag::default();
        assert!(!flag.is_stopped());
        assert!(gate_flag(&flag).is_ok(), "running plane must not gate");

        flag.engage("ai:operator", SCOPE_RECORD_PLANE);
        assert!(flag.is_stopped());
        match gate_flag(&flag) {
            Err(super::super::StoreError::Stopped { issued_by, scope }) => {
                assert_eq!(issued_by, "ai:operator");
                assert_eq!(scope, SCOPE_RECORD_PLANE);
            }
            other => panic!("expected Stopped, got {other:?}"),
        }

        flag.release();
        assert!(!flag.is_stopped());
        assert!(gate_flag(&flag).is_ok(), "resume restores the running path");
    }
}
