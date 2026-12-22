// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic substrate record-stop re-exports and attestation builders
//! (#1955 / #10646 `G-02` / #10749 Phase 3C).
//!
//! The single-source-of-truth flag registry (`SQLITE_FLAGS`) lives in L1
//! [`crate::signed_events::record_stop_gate`]; this leaf re-exports those
//! primitives and hosts the pure signed-attestation builders so
//! `crate::store::record_stop` never imports upward into `crate::storage`.

use crate::signed_events::{SignedEvent, event_types, payload_hash};

#[cfg(feature = "sal")]
pub(crate) use crate::signed_events::record_stop_gate::flag_for_key;
pub use crate::signed_events::record_stop_gate::scope_freezes_reads;
#[cfg(feature = "sal")]
pub use crate::signed_events::record_stop_gate::{
    RecordStopFlag, RecordStopStatus, SCOPE_RECORD_AND_READ_PLANE, SCOPE_RECORD_PLANE,
};

/// The `action` field committed inside a `substrate.record_stop`
/// attestation payload.
const ACTION_STOP: &str = "record_stop";
/// The `action` field committed inside a `substrate.record_resume`
/// attestation payload.
const ACTION_RESUME: &str = "record_resume";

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
    let event = crate::signed_events::with_daemon_signature(
        hash,
        issued_by.to_string(),
        event_type.to_string(),
        ts,
        None,
    );
    (event, now)
}
