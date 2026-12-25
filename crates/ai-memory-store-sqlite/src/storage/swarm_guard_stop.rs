// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SQLite wiring for [`crate::swarm_guard`] (#10646 / #10749): emits the
//! signed `swarm.circuit_breaker.tripped` audit row and optionally actuates
//! `storage::record_stop::actuate_sqlite` without an L1 -> L3 upward edge.

use crate::swarm_guard::{SWARM_GUARD_ACTOR_ID, TripSnapshot, emit_trip_audit_sqlite_with};

/// Append a signed `swarm.circuit_breaker.tripped` audit event to SQLite
/// `signed_events` and engage `record_stop` when `snap.auto_record_stop` is set
/// (best-effort; never leaks memory content or secrets).
pub fn emit_trip_audit_sqlite(conn: &rusqlite::Connection, snap: &TripSnapshot) {
    emit_trip_audit_sqlite_with(conn, snap, |c| {
        crate::storage::record_stop::actuate_sqlite(
            c,
            true,
            SWARM_GUARD_ACTOR_ID,
            crate::models::record_stop_consts::SCOPE_RECORD_PLANE,
        )
        .map(|_| ())
    });
}
