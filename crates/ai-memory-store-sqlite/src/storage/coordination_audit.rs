// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SQLite transactional coordination-audit emitter lifted from
//! `crate::coordination_audit` (#7098 / #7241 / #10749) so L1
//! `coordination_audit` carries zero upward dependency on L3 `storage`.

use crate::coordination_audit::build_coordination_event;

/// Append one coordination audit row INSIDE the caller's open write
/// transaction, failing closed (#7098).
///
/// Unlike [`crate::coordination_audit::emit`], which runs after the op
/// committed and swallows an append error, this variant is for a mutation
/// whose audit row must commit or roll back with it: the caller owns a
/// `WriteTxn` (or an outer transaction) and the row is appended with
/// `append_signed_event_no_tx`, so a failed append surfaces as `Err` and the
/// caller's mutation rolls back. The off-table audit anchor is handed to the
/// transaction owner, which records it only after a successful COMMIT (#7241).
///
/// # Errors
/// Propagates the chain-head read or the `signed_events` INSERT error.
pub fn emit_in_tx(
    conn: &rusqlite::Connection,
    event_type: &str,
    actor: &str,
    identity_parts: &[&str],
) -> anyhow::Result<()> {
    let anchor = emit_in_tx_anchor(conn, event_type, actor, identity_parts)?;
    crate::storage::escalation_deferral::defer_audit_anchor(conn, anchor);
    Ok(())
}

/// Append one audit row INSIDE a raw `rusqlite::Transaction` and return its
/// [`ai_memory_security::governance::audit::PendingAuditAnchor`] so the caller
/// can emit it right after `tx.commit()` (`#10830`, `S3-P1-2`).
///
/// # Errors
/// Propagates the chain-head read or the `signed_events` INSERT error.
pub fn emit_in_tx_anchor(
    conn: &rusqlite::Connection,
    event_type: &str,
    actor: &str,
    identity_parts: &[&str],
) -> anyhow::Result<ai_memory_security::governance::audit::PendingAuditAnchor> {
    let event = build_coordination_event(event_type, actor, identity_parts);
    crate::signed_events::append_signed_event_no_tx(conn, &event)
}

/// `rusqlite::Result` wrapper over [`emit_in_tx`] for storage modules whose
/// public signatures return `rusqlite::Result<T>` (`signals`, `actions`,
/// `checkpoints`).
///
/// # Errors
/// Maps any `signed_events` append failure to a `rusqlite::Error` so the
/// enclosing `WriteTxn` rolls back fail-closed.
pub fn emit_in_tx_rusqlite(
    conn: &rusqlite::Connection,
    event_type: &str,
    actor: &str,
    identity_parts: &[&str],
) -> rusqlite::Result<()> {
    emit_in_tx(conn, event_type, actor, identity_parts).map_err(|e| {
        rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(format!(
            "audit event append failed ({event_type}): {e:#}"
        ))))
    })
}
