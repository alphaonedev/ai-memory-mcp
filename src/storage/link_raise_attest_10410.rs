// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10410 (Option B, R-1..R-6) — explicit operator/admin verb to raise a
//! lowered link's `attest_level` after enrolling the signer's key on the
//! destination.
//!
//! `portability::import` / `link_restore` stays strictly `INSERT OR IGNORE`
//! (R-1). Raising requires this explicit verb (CLI `links raise-attest` or
//! admin-authenticated `POST /api/v1/links/raise-attest`), derives the
//! candidate level solely from [`reconcile_imported_link_claim_with`] against
//! the destination's enrolled key for `observed_by` (R-3), enforces strict
//! `rank(new) > rank(stored)` via [`AttestLevel::link_raise_rank`] with a
//! null-safe CAS `WHERE` guard on ALL non-`attest_level` columns (R-2), and
//! appends a `signed_events` row (`event_type = "link.attest_raised"`) in the
//! SAME `IMMEDIATE` / PostgreSQL transaction as the `UPDATE` (R-4). Strictly
//! node-local — never replayed over federation push/pull (R-5).

use rusqlite::{Connection, OptionalExtension, params};

use crate::signed_events::{SignedEvent, append_signed_event_no_tx, event_types, payload_hash};
use crate::storage::connection::WriteTxn;

pub use crate::store::sal_attest::{
    EvaluatedLinkRaise, LINK_ATTEST_RAISED_DOMAIN, RaiseLinkAttestError, RaiseLinkAttestOutcome,
    RaiseLinkAttestRequest, RaiseLinkTestFault, StoredLinkSnapshot, evaluate_link_raise_candidate,
    link_attest_raised_signable_bytes,
};

/// #10410 (SQLite) — atomically raise a stored link's `attest_level` and record
/// the `link.attest_raised` signed event in ONE `BEGIN IMMEDIATE` transaction.
///
/// # Errors
///
/// Returns [`RaiseLinkAttestError`] on missing row, verification failure,
/// non-raising level, CAS conflict, or database/audit failure (with rollback).
pub fn raise_link_attestation(
    conn: &Connection,
    req: &RaiseLinkAttestRequest,
) -> Result<RaiseLinkAttestOutcome, RaiseLinkAttestError> {
    raise_link_attestation_with_fault(conn, req, RaiseLinkTestFault::None)
}

/// Internal entry point supporting deterministic R-6 fault injection.
///
/// # Errors
///
/// Same as [`raise_link_attestation`].
pub fn raise_link_attestation_with_fault(
    conn: &Connection,
    req: &RaiseLinkAttestRequest,
    fault: RaiseLinkTestFault,
) -> Result<RaiseLinkAttestOutcome, RaiseLinkAttestError> {
    crate::storage::record_stop::gate_storage_conn(conn)
        .map_err(|e| RaiseLinkAttestError::Database(e.to_string()))?;

    let txn = WriteTxn::begin(conn)
        .map_err(|e| RaiseLinkAttestError::Database(format!("begin immediate: {e}")))?;

    let row = read_sqlite_link_snapshot(conn, req)?.ok_or(RaiseLinkAttestError::NotFound)?;
    let eval = evaluate_link_raise_candidate(&row, req)?;

    if fault == RaiseLinkTestFault::MutateBeforeCas {
        let mutate_sql = if req.archived {
            "UPDATE archived_memory_links SET source_cid = 'fault-concurrent-cas' \
             WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3"
        } else {
            "UPDATE memory_links SET source_cid = 'fault-concurrent-cas' \
             WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3"
        };
        conn.execute(
            mutate_sql,
            params![&req.source_id, &req.target_id, &req.relation],
        )
        .map_err(|e| RaiseLinkAttestError::Database(format!("fault mutate: {e}")))?;
    }

    // R-2: null-safe (`IS`) CAS `WHERE` guard on ALL non-`attest_level` columns
    // plus `attest_level = ?old`.
    let updated = if req.archived {
        conn.execute(
            "UPDATE archived_memory_links \
             SET attest_level = ?1 \
             WHERE source_id = ?2 AND target_id = ?3 AND relation = ?4 \
               AND attest_level = ?5 \
               AND created_at IS ?6 \
               AND valid_from IS ?7 \
               AND valid_until IS ?8 \
               AND observed_by IS ?9 \
               AND signature IS ?10 \
               AND source_cid IS ?11 \
               AND target_cid IS ?12 \
               AND archived_at IS ?13",
            params![
                eval.new_level.as_str(),
                &row.source_id,
                &row.target_id,
                &row.relation,
                &row.attest_level,
                &row.created_at,
                &row.valid_from,
                &row.valid_until,
                &row.observed_by,
                &row.signature,
                &row.source_cid,
                &row.target_cid,
                &row.archived_at,
            ],
        )
    } else {
        conn.execute(
            "UPDATE memory_links \
             SET attest_level = ?1 \
             WHERE source_id = ?2 AND target_id = ?3 AND relation = ?4 \
               AND attest_level = ?5 \
               AND created_at IS ?6 \
               AND valid_from IS ?7 \
               AND valid_until IS ?8 \
               AND observed_by IS ?9 \
               AND signature IS ?10 \
               AND source_cid IS ?11 \
               AND target_cid IS ?12",
            params![
                eval.new_level.as_str(),
                &row.source_id,
                &row.target_id,
                &row.relation,
                &row.attest_level,
                &row.created_at,
                &row.valid_from,
                &row.valid_until,
                &row.observed_by,
                &row.signature,
                &row.source_cid,
                &row.target_cid,
            ],
        )
    }
    .map_err(|e| RaiseLinkAttestError::Database(format!("cas update link: {e}")))?;

    if updated == 0 {
        return Err(RaiseLinkAttestError::Conflict(
            "concurrent modification detected: CAS guard matched 0 rows".to_string(),
        ));
    }

    // R-4: append `signed_events` (`link.attest_raised`) inside the SAME tx.
    if fault == RaiseLinkTestFault::FailAuditAppend {
        return Err(RaiseLinkAttestError::Database(
            "injected audit append failure (testing rollback)".to_string(),
        ));
    }
    let actor = if req.actor.trim().is_empty() {
        "operator".to_string()
    } else {
        req.actor.clone()
    };
    let now = chrono::Utc::now().to_rfc3339();
    let event = SignedEvent::with_daemon_signature(
        payload_hash(&eval.preimage),
        actor,
        event_types::LINK_ATTEST_RAISED.to_string(),
        now,
        None,
    );
    let anchor = append_signed_event_no_tx(conn, &event)
        .map_err(|e| RaiseLinkAttestError::Database(format!("append signed_event: {e}")))?;

    txn.commit()
        .map_err(|e| RaiseLinkAttestError::Database(format!("commit: {e}")))?;
    anchor.emit_after_commit();

    Ok(RaiseLinkAttestOutcome {
        source_id: row.source_id,
        target_id: row.target_id,
        relation: row.relation,
        archived: req.archived,
        old_level: eval.old_level,
        new_level: eval.new_level,
        verifying_key_id: eval.verifying_key_id,
        signature_sha256: eval.signature_sha256,
        event_id: event.id,
    })
}

fn read_sqlite_link_snapshot(
    conn: &Connection,
    req: &RaiseLinkAttestRequest,
) -> Result<Option<StoredLinkSnapshot>, RaiseLinkAttestError> {
    let sql = if req.archived {
        "SELECT source_id, target_id, relation, created_at, valid_from, valid_until, \
                observed_by, signature, attest_level, source_cid, target_cid, archived_at \
         FROM archived_memory_links \
         WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3"
    } else {
        "SELECT source_id, target_id, relation, created_at, valid_from, valid_until, \
                observed_by, signature, attest_level, source_cid, target_cid, NULL \
         FROM memory_links \
         WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3"
    };
    conn.query_row(
        sql,
        params![&req.source_id, &req.target_id, &req.relation],
        |r| {
            Ok(StoredLinkSnapshot {
                source_id: r.get(0)?,
                target_id: r.get(1)?,
                relation: r.get(2)?,
                created_at: r.get(3)?,
                valid_from: r.get(4)?,
                valid_until: r.get(5)?,
                observed_by: r.get(6)?,
                signature: r.get(7)?,
                attest_level: r.get(8)?,
                source_cid: r.get(9)?,
                target_cid: r.get(10)?,
                archived_at: r.get(11)?,
            })
        },
    )
    .optional()
    .map_err(|e| RaiseLinkAttestError::Database(format!("read link snapshot: {e}")))
}
