// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub use crate::store::sal_workflows::{
    OP_NONCE_LEN, OpDigest, OpNonce, RemoteCasOutcome, RemoteTransition, identity_signer,
};

/// SQL: is `(action_id, nonce)` a durably recorded, applied operation?
const SELECT_TRANSITION_NONCE_SQL: &str = "SELECT op_digest FROM action_transition_nonces \
     WHERE action_id = ?1 AND nonce = ?2 AND claimed_by = ?3";

/// SQL: record an applied operation identity (same transaction as the CAS).
const INSERT_TRANSITION_NONCE_SQL: &str = "INSERT INTO action_transition_nonces \
     (action_id, nonce, from_state, to_state, recorded_at, op_digest, claimed_by) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)";

/// #4024 — compare-and-swap a FEDERATED transition and record its operation
/// identity **atomically**: one `BEGIN IMMEDIATE` transaction holds the
/// identity probe, the `UPDATE … WHERE state = from` guard and the identity
/// `INSERT`, so "applied" and "recorded" commit or roll back together.
///
/// - identity already recorded with the SAME op digest →
///   [`RemoteCasOutcome::AlreadyApplied`], no write (the #1805 replay refusal,
///   durable across restarts and exact - no cache eviction can reopen it);
/// - identity recorded with a DIFFERENT digest →
///   [`RemoteCasOutcome::IdentityConflict`], no write (F1: a nonce collision
///   must never read as an acknowledged replay of an op that never applied);
/// - CAS miss / not-found / illegal edge → `Fresh(<verdict>)`, NOTHING written:
///   a transition that arrived ahead of its causal predecessor keeps its
///   identity, so the sender's retry applies once the predecessor lands;
/// - any substrate error (CAS or identity write) → `Err`, the transaction
///   rolls back: neither the state change nor the identity survives.
///
/// Pre-#4024 the receivers recorded the nonce in the in-memory replay cache
/// BEFORE the CAS, so a miss or an error burned the identity of an op that was
/// never applied (and a miss was acked as a `noop`).
///
/// # Errors
/// Propagates `rusqlite` errors (including the record-stop refusal and
/// `SQLITE_BUSY`); the transaction is rolled back on every error path.
pub fn transition_cas_once(
    conn: &Connection,
    t: &RemoteTransition<'_>,
) -> rusqlite::Result<RemoteCasOutcome> {
    gate_record_stop_actions(conn)?;
    let RemoteTransition {
        action_id: id,
        from,
        to,
        claimed_by,
        now,
        nonce,
        digest,
    } = *t;
    // IMMEDIATE: take the write lock up front so no other connection (another
    // process on the same file) can interleave between the probe and the
    // writes. A dropped `Transaction` rolls back.
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
    // Per-signer nonce namespace (v3d): the identity is `(action_id, signer,
    // nonce)`, so another node can never occupy this signer's nonce.
    let signer = identity_signer(claimed_by);
    let stored: Option<Vec<u8>> = tx
        .query_row(
            SELECT_TRANSITION_NONCE_SQL,
            params![id, nonce.as_bytes(), signer],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(stored) = stored {
        // Same op (digest equal) = idempotent re-delivery; a different op under
        // this identity = collision, never a noop (F1).
        return Ok(if stored.as_slice() == digest.as_bytes().as_slice() {
            RemoteCasOutcome::AlreadyApplied
        } else {
            RemoteCasOutcome::IdentityConflict
        });
    }
    let verdict = transition_cas(&tx, id, from, to, claimed_by, now)?;
    if matches!(verdict, CasOutcome::Applied(_)) {
        tx.execute(
            INSERT_TRANSITION_NONCE_SQL,
            params![
                id,
                nonce.as_bytes(),
                from.as_str(),
                to.as_str(),
                chrono::Utc::now().timestamp(),
                digest.as_bytes().as_slice(),
                signer
            ],
        )?;
        tx.commit()?;
    }
    // Every non-Applied verdict wrote nothing; the dropped tx releases the lock.
    Ok(RemoteCasOutcome::Fresh(verdict))
}

/// #4024 — how many operation identities `action_transition_nonces` holds
/// (reported in `stats` and `ai-memory doctor`). The table is never pruned
/// below the replay window, so this is the operator's growth signal. A
/// database opened before schema v101 has no such table: that is an honest
/// `0`, never an error.
///
/// # Errors
/// Propagates the `rusqlite` error from the existence probe or the count.
pub fn count_transition_nonces(conn: &Connection) -> rusqlite::Result<usize> {
    let present: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' \
         AND name = 'action_transition_nonces')",
        [],
        |r| r.get(0),
    )?;
    if !present {
        return Ok(0);
    }
    let n: i64 = conn.query_row("SELECT COUNT(*) FROM action_transition_nonces", [], |r| {
        r.get(0)
    })?;
    Ok(usize::try_from(n).unwrap_or(0))
}
