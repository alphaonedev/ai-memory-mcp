//! Dual-chain audit-head witness emission helpers (#1822, #7241).

use anyhow::{Context, Result};
use rusqlite::Connection;

use super::canonical::{SIGNED_EVENTS_TRACE_TARGET, genesis_db_id, hex_lower, read_chain_head};

/// v0.9.0 G5b (#1822) — emit the dual-chain audit-head witness anchor if a
/// witness key is enrolled AND the throttle boundary is reached (or `force`
/// on graceful shutdown). Fire-and-forget: a witness failure is logged and
/// swallowed — it NEVER fails the signed-events append (like the #1850
/// watermark, which skips on a genesis read error and appends). Opt-in: a deployment with no enrolled witness key emits
/// nothing (byte-identical legacy behaviour).
///
/// #7241 - returns the inserted checkpoint so the caller mirrors it OFF-TABLE
/// only after its transaction commits.
pub(super) fn maybe_emit_audit_head_witness(
    conn: &Connection,
    signed_head_seq: i64,
    signed_head_hash: &str,
) -> Option<crate::models::Checkpoint> {
    match try_emit_audit_head_witness(conn, signed_head_seq, signed_head_hash, false, false) {
        Ok(cp) => cp,
        Err(e) => {
            tracing::warn!(
                target: SIGNED_EVENTS_TRACE_TARGET,
                "audit-head witness emission failed (swallowed): {e:#}"
            );
            None
        }
    }
}

/// Fallible core of [`maybe_emit_audit_head_witness`]. Cheap boundary
/// pre-check FIRST (no key I/O off the hot path), then load the witness key,
/// then claim the emission slot (CAS) and write the signed dual-head anchor.
///
/// `strict` (the graceful-shutdown certification, which runs outside any
/// caller transaction, so its checkpoint INSERT is already committed) writes
/// the off-table mirror durably here and returns `None`. The append-path call
/// (`strict == false`) runs in the caller's transaction and returns the
/// inserted checkpoint for a post-commit mirror (#7241).
fn try_emit_audit_head_witness(
    conn: &Connection,
    signed_head_seq: i64,
    signed_head_hash: &str,
    force: bool,
    strict: bool,
) -> Result<Option<crate::models::Checkpoint>> {
    use crate::governance::audit as witness;
    // Cheap pre-check — keeps witness-key file I/O off every append.
    if !force && !witness::witness_interval_reached(signed_head_seq) {
        return Ok(None);
    }
    let keypair = if strict {
        match witness::inspect_witness_custody()? {
            witness::WitnessCustody::Absent => return Ok(None),
            witness::WitnessCustody::Unloadable(detail) => {
                return Err(anyhow::anyhow!(
                    "witness custody is enrolled but unloadable: {detail}"
                ));
            }
            witness::WitnessCustody::Signer(keypair) => keypair,
        }
    } else {
        let Some(keypair) = witness::load_witness_signing_key()? else {
            return Ok(None); // opt-in: no witness key enrolled → no-op.
        };
        Box::new(keypair)
    };
    // #10830 (`DATA-P2-15`) — do NOT advance `LAST_WITNESSED_SEQ` before the
    // caller's transaction commits: a rolled-back tx would permanently burn the
    // witness emission slot. In the non-strict in-tx path, `PendingAuditAnchor::emit_after_commit`
    // advances the slot via `witness_record_committed_slot`; in the `strict`
    // shutdown path (already outside a caller tx), we record the slot only
    // after both the checkpoint INSERT and durable off-table mirror succeed.
    if signed_head_seq <= 0 {
        return Ok(None);
    }
    let (mem_seq, mem_hash) = crate::revisions::read_revision_chain_head(conn)
        .context("witness: read memory_revisions head")?;
    let dual = witness::WitnessDualHead {
        signed_head_sequence: signed_head_seq,
        signed_head_hash: signed_head_hash.to_string(),
        revisions_head_sequence: mem_seq,
        revisions_head_hash: hex_lower(&mem_hash),
    };
    let now = chrono::Utc::now().timestamp();
    // v1.0.0 #1946 A — bind the OSS rollback counter (head sequence) so every
    // v1.0 witness is a `v: 2` record.
    let rollback = Some(witness::rollback_counter_for(signed_head_seq));
    // v1.0.0 #2370 — bind this database's genesis-derived identity so the
    // shared off-table anchor log filters per database (`v: 3`). A chain with
    // rows always has a genesis, so emission from this chokepoint carries it.
    let db_id = genesis_db_id(conn).context("witness: read genesis db-id")?;
    let cp = witness::build_signed_witness_checkpoint(&dual, rollback, db_id, now, &keypair)?;
    super::checkpoint_sql::insert_l1_gated(conn, &cp).context("witness: insert checkpoint")?;
    // v1.0.0 #1946 B — mirror the signed anchor OFF-TABLE so a whole-DB-file
    // rollback is detectable at the next `db::open`. #7241 - the append path
    // hands the checkpoint back for a post-commit, fire-and-forget mirror.
    if strict {
        witness::append_head_anchor_durable(&cp)?;
        witness::witness_record_committed_slot(signed_head_seq, true);
        return Ok(None);
    }
    Ok(Some(cp))
}

/// v0.9.0 G5b (#1822) — force-emit a dual-chain audit-head witness anchor for
/// the CURRENT chain head, bypassing the interval throttle. The graceful-
/// shutdown entry point: call before a clean daemon exit so the final head is
/// witnessed even if it did not reach a `WATERMARK_INTERVAL` boundary. No-op
/// when no witness key is enrolled.
///
/// # Errors
/// Returns an error when enrolled custody is unloadable, the checkpoint cannot
/// be built or inserted, or its off-table anchor cannot be durably persisted.
pub fn try_force_emit_audit_head_witness(conn: &Connection) -> Result<()> {
    let (head_seq, head_hash) = read_chain_head(conn)?;
    if head_seq <= 0 {
        return Ok(());
    }
    try_emit_audit_head_witness(conn, head_seq, &hex_lower(&head_hash), true, true).map(drop)
}

/// Backward-compatible fire-and-forget wrapper for operator/legacy call sites.
/// The daemon's final certification path uses the fallible sibling above.
pub fn force_emit_audit_head_witness(conn: &Connection) {
    if let Err(error) = try_force_emit_audit_head_witness(conn) {
        tracing::warn!(
            target: SIGNED_EVENTS_TRACE_TARGET,
            "audit-head witness shutdown flush failed (swallowed): {error:#}"
        );
    }
}
