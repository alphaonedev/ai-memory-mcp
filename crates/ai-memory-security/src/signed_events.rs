// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 / H-track substrate — append-only `signed_events` audit
//! table.
//!
//! # NSA CSI MCP Security mapping
//!
//! Primary defense against **NSA concern (g) Poor or missing audit
//! logs** and contributing implementation of **NSA recommendation (e)
//! Sign and verify MCP messages** + **(g) Instrument for logging and
//! detection** per the NSA Cybersecurity Information document on MCP
//! security (U/OO/6030316-26 \| PP-26-1834, May 2026, Version 1.0).
//! The V-4 cross-row hash chain (`prev_hash` SHA-256 over the prior
//! row's canonical bytes plus monotonic `sequence` counter) makes the
//! audit log tamper-evident even when individual row signatures are
//! valid: tampering with row N's content breaks row N+1's `prev_hash`
//! verification; tampering with `sequence` breaks the contiguity
//! check. Capability inventory anchor:
//! `v4_signed_events_chain` in
//! [`docs/compliance/_inventory/v1.0.0-capabilities.json`](../../docs/compliance/_inventory/v1.0.0-capabilities.json);
//! narrative in
//! [`docs/compliance/nsa-csi-mcp.html`](../../docs/compliance/nsa-csi-mcp.html)
//! §3.7 (concern g) and §4.7 (recommendation g).
//!
//! Each identity-bearing write (today: every `memory_link` insert
//! through `db::create_link` / `db::create_link_signed`) appends one
//! row to `signed_events` so a downstream auditor can replay the
//! exact sequence of attestation events the daemon emitted, without
//! having to scan the mutable `memory_links` table for "what did
//! this row look like at write time" — by construction, the
//! `payload_hash` captured here is SHA-256 over the same canonical-
//! CBOR bytes the H2 signer committed to.
//!
//! # Append-only invariant (row-level)
//!
//! This module exposes ONE writer ([`append_signed_event`]) and
//! ZERO mutators. There are no `UPDATE signed_events` or `DELETE
//! FROM signed_events` statements anywhere in the production
//! codepath. Operators that need to prune (compliance retention,
//! disk pressure) MUST do so via direct SQL with explicit
//! awareness that they are breaking the audit chain — that is the
//! deliberate escape hatch documented in
//! `migrations/sqlite/0020_v07_signed_events.sql`.
//!
//! The H5 test suite asserts (via grep over `src/`) that no
//! `UPDATE signed_events` / `DELETE FROM signed_events` strings
//! appear in production code outside doc comments — adding any
//! such call site will fail the build.
//!
//! # Cross-row tamper evidence (schema v34, #698 V-4 closeout)
//!
//! Since schema v34 the table carries TWO chain columns on top of
//! each row's Ed25519 `signature`:
//!
//! - **`prev_hash BLOB`** — SHA-256 (32 bytes) over the canonical-
//!   bytes encoding of the PRECEDING row (see
//!   [`canonical_chain_bytes`]). First row gets 32 zero bytes.
//! - **`sequence INTEGER`** — monotonically-increasing rank starting
//!   at 1, pinned by a `UNIQUE INDEX`.
//!
//! Together they form a SQL-side hash chain mirroring the JSONL
//! property in [`crate::audit`]. A `DELETE` of row N still passes
//! per-row signature verification on the surviving rows individually,
//! BUT row N+1's stored `prev_hash` will no longer match the
//! recomputed digest of the (now-missing) row N — the chain break is
//! detected at row N+1 by [`verify_chain`]. An `UPDATE` of any
//! column included in the canonical-bytes encoding propagates the
//! same way. A tampered `sequence` breaks the contiguity check.
//!
//! The cross-row chain is the LOAD-BEARING property; per-row Ed25519
//! signatures (the existing `signature` column) remain as defense-in-
//! depth.
//!
//! ## #2370 per-database anchor scoping — residual bounds (honest scoping)
//!
//! The #1946 off-table head-anchor log is scoped PER DATABASE via the
//! genesis-derived `db_id` ([`db_id_from_genesis_parts`], bound into the
//! witness `resolution` at `v: 3`), so sibling databases sharing one
//! witness mount no longer cross-contaminate rollback verdicts. Two
//! residuals remain BY DESIGN — do NOT overclaim:
//!
//! - **Wipe-and-reinit db_id rotation.** An attacker who replaces the
//!   database with a re-initialised chain mints a NEW genesis, so the
//!   fresh db_id matches none of the old anchors and the open resolves
//!   `RollbackCheck::NotApplicable` instead of `Evidence`. This is the
//!   SAME ESTIMABLE-not-ATTESTABLE boundary already disclosed for the
//!   rollback check as a whole (an imaged-disk attacker who snapshots DB
//!   + anchor together also wins); TPM2 NV / an off-host anchor is the
//!   residual-closing control. A rollback that wipes `signed_events` to
//!   EMPTY (no re-init) is still caught: a head-0 opener against any
//!   pinned anchor line stays on the Evidence path.
//! - **Mixed-version fleet high-water freeze.** A v3 WRITER paired with a
//!   pre-#2370 READER (which hard-rejects `v: 3` resolutions) makes the
//!   old reader's anchor high-water FREEZE at the last v1/v2 line — the
//!   old reader then WITHHOLDS (or under-detects newer rollbacks) until
//!   it is upgraded. One-release conservatism: legacy id-less lines are
//!   still counted by the new reader (over-detect toward Evidence, never
//!   suppression), and old readers never mint a FALSE verdict — they
//!   withhold. Upgrade every reader within one release.
//!
//! ## Relationship to [`crate::audit`] (JSONL chain)
//!
//! The JSONL audit log under `<audit_dir>/audit.log` remains the
//! cross-host portable evidence format with its own:
//!
//! - **Cross-line hash chain.** Each JSONL line carries `prev_hash`
//!   pointing to the prior line's `self_hash`; `ai-memory audit
//!   verify` recomputes the chain and exits non-zero on mismatch.
//! - **Monotonic sequence.** F2 (v0.7.0 round-2) wired the sequence
//!   counter to survive process restart so SIEMs detect dropped
//!   lines even before the chain check.
//! - **Append-only OS hint.** Best-effort `chflags(2)` /
//!   `FS_IOC_SETFLAGS`.
//!
//! The SQL chain (this module) is the daemon-local property; the
//! JSONL chain is the portable evidence the daemon hands off to a
//! SIEM. They are complementary, not redundant.
//!
//! ## When to use which surface
//!
//! | Question | Surface |
//! |---|---|
//! | "What did this signed link's bytes look like at write time?" | `signed_events.payload_hash` (binds canonical CBOR) |
//! | "Was the SQL substrate tampered with between `T0` and `T1`?" | `signed_events.prev_hash` + `signed_events.sequence` via [`verify_chain`] |
//! | "Was the on-disk audit log truncated?" | `audit.rs` JSONL chain |
//! | "Did the same key issue the create and the invalidate?" | `signed_events.signature` on both rows |
//!
//! # Out of scope
//!
//! - H4 (`memory_verify` MCP tool, `attest_level` enum surfacing).
//! - H6 (end-to-end test of the immutable chain).

use anyhow::{Context, Result};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};

#[allow(dead_code)]
pub mod event_types;
pub mod legacy_cutoff;

mod audit_trail;
mod canonical;
mod chain_verify;
pub mod checkpoint_sql;
mod cutoff_mint;
pub mod lineage_sql;
pub mod record_stop_gate;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod record_stop_gate_test_support {
    pub use super::checkpoint_sql::insert_gated as insert_checkpoint_gated;
    use std::path::{Path, PathBuf};

    pub use super::record_stop_gate::{
        SCOPE_RECORD_AND_READ_PLANE, SCOPE_RECORD_PLANE, WriteGateError,
    };

    #[must_use]
    pub fn conn_key(conn: &rusqlite::Connection) -> PathBuf {
        super::record_stop_gate::conn_key(conn)
    }

    pub fn engage_flag_for_key(key: &Path, issued_by: &str, scope: &str) {
        super::record_stop_gate::flag_for_key(key).engage(issued_by, scope);
    }

    pub fn release_flag_for_key(key: &Path) {
        super::record_stop_gate::flag_for_key(key).release();
    }

    pub fn gate_storage_conn_rusqlite(
        conn: &rusqlite::Connection,
        map_gate_err: fn(WriteGateError) -> rusqlite::Error,
    ) -> rusqlite::Result<()> {
        super::record_stop_gate::gate_storage_conn_rusqlite(conn, map_gate_err)
    }

    #[must_use]
    pub fn write_gate_err_to_rusqlite(e: WriteGateError) -> rusqlite::Error {
        super::record_stop_gate::write_gate_err_to_rusqlite(e)
    }

    pub fn gate_read_conn_l1(conn: &rusqlite::Connection) -> Result<(), WriteGateError> {
        super::record_stop_gate::gate_read_conn_l1(conn)
    }

    pub fn gate_l1_write_conn(conn: &rusqlite::Connection) -> Result<(), WriteGateError> {
        super::record_stop_gate::gate_l1_write_conn(conn)
    }

    pub fn gate_l1_write_conn_without_schema_gate(
        conn: &rusqlite::Connection,
    ) -> Result<(), WriteGateError> {
        super::record_stop_gate::gate_l1_write_conn_with_schema_gate(conn, None)
    }
}
mod key_ring;
mod row_signature;
mod verdicts;
mod witness_emit;
pub mod witness_push;

pub use audit_trail::{
    AuditTrailReport, SignatureCheck, compute_signature_verdict, verify_audit_trail,
};
pub use canonical::{
    CHAIN_HASH_V1_COMPAT_ENV, CHAIN_HEAD_SQL, GENESIS_ROW_SQL, SignedEvent, ZERO_HASH,
    canonical_chain_bytes, canonical_chain_bytes_v2, chain_digest_with_alg,
    chain_hash_tagged_with_alg, chain_hash_v2_enabled, compute_cause_hash,
    daemon_row_signing_input, daemon_row_signing_input_v2, db_id_from_genesis_parts, genesis_db_id,
    parse_chain_hash_tagged, payload_hash, read_chain_head, recompute_signed_row_hashes_at,
    with_daemon_signature,
};
pub use canonical::{SIGNED_EVENTS_TRACE_TARGET, hex_lower, signing_input_bytes};
pub use chain_verify::{
    ChainVerificationReport, SignatureFailureDetail, verify_chain, verify_chain_with_keyring,
};
#[cfg(feature = "sal-postgres")]
pub use cutoff_mint::{
    AnchorDue, ExistingCutoff, MintStep, commit_pg_mint, finish_mint, mint_step,
};
pub use cutoff_mint::{
    LegacyCutoffMint, LegacyCutoffMintRefusal, LegacyCutoffMinted, mint_legacy_cutoff,
};
pub use key_ring::{
    AUDIT_HISTORICAL_PUBKEYS_ENV, AuditKeyRing, KeyLookup, MAX_HISTORICAL_KEYS,
    derive_event_key_id, resolve_local_audit_anchor, signed_events_has_key_id,
    signed_events_has_suite_id,
};
pub use legacy_cutoff::{
    LEGACY_CUTOFF_EVENT_TYPE, LegacyCutoff, LegacyCutoffResolver, daemon_row_signing_preimage,
    daemon_row_signing_preimage_v2, is_v2_daemon_row_signature, legacy_cutoff_payload_hash,
};
pub use row_signature::{
    AgentAttestation, RowSignatureVerdict, SignatureFailure, SignerIdentity, SkipReason,
    classify_row_signature, classify_row_signature_v2, classify_row_signature_v2_tracking,
    classify_row_signature_with_keyring, classify_row_signature_with_keyring_tracking,
    resolve_sqlite_legacy_cutoff, resolve_sqlite_legacy_cutoff_with_keyring,
};
pub use verdicts::{
    CHAIN_MEMORY_REVISIONS, CHAIN_SIGNED_EVENTS, CauseBinding, HeadHashCheck, RoleSeparationCheck,
    RollbackCheck, TruncationCheck, WITNESS_CHAIN_MEMORY_REVISIONS, WITNESS_CHAIN_SIGNED_EVENTS,
    WitnessCheck, compute_cause_binding_verdict, compute_head_hash_verdict,
    compute_head_hash_verdict_v2, compute_role_separation_verdict, compute_rollback_verdict,
    compute_witness_verdict, exoneration_gated_head_hash, fold_head_hash_verdicts,
    verified_witness_dual_head,
};
pub use witness_emit::{force_emit_audit_head_witness, try_force_emit_audit_head_witness};

use canonical::row_to_event;
use witness_emit::maybe_emit_audit_head_witness;

/// v0.9.0 G13 (#1828) + v1.0.0 #1949 — the `identity.lineage.*` witness
/// event types, in one place for the (agent-scoped) witness reads both
/// backends run. Order matches the epoch-0-first narrative; the SQL
/// reads treat it as a set. #1949 appends `IDENTITY_LINEAGE_REVOCATION`.
pub const IDENTITY_LINEAGE_EVENT_TYPES: [&str; 4] = [
    event_types::IDENTITY_LINEAGE_GENESIS,
    event_types::IDENTITY_LINEAGE_SUCCESSION,
    event_types::IDENTITY_LINEAGE_RECOVERY,
    event_types::IDENTITY_LINEAGE_REVOCATION,
];

/// Append a single audit row.
///
/// INSERT-only. There is no companion `update_signed_event` or
/// `delete_signed_event` — the append-only invariant is enforced at
/// the API surface, not via a SQLite trigger (a trigger would also
/// block the documented operator-driven pruning escape hatch).
///
/// # Errors
///
/// Returns the underlying `rusqlite` error if the INSERT fails
/// (typically a duplicate UUIDv4 — vanishingly rare but surfaced
/// rather than ignored so the audit chain never silently drops a
/// row).
pub fn append_signed_event(conn: &Connection, event: &SignedEvent) -> Result<()> {
    // v34 (#698 V-4 closeout) / Cluster-C SEC-3 (issue #767): compute
    // chain head + INSERT in a single IMMEDIATE transaction so the
    // (read MAX(sequence), INSERT new row) pair is atomic against
    // concurrent writers on the same connection mutex.
    //
    // SQLite serializes write transactions, but a concurrent
    // BEGIN IMMEDIATE on a sibling connection that beats us to the
    // wal-write lock would otherwise let us read a stale head and
    // then INSERT a duplicate sequence. The UNIQUE INDEX on
    // `sequence` (idx_signed_events_sequence) makes the worst case
    // a `SQLITE_CONSTRAINT_UNIQUE` error from this fn — the chain
    // never silently breaks even on race. Callers that batch
    // appends through the project's `Arc<Mutex<Connection>>` pool
    // see no contention; we still wrap in IMMEDIATE for correctness
    // under multi-connection deployments (the deferred-audit
    // drainer opens its own connection on the same DB file).
    //
    // SEC-3 specifically: `rusqlite::Connection::unchecked_transaction`
    // defaults to BEGIN DEFERRED — the prior comment claiming
    // IMMEDIATE was a bug that let two writers on sibling
    // connections both read a stale chain head, with one losing the
    // INSERT race to `SQLITE_CONSTRAINT_UNIQUE` and (when invoked
    // through the deferred-audit drainer) silently dropping the
    // audit row. We now use `transaction_with_behavior(Immediate)`
    // to grab the wal-write lock at BEGIN time so the read-then-
    // INSERT pair is serialized at the SQLite layer.
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)
        .context("append signed_event: begin IMMEDIATE tx")?;
    let anchor = append_signed_event_no_tx(&tx, event)?;
    commit_and_emit(tx, anchor).context("append signed_event: commit tx")?;
    Ok(())
}

/// #7241 - the single sqlite commit helper for a transaction that appended
/// signed events: COMMIT first, then record the off-table audit anchors the
/// appends produced. A failed commit returns its error and drops the anchors
/// unrecorded, so a rolled-back append never anchors a head that does not
/// exist (and never claims the watermark throttle).
///
/// # Errors
///
/// Returns the `rusqlite` error of the `COMMIT`.
pub fn commit_and_emit(
    tx: rusqlite::Transaction<'_>,
    anchor: crate::governance::audit::PendingAuditAnchor,
) -> rusqlite::Result<()> {
    tx.commit()?;
    anchor.emit_after_commit();
    Ok(())
}

/// Append a signed event using the caller's already-open transaction.
///
/// Use this when the caller is mid-transaction (e.g.
/// `invalidate_link` after its `BEGIN IMMEDIATE` for the UPDATE +
/// audit-INSERT atom). The public `append_signed_event` wrapper
/// adds its own IMMEDIATE tx; calling that from inside a wrapping
/// tx fails on SQLite (nested transactions are not supported on
/// the same connection). This variant takes a `Connection`-like
/// reference (works for both `Connection` and `Transaction`) and
/// inserts directly.
///
/// # Errors
///
/// Returns the underlying `rusqlite` error if the chain-head read
/// fails or the INSERT itself fails. Callers MUST rollback their
/// own transaction on error.
///
/// #7241 - the returned [`PendingAuditAnchor`](crate::governance::audit::PendingAuditAnchor)
/// carries the off-table audit anchors of this append. The caller that
/// commits the transaction emits it only AFTER the commit succeeded
/// ([`commit_and_emit`]), or folds it into its own pending anchor when an
/// outer caller owns the commit.
pub fn append_signed_event_no_tx(
    conn: &Connection,
    event: &SignedEvent,
) -> Result<crate::governance::audit::PendingAuditAnchor> {
    // #10074 (S-2, S-3) — the cutoff row is written only by the operator mint.
    if event.event_type == LEGACY_CUTOFF_EVENT_TYPE {
        anyhow::bail!(
            "append signed_event: event_type {LEGACY_CUTOFF_EVENT_TYPE} is reserved for the \
             operator legacy-cutoff mint"
        );
    }
    let (max_seq, prev_hash) = read_chain_head(conn).context("append signed_event: read head")?;
    let next_seq = max_seq + 1;

    // #1925 (CWE-347) — re-sign daemon-signed rows over the identity-bearing
    // tuple now that `sequence` is assigned, so the per-row Ed25519 signature
    // commits to agent_id/event_type/attest_level/timestamp/sequence and not
    // `payload_hash` alone. This single sqlite writer is the ONE chokepoint
    // every producer routes through (`with_daemon_signature`, the
    // `governance.check` emitter, the deferred-audit sink), so binding it here
    // covers every sqlite daemon-signed row uniformly without touching the
    // decentralised signing call sites. Only when a daemon key is installed AND
    // the row is daemon-signed; recorder/lineage/unsigned rows are left
    // untouched (their signatures carry a distinct role and MUST NOT be
    // replaced). #10074: the row signature is made under
    // `DaemonDomain::EventRow` and verifies under that one form only.
    let use_v2 = chain_hash_v2_enabled();
    let signature: Option<Vec<u8>> = if event.attest_level
        == crate::models::AttestLevel::DaemonSigned.as_str()
        && event.signature.is_some()
    {
        let row_view = SignedEvent {
            sequence: next_seq,
            prev_hash: prev_hash.to_vec(),
            ..event.clone()
        };
        let input = if use_v2 {
            daemon_row_signing_input_v2(&row_view)
        } else {
            daemon_row_signing_input(&row_view)
        };
        match crate::governance::daemon_signer::sign(
            crate::governance::daemon_signer::DaemonDomain::EventRow,
            &input,
        ) {
            Some((sig, _)) => Some(sig),
            None => event.signature.clone(),
        }
    } else {
        event.signature.clone()
    };

    let effective_key_id = derive_event_key_id(&event.attest_level, event.key_id.as_deref());
    let has_key_id = signed_events_has_key_id(conn);
    let has_suite_id = signed_events_has_suite_id(conn);
    const APPEND_SIGNED_EVENT_CTX: &str = "append signed_event";
    if has_key_id && has_suite_id {
        conn.execute(
            "INSERT INTO signed_events \
                (id, agent_id, event_type, payload_hash, signature, attest_level, timestamp, \
                 prev_hash, sequence, cause_hash, key_id, suite_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                event.id,
                event.agent_id,
                event.event_type,
                event.payload_hash,
                signature,
                event.attest_level,
                event.timestamp,
                prev_hash.to_vec(),
                next_seq,
                event.cause_hash,
                effective_key_id,
                event.suite_id,
            ],
        )
        .context(APPEND_SIGNED_EVENT_CTX)?;
    } else if has_key_id {
        conn.execute(
            "INSERT INTO signed_events \
                (id, agent_id, event_type, payload_hash, signature, attest_level, timestamp, \
                 prev_hash, sequence, cause_hash, key_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                event.id,
                event.agent_id,
                event.event_type,
                event.payload_hash,
                signature,
                event.attest_level,
                event.timestamp,
                prev_hash.to_vec(),
                next_seq,
                event.cause_hash,
                effective_key_id,
            ],
        )
        .context(APPEND_SIGNED_EVENT_CTX)?;
    } else {
        conn.execute(
            "INSERT INTO signed_events \
                (id, agent_id, event_type, payload_hash, signature, attest_level, timestamp, \
                 prev_hash, sequence, cause_hash) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                event.id,
                event.agent_id,
                event.event_type,
                event.payload_hash,
                signature,
                event.attest_level,
                event.timestamp,
                prev_hash.to_vec(),
                next_seq,
                event.cause_hash,
            ],
        )
        .context(APPEND_SIGNED_EVENT_CTX)?;
    }

    // v0.8.1 #1850 (CWE-354) — stamp the just-written chain head into the
    // #697 append-only forensic JSONL chain as an OFF-TABLE truncation
    // anchor (throttled to one write per `WATERMARK_INTERVAL` appends).
    // `verify_audit_trail` reads the last anchor back and flags
    // `db_head < anchored_head` — a tail truncation that a contiguous
    // surviving `1..=(head-N)` chain would otherwise hide as `chain_intact`.
    // The hash binds the anchor to the head row's content (it is exactly
    // what the NEXT row's `prev_hash` would be). Sink-gated. The anchor is
    // best-effort: when its genesis `db_id` is absent or cannot be READ the
    // emission is skipped (WARN, and a read error is counted) and the append
    // still succeeds; the next emission-due append retries (3-agent vote
    // (6def5ab6), #7604).
    //
    // #7241 - the anchor is only COMPUTED here: it is returned as a pending
    // value and recorded by the committing owner after `COMMIT` succeeded
    // (`commit_and_emit`). Recording it in the caller's transaction left an
    // anchor above the surviving head after a rollback (a false truncation
    // verdict) and burned the throttle, so the next append that reused the
    // sequence with a different row went un-anchored and convicted the head
    // row of tampering (a false head-hash mismatch). This is the single
    // append chokepoint (both the public `append_signed_event` tx wrapper and
    // every direct `_no_tx` caller route through here), so one wiring point
    // anchors every write path.
    let head_view = SignedEvent {
        sequence: next_seq,
        prev_hash: prev_hash.to_vec(),
        // #1925 — anchor the STORED (re-signed) signature so the off-table
        // watermark matches what a verifier recomputes for the next row's
        // prev_hash (canonical_chain_bytes_v2 commits signature + prev_hash).
        signature: signature.clone(),
        ..event.clone()
    };
    let mut hasher = Sha256::new();
    if use_v2 {
        hasher.update(canonical_chain_bytes_v2(&head_view));
    } else {
        hasher.update(canonical_chain_bytes(&head_view));
    }
    let head_hash_hex = hex_lower(hasher.finalize().as_slice());
    // v1.0.0 #2955 — stamp this database's genesis-derived identity into the
    // shared on-host watermark so a restored / rotated / co-located sibling DB's
    // anchor can never be read back as THIS db's high-water. Resolve the
    // (query-bearing) db_id ONLY when an emission is actually due — the cheap
    // peek keeps the genesis read off the 63-of-64 non-emitting appends,
    // mirroring the witness lane's interval pre-check.
    let mut anchor = crate::governance::audit::PendingAuditAnchor::none();
    if crate::governance::audit::watermark_emission_due(next_seq) {
        // #7228 — never anchor a db_id-less (legacy) watermark: the reader counts
        // it against EVERY opener of the shared sink. An absent genesis skips the
        // emission (one WARN). A genesis READ ERROR also skips it (a WARN per
        // skip, counted) and the append still succeeds, so the chain never
        // stalls and best-effort callers keep their audit row; the skip backs
        // the retry off one WATERMARK_INTERVAL (one WARN per due window), so
        // the next emission-due append retries. decision
        // (#7238, #7239, #7604): skip over fail closed, 3-agent vote (6def5ab6),
        // 3-0 for skip, because failing the append stalled the chain permanently
        // and left best-effort callers committing with no audit row. Postgres
        // matches (savepoint around the genesis read).
        match genesis_db_id(conn) {
            Ok(Some(db_id)) => {
                anchor = crate::governance::audit::PendingAuditAnchor::watermark(
                    next_seq,
                    &head_hash_hex,
                    &db_id,
                );
            }
            Ok(None) => crate::governance::audit::warn_watermark_skipped_no_genesis(),
            Err(e) => {
                #[cfg(test)]
                tests::force_rollback_after_genesis_error(conn);
                // #7678 (ERRORS-19) - an I/O-class error (IOERR / FULL / NOMEM)
                // can roll the caller's transaction back on its own. The
                // connection is then in autocommit and the audit row this
                // function just inserted is gone, so skipping the watermark and
                // returning Ok would report a write that did not happen: fail
                // closed. A decode error leaves the transaction intact and keeps
                // the voted skip.
                if conn.is_autocommit() {
                    return Err(e.context(
                        "genesis read error rolled back the append transaction (audit watermark)",
                    ));
                }
                crate::governance::audit::warn_watermark_skipped_genesis_read_error(&e);
                anchor = crate::governance::audit::PendingAuditAnchor::genesis_skip(next_seq);
                crate::governance::audit::note_genesis_skip_in_transaction(next_seq);
            }
        }
    }

    // v0.9.0 G5b (#1822) — INDEPENDENT dual-chain audit-head witness anchor.
    // Emitted on the SAME `WATERMARK_INTERVAL` cadence (throttled), in the
    // caller's transaction so the witness checkpoint row lands atomically with
    // the head it binds. Opt-in (no-op unless a witness key is enrolled) +
    // fire-and-forget (a witness failure NEVER fails the append). This is the
    // single sqlite append chokepoint, so one wiring point witnesses every
    // path. #7241 - its OFF-TABLE head-anchor mirror rides the pending anchor
    // and is written after commit, so a rollback cannot leave a mirror of a
    // checkpoint the rollback discarded.
    if let Some(cp) = maybe_emit_audit_head_witness(conn, next_seq, &head_hash_hex) {
        anchor = anchor.with_head_anchor_for_seq(cp, next_seq, false);
    }

    Ok(anchor)
}

/// v1.0.0 #2004 (spec §5.3) — typed disposition of one
/// [`emit_reanchor_ceremony`] run. An EXPLICIT operator ceremony must never
/// collapse "skipped because nothing is enrolled" with "your enrolled key is
/// broken" (PR #2214 audit F4): the former is an opt-in no-op, the latter is
/// a failure the operator must see (with a distinct reason + non-zero exit at
/// the CLI).
#[derive(Debug)]
pub enum ReAnchorOutcome {
    /// The ceremony ran: the anchor checkpoint was built, signed, and
    /// inserted. Carries the inserted checkpoint for display; verifiers must
    /// RELOAD the persisted row (PR #2214 audit F3), never trust this copy.
    Anchored(Box<crate::models::Checkpoint>),
    /// Opt-in no-op: no audit-witness custody is enrolled at all.
    SkippedNoCustody,
    /// No-op: the `signed_events` chain is empty — nothing to anchor.
    SkippedEmptyChain,
    /// FAILURE: witness key material exists but cannot sign (corrupt /
    /// half-enrolled / public-only custody). Nothing was persisted.
    KeyUnloadable(String),
    /// FAILURE (#2242): the pre-countersign [`verify_audit_trail`] pass found
    /// the chain DIRTY (hash-chain break, sequence gap, anchored tail
    /// truncation, witness/head-hash anchor mismatch, or any other verdict
    /// [`AuditTrailReport::is_clean`] treats as dirty). The ceremony REFUSES
    /// to countersign — a re-anchor over a tampered head would convert
    /// recoverable tamper-EVIDENCE into a fresh signed false statement.
    /// Carries a human-readable summary of the dirty verdicts. Nothing was
    /// persisted.
    RefusedChainDirty(String),
    /// FAILURE (#10521 Phase 3 — anti-downgrade): a prior re-anchor ceremony
    /// already advanced this chain to a higher-security suite (`current`), so
    /// re-anchoring back to a weaker suite (`requested`, e.g. `MlDsa87` ->
    /// `Ed25519Sha256`) fails closed. Nothing was persisted.
    RefusedSuiteDowngrade {
        /// Highest previously anchored suite tag.
        current: u64,
        /// Requested (weaker) suite tag.
        requested: u64,
    },
}

impl ReAnchorOutcome {
    /// Stable machine-readable reason tag for the non-`Anchored` states
    /// (the CLI JSON `reason` field + test pins).
    #[must_use]
    pub fn reason_tag(&self) -> Option<&'static str> {
        match self {
            Self::Anchored(_) => None,
            Self::SkippedNoCustody => Some("witness_custody_absent"),
            Self::SkippedEmptyChain => Some("empty_chain"),
            Self::KeyUnloadable(_) => Some("witness_key_unloadable"),
            Self::RefusedChainDirty(_) => Some("chain_verification_failed"),
            Self::RefusedSuiteDowngrade { .. } => Some("suite_downgrade_refused"),
        }
    }
}

/// Read the highest previously anchored [`crate::identity::suite::SuiteId`] from
/// SQLite `checkpoints` for anti-downgrade enforcement (#10521 Phase 3).
fn highest_anchored_suite_sqlite(
    conn: &Connection,
) -> Result<Option<crate::identity::suite::SuiteId>> {
    let mut stmt = conn.prepare(
        "SELECT resolution FROM checkpoints \
         WHERE condition_type = ?1 AND resolution IS NOT NULL",
    )?;
    let rows = stmt.query_map([crate::models::ConditionType::ReAnchor.as_str()], |r| {
        r.get::<_, String>(0)
    })?;
    let mut highest: Option<crate::identity::suite::SuiteId> = None;
    for row in rows {
        let res = row?;
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&res)
            && let Some(tag) = v.get("suite_id").and_then(serde_json::Value::as_u64)
            && let Some(suite) = crate::identity::suite::SuiteId::from_tag(tag)
            && highest.is_none_or(|cur| suite.security_rank() > cur.security_rank())
        {
            highest = Some(suite);
        }
    }
    Ok(highest)
}

/// v1.0.0 #2004 (spec §5.3) — OPERATOR-INVOKED crypto-agility re-anchor
/// ceremony over the local SQLite `signed_events` chain using the default
/// [`crate::identity::suite::SuiteId::Ed25519Sha256`] suite.
///
/// For post-quantum (`MlDsa87` or `HybridEd25519MlDsa87`) ceremonies, use
/// [`emit_reanchor_ceremony_for_suite`].
///
/// # Errors
/// The custody-dir resolution, head read, checkpoint build, or insert failed.
pub fn emit_reanchor_ceremony(conn: &Connection) -> Result<ReAnchorOutcome> {
    emit_reanchor_ceremony_for_suite(conn, None)
}

/// `#10521` Phase 3 — suite-aware crypto-agility re-anchor ceremony over the
/// local SQLite `signed_events` chain.
///
/// When `target_suite` is `None`, defaults to `SuiteId::Ed25519Sha256` (preserving
/// v1.0.0 behaviour) unless a prior re-anchor already advanced the chain, in
/// which case downgrading fails closed with [`ReAnchorOutcome::RefusedSuiteDowngrade`].
/// When `target_suite` is `Some(SuiteId::MlDsa87)` or
/// `Some(SuiteId::HybridEd25519MlDsa87)`, loads the ML-DSA-87 witness custody
/// (`audit-witness.mldsa87.{pub,priv}`) with zero silent fallback.
///
/// # Errors
/// The custody-dir resolution, head read, checkpoint build, or insert failed.
pub fn emit_reanchor_ceremony_for_suite(
    conn: &Connection,
    target_suite: Option<crate::identity::suite::SuiteId>,
) -> Result<ReAnchorOutcome> {
    use crate::governance::audit::{self as witness, WitnessCustody, WitnessMlDsa87Custody};
    use crate::identity::suite::{SuiteId, verify_no_downgrade};

    let suite = target_suite.unwrap_or(SuiteId::Ed25519Sha256);
    let keypair = match witness::inspect_witness_custody()? {
        WitnessCustody::Absent => return Ok(ReAnchorOutcome::SkippedNoCustody),
        WitnessCustody::Unloadable(detail) => {
            return Ok(ReAnchorOutcome::KeyUnloadable(detail));
        }
        WitnessCustody::Signer(kp) => kp,
    };
    let pq_keypair = if suite.is_post_quantum() {
        match witness::inspect_witness_mldsa87_custody()? {
            WitnessMlDsa87Custody::Absent => {
                return Ok(ReAnchorOutcome::KeyUnloadable(format!(
                    "ml-dsa-87 witness custody absent for suite {} — enrol audit-witness.mldsa87.{{pub,priv}}",
                    suite.as_str()
                )));
            }
            WitnessMlDsa87Custody::Unloadable(detail) => {
                return Ok(ReAnchorOutcome::KeyUnloadable(detail));
            }
            WitnessMlDsa87Custody::Signer(kp) => Some(kp),
        }
    } else {
        None
    };
    let (head_seq, head_hash) = read_chain_head(conn).context("re-anchor: read chain head")?;
    if head_seq <= 0 {
        return Ok(ReAnchorOutcome::SkippedEmptyChain);
    }
    if let Some(prior_suite) = highest_anchored_suite_sqlite(conn)?
        && verify_no_downgrade(prior_suite, suite).is_err()
    {
        return Ok(ReAnchorOutcome::RefusedSuiteDowngrade {
            current: prior_suite.tag(),
            requested: suite.tag(),
        });
    }
    let report = verify_audit_trail(conn, None, None).context("re-anchor: verify audit trail")?;
    if !report.is_clean() {
        return Ok(ReAnchorOutcome::RefusedChainDirty(dirty_chain_summary(
            &report,
        )));
    }
    let now_dt = chrono::Utc::now();
    let prior_head_sequence =
        u64::try_from(head_seq).context("re-anchor: chain head sequence is negative")?;
    let cp = witness::build_signed_reanchor_checkpoint_with_pqc(
        &head_hash,
        prior_head_sequence,
        suite,
        &now_dt.to_rfc3339(),
        now_dt.timestamp(),
        &keypair,
        pq_keypair.as_deref(),
    )?;
    checkpoint_sql::insert_l1_gated(conn, &cp).context("re-anchor: insert checkpoint")?;
    Ok(ReAnchorOutcome::Anchored(Box::new(cp)))
}

/// v1.0.0 #2242 — render the DIRTY verdicts of an [`AuditTrailReport`] into
/// the human-readable refusal detail carried by
/// [`ReAnchorOutcome::RefusedChainDirty`]. Mirrors the dirty arms of
/// [`AuditTrailReport::is_clean`] EXACTLY (a withheld `Unknown` / clean
/// verdict is never listed), so the operator sees WHY the ceremony refused
/// — which tamper class fired — not just that it did.
pub fn dirty_chain_summary(report: &AuditTrailReport) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !report.chain_intact {
        match report.first_break_sequence {
            Some(seq) => parts.push(format!("hash-chain break at sequence {seq}")),
            None => parts.push("hash-chain break".to_string()),
        }
    }
    if !report.sequence_gaps.is_empty() {
        parts.push(format!("sequence gaps {:?}", report.sequence_gaps));
    }
    if !report.signature_failures.is_empty() {
        parts.push(format!(
            "signature failures at sequence(s) {:?}",
            report.signature_failures
        ));
    }
    if !report.revisions_chain.is_clean() {
        parts.push(format!(
            "memory_revisions chain dirty (intact={}, first_break={:?}, gaps={:?}, sig_failures={:?})",
            report.revisions_chain.chain_intact,
            report.revisions_chain.first_break_sequence,
            report.revisions_chain.sequence_gaps,
            report.revisions_chain.signature_failures,
        ));
    }
    if matches!(report.truncation, TruncationCheck::Detected { .. }) {
        parts.push(format!("tail truncation {:?}", report.truncation));
    }
    if matches!(
        report.witness,
        WitnessCheck::Detected { .. } | WitnessCheck::Forged { .. } | WitnessCheck::Missing
    ) {
        parts.push(format!("witness anchor {:?}", report.witness));
    }
    if matches!(report.cause_binding, CauseBinding::Detected { .. }) {
        parts.push(format!("cause binding {:?}", report.cause_binding));
    }
    if matches!(
        report.role_separation,
        RoleSeparationCheck::Forged { .. }
            | RoleSeparationCheck::Misconfigured { .. }
            | RoleSeparationCheck::Missing
    ) {
        parts.push(format!("role separation {:?}", report.role_separation));
    }
    if matches!(
        report.lineage,
        crate::identity::lineage::LineageCheck::Forged { .. }
            | crate::identity::lineage::LineageCheck::Missing
    ) {
        parts.push(format!("identity lineage {:?}", report.lineage));
    }
    if matches!(
        report.rollback,
        RollbackCheck::Evidence { .. } | RollbackCheck::Missing
    ) {
        parts.push(format!("rollback evidence {:?}", report.rollback));
    }
    if matches!(report.head_hash, HeadHashCheck::Mismatch { .. }) {
        parts.push(format!("head-hash anchor {:?}", report.head_hash));
    }
    if parts.is_empty() {
        // Defensive: is_clean() said dirty but no arm above matched — a
        // future is_clean() extension not mirrored here. Refuse with the
        // full report rather than an empty (uninformative) detail.
        parts.push(format!("audit trail dirty: {report:?}"));
    }
    parts.join("; ")
}

/// Read-only listing.
///
/// When `agent_id` is `Some`, restricts to that agent's events;
/// when `None`, returns every agent's events. Ordering is
/// `timestamp ASC, id ASC` so callers iterating with
/// `(limit, offset)` see a stable sequence even when two events
/// share the same RFC3339 second-precision timestamp (the `id`
/// tiebreaker keeps the order deterministic across calls).
///
/// # Errors
///
/// Returns the underlying `rusqlite` error if the query or row
/// decode fails.
pub fn list_signed_events(
    conn: &Connection,
    agent_id: Option<&str>,
    limit: usize,
    offset: usize,
) -> Result<Vec<SignedEvent>> {
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let offset_i64 = i64::try_from(offset).unwrap_or(0);
    let key_id_expr = if signed_events_has_key_id(conn) {
        "key_id"
    } else {
        "NULL"
    };
    if let Some(agent) = agent_id {
        let mut stmt = conn.prepare(&format!(
            "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, timestamp, \
                    prev_hash, COALESCE(sequence, 0), cause_hash, {key_id_expr} \
             FROM signed_events \
             WHERE agent_id = ?1 \
             ORDER BY timestamp ASC, id ASC \
             LIMIT ?2 OFFSET ?3"
        ))?;
        let rows = stmt.query_map(params![agent, limit_i64, offset_i64], row_to_event)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    } else {
        let mut stmt = conn.prepare(&format!(
            "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, timestamp, \
                    prev_hash, COALESCE(sequence, 0), cause_hash, {key_id_expr} \
             FROM signed_events \
             ORDER BY timestamp ASC, id ASC \
             LIMIT ?1 OFFSET ?2"
        ))?;
        let rows = stmt.query_map(params![limit_i64, offset_i64], row_to_event)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    thread_local! {
        /// #7678 seam: when set, the genesis-read error arm of
        /// `append_signed_event_no_tx` first ends the caller's transaction, the
        /// way an I/O-class SQLite error (IOERR / FULL / NOMEM) does on its own.
        static ROLLBACK_AFTER_GENESIS_ERROR: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
    }

    /// #7678 seam body (called from the production arm under `cfg(test)`).
    pub(super) fn force_rollback_after_genesis_error(conn: &Connection) {
        if ROLLBACK_AFTER_GENESIS_ERROR.with(std::cell::Cell::get) {
            conn.execute_batch("ROLLBACK")
                .expect("end the transaction the way an I/O-class error does");
        }
    }

    /// #7678 test setter keeping `ROLLBACK_AFTER_GENESIS_ERROR` private to `tests`.
    pub(super) fn set_rollback_after_genesis_error(enabled: bool) {
        ROLLBACK_AFTER_GENESIS_ERROR.with(|c| c.set(enabled));
    }
}

#[cfg(test)]
mod append_and_list_tests;
#[cfg(test)]
mod invariants_and_decode_tests;
#[cfg(test)]
mod verdict_and_audit_tests;
