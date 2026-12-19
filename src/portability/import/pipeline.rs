// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Fail-closed atomic import orchestrator across all Portability-v2 record classes.

use anyhow::{Context, Result};
use rusqlite::Connection;

use super::apply_archived::{
    apply_archived_memories, apply_archived_memory_links, apply_namespace_meta,
};
use super::apply_live::{apply_forget_tombstones, apply_links, apply_memories};
use super::apply_signed::{
    apply_agent_lineage, apply_governance_rules, apply_memory_revisions, apply_model_attestations,
    apply_signed_events,
};
use super::lineage_state::{
    destination_prior_state, rebind_from_verified_lineage, rebind_kept,
    verify_staged_revision_chain,
};
use super::types::{IMPORT_TRACE_TARGET, ImportOptions, ImportReport};
use crate::identity::lineage::LineageCheck;
use crate::portability::emit::{ExportEnvelope, SPEC_VERSION_V2};
use crate::signed_events::TruncationCheck;

/// Import the full v2 envelope into `conn`, FAIL-CLOSED and ALL-OR-NOTHING.
///
/// Returns a per-class [`ImportReport`] ONLY when the whole bundle landed and
/// the imported signed spine re-verified. Idempotent at the row level (every
/// raw insert is `INSERT OR IGNORE` on the primary key; memories are id-keyed
/// skip-if-present), so re-importing the same envelope is a no-op. Never
/// re-signs; preserves every signed byte.
///
/// # Errors
/// Returns `Err` (and applies ZERO rows — the transaction rolls back) when:
/// - the envelope's `spec_version` is not the supported `"2"`, or its
///   `db_schema_version` is NEWER than the destination's applied schema
///   (#2210 — a newer-producer bundle must refuse loudly, never partially
///   ingest);
/// - a DTO cannot be reconstructed (a closed-vocabulary slug outside its enum —
///   a malformed / tampered bundle);
/// - a row insert hits a DB fault;
/// - the imported audit spine does not re-verify (a tampered / truncated /
///   malformed bundle) — the fail-closed spine gate;
/// - the staged `memory_revisions` chain does not replay (#2209 — a tampered
///   revision row, a duplicate/gapped sequence from merging a foreign chain
///   into a non-empty destination, or a broken `prev_hash` link);
/// - the staged `agent_lineage` succession chains verify as FORGED (#2209 —
///   a tampered lineage record, or a bundle chain that forks the
///   destination's existing key-succession history);
/// - a RAW `INSERT OR IGNORE` lane's insert was suppressed by a DIVERGENT
///   surviving row at the same key (#3149 — a `forget_tombstones` erasure
///   receipt or a write-once `model_attestations` TOFU pin whose destination
///   twin carries different bytes). Silently keeping the destination row while
///   REPORTING the bundle's as staged would falsify the report, so the import
///   refuses instead.
///
/// The `#2571` lanes (`archived_memories`, `archived_memory_links`,
/// `namespace_meta`) are deliberately NOT in that list. A same-key row there
/// is a MERGE outcome between two independently-running nodes, not evidence
/// that the bundle is corrupt — two nodes that each edited a federated memory
/// hold different `in_place_edit` snapshots under the same id as a matter of
/// course. Refusing the bundle would make a repeat restore permanently red on
/// a steady-state condition (the same objection-O9 reasoning `cli::io`'s
/// import exit code already records), so #3151 gives them the LIVE lane's
/// disposition instead: keep the destination's row, do NOT count it as
/// staged, and emit a per-row WARN + a `*_skipped_divergent` counter so the
/// drop is never silent.
pub(super) fn import_full_envelope(
    conn: &Connection,
    env: &ExportEnvelope,
    opts: &ImportOptions,
) -> Result<ImportReport> {
    // ── FAIL-CLOSED envelope gate (#2210) ──
    // Defense-in-depth twin of the parse-time checks in `cli::io` (this
    // function is the funnel — every caller must be covered).
    if env.spec_version != SPEC_VERSION_V2 {
        anyhow::bail!(
            "portability import REJECTED (fail-closed): unsupported spec_version {:?} — this \
             node understands spec_version {SPEC_VERSION_V2:?}; the bundle was produced by a \
             newer/unknown spec, so importing it here could silently drop signed record \
             classes. Upgrade this node instead; NO rows were applied",
            env.spec_version
        );
    }
    let dest_schema = crate::portability::emit::db_schema_version(conn)
        .context("portability import: could not read the destination's applied schema version")?;
    if env.db_schema_version > dest_schema {
        anyhow::bail!(
            "portability import REJECTED (fail-closed): the bundle was exported from \
             db_schema_version {} but this destination is at {dest_schema} — a newer producer \
             may carry record shapes this node cannot faithfully ingest. Upgrade this node \
             first; NO rows were applied",
            env.db_schema_version
        );
    }
    // ── Pre-ship 3x7 advisory — the explicit-trust posture is LOUD. ──
    // Under `--trust-source`, ordinary wire authorship claims
    // (`metadata.agent_id`) are preserved by design.  Public-key bindings are
    // different: operator trust is not target-agent possession, so an
    // imported `_agents.agent_pubkey` is stripped and reported below.  The
    // destination's v97 history ledger remains the only trust authority.
    if opts.trust_source {
        tracing::warn!(
            target: IMPORT_TRACE_TARGET,
            "--trust-source: wire metadata.agent_id claims are preserved, but imported \
             _agents public-key bindings are stripped and reported because operator trust is \
             not proof of target-agent key possession (#3464)"
        );
    }
    // ── ALL-OR-NOTHING: one transaction wraps the entire apply. ──
    // Take the write reservation BEFORE the destination trust snapshot.
    // BEGIN DEFERRED allowed another writer to commit after that snapshot,
    // making verification use a stale/revoked key and the later write upgrade
    // fail with un-retried SQLITE_BUSY_SNAPSHOT (#2250). IMMEDIATE either
    // acquires the reservation before any trust read or returns retriable busy
    // without applying any rows.
    let tx = begin_atomic_import(conn)?;
    // #10027 (V-3) — read the destination's prior identity state for every
    // agent the bundle carries a lineage for BEFORE any bundle row is staged,
    // and refuse a bundle that would overwrite it.
    let prior_lineage = destination_prior_state(&tx, env)?;
    // #10031 — the `memory_atom_columns[]` sidecar is checked against the
    // bundle before any write, and the rows it names that the destination
    // already holds are noted so the apply touches only the rows THIS
    // import writes.
    let atom_present = check_atom_columns(&tx, env)?;
    let mut report = apply_all_classes(&tx, env, opts)?;
    // #10027 (V-1/V-2) — the bundle's own key-binding claim was stripped by
    // both lanes above (#3464); rebind ONLY the key a verified walk of the
    // staged chain proves, through the ledger, before the verdict below.
    let rebound = rebind_from_verified_lineage(&tx, env, &prior_lineage, &mut report)?;
    // #10031 — after every live insert, inside the same transaction: any
    // refusal here rolls the whole import back. #10411 F1 — an atom whose
    // parent is absent is restored with atom_of NULL and counted.
    let atoms = crate::portability::atom_columns::apply(&tx, &env.memory_atom_columns, &|id| {
        !atom_present.contains(id)
    })?;
    report.atom_parents_absent = atoms.parents_absent.total();
    report.atom_parents_absent_warnings = atoms.parents_absent.warnings();

    // ── FAIL-CLOSED spine gate ──
    // Re-verify the STAGED audit spine with the substrate's own authoritative
    // verifier. A tampered interior row breaks the next row's `prev_hash` link;
    // a truncated/removed interior row opens a sequence gap; a detected
    // tail-truncation trips `TruncationCheck::Detected`. Any of these ⇒ REFUSE
    // and roll the whole import back.
    let audit = crate::signed_events::verify_audit_trail(&tx, None, None)
        .context("portability import: could not re-verify the imported audit spine")?;
    let chain_ok = audit.chain_intact
        && audit.sequence_gaps.is_empty()
        && !matches!(audit.truncation, TruncationCheck::Detected { .. });
    if !chain_ok {
        // The `Transaction` drops on this early return → full ROLLBACK.
        anyhow::bail!(
            "portability import REJECTED (fail-closed): the imported signed audit spine \
             did not re-verify (chain_intact={}, sequence_gaps={}, truncation={:?}) — the \
             bundle is malformed, tampered, or truncated; NO rows were applied",
            audit.chain_intact,
            audit.sequence_gaps.len(),
            audit.truncation
        );
    }
    report.reverify_chain_ok = true;

    // ── FAIL-CLOSED revisions gate (#2209) ──
    // The `signed_events` gate above covers ONE of the three signed spine
    // classes. `memory_revisions` rows cross RAW with their own
    // `prev_hash`/`sequence` chain and (pre-#2209) committed UNVERIFIED —
    // and `memory_revisions.sequence` carries no UNIQUE constraint, so a
    // non-empty-destination merge could commit duplicate/forked revision
    // sequences into the tamper-evidence lane. Replay the WHOLE staged
    // chain (destination + bundle rows, post-`INSERT OR IGNORE`) from the
    // stored columns alone: sequences must be 1..=N, strictly contiguous and
    // UNIQUE (the uniqueness guard), and every row's `prev_hash` must equal
    // SHA-256 of its predecessor's canonical chain bytes.
    if let Some(defect) = verify_staged_revision_chain(&tx)
        .context("portability import: could not replay the staged memory_revisions chain")?
    {
        anyhow::bail!(
            "portability import REJECTED (fail-closed): the staged memory_revisions chain \
             did not replay ({defect}) — the bundle is tampered/forked, or it conflicts with \
             this destination's existing revision chain; NO rows were applied"
        );
    }
    report.reverify_revisions_ok = true;

    // ── FAIL-CLOSED lineage gate (#2209) ──
    // `verify_audit_trail` already computed the identity-lineage verdict
    // (the `agent_lineage` genesis→head walk reconciled against its
    // `signed_events` witnesses) — but the pre-#2209 gate ignored it, so a
    // bundle whose lineage records were tampered, or whose epochs fork the
    // destination's existing key-succession chain (`prev_record_hash`
    // pointing at the BUNDLE's predecessor while the destination kept its
    // own rows at the overlapping epochs), committed a poisoned identity
    // history. A `Forged` walk refuses the whole import.
    if matches!(audit.lineage, LineageCheck::Forged { .. }) {
        anyhow::bail!(
            "portability import REJECTED (fail-closed): the staged agent_lineage succession \
             chain verifies as FORGED ({:?}) — the bundle's lineage records are tampered or \
             fork this destination's existing key-succession history; NO rows were applied",
            audit.lineage
        );
    }
    // #10027 (V-1) — a rebind is kept only on a VERIFIED verdict: every
    // enrolled chain walked genesis to head with no failure (`NotDetected`,
    // or `Revoked`, which a revocation or recovery record's signed
    // compromise window raises over a chain that still verifies to its head),
    // never on `Unknown` or `Missing`.
    if rebound > 0 && !rebind_kept(&audit.lineage) {
        anyhow::bail!(
            "portability import REJECTED (fail-closed): an agent_pubkey binding was rebound from \
             the bundle's agent_lineage but the staged lineage verdict is {:?}, not verified — \
             a binding is restored only from a verified chain; NO rows were applied",
            audit.lineage
        );
    }

    tx.commit()
        .context("portability import: transaction commit failed")?;
    report.committed = true;
    Ok(report)
}

/// #10031 — refuse a sidecar entry whose id is not a row of the bundle's
/// `memories[]` (vote A-3), and return the sidecar ids the destination
/// already holds (read inside the import transaction, before the inserts).
fn check_atom_columns(
    conn: &Connection,
    env: &ExportEnvelope,
) -> Result<std::collections::HashSet<String>> {
    let bundle_ids: std::collections::HashSet<&str> =
        env.memories.iter().map(|m| m.id.as_str()).collect();
    crate::portability::atom_columns::check_bundle(&env.memory_atom_columns, &bundle_ids)?;
    let bundle_rows: std::collections::HashMap<&str, (&str, &str)> = env
        .memories
        .iter()
        .map(|m| (m.id.as_str(), (m.title.as_str(), m.content.as_str())))
        .collect();
    crate::portability::atom_columns::keeps_own_ids(conn, &env.memory_atom_columns, &bundle_rows)
}

pub(super) fn begin_atomic_import(conn: &Connection) -> Result<rusqlite::Transaction<'_>> {
    rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)
        .context("portability import: could not open the atomic BEGIN IMMEDIATE transaction")
}

/// Stage every class into `conn` (a live transaction). Any `?` here aborts the
/// whole import (the caller's transaction rolls back).
fn apply_all_classes(
    conn: &Connection,
    env: &ExportEnvelope,
    opts: &ImportOptions,
) -> Result<ImportReport> {
    let mut report = ImportReport::default();

    apply_forget_tombstones(conn, env, &mut report)?;
    apply_memories(conn, env, opts, &mut report)?;
    apply_links(conn, env, &mut report)?;
    apply_archived_memories(conn, env, opts, &mut report)?;
    apply_namespace_meta(conn, env, &mut report)?;
    apply_archived_memory_links(conn, env, &mut report)?;
    apply_signed_events(conn, env, &mut report)?;
    apply_memory_revisions(conn, env, &mut report)?;
    apply_agent_lineage(conn, env, &mut report)?;
    apply_model_attestations(conn, env, &mut report)?;
    apply_governance_rules(conn, env, &mut report)?;

    // (8) trust_anchors — ADVISORY only. Recorded, never adopted (the
    // destination K1-pins its OWN out-of-band enrolled keys).
    report.trust_anchors_seen = env.trust_anchors.len();

    Ok(report)
}
