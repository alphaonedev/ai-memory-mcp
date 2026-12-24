// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pre-import destination identity snapshot, verified lineage rebind, and revision replay.

use anyhow::{Context, Result};
use rusqlite::{Connection, params};

use super::types::ImportReport;
use crate::identity::lineage::LineageCheck;
use crate::portability::emit::ExportEnvelope;
use crate::portability::lineage_rebind::PriorLineage;

/// #10027 (F6, CBC-04) — delegates to the ONE backend-agnostic rule in
/// [`crate::portability::lineage_rebind::rebind_kept`].
#[must_use]
pub(super) fn rebind_kept(verdict: &LineageCheck) -> bool {
    crate::portability::lineage_rebind::rebind_kept(verdict)
}

/// #10027 (F1) — every destination table [`destination_prior_state`] reads,
/// in probe order. A missing one is a refusal, never "empty".
const PRIOR_STATE_TABLES: [&str; 5] = [
    "memories",
    "archived_memories",
    "agent_pubkey_history",
    "agent_lineage",
    crate::storage::schema_integrity::TABLE_SIGNED_EVENTS,
];

/// #10027 (F1) — whether `table` exists. A failed probe propagates (an
/// unreadable catalogue is never read as "absent", and never as "present").
fn prior_state_table_present(conn: &Connection, table: &str) -> Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        params![table],
        |r| r.get(0),
    )
    .with_context(|| format!("portability import: could not probe destination table '{table}'"))
}

/// #10027 (3-agent vote 71472661, F1/V-3) — THE single reader of the
/// destination's prior identity state, and the rebind's only input. It runs
/// inside the import transaction BEFORE any bundle row is staged, for every
/// agent the bundle carries a lineage for, and reads every source a binding
/// can come from: the live registration, the archived registration, the
/// `agent_pubkey_history` ledger, the `agent_lineage` rows and their
/// `signed_events` witnesses. The import proceeds for an agent only when
/// that state is empty in every source, or is a byte-identical prefix of the
/// bundle's chain (each held record and signature equal to the bundle's at
/// the same epoch, epochs contiguous from genesis, one witness per held
/// record with the record's own payload hash, no archived registration, and
/// the open ledger entry and flat binding on the held head). Anything else
/// refuses with the exact reason; a source that cannot be read refuses too.
pub(super) fn destination_prior_state(
    conn: &Connection,
    env: &ExportEnvelope,
) -> Result<Vec<PriorLineage>> {
    use std::collections::{BTreeSet, HashMap};
    let ids: BTreeSet<&str> = env
        .agent_lineage
        .iter()
        .map(|r| r.agent_id.as_str())
        .collect();
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    for table in PRIOR_STATE_TABLES {
        if !prior_state_table_present(conn, table)? {
            anyhow::bail!(
                "portability import REJECTED (fail-closed): the destination's prior identity \
                 state cannot be read (table '{table}' is missing) — a source that cannot be \
                 read is never treated as empty; NO rows were applied"
            );
        }
    }
    // Group bundle DTOs by agent_id and delegate to the shared backend-agnostic
    // prior-state validator (`lineage_rebind::validate_prior_state_for_agent`).
    let mut bundle_by_agent: HashMap<&str, Vec<&crate::portability::dto::LineageDto>> =
        HashMap::with_capacity(ids.len());
    for dto in &env.agent_lineage {
        bundle_by_agent
            .entry(dto.agent_id.as_str())
            .or_default()
            .push(dto);
    }
    let mut prior = Vec::with_capacity(ids.len());
    for id in ids {
        let title = crate::models::agent_registration_title(id);
        let registered: i64 = conn.query_row(
            crate::storage::SQL_COUNT_MEMORY_BY_NS_TITLE,
            params![crate::models::AGENTS_NAMESPACE, title],
            |r| r.get(0),
        )?;
        let archived: i64 = conn.query_row(
            "SELECT COUNT(*) FROM archived_memories WHERE namespace = ?1 AND title = ?2",
            params![crate::models::AGENTS_NAMESPACE, title],
            |r| r.get(0),
        )?;
        let ledger: Vec<(String, Option<String>)> = {
            let mut stmt = conn.prepare(
                "SELECT pubkey_b64, superseded_at FROM agent_pubkey_history
                  WHERE agent_id = ?1 ORDER BY version",
            )?;
            stmt.query_map(params![id], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        let records = crate::storage::read_lineage(conn, id)?;
        let witnesses = crate::storage::lineage_witness_hashes(conn, id)?;
        let flat_pubkey = if records.is_empty() {
            None
        } else {
            crate::storage::agent_pubkey(conn, id)?
        };
        let state = crate::portability::lineage_rebind::DestinationAgentState {
            registered,
            archived,
            ledger,
            records,
            witnesses,
            flat_pubkey,
        };
        let dtos = bundle_by_agent.get(id).map_or(&[][..], Vec::as_slice);
        prior.push(
            crate::portability::lineage_rebind::validate_prior_state_for_agent(id, &state, dtos)?,
        );
    }
    Ok(prior)
}

/// #10027 (3-agent vote 71472661, V-1/V-2/V-4/V-6) — THE rebind: delegates
/// planning to [`crate::portability::lineage_rebind::plan_verified_lineage_rebind`]
/// (the ONE pure rule shared with PostgreSQL) and replays the verified steps
/// through the SQLite ledger bind family inside the import transaction.
pub(super) fn rebind_from_verified_lineage(
    conn: &Connection,
    env: &ExportEnvelope,
    prior: &[PriorLineage],
    report: &mut ImportReport,
) -> Result<usize> {
    let policy = crate::identity::lineage::RecoveryPolicy::from_env();
    let mut rebound = 0;
    for PriorLineage {
        agent_id: id,
        prior_records,
    } in prior
    {
        let records = crate::storage::read_lineage(conn, id)?;
        let witnesses = crate::storage::lineage_witness_hashes(conn, id)?;
        let title = crate::models::agent_registration_title(id);
        let claimed = env
            .memories
            .iter()
            .find(|m| m.namespace == crate::models::AGENTS_NAMESPACE && m.title == title);
        let Some(plan) = crate::portability::lineage_rebind::plan_verified_lineage_rebind(
            id,
            *prior_records,
            &records,
            &witnesses,
            claimed,
            policy.as_ref(),
        )?
        else {
            continue;
        };
        crate::storage::restore_lineage_bindings_no_tx(conn, id, &plan.steps)?;
        report.warnings.push(plan.warning);
        rebound += 1;
    }
    Ok(rebound)
}

/// #2209 — replay-verify the WHOLE staged `memory_revisions` chain from the
/// stored columns alone (the revisions-chain verifier the pre-commit gate
/// lacked; `signed_events` has `verify_audit_trail`, this is its
/// `memory_revisions` mirror).
///
/// Invariants asserted, in walk order over `ORDER BY sequence ASC`:
/// - sequences are UNIQUE (the uniqueness guard — the table carries no
///   `UNIQUE(sequence)` constraint, so merging a foreign chain into a
///   non-empty destination would otherwise commit duplicate sequences);
/// - sequences are contiguous `1..=N` (a gap = a truncated/forked chain);
/// - row 1's `prev_hash` is the zero hash, and every later row's `prev_hash`
///   equals `SHA-256(canonical_revision_chain_bytes(predecessor))` — the
///   exact link `revisions::append_revision_leaf` writes, so a tampered
///   interior row (any identity field OR its `prev_hash`) breaks the replay.
///
/// Returns `Ok(None)` on a clean (or empty) chain, `Ok(Some(defect))` naming
/// the first defect. Signature verification is deliberately NOT attempted
/// here (parity with the `signed_events` gate: with no enrolled verifier the
/// integrity guarantee is the byte-preserved chain replay).
///
/// # Errors
/// A revision row cannot be read/reconstructed (fail-closed — an unknown
/// `kind` slug in the STORED state is itself a defect surfaced by
/// `read_all_memory_revisions`).
pub(super) fn verify_staged_revision_chain(conn: &Connection) -> Result<Option<String>> {
    use sha2::{Digest, Sha256};

    let rows = crate::portability::read::read_all_memory_revisions(conn)?;
    let mut expected_prev_v2: [u8; 32] = crate::signed_events::ZERO_HASH;
    let mut expected_prev_v1: [u8; 32] = crate::signed_events::ZERO_HASH;
    let mut seen_v2 = false;
    let mut prev_seq: i64 = 0;
    for row in &rows {
        let seq = row.sequence;
        if seq == prev_seq {
            return Ok(Some(format!(
                "duplicate sequence {seq} (id {}) — two distinct revision rows claim the same \
                 chain position",
                row.leaf.id
            )));
        }
        if seq != prev_seq + 1 {
            return Ok(Some(format!(
                "sequence gap: expected {}, found {seq} (id {})",
                prev_seq + 1,
                row.leaf.id
            )));
        }
        let link_ok = if row.prev_hash.len() != 32 {
            false
        } else if seq == 1 {
            row.prev_hash.as_slice() == crate::signed_events::ZERO_HASH.as_slice()
        } else if row.prev_hash.as_slice() == expected_prev_v2.as_slice() {
            seen_v2 = true;
            true
        } else {
            !seen_v2 && row.prev_hash.as_slice() == expected_prev_v1.as_slice()
        };
        if !link_ok {
            return Ok(Some(format!(
                "broken prev_hash link at sequence {seq} (id {})",
                row.leaf.id
            )));
        }
        let mut h2 = Sha256::new();
        h2.update(crate::revisions::canonical_revision_chain_bytes_v2(
            &row.leaf,
            seq,
            &row.prev_hash,
        ));
        expected_prev_v2.copy_from_slice(&h2.finalize());
        let mut h1 = Sha256::new();
        h1.update(crate::revisions::canonical_revision_chain_bytes(
            &row.leaf, seq,
        ));
        expected_prev_v1.copy_from_slice(&h1.finalize());
        prev_seq = seq;
    }
    Ok(None)
}
