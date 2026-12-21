// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SQLite portability helpers lifted from `src/portability/*` so
//! `store::sqlite` (L3) stays within L3 instead of calling upward into
//! `portability` (L4). Re-exported from the original `crate::portability::*`
//! paths for backward compatibility.

use std::collections::HashMap;

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};

use crate::identity::lineage::{LineageCheck, RecoveryPolicy};
use crate::models::{AttestLevel, Memory, MemoryLink};
use crate::store::sal_portability::atom_columns_pure::{
    AtomColumnsApplied, AtomColumnsDto, AtomColumnsRefused, parent_present_sql, parent_state_sql,
    reason_row_absent, record_absent, state_label,
};
use crate::store::sal_portability::dto_pure::{LineageDto, SignedEventDto};
use crate::store::sal_portability::lineage_rebind_pure::{
    DestinationAgentState, PriorLineage, evaluate_staged_lineage_verdict,
    plan_verified_lineage_rebind, rebind_kept, validate_prior_state_for_agent,
};

/// Read the four columns of `ids`, in `ids` order, skipping absent rows and
/// rows whose four columns are all NULL (vote A-2: such rows get no entry).
///
/// # Errors
///
/// The underlying `SQLite` error.
pub fn atom_columns_read(conn: &Connection, ids: &[String]) -> Result<Vec<AtomColumnsDto>> {
    let mut stmt = conn.prepare_cached(
        "SELECT atomised_into, atom_of, mentioned_entity_id, kind_provenance \
         FROM memories WHERE id = ?1",
    )?;
    let mut out = Vec::new();
    for id in ids {
        let row = stmt
            .query_row(params![id], |r| {
                Ok(AtomColumnsDto {
                    id: id.clone(),
                    atomised_into: r.get(0)?,
                    atom_of: r.get(1)?,
                    mentioned_entity_id: r.get(2)?,
                    kind_provenance: r.get(3)?,
                })
            })
            .optional()?;
        if let Some(entry) = row
            && !entry.is_all_null()
        {
            out.push(entry);
        }
    }
    Ok(out)
}

/// Write the entries whose row `written` names, on `conn` (the caller's
/// open transaction: this opens none of its own). Entries for rows this
/// import did not write are skipped.
///
/// #10411 F1 (3-agent vote (71472661)) — an entry whose `atom_of` parent is
/// not recall-visible at the destination (no row, or a quarantined or
/// tombstoned row) is written with `atom_of` NULL and its other three
/// columns intact, and is counted and named in the outcome; the import goes
/// on. The bundle's sidecar is not changed (vote A-3).
///
/// decision: decide each parent inside this transaction after every bundle
/// row is written, over a pre-pass before the writes, because the parent
/// check and the write then see the same rows (no check-then-use gap) and a
/// parent later in the bundle's file order is already written (order does
/// not matter).
///
/// # Errors
///
/// [`AtomColumnsRefused`] (as `anyhow`) when an entry's own row is absent;
/// the caller's transaction must then roll back. Otherwise the underlying
/// `SQLite` error.
pub fn atom_columns_apply(
    conn: &Connection,
    entries: &[AtomColumnsDto],
    written: &dyn Fn(&str) -> bool,
) -> Result<AtomColumnsApplied> {
    // #10411 F3b — a parent is present only in a recall-visible lifecycle
    // state, the same rule the postgres apply uses.
    let mut exists = conn.prepare_cached(&parent_present_sql("?1"))?;
    let mut state = conn.prepare_cached(&parent_state_sql("?1"))?;
    let mut update = conn.prepare_cached(
        "UPDATE memories SET atomised_into = ?2, atom_of = ?3, \
         mentioned_entity_id = ?4, kind_provenance = ?5 WHERE id = ?1",
    )?;
    let mut out = AtomColumnsApplied::default();
    for e in entries.iter().filter(|e| written(&e.id)) {
        let mut atom_of = e.atom_of.as_deref();
        if let Some(target) = atom_of
            && !exists.exists(params![target])?
        {
            let found: Option<String> =
                state.query_row(params![target], |r| r.get(0)).optional()?;
            record_absent(
                &mut out.parents_absent,
                &e.id,
                target,
                found.as_deref().map(state_label),
            );
            atom_of = None;
        }
        let changed = update.execute(params![
            e.id,
            e.atomised_into,
            atom_of,
            e.mentioned_entity_id,
            e.kind_provenance
        ])?;
        if changed == 0 {
            return Err(AtomColumnsRefused {
                reason: reason_row_absent(&e.id),
            }
            .into());
        }
        out.applied = out.applied.saturating_add(1);
    }
    Ok(out)
}

/// #9948 — the links a FULL export carries: the federation-wire rows of
/// [`crate::storage::export_links`] plus each row's stored `attest_level`, so
/// the destination can prove the claim again. The federation wire itself
/// keeps `attest_level` absent (3-agent vote (71472661) L-8).
///
/// # Errors
///
/// Any SQLite error.
pub fn export_links_with_attestation(conn: &Connection) -> Result<Vec<MemoryLink>> {
    let mut links = crate::storage::export_links(conn)?;
    // decision: omit `unsigned` over carrying it because an absent claim lands
    // `unsigned` at the destination, so the bare-link wire stays byte-identical
    // to the pre-change shape (3-agent vote (71472661) L-1).
    let mut stmt = conn.prepare(
        "SELECT source_id, target_id, relation, attest_level FROM memory_links \
         WHERE attest_level IS NOT NULL AND attest_level <> ?1",
    )?;
    let mut levels: HashMap<(String, String, String), String> = HashMap::new();
    let rows = stmt.query_map(params![AttestLevel::Unsigned.as_str()], |r| {
        Ok((
            (
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ),
            r.get::<_, String>(3)?,
        ))
    })?;
    for row in rows {
        let (key, level) = row?;
        levels.insert(key, level);
    }
    for link in &mut links {
        let key = (
            link.source_id.clone(),
            link.target_id.clone(),
            link.relation.as_str().to_string(),
        );
        link.attest_level = levels.remove(&key);
    }
    Ok(links)
}

/// #10402 — SQLite prior-state reader inside an active `WriteTxn`, delegating
/// validation to [`validate_prior_state_for_agent`].
pub(crate) fn sqlite_prior_lineage_state(
    conn: &rusqlite::Connection,
    agent_lineage: &[LineageDto],
) -> Result<Vec<PriorLineage>> {
    use rusqlite::params;
    use std::collections::BTreeSet;

    let ids: BTreeSet<&str> = agent_lineage.iter().map(|r| r.agent_id.as_str()).collect();
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut bundle_by_agent: HashMap<&str, Vec<&LineageDto>> = HashMap::with_capacity(ids.len());
    for dto in agent_lineage {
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
            params![crate::models::AGENTS_NAMESPACE, &title],
            |r| r.get(0),
        )?;
        let archived: i64 = conn.query_row(
            "SELECT COUNT(*) FROM archived_memories WHERE namespace = ?1 AND title = ?2",
            params![crate::models::AGENTS_NAMESPACE, &title],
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
        let state = DestinationAgentState {
            registered,
            archived,
            ledger,
            records,
            witnesses,
            flat_pubkey,
        };
        let dtos = bundle_by_agent.get(id).map_or(&[][..], Vec::as_slice);
        prior.push(validate_prior_state_for_agent(id, &state, dtos)?);
    }
    Ok(prior)
}

/// #10402 — SQLite transactional lineage staging, verified rebind, and
/// post-stage `LineageCheck` verdict inside an active `WriteTxn`.
pub(crate) fn sqlite_stage_and_rebind_lineage(
    conn: &rusqlite::Connection,
    prior: &[PriorLineage],
    claimed_memories: &[Memory],
    agent_lineage: &[LineageDto],
    signed_events: &[SignedEventDto],
) -> Result<(usize, usize, usize, String, Vec<String>)> {
    use anyhow::Context as _;
    use rusqlite::params;

    let mut signed_events_staged = 0usize;
    for dto in signed_events {
        let ev: crate::signed_events::SignedEvent = dto.clone().into();
        let seq_i64 = ev.sequence;
        let n = conn
            .execute(
                "INSERT OR IGNORE INTO signed_events \
                    (id, agent_id, event_type, payload_hash, signature, attest_level, \
                     timestamp, prev_hash, sequence, cause_hash) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    ev.id,
                    ev.agent_id,
                    ev.event_type,
                    ev.payload_hash,
                    ev.signature,
                    ev.attest_level.as_str(),
                    ev.timestamp,
                    ev.prev_hash,
                    seq_i64,
                    ev.cause_hash,
                ],
            )
            .with_context(|| format!("import signed_event {}", ev.id))?;
        if n == 0 {
            let identical: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM signed_events \
                 WHERE id = ?1 AND agent_id = ?2 AND event_type = ?3 \
                   AND payload_hash = ?4 AND signature IS ?5 \
                   AND attest_level = ?6 AND prev_hash IS ?7 \
                   AND sequence IS ?8 AND cause_hash IS ?9)",
                params![
                    ev.id,
                    ev.agent_id,
                    ev.event_type,
                    ev.payload_hash,
                    ev.signature,
                    ev.attest_level.as_str(),
                    ev.prev_hash,
                    seq_i64,
                    ev.cause_hash,
                ],
                |r| r.get(0),
            )?;
            if !identical {
                anyhow::bail!(
                    "import signed_event {}: destination holds a non-identical row for this id",
                    ev.id
                );
            }
        }
        signed_events_staged += 1;
    }

    let mut agent_lineage_staged = 0usize;
    for dto in agent_lineage {
        let export = dto
            .clone()
            .try_into_domain()
            .with_context(|| format!("import agent_lineage for {}", dto.agent_id))?;
        let record = &export.record;
        let record_bytes = record
            .canonical_bytes()
            .with_context(|| format!("canonicalise agent_lineage for {}", record.agent_id))?;
        let epoch_i64 = i64::try_from(record.epoch).context("agent_lineage epoch exceeds i64")?;
        let n = conn.execute(
            "INSERT OR IGNORE INTO agent_lineage \
                (agent_id, epoch, reason, predecessor_pubkey, successor_pubkey, \
                 recovery_pubkey, not_before, prev_record_hash, signature, \
                 record_bytes, created_at, custody_class, suspected_compromise_from_seq, \
                 guardian_set_id, recovery_threshold) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                record.agent_id,
                epoch_i64,
                record.reason.as_str(),
                record.predecessor_pubkey_b64,
                record.successor_pubkey_b64,
                record.recovery_pubkey_b64,
                record.not_before,
                record.prev_record_hash,
                export.signature,
                record_bytes,
                record.not_before,
                record.custody_class.as_str(),
                record
                    .suspected_compromise_from_seq
                    .map(|s| i64::try_from(s).unwrap_or(i64::MAX)),
                record.guardian_set_id.as_deref(),
                record
                    .recovery_threshold
                    .map(|m| i64::try_from(m).unwrap_or(i64::MAX)),
            ],
        )?;
        if n == 0 {
            let identical: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM agent_lineage \
                 WHERE agent_id = ?1 AND epoch = ?2 \
                   AND record_bytes = ?3 AND signature = ?4)",
                params![record.agent_id, epoch_i64, record_bytes, export.signature],
                |r| r.get(0),
            )?;
            if !identical {
                anyhow::bail!(
                    "import agent_lineage {} epoch {}: destination holds a different record \
                     for this epoch (equivocation)",
                    record.agent_id,
                    record.epoch
                );
            }
        }
        agent_lineage_staged += 1;
    }

    let policy = RecoveryPolicy::from_env();
    let mut rebound = 0usize;
    let mut warnings = Vec::new();
    for PriorLineage {
        agent_id: id,
        prior_records,
    } in prior
    {
        let records = crate::storage::read_lineage(conn, id)?;
        let witnesses = crate::storage::lineage_witness_hashes(conn, id)?;
        let title = crate::models::agent_registration_title(id);
        let claimed = claimed_memories
            .iter()
            .find(|m| m.namespace == crate::models::AGENTS_NAMESPACE && m.title == title);
        let Some(plan) = plan_verified_lineage_rebind(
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
        warnings.push(plan.warning);
        rebound += 1;
    }

    let mut staged_data = Vec::with_capacity(prior.len());
    for PriorLineage { agent_id: id, .. } in prior {
        let records = crate::storage::read_lineage(conn, id)?;
        let witnesses = crate::storage::lineage_witness_hashes(conn, id)?;
        let flat_pubkey = crate::storage::agent_pubkey(conn, id)?;
        staged_data.push((id.as_str(), records, witnesses, flat_pubkey));
    }
    let staged_refs: Vec<_> = staged_data
        .iter()
        .map(|(id, r, w, f)| (*id, r.as_slice(), w.as_slice(), f.as_deref()))
        .collect();
    let verdict = evaluate_staged_lineage_verdict(&staged_refs, policy.as_ref());
    if matches!(verdict, LineageCheck::Forged { .. }) {
        anyhow::bail!(
            "portability import REJECTED (fail-closed): the staged agent_lineage succession \
             chain did not verify ({verdict:?}) — NO rows were applied"
        );
    }
    if rebound > 0 && !rebind_kept(&verdict) {
        anyhow::bail!(
            "portability import REJECTED (fail-closed): an agent_pubkey binding was rebound \
             from agent_lineage but the staged lineage verdict is {verdict:?}, not verified — \
             NO rows were applied"
        );
    }
    let label = match verdict {
        LineageCheck::NotDetected => "not_detected",
        LineageCheck::Revoked { .. } => "revoked",
        LineageCheck::Forged { .. } => "forged",
        LineageCheck::Missing => "missing",
        LineageCheck::Unknown => "unknown",
    };
    Ok((
        agent_lineage_staged,
        signed_events_staged,
        rebound,
        label.to_string(),
        warnings,
    ))
}

/// Whether the four columns of the row `id` are all NULL (an absent row
/// counts as all NULL; callers probe presence first).
///
/// # Errors
///
/// The underlying `SQLite` error.
pub fn columns_all_null(conn: &Connection, id: &str) -> Result<bool> {
    Ok(atom_columns_read(conn, &[id.to_string()])?.is_empty())
}

/// Run one row's writes under a `SAVEPOINT` inside the caller's open
/// transaction, so a row the store refuses part-way leaves none of its
/// statements behind while the import goes on to the next row.
///
/// decision: a raw `SAVEPOINT` per row over joining the import transaction
/// bare, because `in_write_txn` joins an outer transaction without one, and a
/// row refused after its first statement would otherwise commit half-written
/// with the rest of the import (#10029, vote A-3).
///
/// A `SAVEPOINT` issued in autocommit opens a DEFERRED transaction (#5084),
/// so this refuses unless the caller already holds one (every caller opens
/// it with `WriteTxn::begin`, BEGIN IMMEDIATE).
///
/// # Errors
///
/// A refusal when no transaction is open, `unit`'s own error after the
/// savepoint is rolled back, or the `SAVEPOINT` / `RELEASE` / `ROLLBACK TO`
/// failure itself.
pub fn in_row_savepoint<T>(conn: &Connection, unit: impl FnOnce() -> Result<T>) -> Result<T> {
    if conn.is_autocommit() {
        anyhow::bail!("row savepoint refused: no BEGIN IMMEDIATE transaction is open (#5084)");
    }
    conn.execute_batch("SAVEPOINT import_row")?;
    match unit() {
        Ok(out) => {
            conn.execute_batch("RELEASE import_row")?;
            Ok(out)
        }
        Err(e) => match conn.execute_batch("ROLLBACK TO import_row; RELEASE import_row") {
            Ok(()) => Err(e),
            Err(rb) => Err(e.context(format!("row savepoint rollback failed: {rb}"))),
        },
    }
}
