// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L1 read-only SQLite identity-lineage queries and verification (`#10749` Wave 5-2).
//!
//! Lifted from `src/storage/identity_lineage.rs` (and the pure read-only
//! pubkey projection in `src/storage/agents_auth.rs`) so `signed_events` (L1)
//! verifies agent lineages without an upward edge into `crate::storage`.
//! `crate::storage::{read_lineage, lineage_head, lineage_witness_hashes,
//! verify_agent_lineage, verify_agent_lineage_with_policy, agent_pubkey}`
//! remain as compatibility re-exports / delegating shims.

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension as _, params};

use crate::identity::lineage::{
    CustodyClass, LineageError, LineageReason, LineageRecord, RecoveryPolicy, VerifiedLineage,
    verify_lineage_with_recovery,
};
use crate::models::{AGENTS_NAMESPACE, agent_registration_title};

use super::IDENTITY_LINEAGE_EVENT_TYPES;

/// Read the bound `metadata.agent_pubkey` for `agent_id` from `memories`
/// (`_agents` registration row).
///
/// #3145 (v1.0.0, data-integrity) — `.optional()` maps ONLY the no-row case
/// to `None`; real query errors propagate fail-closed.
///
/// # Errors
/// SQL query or decode failure.
pub fn bound_agent_pubkey_sqlite(conn: &Connection, agent_id: &str) -> Result<Option<String>> {
    let title = agent_registration_title(agent_id);
    let pubkey = conn
        .query_row(
            "SELECT json_extract(metadata, '$.agent_pubkey') FROM memories
             WHERE namespace = ?1 AND title = ?2",
            params![AGENTS_NAMESPACE, &title],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()
        .with_context(|| format!("resolving bound agent pubkey for {agent_id}"))?
        .flatten();
    Ok(pubkey)
}

/// Read `agent_id`'s lineage records in ascending-epoch order, each
/// paired with its stored signature (#1828 G13).
///
/// A DB without the `agent_lineage` table (legacy / partial-schema
/// fixture) definitionally has no lineage -> `Ok(vec![])`.
///
/// # Errors
/// SQL failure, or a stored `reason` / `custody_class` slug outside the closed
/// set (fail-closed: never guess).
pub fn read_lineage(conn: &Connection, agent_id: &str) -> Result<Vec<(LineageRecord, Vec<u8>)>> {
    let table_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
             WHERE type = 'table' AND name = 'agent_lineage')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if !table_exists {
        return Ok(Vec::new());
    }

    let has_suite_id = {
        let mut p = conn
            .prepare("SELECT name FROM pragma_table_info('agent_lineage')")
            .context("read_lineage: pragma table_info")?;
        let mut r = p.query([]).context("read_lineage: pragma query")?;
        let mut found = false;
        while let Some(row) = r.next()? {
            if row.get::<_, String>(0)? == "suite_id" {
                found = true;
                break;
            }
        }
        found
    };
    let select_sql = if has_suite_id {
        "SELECT agent_id, epoch, reason, predecessor_pubkey, successor_pubkey, \
                recovery_pubkey, not_before, prev_record_hash, signature, \
                custody_class, suspected_compromise_from_seq, \
                guardian_set_id, recovery_threshold, suite_id \
         FROM agent_lineage WHERE agent_id = ?1 ORDER BY epoch ASC"
    } else {
        "SELECT agent_id, epoch, reason, predecessor_pubkey, successor_pubkey, \
                recovery_pubkey, not_before, prev_record_hash, signature, \
                custody_class, suspected_compromise_from_seq, \
                guardian_set_id, recovery_threshold, 0 \
         FROM agent_lineage WHERE agent_id = ?1 ORDER BY epoch ASC"
    };
    let mut stmt = conn.prepare(select_sql).context("read_lineage: prepare")?;
    let rows = stmt
        .query_map(params![agent_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, Vec<u8>>(7)?,
                row.get::<_, Vec<u8>>(8)?,
                row.get::<_, Option<String>>(9)?,
                row.get::<_, Option<i64>>(10)?,
                row.get::<_, Option<Vec<u8>>>(11)?,
                row.get::<_, Option<i64>>(12)?,
                row.get::<_, i64>(13)?,
            ))
        })
        .context("read_lineage: query")?;

    let mut out = Vec::new();
    for row in rows {
        let (
            aid,
            epoch,
            reason,
            pred,
            succ,
            recovery,
            not_before,
            prev_hash,
            sig,
            custody,
            from_seq,
            guardian_set_id,
            recovery_threshold,
            suite_id,
        ) = row.context("read_lineage: row decode")?;
        let reason = LineageReason::from_str(&reason)
            .with_context(|| format!("unknown lineage reason '{reason}' for '{aid}'"))?;
        let custody_class = CustodyClass::from_stored(custody.as_deref()).with_context(|| {
            format!(
                "unknown lineage custody_class '{}' for '{aid}'",
                custody.as_deref().unwrap_or("")
            )
        })?;
        let suite_id = u64::try_from(suite_id).context("negative lineage suite_id")?;
        out.push((
            LineageRecord {
                agent_id: aid,
                epoch: u64::try_from(epoch).context("negative lineage epoch")?,
                reason,
                predecessor_pubkey_b64: pred,
                successor_pubkey_b64: succ,
                recovery_pubkey_b64: recovery,
                not_before,
                prev_record_hash: prev_hash,
                custody_class,
                suspected_compromise_from_seq: from_seq.map(|s| u64::try_from(s).unwrap_or(0)),
                guardian_set_id,
                recovery_threshold: recovery_threshold.map(|m| u64::try_from(m).unwrap_or(0)),
                suite_id,
            },
            sig,
        ));
    }
    Ok(out)
}

/// Highest-epoch lineage record for `agent_id` (with its signature),
/// or `None` when no lineage is enrolled (#1828 G13).
///
/// # Errors
/// Propagates [`read_lineage`] failures.
pub fn lineage_head(conn: &Connection, agent_id: &str) -> Result<Option<(LineageRecord, Vec<u8>)>> {
    Ok(read_lineage(conn, agent_id)?.into_iter().next_back())
}

/// The `payload_hash` blobs of every `identity.lineage.*` witness row
/// for `agent_id` in the append-only `signed_events` chain (#1828 G13).
///
/// # Errors
/// SQL failure.
pub fn lineage_witness_hashes(conn: &Connection, agent_id: &str) -> Result<Vec<Vec<u8>>> {
    let table_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
             WHERE type = 'table' AND name = 'signed_events')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if !table_exists {
        return Ok(Vec::new());
    }
    let [t_genesis, t_succession, t_recovery, t_revocation] = IDENTITY_LINEAGE_EVENT_TYPES;
    let mut stmt = conn
        .prepare_cached(
            "SELECT payload_hash FROM signed_events \
             WHERE agent_id = ?1 AND event_type IN (?2, ?3, ?4, ?5) \
             ORDER BY sequence ASC",
        )
        .context("lineage_witness_hashes: prepare")?;
    let rows = stmt
        .query_map(
            params![agent_id, t_genesis, t_succession, t_recovery, t_revocation],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .context("lineage_witness_hashes: query")?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .context("lineage_witness_hashes: collect")
}

/// Run the full genesis->head walk for `agent_id` against the stored
/// records, the append-only witness set, and the bound flat key (#1828 G13).
///
/// Outer `Err` = infrastructure read failure; inner `Err(LineageError)` = the
/// chain is present but does not verify.
///
/// # Errors
/// SQL / decode failures on the three reads.
pub fn verify_agent_lineage(
    conn: &Connection,
    agent_id: &str,
) -> Result<std::result::Result<VerifiedLineage, LineageError>> {
    let recovery_policy = RecoveryPolicy::from_env();
    verify_agent_lineage_with_policy(conn, agent_id, recovery_policy.as_ref())
}

/// Explicit-policy twin of [`verify_agent_lineage`] (#10112 / #10159): builds a
/// [`VerifiedLineage`] using `recovery_policy`.
///
/// # Errors
/// SQL / decode failures on the three reads.
pub fn verify_agent_lineage_with_policy(
    conn: &Connection,
    agent_id: &str,
    recovery_policy: Option<&RecoveryPolicy>,
) -> Result<std::result::Result<VerifiedLineage, LineageError>> {
    let records = read_lineage(conn, agent_id)?;
    let witnesses = lineage_witness_hashes(conn, agent_id)?;
    let bound = bound_agent_pubkey_sqlite(conn, agent_id)?;
    Ok(verify_lineage_with_recovery(
        &records,
        &witnesses,
        bound.as_deref(),
        recovery_policy,
    ))
}
