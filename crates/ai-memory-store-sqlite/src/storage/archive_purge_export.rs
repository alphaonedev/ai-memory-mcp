// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// #2064 — collect the ids a purge DELETE is about to remove so their
/// erasure cold-tier bundles can be removed too (destruction intent flows
/// through the redundancy layer — a purged/forgotten row must not be
/// resurrectable from shards). Returns empty — and runs NO query — when no
/// bundle directory exists on disk, so purge stays byte-identical for
/// deployments that never enabled the cold tier.
pub(super) const SQL_DELETE_ARCHIVED_BY_ID: &str = "DELETE FROM archived_memories WHERE id = ?1";

fn erasure_purge_candidate_ids(
    conn: &Connection,
    where_clause: &str,
    sql_params: &[&dyn rusqlite::types::ToSql],
) -> Result<Vec<String>> {
    let sql = format!("SELECT id FROM archived_memories WHERE {where_clause}");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(sql_params, |r| r.get::<_, String>(0))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Execute one archive purge under the cold-tier store's cross-process
/// exclusion domain. Candidate selection and deletion share one IMMEDIATE
/// transaction, and only the exact journaled ids are deleted. Without an
/// existing cold-tier store this keeps the historical direct DELETE path.
fn purge_archive_matching(
    conn: &Connection,
    where_clause: &str,
    sql_params: &[&dyn rusqlite::types::ToSql],
) -> Result<usize> {
    let Some(store) = crate::erasure::archive_sync::store_if_dir_present(conn) else {
        // #7097 - one write transaction with or without a cold tier, like the
        // postgres purge: the DELETE settles as a unit and joins a caller's tx.
        let sql = format!("DELETE FROM archived_memories WHERE {where_clause}");
        return crate::storage::connection::in_write_txn(conn, || {
            let deleted = conn.execute(&sql, sql_params)?;
            if deleted > 0 {
                // #10830 (`S3-P1-2`) — atomic in-tx `archive.purged` audit row.
                let count_s = deleted.to_string();
                crate::storage::coordination_audit::emit_in_tx(
                    conn,
                    crate::signed_events::event_types::ARCHIVE_PURGED,
                    crate::identity::sentinels::DAEMON_PRINCIPAL,
                    &[where_clause, &count_s],
                )?;
            }
            Ok(deleted)
        });
    };
    // Lock acquisition precedes BEGIN IMMEDIATE. Detached sweep/reconcile code
    // uses a dedicated connection and never waits on the handler mutex while
    // holding this guard, avoiding DB-lock/file-lock inversion.
    let _guard = store
        .lock_exclusive()
        .map_err(|e| anyhow::anyhow!("erasure purge coordination lock failed: {e}"))?;
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
    let bundle_ids = erasure_purge_candidate_ids(&tx, where_clause, sql_params)?;
    store
        .journal_purge_intent(&bundle_ids)
        .map_err(|e| anyhow::anyhow!("erasure purge-intent journal failed: {e}"))?;
    let mut deleted = 0usize;
    for id in &bundle_ids {
        deleted += tx.execute(SQL_DELETE_ARCHIVED_BY_ID, [id])?;
    }
    let anchor = if deleted > 0 {
        // #10830 (`S3-P1-2`) — atomic in-tx `archive.purged` audit row.
        let count_s = deleted.to_string();
        Some(crate::storage::coordination_audit::emit_in_tx_anchor(
            &tx,
            crate::signed_events::event_types::ARCHIVE_PURGED,
            crate::identity::sentinels::DAEMON_PRINCIPAL,
            &[where_clause, &count_s],
        )?)
    } else {
        None
    };
    tx.commit()?;
    if let Some(a) = anchor {
        a.emit_after_commit();
    }
    for id in &bundle_ids {
        if let Err(error) = store.remove(id) {
            tracing::warn!(
                target: crate::erasure::store::ERASURE_TRACE_TARGET,
                bundle_id = %id,
                %error,
                "erasure cold tier: purged row bundle removal failed; marker retained for reconciliation"
            );
        }
    }
    Ok(deleted)
}

/// #3013 — the ONE predicate that scopes an archive purge, shared by the
/// dry-run counter ([`count_archive_purge_candidates`]) and the destructive
/// purge ([`purge_archive_scoped`]). Single-sourcing it is what makes
/// `--dry-run` a HONEST preview: the count and the delete cannot drift apart
/// into "we showed you 3 and destroyed 3000".
///
/// Returns the `WHERE` body plus its positional binds (all `TEXT`).
///
/// # Errors
///
/// Returns the #962 typed `InvalidArgument` envelope when checked cutoff
/// construction fails. The bound itself is already valid: an
/// [`ArchivePurgeBound`](crate::validate::ArchivePurgeBound) cannot hold a
/// zero, negative or too-large day count (#9945).
fn archive_purge_predicate(
    namespace: Option<&str>,
    bound: crate::validate::ArchivePurgeBound,
) -> Result<(String, Vec<String>)> {
    let mut clauses: Vec<String> = Vec::with_capacity(2);
    let mut binds: Vec<String> = Vec::with_capacity(2);
    if let Some(cutoff) = archive_purge_cutoff(bound)? {
        binds.push(cutoff);
        clauses.push(format!("archived_at < ?{}", binds.len()));
    }
    if let Some(ns) = namespace {
        binds.push(ns.to_string());
        clauses.push(format!("namespace = ?{}", binds.len()));
    }
    let where_clause = if clauses.is_empty() {
        "1=1".to_string()
    } else {
        clauses.join(" AND ")
    };
    Ok((where_clause, binds))
}

/// #9945 — the RFC 3339 cutoff of a bounded purge, `None` for
/// [`ArchivePurgeBound::AllRows`](crate::validate::ArchivePurgeBound::AllRows).
fn archive_purge_cutoff(bound: crate::validate::ArchivePurgeBound) -> Result<Option<String>> {
    match bound {
        crate::validate::ArchivePurgeBound::OlderThan(days) => days
            .cutoff(Utc::now())
            .map(|cutoff| Some(cutoff.to_rfc3339()))
            .map_err(|error| {
                anyhow::Error::new(StorageError::InvalidArgument {
                    reason: error.to_string(),
                })
            }),
        crate::validate::ArchivePurgeBound::AllRows => Ok(None),
    }
}

/// #3013 — how many archived rows the SAME predicate would destroy. Read-only;
/// backs `ai-memory archive purge --dry-run`.
///
/// # Errors
///
/// Propagates the [`archive_purge_predicate`] argument error and any rusqlite
/// failure.
pub fn count_archive_purge_candidates(
    conn: &Connection,
    namespace: Option<&str>,
    bound: crate::validate::ArchivePurgeBound,
) -> Result<usize> {
    let (where_clause, binds) = archive_purge_predicate(namespace, bound)?;
    let sql = format!("SELECT COUNT(*) FROM archived_memories WHERE {where_clause}");
    let sql_params: Vec<&dyn rusqlite::types::ToSql> = binds
        .iter()
        .map(|b| b as &dyn rusqlite::types::ToSql)
        .collect();
    let n: i64 = conn.query_row(&sql, sql_params.as_slice(), |r| r.get(0))?;
    Ok(usize::try_from(n).unwrap_or(0))
}

/// #3013 — namespace-scopable archive purge. `namespace = None` is the
/// historical cross-namespace wipe; `Some(ns)` bounds the blast radius to one
/// namespace. [`purge_archive`] is the `None` case and delegates here, so the
/// scoped and unscoped paths can never diverge.
///
/// # Errors
///
/// Propagates the [`archive_purge_predicate`] argument error and any rusqlite
/// / erasure-coordination failure.
pub fn purge_archive_scoped(
    conn: &Connection,
    namespace: Option<&str>,
    bound: crate::validate::ArchivePurgeBound,
) -> Result<usize> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let (where_clause, binds) = archive_purge_predicate(namespace, bound)?;
    let sql_params: Vec<&dyn rusqlite::types::ToSql> = binds
        .iter()
        .map(|b| b as &dyn rusqlite::types::ToSql)
        .collect();
    purge_archive_matching(conn, &where_clause, sql_params.as_slice())
}

/// Cross-namespace archive purge. Purge-everything is the explicit
/// [`ArchivePurgeBound::AllRows`](crate::validate::ArchivePurgeBound::AllRows)
/// variant, never an unset bound (#9945).
///
/// # Errors
///
/// As [`purge_archive_scoped`].
pub fn purge_archive(
    conn: &Connection,
    bound: crate::validate::ArchivePurgeBound,
) -> Result<usize> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    purge_archive_scoped(conn, None, bound)
}

/// #936 (security-critical, 2026-05-20) — caller-scoped purge variant.
/// Mirrors [`purge_archive`] but constrains the DELETE to rows whose
/// `metadata->'agent_id'` JSON field matches `caller` (with the
/// inbox-target carve-out: rows whose `metadata->'target_agent_id'`
/// matches `caller` are also purgeable by the inbox owner, matching
/// the owner/inbox arm of the [`crate::visibility::is_visible_by_fields`]
/// visibility predicate).
///
/// Pre-#936 the only purge variant was owner-blind; any authenticated
/// HTTP caller could destroy every owner's archive corpus via
/// `DELETE /api/v1/archive`. The handler at
/// `src/handlers/archive.rs::purge_archive` now resolves the caller
/// from `X-Agent-Id` and routes through this owner-scoped variant by
/// default; the admin/operator path (full owner-blind wipe) is
/// reserved for callers whose `agent_id` appears in the
/// `[admin].agent_ids` allowlist and is reached via the SAL trait
/// path with `CallerContext::bypass_visibility = true`.
///
/// Returns the count of rows actually deleted; a non-admin call with
/// no matching rows returns `Ok(0)` so the caller cannot enumerate
/// other owners' archive corpus via this surface.
pub fn purge_archive_for_caller(
    conn: &Connection,
    caller: &str,
    bound: crate::validate::ArchivePurgeBound,
) -> Result<usize> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    match archive_purge_cutoff(bound)? {
        Some(cutoff) => purge_archive_matching(
            conn,
            "archived_at < ?1 \
                   AND ( \
                     json_extract(metadata, '$.agent_id') = ?2 OR \
                     json_extract(metadata, '$.target_agent_id') = ?2 \
                   )",
            &[&cutoff, &caller],
        ),
        None => purge_archive_matching(
            conn,
            "json_extract(metadata, '$.agent_id') = ?1 OR \
                   json_extract(metadata, '$.target_agent_id') = ?1",
            &[&caller],
        ),
    }
}

pub fn archive_stats(conn: &Connection) -> Result<serde_json::Value> {
    let total: i64 = conn.query_row("SELECT COUNT(*) FROM archived_memories", [], |r| r.get(0))?;
    let mut stmt = conn.prepare(
        "SELECT namespace, COUNT(*) FROM archived_memories GROUP BY namespace ORDER BY COUNT(*) DESC",
    )?;
    let by_ns: Vec<serde_json::Value> = stmt
        .query_map([], |row| {
            Ok(serde_json::json!({
                "namespace": row.get::<_, String>(0)?,
                "count": row.get::<_, i64>(1)?,
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(serde_json::json!({
        (ARCHIVED_TOTAL_KEY): total,
        (field_names::BY_NAMESPACE): by_ns,
    }))
}

/// #3382: decode only the fields used by canonical visibility and ownership.
/// In particular, aggregate scans never load archived content or embeddings.
pub(super) fn archive_row_readable(
    row: &rusqlite::Row<'_>,
    caller: Option<&str>,
    namespace: Option<&str>,
) -> rusqlite::Result<bool> {
    let metadata_index = row.as_ref().column_index("metadata")?;
    let metadata: Option<String> = row.get(metadata_index)?;
    let memory = Memory {
        id: row.get("id")?,
        namespace: row.get("namespace")?,
        metadata: serde_json::from_str(metadata.as_deref().unwrap_or("{}")).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                metadata_index,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?,
        ..Memory::default()
    };
    Ok(
        crate::visibility::is_readable_on_query(&memory, caller, namespace)
            && caller.is_none_or(|c| crate::visibility::legacy_owner_admits_read(&memory, c, true)),
    )
}

/// Caller-visible archive totals. The aggregate excludes substrate namespaces
/// because this tool has no namespace selector. Unscoped admin SAL/HTTP callers
/// continue to use `archive_stats`.
///
/// # Errors
/// Propagates query and row decoding failures.
pub fn archive_stats_scoped(conn: &Connection, caller: Option<&str>) -> Result<serde_json::Value> {
    let mut sql = format!(
        "SELECT id, namespace, metadata FROM archived_memories WHERE 1=1 {}",
        *crate::visibility::SQL_AND_NOT_SUBSTRATE,
    );
    if caller.is_some() {
        sql.push_str(" AND ");
        sql.push_str(&archive_owner_scope_clause(1));
    }
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(caller), |row| {
        Ok((
            row.get::<_, String>("namespace")?,
            archive_row_readable(row, caller, None)?,
        ))
    })?;
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    let mut total = 0_usize;
    for row in rows {
        let (namespace, readable) = row?;
        if readable {
            total = total
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("archive count overflow"))?;
            let count = counts.entry(namespace).or_default();
            *count = count
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("archive count overflow"))?;
        }
    }
    let mut by_namespace: Vec<_> = counts.into_iter().collect();
    by_namespace.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
    let by_namespace: Vec<_> = by_namespace
        .into_iter()
        .map(|(namespace, count)| serde_json::json!({"namespace": namespace, "count": count}))
        .collect();
    Ok(serde_json::json!({(ARCHIVED_TOTAL_KEY): total, (field_names::BY_NAMESPACE): by_namespace}))
}

pub fn export_all(conn: &Connection) -> Result<Vec<Memory>> {
    let now = Utc::now().to_rfc3339();
    // v1.0.0 R19/A3 (#1948) — fail-closed lifecycle allow-list keeps
    // Tombstoned/Quarantined rows out of the export egress. The expiry OR is
    // parenthesised so the trailing AND binds to the whole predicate.
    let lifecycle_vis = crate::models::lifecycle_visible_clause("");
    let sql = format!(
        "SELECT * FROM memories WHERE (expires_at IS NULL OR expires_at > ?1) {lifecycle_vis} ORDER BY created_at ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    // #10028 / #10032 — a row sealed at rest is classified from its
    // `encrypted_envelope` column BEFORE any decrypt and refuses the whole
    // export: no export format carries the envelope (3-agent vote 71472661
    // V3-STD4-SCOPE C-3).
    let rows = stmt.query_map(params![now], |r| {
        crate::export_sealed::classify_sqlite_row(r, row_to_memory)
    })?;
    let mut guard =
        crate::export_sealed::SealedRowGuard::new(crate::export_sealed::tables::MEMORIES);
    let mut out = Vec::new();
    for row in rows {
        if let Some(m) = guard.take(row?) {
            out.push(m);
        }
    }
    guard.finish().map_err(anyhow::Error::new)?;
    Ok(out)
}

/// v1.0.0 #2490 — the rows `export_all` excluded IN SQL, before any
/// screening ran: `(quarantined, tombstoned, expired)`.
///
/// # Why this exists
///
/// [`export_all`]'s predicate drops expired rows and applies the fail-closed
/// [`crate::models::lifecycle_visible_clause`] allow-list, so `Quarantined`
/// and `Tombstoned` rows never reach
/// [`crate::export_taxonomy::screen_memories_for_export_audited`] and would
/// be invisible to a withheld-count derived from the screen alone. On a node
/// running `AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED=1` (#1948) that is real
/// corpus data missing from the artifact while the export reports `0`
/// withheld — the same false-success shape #2490 exists to close, merely
/// relocated one layer down (5-agent vote 4d3ea1c5, objection O4).
///
/// The three are returned SEPARATELY because they are not the same event:
/// a quarantined row is data this node is withholding pending attestation
/// (partial), while a tombstone IS the erasure receipt and an expiry IS the
/// retention policy (reported, never counted as loss).
///
/// # Errors
///
/// Propagates the underlying sqlite error.
pub fn export_excluded_counts(conn: &Connection) -> Result<(usize, usize, usize)> {
    use crate::models::LifecycleState;
    let now = Utc::now().to_rfc3339();
    let mut stmt = conn.prepare(
        "SELECT
            SUM(CASE WHEN lifecycle_state = ?2 THEN 1 ELSE 0 END),
            SUM(CASE WHEN lifecycle_state = ?3 THEN 1 ELSE 0 END),
            SUM(CASE WHEN expires_at IS NOT NULL AND expires_at <= ?1 THEN 1 ELSE 0 END)
         FROM memories",
    )?;
    let row = stmt.query_row(
        params![
            now,
            LifecycleState::Quarantined.as_str(),
            LifecycleState::Tombstoned.as_str()
        ],
        |r| {
            Ok((
                r.get::<_, Option<i64>>(0)?.unwrap_or(0),
                r.get::<_, Option<i64>>(1)?.unwrap_or(0),
                r.get::<_, Option<i64>>(2)?.unwrap_or(0),
            ))
        },
    )?;
    Ok((
        usize::try_from(row.0).unwrap_or(0),
        usize::try_from(row.1).unwrap_or(0),
        usize::try_from(row.2).unwrap_or(0),
    ))
}

pub fn export_links(conn: &Connection) -> Result<Vec<MemoryLink>> {
    let now = Utc::now().to_rfc3339();
    // v0.7 H3 — also pull the signature blob, the `observed_by` claim,
    // and the temporal-validity columns. Federation peers consume these
    // through `verify::verify` to gate inbound replication; legacy
    // unsigned rows surface NULL for `signature` / `observed_by` and
    // the inbound path falls back to `attest_level = "unsigned"`.
    let mut stmt = conn.prepare(
        "SELECT ml.source_id, ml.target_id, ml.relation, ml.created_at,
                ml.signature, ml.observed_by, ml.valid_from, ml.valid_until,
                ml.source_cid, ml.target_cid
         FROM memory_links ml
         JOIN memories ms ON ms.id = ml.source_id AND (ms.expires_at IS NULL OR ms.expires_at > ?1)
         JOIN memories mt ON mt.id = ml.target_id AND (mt.expires_at IS NULL OR mt.expires_at > ?1)",
    )?;
    let rows = stmt.query_map(params![now], export_link_from_row)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

/// Map one `export_links`-shaped row (`source_id, target_id, relation,
/// created_at, signature, observed_by, valid_from, valid_until, source_cid,
/// target_cid`, in that column order) into a [`MemoryLink`]. Shared by
/// [`export_links`] and the #3288 paged export so the two cannot drift.
pub fn export_link_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MemoryLink> {
    let relation_str: String = row.get(2)?;
    Ok(MemoryLink {
        source_id: row.get(0)?,
        target_id: row.get(1)?,
        // v0.7.0 fix campaign R1-M4 — see `get_links` for rationale.
        relation: crate::models::MemoryLinkRelation::from_str(&relation_str).unwrap_or_default(),
        created_at: row.get(3)?,
        signature: row.get::<_, Option<Vec<u8>>>(4)?,
        observed_by: row.get::<_, Option<String>>(5)?,
        valid_from: row.get::<_, Option<String>>(6)?,
        valid_until: row.get::<_, Option<String>>(7)?,
        // v0.7.0 #860 — `export_links` is the federation outbound
        // path; the wire shape stays without `attest_level` so
        // pre-v0.7 receivers do not see an unknown field. Leaving
        // this `None` keeps `skip_serializing_if` from emitting it.
        attest_level: None,
        // v1.0.0 #2215 — carry the schema-v75 lineage-DAG cid mirror
        // (`source_cid` / `target_cid`) so the Portability-v2 envelope
        // round-trips it losslessly. NULL mirror rows stay `None` →
        // `skip_serializing_if` keeps the federation wire byte-identical.
        source_cid: row.get::<_, Option<String>>(8)?,
        target_cid: row.get::<_, Option<String>>(9)?,
    })
}
