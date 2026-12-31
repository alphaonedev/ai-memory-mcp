// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9946 — SQLite full-row paged reader and idempotent writer for
//! `archived_memories` migration.

use rusqlite::{Connection, params};

use crate::models::Tier;
use crate::storage::sqlite_archive_read::{ArchivedMemoryRow, row_to_archived_memory};
use crate::store::{ArchiveImportOutcome, BoxBackendError, StoreError, StoreResult};

fn sqlite_err(context: &str, err: impl std::fmt::Display) -> StoreError {
    StoreError::Backend(BoxBackendError::new(format!("{context} failed: {err}")))
}

/// Read one deterministic page of `archived_memories` ordered by
/// `(archived_at ASC, id ASC)`, optionally restricted to a single `namespace`.
pub(super) fn export_archived_page_sqlite(
    conn: &Connection,
    namespace: Option<&str>,
    limit: usize,
    offset: usize,
) -> StoreResult<Vec<ArchivedMemoryRow>> {
    let limit_i = i64::try_from(limit).unwrap_or(i64::MAX);
    let offset_i = i64::try_from(offset).unwrap_or(i64::MAX);
    let mut out = Vec::new();
    if let Some(ns) = namespace {
        let mut stmt = conn
            .prepare(
                "SELECT * FROM archived_memories \
                 WHERE namespace = ?1 \
                 ORDER BY archived_at ASC, id ASC \
                 LIMIT ?2 OFFSET ?3",
            )
            .map_err(|e| sqlite_err("prepare export_archived_page (filtered)", e))?;
        let rows = stmt
            .query_map(params![ns, limit_i, offset_i], row_to_archived_memory)
            .map_err(|e| sqlite_err("query export_archived_page (filtered)", e))?;
        for row in rows {
            out.push(row.map_err(|e| sqlite_err("decode archived_memories row", e))?);
        }
    } else {
        let mut stmt = conn
            .prepare(
                "SELECT * FROM archived_memories \
                 ORDER BY archived_at ASC, id ASC \
                 LIMIT ?1 OFFSET ?2",
            )
            .map_err(|e| sqlite_err("prepare export_archived_page", e))?;
        let rows = stmt
            .query_map(params![limit_i, offset_i], row_to_archived_memory)
            .map_err(|e| sqlite_err("query export_archived_page", e))?;
        for row in rows {
            out.push(row.map_err(|e| sqlite_err("decode archived_memories row", e))?);
        }
    }
    Ok(out)
}

/// Idempotently insert a batch of `ArchivedMemoryRow` into `archived_memories`
/// inside a single IMMEDIATE [`crate::storage::connection::WriteTxn`] (#5084).
///
/// Uses `ON CONFLICT(id) DO NOTHING` (not `INSERT OR IGNORE`) so only primary
/// key collisions count as `skipped` while real constraint violations fail
/// closed.
pub(super) fn import_archived_sqlite(
    conn: &Connection,
    rows: &[ArchivedMemoryRow],
) -> StoreResult<ArchiveImportOutcome> {
    if rows.is_empty() {
        return Ok(ArchiveImportOutcome::default());
    }

    let txn = crate::storage::connection::WriteTxn::begin(conn)
        .map_err(|e| sqlite_err("begin import_archived immediate txn", e))?;
    let mut written = 0usize;
    let mut skipped = 0usize;

    {
        let mut stmt = conn
            .prepare(
                "INSERT INTO archived_memories (
                    id, tier, namespace, title, content, tags, priority, confidence,
                    source, access_count, created_at, updated_at, last_accessed_at,
                    expires_at, archived_at, archive_reason, metadata,
                    embedding, embedding_dim, embedding_space, original_tier,
                    original_expires_at, reflection_depth, atomised_into, atom_of,
                    memory_kind, entity_id, persona_version, citations, source_uri,
                    source_span, confidence_source, confidence_signals,
                    confidence_decayed_at, mentioned_entity_id, version,
                    lifecycle_state, encrypted_envelope, kind_provenance,
                    valid_from, valid_until, cid, authority_origin, falsifiers, review_due_at
                ) VALUES (
                    ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,
                    ?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30,?31,?32,
                    ?33,?34,?35,?36,?37,?38,?39,?40,?41,?42,?43,?44,?45
                ) ON CONFLICT(id) DO NOTHING",
            )
            .map_err(|e| sqlite_err("prepare import_archived insert", e))?;

        for row in rows {
            let mem = &row.memory;
            let agent_id = crate::storage::memory_agent_id(mem);
            let sealed = crate::storage::seal_content_guarded(conn, &mem.content, agent_id)
                .map_err(|e| StoreError::IntegrityFailed {
                    detail: format!("seal archived memory {}: {e:#}", mem.id),
                })?;
            let content_to_store: &str = sealed.as_ref().map_or(mem.content.as_str(), |(_, ph)| ph);
            let encrypted_envelope: Option<&[u8]> = sealed.as_ref().map(|(env, _)| env.as_slice());

            let tags_json = serde_json::to_string(&mem.tags)
                .map_err(|e| sqlite_err("serialize archived tags", e))?;
            let metadata_json = serde_json::to_string(&mem.metadata)
                .map_err(|e| sqlite_err("serialize archived metadata", e))?;
            let citations_json = serde_json::to_string(&mem.citations)
                .map_err(|e| sqlite_err("serialize archived citations", e))?;
            let falsifiers_json = serde_json::to_string(&mem.falsifiers)
                .map_err(|e| sqlite_err("serialize archived falsifiers", e))?;
            let source_span_json = mem
                .source_span
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|e| sqlite_err("serialize archived source_span", e))?;
            let confidence_signals_json = mem
                .confidence_signals
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|e| sqlite_err("serialize archived confidence_signals", e))?;
            let embedding_space = row
                .embedding_space
                .as_deref()
                .filter(|s| !s.trim().is_empty());

            let changed = stmt
                .execute(params![
                    mem.id,
                    mem.tier.as_str(),
                    mem.namespace,
                    mem.title,
                    content_to_store,
                    tags_json,
                    mem.priority,
                    mem.confidence,
                    mem.source,
                    mem.access_count,
                    mem.created_at,
                    mem.updated_at,
                    mem.last_accessed_at,
                    mem.expires_at,
                    row.archived_at,
                    row.archive_reason,
                    metadata_json,
                    row.embedding,
                    row.embedding_dim,
                    embedding_space,
                    row.original_tier.as_ref().map(Tier::as_str),
                    row.original_expires_at,
                    mem.reflection_depth,
                    row.atomised_into,
                    row.atom_of,
                    mem.memory_kind.as_str(),
                    mem.entity_id,
                    mem.persona_version,
                    citations_json,
                    mem.source_uri,
                    source_span_json,
                    mem.confidence_source.as_str(),
                    confidence_signals_json,
                    mem.confidence_decayed_at,
                    row.mentioned_entity_id,
                    mem.version,
                    mem.lifecycle_state.as_str(),
                    encrypted_envelope,
                    row.kind_provenance,
                    mem.valid_from,
                    mem.valid_until,
                    mem.cid,
                    mem.authority_origin.as_str(),
                    falsifiers_json,
                    crate::models::review_due::read_review_due_at(&mem.metadata),
                ])
                .map_err(|e| sqlite_err(&format!("import archived memory {}", mem.id), e))?;

            if changed == 0 {
                skipped += 1;
            } else {
                written += changed;
            }
        }
    }

    txn.commit()
        .map_err(|e| sqlite_err("commit import_archived immediate txn", e))?;
    Ok(ArchiveImportOutcome { written, skipped })
}

fn row_to_archived_link(
    r: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::store::ArchivedMemoryLinkRow> {
    Ok(crate::store::ArchivedMemoryLinkRow {
        source_id: r.get(0)?,
        target_id: r.get(1)?,
        relation: r.get(2)?,
        created_at: r.get(3)?,
        valid_from: r.get(4)?,
        valid_until: r.get(5)?,
        observed_by: r.get(6)?,
        signature: r.get(7)?,
        attest_level: r.get(8)?,
        archived_at: r.get(9)?,
        source_cid: r.get(10)?,
        target_cid: r.get(11)?,
    })
}

/// `#10392` / `#10639` — Read one deterministic page of `archived_memory_links`
/// ordered by `(archived_at ASC, source_id ASC, target_id ASC, relation ASC)`.
pub(super) fn export_archived_links_page_sqlite(
    conn: &Connection,
    namespace: Option<&str>,
    limit: usize,
    offset: usize,
) -> StoreResult<Vec<crate::store::ArchivedMemoryLinkRow>> {
    let limit_i = i64::try_from(limit).unwrap_or(i64::MAX);
    let offset_i = i64::try_from(offset).unwrap_or(i64::MAX);
    let mut out = Vec::new();
    if let Some(ns) = namespace {
        let mut stmt = conn
            .prepare(
                "SELECT aml.source_id, aml.target_id, aml.relation, aml.created_at, \
                        aml.valid_from, aml.valid_until, aml.observed_by, aml.signature, \
                        aml.attest_level, aml.archived_at, aml.source_cid, aml.target_cid \
                 FROM archived_memory_links aml \
                 WHERE EXISTS ( \
                     SELECT 1 FROM archived_memories am \
                     WHERE (am.id = aml.source_id OR am.id = aml.target_id) AND am.namespace = ?1 \
                 ) OR EXISTS ( \
                     SELECT 1 FROM memories m \
                     WHERE (m.id = aml.source_id OR m.id = aml.target_id) AND m.namespace = ?1 \
                 ) \
                 ORDER BY aml.archived_at ASC, aml.source_id ASC, aml.target_id ASC, aml.relation ASC \
                 LIMIT ?2 OFFSET ?3",
            )
            .map_err(|e| sqlite_err("prepare export_archived_links_page (filtered)", e))?;
        let rows = stmt
            .query_map(params![ns, limit_i, offset_i], row_to_archived_link)
            .map_err(|e| sqlite_err("query export_archived_links_page (filtered)", e))?;
        for row in rows {
            out.push(row.map_err(|e| sqlite_err("decode archived_memory_links row", e))?);
        }
    } else {
        let mut stmt = conn
            .prepare(
                "SELECT source_id, target_id, relation, created_at, \
                        valid_from, valid_until, observed_by, signature, \
                        attest_level, archived_at, source_cid, target_cid \
                 FROM archived_memory_links \
                 ORDER BY archived_at ASC, source_id ASC, target_id ASC, relation ASC \
                 LIMIT ?1 OFFSET ?2",
            )
            .map_err(|e| sqlite_err("prepare export_archived_links_page", e))?;
        let rows = stmt
            .query_map(params![limit_i, offset_i], row_to_archived_link)
            .map_err(|e| sqlite_err("query export_archived_links_page", e))?;
        for row in rows {
            out.push(row.map_err(|e| sqlite_err("decode archived_memory_links row", e))?);
        }
    }
    Ok(out)
}

/// `#10392` / `#10639` — Idempotently insert a batch of `ArchivedMemoryLinkRow`
/// into SQLite `archived_memory_links` inside a single IMMEDIATE transaction.
pub(super) fn import_archived_links_sqlite(
    conn: &Connection,
    rows: &[crate::store::ArchivedMemoryLinkRow],
) -> StoreResult<ArchiveImportOutcome> {
    crate::storage::record_stop::gate_storage_conn(conn).map_err(super::errors::box_err)?;
    if rows.is_empty() {
        return Ok(ArchiveImportOutcome::default());
    }
    let txn = crate::storage::connection::WriteTxn::begin(conn)
        .map_err(|e| sqlite_err("begin import_archived_links immediate txn", e))?;
    let mut written = 0usize;
    let mut skipped = 0usize;
    {
        let mut stmt = conn
            .prepare(
                "INSERT INTO archived_memory_links ( \
                    source_id, target_id, relation, created_at, \
                    valid_from, valid_until, observed_by, signature, \
                    attest_level, archived_at, source_cid, target_cid \
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
                ON CONFLICT(source_id, target_id, relation) DO NOTHING",
            )
            .map_err(|e| sqlite_err("prepare import_archived_links insert", e))?;
        for row in rows {
            let changed = stmt
                .execute(params![
                    row.source_id,
                    row.target_id,
                    row.relation,
                    row.created_at,
                    row.valid_from,
                    row.valid_until,
                    row.observed_by,
                    row.signature,
                    row.attest_level,
                    row.archived_at,
                    row.source_cid,
                    row.target_cid,
                ])
                .map_err(|e| {
                    sqlite_err(
                        &format!(
                            "import archived link ({} -> {} [{}])",
                            row.source_id, row.target_id, row.relation
                        ),
                        e,
                    )
                })?;
            if changed == 0 {
                skipped += 1;
            } else {
                written += changed;
            }
        }
    }
    txn.commit()
        .map_err(|e| sqlite_err("commit import_archived_links immediate txn", e))?;
    Ok(ArchiveImportOutcome { written, skipped })
}
