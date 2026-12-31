// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10607 — Drain SQLite `INSERT ... RETURNING id` cursors to `SQLITE_DONE` so
//! autocommit `COMMIT` errors (`SQLITE_FULL` / `SQLITE_IOERR`) propagate
//! instead of being discarded by `rusqlite::Rows::drop`'s `sqlite3_reset()`.

use crate::identity::cid::CidStamp;
use crate::models::Memory;
use rusqlite::{Connection, Params, Result, Statement, params};

pub(super) fn query_returning_id_drained(
    stmt: &mut Statement<'_>,
    params: impl Params,
) -> Result<Option<String>> {
    let mut rows = stmt.query(params)?;
    let id = rows.next()?.map(|r| r.get::<_, String>(0)).transpose()?;
    while rows.next()?.is_some() {}
    Ok(id)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn insert_conflict_error_row(
    conn: &Connection,
    mem: &Memory,
    content_to_store: &str,
    tags_json: &str,
    metadata_json: &str,
    citations_json: &str,
    source_span_json: Option<&str>,
    confidence_signals_json: Option<&str>,
    mentioned_entity_id: Option<&str>,
    encrypted_envelope: Option<&[u8]>,
    cid_stamp: &CidStamp,
) -> Result<String> {
    crate::storage::record_stop::gate_storage_conn_rusqlite(conn)?;
    let falsifiers_json =
        serde_json::to_string(&mem.falsifiers).unwrap_or_else(|_| "[]".to_string());
    let mut stmt = conn.prepare_cached(
        "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, confidence, source, access_count, created_at, updated_at, last_accessed_at, expires_at, metadata, reflection_depth, memory_kind, entity_id, persona_version, citations, source_uri, source_span, confidence_source, confidence_signals, confidence_decayed_at, mentioned_entity_id, lifecycle_state, encrypted_envelope, cid, cid_genesis, valid_from, valid_until, authority_origin, falsifiers)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34)
         RETURNING id",
    )?;
    query_returning_id_drained(
        &mut stmt,
        params![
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
            crate::validate::canonical_valid_time_opt(mem.effective_expires_at().as_deref()),
            metadata_json,
            mem.reflection_depth,
            mem.memory_kind.as_str(),
            mem.entity_id,
            mem.persona_version,
            citations_json,
            mem.source_uri,
            source_span_json,
            mem.confidence_source.as_str(),
            confidence_signals_json,
            mem.confidence_decayed_at,
            mentioned_entity_id,
            mem.lifecycle_state.as_str(),
            encrypted_envelope,
            cid_stamp.cid,
            cid_stamp.genesis,
            crate::validate::canonical_valid_time_opt(mem.valid_from.as_deref()),
            crate::validate::canonical_valid_time_opt(mem.valid_until.as_deref()),
            mem.authority_origin.as_str(),
            falsifiers_json,
        ],
    )?
    .ok_or(rusqlite::Error::QueryReturnedNoRows)
}
