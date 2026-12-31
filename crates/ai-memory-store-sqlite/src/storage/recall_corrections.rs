// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10839` — Single-query batched `supersedes` / `contradicts` annotations,
//! `auto_close_superseded` claim closure, and retracted/superseded recall on SQLite.

use std::collections::{HashMap, HashSet};

use anyhow::Result;
use chrono::Utc;
use rusqlite::{Connection, params};

use super::{
    compute_visibility_prefixes, hierarchy_in_clause, memory_row_columns, row_to_memory_scan,
    sanitize_fts_query, visibility_clause,
};
use crate::models::{
    LifecycleState, Memory, MemoryLinkRelation, RecallAnnotations, RecallCorrectionRef,
};

const MAX_IN_CHUNK: usize = 400;

/// `#10839` — Fetch active `supersedes` (incoming `superseded_by`) and
/// `contradicts` (incoming/outgoing `contradicted_by`) summary refs for a batch
/// of recalled memory IDs in a **single batched SQL query (zero N+1)**.
///
/// Enforces caller read visibility on every attached correction/contradiction
/// so a private or cross-tenant row never leaks onto a public memory's recall
/// output.
///
/// # Errors
///
/// Propagates SQLite prepare/query failures.
pub fn batch_recall_correction_annotations(
    conn: &Connection,
    ids: &[&str],
    caller: Option<&str>,
    requested_namespace: Option<&str>,
    as_agent: Option<&str>,
) -> Result<HashMap<String, RecallAnnotations>> {
    let mut out: HashMap<String, RecallAnnotations> = HashMap::new();
    if ids.is_empty() {
        return Ok(out);
    }

    let now_dt = crate::eval_clock::now();
    let now_iso = now_dt.to_rfc3339();
    let now_micros = now_dt.timestamp_micros();
    let valid_time_fn = crate::storage::connection::SQL_FN_RFC3339_EPOCH_MICROS;
    let lifecycle_vis = crate::models::lifecycle_visible_clause("other");
    let rel_supersedes = MemoryLinkRelation::Supersedes.as_str();
    let rel_contradicts = MemoryLinkRelation::Contradicts.as_str();

    let mut seen: HashSet<(String, String, String)> = HashSet::new();

    for chunk in ids.chunks(MAX_IN_CHUNK) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        // ONE single SQL statement covers BOTH incoming `supersedes`/`contradicts`
        // AND outgoing `contradicts` across the entire returned batch (zero N+1).
        let sql = format!(
            "SELECT ml.target_id AS anchor_id, ml.relation, other.id AS other_id, other.title, \
                    other.created_at AS other_created_at, other.lifecycle_state, other.valid_from, \
                    other.valid_until, other.namespace, COALESCE(other.metadata, '{{}}') \
             FROM memory_links ml \
             JOIN memories other ON other.id = ml.source_id \
             WHERE ml.relation IN (?, ?) \
               AND ml.target_id IN ({placeholders}) \
               AND (ml.valid_until IS NULL OR {valid_time_fn}(ml.valid_until) > ?) \
               AND (other.expires_at IS NULL OR other.expires_at > ?) \
               {lifecycle_vis} \
             UNION ALL \
             SELECT ml.source_id AS anchor_id, ml.relation, other.id AS other_id, other.title, \
                    other.created_at AS other_created_at, other.lifecycle_state, other.valid_from, \
                    other.valid_until, other.namespace, COALESCE(other.metadata, '{{}}') \
             FROM memory_links ml \
             JOIN memories other ON other.id = ml.target_id \
             WHERE ml.relation = ? \
               AND ml.source_id IN ({placeholders}) \
               AND (ml.valid_until IS NULL OR {valid_time_fn}(ml.valid_until) > ?) \
               AND (other.expires_at IS NULL OR other.expires_at > ?) \
               {lifecycle_vis} \
             ORDER BY other_created_at DESC, other_id ASC"
        );

        let mut bind: Vec<rusqlite::types::Value> = Vec::with_capacity(chunk.len() * 2 + 7);
        bind.push(rusqlite::types::Value::Text(rel_supersedes.to_string()));
        bind.push(rusqlite::types::Value::Text(rel_contradicts.to_string()));
        for id in chunk {
            bind.push(rusqlite::types::Value::Text((*id).to_string()));
        }
        bind.push(rusqlite::types::Value::Integer(now_micros));
        bind.push(rusqlite::types::Value::Text(now_iso.clone()));

        bind.push(rusqlite::types::Value::Text(rel_contradicts.to_string()));
        for id in chunk {
            bind.push(rusqlite::types::Value::Text((*id).to_string()));
        }
        bind.push(rusqlite::types::Value::Integer(now_micros));
        bind.push(rusqlite::types::Value::Text(now_iso.clone()));

        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(bind), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, String>(9)?,
            ))
        })?;

        for row in rows {
            let (
                anchor_id,
                relation,
                other_id,
                other_title,
                other_created_at,
                other_lifecycle,
                other_valid_from,
                other_valid_until,
                other_ns,
                other_meta_raw,
            ) = row?;

            let meta_val: serde_json::Value =
                serde_json::from_str(&other_meta_raw).unwrap_or_else(|_| serde_json::json!({}));
            let probe = Memory {
                id: other_id.clone(),
                namespace: other_ns,
                metadata: meta_val,
                ..Memory::default()
            };
            if !crate::visibility::is_readable_on_query_with_scope(
                &probe,
                caller,
                requested_namespace,
                as_agent,
            ) {
                continue;
            }
            if !seen.insert((anchor_id.clone(), relation.clone(), other_id.clone())) {
                continue;
            }
            let corr = RecallCorrectionRef {
                id: other_id,
                title: other_title,
                relation: relation.clone(),
                created_at: other_created_at,
                lifecycle_state: other_lifecycle,
                valid_from: other_valid_from,
                valid_until: other_valid_until,
            };
            let entry = out.entry(anchor_id).or_default();
            if relation == rel_supersedes {
                entry.superseded_by.push(corr);
            } else if relation == rel_contradicts {
                entry.contradicted_by.push(corr);
            }
        }
    }

    Ok(out)
}

/// `#10839` — Close a superseded claim cleanly (`valid_until = closed_at` when
/// unset or later, and `lifecycle_state = 'abandoned'` when recall-visible).
///
/// Respects record-stop and runs inside a write transaction. Returns `Ok(true)`
/// when a live row was closed.
///
/// # Errors
///
/// Propagates record-stop refusal and SQLite write failures.
pub fn close_superseded_memory(
    conn: &Connection,
    target_id: &str,
    closed_at: &str,
) -> Result<bool> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let canon_closed = crate::validate::canonical_rfc3339(closed_at);
    let now_iso = Utc::now().to_rfc3339();
    let tombstoned = LifecycleState::Tombstoned.as_str();
    let changed = crate::storage::in_write_txn(conn, || {
        let updated = conn.execute(
            "UPDATE memories \
             SET valid_until = CASE \
                     WHEN valid_until IS NULL OR valid_until > ?1 THEN ?1 \
                     ELSE valid_until \
                 END, \
                 lifecycle_state = CASE \
                     WHEN lifecycle_state IN ('open', 'active', 'blocked', 'done', 'abandoned') THEN ?2 \
                     ELSE lifecycle_state \
                 END, \
                 updated_at = ?3, \
                 version = version + 1 \
             WHERE id = ?4",
            params![&canon_closed, tombstoned, &now_iso, target_id],
        )?;
        Ok(updated > 0)
    })?;
    Ok(changed)
}

/// `#10839` — Query retracted or superseded claims matching `context` /
/// `namespace` / visibility.
///
/// A row matches when it is:
/// - in a retracted/withdrawn lifecycle state (`abandoned` or `tombstoned`), OR
/// - claim-validity closed (`valid_until IS NOT NULL AND valid_until <= now`), OR
/// - the target of an active `supersedes` link in `memory_links`.
///
/// # Errors
///
/// Propagates SQLite prepare/query failures.
#[allow(clippy::too_many_arguments)]
pub fn recall_retracted_or_superseded(
    conn: &Connection,
    context: &str,
    namespace: Option<&str>,
    limit: usize,
    tags_filter: Option<&str>,
    since: Option<&str>,
    until: Option<&str>,
    as_agent: Option<&str>,
    caller: Option<&str>,
) -> Result<Vec<(Memory, f64)>> {
    let now_dt = crate::eval_clock::now();
    let now_micros = now_dt.timestamp_micros();
    let valid_time_fn = crate::storage::connection::SQL_FN_RFC3339_EPOCH_MICROS;
    let fts_query = sanitize_fts_query(context, true);
    if fts_query.is_empty() {
        return Ok(Vec::new());
    }
    let (vis_p, vis_t, vis_u, vis_o) = compute_visibility_prefixes(as_agent);
    let (hierarchy_in, hierarchy_active) = hierarchy_in_clause(namespace);
    let hierarchy_fragment = hierarchy_in.unwrap_or_default();
    let effective_namespace = if hierarchy_active { None } else { namespace };
    let since = crate::validate::canonical_valid_time_opt(since);
    let until = crate::validate::canonical_valid_time_opt(until);
    let rel_supersedes = MemoryLinkRelation::Supersedes.as_str();
    let abandoned = LifecycleState::Abandoned.as_str();
    let tombstoned = LifecycleState::Tombstoned.as_str();

    let sql = format!(
        "SELECT {cols}, ((fts.rank * -1) + 1.0) AS score \
         FROM memories_fts fts \
         JOIN memories m ON m.rowid = fts.rowid \
         WHERE memories_fts MATCH ?1 \
           AND (?2 IS NULL OR m.namespace = ?2) \
           {hierarchy_fragment} \
           AND (?3 IS NULL OR EXISTS (SELECT 1 FROM json_each(m.tags) WHERE json_each.value = ?3)) \
           {created_at_window} \
           AND ( \
               m.lifecycle_state IN (?12, ?13) \
               OR (m.valid_until IS NOT NULL AND {valid_time_fn}(m.valid_until) <= ?14) \
               OR EXISTS ( \
                   SELECT 1 FROM memory_links ml \
                   WHERE ml.target_id = m.id \
                     AND ml.relation = ?15 \
                     AND (ml.valid_until IS NULL OR {valid_time_fn}(ml.valid_until) > ?14) \
               ) \
           ) \
           {vis} \
         ORDER BY score DESC, m.updated_at DESC \
         LIMIT ?6",
        cols = memory_row_columns("m."),
        vis = visibility_clause(crate::visibility::SqlParamStyle::Sqlite, 7, 11, "m"),
        created_at_window = super::created_at_instant_window("m.", 4, 5),
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(
        params![
            fts_query,
            effective_namespace,
            tags_filter,
            since,
            until,
            i64::try_from(limit).unwrap_or(i64::MAX),
            vis_p,
            vis_t,
            vis_u,
            vis_o,
            caller,
            abandoned,
            tombstoned,
            now_micros,
            rel_supersedes,
        ],
        |row| {
            let Some(mem) = row_to_memory_scan(row)? else {
                return Ok(None);
            };
            let score: f64 = row.get("score")?;
            Ok(Some((mem, score)))
        },
    )?;
    let out: Vec<(Memory, f64)> = rows
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect();
    Ok(out)
}
