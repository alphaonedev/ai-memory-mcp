// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Forget by pattern — delete memories matching namespace + FTS pattern + tier.
/// If `archive` is true, archives memories before deletion.
pub fn forget(
    conn: &Connection,
    namespace: Option<&str>,
    pattern: Option<&str>,
    tier: Option<&Tier>,
    archive: bool,
) -> Result<usize> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    if pattern.is_none() && namespace.is_none() && tier.is_none() {
        // #962 typed envelope — 400 BAD_REQUEST via ValidationFailed.
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: crate::errors::msg::FORGET_FILTER_REQUIRED.to_string(),
        }));
    }

    // #1776 — archive + delete MUST be ONE atomic transaction. Pre-fix the
    // archive INSERT and the DELETE ran as two separate autocommit statements,
    // so a crash / SIGKILL between them left every matched row BOTH archived
    // AND live (duplicate), and the DELETE re-evaluated the match independently
    // of the archive SELECT (a concurrent write between them could diverge the
    // two row sets → a row deleted that was never archived). Wrapping both in
    // one `BEGIN IMMEDIATE` (mirroring `gc` / the #1026 `run_gc` fix) makes them
    // atomic AND pins them to the identical row set: the write lock is held for
    // the whole transaction, so no concurrent writer can change the match set
    // between the archive and the delete.
    let write_txn = connection::WriteTxn::begin(conn)?;
    let result = (|| -> Result<usize> {
        if archive {
            // Archive matching memories before deletion.
            let now = crate::models::write_clock::WriteClock::now()?.canonical();
            if let Some(pat) = pattern {
                let fts_query = forget_fts_query(pat)?;
                let tier_str = tier.map(|t| t.as_str().to_string());
                // v0.6.3.1 P2 (G5) — preserve embedding + tier + expiry on
                // forget-archive. v0.7.0 issue #861 — also project `metadata`
                // into the archive row (mirrors the gc + explicit-archive
                // paths that already preserve metadata).
                conn.execute(
                    "INSERT OR REPLACE INTO archived_memories
                     (id, tier, namespace, title, content, tags, priority, confidence,
                      source, access_count, created_at, updated_at, last_accessed_at,
                      expires_at, archived_at, archive_reason, metadata,
                      embedding, embedding_dim, embedding_space, original_tier, original_expires_at,
                      reflection_depth, atomised_into, atom_of, memory_kind,
                      entity_id, persona_version, citations, source_uri, source_span,
                      confidence_source, confidence_signals, confidence_decayed_at,
                      mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, authority_origin, falsifiers, review_due_at,
              -- v1.0.0 #2385 — the v74 GENESIS content-id travels WITH the row
              -- into cold storage so archive→restore CARRIES the address instead
              -- of re-minting it (see `restore_archived` / the v90 ladder arm).
              cid, cid_genesis)
                     SELECT id, tier, namespace, title, content, tags, priority, confidence,
                            source, access_count, created_at, updated_at, last_accessed_at,
                            expires_at, ?4, 'forget', metadata,
                            embedding, embedding_dim, embedding_space, tier, expires_at,
                            reflection_depth, atomised_into, atom_of, memory_kind,
                            entity_id, persona_version, citations, source_uri, source_span,
                            confidence_source, confidence_signals, confidence_decayed_at,
                            mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, authority_origin, falsifiers, review_due_at,
                    cid, cid_genesis
                     FROM memories WHERE rowid IN (
                        SELECT m.rowid FROM memories_fts fts
                        JOIN memories m ON m.rowid = fts.rowid
                        WHERE memories_fts MATCH ?1
                          AND (?2 IS NULL OR m.namespace = ?2)
                          AND (?3 IS NULL OR m.tier = ?3)
                     )",
                    params![fts_query, namespace, tier_str, now],
                )?;
            } else {
                let tier_str = tier.map(|t| t.as_str().to_string());
                conn.execute(
                    "INSERT OR REPLACE INTO archived_memories
                     (id, tier, namespace, title, content, tags, priority, confidence,
                      source, access_count, created_at, updated_at, last_accessed_at,
                      expires_at, archived_at, archive_reason, metadata,
                      embedding, embedding_dim, embedding_space, original_tier, original_expires_at,
                      reflection_depth, atomised_into, atom_of, memory_kind,
                      entity_id, persona_version, citations, source_uri, source_span,
                      confidence_source, confidence_signals, confidence_decayed_at,
                      mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, authority_origin, falsifiers, review_due_at,
              -- v1.0.0 #2385 — the v74 GENESIS content-id travels WITH the row
              -- into cold storage so archive→restore CARRIES the address instead
              -- of re-minting it (see `restore_archived` / the v90 ladder arm).
              cid, cid_genesis)
                     SELECT id, tier, namespace, title, content, tags, priority, confidence,
                            source, access_count, created_at, updated_at, last_accessed_at,
                            expires_at, ?3, 'forget', metadata,
                            embedding, embedding_dim, embedding_space, tier, expires_at,
                            reflection_depth, atomised_into, atom_of, memory_kind,
                            entity_id, persona_version, citations, source_uri, source_span,
                            confidence_source, confidence_signals, confidence_decayed_at,
                            mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, authority_origin, falsifiers, review_due_at,
                    cid, cid_genesis
                     FROM memories WHERE (?1 IS NULL OR namespace = ?1) AND (?2 IS NULL OR tier = ?2)",
                    params![namespace, tier_str, now],
                )?;
            }
        }

        // #1771 — snapshot the to-be-deleted set's memory_links into
        // archived_memory_links BEFORE the cascade DELETE reaps them, so
        // restore_archived can re-insert the edge graph. Snapshots edges
        // touching ANY victim id (source or target endpoint), reusing the
        // identical victim-id subquery the DELETE below uses so the two pin
        // to the same row set. Runs only when `archive` so a hard
        // (non-recoverable) forget keeps its documented edge-loss.
        if archive {
            let now = crate::models::write_clock::WriteClock::now()?.canonical();
            if let Some(pat) = pattern {
                let fts_query = forget_fts_query(pat)?;
                let tier_str = tier.map(|t| t.as_str().to_string());
                conn.execute(
                    "INSERT OR IGNORE INTO archived_memory_links
                         (source_id, target_id, relation, created_at, valid_from, valid_until,
                          observed_by, signature, attest_level, archived_at, source_cid, target_cid)
                     SELECT ml.source_id, ml.target_id, ml.relation, ml.created_at,
                            ml.valid_from, ml.valid_until, ml.observed_by, ml.signature,
                            ml.attest_level, ?4, ml.source_cid, ml.target_cid
                     FROM memory_links ml
                     WHERE ml.source_id IN (
                            SELECT m.id FROM memories_fts fts
                            JOIN memories m ON m.rowid = fts.rowid
                            WHERE memories_fts MATCH ?1
                              AND (?2 IS NULL OR m.namespace = ?2)
                              AND (?3 IS NULL OR m.tier = ?3)
                        )
                        OR ml.target_id IN (
                            SELECT m.id FROM memories_fts fts
                            JOIN memories m ON m.rowid = fts.rowid
                            WHERE memories_fts MATCH ?1
                              AND (?2 IS NULL OR m.namespace = ?2)
                              AND (?3 IS NULL OR m.tier = ?3)
                        )",
                    params![fts_query, namespace, tier_str, now],
                )?;
            } else {
                let tier_str = tier.map(|t| t.as_str().to_string());
                conn.execute(
                    "INSERT OR IGNORE INTO archived_memory_links
                         (source_id, target_id, relation, created_at, valid_from, valid_until,
                          observed_by, signature, attest_level, archived_at, source_cid, target_cid)
                     SELECT ml.source_id, ml.target_id, ml.relation, ml.created_at,
                            ml.valid_from, ml.valid_until, ml.observed_by, ml.signature,
                            ml.attest_level, ?3, ml.source_cid, ml.target_cid
                     FROM memory_links ml
                     WHERE ml.source_id IN (
                            SELECT id FROM memories
                            WHERE (?1 IS NULL OR namespace = ?1) AND (?2 IS NULL OR tier = ?2)
                        )
                        OR ml.target_id IN (
                            SELECT id FROM memories
                            WHERE (?1 IS NULL OR namespace = ?1) AND (?2 IS NULL OR tier = ?2)
                        )",
                    params![namespace, tier_str, now],
                )?;
            }
        }

        // v0.8.1 W2.1 (#1821 / gap G30) — purge the derived-store leaks the
        // cascade DELETE does NOT reach, in the SAME tx and BEFORE the row is
        // deleted (so the match subquery still resolves). These survive forget
        // regardless of `archive` because they are pure leaks, not a
        // recoverable copy:
        //  - `federation_push_dlq.payload_json` holds the full cleartext body
        //    keyed by a deliberately NON-FK `memory_id`
        //    (migrations/sqlite/0041_v07_federation_push_dlq.sql) → never
        //    cascaded, so a forgotten secret lingers in the DLQ.
        //  - `transcript_line_dedup` carries a content sha256 + `memory_id`
        //    (no FK / no cascade) → a confirm-by-hash oracle for forgotten
        //    content.
        // (5-agent vote 4d3ea1c5 — erasure-completeness finding.) Also records
        // the W2.3 FORGET tombstone for each victim id in this same tx.
        purge_and_tombstone_forget(
            conn,
            namespace,
            pattern,
            tier,
            None,
            &crate::models::write_clock::WriteClock::now()?.canonical(),
            // No caller → no owner clause; the posture is irrelevant.
            crate::identity::owner_stamp::UnstampedMutationMode::Warn,
        )?;

        // Delete the same matched set (same tx, same write lock → same rows).
        // APPEND-ONLY-SANCTIONED (#1823 G6) — the capture-then-compact
        // FORGET leaf for every victim id was appended IN THIS tx by the
        // purge_and_tombstone_forget call above (before this DELETE).
        if let Some(pat) = pattern {
            let fts_query = forget_fts_query(pat)?;
            let tier_str = tier.map(|t| t.as_str().to_string());
            conn.execute(
                "DELETE FROM memories WHERE rowid IN (
                    SELECT m.rowid FROM memories_fts fts
                    JOIN memories m ON m.rowid = fts.rowid
                    WHERE memories_fts MATCH ?1
                      AND (?2 IS NULL OR m.namespace = ?2)
                      AND (?3 IS NULL OR m.tier = ?3)
                )",
                params![fts_query, namespace, tier_str],
            )
        } else {
            let tier_str = tier.map(|t| t.as_str().to_string());
            conn.execute(
                "DELETE FROM memories WHERE (?1 IS NULL OR namespace = ?1) AND (?2 IS NULL OR tier = ?2)",
                params![namespace, tier_str],
            )
        }
        .map_err(anyhow::Error::from)
    })();

    match result {
        Ok(deleted) => {
            write_txn.commit()?;
            Ok(deleted)
        }
        Err(e) => {
            write_txn.rollback();
            Err(e)
        }
    }
}

/// #1602 — one row of a forget preview / deletion audit listing.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ForgetMatch {
    pub id: String,
    pub title: String,
    pub namespace: String,
    pub tier: String,
}

/// #1602 — list the rows the forget filters currently match, capped
/// at `limit`.
///
/// `memory_forget {dry_run:true}` previously returned only a blind
/// `{would_delete: N}` count, so callers had no way to see WHAT a
/// destructive pattern was about to remove; the live run likewise
/// returned only a count, leaving recovery (archive restore) a
/// guessing game. This helper shares filter semantics with [`forget`]
/// / [`forget_count`] — including the #1601 AND pattern matching via
/// [`forget_fts_query`] — so the preview is exactly the set `forget`
/// would delete. Rows come back in stable `rowid` order; callers pass
/// `cap + 1` to detect truncation without a second COUNT query.
pub fn forget_matches(
    conn: &Connection,
    namespace: Option<&str>,
    pattern: Option<&str>,
    tier: Option<&Tier>,
    limit: usize,
) -> Result<Vec<ForgetMatch>> {
    if pattern.is_none() && namespace.is_none() && tier.is_none() {
        // #962 typed envelope — same refusal as `forget` / `forget_count`.
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: crate::errors::msg::FORGET_FILTER_REQUIRED.to_string(),
        }));
    }
    let tier_str = tier.map(|t| t.as_str().to_string());
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let row_to_match = |row: &rusqlite::Row<'_>| -> rusqlite::Result<ForgetMatch> {
        Ok(ForgetMatch {
            id: row.get(0)?,
            title: row.get(1)?,
            namespace: row.get(2)?,
            tier: row.get(3)?,
        })
    };
    if let Some(pat) = pattern {
        let fts_query = forget_fts_query(pat)?;
        let mut stmt = conn.prepare(
            "SELECT m.id, m.title, m.namespace, m.tier
             FROM memories_fts fts
             JOIN memories m ON m.rowid = fts.rowid
             WHERE memories_fts MATCH ?1
               AND (?2 IS NULL OR m.namespace = ?2)
               AND (?3 IS NULL OR m.tier = ?3)
             ORDER BY m.rowid
             LIMIT ?4",
        )?;
        let rows = stmt
            .query_map(
                params![fts_query, namespace, tier_str, limit_i64],
                row_to_match,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        return Ok(rows);
    }
    let mut stmt = conn.prepare(
        "SELECT id, title, namespace, tier FROM memories
         WHERE (?1 IS NULL OR namespace = ?1) AND (?2 IS NULL OR tier = ?2)
         ORDER BY rowid
         LIMIT ?3",
    )?;
    let rows = stmt
        .query_map(params![namespace, tier_str, limit_i64], row_to_match)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// #1772 — owner-scoped twin of [`forget_count`] for the multi-tenant
/// opt-in (`AI_MEMORY_AGENT_ID` set → MCP `handle_forget` resolves a
/// `caller` via [`crate::identity::resolve_read_visibility_caller`]).
///
/// Identical to [`forget_count`] except every row-selection branch gains
/// an **unstamped-inclusive** owner clause (mirrors #936/#940
/// `purge_archive_for_caller`): the caller counts their OWN rows + legacy
/// unstamped rows (`metadata.agent_id` NULL or `''`), never a different
/// named owner's. `caller` is always `Some(...)` at the call site.
pub fn forget_count_for_caller(
    conn: &Connection,
    namespace: Option<&str>,
    pattern: Option<&str>,
    tier: Option<&Tier>,
    caller: &str,
) -> Result<usize> {
    let mode = crate::identity::owner_stamp::mode();
    if pattern.is_none() && namespace.is_none() && tier.is_none() {
        // #962 typed envelope — 400 BAD_REQUEST via ValidationFailed.
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: crate::errors::msg::FORGET_FILTER_REQUIRED.to_string(),
        }));
    }
    if let Some(pat) = pattern {
        let fts_query = forget_fts_query(pat)?;
        let tier_str = tier.map(|t| t.as_str().to_string());
        let count: i64 = conn.query_row(
            &format!(
                "SELECT COUNT(*) FROM memories WHERE rowid IN (
                SELECT m.rowid FROM memories_fts fts
                JOIN memories m ON m.rowid = fts.rowid
                WHERE memories_fts MATCH ?1
                  AND (?2 IS NULL OR m.namespace = ?2)
                  AND (?3 IS NULL OR m.tier = ?3)
                  AND {}
            )",
                sql_owner_predicate(SQL_COL_M_METADATA, 4, mode)
            ),
            params![fts_query, namespace, tier_str, caller],
            |r| r.get(0),
        )?;
        return Ok(usize::try_from(count).unwrap_or(0));
    }
    let tier_str = tier.map(|t| t.as_str().to_string());
    let count: i64 = conn.query_row(
        &format!(
            "SELECT COUNT(*) FROM memories WHERE (?1 IS NULL OR namespace = ?1)
           AND (?2 IS NULL OR tier = ?2)
           AND {}",
            sql_owner_predicate("metadata", 3, mode)
        ),
        params![namespace, tier_str, caller],
        |r| r.get(0),
    )?;
    Ok(usize::try_from(count).unwrap_or(0))
}

/// #1849 (CWE-862) — DISTINCT namespaces of the FULL owner-scoped forget
/// match set, with **NO LIMIT**. The MCP bulk `memory_forget` governance gate
/// consults this on a `namespace = None` cross-namespace forget so it can run
/// the per-namespace delete-governance check against EVERY namespace the
/// forget would actually touch. Mirrors [`forget_count_for_caller`]'s WHERE
/// EXACTLY (the FTS branch + the no-pattern branch, both with the
/// unstamped-inclusive owner clause) but SELECTs DISTINCT namespace UNCAPPED:
/// the #1602 preview ([`forget_matches_for_caller`]) caps at
/// `DRY_RUN_PREVIEW_CAP + 1`, truncates to the cap, and `ORDER BY rowid`, so a
/// governed namespace whose rows sort past the cap would be INVISIBLE and the
/// gate would silently leak (the load-bearing 5-agent-vote objection,
/// 4d3ea1c5). `namespace` is omitted from the predicate — this is only
/// consulted when namespace is `None`. `caller` is always `Some(...)`.
pub fn forget_distinct_namespaces_for_caller(
    conn: &Connection,
    pattern: Option<&str>,
    tier: Option<&Tier>,
    caller: &str,
) -> Result<Vec<String>> {
    let mode = crate::identity::owner_stamp::mode();
    let tier_str = tier.map(|t| t.as_str().to_string());
    if let Some(pat) = pattern {
        let fts_query = forget_fts_query(pat)?;
        let mut stmt = conn.prepare(&format!(
            "SELECT DISTINCT m.namespace
             FROM memories_fts fts
             JOIN memories m ON m.rowid = fts.rowid
             WHERE memories_fts MATCH ?1
               AND (?2 IS NULL OR m.tier = ?2)
               AND {}",
            sql_owner_predicate(SQL_COL_M_METADATA, 3, mode)
        ))?;
        let rows = stmt
            .query_map(params![fts_query, tier_str, caller], |r| {
                r.get::<_, String>(0)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        return Ok(rows);
    }
    let mut stmt = conn.prepare(&format!(
        "SELECT DISTINCT namespace FROM memories
         WHERE (?1 IS NULL OR tier = ?1)
           AND {}",
        sql_owner_predicate("metadata", 2, mode)
    ))?;
    let rows = stmt
        .query_map(params![tier_str, caller], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// #1772 — owner-scoped twin of [`forget_matches`] for the multi-tenant
/// opt-in. Identical to [`forget_matches`] except both row-selection
/// branches gain the **unstamped-inclusive** owner clause (caller's own
/// rows + legacy unstamped rows, never a different named owner's), so the
/// preview reflects exactly the set [`forget_for_caller`] would delete.
/// `caller` is always `Some(...)` at the call site.
pub fn forget_matches_for_caller(
    conn: &Connection,
    namespace: Option<&str>,
    pattern: Option<&str>,
    tier: Option<&Tier>,
    limit: usize,
    caller: &str,
) -> Result<Vec<ForgetMatch>> {
    let mode = crate::identity::owner_stamp::mode();
    if pattern.is_none() && namespace.is_none() && tier.is_none() {
        // #962 typed envelope — same refusal as `forget` / `forget_count`.
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: crate::errors::msg::FORGET_FILTER_REQUIRED.to_string(),
        }));
    }
    let tier_str = tier.map(|t| t.as_str().to_string());
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let row_to_match = |row: &rusqlite::Row<'_>| -> rusqlite::Result<ForgetMatch> {
        Ok(ForgetMatch {
            id: row.get(0)?,
            title: row.get(1)?,
            namespace: row.get(2)?,
            tier: row.get(3)?,
        })
    };
    if let Some(pat) = pattern {
        let fts_query = forget_fts_query(pat)?;
        let mut stmt = conn.prepare(&format!(
            "SELECT m.id, m.title, m.namespace, m.tier
             FROM memories_fts fts
             JOIN memories m ON m.rowid = fts.rowid
             WHERE memories_fts MATCH ?1
               AND (?2 IS NULL OR m.namespace = ?2)
               AND (?3 IS NULL OR m.tier = ?3)
               AND {}
             ORDER BY m.rowid
             LIMIT ?4",
            sql_owner_predicate(SQL_COL_M_METADATA, 5, mode)
        ))?;
        let rows = stmt
            .query_map(
                params![fts_query, namespace, tier_str, limit_i64, caller],
                row_to_match,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        return Ok(rows);
    }
    let mut stmt = conn.prepare(&format!(
        "SELECT id, title, namespace, tier FROM memories
         WHERE (?1 IS NULL OR namespace = ?1) AND (?2 IS NULL OR tier = ?2)
           AND {}
         ORDER BY rowid
         LIMIT ?3",
        sql_owner_predicate("metadata", 4, mode)
    ))?;
    let rows = stmt
        .query_map(
            params![namespace, tier_str, limit_i64, caller],
            row_to_match,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// #1772 — owner-scoped twin of [`forget`] for the multi-tenant opt-in.
/// Identical to [`forget`] (including the #1776 `BEGIN IMMEDIATE`
/// archive+delete atomic transaction, preserved verbatim) except every
/// SQL row-selection site — both archive INSERT-SELECT branches AND both
/// DELETE branches — gains the **unstamped-inclusive** owner clause, so
/// the caller forgets only their OWN rows + legacy unstamped rows, never a
/// different named owner's. `caller` is always `Some(...)` at the call
/// site.
pub fn forget_for_caller(
    conn: &Connection,
    namespace: Option<&str>,
    pattern: Option<&str>,
    tier: Option<&Tier>,
    archive: bool,
    caller: &str,
) -> Result<usize> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    if pattern.is_none() && namespace.is_none() && tier.is_none() {
        // #962 typed envelope — 400 BAD_REQUEST via ValidationFailed.
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: crate::errors::msg::FORGET_FILTER_REQUIRED.to_string(),
        }));
    }

    // #3124 — ONE posture for the whole statement set (preview-equivalent
    // archive copy, purge/tombstone set and DELETE all use the same `mode`).
    let mode = crate::identity::owner_stamp::mode();

    // #1776 — archive + delete MUST be ONE atomic transaction (see [`forget`]
    // for the full rationale). The owner clause (#1772) is pinned to the
    // identical row set across the archive SELECT and the DELETE because the
    // `BEGIN IMMEDIATE` write lock is held for the whole transaction.
    let write_txn = connection::WriteTxn::begin(conn)?;
    let result = (|| -> Result<usize> {
        // #3124 — under `warn` report the unstamped rows this forget admits
        // (WARN + counter); under `refuse` the owner predicate excludes them.
        if !mode.refuses() {
            let unstamped = forget_unstamped_victim_count(conn, namespace, pattern, tier)?;
            let _admitted = crate::identity::owner_stamp::admit_unstamped_rows(
                crate::identity::owner_stamp::MutationSite::sqlite(
                    crate::identity::owner_stamp::funnel::FORGET,
                ),
                namespace.unwrap_or("*"),
                caller,
                unstamped,
                mode,
            );
        }
        if archive {
            // Archive matching memories before deletion.
            let now = crate::models::write_clock::WriteClock::now()?.canonical();
            if let Some(pat) = pattern {
                let fts_query = forget_fts_query(pat)?;
                let tier_str = tier.map(|t| t.as_str().to_string());
                conn.execute(
                    &format!("INSERT OR REPLACE INTO archived_memories
                     (id, tier, namespace, title, content, tags, priority, confidence,
                      source, access_count, created_at, updated_at, last_accessed_at,
                      expires_at, archived_at, archive_reason, metadata,
                      embedding, embedding_dim, embedding_space, original_tier, original_expires_at,
                      reflection_depth, atomised_into, atom_of, memory_kind,
                      entity_id, persona_version, citations, source_uri, source_span,
                      confidence_source, confidence_signals, confidence_decayed_at,
                      mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, authority_origin, falsifiers, review_due_at,
              -- v1.0.0 #2385 — the v74 GENESIS content-id travels WITH the row
              -- into cold storage so archive→restore CARRIES the address instead
              -- of re-minting it (see `restore_archived` / the v90 ladder arm).
              cid, cid_genesis)
                     SELECT id, tier, namespace, title, content, tags, priority, confidence,
                            source, access_count, created_at, updated_at, last_accessed_at,
                            expires_at, ?4, 'forget', metadata,
                            embedding, embedding_dim, embedding_space, tier, expires_at,
                            reflection_depth, atomised_into, atom_of, memory_kind,
                            entity_id, persona_version, citations, source_uri, source_span,
                            confidence_source, confidence_signals, confidence_decayed_at,
                            mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, authority_origin, falsifiers, review_due_at,
                    cid, cid_genesis
                     FROM memories WHERE rowid IN (
                        SELECT m.rowid FROM memories_fts fts
                        JOIN memories m ON m.rowid = fts.rowid
                        WHERE memories_fts MATCH ?1
                          AND (?2 IS NULL OR m.namespace = ?2)
                          AND (?3 IS NULL OR m.tier = ?3)
                          AND {}
                     )", sql_owner_predicate(SQL_COL_M_METADATA, 5, mode)),
                    params![fts_query, namespace, tier_str, now, caller],
                )?;
            } else {
                let tier_str = tier.map(|t| t.as_str().to_string());
                conn.execute(
                    &format!("INSERT OR REPLACE INTO archived_memories
                     (id, tier, namespace, title, content, tags, priority, confidence,
                      source, access_count, created_at, updated_at, last_accessed_at,
                      expires_at, archived_at, archive_reason, metadata,
                      embedding, embedding_dim, embedding_space, original_tier, original_expires_at,
                      reflection_depth, atomised_into, atom_of, memory_kind,
                      entity_id, persona_version, citations, source_uri, source_span,
                      confidence_source, confidence_signals, confidence_decayed_at,
                      mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, authority_origin, falsifiers, review_due_at,
              -- v1.0.0 #2385 — the v74 GENESIS content-id travels WITH the row
              -- into cold storage so archive→restore CARRIES the address instead
              -- of re-minting it (see `restore_archived` / the v90 ladder arm).
              cid, cid_genesis)
                     SELECT id, tier, namespace, title, content, tags, priority, confidence,
                            source, access_count, created_at, updated_at, last_accessed_at,
                            expires_at, ?3, 'forget', metadata,
                            embedding, embedding_dim, embedding_space, tier, expires_at,
                            reflection_depth, atomised_into, atom_of, memory_kind,
                            entity_id, persona_version, citations, source_uri, source_span,
                            confidence_source, confidence_signals, confidence_decayed_at,
                            mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, authority_origin, falsifiers, review_due_at,
                    cid, cid_genesis
                     FROM memories WHERE (?1 IS NULL OR namespace = ?1)
                       AND (?2 IS NULL OR tier = ?2)
                       AND {}", sql_owner_predicate("metadata", 4, mode)),
                    params![namespace, tier_str, now, caller],
                )?;
            }
        }

        // #1771 — snapshot the to-be-deleted set's memory_links into
        // archived_memory_links BEFORE the cascade DELETE reaps them (see
        // [`forget`] for the full rationale). The owner clause (#1772) is
        // carried into the victim-id subquery so the snapshot pins to the same
        // owner-scoped row set as the DELETE. Runs only when `archive`.
        if archive {
            let now = crate::models::write_clock::WriteClock::now()?.canonical();
            if let Some(pat) = pattern {
                let fts_query = forget_fts_query(pat)?;
                let tier_str = tier.map(|t| t.as_str().to_string());
                conn.execute(
                    &format!(
                        "INSERT OR IGNORE INTO archived_memory_links
                         (source_id, target_id, relation, created_at, valid_from, valid_until,
                          observed_by, signature, attest_level, archived_at, source_cid, target_cid)
                     SELECT ml.source_id, ml.target_id, ml.relation, ml.created_at,
                            ml.valid_from, ml.valid_until, ml.observed_by, ml.signature,
                            ml.attest_level, ?4, ml.source_cid, ml.target_cid
                     FROM memory_links ml
                     WHERE ml.source_id IN (
                            SELECT m.id FROM memories_fts fts
                            JOIN memories m ON m.rowid = fts.rowid
                            WHERE memories_fts MATCH ?1
                              AND (?2 IS NULL OR m.namespace = ?2)
                              AND (?3 IS NULL OR m.tier = ?3)
                              AND {}
                        )
                        OR ml.target_id IN (
                            SELECT m.id FROM memories_fts fts
                            JOIN memories m ON m.rowid = fts.rowid
                            WHERE memories_fts MATCH ?1
                              AND (?2 IS NULL OR m.namespace = ?2)
                              AND (?3 IS NULL OR m.tier = ?3)
                              AND {}
                        )",
                        sql_owner_predicate(SQL_COL_M_METADATA, 5, mode),
                        sql_owner_predicate(SQL_COL_M_METADATA, 5, mode)
                    ),
                    params![fts_query, namespace, tier_str, now, caller],
                )?;
            } else {
                let tier_str = tier.map(|t| t.as_str().to_string());
                conn.execute(
                    &format!(
                        "INSERT OR IGNORE INTO archived_memory_links
                         (source_id, target_id, relation, created_at, valid_from, valid_until,
                          observed_by, signature, attest_level, archived_at, source_cid, target_cid)
                     SELECT ml.source_id, ml.target_id, ml.relation, ml.created_at,
                            ml.valid_from, ml.valid_until, ml.observed_by, ml.signature,
                            ml.attest_level, ?3, ml.source_cid, ml.target_cid
                     FROM memory_links ml
                     WHERE ml.source_id IN (
                            SELECT id FROM memories
                            WHERE (?1 IS NULL OR namespace = ?1) AND (?2 IS NULL OR tier = ?2)
                              AND {}
                        )
                        OR ml.target_id IN (
                            SELECT id FROM memories
                            WHERE (?1 IS NULL OR namespace = ?1) AND (?2 IS NULL OR tier = ?2)
                              AND {}
                        )",
                        sql_owner_predicate("metadata", 4, mode),
                        sql_owner_predicate("metadata", 4, mode)
                    ),
                    params![namespace, tier_str, now, caller],
                )?;
            }
        }

        // v0.8.1 W2.1 (#1821 / gap G30) — purge the non-cascaded derived-store
        // leaks for the SAME owner-scoped victim set (the `caller` arg adds
        // the #1772 owner clause so this never touches another caller's DLQ /
        // dedup rows), in-tx, before the DELETE.
        purge_and_tombstone_forget(
            conn,
            namespace,
            pattern,
            tier,
            Some(caller),
            &crate::models::write_clock::WriteClock::now()?.canonical(),
            mode,
        )?;

        // Delete the same matched set (same tx, same write lock → same rows).
        // APPEND-ONLY-SANCTIONED (#1823 G6) — the capture-then-compact
        // FORGET leaf for every owner-scoped victim id was appended IN THIS
        // tx by the purge_and_tombstone_forget call above (before DELETE).
        if let Some(pat) = pattern {
            let fts_query = forget_fts_query(pat)?;
            let tier_str = tier.map(|t| t.as_str().to_string());
            conn.execute(
                &format!(
                    "DELETE FROM memories WHERE rowid IN (
                    SELECT m.rowid FROM memories_fts fts
                    JOIN memories m ON m.rowid = fts.rowid
                    WHERE memories_fts MATCH ?1
                      AND (?2 IS NULL OR m.namespace = ?2)
                      AND (?3 IS NULL OR m.tier = ?3)
                      AND {}
                )",
                    sql_owner_predicate(SQL_COL_M_METADATA, 4, mode)
                ),
                params![fts_query, namespace, tier_str, caller],
            )
        } else {
            let tier_str = tier.map(|t| t.as_str().to_string());
            conn.execute(
                &format!(
                    "DELETE FROM memories WHERE (?1 IS NULL OR namespace = ?1)
                   AND (?2 IS NULL OR tier = ?2)
                   AND {}",
                    sql_owner_predicate("metadata", 3, mode)
                ),
                params![namespace, tier_str, caller],
            )
        }
        .map_err(anyhow::Error::from)
    })();

    match result {
        Ok(deleted) => {
            write_txn.commit()?;
            Ok(deleted)
        }
        Err(e) => {
            write_txn.rollback();
            Err(e)
        }
    }
}
