// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub fn list_archived(
    conn: &Connection,
    namespace: Option<&str>,
    limit: usize,
    offset: usize,
) -> Result<Vec<serde_json::Value>> {
    list_archived_impl(conn, namespace, None, limit, offset, false)
}

/// #3382 caller-scoped listing: query visibility and archive ownership apply
/// before pagination. `None` retains ordinary single-operator visibility but
/// still excludes substrate rows unless a namespace is explicitly requested.
///
/// # Errors
/// Propagates any rusqlite prepare / query failure.
pub fn list_archived_scoped(
    conn: &Connection,
    namespace: Option<&str>,
    caller: Option<&str>,
    limit: usize,
    offset: usize,
) -> Result<Vec<serde_json::Value>> {
    list_archived_impl(conn, namespace, caller, limit, offset, true)
}

fn list_archived_impl(
    conn: &Connection,
    namespace: Option<&str>,
    caller: Option<&str>,
    limit: usize,
    offset: usize,
    scoped: bool,
) -> Result<Vec<serde_json::Value>> {
    let mut wheres: Vec<String> = Vec::new();
    let mut params_vec: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
    if let Some(ns) = namespace {
        params_vec.push(Box::new(ns.to_string()));
        wheres.push(if ns.starts_with(crate::INBOX_NAMESPACE_PREFIX) {
            "namespace IN (SELECT ?1 UNION SELECT legacy_prefix || substr(?1, length(canonical_prefix) + 1) FROM inbox_namespace_aliases)".to_string()
        } else {
            "namespace = ?1".to_string()
        });
    }
    if let Some(c) = caller {
        params_vec.push(Box::new(c.to_string()));
        wheres.push(archive_owner_scope_clause(params_vec.len()));
    }
    let mut where_sql = if wheres.is_empty() {
        String::new()
    } else {
        format!("WHERE {} ", wheres.join(" AND "))
    };
    if scoped && !crate::visibility::substrate_namespace_requested(namespace) {
        if where_sql.is_empty() {
            where_sql.push_str("WHERE 1=1 ");
        }
        where_sql.push_str(&crate::visibility::SQL_AND_NOT_SUBSTRATE);
        where_sql.push(' ');
    }
    params_vec.push(Box::new(if scoped {
        -1_i64
    } else {
        i64::try_from(limit)?
    }));
    let limit_idx = params_vec.len();
    params_vec.push(Box::new(if scoped {
        0_i64
    } else {
        i64::try_from(offset).unwrap_or(i64::MAX)
    }));
    let offset_idx = params_vec.len();
    let sql = format!(
        "{SQL_ARCHIVE_LIST_PROJECTION} {where_sql}\
         ORDER BY archived_at DESC LIMIT ?{limit_idx} OFFSET ?{offset_idx}"
    );
    let params_refs: Vec<&dyn rusqlite::types::ToSql> =
        params_vec.iter().map(std::convert::AsRef::as_ref).collect();
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_refs.as_slice(), |row| {
        // #3382: filter before pagination, including the single-operator
        // substrate restriction. Decode once from this row; no per-row SQL.
        if scoped && !archive_row_readable(row, caller, namespace)? {
            return Ok(None);
        }
        // v0.7.0 issue #861 — `metadata` is stored as a JSON TEXT blob
        // in the column. Falling back to `{}` only covers a NULL/empty
        // read; the surrounding column projection then re-encodes it
        // structured so callers see a real JSON object instead of an
        // escaped string. Coupled with the forget-path archive INSERTs
        // around lines 1268 / 1289 above (now SELECTing `metadata` so
        // the column actually carries the source row's metadata), this
        // restores the round-trip `agent_id` / `imported_from_*` /
        // `consolidated_from_agents` keys callers rely on for
        // attribution + restore.
        let metadata_str = row
            .get::<_, String>(16)
            .unwrap_or_else(|_| "{}".to_string());
        let metadata: serde_json::Value =
            serde_json::from_str(&metadata_str).unwrap_or_else(|_| serde_json::json!({}));
        // v0.7.0 issue #861 — `tags` is stored as a JSON-encoded array
        // TEXT (`'["a","b"]'`) by every write path. Returning the raw
        // String forced callers to either double-parse or accept a
        // string where they expected a JSON array. Parse here so the
        // response matches the live-row shape (`memory_get`) and the
        // contract tests in `tests/archive_serialization.rs`. NULL /
        // malformed columns fall through to an empty array — the
        // archive table's CHECK constraint makes the malformed case a
        // never-in-practice path, but the fall-through keeps the read
        // contract noisy-input-clean rather than panic-on-corruption.
        let tags_str = row.get::<_, String>(5).unwrap_or_else(|_| "[]".to_string());
        let tags: serde_json::Value =
            serde_json::from_str(&tags_str).unwrap_or_else(|_| serde_json::json!([]));
        Ok(Some(serde_json::json!({
            "id": row.get::<_, String>(0)?,
            "tier": row.get::<_, String>(1)?,
            "namespace": row.get::<_, String>(2)?,
            "title": row.get::<_, String>(3)?,
            "content": row.get::<_, String>(4)?,
            "tags": tags,
            "priority": row.get::<_, i32>(6)?,
            (field_names::CONFIDENCE): row.get::<_, f64>(7)?,
            "source": row.get::<_, String>(8)?,
            (field_names::ACCESS_COUNT): row.get::<_, i64>(9)?,
            (field_names::CREATED_AT): row.get::<_, String>(10)?,
            (field_names::UPDATED_AT): row.get::<_, String>(11)?,
            (field_names::LAST_ACCESSED_AT): row.get::<_, Option<String>>(12)?,
            (field_names::EXPIRES_AT): row.get::<_, Option<String>>(13)?,
            (field_names::ARCHIVED_AT): row.get::<_, String>(14)?,
            (field_names::ARCHIVE_REASON): row.get::<_, String>(15)?,
            "metadata": metadata,
            // #1637 — the v49 columns (in the table since #1025; restore
            // was lossless but the LISTING surface projected only the 17
            // legacy columns, so archived v0.7.0 fields were invisible
            // to memory_archive_list). Additive keys; JSON-ish columns
            // parse to structured like tags/metadata above.
            (field_names::REFLECTION_DEPTH): row.get::<_, Option<i64>>(17)?.unwrap_or(0),
            (field_names::MEMORY_KIND): row.get::<_, Option<String>>(18)?,
            "entity_id": row.get::<_, Option<String>>(19)?,
            (field_names::PERSONA_VERSION): row.get::<_, Option<i64>>(20)?,
            "citations": row
                .get::<_, Option<String>>(21)?
                .and_then(|c| serde_json::from_str::<serde_json::Value>(&c).ok())
                .unwrap_or_else(|| serde_json::json!([])),
            (field_names::SOURCE_URI): row.get::<_, Option<String>>(22)?,
            (field_names::SOURCE_SPAN): row
                .get::<_, Option<String>>(23)?
                .and_then(|c| serde_json::from_str::<serde_json::Value>(&c).ok()),
            (field_names::CONFIDENCE_SOURCE): row.get::<_, Option<String>>(24)?,
            (field_names::CONFIDENCE_SIGNALS): row
                .get::<_, Option<String>>(25)?
                .and_then(|c| serde_json::from_str::<serde_json::Value>(&c).ok()),
            (field_names::CONFIDENCE_DECAYED_AT): row.get::<_, Option<String>>(26)?,
            "version": row.get::<_, Option<i64>>(27)?.unwrap_or(1),
            (field_names::ATOMISED_INTO): row.get::<_, Option<i64>>(28)?,
            (field_names::ATOM_OF): row.get::<_, Option<String>>(29)?,
            (field_names::MENTIONED_ENTITY_ID): row.get::<_, Option<String>>(30)?,
        })))
    })?;
    // Keep memory bounded to the requested visible page; hidden rows consume
    // neither offset nor limit. Unscoped operator callers retain SQL paging.
    let mut page = Vec::new();
    let mut remaining_offset = if scoped { offset } else { 0 };
    for row in rows {
        let Some(value) = row? else { continue };
        if remaining_offset > 0 {
            remaining_offset -= 1;
        } else if page.len() < limit {
            page.push(value);
        }
        if page.len() == limit {
            break;
        }
    }
    Ok(page)
}

/// Restore an archived memory ROW back into the live `memories` table.
///
/// **Recovery scope (#1771).** Restores the memory row (with full v0.7.0
/// column carry per #1025) AND its `memory_links` edge graph, on sqlite.
/// The explicit/recovery-expected delete paths (`forget`,
/// `forget_for_caller`, `archive_memory_no_tx`) snapshot the memory's
/// edges into `archived_memory_links` BEFORE the same-tx cascade
/// `DELETE FROM memories` reaps them, and this restore re-inserts every
/// preserved edge whose BOTH endpoints currently exist (an edge whose
/// other endpoint is permanently gone is correctly skipped — the FK would
/// reject it). Idempotent.
///
/// #3161 truth-fix (v1.0.0): this comment read "**NOT recovered:** edges
/// lost to the auto-eviction paths (`gc` / `size_gc`) — those are
/// intentionally NOT snapshotted … so a memory archived by gc restores
/// with an empty edge graph." That carve-out is GONE. `gc(archive = true)`
/// and `size_gc(archive = true)` now snapshot on BOTH backends, so the
/// archiving PATH no longer decides whether a restored memory keeps its
/// edge graph — EVERY archive-then-delete funnel preserves it. The v70
/// rationale ("nobody restores an auto-eviction") did not survive contact
/// with the prime directive: `archive = true` is a caller asking for
/// reversibility, and half-honouring it is unintentional data loss.
///
/// **Still NOT recovered (by design):** a HARD (non-archiving) forget or
/// gc — `archive = false` is an explicit request for irreversibility — and
/// the other `ON DELETE CASCADE` provenance (`recall_observations`,
/// confidence-calibration rows, `memory_transcript_links`), which is
/// regenerable telemetry.
///
/// **NOT recovered (#3250):** `archived_memory_links` carries no
/// `source_cid`/`target_cid` columns, so every restored edge re-inserts
/// with NULL v75 lineage pins — cid-stable identity across a tombstoned
/// endpoint is lost until the post-v90 schema arm tracked in #3250 adds
/// the columns and the snapshot/restore carry.
///
/// #2318 truth-fix: this comment long read "POSTGRES edge restore is a
/// tracked follow-up (this commit wires sqlite only)". That is FALSE and
/// has been since v70 shipped — `PostgresStore::forget` and
/// `archive_by_ids` snapshot edges, `archive_restore` re-inserts every
/// preserved edge whose endpoints still exist, and the behaviour is pinned
/// by `archive_restore_preserves_links_pg_1771`. Both backends wire
/// snapshot/restore.
///
/// v1.0.0 #2418 (L-EXPIRY-CANON) — read `archived_memories.original_expires_at`
/// and return it in the ONE canonical fixed-UTC rendering.
///
/// Both `restore_archived*` funnels copy this column straight back into the
/// LIVE `memories.expires_at` via `INSERT ... SELECT`, and sqlite cannot
/// canonicalize inside SQL. Any archive row that predates the v87 heal — or
/// that was re-materialized from an erasure cold-tier bundle written before it
/// (`erasure::archive_sync::try_restore_archived_row_from_bundle`) — therefore
/// re-injects a legacy rendering into the live, lexicographically-compared
/// column. Canonicalizing here makes restore a HEAL rather than a re-infection.
///
/// Fail-safe in both directions: `NULL` stays `NULL` (a permanent row must not
/// acquire a synthetic deadline) and an unparseable value passes through
/// byte-for-byte (degrade, never destroy a value the gates admitted).
fn canonical_archived_expiry(conn: &Connection, id: &str) -> Result<Option<String>> {
    let raw: Option<String> = conn.query_row(
        "SELECT original_expires_at FROM archived_memories WHERE id = ?1",
        params![id],
        |r| r.get(0),
    )?;
    Ok(crate::validate::canonical_valid_time_opt(raw.as_deref()))
}

pub fn restore_archived(conn: &Connection, id: &str) -> Result<bool> {
    restore_archived_impl(conn, id, None, RestoreTombstoneGate::OperatorUnforget)
}

/// v1.0.0 #4029 — whether a restore honours the G30 forget tombstone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RestoreTombstoneGate {
    /// The OPERATOR un-forget (#1771 recoverable-delete contract): no gate.
    OperatorUnforget,
    /// An AUTOMATIC federated `restores[]` apply: a tombstoned id is a no-op.
    Federated,
}

/// v1.0.0 #4029 (SEC, erasure) — the federated `restores[]` apply: the G30
/// forget-tombstone gate runs INSIDE the restore's `BEGIN IMMEDIATE`, so a
/// forget committing on another connection between a separate probe and the
/// restore can no longer leave a restored LIVE row beside its tombstone.
/// Returns `Ok(false)` (the lane's no-op) for a tombstoned id.
///
/// # Errors
///
/// As [`restore_archived`].
pub fn restore_archived_unless_tombstoned(conn: &Connection, id: &str) -> Result<bool> {
    restore_archived_impl(conn, id, None, RestoreTombstoneGate::Federated)
}

/// v1.0.0 #4029 + #4447 — federated `restores[]` apply with BOTH the
/// in-transaction G30 forget-tombstone gate AND the in-transaction peer-scope
/// namespace re-check.
///
/// # Errors
///
/// As [`restore_archived_authorized`].
pub fn restore_archived_authorized_unless_tombstoned(
    conn: &Connection,
    id: &str,
    authorize: ByIdNamespaceAuthorizer<'_>,
) -> Result<bool> {
    restore_archived_impl(conn, id, Some(authorize), RestoreTombstoneGate::Federated)
}

/// Body of [`restore_archived`], [`restore_archived_authorized`] (#4447),
/// [`restore_archived_unless_tombstoned`] (#4029), and
/// [`restore_archived_authorized_unless_tombstoned`].
pub(super) fn restore_archived_impl(
    conn: &Connection,
    id: &str,
    authorize: Option<ByIdNamespaceAuthorizer<'_>>,
    gate: RestoreTombstoneGate,
) -> Result<bool> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let now = crate::models::write_clock::WriteClock::now()?.canonical();
    let _erasure_guard = crate::erasure::archive_sync::coordination_lock_if_enabled(conn)?;
    let write_txn = connection::WriteTxn::begin(conn)?;
    let result = (|| -> Result<bool> {
        if gate == RestoreTombstoneGate::Federated {
            if memory_is_tombstoned(conn, id)? {
                log_forget_tombstone_drop(id);
                return Ok(false);
            }
            crate::storage::admission_hook::checkpoint(id);
        }
        let exists: bool = conn
            .query_row(
                "SELECT COUNT(*) > 0 FROM archived_memories WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap_or(false);
        if !exists {
            // #2064 — reconstruct-on-read: the archived row is GONE from the
            // DB (partial DB loss). When the opt-in erasure cold tier holds
            // a verified bundle for this id, re-materialize the row inside
            // THIS transaction and continue down the normal restore path
            // (governance hook, collision check, cid re-mint all still run).
            // A bundle verification failure (loss beyond the parity budget,
            // tamper) propagates LOUD and rolls the transaction back —
            // degrade, never corrupt.
            if !crate::erasure::archive_sync::try_restore_archived_row_from_bundle(conn, id, None)?
            {
                return Ok(false);
            }
        }
        // #4447 — re-authorize the ARCHIVED row's stored namespace under this
        // transaction's write lock (after any cold-tier reconstruction above):
        // the funnel's scope gate ran on an earlier read, and a broader writer
        // can have re-keyed the archived row since.
        if let Some(authorize) = authorize
            && let Some(stored) = archived_namespace_by_id(conn, id)?
            && !authorize(id, &stored)
        {
            return Err(anyhow::Error::new(InboundByIdNamespaceRefused {
                lane: crate::models::layer_consts::LANE_RESTORES,
                id: id.to_string(),
                stored_namespace: stored,
            }));
        }
        // #1848 reconciled to #1771 (5-agent vote 4d3ea1c5, option B): an
        // OPERATOR-initiated restore is an AUTHORIZED un-forget and must
        // round-trip per the #1771 recoverable-delete contract — so NO
        // tombstone gate here. The G30 forget-tombstone gates only AUTOMATIC
        // resurrection: the federation /sync/push `restores[]` chokepoint
        // (src/handlers/federation_receive.rs) and the LWW re-push gate on
        // `insert_if_newer` / `merge_inbound`.
        // Check if ID already exists in active memories to prevent silent overwrite
        let active_exists: bool = conn
            .query_row(SQL_MEMORY_EXISTS_COUNT, params![id], |r| r.get(0))
            .unwrap_or(false);
        if active_exists {
            // #10843 — when the archived row is an `in_place_edit` undo snapshot
            // of a still-live active row, return the actionable hint pointing
            // callers to `undo_in_place_edit` / `memory_update` (same 409 code).
            let archive_reason: Option<String> = conn
                .query_row(
                    "SELECT archive_reason FROM archived_memories WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .ok();
            if archive_reason.as_deref() == Some(field_names::ARCHIVE_REASON_IN_PLACE_EDIT) {
                return Err(anyhow::Error::new(
                    StorageError::ArchiveRestoreInPlaceEditCollision { id: id.to_string() },
                ));
            }
            // #962 typed envelope — ArchiveRestoreCollision (409).
            return Err(anyhow::Error::new(StorageError::ArchiveRestoreCollision {
                id: id.to_string(),
            }));
        }
        // Validate archived metadata before restoring
        let archived_metadata: String = conn
            .query_row(
                "SELECT metadata FROM archived_memories WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap_or_else(|_| "{}".to_string());
        let meta_value: serde_json::Value =
            serde_json::from_str(&archived_metadata).unwrap_or_else(|_| serde_json::json!({}));
        if let Err(e) = crate::validate::validate_metadata(&meta_value) {
            tracing::warn!("archived memory {id} has invalid metadata, resetting to {{}}: {e}");
            conn.execute(
                "UPDATE archived_memories SET metadata = '{}' WHERE id = ?1",
                params![id],
            )?;
        }
        // FX-C5 — substrate governance pre-write hook parity. Restoring
        // an archived row mints a fresh live row via a raw INSERT...SELECT
        // that bypasses the `db::insert(..)` tail (which is where the
        // SQLite path normally consults `GOVERNANCE_PRE_WRITE`). Without
        // this call, an operator's signed governance rule could be
        // bypassed by restoring a row whose `(title, namespace)` would
        // otherwise be refused on a direct write. Load the archived row
        // shaped as a `Memory` and fire the hook BEFORE the INSERT;
        // a refusal short-circuits the transaction (outer ROLLBACK).
        let candidate = load_archived_as_memory(conn, id)?;
        consult_governance_pre_write(&candidate)?;
        // v1.0.0 #2418 (L-EXPIRY-CANON) — ?6: the archive's
        // `original_expires_at` in the canonical fixed-UTC rendering. Bound as
        // a parameter because sqlite cannot canonicalize inside the
        // INSERT...SELECT; see `canonical_archived_expiry`.
        let restored_expiry = canonical_archived_expiry(conn, id)?;
        // #2059/#2102 — TRACT covenant clause 1 on the archive-RESTORE
        // funnel. Advisory-only (never refuses): a legacy archived row that
        // predates the covenant must stay restorable even under
        // AI_MEMORY_REQUIRE_WHY_TRACE=1.
        consult_why_trace_gate_inbound(&candidate);
        // v0.9.0 G8 (#1825) — re-mint the row's genesis content-id (from
        // the decrypted plaintext) so the restored live row carries the
        // same `b3:` address it had before archival.
        let cid_stamp = restored_cid_stamp(conn, id, &candidate)?;

        // v0.6.3.1 P2 (G5) — preserve original tier + expires_at + embedding
        // on restore. Pre-v17 rows lost this metadata permanently; the
        // migration backfills `original_tier='long'` so they still restore
        // as permanent (the prior behavior — no regression for legacy data).
        // Live writes from v0.6.3.1 onward round-trip the original tier.
        // #1025 (CRITICAL, 2026-05-21) — full v0.7.0 column carry on
        // archive→restore. Pre-#1025 the SELECT pulled only 17 columns;
        // restored row landed with reflection_depth=0 (DEFAULT),
        // memory_kind='observation' (DEFAULT), citations=[] (DEFAULT),
        // version=1 (DEFAULT) — silent loss of Form-4/5 provenance.
        // COALESCE handles legacy already-archived rows where the
        // v49-added columns are NULL.
        conn.execute(
            &format!(
                "INSERT INTO memories
             (id, tier, namespace, title, content, tags, priority, confidence,
              source, access_count, created_at, updated_at, last_accessed_at,
              expires_at, metadata, embedding, embedding_dim, embedding_space,
              reflection_depth, atomised_into, atom_of, memory_kind,
              entity_id, persona_version, citations, source_uri, source_span,
              confidence_source, confidence_signals, confidence_decayed_at,
              mentioned_entity_id, version, lifecycle_state, encrypted_envelope,
              kind_provenance, cid, cid_genesis, valid_from, valid_until, authority_origin, falsifiers, review_due_at)
             SELECT id, COALESCE(original_tier, 'long'), namespace, title, {content},
                    tags, priority, confidence, source, access_count, created_at,
                    ?1, last_accessed_at, ?6,
                    -- #10830 (`DIST-P1-3`) — stamp node-local restore epoch so
                    -- `#2716` erasure-supersede checks can distinguish an
                    -- authorized local restore from a pre-erasure/skewed row.
                    -- Guard with `json_valid` so corrupt archived metadata
                    -- resets cleanly instead of raising `malformed JSON`.
                    CASE WHEN json_valid({metadata}) AND json_type({metadata}) = 'object'
                         THEN json_set({metadata}, '$.{local_restored_at}', ?1)
                         ELSE json_object('{local_restored_at}', ?1)
                    END,
                    -- v1.0.0 #2167 (S8) restore/migrate HEAL: keep the
                    -- archived vector ONLY when its space matches the live
                    -- active space (?5). A foreign- or NULL-space vector has
                    -- its whole trio NULLed so the `list_unembedded` backfill
                    -- re-embeds from the durable text under the LIVE space
                    -- (self-heal, degrade-never-corrupt). ?5 NULL (no active
                    -- embedder in this process) keeps any STAMPED vector but
                    -- still drops an unverifiable NULL-space one.
                    CASE WHEN embedding_space IS NOT NULL
                              AND (?5 IS NULL OR embedding_space = ?5)
                         THEN embedding ELSE NULL END,
                    CASE WHEN embedding_space IS NOT NULL
                              AND (?5 IS NULL OR embedding_space = ?5)
                         THEN embedding_dim ELSE NULL END,
                    CASE WHEN embedding_space IS NOT NULL
                              AND (?5 IS NULL OR embedding_space = ?5)
                         THEN embedding_space ELSE NULL END,
                    COALESCE(reflection_depth, 0),
                    atomised_into,
                    atom_of,
                    COALESCE(memory_kind, 'observation'),
                    entity_id, persona_version,
                    COALESCE(citations, '[]'),
                    source_uri, source_span,
                    COALESCE(confidence_source, 'caller_provided'),
                    confidence_signals, confidence_decayed_at,
                    mentioned_entity_id,
                    COALESCE(version, 1),
                    COALESCE(lifecycle_state, 'open'),
                    encrypted_envelope,
                    -- v1.0.0 #2333 (FBL-03) — carry the v79 kind_provenance
                    -- denormalized column through the round-trip; legacy
                    -- pre-v87 archive rows (column NULL) re-derive it from
                    -- the metadata carrier, vocab-guarded to the closed
                    -- #1945 set (the import-funnel re-denorm precedent).
                    COALESCE(kind_provenance,
                             -- json_valid guard: a corrupt (non-JSON)
                             -- archived metadata blob must not abort the
                             -- restore (json_extract raises on malformed
                             -- JSON; the legacy restore path tolerates it).
                             CASE WHEN json_valid(metadata) THEN
                                  CASE WHEN json_extract(metadata, '$.kind_provenance')
                                            IN ('declared', 'channel_derived', 'regex', 'llm')
                                       THEN json_extract(metadata, '$.kind_provenance')
                                  END
                             END),
                    -- v1.0.0 #2385 — the STORED genesis identity WINS. Pre-#2385
                    -- `archived_memories` carried no cid columns, so restore
                    -- unconditionally bound the re-mint (?3/?4) recomputed from six
                    -- reconstructed inputs (agent_id / namespace / title / kind /
                    -- created_at / decrypted plaintext). Any drift in ANY of them —
                    -- a rewritten `metadata.agent_id`, or a decrypt failure whose
                    -- `unwrap_or` falls back to the CIPHERTEXT placeholder — silently
                    -- re-addressed the durable row and dangled every
                    -- `memory_links.source_cid`/`target_cid` mirror pointing at it.
                    -- The v90 columns make the identity a CARRIED fact, so the
                    -- re-mint is now only the legacy fallback for pre-v90 archive
                    -- rows (cid NULL) — degrade, never corrupt.
                    -- The PAIR is selected atomically (the #2395 lesson applied
                    -- here): `cid_genesis` is the canonical PRE-IMAGE of `cid`, so
                    -- mixing a carried address with a re-derived pre-image would
                    -- produce a row whose own verify disagrees with itself. One
                    -- predicate picks BOTH from the same operand.
                    CASE WHEN cid IS NOT NULL THEN cid ELSE ?3 END,
                    CASE WHEN cid IS NOT NULL THEN cid_genesis ELSE ?4 END,
                    valid_from, valid_until,
                    COALESCE(authority_origin, 'agent_inference'),
                    COALESCE(falsifiers, '[]'),
                    COALESCE(review_due_at,
                             CASE WHEN json_valid(metadata)
                                   AND json_type(metadata, '$.review_due_at') = 'text'
                                  THEN NULLIF(trim(json_extract(metadata, '$.review_due_at')), '')
                             END)
             FROM archived_memories WHERE id = ?2",
                content = *agent_projection::RESTORE_CONTENT,
                metadata = *agent_projection::RESTORE_METADATA,
                local_restored_at = field_names::LOCAL_RESTORED_AT,
            ),
            params![
                now,
                id,
                cid_stamp.cid,
                cid_stamp.genesis,
                // v1.0.0 #2167 (S8) — ?5: the process-wide active-space fp
                // (None → NULL) driving the restore heal above.
                crate::embeddings::active_embedding_space(),
                // v1.0.0 #2418 — ?6: canonicalized `original_expires_at`.
                restored_expiry,
            ],
        )?;
        // #1771 — re-insert the preserved edge graph (both-endpoints-exist,
        // idempotent). Edges whose other endpoint is permanently gone are
        // correctly skipped (the FK would reject them).
        restore_links_for_memory(conn, id)?;
        conn.execute(SQL_DELETE_ARCHIVED_BY_ID, params![id])?;
        // #10830 (`S3-P1-2`) — atomic in-tx `memory.restored` audit row.
        let restore_actor = meta_value
            .get("agent_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(crate::identity::sentinels::DAEMON_PRINCIPAL);
        crate::storage::coordination_audit::emit_in_tx(
            conn,
            crate::signed_events::event_types::MEMORY_RESTORED,
            restore_actor,
            &[id],
        )?;
        Ok(true)
    })();
    match result {
        Ok(v) => {
            write_txn.commit()?;
            // #2064 F1 — the archived row is now live; its cold-tier bundle is
            // a STALE snapshot. Remove it in the same flow so a later
            // non-archiving delete of the live row cannot resurrect the old
            // version via `archive restore` (best-effort; a survivor is reaped
            // by the gc-tick orphan reconciliation).
            if v {
                crate::erasure::archive_sync::remove_bundles_best_effort(
                    conn,
                    std::slice::from_ref(&id.to_string()),
                );
            }
            Ok(v)
        }
        // #4116 — settle deferred escalations, then report the REAL outcome.
        Err(e) => Err(write_txn.rollback_resolving(e)),
    }
}

/// #940 (security-high, 2026-05-20) — caller-scoped restore variant.
/// Mirrors [`restore_archived`] but constrains the INSERT-SELECT to
/// rows whose `metadata->'agent_id'` JSON field matches `caller`
/// (with the inbox-target carve-out: rows whose
/// `metadata->'target_agent_id'` matches `caller` are also
/// restorable by the inbox owner, matching the owner/inbox arm of the
/// [`crate::visibility::is_visible_by_fields`] visibility predicate).
///
/// Pre-#940 the only restore variant was owner-blind; any
/// authenticated HTTP caller could restore any other owner's
/// archived rows back into the live working set via
/// `POST /api/v1/archive/{id}/restore`. The postgres SAL branch was
/// already QC-P1-fixed (2026-05-20) to pass
/// `CallerContext::for_agent(caller)`; the sqlite branch is closed
/// by this helper. Returns `Ok(false)` on a non-owner attempt so the
/// surface cannot be used to probe other owners' archived ids.
pub fn restore_archived_for_caller(conn: &Connection, id: &str, caller: &str) -> Result<bool> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let now = crate::models::write_clock::WriteClock::now()?.canonical();
    let _erasure_guard = crate::erasure::archive_sync::coordination_lock_if_enabled(conn)?;
    let write_txn = connection::WriteTxn::begin(conn)?;
    let result = (|| -> Result<bool> {
        // Owner gate: row must exist AND match the caller (or be an
        // inbox-target row whose recipient is the caller, or be a
        // legacy unowned row — see archive_memory_for_caller for the
        // matching SQL + #940 carve-out rationale).
        // #3382: share the archive ownership prefilter. Read surfaces also
        // require query visibility; restoration keeps its recovery contract.
        let owned_sql = format!(
            "SELECT COUNT(*) > 0 FROM archived_memories WHERE id = ?1 AND {}",
            archive_owner_mutation_clause(2, crate::identity::owner_stamp::mode())
        );
        let owned: bool = conn
            .query_row(&owned_sql, params![id, caller], |r| r.get(0))
            .unwrap_or(false);
        if !owned {
            // #2064 — reconstruct-on-read (owner-scoped twin). Only when the
            // row is truly ABSENT (never when it exists but is un-owned — a
            // PK collision / ownership bypass would follow) AND the bundle's
            // own metadata passes the same ownership predicate is the row
            // re-materialized from shards. Un-owned bundles stay invisible
            // (no existence oracle, no side effects).
            let row_absent: bool = !conn
                .query_row(
                    "SELECT COUNT(*) > 0 FROM archived_memories WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .unwrap_or(false);
            if !(row_absent
                && crate::erasure::archive_sync::try_restore_archived_row_from_bundle(
                    conn,
                    id,
                    Some(caller),
                )?)
            {
                return Ok(false);
            }
        }
        // #1848 reconciled to #1771 (5-agent vote 4d3ea1c5, option B): an
        // owner-initiated restore is an AUTHORIZED un-forget — no tombstone gate
        // here (the G30 tombstone gates only automatic resurrection: the
        // federation restores[] chokepoint + the LWW re-push gate).
        // Check if ID already exists in active memories to prevent silent overwrite.
        let active_exists: bool = conn
            .query_row(SQL_MEMORY_EXISTS_COUNT, params![id], |r| r.get(0))
            .unwrap_or(false);
        if active_exists {
            // #10843 — when the archived row is an `in_place_edit` undo snapshot
            // of a still-live active row, return the actionable hint pointing
            // callers to `undo_in_place_edit` / `memory_update` (same 409 code).
            let archive_reason: Option<String> = conn
                .query_row(
                    "SELECT archive_reason FROM archived_memories WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .ok();
            if archive_reason.as_deref() == Some(field_names::ARCHIVE_REASON_IN_PLACE_EDIT) {
                return Err(anyhow::Error::new(
                    StorageError::ArchiveRestoreInPlaceEditCollision { id: id.to_string() },
                ));
            }
            // #962 typed envelope — ArchiveRestoreCollision (409).
            return Err(anyhow::Error::new(StorageError::ArchiveRestoreCollision {
                id: id.to_string(),
            }));
        }
        // Validate archived metadata before restoring (mirror restore_archived).
        let archived_metadata: String = conn
            .query_row(
                "SELECT metadata FROM archived_memories WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap_or_else(|_| "{}".to_string());
        let meta_value: serde_json::Value =
            serde_json::from_str(&archived_metadata).unwrap_or_else(|_| serde_json::json!({}));
        if let Err(e) = crate::validate::validate_metadata(&meta_value) {
            tracing::warn!("archived memory {id} has invalid metadata, resetting to {{}}: {e}");
            conn.execute(
                "UPDATE archived_memories SET metadata = '{}' WHERE id = ?1",
                params![id],
            )?;
        }
        // FX-C5 — substrate governance pre-write hook parity. See the
        // matching block in `restore_archived` above for rationale.
        // Caller-scoped variant uses the same hook contract — the
        // hook is owner-agnostic (it sees the Memory payload, not the
        // caller context); ownership gating already happened on the
        // SELECT above.
        let candidate = load_archived_as_memory(conn, id)?;
        if !crate::identity::owner_stamp::caller_owns_for_mutation(
            &candidate,
            caller,
            true,
            crate::identity::owner_stamp::MutationSite::sqlite(
                crate::identity::owner_stamp::funnel::RESTORE,
            ),
        ) {
            return Ok(false);
        }
        consult_governance_pre_write(&candidate)?;
        // v1.0.0 #2418 (L-EXPIRY-CANON) — ?6: the archive's
        // `original_expires_at` in the canonical fixed-UTC rendering. Bound as
        // a parameter because sqlite cannot canonicalize inside the
        // INSERT...SELECT; see `canonical_archived_expiry`.
        let restored_expiry = canonical_archived_expiry(conn, id)?;
        // #2059/#2102 — TRACT covenant clause 1 on the archive-RESTORE
        // funnel. Advisory-only (never refuses): a legacy archived row that
        // predates the covenant must stay restorable even under
        // AI_MEMORY_REQUIRE_WHY_TRACE=1.
        consult_why_trace_gate_inbound(&candidate);
        // v0.9.0 G8 (#1825) — re-mint the genesis content-id (from the
        // decrypted plaintext) so the restored row keeps its `b3:` address.
        let cid_stamp = restored_cid_stamp(conn, id, &candidate)?;
        // #1025 (CRITICAL, 2026-05-21) — full v0.7.0 column carry on
        // archive→restore. Pre-#1025 the SELECT pulled only 17 columns;
        // restored row landed with reflection_depth=0 (DEFAULT),
        // memory_kind='observation' (DEFAULT), citations=[] (DEFAULT),
        // version=1 (DEFAULT) — silent loss of Form-4/5 provenance.
        // COALESCE handles legacy already-archived rows where the
        // v49-added columns are NULL.
        conn.execute(
            &format!(
                "INSERT INTO memories
             (id, tier, namespace, title, content, tags, priority, confidence,
              source, access_count, created_at, updated_at, last_accessed_at,
              expires_at, metadata, embedding, embedding_dim, embedding_space,
              reflection_depth, atomised_into, atom_of, memory_kind,
              entity_id, persona_version, citations, source_uri, source_span,
              confidence_source, confidence_signals, confidence_decayed_at,
              mentioned_entity_id, version, lifecycle_state, encrypted_envelope,
              kind_provenance, cid, cid_genesis, valid_from, valid_until, authority_origin, falsifiers, review_due_at)
             SELECT id, COALESCE(original_tier, 'long'), namespace, title, {content},
                    tags, priority, confidence, source, access_count, created_at,
                    ?1, last_accessed_at, ?6,
                    -- #10830 (`DIST-P1-3`) — stamp node-local restore epoch so
                    -- `#2716` erasure-supersede checks can distinguish an
                    -- authorized local restore from a pre-erasure/skewed row.
                    -- Guard with `json_valid` so corrupt archived metadata
                    -- resets cleanly instead of raising `malformed JSON`.
                    CASE WHEN json_valid({metadata}) AND json_type({metadata}) = 'object'
                         THEN json_set({metadata}, '$.{local_restored_at}', ?1)
                         ELSE json_object('{local_restored_at}', ?1)
                    END,
                    -- v1.0.0 #2167 (S8) restore/migrate HEAL: keep the
                    -- archived vector ONLY when its space matches the live
                    -- active space (?5). A foreign- or NULL-space vector has
                    -- its whole trio NULLed so the `list_unembedded` backfill
                    -- re-embeds from the durable text under the LIVE space
                    -- (self-heal, degrade-never-corrupt). ?5 NULL (no active
                    -- embedder in this process) keeps any STAMPED vector but
                    -- still drops an unverifiable NULL-space one.
                    CASE WHEN embedding_space IS NOT NULL
                              AND (?5 IS NULL OR embedding_space = ?5)
                         THEN embedding ELSE NULL END,
                    CASE WHEN embedding_space IS NOT NULL
                              AND (?5 IS NULL OR embedding_space = ?5)
                         THEN embedding_dim ELSE NULL END,
                    CASE WHEN embedding_space IS NOT NULL
                              AND (?5 IS NULL OR embedding_space = ?5)
                         THEN embedding_space ELSE NULL END,
                    COALESCE(reflection_depth, 0),
                    atomised_into,
                    atom_of,
                    COALESCE(memory_kind, 'observation'),
                    entity_id, persona_version,
                    COALESCE(citations, '[]'),
                    source_uri, source_span,
                    COALESCE(confidence_source, 'caller_provided'),
                    confidence_signals, confidence_decayed_at,
                    mentioned_entity_id,
                    COALESCE(version, 1),
                    COALESCE(lifecycle_state, 'open'),
                    encrypted_envelope,
                    -- v1.0.0 #2333 (FBL-03) — carry the v79 kind_provenance
                    -- denormalized column through the round-trip; legacy
                    -- pre-v87 archive rows (column NULL) re-derive it from
                    -- the metadata carrier, vocab-guarded to the closed
                    -- #1945 set (the import-funnel re-denorm precedent).
                    COALESCE(kind_provenance,
                             -- json_valid guard: a corrupt (non-JSON)
                             -- archived metadata blob must not abort the
                             -- restore (json_extract raises on malformed
                             -- JSON; the legacy restore path tolerates it).
                             CASE WHEN json_valid(metadata) THEN
                                  CASE WHEN json_extract(metadata, '$.kind_provenance')
                                            IN ('declared', 'channel_derived', 'regex', 'llm')
                                       THEN json_extract(metadata, '$.kind_provenance')
                                  END
                             END),
                    -- v1.0.0 #2385 — the STORED genesis identity WINS. Pre-#2385
                    -- `archived_memories` carried no cid columns, so restore
                    -- unconditionally bound the re-mint (?3/?4) recomputed from six
                    -- reconstructed inputs (agent_id / namespace / title / kind /
                    -- created_at / decrypted plaintext). Any drift in ANY of them —
                    -- a rewritten `metadata.agent_id`, or a decrypt failure whose
                    -- `unwrap_or` falls back to the CIPHERTEXT placeholder — silently
                    -- re-addressed the durable row and dangled every
                    -- `memory_links.source_cid`/`target_cid` mirror pointing at it.
                    -- The v90 columns make the identity a CARRIED fact, so the
                    -- re-mint is now only the legacy fallback for pre-v90 archive
                    -- rows (cid NULL) — degrade, never corrupt.
                    -- The PAIR is selected atomically (the #2395 lesson applied
                    -- here): `cid_genesis` is the canonical PRE-IMAGE of `cid`, so
                    -- mixing a carried address with a re-derived pre-image would
                    -- produce a row whose own verify disagrees with itself. One
                    -- predicate picks BOTH from the same operand.
                    CASE WHEN cid IS NOT NULL THEN cid ELSE ?3 END,
                    CASE WHEN cid IS NOT NULL THEN cid_genesis ELSE ?4 END,
                    valid_from, valid_until,
                    COALESCE(authority_origin, 'agent_inference'),
                    COALESCE(falsifiers, '[]'),
                    COALESCE(review_due_at,
                             CASE WHEN json_valid(metadata)
                                   AND json_type(metadata, '$.review_due_at') = 'text'
                                  THEN NULLIF(trim(json_extract(metadata, '$.review_due_at')), '')
                             END)
             FROM archived_memories WHERE id = ?2",
                content = *agent_projection::RESTORE_CONTENT,
                metadata = *agent_projection::RESTORE_METADATA,
                local_restored_at = field_names::LOCAL_RESTORED_AT,
            ),
            params![
                now,
                id,
                cid_stamp.cid,
                cid_stamp.genesis,
                // v1.0.0 #2167 (S8) — ?5: the process-wide active-space fp
                // (None → NULL) driving the restore heal above.
                crate::embeddings::active_embedding_space(),
                // v1.0.0 #2418 — ?6: canonicalized `original_expires_at`.
                restored_expiry,
            ],
        )?;
        // #1771 — re-insert the preserved edge graph (both-endpoints-exist,
        // idempotent). See [`restore_archived`] for the contract.
        restore_links_for_memory(conn, id)?;
        conn.execute(SQL_DELETE_ARCHIVED_BY_ID, params![id])?;
        // #10830 (`S3-P1-2`) — atomic in-tx `memory.restored` audit row.
        let restore_actor = meta_value
            .get("agent_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(crate::identity::sentinels::DAEMON_PRINCIPAL);
        crate::storage::coordination_audit::emit_in_tx(
            conn,
            crate::signed_events::event_types::MEMORY_RESTORED,
            restore_actor,
            &[id],
        )?;
        Ok(true)
    })();
    match result {
        Ok(v) => {
            write_txn.commit()?;
            // #2064 F1 — remove the now-stale bundle after a successful
            // restore (see [`restore_archived`] for the rationale).
            if v {
                crate::erasure::archive_sync::remove_bundles_best_effort(
                    conn,
                    std::slice::from_ref(&id.to_string()),
                );
            }
            Ok(v)
        }
        // #4116 — settle deferred escalations, then report the REAL outcome.
        Err(e) => Err(write_txn.rollback_resolving(e)),
    }
}

/// FX-C5 — load a row from `archived_memories` shaped as a [`Memory`]
/// so the substrate `GOVERNANCE_PRE_WRITE` hook can inspect the
/// restore candidate BEFORE the live INSERT lands. The archived
/// table shares the v0.7.0 column shape with `memories` (#1025) so
/// the same `row_to_memory` helper applies; columns absent on legacy
/// pre-#1025 archived rows fall through to the same defaults
/// `row_to_memory` already applies. The `original_tier` column wins
/// over the archive-time `tier` so the candidate hook sees the row
/// at the tier it will land at post-restore (matches the SQL the
/// caller is about to execute).
/// v0.9.0 G8 (#1825) — re-mint the genesis content-id for an archived
/// row about to be restored.
///
/// v1.0.0 #2385 — this is now the LEGACY FALLBACK ONLY. Since schema v90
/// `archived_memories` carries `cid` / `cid_genesis`, and both restore paths
/// bind `CASE WHEN cid IS NOT NULL THEN cid ELSE <this re-mint> END`, so a row
/// archived at v90+ restores with its ORIGINAL address byte-for-byte. The
/// re-mint is reached only by rows archived BEFORE v90 (both columns NULL),
/// whose genesis address cannot be proven from the archive — a re-mint is the
/// best available answer there, never a substitute for a carried one. See the
/// v90 arm in `storage::migrations` for why the drift this closes is silent.
///
/// The `candidate` (loaded via
/// [`load_archived_as_memory`]) carries the ORIGINAL genesis identity
/// (namespace / title / created_at / memory_kind / agent_id); the
/// archived `content` may be an encryption placeholder, so the PLAINTEXT
/// is resolved here (decrypting a sealed archive row) before hashing so
/// the re-minted cid matches the row's original genesis. A decrypt
/// failure falls back to the stored content — a lost key must never abort
/// a restore.
///
/// # Errors
///
/// Propagates the `archived_memories` read error.
pub(super) fn restored_cid_stamp(
    conn: &Connection,
    id: &str,
    candidate: &Memory,
) -> Result<crate::identity::cid::CidStamp> {
    let agent_id = candidate
        .metadata
        .get("agent_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let (raw_content, envelope): (String, Option<Vec<u8>>) = conn.query_row(
        "SELECT content, encrypted_envelope FROM archived_memories WHERE id = ?1",
        params![id],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<Vec<u8>>>(1)?)),
    )?;
    // #8278 (code review r2 I-c): E2 routes a 0x05 row through
    // `open_content_bound` and refuses instead of falling back to the stored
    // content; E1 writes no 0x05 rows, so this fallback never sees one.
    let plaintext = match envelope {
        Some(env) => crate::encryption::open_content_bound(
            &env,
            &agent_id,
            crate::encryption::RecordBinding::new(&candidate.id, &candidate.namespace),
        )
        .unwrap_or(raw_content),
        None => raw_content,
    };
    Ok(crate::identity::cid::stamp_cid(
        &agent_id,
        &candidate.namespace,
        &candidate.title,
        candidate.memory_kind.as_str(),
        &candidate.created_at,
        &plaintext,
    ))
}

pub(super) fn load_archived_as_memory(conn: &Connection, id: &str) -> Result<Memory> {
    let mut stmt = conn.prepare(
        "SELECT id, COALESCE(original_tier, tier) AS tier, namespace, title, content,
                tags, priority, confidence, source, access_count, created_at,
                updated_at, last_accessed_at,
                COALESCE(original_expires_at, expires_at) AS expires_at, metadata,
                COALESCE(reflection_depth, 0) AS reflection_depth,
                COALESCE(memory_kind, 'observation') AS memory_kind,
                entity_id, persona_version,
                COALESCE(citations, '[]') AS citations,
                source_uri, source_span,
                COALESCE(confidence_source, 'caller_provided') AS confidence_source,
                confidence_signals, confidence_decayed_at,
                COALESCE(version, 1) AS version,
                -- v1.0.0 #2385 — the carried genesis content-id (NULL on
                -- pre-v90 archive rows), so the GOVERNANCE_PRE_WRITE hook and
                -- `restored_cid_stamp`'s legacy fallback both see the row's
                -- true identity rather than an unconditional re-mint.
                cid
         FROM archived_memories WHERE id = ?1",
    )?;
    // #228 Commit B — DELIBERATELY does NOT select `encrypted_envelope`.
    // This Memory feeds only the GOVERNANCE_PRE_WRITE hook, which inspects
    // namespace / tier / title (all plaintext) and never `content`. If the
    // envelope were selected, `row_to_memory` would fail-closed on any
    // archived row whose key has rotated / is absent, blocking the restore
    // entirely — even though the restore INSERT-SELECT carries the
    // ciphertext envelope verbatim (Commit A) and the row is fully
    // restorable. The hook seeing the empty placeholder for `content` is
    // harmless (content is not a governance input).
    let mem = stmt.query_row(params![id], row_to_memory)?;
    Ok(mem)
}
