// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// #1771 (v0.8.0, 5-agent vote 4d3ea1c5) — snapshot a memory's
/// `memory_links` edges into `archived_memory_links` BEFORE the memory
/// row is deleted, so [`restore_archived`] can re-insert them.
///
/// archive-then-delete copies only the memory ROW into
/// `archived_memories`; the same-tx cascade `DELETE FROM memories` reaps
/// the row's `memory_links` (FK `ON DELETE CASCADE`). Without this
/// snapshot a restored memory comes back with an EMPTY edge graph. Every
/// edge where the memory is either endpoint (`source_id = id OR
/// target_id = id`) is copied; `INSERT OR IGNORE` keeps the snapshot
/// idempotent against a prior snapshot of the same edge (the archive
/// PK is `(source_id, target_id, relation)`, same as `memory_links`).
///
/// Callers MUST already hold an open transaction — this is called WITHIN
/// the same `BEGIN IMMEDIATE` as the subsequent `DELETE`, so the snapshot
/// and the delete pin to the identical row set. Returns the number of
/// rows snapshotted.
///
/// # Errors
///
/// Returns an error if the INSERT-SELECT fails.
pub fn archive_links_for_memory(conn: &Connection, id: &str) -> Result<usize> {
    let now = crate::models::write_clock::WriteClock::now()?.canonical();
    let snapshotted = conn.execute(
        "INSERT OR IGNORE INTO archived_memory_links
             (source_id, target_id, relation, created_at, valid_from, valid_until,
              observed_by, signature, attest_level, archived_at, source_cid, target_cid)
         SELECT source_id, target_id, relation, created_at, valid_from, valid_until,
                observed_by, signature, attest_level, ?2, source_cid, target_cid
         FROM memory_links WHERE source_id = ?1 OR target_id = ?1",
        params![id, now],
    )?;
    Ok(snapshotted)
}

/// #1771 (v0.8.0, 5-agent vote 4d3ea1c5) — re-insert a restored memory's
/// preserved `archived_memory_links` edges back into `memory_links`.
///
/// Called from [`restore_archived`] / [`restore_archived_for_caller`]
/// AFTER the memory row is re-inserted, still inside the restore tx. Only
/// edges whose BOTH endpoints currently exist in `memories` are restored —
/// `memory_links` carries an `ON DELETE CASCADE` FK on both endpoints, so
/// an edge whose OTHER endpoint is permanently gone would be rejected (and
/// is correctly skipped here). Idempotent via `INSERT OR IGNORE`. Returns
/// the number of edges re-inserted.
///
/// # Errors
///
/// Returns an error if the INSERT-SELECT fails.
pub(super) fn restore_links_for_memory(conn: &Connection, id: &str) -> Result<usize> {
    // #9487 R2 — defense-in-depth: bind the live endpoint's `memories.cid`
    // whenever the archived snapshot carried a non-NULL mirror CID so a
    // mismatched or tampered `archived_memory_links` CID can never be
    // laundered into live `memory_links`, while pre-v91 NULL snapshots
    // continue to restore as NULL (#3250).
    let restored = conn.execute(
        "INSERT OR IGNORE INTO memory_links
             (source_id, target_id, relation, created_at, valid_from, valid_until,
              observed_by, signature, attest_level, source_cid, target_cid)
         SELECT aml.source_id, aml.target_id, aml.relation, aml.created_at,
                aml.valid_from, aml.valid_until, aml.observed_by, aml.signature,
                aml.attest_level,
                CASE WHEN aml.source_cid IS NULL THEN NULL ELSE src.cid END,
                CASE WHEN aml.target_cid IS NULL THEN NULL ELSE tgt.cid END
         FROM archived_memory_links aml
         JOIN memories src ON src.id = aml.source_id
         JOIN memories tgt ON tgt.id = aml.target_id
         WHERE aml.source_id = ?1 OR aml.target_id = ?1",
        params![id],
    )?;
    Ok(restored)
}

/// #1638 — transaction-free core of [`archive_memory`], for callers
/// that already hold an open transaction (the supersede path wraps
/// archive + insert in ONE `BEGIN IMMEDIATE` so a mid-failure leaves
/// the OLD row live, per the function's documented atomicity
/// contract). Same idiom as `append_signed_event_no_tx`.
pub fn archive_memory_no_tx(conn: &Connection, id: &str, reason: Option<&str>) -> Result<bool> {
    let now = crate::models::write_clock::WriteClock::now()?.canonical();
    let reason = reason.unwrap_or(crate::models::field_names::ARCHIVE_REASON_DEFAULT);

    (|| -> Result<bool> {
        let exists: bool = conn
            .query_row(SQL_MEMORY_EXISTS_COUNT, params![id], |r| r.get(0))
            .unwrap_or(false);
        if !exists {
            return Ok(false);
        }
        // v0.6.3.1 P2 (G5) — copy embedding + embedding_dim into the archive
        // and capture original tier + expires_at so restore_archived can
        // round-trip the row instead of resetting to long/permanent.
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
                    expires_at, ?1, ?2, metadata,
                    embedding, embedding_dim, embedding_space, tier, expires_at,
                    reflection_depth, atomised_into, atom_of, memory_kind,
                    entity_id, persona_version, citations, source_uri, source_span,
                    confidence_source, confidence_signals, confidence_decayed_at,
                    mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, authority_origin, falsifiers, review_due_at,
                    cid, cid_genesis
             FROM memories WHERE id = ?3",
            params![now, reason, id],
        )?;
        // #1771 — snapshot the row's memory_links BEFORE the cascade DELETE
        // reaps them, so restore_archived can re-insert the edge graph.
        archive_links_for_memory(conn, id)?;
        // #2503 — mirrors `delete`'s SEVER so an archived row is not still
        // referenced as a namespace standard, WITHOUT destroying the binding
        // row (and its `parent_namespace` inheritance link) of every namespace
        // that pointed at it. See `sever_namespace_standards`.
        sever_namespace_standards(conn, id)?;
        // APPEND-ONLY-SANCTIONED (#1823 G6) — capture-then-compact: append
        // ONE identity-only ARCHIVE leaf IN THIS tx BEFORE the delete (the
        // cold-storage copy already landed above). Gated → flag-OFF unchanged.
        if crate::config::append_only_enabled() {
            use rusqlite::OptionalExtension;
            if let Some((ns, ver)) = conn
                .query_row(SQL_SELECT_NS_VERSION_BY_ID, params![id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })
                .optional()?
            {
                crate::revisions::emit_revision_leaf_if_enabled(
                    conn,
                    id,
                    crate::revisions::RecordKind::Archive,
                    Some(ver),
                    &ns,
                    None,
                    &now,
                )?;
            }
        }
        let removed = conn.execute(SQL_DELETE_MEMORY_BY_ID, params![id])?;
        if removed > 0 {
            // #10830 (`S3-P1-2`) — atomic in-tx `memory.archived` audit row.
            crate::storage::coordination_audit::emit_in_tx(
                conn,
                crate::signed_events::event_types::MEMORY_ARCHIVED,
                crate::identity::sentinels::DAEMON_PRINCIPAL,
                &[id, reason],
            )?;
        }
        Ok(removed > 0)
    })()
}

/// #3012 — ARCHIVE-FIRST delete: the targeted single-row destructive verb.
///
/// Pre-#3012 the CLI `delete <id>` called [`delete`] directly, so it destroyed
/// the last copy of the memory's CURRENT text with NO recovery path, while the
/// BULK `forget` always archived and stayed restorable. That is the inverse of
/// every operator's expectation (targeted = surgical and recoverable; bulk =
/// the scary one) and it violated the documented recoverability contract for
/// the substrate's durable truth.
///
/// It was also silently WRONG in the presence of a #1725 `in_place_edit`
/// snapshot. `delete` is `DELETE FROM memories` only — it does not touch
/// `archived_memories` (no FK, no trigger) — so a hard delete LEFT the
/// pre-edit snapshot behind and `archive restore <id>` then resurrected the
/// STALE content under that id, which reads as a successful restore. Routing
/// through the archive replaces that snapshot with what was actually live at
/// delete time (`INSERT OR REPLACE`, the #1725 single-snapshot retention rule),
/// so a restore now returns the content the operator actually deleted.
///
/// This routes the delete through [`archive_memory`] (one `BEGIN IMMEDIATE`:
/// copy the row + its `memory_links` into the archive, sever namespace
/// standards, then `DELETE FROM memories`) under
/// `archive_reason = 'delete'`, so `archive list` / `archive restore` can
/// bring it back. The TRUE erasure path is still available and still exact —
/// it is now an explicit `--hard` opt-in that calls [`delete`].
///
/// The #1955 R45 record-stop fence is applied here explicitly because
/// [`archive_memory`] (an ordinary archive verb) does not carry one, and a
/// delete funnel must not lose the fence by changing which primitive it calls.
///
/// # Errors
///
/// Propagates the record-stop refusal and any rusqlite failure.
pub fn delete_archive_first(conn: &Connection, id: &str) -> Result<bool> {
    // #1955 R45 — record-stop fence for the delete funnel (twin of `delete`).
    crate::storage::record_stop::gate_storage_conn(conn)?;
    archive_memory(conn, id, Some(field_names::ARCHIVE_REASON_DELETE))
}

/// #1725 (v0.8.0) — INSERT-only archive of a STILL-LIVE row. Unlike
/// [`archive_memory_no_tx`] this does NOT delete the live row or its
/// `namespace_meta` standard: it snapshots the row's CURRENT content
/// into `archived_memories` while the row keeps living in `memories`.
/// Used by the default in-place update path
/// ([`update_with_expected_version`]) to make a content edit lossless —
/// the prior content is captured BEFORE the in-place `UPDATE` overwrites
/// it, under `archive_reason='in_place_edit'`, with the SAME memory_id
/// (no fork — distinct from the #888 supersede path).
///
/// Single-snapshot retention: `INSERT OR REPLACE` keeps the
/// MOST-RECENT pre-edit snapshot (the "immediately-prior content"). A
/// second edit replaces the first snapshot — by design (#1725 archives
/// the immediately-prior content, not a per-edit history; full lineage
/// is the #888 supersede fork). The per-id archive slot holds ONE
/// pre-image regardless of reason, so a live row's slot can collide
/// with a prior `in_place_edit` snapshot AND with a prior
/// `federation_merge` snapshot: the same-id federation merge (#1773,
/// [`overwrite_full_row_by_id`]) and the title-slot federation merge
/// (#4206, `snapshot_title_slot_preimage_if_overwritten`) write
/// `federation_merge` into the same slot, so each of these writers can
/// replace the other's record. The newest pre-image is the one kept;
/// per-reason retention is the WP-ERASURE design (#6048). Supersede
/// forks a new id + deletes the old live row, GC deletes the live row,
/// and restore removes the archive row on success. Callers MUST already hold a transaction
/// (the caller wraps archive + UPDATE in one `BEGIN IMMEDIATE` so a
/// mid-failure rolls both back, leaving the OLD content live).
///
/// # Errors
///
/// Returns an error if the INSERT-SELECT fails.
pub fn archive_memory_insert_only(conn: &Connection, id: &str, reason: &str) -> Result<()> {
    let now = crate::models::write_clock::WriteClock::now()?.canonical();
    // Mirrors the INSERT-SELECT column carry in `archive_memory_no_tx`
    // (#1025 full v0.7.0 shape: embedding + original_tier/expires_at +
    // the Form-4/5/6 provenance columns) so an in_place_edit snapshot
    // round-trips to the same shape an archive/restore would.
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
          -- v1.0.0 #2385 — the GENESIS content-id travels WITH the row (see the
          -- `archive_memory_no_tx` twin): archive→restore must not re-mint it.
          cid, cid_genesis)
         SELECT id, tier, namespace, title, content, tags, priority, confidence,
                source, access_count, created_at, updated_at, last_accessed_at,
                expires_at, ?1, ?2, metadata,
                embedding, embedding_dim, embedding_space, tier, expires_at,
                reflection_depth, atomised_into, atom_of, memory_kind,
                entity_id, persona_version, citations, source_uri, source_span,
                confidence_source, confidence_signals, confidence_decayed_at,
                mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, authority_origin, falsifiers, review_due_at,
                cid, cid_genesis
         FROM memories WHERE id = ?3",
        params![now, reason, id],
    )?;
    Ok(())
}

/// #1727 (v0.8.0) — read a column's `metadata.agent_id` from a single
/// row, returning the empty string when the row has no `agent_id` key
/// (legacy / unowned rows). `table` is a trusted internal literal
/// (`memories` | `archived_memories`), never caller input.
///
/// `sal`-gated: only the [`undo_in_place_edit`] free fn consumes it, and
/// that fn returns a `crate::store` type (the `store` module is itself
/// `#[cfg(feature = "sal")]`).
#[cfg(feature = "sal")]
fn read_owner_agent_id(conn: &Connection, table: &str, id: &str) -> Result<Option<String>> {
    use rusqlite::OptionalExtension;
    // `table` is an internal trusted literal, so the format! is not an
    // injection surface; rusqlite cannot bind an identifier.
    let sql = format!("SELECT metadata FROM {table} WHERE id = ?1");
    let meta: Option<String> = conn.query_row(&sql, params![id], |r| r.get(0)).optional()?;
    Ok(meta.map(|m| {
        serde_json::from_str::<serde_json::Value>(&m)
            .ok()
            .as_ref()
            .and_then(|v| v.get("agent_id"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string()
    }))
}

/// #1727 (v0.8.0) — the restorable fields read off an `in_place_edit`
/// archive snapshot for re-application to the live row.
#[cfg(feature = "sal")]
struct UndoSnapshot {
    title: String,
    /// Decrypted plaintext content (so the in-place update path re-seals
    /// it correctly under encryption-at-rest; verbatim when unencrypted).
    content: String,
    tier: String,
    namespace: String,
    tags: Vec<String>,
    priority: i32,
    confidence: f64,
    expires_at: Option<String>,
    metadata: serde_json::Value,
    source_uri: Option<String>,
}

/// #1727 (v0.8.0) — NON-DESTRUCTIVE undo of an in-place edit (the sqlite
/// reference implementation behind
/// [`crate::store::MemoryStoreBatchEmbed::undo_in_place_edit`]).
///
/// When a memory was edited in place, #1725 snapshotted the PRIOR row
/// into `archived_memories` under `archive_reason='in_place_edit'` with
/// the SAME id (single slot). This reads that snapshot and re-applies its
/// restorable fields to the live row through the EXISTING
/// [`update_with_expected_version`] path. There is DELIBERATELY no raw
/// `DELETE` of the live row — a delete would cascade-reap the 15
/// `ON DELETE CASCADE` children (links / observations / confidence). The
/// apply itself auto-snapshots the CURRENT content as a fresh
/// `in_place_edit`, so undo is reversible (a second call is a redo).
///
/// `caller` is the dual-ownership principal: when `Some`, BOTH the live
/// row's `metadata.agent_id` AND the snapshot's `metadata.agent_id` must
/// strict-equal it, else [`StorageError::LinkPermissionDenied`]. When
/// `None` (admin / operator bypass) the gate is skipped.
///
/// `dry_run` returns the before/after diff with `applied=false` and
/// writes NOTHING. With no `in_place_edit` snapshot the returned
/// [`crate::store::UndoOutcome`] has `applied=false` and before == after.
///
/// **No `lifecycle_state` restore.** The snapshot's `lifecycle_state` is
/// DELIBERATELY not re-applied: the [`update_with_expected_version`] path
/// does not set `lifecycle_state`, and lifecycle transitions are
/// separately governed by
/// [`crate::models::LifecycleState::can_transition_to`] (#1726) — forcing
/// one backward could violate the state machine.
///
/// # Errors
///
/// * [`StorageError::MemoryNotFound`] — no live memory matches `id`.
/// * [`StorageError::LinkPermissionDenied`] — the dual-ownership gate
///   rejected a non-bypass caller.
/// * Other rusqlite / encryption errors bubble up.
///
/// `sal`-gated: returns a `crate::store::UndoOutcome` and the `store`
/// module is itself `#[cfg(feature = "sal")]`.
#[cfg(feature = "sal")]
pub fn undo_in_place_edit(
    conn: &Connection,
    id: &str,
    caller: Option<&str>,
    dry_run: bool,
) -> Result<crate::store::UndoOutcome> {
    use rusqlite::OptionalExtension;
    // (a) Load the live row (fail-closed NotFound when absent). Decrypts
    // content via row_to_memory's #228 branch when encryption is on.
    let live = {
        let mut stmt = conn.prepare_cached(SQL_SELECT_MEMORY_ROW_BY_ID)?;
        let mut rows = stmt.query_map(params![id], row_to_memory)?;
        match rows.next() {
            Some(Ok(m)) => m,
            _ => {
                return Err(anyhow::Error::new(StorageError::MemoryNotFound {
                    id: id.to_string(),
                    role: None,
                }));
            }
        }
    };

    // (b) Read the in_place_edit snapshot for this id, if any. The
    // restorable content is decrypted the same way the live read is so
    // the re-apply hands plaintext to `update_with_expected_version`
    // (which re-seals under encryption-on).
    let snapshot: Option<UndoSnapshot> = conn
        .query_row(
            "SELECT title, content, tier, namespace, tags, priority, confidence,
                    expires_at, metadata, source_uri, encrypted_envelope
             FROM archived_memories
             WHERE id = ?1 AND archive_reason = ?2",
            params![id, field_names::ARCHIVE_REASON_IN_PLACE_EDIT],
            |r| {
                let tags_json: String = r.get(4)?;
                let metadata_json: String =
                    r.get::<_, String>(8).unwrap_or_else(|_| "{}".to_string());
                let raw_content: String = r.get(1)?;
                // #4133 — a non-BLOB envelope cell is corrupt, never "absent":
                // restoring its raw `content` would silently write the
                // placeholder back as the memory's content.
                let envelope: Option<Vec<u8>> = match read_envelope_column(r, 10)? {
                    EnvelopeColumn::Absent => None,
                    EnvelopeColumn::Blob(bytes) => Some(bytes),
                    EnvelopeColumn::Malformed(kind) => {
                        return Err(undecryptable_row_error(malformed_envelope_detail(kind)));
                    }
                };
                let content =
                    match resolve_embeddable_content(id, raw_content, envelope, &metadata_json) {
                        Some(c) => c,
                        None => {
                            return Err(rusqlite::Error::FromSqlConversionFailure(
                                1,
                                rusqlite::types::Type::Blob,
                                Box::new(std::io::Error::other(
                                    "undo: in_place_edit snapshot envelope failed to decrypt",
                                )),
                            ));
                        }
                    };
                Ok(UndoSnapshot {
                    title: r.get(0)?,
                    content,
                    tier: r.get(2)?,
                    namespace: r.get(3)?,
                    tags: serde_json::from_str(&tags_json).unwrap_or_default(),
                    priority: r.get(5)?,
                    confidence: r.get::<_, f64>(6).unwrap_or(1.0),
                    expires_at: r.get(7)?,
                    metadata: serde_json::from_str(&metadata_json)
                        .unwrap_or_else(|_| serde_json::json!({})),
                    source_uri: r.get(9)?,
                })
            },
        )
        .optional()?;

    // (c) DUAL-OWNERSHIP fail-closed: when `caller` is Some, BOTH the
    // live row's agent_id AND the snapshot's agent_id (when a snapshot
    // exists) must strict-equal `caller`. Admin/operator (caller=None)
    // bypasses. This runs BEFORE any write and BEFORE returning a diff so
    // a non-owner cannot even observe another owner's content.
    if let Some(caller) = caller {
        let live_owner = read_owner_agent_id(conn, "memories", id)?.unwrap_or_default();
        if live_owner != caller {
            return Err(anyhow::Error::new(StorageError::LinkPermissionDenied {
                reason: format!(
                    "undo_in_place_edit denied: caller {caller} is not the owner of memory {id}"
                ),
            }));
        }
        if let Some(snap) = &snapshot {
            let snap_owner = snap
                .metadata
                .get("agent_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if snap_owner != caller {
                return Err(anyhow::Error::new(StorageError::LinkPermissionDenied {
                    reason: format!(
                        "undo_in_place_edit denied: caller {caller} is not the owner of the \
                         in_place_edit snapshot for memory {id}"
                    ),
                }));
            }
        }
    }

    // (d) No snapshot → nothing to undo. before == after, applied=false.
    let Some(snap) = snapshot else {
        return Ok(crate::store::UndoOutcome {
            applied: false,
            id: id.to_string(),
            before_version: live.version,
            after_version: None,
            before_title: live.title.clone(),
            after_title: live.title.clone(),
            before_content: live.content.clone(),
            after_content: live.content,
        });
    };

    // (e) Dry-run: return the diff, write NOTHING.
    if dry_run {
        return Ok(crate::store::UndoOutcome {
            applied: false,
            id: id.to_string(),
            before_version: live.version,
            after_version: None,
            before_title: live.title,
            after_title: snap.title,
            before_content: live.content,
            after_content: snap.content,
        });
    }

    // (f) Apply: re-write the live row from the snapshot through the
    // EXISTING in-place update path (which auto-snapshots the CURRENT
    // content as a fresh in_place_edit, making undo reversible) with
    // expected_version pinned so a concurrent writer can't be clobbered.
    // DELIBERATELY does NOT pass lifecycle_state (see fn doc).
    let snap_tier = Tier::from_str(&snap.tier);
    let (found, _content_changed) = update_with_expected_version(
        conn,
        id,
        Some(snap.title.as_str()),
        Some(snap.content.as_str()),
        snap_tier.as_ref(),
        Some(snap.namespace.as_str()),
        Some(&snap.tags),
        Some(snap.priority),
        Some(snap.confidence),
        snap.expires_at.as_deref(),
        Some(&snap.metadata),
        snap.source_uri.as_deref(),
        Some(live.version),
        // v1.0.0 #1834 — undo-edit path; UndoSnapshot does not yet carry
        // valid_until (tracked with the archive-columns work), so leave the
        // live value untouched (valid_from is immutable regardless).
        None,
    )?;
    if !found {
        // Row vanished between our read and the update (or version
        // drifted, surfaced as VersionConflict above). Treat as NotFound.
        return Err(anyhow::Error::new(StorageError::MemoryNotFound {
            id: id.to_string(),
            role: None,
        }));
    }

    // Append a signed_events audit row capturing before/after id+version
    // under a destructive-update label. Mirrors the reclassify path's
    // with_daemon_signature + append idiom. `update_with_expected_version`
    // opens + commits its own tx, so we are back in autocommit here; use
    // the public `append_signed_event` which opens its own tx.
    let after_version = live.version.saturating_add(1);
    let ph = crate::signed_events::payload_hash(
        format!(
            "memory.undo_in_place_edit|{id}|{}|{after_version}",
            live.version
        )
        .as_bytes(),
    );
    let event = crate::signed_events::with_daemon_signature(
        ph,
        caller
            .unwrap_or(crate::identity::sentinels::AI_OPERATOR)
            .to_string(),
        crate::signed_events::event_types::MEMORY_UNDO_IN_PLACE_EDIT.to_string(),
        crate::models::write_clock::WriteClock::now()?.canonical(),
        // v73 (#1822, G5a): no triggering cause bound on this path yet.
        None,
    );
    crate::signed_events::append_signed_event(conn, &event)?;

    Ok(crate::store::UndoOutcome {
        applied: true,
        id: id.to_string(),
        before_version: live.version,
        after_version: Some(after_version),
        before_title: live.title,
        after_title: snap.title,
        before_content: live.content,
        after_content: snap.content,
    })
}

/// v1.0.0 #3124 — the by-id caller-scoped mutation admission for the sqlite
/// ARCHIVE funnels ([`archive_memory_for_caller`] and the SAL
/// `archive_by_ids`). Reads the live row's `metadata` and applies the ONE
/// predicate ([`crate::identity::owner_stamp::metadata_admits_mutation`],
/// inbox carve-out enabled — the recipient may archive a message addressed to
/// it), replacing the pre-#3124 four-way SQL arm whose unstamped disjunct
/// ignored the posture knob. `Ok(false)` for a missing id or unparseable
/// metadata (never admitted — a row whose owner cannot be read is not
/// provably the caller's). A read fault propagates (ERRORS-19, #3296).
///
/// # Errors
///
/// Propagates the owner-probe query failure.
pub fn caller_may_mutate_live_row(
    conn: &Connection,
    id: &str,
    caller: &str,
    funnel: &'static str,
) -> Result<bool> {
    use rusqlite::OptionalExtension;
    let metadata: Option<String> = conn
        .query_row(MEMORY_METADATA_BY_ID_SQL, params![id], |r| r.get(0))
        .optional()?;
    let Some(metadata) = metadata else {
        return Ok(false);
    };
    let Ok(metadata) = serde_json::from_str::<serde_json::Value>(&metadata) else {
        return Ok(false);
    };
    Ok(crate::identity::owner_stamp::metadata_admits_mutation(
        &metadata,
        id,
        caller,
        true,
        crate::identity::owner_stamp::MutationSite::sqlite(funnel),
    ))
}

/// #940 (security-high, 2026-05-20) — caller-scoped archive variant.
/// Mirrors [`archive_memory`] but constrains the soft-move to rows
/// in the live `memories` table whose `metadata->'agent_id'` JSON
/// field matches `caller` (with the inbox-target carve-out:
/// `metadata->'target_agent_id' == caller` is also archivable by
/// the inbox owner, matching the owner/inbox arm of
/// [`crate::visibility::is_visible_by_fields`]).
///
/// Pre-#940 the HTTP handler at
/// `src/handlers/archive.rs::archive_by_ids` (sqlite branch) called
/// the owner-blind [`archive_memory`] directly; any authenticated
/// HTTP caller could bulk-archive any other owner's live rows
/// (cross-tenant denial-of-service primitive). The postgres SAL
/// branch was already QC-P1-fixed (2026-05-20) to pass
/// `CallerContext::for_agent(caller)`; the sqlite branch is closed
/// by this helper. Returns `Ok(false)` on a non-owner attempt so
/// the surface cannot be used to probe other owners' live ids.
///
/// # Errors
///
/// Returns an error if the INSERT-SELECT or DELETE fails.
pub fn archive_memory_for_caller(
    conn: &Connection,
    id: &str,
    reason: Option<&str>,
    caller: &str,
) -> Result<bool> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let now = crate::models::write_clock::WriteClock::now()?.canonical();
    let reason = reason.unwrap_or(crate::models::field_names::ARCHIVE_REASON_DEFAULT);
    let write_txn = connection::WriteTxn::begin(conn)?;
    let result = (|| -> Result<bool> {
        // Owner gate: row must exist AND be mutable by the caller under the
        // ONE #3124 predicate (owner, or inbox recipient of a stamped row, or
        // an unstamped row admitted by `AI_MEMORY_UNSTAMPED_MUTATION`).
        let owned = caller_may_mutate_live_row(
            conn,
            id,
            caller,
            crate::identity::owner_stamp::funnel::ARCHIVE,
        )?;
        if !owned {
            return Ok(false);
        }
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
                    expires_at, ?1, ?2, metadata,
                    embedding, embedding_dim, embedding_space, tier, expires_at,
                    reflection_depth, atomised_into, atom_of, memory_kind,
                    entity_id, persona_version, citations, source_uri, source_span,
                    confidence_source, confidence_signals, confidence_decayed_at,
                    mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, authority_origin, falsifiers, review_due_at,
                    cid, cid_genesis
             FROM memories WHERE id = ?3",
            params![now, reason, id],
        )?;
        // #3161 (v1.0.0) — DATA-LOSS CLOSE, fourth funnel. This
        // OWNERSHIP-SCOPED archive path (the non-admin caller's
        // `memory_archive`) open-codes the archive copy instead of routing
        // through `archive_memory_no_tx`, and never snapshotted the row's
        // edges — so the `ON DELETE CASCADE` at the bottom of this same tx
        // reaped them and `restore_archived_for_caller` brought the memory
        // back with an EMPTY edge graph, while the ADMIN funnel next door
        // preserved it. Whether a memory keeps its links must not depend on
        // which principal archived it. Snapshot BEFORE the delete, exactly
        // as `archive_memory_no_tx` does.
        archive_links_for_memory(conn, id)?;
        // #2503 — mirrors `delete`'s SEVER so an archived row is not still
        // referenced as a namespace standard, WITHOUT destroying the binding
        // row (and its `parent_namespace` inheritance link) of every namespace
        // that pointed at it. See `sever_namespace_standards`.
        sever_namespace_standards(conn, id)?;
        // APPEND-ONLY-SANCTIONED (#1823 G6) — capture-then-compact: append
        // ONE identity-only ARCHIVE leaf IN THIS tx BEFORE the delete (the
        // cold-storage copy already landed above). Gated → flag-OFF unchanged.
        if crate::config::append_only_enabled() {
            use rusqlite::OptionalExtension;
            if let Some((ns, ver)) = conn
                .query_row(SQL_SELECT_NS_VERSION_BY_ID, params![id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })
                .optional()?
            {
                crate::revisions::emit_revision_leaf_if_enabled(
                    conn,
                    id,
                    crate::revisions::RecordKind::Archive,
                    Some(ver),
                    &ns,
                    None,
                    &now,
                )?;
            }
        }
        let removed = conn.execute(SQL_DELETE_MEMORY_BY_ID, params![id])?;
        if removed > 0 {
            // #10830 (`S3-P1-2`) — atomic in-tx `memory.archived` audit row.
            crate::storage::coordination_audit::emit_in_tx(
                conn,
                crate::signed_events::event_types::MEMORY_ARCHIVED,
                crate::identity::sentinels::DAEMON_PRINCIPAL,
                &[id, reason],
            )?;
        }
        Ok(removed > 0)
    })();
    match result {
        Ok(moved) => {
            write_txn.commit()?;
            Ok(moved)
        }
        Err(e) => {
            write_txn.rollback();
            Err(e)
        }
    }
}
