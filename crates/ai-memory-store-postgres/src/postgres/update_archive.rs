// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// #1725 / #3961 — snapshot a STILL-LIVE row's full column set into
/// `archived_memories` under a caller-bound `archive_reason` ($2), keeping the
/// live row. Paired with [`SQL_DELETE_ARCHIVED_MEMORY_BY_ID`] on the same tx
/// (DELETE + INSERT = sqlite's `INSERT OR REPLACE`, the most-recent snapshot
/// wins). One definition for the in-place-edit snapshots and the federation
/// merge snapshot, so the archive-parity column set (v49 / #1025) cannot drift
/// between them.
pub(super) const SQL_ARCHIVE_SNAPSHOT_LIVE_ROW: &str = "INSERT INTO archived_memories
                    (id, tier, namespace, title, content, tags, priority, confidence,
                     source, access_count, created_at, updated_at, last_accessed_at,
                     expires_at, archived_at, archive_reason, metadata,
                     embedding, embedding_dim, embedding_space, original_tier, original_expires_at,
                     reflection_depth, atomised_into, atom_of, memory_kind,
                     entity_id, persona_version, citations, source_uri, source_span,
                     confidence_source, confidence_signals, confidence_decayed_at,
                     mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, cid, cid_genesis, authority_origin, falsifiers, review_due_at)
                 SELECT id, tier, namespace, title, content, tags, priority, confidence,
                        source, access_count, created_at, updated_at, last_accessed_at,
                        expires_at, NOW(), $2, metadata,
                        embedding, embedding_dim, embedding_space, tier, expires_at,
                        reflection_depth, atomised_into, atom_of, memory_kind,
                        entity_id, persona_version, citations, source_uri, source_span,
                        confidence_source, confidence_signals, confidence_decayed_at,
                        mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, cid, cid_genesis, authority_origin, falsifiers, review_due_at
                 FROM memories WHERE id = $1";

/// #9178 D (#8169, #9218) — the ONE shared last-wins snapshot of a still-live
/// row into `archived_memories` under `reason`, inside `tx`:
/// [`SQL_DELETE_ARCHIVED_MEMORY_BY_ID`] then [`SQL_ARCHIVE_SNAPSHOT_LIVE_ROW`]
/// (sqlite's `INSERT OR REPLACE`). New sites call this; the inline pairs left
/// are pinned by `tests/pg_archive_snapshot_ssot_9178.rs` and may only fall.
///
/// # Errors
///
/// Any SQL failure, labelled `<what> clear prior archive record` or
/// `<what> archive snapshot`; the caller's transaction then rolls back.
pub(super) async fn pg_replace_archive_snapshot_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: &str,
    reason: &str,
    what: &str,
) -> StoreResult<()> {
    sqlx::query(SQL_DELETE_ARCHIVED_MEMORY_BY_ID)
        .bind(id)
        .execute(&mut **tx)
        .await
        .map_err(|e| to_store_err(&format!("{what} clear prior archive record"), e))?;
    sqlx::query(SQL_ARCHIVE_SNAPSHOT_LIVE_ROW)
        .bind(id)
        .bind(reason)
        .execute(&mut **tx)
        .await
        .map_err(|e| to_store_err(&format!("{what} archive snapshot"), e))?;
    Ok(())
}

impl PostgresStore {
    /// v0.7.0 Provenance Gap 5 (issue #888) — append-and-archive write
    /// path. Postgres twin of
    /// [`crate::storage::update_with_archive_on_supersede`].
    ///
    /// Used by the MCP `memory_update` tool when the caller passes
    /// `edit_source` of `llm` or `hook`. Atomic: every step runs
    /// inside a single `sqlx::Transaction` so a failure mid-way
    /// rolls every step back.
    ///
    /// Sequence (mirrors mem9's split-write-path pattern):
    /// 1. Honor the optimistic-concurrency gate (`expected_version`).
    ///    Conflict surfaces as `IntegrityFailed` carrying the
    ///    typed `VersionConflict` message before any mutation lands.
    /// 2. Archive the OLD row with `archive_reason='superseded'`.
    /// 3. Insert a NEW memory row carrying the patched fields plus
    ///    `metadata.superseded_id` forward pointer and the
    ///    `edit_source` provenance tag.
    /// 4. The supersede lineage is encoded via 2 mechanisms (not 3):
    ///    `archived_memories.archive_reason='superseded'` on OLD +
    ///    `new_memory.metadata.superseded_id` forward pointer on NEW.
    ///    No `memory_links` `supersedes` edge is written — the FK
    ///    target would point at a row that has left the live
    ///    `memories` table. See #895 for the archive-cross-ref
    ///    follow-on.
    ///
    /// Returns `(archived_id, new_id)` so callers (HTTP / MCP
    /// surfaces) can surface both in the wire response without a
    /// second SELECT.
    ///
    /// # Errors
    ///
    /// * `IntegrityFailed` carrying a `VersionConflict` message — when
    ///   `expected_version` is `Some` and the stored version drifted.
    /// * `NotFound` — when no live memory matches `id`.
    /// * `BackendUnavailable` — on SQL failure.
    ///
    /// ## Append-only spine (#1823 G6) — DEFERRED, not reachable
    ///
    /// This `mint-new-id` + `DELETE`-old supersede is a parity-API
    /// surface with NO production caller — `grep '.update_with_archive_on_supersede'`
    /// over `src/` is empty; only `tests/` exercise it. The reachable
    /// production postgres supersede is [`MemoryStoreCore::update`] →
    /// `update_with_expected_version_once`, the convergence-proven path-a
    /// SAME-id in-place `UPDATE` that already appends a sanctioned
    /// `SUPERSEDE` leaf. The MCP append-and-archive branch
    /// (`mcp::tools::update`) routes through the SQLite twin
    /// ([`crate::storage::update_with_archive_on_supersede`]), never this
    /// adapter method. This legacy body is therefore retained
    /// byte-identical under BOTH `append_only` flag states; were it ever
    /// wired into a production supersede it MUST first be converted to
    /// path-a per the locked G6 design so the federation tiebreak
    /// (`EXCLUDED.id > memories.id`) stays unperturbed.
    pub async fn update_with_archive_on_supersede(
        &self,
        id: &str,
        patch: UpdatePatch,
        expected_version: Option<i64>,
        edit_source: ai_memory_core::models::EditSource,
    ) -> StoreResult<(String, String)> {
        self.gate_record_stop().await?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin supersede tx", e))?;

        // Pre-read the existing row so we can compose the NEW row from
        // the OLD values. SELECT FOR UPDATE pins the row across the
        // archive + insert so a concurrent writer can't race past.
        let existing_row = sqlx::query("SELECT * FROM memories WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| to_store_err("select existing for supersede", e))?;
        let Some(existing_pg) = existing_row else {
            return Err(StoreError::NotFound { id: id.to_string() });
        };

        let existing = Self::row_to_memory(&existing_pg)?;

        // #2060/#2103 — TRACT covenant clause 2: authorship-immutability gate
        // on the postgres append-and-archive supersede twin (the sqlite
        // `update_with_archive_on_supersede` was gated in the #2101 diff; this
        // postgres twin was the un-wired backend-asymmetry). Sees the OLD row's
        // authorship + the caller's raw patch metadata; runs before any
        // mutation so a refused rewrite leaves the OLD row live.
        consult_authorship_immutable_gate_pg(
            existing.metadata.get("agent_id").and_then(|v| v.as_str()),
            patch.metadata.as_ref(),
            &existing.namespace,
        )?;

        // Optimistic-concurrency gate against the OLD row.
        if let Some(expected) = expected_version
            && expected != existing.version
        {
            return Err(StoreError::IntegrityFailed {
                detail: format!(
                    "VersionConflict: memory {id} expected_version={expected} but stored version={}",
                    existing.version
                ),
            });
        }

        // Compose the NEW row by overlaying the patch on the OLD row.
        let new_id = uuid::Uuid::new_v4().to_string();

        // Tier monotonicity preserved (long ≥ mid ≥ short).
        let new_tier = match (patch.tier.as_ref(), &existing.tier) {
            (Some(requested), existing_tier) => match (existing_tier, requested) {
                (Tier::Long, _) => Tier::Long,
                (Tier::Mid, Tier::Short) => Tier::Mid,
                (_, r) => r.clone(),
            },
            (None, existing_tier) => existing_tier.clone(),
        };

        let new_title = patch
            .title
            .as_deref()
            .unwrap_or(existing.title.as_str())
            .to_string();
        let new_content = patch
            .content
            .as_deref()
            .unwrap_or(existing.content.as_str())
            .to_string();
        let new_namespace = patch
            .namespace
            .as_deref()
            .unwrap_or(existing.namespace.as_str())
            .to_string();
        let new_tags = patch.tags.clone().unwrap_or_else(|| existing.tags.clone());
        let new_priority = patch.priority.unwrap_or(existing.priority);
        let new_confidence = patch.confidence.unwrap_or(existing.confidence);
        // v0.7.0 Provenance Gap 2 (#906) — caller-supplied source_uri
        // wins; otherwise inherit from the OLD row.
        let new_source_uri = patch
            .source_uri
            .clone()
            .or_else(|| existing.source_uri.clone());
        // #1627 — expires_at carry, mirroring the sqlite twin's
        // `new_expires` composition (src/storage/mod.rs:1656-1659): an
        // explicit empty/"null" patch clears it, an explicit value
        // rewrites it, and an absent patch inherits the OLD row's
        // expiry instead of silently dropping it.
        let new_expires = match patch.expires_at.as_deref() {
            Some("" | "null") => None,
            Some(v) => Some(v.to_string()),
            None => existing.expires_at.clone(),
        };
        // #10838 / #10835 — preserve sticky `authority_origin` taint and
        // `falsifiers` across supersede (applying fail-closed privilege checks
        // when the patch supplies an explicit `authority_origin`).
        let is_operator = patch.authority_origin_operator_verified.unwrap_or(false);
        let new_authority_origin = if let Some(req_origin) = patch.authority_origin {
            ai_memory_core::models::validate_authority_origin_update(
                existing.authority_origin,
                req_origin,
                is_operator,
            )
            .map_err(|reason| StoreError::PermissionDenied {
                action: ai_memory_core::models::ACTION_UPDATE_AUTHORITY_ORIGIN.to_string(),
                target: id.to_string(),
                reason,
            })?
        } else {
            existing.authority_origin
        };
        let new_falsifiers = patch
            .falsifiers
            .clone()
            .unwrap_or_else(|| existing.falsifiers.clone());
        // Stamp edit_source + superseded_id into the new row's metadata.
        // #2106 review item 2 — preserve the OLD row's immutable provenance
        // keys (agent_id + derived_from / consolidated_from_agents) onto the
        // superseding row so a full-object patch that OMITS agent_id does not
        // silently ERASE authorship (the fresh id means the insert-time ON
        // CONFLICT preservation never fires; postgres twin of the sqlite
        // supersede guard).
        let patched_metadata = patch
            .metadata
            .clone()
            .unwrap_or_else(|| existing.metadata.clone());
        let mut new_metadata = ai_memory_security::identity::preserve_update_provenance_keys(
            &existing.metadata,
            &patched_metadata,
        );
        if let serde_json::Value::Object(ref mut m) = new_metadata {
            m.insert(
                "edit_source".to_string(),
                serde_json::Value::String(edit_source.as_str().to_string()),
            );
            m.insert(
                field_names::SUPERSEDED_ID.to_string(),
                serde_json::Value::String(existing.id.clone()),
            );
        }
        // #10830 (`STD2-NHI-P0-1`) — parity with SQLite
        // `update_with_archive_on_supersede`: reset corroboration on any
        // substantive `(title, content, valid_from, valid_until)` change under
        // `FOR UPDATE`, preserve locked corroboration otherwise, and never
        // adopt caller-forged `model_family_attest`.
        let cur_vu_canon =
            ai_memory_core::validate::canonical_valid_time_opt(existing.valid_until.as_deref());
        let substantive_change = new_title != existing.title
            || new_content != existing.content
            || existing.valid_from.is_some()
            || cur_vu_canon.is_some();
        if substantive_change {
            let new_sha = ai_memory_sal::sal_signals::corroboration_content_sha256(
                &new_title,
                &new_content,
                None,
                None,
            );
            ai_memory_sal::sal_signals::reset_corroboration_metadata_for_mutation(
                &existing.metadata,
                &mut new_metadata,
                ai_memory_sal::sal_signals::active_corroboration_config(),
                new_sha,
                Some(ai_memory_core::models::default_memory_version()),
            );
        } else {
            ai_memory_sal::sal_signals::preserve_corroboration_metadata(
                &existing.metadata,
                &mut new_metadata,
            );
        }
        ai_memory_security::identity::downgrade_loader_attest_on_caller_mutation(&mut new_metadata);
        ai_memory_core::models::crdt_merge::strip_caller_local_restored_at(&mut new_metadata);

        // FX-C5 — substrate governance pre-write hook parity. The
        // supersede path mints a NEW live row via a raw INSERT inside
        // this transaction that bypasses `PostgresStore::store(..)`
        // (which is where ARCH-1 wired in the
        // `consult_governance_pre_write_pg` adapter at line 7001).
        // Without this call the substrate hook is unaware that a
        // supersede was about to land — multi-tenant + supersession
        // workflow could bypass operator-signed governance. Compose
        // the candidate memory the way the INSERT below will persist
        // it and fire the hook BEFORE the archive step destroys the
        // OLD live row. A refusal returns `PermissionDenied` and the
        // tx ROLLBACK in the caller leaves the substrate clean.
        // #9949 — ONE clock read for the new row: normalised by
        // `PgWriteClock` (the rule every caller clock takes) and bound for
        // `created_at` / `updated_at`
        // below, so the stored row, `candidate` and the version-vector stamp
        // all name the same instant (the sqlite twin stores the string it
        // stamps).
        let now_clock = PgWriteClock::now()?;
        let now_dt = now_clock.instant();
        let now_rfc = now_dt.to_rfc3339();
        // #3420 — the SUPERSEDING row is a FRESH row with a FRESH `created_at`,
        // which is inside the signed `SignableWrite` envelope, so a carried
        // `write_signature` can never re-derive from it. Run the SAME shared
        // entitlement decision the sqlite twin runs (and the same one the
        // in-place funnels use) so the two backends cannot drift: the stored
        // attestation drops to `claimed` with the signature removed, and a
        // caller-supplied one in `patch.metadata` can never be minted into the
        // new row. Applied BEFORE `candidate` is composed so the governance /
        // why_trace hooks and the INSERT all see the reconciled blob.
        {
            let existing_agent_id = metadata_agent_id_slot(&existing.metadata).unwrap_or("");
            let entitled = ai_memory_security::identity::attest::entitled_update_attestation(
                &existing.metadata,
                ai_memory_security::identity::attest::SignedEnvelopeFields::from_memory(
                    &existing,
                    existing_agent_id,
                ),
                ai_memory_security::identity::attest::SignedEnvelopeFields {
                    agent_id: existing_agent_id,
                    namespace: &new_namespace,
                    title: &new_title,
                    kind: existing.memory_kind.as_str(),
                    created_at: &now_rfc,
                    content: &new_content,
                    scope: new_metadata
                        .get("scope")
                        .and_then(serde_json::Value::as_str),
                    tier: new_tier.as_str(),
                    priority: new_priority,
                    confidence_bits: ai_memory_security::identity::sign::canonical_confidence_bits(
                        new_confidence,
                    ),
                    tags: &new_tags,
                    user_metadata_sha256:
                        ai_memory_security::identity::sign::canonical_user_metadata_sha256(
                            &new_metadata,
                        ),
                    expires_at: new_expires.as_deref().map(std::borrow::Cow::Borrowed),
                    source_uri: new_source_uri.as_deref(),
                    valid_from: existing
                        .valid_from
                        .as_deref()
                        .map(std::borrow::Cow::Borrowed),
                    valid_until: existing
                        .valid_until
                        .as_deref()
                        .map(std::borrow::Cow::Borrowed),
                    lifecycle_state: existing.lifecycle_state.as_str(),
                    authority_origin: new_authority_origin.as_str(),
                    falsifiers_sha256:
                        ai_memory_security::identity::attest::SignedEnvelopeFields::falsifiers_sha256_for(
                            &new_falsifiers,
                        ),
                },
            );
            if let Some(reconciled) =
                ai_memory_security::identity::attest::apply_entitled_attestation(
                    &new_metadata,
                    &entitled,
                )
            {
                tracing::warn!(
                    memory_id = %existing.id,
                    superseding_id = %new_id,
                    downgrade = entitled.is_downgrade_from(&existing.metadata),
                    "supersede reconciled the new row's attestation: a fresh created_at puts \
                     it outside every signature the OLD row carried (#3420)"
                );
                new_metadata = reconciled;
            }
        }
        // #9949 / #10397 — the superseding row is a LOCAL write: drop any
        // caller-supplied `version_vector` from the patch, preserve the
        // archived prior row's stored `version_vector`, and stamp this node's
        // component at `now_clock`.
        let new_metadata = local_derived_stamped_metadata(
            &new_metadata,
            Some(&existing.metadata),
            now_clock,
            now_clock,
        );
        let candidate = Memory {
            id: new_id.clone(),
            tier: new_tier.clone(),
            namespace: new_namespace.clone(),
            title: new_title.clone(),
            content: new_content.clone(),
            tags: new_tags.clone(),
            priority: new_priority,
            confidence: new_confidence,
            source: existing.source.clone(),
            access_count: 0,
            created_at: now_rfc.clone(),
            updated_at: now_rfc,
            last_accessed_at: None,
            // #1627 — patch-or-inherit expiry (sqlite twin parity).
            expires_at: new_expires.clone(),
            metadata: new_metadata.clone(),
            reflection_depth: existing.reflection_depth,
            memory_kind: existing.memory_kind,
            entity_id: existing.entity_id.clone(),
            persona_version: existing.persona_version,
            citations: existing.citations.clone(),
            source_uri: new_source_uri.clone(),
            source_span: existing.source_span,
            confidence_source: existing.confidence_source,
            confidence_signals: existing.confidence_signals.clone(),
            confidence_decayed_at: existing.confidence_decayed_at.clone(),
            version: ai_memory_core::models::default_memory_version(),
            lifecycle_state: ai_memory_core::models::LifecycleState::Open,
            cid: None,
            valid_from: None,
            valid_until: None,
            authority_origin: new_authority_origin,
            falsifiers: new_falsifiers,
        };
        // STD2-P1-6 (#10830) — run origin-blind storage redaction on the
        // superseding candidate row (refusing residual hits) before archiving
        // or inserting.
        let candidate = screen_storage_memory(&candidate)?.unwrap_or(candidate);
        let new_title = candidate.title.clone();
        let new_tags = candidate.tags.clone();
        let new_metadata = candidate.metadata.clone();
        let new_source_uri = candidate.source_uri.clone();
        consult_governance_pre_write_pg(&candidate)?;
        // #2110/#2113 audit — TRACT covenant clause 1 on the pg append-and-
        // archive supersede funnel. The superseding row is minted via this
        // method's own inline `INSERT INTO memories` (below), which bypasses
        // the `PostgresStore::store` why_trace gate — the last un-gated
        // postgres create funnel. Mirrors the sqlite twin, whose superseding
        // row funnels through `insert()` and is therefore why_trace-gated
        // transitively (ctx-blind refuse-mode, no bypass exemption): a
        // supersede whose composed metadata carries no `why_trace` is REFUSED
        // under enforce.
        //
        // #2123 — why_trace inheritance across a supersede is WHOLE-OBJECT
        // ONLY: when the patch OMITS `metadata` entirely, `patched_metadata`
        // clones `existing.metadata` and the old row's why_trace rides along.
        // A patch that SUPPLIES a metadata object must re-supply why_trace
        // itself — `preserve_update_provenance_keys` overlays ONLY the
        // immutable provenance (`agent_id` / `derived_from` /
        // `consolidated_from_agents`) + substrate-stamped attestation keys
        // (#3015), and why_trace is deliberately NOT in either set (it is a
        // PER-WRITE rationale, not immutable provenance:
        // silently inheriting the old rationale onto a rewritten row would
        // launder the new write past the gate).
        consult_why_trace_gate_pg(&candidate)?;

        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_ids = [id.to_string()];
        let ra_snap = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            Some(row_attest_pg_helpers::PgMemoryReapSnapshot::capture(&mut tx, &ra_old_ids).await?)
        } else {
            None
        };

        // Step 1: archive the OLD row with archive_reason='superseded'.
        // #1025 (CRITICAL, 2026-05-21) — full v0.7.0 column carry.
        // #2221 — LAST-WINS re-archive parity with the sqlite supersede
        // funnel (`storage::archive_memory_no_tx`'s `INSERT OR REPLACE`).
        // Pre-#2221 this site used `ON CONFLICT (id) DO NOTHING` + a
        // 0-rows-affected `NotFound`: when an `archived_memories` row for
        // the OLD id already existed (e.g. an `in_place_edit` snapshot on
        // the same id), the conflict took `DO NOTHING`, `rows_affected`
        // was 0, and this funnel rolled back with a MISTYPED `NotFound`
        // for a memory that EXISTS — while sqlite's `INSERT OR REPLACE`
        // succeeded (overwrote the snapshot last-wins). The shared
        // `SQL_ARCHIVE_ON_CONFLICT_LAST_WINS` clause overwrites every
        // payload column from `EXCLUDED`, so postgres now matches sqlite
        // byte-for-byte on both the success case and the archived payload.
        let archive_rows = sqlx::query(&format!(
            "INSERT INTO archived_memories
                (id, tier, namespace, title, content, tags, priority, confidence,
                 source, access_count, created_at, updated_at, last_accessed_at,
                 expires_at, archived_at, archive_reason, metadata,
                 embedding, embedding_dim, embedding_space, original_tier, original_expires_at,
                 reflection_depth, atomised_into, atom_of, memory_kind,
                 entity_id, persona_version, citations, source_uri, source_span,
                 confidence_source, confidence_signals, confidence_decayed_at,
                 mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, cid, cid_genesis, authority_origin, falsifiers, review_due_at)
             SELECT id, tier, namespace, title, content, tags, priority, confidence,
                    source, access_count, created_at, updated_at, last_accessed_at,
                    expires_at, NOW(), 'superseded', metadata,
                    embedding, embedding_dim, embedding_space, tier, expires_at,
                    reflection_depth, atomised_into, atom_of, memory_kind,
                    entity_id, persona_version, citations, source_uri, source_span,
                    confidence_source, confidence_signals, confidence_decayed_at,
                    mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, cid, cid_genesis, authority_origin, falsifiers, review_due_at
             FROM memories WHERE id = $1
             {SQL_ARCHIVE_ON_CONFLICT_LAST_WINS}"
        ))
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("archive on supersede", e))?
        .rows_affected();
        if archive_rows == 0 {
            // Defensive guard (now unreachable in practice): with the
            // last-wins `DO UPDATE`, `rows_affected` is 1 whenever the
            // source SELECT matches — and the OLD row is pinned by the
            // `SELECT ... FOR UPDATE` above, so it cannot vanish inside
            // this tx. A 0 here would mean the source row genuinely
            // disappeared under the held lock; surface a typed not-found
            // rather than silently dropping the supersede. (Pre-#2221 this
            // branch ALSO fired on a pre-existing archive row under
            // `DO NOTHING` — the mistyped-NotFound bug this commit closes.)
            tx.rollback()
                .await
                .map_err(|e| to_store_err("rollback supersede", e))?;
            return Err(StoreError::NotFound { id: id.to_string() });
        }

        // #3161 (v1.0.0) — DATA-LOSS CLOSE, cross-backend DIVERGENCE. The
        // SQLite twin of this funnel routes through `archive_memory_no_tx`,
        // which has snapshotted the archived row's `memory_links` into
        // `archived_memory_links` since #1771; this postgres path open-codes
        // the archive copy and never did, so the Step-2 delete below cascaded
        // the OLD row's entire edge graph away and restoring the superseded
        // snapshot on postgres returned it EMPTY — a silent backend-dependent
        // difference in what an operator gets back. Snapshot BEFORE the
        // delete; idempotent via the PK `ON CONFLICT DO NOTHING`.
        sqlx::query(
            "INSERT INTO archived_memory_links (
                 source_id, target_id, relation, created_at, valid_from,
                 valid_until, observed_by, signature, attest_level, archived_at,
                 source_cid, target_cid
             )
             SELECT ml.source_id, ml.target_id, ml.relation, ml.created_at,
                    ml.valid_from, ml.valid_until, ml.observed_by,
                    ml.signature, ml.attest_level, now(),
                    ml.source_cid, ml.target_cid
             FROM memory_links ml
             WHERE ml.source_id = $1 OR ml.target_id = $1
             ON CONFLICT (source_id, target_id, relation) DO NOTHING",
        )
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("supersede snapshot links", e))?;

        // Step 2: DELETE the OLD row from the live `memories` table so
        // the (title, namespace) UNIQUE index doesn't collide with the
        // new INSERT.
        sqlx::query(SQL_DELETE_MEMORY_BY_ID)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("delete old on supersede", e))?;
        // Step 3: insert the NEW row carrying the patched content.
        // version starts at 1 (fresh row, not a continuation).
        // v0.7.0 Provenance Gap 2 (#906) — source_uri is carried
        // onto the new row via patch-or-inherit composition above.
        // #1627 — persist the FULL candidate shape (the sqlite twin
        // routes through `storage::insert`, which writes every
        // Memory-struct column). Pre-#1627 this INSERT listed only 15
        // columns, so memory_kind / reflection_depth / citations /
        // confidence provenance / entity_id / persona_version /
        // expires_at / mentioned_entity_id were silently reset to
        // their SQL DEFAULTs on every supersede.
        let citations_json = serde_json::to_string(&candidate.citations).map_err(|e| {
            StoreError::IntegrityFailed {
                detail: serialize_err("citations", e),
            }
        })?;
        let source_span_json = match candidate.source_span {
            Some(span) => {
                Some(
                    serde_json::to_string(&span).map_err(|e| StoreError::IntegrityFailed {
                        detail: serialize_err(COL_SOURCE_SPAN, e),
                    })?,
                )
            }
            None => None,
        };
        let confidence_signals_json = match &candidate.confidence_signals {
            Some(s) => Some(
                serde_json::to_string(s).map_err(|e| StoreError::IntegrityFailed {
                    detail: serialize_err(COL_CONFIDENCE_SIGNALS, e),
                })?,
            ),
            None => None,
        };
        let mentioned_entity_id =
            ai_memory_core::models::sal_pure::extract_mentioned_entity_id(&candidate);
        // Tier-default expiry backfill (#1466 parity with the sqlite
        // `storage::insert` chokepoint; `#10830 DATA-P2-14` routes through
        // `pg_expires_at` so invalid/out-of-range expiry fails closed instead
        // of silently degrading to NULL).
        let new_expires_dt = pg_expires_at(&candidate)?;
        // v0.9.0 G8 (#1825) — the supersede mints a NEW genesis row, so it
        // stamps its own content-id from the (plaintext) candidate identity.
        let supersede_cid = ai_memory_security::identity::cid::stamp_memory_cid(&candidate);
        // #2292 — at-rest content-seal on the supersede twin (the plain
        // in-place `update()` at ~4947 already seals; this append-and-archive
        // twin minted the NEW version's `content` PLAINTEXT + omitted
        // `encrypted_envelope`). Seal via `candidate` (its `content ==
        // new_content`, its metadata preserves the row's `agent_id`). This is
        // a fresh-id INSERT with NO ON CONFLICT arm, so only the column + bind
        // are needed.
        let (supersede_content, supersede_envelope) =
            seal_content_for_insert(&mut tx, &candidate).await?;
        let falsifiers_json = serde_json::to_string(&candidate.falsifiers).map_err(|e| {
            StoreError::IntegrityFailed {
                detail: serialize_err(field_names::FALSIFIERS, e),
            }
        })?;
        sqlx::query(
            "INSERT INTO memories
                (id, tier, namespace, title, content, tags, priority, confidence,
                 source, access_count, created_at, updated_at, last_accessed_at,
                 expires_at, metadata, reflection_depth, memory_kind,
                 entity_id, persona_version, citations, source_uri, source_span,
                 confidence_source, confidence_signals, confidence_decayed_at,
                 mentioned_entity_id, version, cid, cid_genesis, encrypted_envelope,
                 kind_provenance, authority_origin, falsifiers)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 0, $27, $27, NULL,
                     $10, $11, $12, $13,
                     $14, $15, $16, $17, $18,
                     $19, $20, $21,
                     $22, 1, $23, $24, $25,
                     $26, $28, $29)",
        )
        .bind(&new_id)
        .bind(new_tier.as_str())
        .bind(&new_namespace)
        .bind(&new_title)
        // #2292 — sealed placeholder ("" under an enabled gate, else content).
        .bind(&supersede_content)
        .bind(
            serde_json::to_value(&new_tags).map_err(|e| StoreError::IntegrityFailed {
                detail: serialize_err("tags", e),
            })?,
        )
        .bind(new_priority)
        .bind(new_confidence)
        .bind(&existing.source)
        .bind(new_expires_dt)
        .bind(&new_metadata)
        .bind(candidate.reflection_depth)
        .bind(candidate.memory_kind.as_str())
        .bind(candidate.entity_id.as_deref())
        .bind(candidate.persona_version)
        .bind(&citations_json)
        .bind(&new_source_uri)
        .bind(source_span_json.as_deref())
        .bind(candidate.confidence_source.as_str())
        .bind(confidence_signals_json.as_deref())
        .bind(candidate.confidence_decayed_at.as_deref())
        .bind(mentioned_entity_id.as_deref())
        .bind(&supersede_cid.cid)
        .bind(&supersede_cid.genesis)
        // #2292 — sealed ciphertext envelope ($25); NULL when encryption off.
        .bind(supersede_envelope)
        // v1.0.0 #2393 (N12) — the v79/#1945 epistemic-typing provenance ($26),
        // denormalised from the `metadata.kind_provenance` carrier. The sqlite
        // supersede twin funnels through `storage::insert`, which binds this
        // column, so omitting it here landed NULL on postgres for every
        // superseded rewrite — the same cross-backend divergence class #2289
        // closed for `store_batch`. `candidate.metadata` inherits the old row's
        // metadata (or the patch's), so the carrier survives the supersede.
        .bind(ai_memory_core::models::sal_pure::extract_kind_provenance(
            &candidate,
        ))
        // #9949 — `created_at` / `updated_at` ($27): the instant `candidate`
        // carries and the version-vector stamp names.
        .bind(now_dt)
        // #10838 / #10835 — sticky `authority_origin` ($28) and `falsifiers` ($29).
        .bind(candidate.authority_origin.as_str())
        .bind(&falsifiers_json)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("insert new on supersede", e))?;

        if let (Some(rt), Some(snap)) = (pg_ra_rt.as_ref(), ra_snap) {
            snap.attest_after(rt, &mut tx, &ra_old_ids).await?;
            row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                None,
                &[&new_id],
            )
            .await?;
        }

        // Step 4 — v1.0.0 #2397 (N17): AGE unprojection parity on the append-
        // and-archive SUPERSEDE funnel. Step 2's relational cascade reaps the
        // OLD row's `memory_links`, but the AGE `memory_graph` projection is
        // MERGE-only: without an explicit `DETACH DELETE` the superseded id
        // survived as a ghost `:Memory` node whose incident edges AGE-routed
        // `kg_query` / `find_paths` kept serving — the derived graph serving
        // deleted state as live. Every sibling hard-delete path already
        // unprojects (delete / apply_remote_deletion / forget / consolidate /
        // run_gc / size_gc / archive_by_ids #2315); this was the last one that
        // did not. Same-tx `DETACH DELETE`, mirroring the `forget()` shape, so
        // the relational delete and the projection cleanup commit atomically.
        //
        // Ordering is deliberate: this runs AFTER Step 3, never between the
        // DELETE and the INSERT. `unproject_memory_from_age` issues a
        // transaction-scoped `SET LOCAL search_path = ag_catalog, …` that
        // reverts only at COMMIT, so a relational `INSERT INTO memories` that
        // followed it INSIDE this tx would resolve `memories` under the
        // AGE-first path — the #925 hazard that once landed rows in the wrong
        // schema on per-daemon-schema deployments. The OLD id's AGE node is
        // independent of the NEW row, so deferring the unprojection to the end
        // of the tx is free and keeps every relational write on the operator's
        // search_path.
        if matches!(self.kg_backend, KgBackend::Age) {
            unproject_memory_from_age_for(
                &mut tx,
                id,
                &self.age_graph_name,
                self.age_session_ready,
            )
            .await?;
        }

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit supersede tx", e))?;

        Ok((existing.id, new_id))
    }
}
