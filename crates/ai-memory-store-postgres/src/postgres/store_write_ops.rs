// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// #8890 — the store funnel's body on a caller-owned transaction: title-slot
    /// admission, seal, upsert, envelope reconcile, revision leaf and quota, in
    /// that order. The caller begins and commits `tx`.
    #[allow(clippy::too_many_lines)]
    pub(super) async fn pg_store_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        ctx: &CallerContext,
        memory: &Memory,
        binds: PgStoreBinds,
        vv_mode: PgVersionVectorMode,
    ) -> StoreResult<String> {
        self.gate_record_stop().await?;
        let PgStoreBinds {
            created_at,
            updated_at,
            write_clock,
            last_accessed_at,
            expires_at,
            confidence_decayed_at,
            tags_json,
        } = binds;
        let store_stamped_metadata = match vv_mode {
            PgVersionVectorMode::LocalDerived => {
                pg_local_stamped_for_upsert(tx, memory, write_clock).await?
            }
            PgVersionVectorMode::PreserveSource => preserve_source_stamped_metadata(
                &memory.metadata,
                write_clock,
                PgWriteClock::now()?,
            ),
        };

        // APPEND-ONLY-SANCTIONED (#1823 G6 / #2948) — COW SUPERSEDE: probe the
        // existing (title, namespace) row's version BEFORE the upsert so a
        // conflict-merge that overwrites durable content in place (`content =
        // EXCLUDED.content` below) appends ONE identity-only SUPERSEDE leaf. `None`
        // when the spine is OFF or on a fresh INSERT (no prior row). Same tx.
        // #3690 / #3695 — TITLE-SLOT ADMISSION (typed, unnamed refusal of a
        // hidden holder; the LIVE holder's version as the SUPERSEDE pre-image).
        let store_verdict = pg_title_slot_admission(
            tx,
            memory,
            ai_memory_sal::sal_types::InsertConflictArm::Merge,
            pg_admission_viewer(ctx),
        )
        .await?;
        // #10830 (`STD2-NHI-P0-1`) — parity with SQLite `insert_inner`: under
        // `cap_non_operator_writes`, refuse a non-operator `on_conflict=merge`
        // content replacement over an already corroborated or elevated
        // (`Tier::Long` / above-cap priority or confidence) row so SQL
        // `GREATEST()` / sticky-`long` cannot launder new uncorroborated text
        // into elevated caps.
        if let Some(ref holder) = store_verdict.holder
            && holder.content != memory.content
        {
            let corrob_policy = ai_memory_sal::sal_signals::active_corroboration_config();
            let is_operator = ctx.bypass_visibility
                || ai_memory_security::identity::is_admin_agent(&ctx.agent_id);
            if corrob_policy.cap_non_operator_writes && !is_operator {
                let existing_probe = Memory {
                    title: memory.title.clone(),
                    content: holder.content.clone(),
                    metadata: holder.metadata.clone(),
                    valid_from: holder.valid_from.clone(),
                    valid_until: holder.valid_until.clone(),
                    ..Memory::default()
                };
                let existing_corroborated =
                    ai_memory_sal::sal_signals::corroboration_status_for_memory(&existing_probe)
                        .is_some_and(
                        ai_memory_sal::sal_signals::CorroborationStatus::is_corroborated_or_higher,
                    );
                let existing_elevated = existing_corroborated
                    || holder.tier == Tier::Long
                    || holder.priority > corrob_policy.non_operator_max_priority
                    || holder.confidence > corrob_policy.non_operator_max_confidence;
                if existing_elevated {
                    return Err(StoreError::Conflict {
                        id: holder.id.clone(),
                    });
                }
            }
        }
        let prior_version = store_verdict.prior_version;

        // Upsert contract matches SQLite: `ON CONFLICT (title, namespace)`.
        // Backed by the UNIQUE INDEX `memories_title_ns_uidx` in
        // postgres_schema.sql. Fix for blocker #294.
        //
        // Agent-id immutability (blocker #295): on conflict we preserve
        // the ORIGINAL `metadata.agent_id` via `jsonb_set`, mirroring the
        // SQLite `json_set` CASE clause in `crate::storage::insert`. The
        // caller-supplied metadata otherwise wins.
        //
        // Tier never downgrades (blocker #296 / SQLite parity): on
        // conflict tier takes max of existing vs new via rank mapping.
        // v0.7.0 #900 — Form-4 fact-provenance + Form-5 confidence
        // provenance columns ride the same INSERT so the PG store
        // round-trips `Memory::source_uri`, `citations`, `source_span`,
        // and the three confidence columns. Pre-#900 the INSERT only
        // wrote 17 columns and `list_by_source_uri` / `search_with_
        // source_uri` returned empty against PG. Pinned by
        // `tests/store_parity_gaps.rs::pg_parity_gap_2_source_uri_column`.
        let citations_json =
            serde_json::to_string(&memory.citations).map_err(|e| StoreError::IntegrityFailed {
                detail: serialize_err("citations", e),
            })?;
        let source_span_json = match memory.source_span {
            Some(span) => {
                Some(
                    serde_json::to_string(&span).map_err(|e| StoreError::IntegrityFailed {
                        detail: serialize_err(COL_SOURCE_SPAN, e),
                    })?,
                )
            }
            None => None,
        };
        let confidence_signals_json = match &memory.confidence_signals {
            Some(s) => Some(
                serde_json::to_string(s).map_err(|e| StoreError::IntegrityFailed {
                    detail: serialize_err(COL_CONFIDENCE_SIGNALS, e),
                })?,
            ),
            None => None,
        };
        // #1383 — denormalise `mentioned_entity_id` from the row's
        // `metadata.entity_id` / `[entity:X]` title marker so that
        // postgres-backed reflection rows are reachable via the
        // `memory_persona_generate` matcher (which queries
        // `WHERE mentioned_entity_id = ?` on the partial index from
        // schema v32). Pre-#1383 the postgres `store()` path dropped
        // this column entirely so every postgres reflection was
        // invisible to persona generation despite the caller passing
        // the entity attribution correctly. Mirrors sqlite at
        // `src/storage/mod.rs:616`. Non-reflection rows return None
        // here, matching the sqlite behaviour.
        let mentioned_entity_id =
            ai_memory_core::models::sal_pure::extract_mentioned_entity_id(memory);

        // #228 Commit B — at-rest content encryption (postgres parity).
        // Seal the plaintext content to the per-agent X25519 key when
        // enabled; the `content` column then carries the empty placeholder
        // and the ciphertext envelope lands in the `encrypted_envelope`
        // BYTEA column (schema v68). When disabled (default) `sealed` is
        // None: content is stored verbatim and the envelope binds NULL —
        // byte-identical to the pre-wiring path. agent_id is the NHI
        // provenance marker from metadata (fail-closed under an enabled
        // gate when absent). Content-only: title/tags/metadata stay plain.
        //
        // v1.0.0 #2383 (N1) — sealed to the identity the SURVIVING row
        // RETAINS, not to the incoming writer: the `ON CONFLICT` arm below
        // keeps the existing row's `agent_id` (#1784) while taking the
        // incoming envelope, so an incoming-keyed seal left the durable row
        // unreadable. See `seal_content_for_upsert`. Runs on the same tx as
        // the upsert so the pre-read and the write are one atomic unit.
        let store_seal = seal_content_for_upsert(tx, memory).await?;
        let store_content_to_store = store_seal.content();
        let store_encrypted_envelope: Option<&Vec<u8>> = store_seal.envelope();
        // v0.9.0 G8 (#1825) — stamp the content-id from the PLAINTEXT
        // genesis identity (never the ciphertext placeholder). OMITTED from
        // the DO UPDATE SET below so a surviving upsert-merge row keeps its
        // own genesis cid.
        let store_cid = ai_memory_security::identity::cid::stamp_memory_cid(memory);
        let pg_ra_rt = self.row_attest_runtime();
        let quota_agent_id = resolve_quota_agent_id(ctx, &memory.metadata);
        let (ra_old_mem, ra_old_quota) = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(tx).await?;
            let old_m = row_attest_pg::read_pg_memory_pre_image_in_tx(
                tx,
                &memory.id,
                &memory.title,
                &memory.namespace,
            )
            .await?;
            let old_q = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                tx,
                ai_memory_sal::row_attest::TABLE_AGENT_QUOTAS,
                &[&quota_agent_id, &memory.namespace],
            )
            .await?;
            (old_m, old_q)
        } else {
            (None, None)
        };

        let id: String = sqlx::query(
        &format!(
        "INSERT INTO memories (
            id, tier, namespace, title, content, tags, priority, confidence,
            source, access_count, created_at, updated_at, last_accessed_at,
            expires_at, metadata, reflection_depth, memory_kind,
            citations, source_uri, source_span,
            confidence_source, confidence_signals, confidence_decayed_at,
            entity_id, persona_version,
            mentioned_entity_id, lifecycle_state, encrypted_envelope,
            cid, cid_genesis, kind_provenance,
            valid_from, valid_until, authority_origin, falsifiers
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
                  $18, $19, $20,
                  $21, $22, $23,
                  $24, $25,
                  $26, $27, $28, $29, $30, $31, $32, $33, $34, $35)
        {conflict_target} DO UPDATE SET
            content = EXCLUDED.content,
            -- #8907 / #8948 — a merge that changed the document drops the old vector.
            {PG_UPSERT_EMBEDDING_CLEAR},
            -- #228 Commit B — content + envelope move together on upsert
            -- so a re-store replaces both the placeholder and ciphertext
            -- (encryption-off writes plaintext + NULL, clearing stale
            -- ciphertext). Mirrors the sqlite `insert` ON CONFLICT.
            encrypted_envelope = EXCLUDED.encrypted_envelope,
            tier = CASE
                WHEN tier_rank(EXCLUDED.tier) >= tier_rank(memories.tier)
                    THEN EXCLUDED.tier
                ELSE memories.tier
            END,
            tags = EXCLUDED.tags,
            -- #1629 — sqlite `storage::insert` parity: priority +
            -- confidence take the MAX across upsert so a re-store can
            -- never downgrade either signal.
            priority = GREATEST(memories.priority, EXCLUDED.priority),
            confidence = GREATEST(memories.confidence, EXCLUDED.confidence),
            -- #1629 — sqlite parity: source follows the incoming row.
            source = EXCLUDED.source,
            updated_at = EXCLUDED.updated_at,
            -- #1629 — sqlite parity: long-tier rows pin expiry to NULL;
            -- otherwise an incoming row that omits expiry keeps the
            -- stored one rather than blanking it out.
            -- v1.0.0 #2515 (GA Wave-1 data-integrity blocker) — a re-store /
            -- upsert must FLOOR the TTL, never SHORTEN it. The bare
            -- COALESCE(EXCLUDED.expires_at, memories.expires_at) adopted the
            -- incoming row's expiry verbatim, so re-storing the same
            -- (title, namespace) with an EARLIER expiry silently rolled a
            -- live row's TTL backwards — a #1596 never-move-expiry-earlier
            -- violation (premature GC reap / permanent link-edge loss). This
            -- mirrors EXACTLY the shipped #2335 federation extension-FLOOR
            -- lattice join (GREATEST over the COALESCE'd pair, both operands
            -- funnel-canonical per #2332): the merge converges on the LATER
            -- expiry regardless of store order. Long⇒NULL keeps the #1626
            -- coupling. EXPLICIT shortening stays ONLY on the memory_update /
            -- db::update path, never on this re-store funnel.
            expires_at = CASE
                WHEN EXCLUDED.tier = 'long' OR memories.tier = 'long' THEN NULL
                ELSE GREATEST(COALESCE(EXCLUDED.expires_at, memories.expires_at),
                              COALESCE(memories.expires_at, EXCLUDED.expires_at))
            END,
            metadata = (EXCLUDED.metadata || (
                -- #1784 — preserve immutable provenance keys (agent_id +
                -- consolidation derived_from / consolidated_from_agents)
                -- from the existing row through the metadata overwrite.
                -- `||` overlays them on top of EXCLUDED so existing wins
                -- (the superset of the pre-#1784 agent_id-only CASE).
                SELECT COALESCE(jsonb_object_agg(prov.k, prov.v), '{{}}'::jsonb)
                FROM jsonb_each(memories.metadata) AS prov(k, v)
                -- #2941 — reserved set, lockstep-gated on crate::RESERVED_UPSERT_METADATA_KEYS.
                WHERE prov.k IN ('agent_id', 'derived_from', 'consolidated_from_agents', 'content_principal', 'agent_pubkey', 'pubkey_bound_at')
            )) {unstamped_owner_drop},
            -- v0.7.0 Task 1/8 — recursion depth takes max on upsert so a
            -- newer reflection at higher depth doesn't lose its provenance
            -- signal when re-stored at the same (title, namespace).
            reflection_depth = GREATEST(memories.reflection_depth, EXCLUDED.reflection_depth),
            -- L1-1 — kind is sticky: once Reflection, always Reflection.
            -- #1629 / QW-2 — Persona is also sticky (sqlite parity).
            memory_kind = CASE WHEN memories.memory_kind = 'reflection' THEN 'reflection'
                               WHEN memories.memory_kind = 'persona' THEN 'persona'
                               ELSE EXCLUDED.memory_kind END,
            -- v0.7.0 #900 / #1629 — Form-4 fact-provenance follows the
            -- sqlite CASE: a non-empty incoming citations array replaces
            -- (caller re-asserted provenance); an empty one preserves the
            -- stored evidence instead of silently wiping it.
            citations = CASE WHEN EXCLUDED.citations = '[]'
                             THEN memories.citations
                             ELSE EXCLUDED.citations END,
            source_uri = COALESCE(EXCLUDED.source_uri, memories.source_uri),
            source_span = COALESCE(EXCLUDED.source_span, memories.source_span),
            -- #1629 — Form-5 sqlite parity: an explicit non-default
            -- provenance replaces; the caller_provided default keeps the
            -- stored (auto-derived / calibrated) signal.
            -- v1.0.0 #2395 — the confidence field-set is ATOMIC (sqlite
            -- twin in `storage::insert_inner`'s `upsert_sql`). `confidence`
            -- merges by GREATEST above, so the calibration record that
            -- DESCRIBES that number must come from the SAME operand that
            -- won. Pre-#2395 these three used a DIFFERENT selector, so a
            -- re-store with a LOWER confidence but a non-default source
            -- kept the stored 0.9 and stamped the incoming label + signals
            -- over it — durable Form-5 corruption, silent to every reader.
            -- Selector = the GREATEST winner: > takes the incoming tuple,
            -- < keeps the stored tuple, and an exact tie keeps the #1629
            -- rule verbatim (explicit non-`caller_provided` replaces) but
            -- now carries the WHOLE tuple. `=` is only the tie BRANCH of a
            -- total order, never a logical float-equality test.
            confidence_source = CASE WHEN EXCLUDED.confidence > memories.confidence THEN EXCLUDED.confidence_source
                                     WHEN EXCLUDED.confidence < memories.confidence THEN memories.confidence_source
                                     WHEN EXCLUDED.confidence_source != 'caller_provided' THEN EXCLUDED.confidence_source
                                     ELSE memories.confidence_source END,
            confidence_signals = CASE WHEN EXCLUDED.confidence > memories.confidence THEN EXCLUDED.confidence_signals
                                      WHEN EXCLUDED.confidence < memories.confidence THEN memories.confidence_signals
                                      WHEN EXCLUDED.confidence_source != 'caller_provided' THEN EXCLUDED.confidence_signals
                                      ELSE memories.confidence_signals END,
            confidence_decayed_at = CASE WHEN EXCLUDED.confidence > memories.confidence THEN EXCLUDED.confidence_decayed_at
                                         WHEN EXCLUDED.confidence < memories.confidence THEN memories.confidence_decayed_at
                                         WHEN EXCLUDED.confidence_source != 'caller_provided' THEN EXCLUDED.confidence_decayed_at
                                         ELSE memories.confidence_decayed_at END,
            -- #1608 / #1629 — QW-2 persona-artifact columns stay sticky:
            -- the sqlite COALESCE order keeps the value the row was
            -- minted with (old wins), so match it.
            entity_id = COALESCE(memories.entity_id, EXCLUDED.entity_id),
            persona_version = COALESCE(memories.persona_version, EXCLUDED.persona_version),
            -- #1383 — preserve a previously-extracted attribution if
            -- EXCLUDED is NULL (matches the sqlite ON CONFLICT clause
            -- at `src/storage/mod.rs:689`).
            mentioned_entity_id = COALESCE(EXCLUDED.mentioned_entity_id, memories.mentioned_entity_id),
            -- v0.8.0 Pillar 2 (#1709) — sqlite parity: lifecycle_state
            -- is preserved across a plain re-store (the stored value
            -- wins) so a re-store does not reset an advanced
            -- active/done state to the incoming open. Lifecycle
            -- advances go through the typed `memory_update` gate.
            lifecycle_state = memories.lifecycle_state,
            -- #1632 (pg twin) — upsert-merge IS a mutation, so the Gap-1
            -- optimistic-concurrency counter bumps exactly like
            -- db::update (sqlite landed in 27b45dc2).
            version = memories.version + 1,
            -- v1.0.0 (#1945) — sqlite parity: the epistemic-typing
            -- provenance follows the incoming write when present, else
            -- keeps the stored marker (COALESCE).
            -- v1.0.0 #2394 — the epistemic-typing provenance FOLLOWS THE
            -- KIND THAT ACTUALLY WON. `memory_kind` above is sticky (a
            -- stored `reflection` / `persona` is never downgraded), but the
            -- bare COALESCE adopted the incoming provenance unconditionally,
            -- so a row that KEPT its stored kind was relabelled with the
            -- REJECTED write's provenance — durable metadata attesting a
            -- kind the merge threw away. The CASE mirrors the `memory_kind`
            -- CASE above exactly (kind unchanged -> the #1945/#2393
            -- COALESCE; stored sticky kind survived -> keep the stored
            -- provenance; incoming kind adopted -> its provenance verbatim,
            -- NULL included) and is NULL-safe by construction.
            kind_provenance = CASE WHEN EXCLUDED.memory_kind = memories.memory_kind
                                        THEN COALESCE(EXCLUDED.kind_provenance, memories.kind_provenance)
                                   WHEN memories.memory_kind IN ('reflection', 'persona')
                                        THEN memories.kind_provenance
                                   ELSE EXCLUDED.kind_provenance END,
            -- v1.0.0 #1834 — sqlite `db::insert` parity: valid_from is
            -- immutable (stored value wins), valid_until is caller-updatable
            -- (COALESCE takes a fresh upper bound, else keeps existing).
            valid_from = memories.valid_from,
            valid_until = COALESCE(EXCLUDED.valid_until, memories.valid_until),
            {PG_UPSERT_AUTHORITY_ORIGIN_JOIN},
            falsifiers = CASE WHEN EXCLUDED.falsifiers = '[]' THEN memories.falsifiers ELSE EXCLUDED.falsifiers END
        {merge_backstop}
        RETURNING id",
        conflict_target = ai_memory_core::models::TITLE_SLOT_CONFLICT_TARGET,
        merge_backstop = ai_memory_core::models::title_slot_merge_backstop("memories"),
        unstamped_owner_drop =
            ai_memory_security::identity::owner_stamp::pg_upsert_unstamped_owner_drop(
                ai_memory_security::identity::owner_stamp::UPSERT_SURVIVING_METADATA_COL,
            ),
    )
    )
    .bind(&memory.id)
    .bind(memory.tier.as_str())
    .bind(&memory.namespace)
    .bind(&memory.title)
    .bind(store_content_to_store)
    .bind(&tags_json)
    .bind(memory.priority)
    .bind(memory.confidence)
    .bind(&memory.source)
    .bind(memory.access_count)
    .bind(created_at)
    .bind(updated_at)
    .bind(last_accessed_at)
    .bind(expires_at)
    .bind(&store_stamped_metadata)
    .bind(memory.reflection_depth)
    .bind(memory.memory_kind.as_str())
    .bind(&citations_json)
    .bind(memory.source_uri.as_deref())
    .bind(source_span_json.as_deref())
    .bind(memory.confidence_source.as_str())
    .bind(confidence_signals_json.as_deref())
    .bind(confidence_decayed_at.as_deref())
    .bind(memory.entity_id.as_deref())
    .bind(memory.persona_version)
    .bind(mentioned_entity_id.as_deref())
    .bind(memory.lifecycle_state.as_str())
    .bind(store_encrypted_envelope)
    .bind(&store_cid.cid)
    .bind(&store_cid.genesis)
    // v1.0.0 (#1945) — denormalised epistemic-typing provenance column
    // ($31), derived from the `metadata.kind_provenance` carrier (sqlite
    // `db::insert` parity via `extract_kind_provenance`).
    .bind(ai_memory_core::models::sal_pure::extract_kind_provenance(memory))
    // v1.0.0 #1834 — claim-bitemporal VALID-TIME columns ($32, $33),
    // canonicalized to the fixed UTC rendering at this funnel
    // (pre-ship 3x7) so the TEXT predicates compare instants correctly.
    .bind(ai_memory_core::validate::canonical_valid_time_opt(memory.valid_from.as_deref()))
    .bind(ai_memory_core::validate::canonical_valid_time_opt(memory.valid_until.as_deref()))
    .bind(memory.authority_origin.as_str())
    .bind(
        serde_json::to_string(&memory.falsifiers).map_err(|e| StoreError::IntegrityFailed {
            detail: serialize_err(field_names::FALSIFIERS, e),
        })?,
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| to_store_err("insert memory", e))?
    // #3690 — no RETURNING row: the merge backstop fired on a HIDDEN
    // occupant that landed after the admission probe (typed, unnamed).
    .ok_or_else(|| StoreError::Conflict { id: String::new() })?
    .try_get::<String, _>("id")
    .map_err(|e| to_store_err(READ_RETURNED_ID, e))?;

        // #2383 (N1) — invariant backstop: a non-NULL `encrypted_envelope`
        // MUST open under the row's persisted `metadata.agent_id`. Same tx,
        // so a concurrent first-creation race is repaired before any reader
        // can observe it.
        reconcile_envelope_owner(tx, &id, &memory.content, &store_seal).await?;

        // v1.0.0 #2948 — record the COW SUPERSEDE when the upsert overwrote an
        // existing row's durable content in place. Reached only on success; a
        // fresh INSERT leaves `prior_version` None (no leaf). Identity-only,
        // same tx; agent_id is the incoming memory's provenance marker.
        if let Some(prior_version) = prior_version {
            pg_emit_revision_leaf_if_enabled(
                tx,
                &id,
                ai_memory_security::revisions::RecordKind::Supersede,
                Some(prior_version),
                &memory.namespace,
                Some(ai_memory_core::models::sal_pure::memory_agent_id(memory))
                    .filter(|s| !s.is_empty()),
                &memory.updated_at,
            )
            .await
            .map_err(|e| to_store_err("append supersede revision leaf", e))?;
        }

        // v0.7.0.1 G1 / v0.7.0 #1156 — record quota usage in the same
        // tx against the per-namespace accounting row (v50 PK
        // extension). Best-effort resolution of agent_id; a missing
        // claim falls back to the SAL `CallerContext::agent_id` so
        // we never lose the count.
        let bytes_added = memory_storage_bytes(memory);
        // #2311 — tenant callers get the atomic in-tx ceiling guard (the
        // handler's `check_memory_quota` pre-check remains only the
        // fast-fail 429 shape); admin/curator contexts stay record-only,
        // matching the sqlite surface-enforcement scoping.
        record_memory_quota_in_tx(
            tx,
            &quota_agent_id,
            &memory.namespace,
            bytes_added,
            !ctx.bypass_visibility,
        )
        .await?;
        if let Some(ref rt) = pg_ra_rt {
            if let Some(new_mem) = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                &[id.as_str()],
            )
            .await?
            {
                Self::attest_pg_row_upsert_in_tx(
                    rt,
                    tx,
                    ai_memory_sal::row_attest::TABLE_MEMORIES,
                    ra_old_mem.as_deref(),
                    &new_mem,
                )
                .await?;
            }
            if let Some(new_q) = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                tx,
                ai_memory_sal::row_attest::TABLE_AGENT_QUOTAS,
                &[&quota_agent_id, &memory.namespace],
            )
            .await?
            {
                Self::attest_pg_row_upsert_in_tx(
                    rt,
                    tx,
                    ai_memory_sal::row_attest::TABLE_AGENT_QUOTAS,
                    ra_old_quota.as_deref(),
                    &new_q,
                )
                .await?;
            }
        }
        Ok(id)
    }

    pub(super) async fn store_inner(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
    ) -> StoreResult<String> {
        self.gate_record_stop().await?;
        let is_operator =
            ctx.bypass_visibility || ai_memory_security::identity::is_admin_agent(&ctx.agent_id);
        ai_memory_core::models::validate_authority_origin_write(
            memory.authority_origin,
            is_operator,
        )
        .map_err(|reason| StoreError::PermissionDenied {
            action: ai_memory_core::models::ACTION_STORE_AUTHORITY_ORIGIN.to_string(),
            target: memory.namespace.clone(),
            reason,
        })?;
        // #8890 — the preamble and the in-tx body are shared with the
        // single-transaction vertical promote; this funnel owns its tx.
        let (memory, binds) = pg_store_prepare(ctx, memory)?;
        let memory: &Memory = &memory;

        // v0.7.0.1 G1 — INSERT memories + record quota usage in a single
        // transaction so the postgres path matches the SQLite parity laid
        // out in `quotas::check_and_record`. Without this, S61's wire
        // shape stays at `current_memories_today=0` after N successful
        // writes (HALT R1b finding G1).
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin store tx", e))?;
        let id = self
            .pg_store_in_tx(
                &mut tx,
                ctx,
                memory,
                binds,
                PgVersionVectorMode::LocalDerived,
            )
            .await?;
        // #10830 (`S3-P1-2`) — atomic in-tx `memory.stored` (plus
        // `agent.registered` for `_agents`) audit row.
        let audit_actor = memory
            .metadata
            .get("agent_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(ctx.effective_principal());
        let mut anchor = lease_audit_7098::append_op_audit_in_tx(
            &mut tx,
            ai_memory_security::signed_events::event_types::MEMORY_STORED,
            audit_actor,
            &[&id, &memory.namespace, &memory.title],
        )
        .await
        .map_err(|e| to_store_err("store audit", e))?;
        if memory.namespace == ai_memory_core::models::AGENTS_NAMESPACE {
            let reg_anchor = lease_audit_7098::append_op_audit_in_tx(
                &mut tx,
                ai_memory_security::signed_events::event_types::AGENT_REGISTERED,
                audit_actor,
                &[audit_actor, &id],
            )
            .await
            .map_err(|e| to_store_err("agent_register audit", e))?;
            anchor = anchor.merge(reg_anchor);
        }
        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("commit store tx", e))?;
        // #3323 — advisory per-lineage + per-namespace token/cost accounting,
        // the postgres twin of the sqlite `insert_inner` write hook. Metered
        // AFTER commit on the shared pool (never inside the store tx) so a
        // metering failure can neither roll the durable write back nor extend
        // its lock window. Best-effort — the counter is disposable derived
        // data, never the memory truth (North Star).
        ai_memory_security::cost::postgres::record_write_pg(&self.pool, memory, &id).await;
        Ok(id)
    }

    /// v1.0.0 #2771 — FAIL-CLOSED create twin of [`Self::store_with_embedding`].
    /// A `(title, namespace)` collision is refused atomically (`INSERT … ON
    /// CONFLICT DO NOTHING`) with a typed [`StoreError::Conflict`] carrying the
    /// existing row's id, instead of the upsert-merge — closing the
    /// probe-then-upsert lost-update on the default `on_conflict=error` HTTP
    /// create path. Shares `store_with_embedding`'s exact write funnel via the
    /// inherent `store_with_embedding_inner`.
    pub(super) async fn store_with_embedding_no_overwrite_inner(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
        embedding: Option<&[f32]>,
        space: Option<&str>,
    ) -> StoreResult<String> {
        self.store_with_embedding_inner(
            ctx,
            memory,
            embedding,
            space,
            ai_memory_sal::sal_types::InsertConflictArm::Refuse,
            None,
        )
        .await
    }

    pub(super) async fn update_embedding_inner(
        &self,
        _ctx: &CallerContext,
        id: &str,
        embedding: Option<&[f32]>,
        space: &str,
    ) -> StoreResult<()> {
        self.gate_record_stop().await?;
        const SQL_SET_EMBEDDING: &str =
            "UPDATE memories SET embedding = $2, embedding_space = $3 WHERE id = $1";
        const CTX_UPDATE_EMBEDDING: &str = "update_embedding";
        // #8907 I-3 — an empty vector is "no vector": SQL NULL, never an
        // empty value.
        let embedding = embedding.filter(|v| !v.is_empty());
        // #3085 — a REAL vector must carry a REAL space stamp; refuse an
        // empty (unattributed) stamp before the write.
        if embedding.is_some() {
            ai_memory_sal::reject_unattributed_space(CTX_UPDATE_EMBEDDING, space)?;
        }
        let emb_pgvec = embedding.map(|v| pgvector::Vector::from(v.to_vec()));
        // #2167 — vector + space travel together; a None (cleared) embedding
        // NULLs the space stamp too (no vector, no provenance).
        let space_val: Option<&str> = embedding.map(|_| space);
        if self.row_attest_runtime().is_some() {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("update_embedding begin", e))?;
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            sqlx::query(SQL_SET_EMBEDDING)
                .bind(id)
                .bind(emb_pgvec)
                .bind(space_val)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err(CTX_UPDATE_EMBEDDING, e))?;
            tx.commit()
                .await
                .map_err(|e| to_store_err("update_embedding commit", e))?;
            return Ok(());
        }
        sqlx::query(SQL_SET_EMBEDDING)
            .bind(id)
            .bind(emb_pgvec)
            .bind(space_val)
            .execute(&self.pool)
            .await
            .map_err(|e| to_store_err(CTX_UPDATE_EMBEDDING, e))?;
        Ok(())
    }

    /// #1579 A4 — bounded scan of rows the serve-boot backfill sweep must
    /// (re-)embed. Oldest-first so the sweep replays the v29 dim-migration
    /// damage in insertion order; the `LIMIT` keeps each pass bounded (F5.6
    /// semantics — the sweep loop in
    /// [`crate::store::run_embedding_backfill_on_store`] re-scans until
    /// empty).
    ///
    /// #2167 §5/§6 pg HEAL — the predicate also targets rows that carry a
    /// vector with NO provenance (`embedding IS NOT NULL AND embedding_space
    /// IS NULL`). These are legacy NULL-space rows the boot [`§5 adoption`]
    /// could NOT stamp (strict [G1], or [G2] refused on a multi-space
    /// corpus, or a non-active dim). They are excluded from semantic recall
    /// by the S4 gate; the ONLY heal on postgres is to re-derive the vector
    /// from the durable text under the LIVE embedder — which
    /// [`crate::store::run_embedding_backfill_on_store`] does, then stamps
    /// the fresh vector with the active space via `set_embeddings_batch`.
    /// Re-embedding from durable text is always safe (the text is the source
    /// of truth), and the write moves the row into the active space so the
    /// scan is monotone (each NULL-space row heals in one pass, never
    /// re-scanned). This is the pg twin of the sqlite reembed/heal path —
    /// without it a post-v84 postgres corpus that [G1]/[G2] blocked from
    /// adoption would be PERMANENTLY excluded from semantic recall.
    ///
    /// [`§5 adoption`]: PostgresStore::adopt_legacy_embedding_space
    pub(super) async fn list_unembedded_inner(
        &self,
        ctx: &CallerContext,
        limit: usize,
    ) -> StoreResult<Vec<(String, String, String)>> {
        // #1586 (SEC) — this method returns id+title+content of EVERY
        // unembedded row regardless of namespace/scope, so it is an
        // admin-only sweep primitive. The sole production caller is the
        // serve-boot backfill sweep under `CallerContext::for_admin`.
        // Refuse a non-admin context (`bypass_visibility == false`) with
        // an empty result so a future handler that wires this method
        // without re-gating cannot leak cross-tenant private content —
        // matching the scope-gate convention every sibling SAL read
        // applies. The `ctx` is load-bearing, not decorative.
        if !ctx.bypass_visibility {
            // #1586 / #3241 — empty is the documented admin gate, not
            // "nothing to embed". See SqliteStore::list_unembedded.
            return Ok(Vec::new());
        }
        self.embed_skip_prepare_scan().await;
        let not_skipped = ai_memory_sal::sal_sql_consts::SQL_AND_NOT_SKIPPED;
        let cap: i64 = i64::try_from(limit).unwrap_or(LIST_FALLBACK_LIMIT_I64);
        // v1.0.0 #2167 (#2183) — the always-on predicate re-embeds
        // NULL-embedding and NULL-space rows (the [G1]/[G2]-blocked legacy
        // adoption gap). The OPT-IN `AI_MEMORY_PG_HEAL_FOREIGN_SPACE` knob
        // additionally re-derives rows stamped with a FOREIGN (non-active)
        // space — the post-same-dim-model-swap state that [G2] correctly
        // refuses to adopt and that has no other heal path on postgres (the
        // `ai-memory reembed` CLI is sqlite-only). Re-deriving from the
        // durable text under the LIVE embedder is always safe, and
        // `set_embeddings_batch` re-stamps the fresh vector with the active
        // space, so each foreign row heals in ONE pass and leaves the set
        // (monotone; the sweep terminates). Default OFF (byte-identical):
        // re-embedding a large foreign corpus is a paced, opt-in operation
        // (batched by `AI_MEMORY_EMBED_BACKFILL_BATCH`), not a silent boot
        // cost / thundering-herd. Gated on a KNOWN active fingerprint so an
        // unseeded (keyword-only) process never widens the scan.
        let active_space = ai_memory_core::models::embedding_contract::active_embedding_space();
        // #2317 — also SELECT `encrypted_envelope` + `metadata` so
        // at-rest-encrypted rows (whose `content` column stores the empty
        // seal placeholder per #2288/#2292 — the plaintext lives ONLY in
        // the envelope) are DECRYPTED before embedding, via the SAME
        // `resolve_embeddable_content` resolver the sqlite #1779 fix uses.
        // Pre-fix this scan returned the placeholder verbatim, so the
        // serve-boot backfill embedded `title + ""` (a title-only vector),
        // stamped it with the active space (permanently leaving the scan
        // set), and on the NULL-space / foreign-space heal arms REPLACED
        // good store-time vectors corpus-wide. A row whose envelope fails
        // to decrypt (key absent) is SKIPPED, never embedded degraded.
        let rows = if let (true, Some(active_fp)) =
            (pg_heal_foreign_space_enabled(), active_space.as_deref())
        {
            sqlx::query(&format!(
                "SELECT id, title, content, encrypted_envelope, \
                        metadata::text AS metadata_json \
                   FROM memories \
                  WHERE (embedding IS NULL \
                     OR (embedding IS NOT NULL AND {unattributed}) \
                     OR (embedding IS NOT NULL AND embedding_space IS NOT NULL \
                         AND embedding_space <> $2)){not_skipped}{not_substrate} \
                  ORDER BY created_at ASC \
                  LIMIT $1",
                unattributed =
                    ai_memory_sal::sal_sql_consts::SQL_FRAGMENT_EMBEDDING_SPACE_UNATTRIBUTED,
                not_substrate = *ai_memory_core::visibility::SQL_AND_NOT_SUBSTRATE
            ))
            .bind(cap)
            .bind(active_fp)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("list_unembedded", e))?
        } else {
            sqlx::query(&format!(
                "SELECT id, title, content, encrypted_envelope, \
                        metadata::text AS metadata_json \
                   FROM memories \
                  WHERE (embedding IS NULL \
                     OR (embedding IS NOT NULL AND {unattributed})){not_skipped}{not_substrate} \
                  ORDER BY created_at ASC \
                  LIMIT $1",
                unattributed =
                    ai_memory_sal::sal_sql_consts::SQL_FRAGMENT_EMBEDDING_SPACE_UNATTRIBUTED,
                not_substrate = *ai_memory_core::visibility::SQL_AND_NOT_SUBSTRATE
            ))
            .bind(cap)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("list_unembedded", e))?
        };
        let mut out: Vec<(String, String, String)> = Vec::with_capacity(rows.len());
        let mut decrypt_skipped = 0usize;
        for r in &rows {
            let id = r
                .try_get::<String, _>("id")
                .map_err(|e| to_store_err("read unembedded id", e))?;
            let title = r
                .try_get::<String, _>("title")
                .map_err(|e| to_store_err("read unembedded title", e))?;
            let content = r
                .try_get::<String, _>("content")
                .map_err(|e| to_store_err("read unembedded content", e))?;
            let envelope = r
                .try_get::<Option<Vec<u8>>, _>("encrypted_envelope")
                .map_err(|e| to_store_err("read unembedded envelope", e))?;
            let metadata_json = r
                .try_get::<String, _>("metadata_json")
                .map_err(|e| to_store_err("read unembedded metadata", e))?;
            let agent_id =
                ai_memory_core::models::sal_pure::agent_id_from_metadata_json(&metadata_json);
            match ai_memory_sal::sal_embed::resolve_embeddable_content(
                &id,
                content,
                envelope,
                &metadata_json,
            ) {
                Some(plaintext) => {
                    let doc = ai_memory_core::models::embedding_contract::embedding_document(
                        &title, &plaintext,
                    );
                    if ai_memory_core::models::embedding_contract::oversize_embed_reason(doc.len())
                        .is_some()
                    {
                        self.embed_skip_record_best_effort(
                            &id,
                            &agent_id,
                            ai_memory_sal::sal_embed::EmbedSkipReason::Oversize,
                        )
                        .await;
                        decrypt_skipped += 1;
                    } else {
                        out.push((id, title, plaintext));
                    }
                }
                None => {
                    self.embed_skip_record_best_effort(
                        &id,
                        &agent_id,
                        ai_memory_sal::sal_embed::EmbedSkipReason::Undecryptable,
                    )
                    .await;
                    decrypt_skipped += 1;
                }
            }
        }
        // #2317 — the pg scan is LIMIT-from-top (no cursor), so undecryptable
        // rows are re-fetched every pass and an all-skipped pass returns
        // EMPTY (the caller's zero-progress break terminates the sweep — no
        // spin). Surface the skip count LOUDLY so an operator sees exactly
        // why the backfill is not healing those rows (key absent / moved
        // host) instead of a silent success.
        if decrypt_skipped > 0 {
            tracing::warn!(
                skipped = decrypt_skipped,
                "embedding backfill: skipped encrypted rows whose envelope failed to \
                 decrypt — embedding their empty placeholder would overwrite good \
                 store-time embeddings (#2317, pg twin of #1779). Restore the \
                 decryption key to heal these rows."
            );
        }
        Ok(out)
    }

    pub(super) async fn set_embeddings_batch_inner(
        &self,
        _ctx: &CallerContext,
        entries: &[(String, Vec<f32>)],
        space: &str,
    ) -> StoreResult<usize> {
        // Wave-2 B7' — sqlite twin `db::set_embeddings_batch` gates (ERRORS-09).
        self.gate_record_stop().await?;
        if entries.is_empty() {
            return Ok(0);
        }
        // #3085 — fail closed on an unattributed (empty) space stamp before
        // the transaction opens: an `''` stamp on postgres is excluded from
        // the #2167 recall gate AND from the serve-boot heal scan.
        if entries.iter().any(|(_, v)| !v.is_empty()) {
            ai_memory_sal::reject_unattributed_space("set_embeddings_batch", space)?;
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin set_embeddings_batch tx", e))?;
        if self.row_attest_runtime().is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
        }
        let mut written = 0usize;
        // #2167 — one space stamps the whole batch (live-minted in one process).
        let space_str = space;
        for (id, vec) in entries {
            // #8907 I-3 — an empty vector is "no vector": SQL NULL for the
            // vector and its space stamp (the sqlite twin's rule), never a
            // zero-dim value.
            let emb_pgvec = (!vec.is_empty()).then(|| pgvector::Vector::from(vec.clone()));
            let space_val = emb_pgvec.as_ref().map(|_| space_str);
            let res = sqlx::query(
                "UPDATE memories SET embedding = $2, embedding_space = $3 WHERE id = $1",
            )
            .bind(id)
            .bind(emb_pgvec)
            .bind(space_val)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("set_embeddings_batch update", e))?;
            written += usize::try_from(res.rows_affected()).unwrap_or(0);
        }
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit set_embeddings_batch tx", e))?;
        Ok(written)
    }
}
