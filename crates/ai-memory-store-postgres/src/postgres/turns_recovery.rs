// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// v0.7.0 #1416 / RFC-0001 — L4 layered-capture idempotent write on
    /// the postgres backend. Twin of the sqlite SSOT
    /// `crate::storage::capture_turn_idempotent`; closes the capability
    /// gap that left postgres-backed daemons with no callable L4
    /// surface despite carrying the v52 `transcript_line_dedup` table.
    ///
    /// Contract (matches the sqlite path byte-for-byte at the row level):
    /// 1. Dedup SELECT on `(host_session_id, host_turn_index)` — the
    ///    `IS NOT NULL` predicate pins the v52 partial index. On hit,
    ///    return the existing id with NO write.
    /// 2. On miss, in ONE transaction: INSERT the memory (same
    ///    `(title, namespace)` upsert as `store`), INSERT the
    ///    `transcript_line_dedup` row, and append the `signed_events`
    ///    chain row (#1415). Any failure rolls all three back.
    ///
    /// Mirrors `store`'s memory INSERT verbatim (the inline-per-tx
    /// pattern used by the reflection-insert path) rather than reusing
    /// `store`, because the audit + dedup rows MUST land in the same
    /// transaction as the memory — `store` owns its own BEGIN/COMMIT.
    /// Unlike `store`, the L4 path does NOT record quota usage, matching
    /// the sqlite path (which routes through `storage::insert`, not the
    /// quota-recording `store` method).
    pub(super) async fn capture_turn_idempotent_inner(
        &self,
        ctx: &CallerContext,
        write: &CaptureTurnWrite,
    ) -> StoreResult<CaptureTurnResult> {
        self.gate_record_stop().await?;
        // Step 1 — dedup fast-path (no transaction needed for the read).
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT memory_id FROM transcript_line_dedup \
             WHERE host_session_id IS NOT NULL \
               AND host_session_id = $1 \
               AND host_turn_index = $2",
        )
        .bind(&write.host_session_id)
        .bind(write.host_turn_index)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| to_store_err("capture_turn dedup query", e))?;

        if let Some(memory_id) = existing {
            return Ok(CaptureTurnResult {
                memory_id,
                dedup_hit: true,
            });
        }

        // ARCH-1 — substrate governance pre-write parity with the sqlite
        // L4 path (`storage::capture_turn_idempotent` → `storage::insert`
        // → `consult_governance_pre_write`).
        // #2121 (supersedes the #2110/#2113 unconditional stamp) —
        // `memory_capture_turn` is an ordinary tenant-callable tool that
        // stores VERBATIM caller content, so the substrate why_trace is
        // recorded ONLY for the authenticated internal origin
        // (`ctx.bypass_visibility` — exactly the `store`/`reflect` keying).
        // A tenant capture with no caller-supplied `metadata.why_trace` is
        // REFUSED under AI_MEMORY_REQUIRE_WHY_TRACE=1 by the gate below
        // (postgres parity with the sqlite path, whose `insert` gate fires
        // transitively).
        // #8855 / #9401 — credential REDACT/refusal backstop (postgres parity
        // with SQLite `storage::capture_turn_idempotent` -> `storage::insert`).
        let screened = screen_storage_memory(&write.memory)?;
        let captured = {
            let mut m = screened.unwrap_or_else(|| write.memory.clone());
            if ctx.bypass_visibility {
                ai_memory_core::models::sal_pure::stamp_substrate_why_trace(&mut m.metadata);
            }
            m
        };
        let memory = &captured;
        consult_governance_pre_write_pg(memory)?;
        // #2121 — TRACT covenant clause 1 gate on the pg L4 capture funnel
        // (this method mints the row via its own inline INSERT, bypassing
        // the `PostgresStore::store` gate). Unconditional defense-in-depth:
        // the substrate-origin row was stamped above so it passes trivially.
        consult_why_trace_gate_pg(memory)?;

        let created_at = pg_write_clock(field_names::CREATED_AT, &memory.created_at)?;
        let write_clock = PgWriteClock::from_caller(&memory.updated_at)?;
        let updated_at = write_clock.instant();
        let last_accessed_at = pg_write_clock_opt(
            field_names::LAST_ACCESSED_AT,
            memory.last_accessed_at.as_deref(),
        )?;
        // v0.7.0 #1466 — backfill the tier-default expiry so a hand-built
        // mid/short Memory with `expires_at: None` is reapable, matching the
        // SQLite `storage::insert` chokepoint. Shared SSOT on `Memory`.
        let expires_at = pg_expires_at(memory)?;
        let confidence_decayed_at = pg_text_clock_opt(
            field_names::CONFIDENCE_DECAYED_AT,
            memory.confidence_decayed_at.as_deref(),
        )?;
        let tags_json =
            serde_json::to_value(&memory.tags).map_err(|e| StoreError::IntegrityFailed {
                detail: serialize_err("tags", e),
            })?;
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
        let mentioned_entity_id =
            ai_memory_core::models::sal_pure::extract_mentioned_entity_id(memory);
        let event_ts = parse_rfc3339_required(&write.signed_event.timestamp)?;

        // Step 2 — atomic three-row write.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin capture_turn tx", e))?;

        // #3231 — serialize same-(session, turn) writers then RE-PROBE inside
        // the tx. The out-of-tx fast-path above is a TOCTOU under READ
        // COMMITTED: two concurrent first-captures of the same turn with
        // different sha256 both miss, both INSERT memories ON CONFLICT LWW,
        // both INSERT transcript_line_dedup (PK is sha256, not the L4 key)
        // → last-write-wins content. sqlite BEGIN IMMEDIATE serializes
        // writers; postgres uses a transaction-scoped advisory lock so the
        // re-probe sees the first writer's commit. First-write-wins.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2::text))")
            .bind(&write.host_session_id)
            .bind(write.host_turn_index)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("capture_turn advisory lock", e))?;
        let existing_in_tx: Option<String> = sqlx::query_scalar(
            "SELECT memory_id FROM transcript_line_dedup \
             WHERE host_session_id IS NOT NULL \
               AND host_session_id = $1 \
               AND host_turn_index = $2",
        )
        .bind(&write.host_session_id)
        .bind(write.host_turn_index)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| to_store_err("capture_turn in-tx dedup re-probe", e))?;
        if let Some(memory_id) = existing_in_tx {
            tx.commit()
                .await
                .map_err(|e| to_store_err("commit capture_turn dedup-hit tx", e))?;
            return Ok(CaptureTurnResult {
                memory_id,
                dedup_hit: true,
            });
        }

        // APPEND-ONLY-SANCTIONED (#1823 G6 / #2948) — COW SUPERSEDE: probe the
        // existing (title, namespace) row's version BEFORE the upsert so a
        // conflict-merge that overwrites durable content in place appends ONE
        // identity-only SUPERSEDE leaf below. `None` when the spine is OFF or on
        // a fresh INSERT. Same tx as the upsert.
        // #3690 / #3695 — TITLE-SLOT ADMISSION (typed, unnamed refusal of a
        // hidden holder; the LIVE holder's version as the SUPERSEDE pre-image).
        let capture_verdict = pg_title_slot_admission(
            &mut tx,
            memory,
            ai_memory_sal::sal_types::InsertConflictArm::Merge,
            pg_admission_viewer(ctx),
        )
        .await?;
        let prior_version = capture_verdict.prior_version;

        // v0.9.0 G8 (#1825) — the L4 capture mints a genesis row, so it stamps
        // its own content-id from the (plaintext) memory identity. OMITTED
        // from the DO UPDATE SET below: a surviving upsert-merge row keeps its
        // own genesis cid.
        let capture_cid = ai_memory_security::identity::cid::stamp_memory_cid(memory);
        // #2292 — at-rest content-seal on the L4 turn-capture funnel. Pre-#2292
        // this inline INSERT bound `memory.content` PLAINTEXT and omitted
        // `encrypted_envelope`, leaking verbatim conversation turns under an
        // enabled gate. Content arm is unconditional, so the envelope moves
        // with it unconditionally on the ON CONFLICT arm.
        // v1.0.0 #2383 (N1) — sealed to the identity the SURVIVING row RETAINS,
        // not the incoming writer: the `ON CONFLICT` arm keeps the existing row's
        // `agent_id` (#1784) while taking the incoming envelope, so an
        // incoming-keyed seal left the durable row unreadable. Same tx as the
        // upsert, so the pre-read + write are one atomic unit.
        let capture_seal = seal_content_for_upsert(&mut tx, memory).await?;
        let (capture_content, capture_envelope) = (capture_seal.content(), capture_seal.envelope());
        let capture_stamped_metadata =
            pg_local_stamped_for_upsert(&mut tx, memory, write_clock).await?;
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_mem = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            row_attest_pg::read_pg_memory_pre_image_in_tx(
                &mut tx,
                &memory.id,
                &memory.title,
                &memory.namespace,
            )
            .await?
        } else {
            None
        };

        let inserted_id: String = sqlx::query(
            &format!(
            "INSERT INTO memories (
                id, tier, namespace, title, content, tags, priority, confidence,
                source, access_count, created_at, updated_at, last_accessed_at,
                expires_at, metadata, reflection_depth, memory_kind,
                citations, source_uri, source_span,
                confidence_source, confidence_signals, confidence_decayed_at,
                mentioned_entity_id, cid, cid_genesis, encrypted_envelope,
                kind_provenance
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
                      $18, $19, $20,
                      $21, $22, $23,
                      $24, $25, $26, $27, $28)
            {conflict_target} DO UPDATE SET
                content = EXCLUDED.content,
                -- #8907 / #8948 — a merge that changed the document drops the old vector.
                {PG_UPSERT_EMBEDDING_CLEAR},
                -- #2292 — content + envelope move together (store()/store_batch
                -- parity); an encryption-off re-store clears any stale envelope.
                encrypted_envelope = EXCLUDED.encrypted_envelope,
                tier = CASE
                    WHEN tier_rank(EXCLUDED.tier) >= tier_rank(memories.tier)
                        THEN EXCLUDED.tier
                    ELSE memories.tier
                END,
                tags = EXCLUDED.tags,
                -- #1629 — sqlite parity: MAX-merge, source follows incoming,
                -- expiry long→NULL + COALESCE (see `store()` for rationale).
                priority = GREATEST(memories.priority, EXCLUDED.priority),
                confidence = GREATEST(memories.confidence, EXCLUDED.confidence),
                source = EXCLUDED.source,
                updated_at = EXCLUDED.updated_at,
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
                reflection_depth = GREATEST(memories.reflection_depth, EXCLUDED.reflection_depth),
                memory_kind = CASE WHEN memories.memory_kind = 'reflection' THEN 'reflection'
                                   WHEN memories.memory_kind = 'persona' THEN 'persona'
                                   ELSE EXCLUDED.memory_kind END,
                citations = CASE WHEN EXCLUDED.citations = '[]'
                                 THEN memories.citations
                                 ELSE EXCLUDED.citations END,
                source_uri = COALESCE(EXCLUDED.source_uri, memories.source_uri),
                source_span = COALESCE(EXCLUDED.source_span, memories.source_span),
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
                mentioned_entity_id = COALESCE(EXCLUDED.mentioned_entity_id, memories.mentioned_entity_id),
                -- v0.9.0 G8 (#1825) — cid/cid_genesis OMITTED from DO UPDATE
                -- SET: surviving row keeps its genesis.
                -- #1632 (pg twin) — upsert-merge bumps the Gap-1 counter.
                version = memories.version + 1,
                -- v1.0.0 #2393 (N12) — sqlite parity: the epistemic-typing
                -- provenance follows the incoming write when present, else
                -- keeps the stored marker (the `store()` COALESCE precedent).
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
                                       ELSE EXCLUDED.kind_provenance END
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
        // #2292 — sealed placeholder ("" under an enabled gate, else verbatim).
        .bind(capture_content)
        .bind(&tags_json)
        .bind(memory.priority)
        .bind(memory.confidence)
        .bind(&memory.source)
        .bind(memory.access_count)
        .bind(created_at)
        .bind(updated_at)
        .bind(last_accessed_at)
        .bind(expires_at)
        .bind(&capture_stamped_metadata)
        .bind(memory.reflection_depth)
        .bind(memory.memory_kind.as_str())
        .bind(&citations_json)
        .bind(memory.source_uri.as_deref())
        .bind(source_span_json.as_deref())
        .bind(memory.confidence_source.as_str())
        .bind(confidence_signals_json.as_deref())
        .bind(confidence_decayed_at.as_deref())
        .bind(mentioned_entity_id.as_deref())
        .bind(&capture_cid.cid)
        .bind(&capture_cid.genesis)
        // #2292 — sealed ciphertext envelope ($27); NULL when encryption off.
        .bind(capture_envelope)
        // v1.0.0 #2393 (N12) — the v79/#1945 epistemic-typing provenance ($28).
        // The sqlite L4 twin (`storage::capture_turn_idempotent`) funnels
        // through `storage::insert`, which binds this column, so omitting it
        // here landed NULL on postgres for every captured turn.
        .bind(ai_memory_core::models::sal_pure::extract_kind_provenance(memory))
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| to_store_err("capture_turn insert memory", e))?
        // #3690 — no RETURNING row: the merge backstop fired on a HIDDEN
        // occupant that landed after the admission probe (typed, unnamed).
        .ok_or_else(|| StoreError::Conflict { id: String::new() })?
        .try_get::<String, _>("id")
        .map_err(|e| to_store_err("capture_turn read returned id", e))?;

        // #2383 (N1) — invariant backstop, same tx: a non-NULL
        // `encrypted_envelope` MUST open under the row's persisted
        // `metadata.agent_id`. Repairs the concurrent-first-creation race the
        // pre-read cannot close under READ COMMITTED.
        reconcile_envelope_owner(&mut tx, &inserted_id, &memory.content, &capture_seal).await?;
        if let Some(ref rt) = pg_ra_rt {
            row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_old_mem,
                &[&inserted_id],
            )
            .await?;
        }

        // v1.0.0 #2948 — record the COW SUPERSEDE when the L4 upsert overwrote an
        // existing row's durable content in place. `None` on a fresh capture (no
        // prior row) or when the spine is OFF. Identity-only, same tx.
        if let Some(prior_version) = prior_version {
            pg_emit_revision_leaf_if_enabled(
                &mut tx,
                &inserted_id,
                ai_memory_security::revisions::RecordKind::Supersede,
                Some(prior_version),
                &memory.namespace,
                Some(ai_memory_core::models::sal_pure::memory_agent_id(memory))
                    .filter(|s| !s.is_empty()),
                &memory.updated_at,
            )
            .await
            .map_err(|e| to_store_err("append capture_turn supersede leaf", e))?;
        }

        // `transcript_line_dedup` row. `ON CONFLICT (sha256) DO NOTHING`
        // guards the rare concurrent-duplicate race that READ COMMITTED
        // would otherwise let through (the sqlite path serializes via
        // BEGIN IMMEDIATE); the memory upsert keyed on (title, namespace)
        // already makes the returned memory_id idempotent.
        sqlx::query(
            "INSERT INTO transcript_line_dedup \
             (sha256, memory_id, host_kind, transcript_path, \
              host_session_id, host_turn_index, recovered_at) \
             VALUES ($1, $2, $3, NULL, $4, $5, $6) \
             ON CONFLICT (sha256) DO NOTHING",
        )
        .bind(&write.sha256)
        .bind(&inserted_id)
        .bind(&write.host_kind)
        .bind(&write.host_session_id)
        .bind(write.host_turn_index)
        .bind(write.recovered_at_ms)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("capture_turn insert dedup row", e))?;

        // #7029 (H1) — test-only fault point between the memories INSERT and
        // the signed-event append. Returning here drops `tx` un-committed, so
        // sqlx rolls the whole unit of work back (memories, dedup, chain).
        #[cfg(test)]
        if crate::durability::test_faults::fail_before_signed_commit_decision(&inserted_id) {
            return Err(StoreError::BackendUnavailable {
                backend: "postgres".to_string(),
                sqlstate: None,
                detail: crate::durability::test_faults::INJECTED_BEFORE_SIGNED_COMMIT_MSG
                    .to_string(),
            });
        }
        #[cfg(all(not(test), feature = "test-support"))]
        if crate::test_hooks::fail_before_signed_commit_decision(&inserted_id) {
            return Err(StoreError::BackendUnavailable {
                backend: "postgres".to_string(),
                sqlstate: None,
                detail: crate::test_hooks::injected_before_signed_commit_msg().to_string(),
            });
        }

        // signed_events chain row in the SAME tx (#1415) so audit can
        // prove L4 caught the turn and never lags the data.
        let ev = &write.signed_event;
        let anchor = pg_append_signed_event_with_chain_in_tx(
            &mut tx,
            PgSignedEventInsert {
                id: &ev.id,
                agent_id: &ev.agent_id,
                event_type: &ev.event_type,
                payload_hash: &ev.payload_hash,
                signature: ev.signature.as_deref(),
                attest_level: &ev.attest_level,
                timestamp: event_ts,
                // v73: no triggering cause bound on this path yet (additive).
                cause_hash: None,
            },
        )
        .await
        .map_err(|e| to_store_err("capture_turn append signed_event", e))?;

        crate::postgres::pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("commit capture_turn tx", e))?;

        Ok(CaptureTurnResult {
            memory_id: inserted_id,
            dedup_hit: false,
        })
    }

    /// #1693 — L2 transcript-recovery idempotent write (postgres parity).
    /// The L2 sibling of [`Self::capture_turn_idempotent`]: same atomic
    /// `memories` upsert + `transcript_line_dedup` row, but L2 is an unsigned
    /// backstop so NO `signed_events` row is appended, and the dedup probe is
    /// DUAL — the canonical `(host_session_id, host_turn_index)` when present
    /// (bridging to L4 capture rows), then the content sha (normalized +
    /// raw-line). Closes the postgres-daemon L2 gap (#1693): a postgres
    /// deployment can now rehydrate from host transcripts.
    pub(super) async fn recover_turn_idempotent_inner(
        &self,
        ctx: &CallerContext,
        write: &ai_memory_core::models::RecoverTurnWrite,
    ) -> StoreResult<ai_memory_core::models::RecoverTurnResult> {
        // v1.0.0 #3175 [security, BLOCKING] — FIRST statement, mirroring the
        // sqlite twin (`SqliteStore::recover_turn_idempotent`, which gates
        // before delegating to `db::recover_turn_idempotent`). Pre-#3175 L2
        // transcript recovery kept inserting durable memory rows on postgres
        // while the record plane was STOPPED — the record-stop's whole promise
        // is that the append boundary freezes, and a recovery walker is one of
        // the highest-volume appenders there is. Gated BEFORE the dedup read
        // so a stopped plane refuses uniformly rather than returning a
        // dedup-hit for some inputs and refusing for others.
        self.gate_record_stop().await?;
        // Step 1 — dual dedup fast-path (no transaction needed for the read).
        if let (Some(sid), Some(tix)) = (write.host_session_id.as_deref(), write.host_turn_index) {
            let hit: Option<String> = sqlx::query_scalar(
                "SELECT memory_id FROM transcript_line_dedup \
                 WHERE host_session_id = $1 AND host_turn_index = $2",
            )
            .bind(sid)
            .bind(tix)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("recover_turn dedup (sid,tix) query", e))?;
            if let Some(memory_id) = hit {
                return Ok(ai_memory_core::models::RecoverTurnResult {
                    memory_id,
                    dedup_hit: true,
                });
            }
        }
        let sha_hit: Option<String> = sqlx::query_scalar(
            "SELECT memory_id FROM transcript_line_dedup WHERE sha256 IN ($1, $2)",
        )
        .bind(&write.normalized_sha256)
        .bind(&write.raw_sha256)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| to_store_err("recover_turn dedup (sha) query", e))?;
        if let Some(memory_id) = sha_hit {
            return Ok(ai_memory_core::models::RecoverTurnResult {
                memory_id,
                dedup_hit: true,
            });
        }

        // ARCH-1 — substrate governance pre-write parity with the sqlite L2
        // path (`storage::recover_turn_idempotent` → `storage::insert` →
        // `consult_governance_pre_write`).
        // #2121 (supersedes the #2110/#2113 unconditional stamp) — the
        // substrate why_trace is recorded ONLY for the authenticated internal
        // origin (`ctx.bypass_visibility`); the in-process L2 recovery walker
        // (`crate::recover::recover_from_transcript_store`) runs under a
        // bypass context (env #95: never lose a recovered turn), while a
        // tenant-context recover write is gated below.
        // #8855 / #9401 — credential REDACT/refusal backstop (postgres parity
        // with SQLite `storage::recover_turn_idempotent` -> `storage::insert`).
        let screened = screen_storage_memory(&write.memory)?;
        let recovered = {
            let mut m = screened.unwrap_or_else(|| write.memory.clone());
            if ctx.bypass_visibility {
                ai_memory_core::models::sal_pure::stamp_substrate_why_trace(&mut m.metadata);
            }
            m
        };
        let memory = &recovered;
        consult_governance_pre_write_pg(memory)?;
        // #2121 — covenant clause-1 gate on the pg L2 recovery funnel (inline
        // INSERT bypasses the `store` gate). Substrate-origin rows were
        // stamped above and pass trivially.
        consult_why_trace_gate_pg(memory)?;

        let created_at = pg_write_clock(field_names::CREATED_AT, &memory.created_at)?;
        let write_clock = PgWriteClock::from_caller(&memory.updated_at)?;
        let updated_at = write_clock.instant();
        let last_accessed_at = pg_write_clock_opt(
            field_names::LAST_ACCESSED_AT,
            memory.last_accessed_at.as_deref(),
        )?;
        let expires_at = pg_expires_at(memory)?;
        let confidence_decayed_at = pg_text_clock_opt(
            field_names::CONFIDENCE_DECAYED_AT,
            memory.confidence_decayed_at.as_deref(),
        )?;
        let tags_json =
            serde_json::to_value(&memory.tags).map_err(|e| StoreError::IntegrityFailed {
                detail: serialize_err("tags", e),
            })?;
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
        let mentioned_entity_id =
            ai_memory_core::models::sal_pure::extract_mentioned_entity_id(memory);

        // Step 2 — atomic two-row write (memory + dedup; NO signed_events).
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin recover_turn tx", e))?;

        // APPEND-ONLY-SANCTIONED (#1823 G6 / #2948) — COW SUPERSEDE: probe the
        // existing (title, namespace) row's version BEFORE the upsert so a
        // conflict-merge that overwrites durable content in place appends ONE
        // identity-only SUPERSEDE leaf below. `None` when the spine is OFF or on
        // a fresh INSERT. Same tx as the upsert.
        // #3690 / #3695 — TITLE-SLOT ADMISSION (typed, unnamed refusal of a
        // hidden holder; the LIVE holder's version as the SUPERSEDE pre-image).
        let recover_verdict = pg_title_slot_admission(
            &mut tx,
            memory,
            ai_memory_sal::sal_types::InsertConflictArm::Merge,
            pg_admission_viewer(ctx),
        )
        .await?;
        let prior_version = recover_verdict.prior_version;

        // v0.9.0 G8 (#1825) — the L2 recovery mints a genesis row, so it
        // stamps its own content-id from the (plaintext) memory identity.
        // OMITTED from the DO UPDATE SET below: a surviving upsert-merge row
        // keeps its own genesis cid.
        let recover_cid = ai_memory_security::identity::cid::stamp_memory_cid(memory);
        // #2292 — at-rest content-seal on the L2 transcript-recovery funnel.
        // Pre-#2292 this inline INSERT bound `memory.content` PLAINTEXT and
        // omitted `encrypted_envelope`, leaking recovered turns under an
        // enabled gate. Content arm is unconditional → envelope moves with it.
        // v1.0.0 #2383 (N1) — sealed to the identity the SURVIVING row RETAINS,
        // not the incoming writer: the `ON CONFLICT` arm keeps the existing row's
        // `agent_id` (#1784) while taking the incoming envelope, so an
        // incoming-keyed seal left the durable row unreadable. Same tx as the
        // upsert, so the pre-read + write are one atomic unit.
        let recover_seal = seal_content_for_upsert(&mut tx, memory).await?;
        let (recover_content, recover_envelope) = (recover_seal.content(), recover_seal.envelope());
        let recover_stamped_metadata =
            pg_local_stamped_for_upsert(&mut tx, memory, write_clock).await?;
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_mem = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            row_attest_pg::read_pg_memory_pre_image_in_tx(
                &mut tx,
                &memory.id,
                &memory.title,
                &memory.namespace,
            )
            .await?
        } else {
            None
        };

        let inserted_id: String = sqlx::query(
            &format!(
            "INSERT INTO memories (
                id, tier, namespace, title, content, tags, priority, confidence,
                source, access_count, created_at, updated_at, last_accessed_at,
                expires_at, metadata, reflection_depth, memory_kind,
                citations, source_uri, source_span,
                confidence_source, confidence_signals, confidence_decayed_at,
                mentioned_entity_id, cid, cid_genesis, encrypted_envelope,
                kind_provenance
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
                      $18, $19, $20,
                      $21, $22, $23,
                      $24, $25, $26, $27, $28)
            {conflict_target} DO UPDATE SET
                content = EXCLUDED.content,
                -- #8907 / #8948 — a merge that changed the document drops the old vector.
                {PG_UPSERT_EMBEDDING_CLEAR},
                -- #2292 — content + envelope move together (store() parity).
                encrypted_envelope = EXCLUDED.encrypted_envelope,
                tier = CASE
                    WHEN tier_rank(EXCLUDED.tier) >= tier_rank(memories.tier)
                        THEN EXCLUDED.tier
                    ELSE memories.tier
                END,
                tags = EXCLUDED.tags,
                priority = GREATEST(memories.priority, EXCLUDED.priority),
                confidence = GREATEST(memories.confidence, EXCLUDED.confidence),
                source = EXCLUDED.source,
                updated_at = EXCLUDED.updated_at,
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
                reflection_depth = GREATEST(memories.reflection_depth, EXCLUDED.reflection_depth),
                memory_kind = CASE WHEN memories.memory_kind = 'reflection' THEN 'reflection'
                                   WHEN memories.memory_kind = 'persona' THEN 'persona'
                                   ELSE EXCLUDED.memory_kind END,
                citations = CASE WHEN EXCLUDED.citations = '[]'
                                 THEN memories.citations
                                 ELSE EXCLUDED.citations END,
                source_uri = COALESCE(EXCLUDED.source_uri, memories.source_uri),
                source_span = COALESCE(EXCLUDED.source_span, memories.source_span),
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
                mentioned_entity_id = COALESCE(EXCLUDED.mentioned_entity_id, memories.mentioned_entity_id),
                -- v0.9.0 G8 (#1825) — cid/cid_genesis OMITTED from DO UPDATE
                -- SET: surviving row keeps its genesis.
                version = memories.version + 1,
                -- v1.0.0 #2393 (N12) — sqlite parity: the epistemic-typing
                -- provenance follows the incoming write when present, else
                -- keeps the stored marker (the `store()` COALESCE precedent).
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
                                       ELSE EXCLUDED.kind_provenance END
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
        // #2292 — sealed placeholder ("" under an enabled gate, else verbatim).
        .bind(recover_content)
        .bind(&tags_json)
        .bind(memory.priority)
        .bind(memory.confidence)
        .bind(&memory.source)
        .bind(memory.access_count)
        .bind(created_at)
        .bind(updated_at)
        .bind(last_accessed_at)
        .bind(expires_at)
        .bind(&recover_stamped_metadata)
        .bind(memory.reflection_depth)
        .bind(memory.memory_kind.as_str())
        .bind(&citations_json)
        .bind(memory.source_uri.as_deref())
        .bind(source_span_json.as_deref())
        .bind(memory.confidence_source.as_str())
        .bind(confidence_signals_json.as_deref())
        .bind(confidence_decayed_at.as_deref())
        .bind(mentioned_entity_id.as_deref())
        .bind(&recover_cid.cid)
        .bind(&recover_cid.genesis)
        // #2292 — sealed ciphertext envelope ($27); NULL when encryption off.
        .bind(recover_envelope)
        // v1.0.0 #2393 (N12) — the v79/#1945 epistemic-typing provenance ($28).
        // The sqlite L2 twin (`storage::recover_turn_idempotent`) funnels
        // through `storage::insert`, which binds this column, so omitting it
        // here landed NULL on postgres for every transcript-recovered turn.
        .bind(ai_memory_core::models::sal_pure::extract_kind_provenance(memory))
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| to_store_err("recover_turn insert memory", e))?
        // #3690 — no RETURNING row: the merge backstop fired on a HIDDEN
        // occupant that landed after the admission probe (typed, unnamed).
        .ok_or_else(|| StoreError::Conflict { id: String::new() })?
        .try_get::<String, _>("id")
        .map_err(|e| to_store_err("recover_turn read returned id", e))?;

        // `transcript_line_dedup` row (normalized sha + transcript_path).
        // `ON CONFLICT (sha256) DO NOTHING` guards the concurrent-duplicate
        // race under READ COMMITTED (the sqlite path serializes via
        // BEGIN IMMEDIATE).
        sqlx::query(
            "INSERT INTO transcript_line_dedup \
             (sha256, memory_id, host_kind, transcript_path, \
              host_session_id, host_turn_index, recovered_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (sha256) DO NOTHING",
        )
        .bind(&write.normalized_sha256)
        .bind(&inserted_id)
        .bind(&write.host_kind)
        .bind(&write.transcript_path)
        .bind(&write.host_session_id)
        .bind(write.host_turn_index)
        .bind(write.recovered_at_ms)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("recover_turn insert dedup row", e))?;

        // #2383 (N1) — invariant backstop, same tx: a non-NULL
        // `encrypted_envelope` MUST open under the row's persisted
        // `metadata.agent_id`. Repairs the concurrent-first-creation race the
        // pre-read cannot close under READ COMMITTED.
        reconcile_envelope_owner(&mut tx, &inserted_id, &memory.content, &recover_seal).await?;
        if let Some(ref rt) = pg_ra_rt {
            row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_old_mem,
                &[&inserted_id],
            )
            .await?;
        }

        // v1.0.0 #2948 — record the COW SUPERSEDE when the L2 recovery upsert
        // overwrote an existing row's durable content in place. `None` on a fresh
        // recovery (no prior row) or when the spine is OFF. Identity-only, same tx.
        if let Some(prior_version) = prior_version {
            pg_emit_revision_leaf_if_enabled(
                &mut tx,
                &inserted_id,
                ai_memory_security::revisions::RecordKind::Supersede,
                Some(prior_version),
                &memory.namespace,
                Some(ai_memory_core::models::sal_pure::memory_agent_id(memory))
                    .filter(|s| !s.is_empty()),
                &memory.updated_at,
            )
            .await
            .map_err(|e| to_store_err("append recover_turn supersede leaf", e))?;
        }

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit recover_turn tx", e))?;

        Ok(ai_memory_core::models::RecoverTurnResult {
            memory_id: inserted_id,
            dedup_hit: false,
        })
    }
}
