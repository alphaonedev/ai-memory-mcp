// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// v0.7.0 recursive-learning Task 4/8 (issue #655) — Postgres parity
    /// for [`crate::db::reflect`]. Inherent method (not on the
    /// [`MemoryStore`] trait) to keep the trait surface minimal per the
    /// Task 4 spec.
    ///
    /// Atomicity: the reflection memory insert + N `reflects_on` link
    /// inserts run inside a single `sqlx::Transaction`. Any link
    /// failure rolls back the entire write. Mirrors the
    /// `BEGIN IMMEDIATE` … `COMMIT` block on the SQLite path.
    ///
    /// Governance: walks the namespace ancestor chain via
    /// [`MemoryStoreGovernance::resolve_governance_policy`], falls back to
    /// [`crate::models::GovernancePolicy::default`] when no policy is
    /// configured anywhere in the chain, then evaluates
    /// [`crate::models::GovernancePolicy::effective_max_reflection_depth`].
    ///
    /// Returns the [`crate::db::ReflectOutcome`] shape the SQLite path
    /// returns so test code can be backend-agnostic.
    ///
    /// # Errors
    ///
    /// Same [`crate::db::ReflectError`] variants as the SQLite path,
    /// emitted in the same order:
    /// 1. validation
    /// 2. source-not-found (no partial write)
    /// 3. depth-exceeded refusal
    /// 4. database errors during the atomic write
    pub async fn reflect(
        &self,
        ctx: &ai_memory_sal::CallerContext,
        input: &ai_memory_sal::sal_reflect::ReflectInput,
    ) -> std::result::Result<
        ai_memory_sal::sal_reflect::ReflectOutcome,
        ai_memory_sal::sal_reflect::ReflectError,
    > {
        // Thin shim over [`reflect_with_hooks`] with an empty hook
        // bundle — keeps the public entry-point shape stable while
        // the v0.7.0 Task 6/8 pre_reflect / post_reflect surface
        // lands behind an opt-in second function.
        self.reflect_with_hooks(
            ctx,
            input,
            &ai_memory_sal::sal_reflect::ReflectHooks::empty(),
        )
        .await
    }

    /// v0.7.0 recursive-learning Task 6/8 — Postgres twin of
    /// [`crate::db::reflect_with_hooks`]. Fires `pre_reflect` BEFORE
    /// the depth-cap check (a `Deny` propagates as
    /// [`crate::db::ReflectError::HookVeto`]; cap audit is NOT
    /// emitted on this path) and fires `post_reflect` AFTER the
    /// transaction commits (notify-class; return value ignored).
    ///
    /// # Errors
    ///
    /// Same variants as [`PostgresStore::reflect`] plus
    /// [`crate::db::ReflectError::HookVeto`] on `pre_reflect` veto.
    #[allow(clippy::too_many_lines)]
    pub async fn reflect_with_hooks(
        &self,
        ctx: &ai_memory_sal::CallerContext,
        input: &ai_memory_sal::sal_reflect::ReflectInput,
        hooks: &ai_memory_sal::sal_reflect::ReflectHooks<'_>,
    ) -> std::result::Result<
        ai_memory_sal::sal_reflect::ReflectOutcome,
        ai_memory_sal::sal_reflect::ReflectError,
    > {
        use ai_memory_core::validate;
        use ai_memory_sal::sal_reflect::ReflectError;

        self.gate_record_stop()
            .await
            .map_err(|e| ReflectError::Database(e.to_string()))?;
        // ─── 1. Validate inputs ─────────────────────────────────────
        validate::validate_title(&input.title)
            .map_err(|e| ReflectError::Validation(e.to_string()))?;
        validate::validate_content(&input.content)
            .map_err(|e| ReflectError::Validation(e.to_string()))?;
        validate::validate_tags(&input.tags)
            .map_err(|e| ReflectError::Validation(e.to_string()))?;
        validate::validate_priority(input.priority)
            .map_err(|e| ReflectError::Validation(e.to_string()))?;
        validate::validate_confidence(input.confidence)
            .map_err(|e| ReflectError::Validation(e.to_string()))?;
        validate::validate_source(&input.source)
            .map_err(|e| ReflectError::Validation(e.to_string()))?;
        // #8443 C-1 + #9185 L-G: unified author check (sqlite reflect twin).
        let derived_principal = if ctx.bypass_visibility {
            ctx.as_agent.as_deref()
        } else {
            None
        };
        if derived_principal == Some(input.agent_id.as_str()) {
            ai_memory_sal::sal_reflect::validate_reflection_author(
                &input.agent_id,
                derived_principal,
            )?;
        } else {
            validate::validate_reflect_writer(&input.agent_id, ctx.bypass_visibility)
                .map_err(|e| ReflectError::Validation(e.to_string()))?;
        }
        if input.source_ids.is_empty() {
            return Err(ReflectError::Validation(
                "source_ids cannot be empty — a reflection must reflect on at least one source memory".into(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for (i, id) in input.source_ids.iter().enumerate() {
            validate::validate_id(id)
                .map_err(|e| ReflectError::Validation(format!("source_ids[{i}]: {e}")))?;
            if !seen.insert(id.as_str()) {
                return Err(ReflectError::Validation(format!(
                    "source_ids[{i}]: duplicate id '{id}'"
                )));
            }
        }
        if let Some(ref ns) = input.namespace {
            validate::validate_namespace(ns)
                .map_err(|e| ReflectError::Validation(e.to_string()))?;
        }
        validate::validate_metadata(&input.metadata)
            .map_err(|e| ReflectError::Validation(e.to_string()))?;

        // ─── 2. Load each source memory ─────────────────────────────
        let mut sources = Vec::with_capacity(input.source_ids.len());
        for id in &input.source_ids {
            match ai_memory_sal::MemoryStoreCore::get(self, ctx, id).await {
                Ok(m) => sources.push(m),
                Err(StoreError::NotFound { .. }) => {
                    return Err(ReflectError::SourceNotFound(id.clone()));
                }
                Err(e) => return Err(ReflectError::Database(e.to_string())),
            }
        }

        // ─── 3. Compute new_depth ───────────────────────────────────
        let max_src_depth = sources
            .iter()
            .map(|m| m.reflection_depth)
            .max()
            .unwrap_or(0);
        let new_depth_i32 = max_src_depth.max(0).saturating_add(1);
        #[allow(clippy::cast_sign_loss)]
        let new_depth_u32: u32 = new_depth_i32 as u32;

        // ─── 4. Resolve target namespace + cap ──────────────────────
        let target_namespace = match input.namespace {
            Some(ref ns) => ns.clone(),
            None => sources[0].namespace.clone(),
        };
        let policy = ai_memory_sal::MemoryStoreGovernance::resolve_governance_policy(
            self,
            &target_namespace,
        )
        .await
        .map_err(|e| ReflectError::Database(e.to_string()))?
        .unwrap_or_else(ai_memory_core::models::GovernancePolicy::default);
        let cap = policy.effective_max_reflection_depth();

        // ─── 4.5 `pre_reflect` hook (v0.7.0 Task 6/8) ──────────────
        //
        // Fires BEFORE the cap check so a hook handler may VETO the
        // reflection. The veto path returns `ReflectError::HookVeto`
        // and does NOT emit the Task 5 depth-cap audit row.
        if let Some(pre) = hooks.pre_reflect.as_ref() {
            match (pre)(input) {
                ai_memory_sal::sal_reflect::ReflectHookDecision::Allow => {}
                ai_memory_sal::sal_reflect::ReflectHookDecision::Deny { reason, code } => {
                    return Err(ReflectError::HookVeto { reason, code });
                }
            }
        }

        // ─── 5. Refuse if proposed depth exceeds cap ────────────────
        //
        // Task 5/8 (v0.7.0): before propagating the refusal, append a
        // `reflection.depth_exceeded` row to `signed_events`. Mirrors
        // the SQLite parity path in `db::reflect`. Audit-write failure
        // is logged (best-effort); the refusal still propagates. Hook
        // vetoes (Task 6/8 `pre_reflect`) carry their own provenance
        // and are deliberately NOT emitted here.
        if new_depth_u32 > cap {
            // v0.7.0 L2-2 — surface cross-peer provenance in the audit
            // row when at least one source memory carries a
            // `reflection_origin.peer_origin` stamp (i.e. it was
            // imported via federation `sync_push`). Local cap is
            // enforced regardless of source origin (territorial
            // sovereignty); the peer claim only enriches the audit
            // record so a downstream auditor sees WHERE the depth
            // came from. Mirrors the SQLite parity path.
            let cross_peer_refusal =
                ai_memory_core::models::federation_store_dto::enforce_local_cap_on_derived(
                    new_depth_u32,
                    cap,
                    &sources,
                );
            let peer_origin: Option<String> = if let Err(ref r) = cross_peer_refusal {
                if let Some(ref peer) = r.imported_peer {
                    tracing::warn!(
                        target: "federation::reflection_bookkeeping",
                        peer = %peer,
                        attempted = new_depth_u32,
                        local_cap = cap,
                        namespace = %target_namespace,
                        "L2-2 (pg): refusing derived reflection: {}",
                        r,
                    );
                }
                r.imported_peer.clone()
            } else {
                None
            };
            self.emit_reflection_depth_exceeded_audit(
                &input.agent_id,
                new_depth_u32,
                cap,
                &target_namespace,
                &input.source_ids,
                &input.title,
                peer_origin.as_deref(),
            )
            .await?;
            return Err(ReflectError::DepthExceeded {
                attempted: new_depth_u32,
                cap,
                namespace: target_namespace,
            });
        }

        // ─── 5.6 Write-time attested-family decorrelation gate (§25.3 S2) ─
        // Postgres twin of `db::run_decorrelation_write_gate`. Compiled
        // default ADVISORY at v1.0.0 (#1952 flipped Off->Advisory) — ONLY an
        // explicit mode=off is byte-identical; unset now resolves ACTIVE.
        self.decorrelation_write_gate_pg(
            &target_namespace,
            &input.metadata,
            &input.agent_id,
            &input.title,
            &input.source_ids,
        )
        .await?;

        // ─── 6. Atomic insert + N links inside a single tx ──────────
        // #10391 — mint one `PgWriteClock` so `created_at`, `updated_at`,
        // `reflection_created_at`, and the local `version_vector` stamp all
        // bind the exact same microsecond-normalised UTC instant.
        let reflect_clock = PgWriteClock::now()
            .map_err(|e| ReflectError::Database(format!("reflect clock: {e}")))?;
        let created_at_dt = reflect_clock.instant();
        let now = created_at_dt.to_rfc3339();
        let mut metadata = match input.metadata.clone() {
            serde_json::Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };
        metadata.insert(
            "agent_id".to_string(),
            serde_json::Value::String(input.agent_id.clone()),
        );
        if !metadata.contains_key(field_names::REFLECTION_METADATA) {
            let reflection_meta = serde_json::json!({
                "reflected_on_source_ids": input.source_ids,
                (field_names::REFLECTION_DEPTH): new_depth_i32,
                "reflection_created_at": now,
            });
            metadata.insert(
                field_names::REFLECTION_METADATA.to_string(),
                reflection_meta,
            );
        }
        let mut metadata_value = serde_json::Value::Object(metadata);
        // #2113/#2110 — TRACT covenant clause 1 authenticated-origin stamp on
        // the pg reflect funnel. An INTERNAL curator reflect runs under
        // `bypass_visibility` and records the substrate why_trace so the
        // reflection clears the why_trace gate below; an EXTERNAL
        // `memory_reflect` (tenant ctx) is NOT stamped and is gated. Stamped
        // here (before `candidate` is composed) so the persisted INSERT carries
        // the marker too — postgres parity with `SqliteStore::reflect`.
        if ctx.bypass_visibility {
            ai_memory_core::models::sal_pure::stamp_substrate_why_trace(&mut metadata_value);
        }
        // v1.1.0 (#10838 + @cape-muse) — min-confidence, TrustTier, and sticky
        // AuthorityOrigin propagation across PG `memory_reflect` (full parity
        // with SQLite `reflect.rs` and `consolidate.rs`).
        let min_source_confidence = sources
            .iter()
            .map(|m| m.confidence)
            .reduce(f64::min)
            .unwrap_or(ai_memory_core::models::DEFAULT_CONFIDENCE);
        let effective_confidence = input.confidence.clamp(0.0, 1.0).min(min_source_confidence);
        let propagated_trust = ai_memory_security::trust::TrustTier::min_over(
            sources
                .iter()
                .map(|m| ai_memory_security::trust::TrustTier::of_metadata(&m.metadata)),
        );
        if let Some(obj) = metadata_value.as_object_mut() {
            obj.insert(
                ai_memory_security::trust::PROPAGATED_TRUST_KEY.to_string(),
                serde_json::Value::String(propagated_trust.as_str().to_string()),
            );
        }
        let requested_origin = input
            .metadata
            .get(field_names::AUTHORITY_ORIGIN)
            .and_then(serde_json::Value::as_str)
            .map(str::parse::<ai_memory_core::models::AuthorityOrigin>)
            .transpose()
            .map_err(ReflectError::Validation)?
            .unwrap_or(ai_memory_core::models::AuthorityOrigin::AgentInference);
        let is_operator =
            ctx.bypass_visibility || ai_memory_security::identity::is_admin_agent(&input.agent_id);
        ai_memory_core::models::validate_authority_origin_write(requested_origin, is_operator)
            .map_err(ReflectError::Validation)?;
        let effective_authority_origin = ai_memory_core::models::AuthorityOrigin::propagate_derived(
            requested_origin,
            sources.iter().map(|m| m.authority_origin),
        );
        validate::validate_metadata(&metadata_value)
            .map_err(|e| ReflectError::Validation(e.to_string()))?;

        let new_id = uuid::Uuid::new_v4().to_string();
        let tags_json = serde_json::to_value(&input.tags)
            .map_err(|e| ReflectError::Database(serialize_err("tags", e)))?;

        // FX-C5 — substrate governance pre-write hook parity. The
        // postgres reflect path mints a fresh memory via a raw INSERT
        // that bypasses `PostgresStore::store(..)` (which is where
        // ARCH-1 wired in the `consult_governance_pre_write_pg`
        // adapter at line 7001). Without this call, an operator's
        // signed governance rule could be bypassed by routing through
        // the reflect surface. Compose the candidate memory the way
        // the INSERT below will persist it and fire the hook BEFORE
        // the tx opens. A refusal returns
        // `ReflectError::HookVeto`-style via map of
        // `StoreError::PermissionDenied` so the surface stays typed.
        let candidate = Memory {
            id: new_id.clone(),
            tier: input.tier.clone(),
            namespace: target_namespace.clone(),
            title: input.title.clone(),
            content: input.content.clone(),
            tags: input.tags.clone(),
            priority: input.priority.clamp(1, 10),
            confidence: effective_confidence,
            source: input.source.clone(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now.clone(),
            last_accessed_at: None,
            expires_at: None,
            metadata: metadata_value.clone(),
            reflection_depth: new_depth_i32,
            memory_kind: ai_memory_core::models::MemoryKind::Reflection,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: ai_memory_core::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: ai_memory_core::models::default_memory_version(),
            lifecycle_state: ai_memory_core::models::LifecycleState::Open,
            cid: None,
            valid_from: None,
            valid_until: None,
            authority_origin: effective_authority_origin,
            falsifiers: Vec::new(),
        };
        if let Err(e) = consult_governance_pre_write_pg(&candidate) {
            // Map `StoreError::PermissionDenied` (the canonical refusal
            // shape on the postgres adapter) into `ReflectError`. The
            // operator-authored reason rides on the payload so callers
            // can surface it in the wire response. Use HTTP-style code
            // 403 to mirror the wire-level mapping the
            // `consult_governance_pre_write_pg` adapter produces on the
            // other postgres write paths (`GOVERNANCE_REFUSED`).
            let reason = match &e {
                StoreError::PermissionDenied { reason, .. } => reason.clone(),
                other => other.to_string(),
            };
            return Err(ReflectError::HookVeto { reason, code: 403 });
        }
        // #2113 — TRACT covenant clause 1 why_trace gate on the pg reflect
        // funnel (POST /api/v1/reflect). Pre-#2113 this path consulted only
        // governance, so a tenant reflect on a postgres daemon got ZERO
        // why_trace enforcement while the sqlite reflect path was gated. The
        // authenticated SYSTEM principal (bypass_visibility) is exempt — its
        // candidate was already stamped above; a tenant reflect is REFUSED
        // when it carries no why_trace under AI_MEMORY_REQUIRE_WHY_TRACE=1.
        if !ctx.bypass_visibility
            && let Err(e) = consult_why_trace_gate_pg(&candidate)
        {
            let reason = match &e {
                StoreError::PermissionDenied { reason, .. } => reason.clone(),
                other => other.to_string(),
            };
            return Err(ReflectError::HookVeto { reason, code: 403 });
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| ReflectError::Database(format!("begin reflect tx: {e}")))?;
        // #4210 sibling — the reflects_on INSERTs key-share every source through
        // the FK in caller order; take those locks first, ascending by id.
        let src_locks: Vec<_> = input
            .source_ids
            .iter()
            .map(|i| (i.as_str(), lock_order_4209::RowLock::KeyShare))
            .collect();
        lock_order_4209::lock_memories_in_id_order(&mut tx, &src_locks)
            .await
            .map_err(|e| ReflectError::Database(format!("lock reflect sources: {e}")))?;
        // #9185 (L-F, I-3) — a DERIVED write (admin write context naming the
        // principal it read as: the curator reflection pass) re-reads every
        // source under this tx with a SHARE lock, ascending by id like the
        // locks above, and refuses on drift through the SAME verifier the
        // sqlite funnel runs (`crate::storage::verify_derived_sources`).
        if let (true, Some(principal)) = (ctx.bypass_visibility, ctx.as_agent.as_deref()) {
            let mut ids: Vec<&str> = input.source_ids.iter().map(String::as_str).collect();
            ids.sort_unstable();
            let mut by_id = std::collections::HashMap::with_capacity(ids.len());
            for id in ids {
                let row = sqlx::query(&SQL_SELECT_MEMORY_ROW_BY_ID_FOR_SHARE)
                    .bind(id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| ReflectError::Database(format!("re-read reflect source: {e}")))?
                    .ok_or_else(|| ReflectError::SourceNotFound(id.to_string()))?;
                let fresh = Self::row_to_memory(&row)
                    .map_err(|e| ReflectError::Database(format!("re-read reflect source: {e}")))?;
                by_id.insert(id, fresh);
            }
            let fresh: Vec<Memory> = input
                .source_ids
                .iter()
                .filter_map(|id| by_id.remove(id.as_str()))
                .collect();
            ai_memory_sal::sal_reflect::verify_derived_sources(
                principal,
                &target_namespace,
                &input.metadata,
                &fresh,
            )?;
        }

        // APPEND-ONLY-SANCTIONED (#1823 G6 / #2948) — COW SUPERSEDE: probe the
        // existing (title, namespace) row's version BEFORE the reflection upsert
        // so a conflict-merge that overwrites durable content in place appends ONE
        // identity-only SUPERSEDE leaf below. `None` when the spine is OFF or on a
        // fresh INSERT. Same tx as the upsert.
        let prior_version = pg_probe_upsert_prior_version(&mut tx, &input.title, &target_namespace)
            .await
            .map_err(|e| ReflectError::Database(format!("probe reflect prior version: {e}")))?;

        // #1383 — extract the `mentioned_entity_id` denormalisation
        // from the candidate row (`metadata.entity_id` or `[entity:X]`
        // title marker, per `extract_mentioned_entity_id`). Pre-#1383
        // the postgres reflection insert dropped this column entirely
        // so `memory_persona_generate`'s `WHERE mentioned_entity_id = ?`
        // query returned zero reflections against the alice lan-parity
        // postgres-backed daemon — even when the caller correctly
        // passed `metadata.entity_id` through `memory_reflect`. SQLite
        // populates it at `src/storage/mod.rs:616`; this brings the
        // postgres adapter to parity.
        let mentioned_entity_id =
            ai_memory_core::models::sal_pure::extract_mentioned_entity_id(&candidate);

        // v0.9.0 G8 (#1825) — a reflection is a fresh genesis, so it stamps
        // its own content-id from the (plaintext) candidate identity. OMITTED
        // from the DO UPDATE SET below: a surviving upsert-merge row keeps its
        // own genesis cid.
        let reflect_cid = ai_memory_security::identity::cid::stamp_memory_cid(&candidate);
        // #2292 — at-rest content-seal on the reflection-synthesis funnel.
        // Pre-#2292 this INSERT bound `input.content` PLAINTEXT and omitted
        // `encrypted_envelope`, so a reflection's synthesized body persisted in
        // the clear under an enabled gate. Seal via `candidate` (its `content
        // == input.content`, its metadata carries the reflecting `agent_id`).
        // Content arm is unconditional → envelope moves with it. The seal
        // helper returns `StoreError`; map it into this funnel's `ReflectError`
        // (a seal failure is a backend-side integrity fault).
        // v1.0.0 #2383 (N1) — sealed to the identity the SURVIVING row RETAINS,
        // not the incoming writer: the `ON CONFLICT` arm keeps the existing row's
        // `agent_id` (#1784) while taking the incoming envelope, so an
        // incoming-keyed seal left the durable row unreadable. Same tx as the
        // upsert, so the pre-read + write are one atomic unit.
        // #3690 / #3695 — TITLE-SLOT ADMISSION for the reflection row (the
        // sqlite twin funnels through `storage::insert`, which probes the same
        // predicate): a hidden holder of the reflection's title is a typed,
        // unnamed refusal, never a merge into it.
        let _reflect_verdict = pg_title_slot_admission(
            &mut tx,
            &candidate,
            ai_memory_sal::sal_types::InsertConflictArm::Merge,
            pg_admission_viewer(ctx),
        )
        .await
        .map_err(|e| ReflectError::Database(e.to_string()))?;
        let reflect_seal = seal_content_for_upsert(&mut tx, &candidate)
            .await
            .map_err(|e| ReflectError::Database(e.to_string()))?;
        let (reflect_content, reflect_envelope) = (reflect_seal.content(), reflect_seal.envelope());
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_mem = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx)
                .await
                .map_err(|e| ReflectError::Database(e.to_string()))?;
            row_attest_pg::read_pg_memory_pre_image_in_tx(
                &mut tx,
                &candidate.id,
                &candidate.title,
                &candidate.namespace,
            )
            .await
            .map_err(|e| ReflectError::Database(e.to_string()))?
        } else {
            None
        };

        // Insert the reflection memory inside the tx.
        let actual_id: String = sqlx::query(
            &format!(
            "INSERT INTO memories (
                id, tier, namespace, title, content, tags, priority, confidence,
                source, access_count, created_at, updated_at, last_accessed_at,
                expires_at, metadata, reflection_depth, memory_kind, mentioned_entity_id,
                cid, cid_genesis, encrypted_envelope, kind_provenance,
                authority_origin, falsifiers
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NULL, NULL, $13, $14, $15, $16,
                      $17, $18, $19, $20, $21, $22)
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
                priority = EXCLUDED.priority,
                confidence = EXCLUDED.confidence,
                updated_at = EXCLUDED.updated_at,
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
                                   ELSE EXCLUDED.memory_kind END,
                -- #1383 — mirror the sqlite ON CONFLICT clause: preserve
                -- a previously-extracted attribution if EXCLUDED is NULL
                -- (e.g. a re-store that lost the metadata key by accident).
                mentioned_entity_id = COALESCE(EXCLUDED.mentioned_entity_id, memories.mentioned_entity_id),
                -- v1.0.0 #2393 (N12) — sqlite parity: the epistemic-typing
                -- provenance follows the incoming write when present, else
                -- keeps the stored marker (the `store()` COALESCE precedent).
                -- v1.0.0 #2394 — the epistemic-typing provenance FOLLOWS THE
                -- KIND THAT ACTUALLY WON (see the `store()` twin). The CASE
                -- mirrors THIS funnel's `memory_kind` CASE exactly — which,
                -- unlike every other pg funnel, carries no `persona` arm; that
                -- sqlite-parity gap is a separate residual and is deliberately
                -- NOT widened here.
                kind_provenance = CASE WHEN EXCLUDED.memory_kind = memories.memory_kind
                                            THEN COALESCE(EXCLUDED.kind_provenance, memories.kind_provenance)
                                       WHEN memories.memory_kind = 'reflection'
                                            THEN memories.kind_provenance
                                       ELSE EXCLUDED.kind_provenance END,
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
        .bind(&new_id)
        .bind(input.tier.as_str())
        .bind(&target_namespace)
        .bind(&input.title)
        // #2292 — sealed placeholder ("" under an enabled gate, else content).
        .bind(reflect_content)
        .bind(&tags_json)
        .bind(input.priority.clamp(1, 10))
        .bind(effective_confidence)
        .bind(&input.source)
        .bind(0_i64)
        .bind(created_at_dt)
        .bind(created_at_dt)
        // #10391 / #10397 — reflect is a LOCAL write funnel: drop any
        // caller-supplied `version_vector` and stamp this node at `reflect_clock`.
        .bind(local_derived_stamped_metadata(
            &metadata_value,
            None,
            reflect_clock,
            reflect_clock,
        ))
        .bind(new_depth_i32)
        .bind(ai_memory_core::models::MemoryKind::Reflection.as_str())
        .bind(mentioned_entity_id.as_deref())
        .bind(&reflect_cid.cid)
        .bind(&reflect_cid.genesis)
        // #2292 — sealed ciphertext envelope ($19); NULL when encryption off.
        .bind(reflect_envelope)
        // v1.0.0 #2393 (N12) — the v79/#1945 epistemic-typing provenance ($20).
        // The sqlite reflect twin routes through `insert_with_conflict` →
        // `storage::insert`, which binds this column, so omitting it here
        // landed NULL on postgres for every synthesized reflection.
        .bind(ai_memory_core::models::sal_pure::extract_kind_provenance(&candidate))
        .bind(candidate.authority_origin.as_str())
        .bind(
            serde_json::to_string(&candidate.falsifiers)
                .map_err(|e| ReflectError::Database(serialize_err(field_names::FALSIFIERS, e)))?,
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| ReflectError::Database(format!("insert reflection memory: {e}")))?
        // #3690 — no RETURNING row: the merge backstop fired on a HIDDEN
        // occupant that landed after the admission probe (typed, unnamed).
        .ok_or_else(|| ReflectError::Database(StoreError::Conflict { id: String::new() }.to_string()))?
        .try_get::<String, _>("id")
        .map_err(|e| ReflectError::Database(format!("read returned id: {e}")))?;

        // #2383 (N1) — invariant backstop, same tx: a non-NULL
        // `encrypted_envelope` MUST open under the row's persisted
        // `metadata.agent_id`. Repairs the concurrent-first-creation race the
        // pre-read cannot close under READ COMMITTED.
        reconcile_envelope_owner(&mut tx, &actual_id, &candidate.content, &reflect_seal)
            .await
            .map_err(|e| ReflectError::Database(e.to_string()))?;

        // v1.0.0 #2948 — record the COW SUPERSEDE when the reflection upsert
        // overwrote an existing row's durable content in place. `None` on a fresh
        // reflection (no prior row) or when the spine is OFF. Identity-only, same
        // tx; agent_id is the reflecting caller's provenance marker.
        if let Some(prior_version) = prior_version {
            pg_emit_revision_leaf_if_enabled(
                &mut tx,
                &actual_id,
                ai_memory_security::revisions::RecordKind::Supersede,
                Some(prior_version),
                &target_namespace,
                Some(ai_memory_core::models::sal_pure::memory_agent_id(
                    &candidate,
                ))
                .filter(|s| !s.is_empty()),
                &candidate.updated_at,
            )
            .await
            .map_err(|e| ReflectError::Database(format!("append reflect supersede leaf: {e}")))?;
        }

        // Write each `reflects_on` link inside the same tx.
        //
        // #3423 — SIGN the edge when a keypair is available, so the attestation
        // level of a reflection's provenance edges does not depend on which
        // backend served the write. Pre-#3423 this INSERT hardcoded
        // `'unsigned'` and never read `hooks.active_keypair`, while the SQLite
        // twin (`db::create_link_signed` via `storage::reflect`) signed the same
        // edges `self_signed` — so the identical `POST /api/v1/memory_reflect`
        // produced attested provenance on sqlite and unattested provenance on
        // postgres. The trait impl above has always threaded `signing_key` into
        // `hooks.active_keypair` and its docstring claimed the edges "land
        // `self_signed`"; the code simply never used it. A verifier walking a
        // federated hive saw the same logical edge as attested from one peer and
        // unattested from another, which is exactly the kind of divergence that
        // makes an attestation posture unenforceable.
        //
        // The pre-image is the SAME `SignableLink` CBOR the sqlite path and this
        // file's own `link_internal` sign, and the stamp is canonicalised
        // through #3422's `canonical_created_at_stamp` — the one fixpoint of the
        // sqlite and postgres `created_at` renderings — so the signature
        // re-derives from a readback on BOTH backends. Signing happens BEFORE
        // the INSERT so a CBOR/sign failure surfaces as a clean error instead of
        // a half-written row (same ordering as `db::create_link_signed`).
        // Truncate ONCE and use the same instant for the pre-image and the bind,
        // so the row's `TIMESTAMPTZ` (which keeps microseconds) and the signed
        // string are the same value rather than relying on the driver to round
        // the way the signer assumed.
        let edge_created_at_dt = truncate_to_microseconds(created_at_dt);
        let edge_created_at_str =
            ai_memory_security::identity::attest::canonical_created_at_stamp(edge_created_at_dt);
        let lineage_on = ai_memory_security::config::lineage_dag_enabled();
        let source_cid: Option<String> = if lineage_on {
            sqlx::query_scalar::<_, Option<String>>(SQL_SELECT_CID_BY_ID)
                .bind(&actual_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| ReflectError::Database(format!("read reflect source cid: {e}")))?
                .flatten()
        } else {
            None
        };
        for src_id in &input.source_ids {
            validate::validate_link(
                &actual_id,
                src_id,
                ai_memory_core::models::MemoryLinkRelation::ReflectsOn.as_str(),
            )
            .map_err(|e| ReflectError::Validation(e.to_string()))?;
            let target_cid: Option<String> = if lineage_on {
                sqlx::query_scalar::<_, Option<String>>(SQL_SELECT_CID_BY_ID)
                    .bind(src_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| ReflectError::Database(format!("read reflect target cid: {e}")))?
                    .flatten()
            } else {
                None
            };
            let (signature, attest_level, observed_by_col): (
                Option<Vec<u8>>,
                &'static str,
                Option<String>,
            ) = match hooks.active_keypair {
                Some(kp) if kp.can_sign() => {
                    let signable_v2 = ai_memory_security::identity::sign::SignableLinkV2 {
                        v1: ai_memory_security::identity::sign::SignableLink {
                            src_id: &actual_id,
                            dst_id: src_id,
                            relation: ai_memory_core::models::MemoryLinkRelation::ReflectsOn
                                .as_str(),
                            observed_by: Some(kp.agent_id.as_str()),
                            created_at: Some(edge_created_at_str.as_str()),
                            // The INSERT binds `created_at` to `valid_from` too, so
                            // the pre-image commits to the window the row carries.
                            valid_from: Some(edge_created_at_str.as_str()),
                            valid_until: None,
                        },
                        source_cid: source_cid.as_deref(),
                        target_cid: target_cid.as_deref(),
                    };
                    let sig = ai_memory_security::identity::sign::sign_link_v2(kp, &signable_v2)
                        .map_err(|e| {
                            ReflectError::Database(format!("sign reflects_on link: {e}"))
                        })?;
                    (
                        Some(sig),
                        ai_memory_core::models::AttestLevel::SelfSigned.as_str(),
                        Some(kp.agent_id.clone()),
                    )
                }
                _ => {
                    // #10830 (`S3-P2-4`) — fail closed on unsigned `reflects_on`
                    // edges when strict attestation (`AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1`
                    // / `asi-hard`) is enabled.
                    if ai_memory_security::identity::attest::global_strict_attestation_enabled() {
                        return Err(ReflectError::Validation(
                            ai_memory_security::identity::attest::ATTESTATION_REFUSED_UNSIGNED_SURFACE
                                .to_string(),
                        ));
                    }
                    (
                        None,
                        ai_memory_core::models::AttestLevel::Unsigned.as_str(),
                        None,
                    )
                }
            };
            // Inline a minimal `memory_links` INSERT — full
            // `link_internal` runs its own queries on the pool and
            // wouldn't share the tx. SQLite parity calls
            // `db::create_link` which uses the same connection; we
            // mirror that here with a `&mut tx` binding so a link
            // failure rolls back the memory insert.
            let link_ins = sqlx::query(
                "INSERT INTO memory_links \
                    (source_id, target_id, relation, created_at, valid_from, signature, \
                     attest_level, observed_by, source_cid, target_cid) \
                 VALUES ($1, $2, $3, $4, $4, $5, $6, $7, $8, $9) \
                 ON CONFLICT (source_id, target_id, relation) DO NOTHING",
            )
            .bind(&actual_id)
            .bind(src_id)
            .bind(ai_memory_core::models::MemoryLinkRelation::ReflectsOn.as_str())
            .bind(edge_created_at_dt)
            .bind(signature)
            .bind(attest_level)
            .bind(observed_by_col)
            .bind(source_cid.as_deref())
            .bind(target_cid.as_deref())
            .execute(&mut *tx)
            .await
            .map_err(|e| ReflectError::Database(format!("insert reflects_on link: {e}")))?;
            if link_ins.rows_affected() > 0
                && let Some(ref rt) = pg_ra_rt
            {
                row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                    rt,
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_MEMORY_LINKS,
                    None,
                    &[
                        &actual_id,
                        src_id.as_str(),
                        ai_memory_core::models::MemoryLinkRelation::ReflectsOn.as_str(),
                    ],
                )
                .await
                .map_err(|e| ReflectError::Database(e.to_string()))?;
            }
        }
        if let Some(ref rt) = pg_ra_rt {
            row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_old_mem,
                &[&actual_id],
            )
            .await
            .map_err(|e| ReflectError::Database(e.to_string()))?;
        }

        tx.commit()
            .await
            .map_err(|e| ReflectError::Database(format!("commit reflect tx: {e}")))?;

        let outcome = ai_memory_sal::sal_reflect::ReflectOutcome {
            id: actual_id,
            reflection_depth: new_depth_i32,
            reflects_on: input.source_ids.clone(),
            namespace: target_namespace,
        };
        // ─── 7. `post_reflect` hook (v0.7.0 Task 6/8) ───────────────
        //
        // Fires AFTER the transaction commits so the hook handler can
        // see a fully durable reflection memory + its links. Notify-
        // class — the return value is ignored.
        if let Some(post) = hooks.post_reflect.as_ref() {
            (post)(&outcome);
        }
        Ok(outcome)
    }
}
