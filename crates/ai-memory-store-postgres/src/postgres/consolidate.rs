// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// v0.9.0 G13-mem (#1859, COND 1) — the postgres half of the SINGLE
/// consolidate-leaf emission site. Appends EXACTLY ONE signed
/// `CONSOLIDATE` leaf for one merged-away source in the caller's open
/// transaction, gated on the SHARED predicate
/// [`crate::revisions::consolidate_leaf_enabled`] (append-only spine
/// AND/OR the lineage tombstone sub-flag) — DELIBERATELY decoupled from
/// the `append_only_enabled()`-gated [`pg_emit_revision_leaf_if_enabled`]
/// so the lineage acceptance invariant ("a CONSOLIDATE leaf is appended")
/// holds when `lineage_dag` is on and the append-only spine is off.
/// `db::consolidate` mirrors this via
/// [`crate::revisions::emit_consolidate_leaf`], so both backends land the
/// same one leaf per source under every flag combination.
pub(super) async fn pg_emit_consolidate_leaf_if_enabled(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    memory_id: &str,
    prior_version: Option<i64>,
    namespace: &str,
    agent_id: Option<&str>,
    created_at: &str,
) -> Result<(), sqlx::Error> {
    if !ai_memory_security::revisions::consolidate_leaf_enabled() {
        return Ok(());
    }
    let kind = ai_memory_security::revisions::RecordKind::Consolidate;
    let signable = ai_memory_security::revisions::revision_leaf_signing_body(
        memory_id,
        kind,
        prior_version,
        namespace,
        agent_id,
        created_at,
    );
    let signature = ai_memory_security::governance::daemon_signer::sign(
        ai_memory_security::governance::daemon_signer::DaemonDomain::RevisionLeaf,
        &signable,
    )
    .map(|(sig, _)| sig);
    let id = uuid::Uuid::new_v4().to_string();
    pg_append_revision_leaf_in_tx(
        tx,
        PgRevisionLeafInsert {
            id: &id,
            memory_id,
            kind,
            prior_version,
            namespace,
            agent_id,
            created_at,
            signature: signature.as_deref(),
        },
    )
    .await
}

impl PostgresStore {
    pub(super) async fn consolidate_with_expected_versions_inner(
        &self,
        ctx: &CallerContext,
        ids: &[String],
        title: &str,
        summary: &str,
        namespace: &str,
        tier: &Tier,
        source: &str,
        consolidator_agent_id: &str,
        expected_versions: Option<&[i64]>,
    ) -> StoreResult<String> {
        ai_memory_sal::validate_consolidation_input(ids, summary, expected_versions)?;
        self.gate_record_stop().await?;
        if ids.is_empty() {
            return Err(StoreError::InvalidInput {
                detail: "consolidate requires at least one source id".to_string(),
            });
        }
        // #3014 — a TENANT consolidate crosses the attestation posture like
        // `store` (sqlite `storage::consolidate` twin). consolidate presents no
        // caller signature, so under global-strict attestation it is REFUSED
        // (before any write). Substrate/curator consolidates
        // (`ctx.bypass_visibility`, the SAL `for_admin` ConsolidationPass) are
        // exempt, exactly like the SAL `store()` surface.
        if !ctx.bypass_visibility
            && ai_memory_security::identity::attest::global_strict_attestation_enabled()
        {
            return Err(StoreError::InvalidInput {
                detail: ai_memory_security::identity::attest::ATTESTATION_REFUSED_UNSIGNED_SURFACE
                    .to_string(),
            });
        }
        // #8443 (code M1) — a substrate pass writes the formed row under its
        // own id, so the owner hint for its fold is the NAMESPACE OWNER, never
        // that id. Resolved before the tx opens (pool read, not the tx). A read
        // fault is no owner: the fold then treats every non-writer author as
        // foreign (fail closed).
        let substrate_owner = if ctx.bypass_visibility {
            let resolved = match self.pg_resolve_namespace_owner(namespace).await {
                Ok(owner) => owner,
                Err(e) => {
                    ai_memory_security::role_grounding::warn_owner_lookup_failed(namespace, &e);
                    None
                }
            };
            ai_memory_security::role_grounding::substrate_owner_hint(resolved, namespace)
        } else {
            None
        };
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin consolidate tx", e))?;
        // #10732 + #4209 — fuse ascending bytewise `ORDER BY id COLLATE "C"
        // FOR UPDATE` lock acquisition with the single-query source fetch.
        let locked_sources = Self::consolidate_lock_and_fetch_sources(&mut tx, ids).await?;

        // The caller order is preserved below for metadata merging and
        // expected-version alignment; all rows are already locked in `COLLATE "C"` order.
        let mut max_priority: i32 = 5;
        let mut all_tags: Vec<String> = Vec::new();
        let mut all_citations: Vec<ai_memory_core::models::Citation> = Vec::new();
        let mut all_derived_from: Vec<String> = Vec::new();
        let mut total_access: i64 = 0;
        let mut merged_metadata = serde_json::Map::new();
        let mut source_agent_ids: Vec<String> = Vec::new();
        let mut source_metas: Vec<serde_json::Value> = Vec::new();
        let mut source_cids: Vec<Option<String>> = Vec::with_capacity(ids.len());
        let mut source_trust_tiers: Vec<ai_memory_security::trust::TrustTier> =
            Vec::with_capacity(ids.len());
        let mut min_confidence = ai_memory_core::models::DEFAULT_CONFIDENCE;
        let mut ordered_sources: Vec<&perf_10730_10732::ConsolidateSourceRow> =
            Vec::with_capacity(ids.len());

        // #10830 (`STD1-P1-2`) — probe any colliding live destination row in
        // `(title, namespace)` up front (same tx) so its `derived_from`,
        // `consolidated_from_agents`, and `citations` are unioned into the
        // summary and its pre-image is archived before overwrite.
        let colliding_dest: Option<(String, serde_json::Value, Option<String>)> =
            sqlx::query_as(&format!(
                "SELECT id, metadata, citations FROM memories \
                 WHERE title = $1 AND namespace = $2 AND {} \
                 FOR UPDATE",
                ai_memory_core::models::TITLE_SLOT_INDEX_PREDICATE
            ))
            .bind(title)
            .bind(namespace)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| to_store_err("probe consolidate colliding dest", e))?;
        if let Some((_, dest_meta, dest_cits_raw)) = colliding_dest.as_ref() {
            if let Some(cits) = dest_cits_raw
                .as_deref()
                .and_then(|s| serde_json::from_str::<Vec<ai_memory_core::models::Citation>>(s).ok())
            {
                for c in cits {
                    if !all_citations.contains(&c) {
                        all_citations.push(c);
                    }
                }
            }
            if let Some(obj) = dest_meta.as_object() {
                if let Some(items) = obj
                    .get(ai_memory_core::models::MemoryLinkRelation::DerivedFrom.as_str())
                    .and_then(serde_json::Value::as_array)
                {
                    for v in items {
                        if let Some(s) = v.as_str()
                            && !all_derived_from.iter().any(|x| x == s)
                        {
                            all_derived_from.push(s.to_string());
                        }
                    }
                }
                if let Some(items) = obj
                    .get(ai_memory_core::META_KEY_CONSOLIDATED_FROM_AGENTS)
                    .and_then(serde_json::Value::as_array)
                {
                    for v in items {
                        if let Some(s) = v.as_str()
                            && !source_agent_ids.iter().any(|x| x == s)
                        {
                            source_agent_ids.push(s.to_string());
                        }
                    }
                }
                if let Some(a) = obj
                    .get(ai_memory_core::META_KEY_AGENT_ID)
                    .and_then(serde_json::Value::as_str)
                    && !a.is_empty()
                    && !source_agent_ids.iter().any(|x| x == a)
                {
                    source_agent_ids.push(a.to_string());
                }
            }
        }

        for (index, id) in ids.iter().enumerate() {
            let Some(src) = locked_sources.get(id.as_str()) else {
                return Err(StoreError::NotFound { id: id.clone() });
            };
            // STD2-P1-4 (#10830) — enforce `lifecycle_state.is_recall_visible()`
            // before reading or merging any source row so quarantined,
            // contaminated, or tombstoned rows cannot be consolidated into a
            // fresh `Open` memory (parity with SQLite #7091).
            if !src.lifecycle_state.is_recall_visible() {
                return Err(StoreError::InvalidTransition {
                    detail: ai_memory_sal::sal_types::consolidate_source_hidden(id).to_string(),
                });
            }
            if let Some(versions) = expected_versions
                && versions[index] != src.version
            {
                return Err(ai_memory_sal::consolidation_version_conflict(
                    id,
                    versions[index],
                    src.version,
                ));
            }
            ordered_sources.push(src);
            source_cids.push(src.cid.clone());
            max_priority = max_priority.max(src.priority);
            min_confidence = min_confidence.min(src.confidence);
            total_access = total_access.saturating_add(src.access_count);
            all_tags.extend(src.tags.iter().cloned());
            for c in &src.citations {
                if !all_citations.contains(c) {
                    all_citations.push(c.clone());
                }
            }
            source_trust_tiers.push(ai_memory_security::trust::TrustTier::of_metadata(
                &src.metadata,
            ));
            // #8443 — fold the content principal over every source (sqlite twin).
            source_metas.push(src.metadata.clone());
            if let serde_json::Value::Object(map) = &src.metadata {
                for (k, v) in map {
                    if k == ai_memory_security::role_grounding::META_CONTENT_PRINCIPAL {
                        continue;
                    }
                    if k == "agent_id" {
                        if let serde_json::Value::String(aid) = v
                            && !source_agent_ids.contains(aid)
                        {
                            source_agent_ids.push(aid.clone());
                        }
                        continue;
                    }
                    if k == ai_memory_core::models::MemoryLinkRelation::DerivedFrom.as_str() {
                        if let Some(items) = v.as_array() {
                            for item in items {
                                if let Some(s) = item.as_str()
                                    && !all_derived_from.iter().any(|x| x == s)
                                {
                                    all_derived_from.push(s.to_string());
                                }
                            }
                        }
                        continue;
                    }
                    if k == ai_memory_core::META_KEY_CONSOLIDATED_FROM_AGENTS {
                        if let Some(items) = v.as_array() {
                            for item in items {
                                if let Some(s) = item.as_str()
                                    && !source_agent_ids.iter().any(|x| x == s)
                                {
                                    source_agent_ids.push(s.to_string());
                                }
                            }
                        }
                        continue;
                    }
                    if ai_memory_security::identity::attest::is_source_attestation_key(k)
                        || k == ai_memory_core::models::config_section_types::CORROBORATION_METADATA_KEY
                    {
                        continue;
                    }
                    merged_metadata.insert(k.clone(), v.clone());
                }
            }
        }

        all_tags.sort();
        all_tags.dedup();

        for id in ids {
            if !all_derived_from.iter().any(|x| x == id) {
                all_derived_from.push(id.clone());
            }
        }
        merged_metadata.insert(
            ai_memory_core::models::MemoryLinkRelation::DerivedFrom
                .as_str()
                .to_string(),
            serde_json::Value::Array(
                all_derived_from
                    .into_iter()
                    .map(serde_json::Value::String)
                    .collect(),
            ),
        );
        merged_metadata.insert(
            "agent_id".to_string(),
            serde_json::Value::String(consolidator_agent_id.to_string()),
        );
        // #8443 — folded content principal (sqlite `storage::consolidate` twin).
        let source_refs: Vec<&serde_json::Value> = source_metas.iter().collect();
        let folded = if ctx.bypass_visibility {
            ai_memory_security::role_grounding::fold_metadata_with(
                &source_refs,
                substrate_owner.as_deref(),
                Some(consolidator_agent_id),
            )
        } else {
            ai_memory_security::role_grounding::fold_metadata(
                &source_refs,
                Some(consolidator_agent_id),
            )
        };
        if let Some(folded) = folded {
            merged_metadata.insert(
                ai_memory_security::role_grounding::META_CONTENT_PRINCIPAL.to_string(),
                serde_json::Value::String(folded.as_str().to_string()),
            );
        }
        if !source_agent_ids.is_empty() {
            merged_metadata.insert(
                "consolidated_from_agents".to_string(),
                serde_json::Value::Array(
                    source_agent_ids
                        .into_iter()
                        .map(serde_json::Value::String)
                        .collect(),
                ),
            );
        }
        // v0.9.0 G13-mem (#1859) — record the sources' content-ids on the
        // result's `metadata.derived_from_cids` (parallel to the id-array
        // `derived_from`), mirroring `db::consolidate`. COND 2: advisory
        // best-effort anchor — the UUID array stays authoritative.
        if ai_memory_security::config::lineage_dag_enabled() {
            let cids: Vec<serde_json::Value> = source_cids
                .iter()
                .filter_map(|cid| cid.clone().map(serde_json::Value::String))
                .collect();
            merged_metadata.insert(
                "derived_from_cids".to_string(),
                serde_json::Value::Array(cids),
            );
            // v1.0.0 R20 (#1958) — min-propagation (sqlite `consolidate`
            // twin): bound the derived record's effective trust tier by the
            // minimum over its sources so a low-trust input cannot be
            // laundered into the `confidence = 1.0` consolidated summary.
            let propagated =
                ai_memory_security::trust::TrustTier::min_over(source_trust_tiers.iter().copied());
            merged_metadata.insert(
                ai_memory_security::trust::PROPAGATED_TRUST_KEY.to_string(),
                serde_json::Value::String(propagated.as_str().to_string()),
            );
        }
        let mut merged_metadata_value = serde_json::Value::Object(merged_metadata);
        // #8532 — re-owned by the consolidator: drop to `claimed` and strip
        // any source attestation, substrate and tenant alike (sqlite twin).
        ai_memory_security::identity::attest::reset_for_reowned_row(
            &mut merged_metadata_value,
            Some(consolidator_agent_id),
            &ai_memory_security::identity::attest::ReownProvenance {
                kind: ai_memory_security::identity::attest::ReownKind::Consolidate,
                source_id: ids.first().map_or("", String::as_str),
                source_owner: None,
            },
        );
        // #2121 (supersedes the #2110/#2113 unconditional stamp) — the
        // consolidated summary is VERBATIM caller content on the tenant
        // surfaces, so the substrate why_trace is recorded ONLY for the
        // authenticated internal origin (`ctx.bypass_visibility` — the
        // curator `ConsolidationPass` runs `for_admin`). A tenant consolidate
        // is gated below: merged metadata inheriting a source's why_trace
        // clears it; a why_trace-less one is REFUSED under enforce (postgres
        // parity with the sqlite `consolidate` keying).
        if ctx.bypass_visibility {
            ai_memory_core::models::sal_pure::stamp_substrate_why_trace(&mut merged_metadata_value);
        }

        let new_id = uuid::Uuid::new_v4().to_string();
        // #10830 (`DATA-P2-14`) — route consolidation write clock through
        // `PgWriteClock::now()?` for microsecond-truncated parity with every
        // other PG write funnel.
        let now_clock = PgWriteClock::now()?;
        let now = now_clock.instant();
        let now_rfc = now_clock.0.canonical();
        let candidate = Memory {
            id: new_id.clone(),
            tier: tier.clone(),
            namespace: namespace.to_string(),
            title: title.to_string(),
            content: summary.to_string(),
            tags: all_tags.clone(),
            priority: max_priority,
            // v1.0.0 #2935 — min(source confidences), not a hardcoded 1.0.
            confidence: min_confidence,
            source: source.to_string(),
            access_count: total_access,
            created_at: now_rfc.clone(),
            updated_at: now_rfc,
            last_accessed_at: None,
            expires_at: None,
            metadata: merged_metadata_value.clone(),
            reflection_depth: 0,
            // v1.0.0 #2935 — a consolidation is a DERIVED synthesis, not a
            // first-hand Observation. Stamped `Claim` per the 5-agent crossroads
            // vote (4d3ea1c5); backend-parity with the sqlite consolidate builder.
            memory_kind: ai_memory_core::models::MemoryKind::Claim,
            entity_id: None,
            persona_version: None,
            citations: all_citations.clone(),
            source_uri: None,
            source_span: None,
            // #1633 / #2935 — engine-DERIVED confidence (now min over the
            // source confidences, no longer a hardcoded 1.0) ⇒ honest
            // provenance is CuratorDerived (the #1242 audit-honesty invariant);
            // sqlite twin stamped the same in storage::consolidate.
            confidence_source: ai_memory_core::models::ConfidenceSource::CuratorDerived,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: ai_memory_core::models::default_memory_version(),
            lifecycle_state: ai_memory_core::models::LifecycleState::Open,
            cid: None,
            valid_from: None,
            valid_until: None,
            authority_origin: ai_memory_core::models::AuthorityOrigin::propagate_derived(
                ai_memory_core::models::AuthorityOrigin::AgentInference,
                ordered_sources.iter().map(|s| s.authority_origin),
            ),
            falsifiers: Vec::new(),
        };
        // STD2-P1-6 (#10830) — run origin-blind storage redaction on the
        // consolidated candidate row (refusing residual hits) so Redact mode
        // never persists raw credentials through PG `consolidate`.
        let candidate = screen_storage_memory(&candidate)?.unwrap_or(candidate);
        let title = candidate.title.as_str();
        let tags_value =
            serde_json::to_value(&candidate.tags).map_err(|e| StoreError::IntegrityFailed {
                detail: format!("serialize consolidated tags: {e}"),
            })?;
        let citations_json = serde_json::to_string(&candidate.citations).map_err(|e| {
            StoreError::IntegrityFailed {
                detail: format!("serialize consolidated citations: {e}"),
            }
        })?;
        let merged_metadata_value = candidate.metadata.clone();
        consult_governance_pre_write_pg(&candidate)?;
        // #2121 — TRACT covenant clause 1 gate on the pg consolidate funnel
        // (raw INSERT below bypasses the `PostgresStore::store` gate).
        // Unconditional defense-in-depth: a substrate-origin candidate was
        // stamped above and passes trivially; a tenant candidate passes only
        // when the merged metadata carries a why_trace (caller-supplied or
        // inherited from a source), else REFUSED under enforce.
        consult_why_trace_gate_pg(&candidate)?;

        // Plan C R4 / R5 cert finding: the prior implementation was a plain
        // INSERT that exploded with `duplicate key value violates unique
        // constraint "memories_title_ns_uidx"` when an operator re-ran a
        // consolidate at the same (title, namespace) — common during
        // repeat cert runs against the same persistent postgres database.
        // The scenario reads `consolidated_id` out of the response, so we
        // must always return a real id; ON CONFLICT (title, namespace) DO
        // UPDATE re-uses the existing row's id and updates the content +
        // tags + metadata in place, matching the upsert contract of every
        // other insert site in this adapter. `RETURNING id` yields the
        // existing id on update so the caller sees a single canonical
        // memory at that (title, namespace).
        // #1630 (#1466 class) — consolidate mints a fresh memory via this
        // raw INSERT, so it must carry the tier-default expiry too ($11 =
        // `candidate.effective_expires_at()`); otherwise a consolidated
        // mid/short row landed NULL `expires_at` on postgres (immortal,
        // never GC-reaped) while the sqlite twin
        // (`src/storage/mod.rs::consolidate`) backfilled it. Long-tier
        // consolidations keep NULL (long has no TTL). The UPSERT branch
        // intentionally has no `expires_at` SET clause (keep the existing
        // row's expiry — same convention as `reflection_depth` below).
        // v0.9.0 G8 (#1825) — a consolidated memory is a fresh genesis, so it
        // mints its own content-id from the (plaintext) summary + candidate
        // identity (mirrors the sqlite `storage::consolidate` stamp). OMITTED
        // from the DO UPDATE SET below: a surviving upsert-merge row keeps its
        // own genesis cid.
        let consolidate_cid = ai_memory_security::identity::cid::stamp_memory_cid(&candidate);
        // #2292 — at-rest content-seal on the consolidation funnel (the
        // consolidated `summary` is the derived content). Pre-#2292 this INSERT
        // bound `summary` PLAINTEXT and omitted `encrypted_envelope`, so a
        // curator consolidation persisted plaintext under an enabled gate.
        // Seal via `candidate` (its `content == summary`, its metadata carries
        // the consolidator `agent_id`). Content arm is unconditional →
        // envelope moves with it unconditionally on the ON CONFLICT arm.
        // v1.0.0 #2383 (N1) — sealed to the identity the SURVIVING row RETAINS,
        // not the incoming writer: the `ON CONFLICT` arm keeps the existing row's
        // `agent_id` (#1784) while taking the incoming envelope, so an
        // incoming-keyed seal left the durable row unreadable. Same tx as the
        // upsert, so the pre-read + write are one atomic unit.
        // APPEND-ONLY-SANCTIONED (#1823 G6 / #2948) — COW SUPERSEDE on the
        // DESTINATION row: re-consolidating at an existing (title, namespace)
        // overwrites that row's durable content in place via the `content =
        // EXCLUDED.content` ON CONFLICT arm below. Probe its version BEFORE the
        // upsert so we can append ONE identity-only SUPERSEDE leaf for the
        // destination memory_id — DISTINCT from the per-SOURCE CONSOLIDATE leaves
        // (different memory_id, so no double count). `None` on a fresh consolidate
        // (no prior row) or when the spine is OFF. Same tx.
        let dest_prior_version = pg_probe_upsert_prior_version(&mut tx, title, namespace)
            .await
            .map_err(|e| to_store_err("probe consolidate dest prior version", e))?;
        // #3690 / #3695 — TITLE-SLOT ADMISSION for the summary row: a hidden
        // holder of the summary's title refuses the consolidation typed and
        // unnamed BEFORE any source is tombstoned or deleted.
        let _consolidate_verdict = pg_title_slot_admission(
            &mut tx,
            &candidate,
            ai_memory_sal::sal_types::InsertConflictArm::Merge,
            pg_admission_viewer(ctx),
        )
        .await?;
        // #10830 (`STD1-P1-2`) — archive any colliding live destination row
        // BEFORE the upsert overwrites it in place so prior content remains
        // recoverable in `archived_memories` (`archive_reason = 'consolidate'`).
        // Route through the shared #9178 snapshot helper (`pg_replace_archive_snapshot_in_tx`).
        let pg_ra_rt = self.row_attest_runtime();
        let (ra_old_dest_mem, ra_old_dest_arch) = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let old_m =
                row_attest_pg::read_pg_memory_pre_image_in_tx(&mut tx, &new_id, title, namespace)
                    .await?;
            let old_a = if let Some((dest_id, _, _)) = colliding_dest.as_ref() {
                row_attest_pg::read_pg_row_by_text_pk_in_tx(
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_ARCHIVED_MEMORIES,
                    &[dest_id.as_str()],
                )
                .await?
            } else {
                None
            };
            (old_m, old_a)
        } else {
            (None, None)
        };
        if let Some((dest_id, _, _)) = colliding_dest.as_ref() {
            pg_replace_archive_snapshot_in_tx(
                &mut tx,
                dest_id,
                ai_memory_core::models::field_names::ARCHIVE_REASON_CONSOLIDATE,
                "consolidate pre-overwrite dest",
            )
            .await?;
            if let Some(ref rt) = pg_ra_rt {
                row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                    rt,
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_ARCHIVED_MEMORIES,
                    ra_old_dest_arch,
                    &[dest_id.as_str()],
                )
                .await?;
            }
        }
        let consolidate_seal = seal_content_for_upsert(&mut tx, &candidate).await?;
        let (consolidate_content, consolidate_envelope) =
            (consolidate_seal.content(), consolidate_seal.envelope());
        let (inserted_id, new_row_cid): (String, Option<String>) = sqlx::query_as(
            &format!(
            "INSERT INTO memories (
                id, tier, namespace, title, content, tags, priority, confidence,
                source, access_count, created_at, updated_at, expires_at, metadata,
                confidence_source, cid, cid_genesis, encrypted_envelope,
                memory_kind, citations, authority_origin, falsifiers
            -- v1.0.0 #2935 — `confidence` binds $17 (min over the source
            -- confidences, captured above), NOT the former hardcoded 1.0; the
            -- ON CONFLICT arm's `confidence = EXCLUDED.confidence` re-uses it.
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $17, $8, $9, $10, $10, $11, $12, $13, $14, $15, $16, $18, $19, $20, $21)
            {conflict_target} DO UPDATE SET
                tier = CASE
                    WHEN tier_rank(EXCLUDED.tier) >= tier_rank(memories.tier)
                        THEN EXCLUDED.tier
                    ELSE memories.tier
                END,
                -- #7557 — a long-tier result never expires (GC deletes on
                -- `expires_at < now`); otherwise the later expiry wins. Mirrors
                -- the sqlite arm in `storage::consolidate_dest`.
                expires_at = CASE
                    WHEN EXCLUDED.tier = 'long' OR memories.tier = 'long' THEN NULL
                    ELSE GREATEST(EXCLUDED.expires_at, memories.expires_at)
                END,
                version = memories.version + 1,
                content = EXCLUDED.content,
                -- #8907 / #8948 — a merge that changed the document drops the old vector.
                {PG_UPSERT_EMBEDDING_CLEAR},
                -- #2292 — content + envelope move together (store() parity).
                encrypted_envelope = EXCLUDED.encrypted_envelope,
                tags = EXCLUDED.tags,
                priority = EXCLUDED.priority,
                confidence = EXCLUDED.confidence,
                -- v1.0.0 #2935 — derived kind (Claim) moves on re-consolidation.
                memory_kind = EXCLUDED.memory_kind,
                citations = EXCLUDED.citations,
                {PG_UPSERT_AUTHORITY_ORIGIN_JOIN},
                falsifiers = EXCLUDED.falsifiers,
                source = EXCLUDED.source,
                access_count = EXCLUDED.access_count,
                updated_at = EXCLUDED.updated_at,
                metadata = (((EXCLUDED.metadata || (
                    -- #1784 — preserve immutable provenance keys (agent_id +
                    -- consolidation derived_from / consolidated_from_agents)
                    -- from the existing row (existing-wins) so a re-consolidation
                    -- onto a colliding (title, namespace) can't drop provenance.
                    SELECT COALESCE(jsonb_object_agg(prov.k, prov.v), '{{}}'::jsonb)
                    FROM jsonb_each(memories.metadata) AS prov(k, v)
                    -- #2941 — reserved set, lockstep-gated on crate::RESERVED_UPSERT_METADATA_KEYS.
                    WHERE prov.k IN ('agent_id', 'derived_from', 'consolidated_from_agents', 'content_principal', 'agent_pubkey', 'pubkey_bound_at')
                )) || jsonb_strip_nulls(jsonb_build_object(
                    'derived_from', EXCLUDED.metadata->'derived_from',
                    'consolidated_from_agents', EXCLUDED.metadata->'consolidated_from_agents'
                ))) {unstamped_owner_drop})
                -- reflection_depth intentionally not surfaced here: the
                -- consolidate path mints a fresh memory and the DB column
                -- DEFAULT 0 applies. The UPSERT branch preserves the
                -- existing row's reflection_depth (no SET clause = keep).
                -- v0.9.0 G8 (#1825) — cid/cid_genesis likewise OMITTED from
                -- DO UPDATE SET: surviving row keeps its genesis.
            {merge_backstop}
            RETURNING id, cid",
            conflict_target = ai_memory_core::models::TITLE_SLOT_CONFLICT_TARGET,
            merge_backstop = ai_memory_core::models::title_slot_merge_backstop("memories"),
            unstamped_owner_drop =
                ai_memory_security::identity::owner_stamp::pg_upsert_unstamped_owner_drop(
                    ai_memory_security::identity::owner_stamp::UPSERT_SURVIVING_METADATA_COL,
                ),
        )
        )
        .bind(&new_id)
        .bind(tier.as_str())
        .bind(namespace)
        .bind(title)
        // #2292 — sealed placeholder ("" under an enabled gate, else summary).
        .bind(consolidate_content)
        .bind(&tags_value)
        .bind(max_priority)
        .bind(source)
        .bind(total_access)
        .bind(now)
        // #1630 — tier-default expiry backfill (mid/short → created_at +
        // tier TTL; long → NULL). `candidate.created_at == now` so the
        // backfill anchors on the same instant as the $10 bind.
        .bind(parse_rfc3339_opt(
            candidate.effective_expires_at().as_deref(),
        ))
        .bind(&merged_metadata_value)
        // #1633 / #2935 — $13: honest engine provenance for the DERIVED
        // (min-propagated) confidence.
        .bind(candidate.confidence_source.as_str())
        .bind(&consolidate_cid.cid)
        .bind(&consolidate_cid.genesis)
        // #2292 — sealed ciphertext envelope ($16); NULL when encryption off.
        .bind(consolidate_envelope)
        // v1.0.0 #2935 — $17: min(source confidences).
        .bind(min_confidence)
        // v1.0.0 #2935 — $18: derived kind (Claim, vote 4d3ea1c5); the pre-fix
        // INSERT omitted memory_kind so the row fell to the schema default.
        .bind(candidate.memory_kind.as_str())
        // #10830 (`STD1-P1-2`) — $19: unioned source + colliding-dest citations.
        .bind(&citations_json)
        // v1.1.0 (#10838, #10835) — $20/$21: sticky authority_origin + falsifiers.
        .bind(candidate.authority_origin.as_str())
        .bind(
            serde_json::to_string(&candidate.falsifiers).map_err(|e| {
                StoreError::IntegrityFailed {
                    detail: serialize_err(field_names::FALSIFIERS, e),
                }
            })?,
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| to_store_err("consolidate upsert", e))?
        // #3690 — no RETURNING row: the merge backstop fired on a HIDDEN
        // occupant that landed after the admission probe (typed, unnamed).
        .ok_or_else(|| StoreError::Conflict { id: String::new() })?;
        // #2383 (N1) — invariant backstop, same tx: a non-NULL
        // `encrypted_envelope` MUST open under the row's persisted
        // `metadata.agent_id`. Repairs the concurrent-first-creation race the
        // pre-read cannot close under READ COMMITTED.
        reconcile_envelope_owner(&mut tx, &inserted_id, &candidate.content, &consolidate_seal)
            .await?;
        let new_id = inserted_id;
        if let Some(ref rt) = pg_ra_rt {
            row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_old_dest_mem,
                &[&new_id],
            )
            .await?;
        }

        // v1.0.0 #2948 — the destination in-place content overwrite is a COW
        // SUPERSEDE distinct from the per-source CONSOLIDATE leaves below. Emit
        // ONE identity-only SUPERSEDE leaf for the destination row ONLY when a
        // prior row existed (a re-consolidate overwrote it in place); a fresh
        // consolidate leaves `dest_prior_version` None. Same tx; agent_id is the
        // consolidator's provenance marker (matching the CONSOLIDATE leaves).
        if let Some(prior_version) = dest_prior_version {
            pg_emit_revision_leaf_if_enabled(
                &mut tx,
                &new_id,
                ai_memory_security::revisions::RecordKind::Supersede,
                Some(prior_version),
                namespace,
                Some(consolidator_agent_id).filter(|s| !s.is_empty()),
                &candidate.updated_at,
            )
            .await
            .map_err(|e| to_store_err("append consolidate dest supersede leaf", e))?;
        }

        // #10732 — `new_row_cid` already returned by `RETURNING id, cid` above.
        // Skip the destination row if a caller re-included it in `ids` (Plan C R6).
        let non_self_sources: Vec<&perf_10730_10732::ConsolidateSourceRow> = ordered_sources
            .into_iter()
            .filter(|src| src.id != new_id)
            .collect();
        let mut sever_anchor = ai_memory_security::governance::audit::PendingAuditAnchor::none();
        let link_audit_anchor =
            if ai_memory_security::config::consolidate_tombstone_sources_enabled() {
                let batch = perf_10730_10732::ConsolidateTombstoneBatch {
                    new_id: &new_id,
                    new_row_cid: new_row_cid.as_deref(),
                    consolidator_agent_id,
                    now,
                    sources: &non_self_sources,
                };
                self.consolidate_tombstone_sources_batch_in_tx(&mut tx, &batch)
                    .await?
            } else {
                for src in &non_self_sources {
                    if ai_memory_security::revisions::consolidate_leaf_enabled() {
                        let leaf_ts = PgWriteClock::now()?.0.canonical();
                        pg_emit_consolidate_leaf_if_enabled(
                            &mut tx,
                            &src.id,
                            Some(src.version),
                            &src.namespace,
                            Some(consolidator_agent_id),
                            &leaf_ts,
                        )
                        .await
                        .map_err(|e| to_store_err("append consolidate revision leaf", e))?;
                    }
                    let severed = self
                        .archive_consolidate_source_in_tx(&mut tx, &src.id)
                        .await?;
                    sever_anchor = sever_anchor.merge(severed);
                }
                ai_memory_security::governance::audit::PendingAuditAnchor::none()
            };

        crate::postgres::pg_commit_and_emit(tx, link_audit_anchor.merge(sever_anchor))
            .await
            .map_err(|e| to_store_err("consolidate commit", e))?;
        Ok(new_id)
    }
}
