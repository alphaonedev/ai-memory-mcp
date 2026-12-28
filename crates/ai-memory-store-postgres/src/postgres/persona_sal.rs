// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10830 (`NHI-P1-4`) — PostgreSQL SAL implementation of persona lookup,
//! reflection-pool loading (excluding contradicted sources and prioritizing
//! `agent_attested` / `established`), and atomic persona persistence.

use sha2::{Digest, Sha256};

use super::{
    MEMORY_READ_COLUMNS, PgSignedEventInsert, PostgresStore,
    pg_append_signed_event_with_chain_in_tx, pg_commit_and_emit, to_store_err,
};
use ai_memory_core::models::{Memory, MemoryLinkRelation};
use ai_memory_sal::{CallerContext, StoreError, StoreResult};

impl PostgresStore {
    pub(super) async fn get_latest_persona_memory_inner(
        &self,
        ctx: &CallerContext,
        entity_id: &str,
        namespace: &str,
    ) -> StoreResult<Option<Memory>> {
        let lifecycle_vis = ai_memory_core::models::lifecycle_visible_clause("");
        let sql = format!(
            "SELECT {MEMORY_READ_COLUMNS}
             FROM memories
             WHERE memory_kind = 'persona'
               AND entity_id = $1
               AND namespace = $2
               {lifecycle_vis}
             ORDER BY COALESCE(persona_version, 0) DESC, created_at DESC
             LIMIT 1"
        );
        let row = sqlx::query(&sql)
            .bind(entity_id)
            .bind(namespace)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("get_latest_persona_memory", e))?;
        let Some(r) = row else {
            return Ok(None);
        };
        let mem = Self::row_to_memory(&r)?;
        if !mem.lifecycle_state.is_recall_visible() {
            return Ok(None);
        }
        if !ctx.bypass_visibility
            && !ai_memory_core::visibility::is_readable_on_query(
                &mem,
                Some(ctx.effective_principal()),
                Some(mem.namespace.as_str()),
            )
        {
            return Ok(None);
        }
        Ok(Some(mem))
    }

    pub(super) async fn next_persona_version_inner(
        &self,
        entity_id: &str,
        namespace: &str,
    ) -> StoreResult<i32> {
        let max_ver: i32 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(persona_version), 0)
             FROM memories
             WHERE memory_kind = 'persona'
               AND entity_id = $1
               AND namespace = $2",
        )
        .bind(entity_id)
        .bind(namespace)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("next_persona_version", e))?;
        Ok(max_ver + 1)
    }

    pub(super) async fn load_reflections_for_entity_inner(
        &self,
        entity_id: &str,
        namespace: Option<&str>,
        limit: usize,
        reader: Option<&str>,
    ) -> StoreResult<Vec<Memory>> {
        let lifecycle_vis = ai_memory_core::models::lifecycle_visible_clause("");
        let sql_cap: i64 = match reader {
            None => i64::try_from(limit).unwrap_or(i64::MAX),
            Some(_) => i64::try_from(limit.saturating_mul(16).max(256)).unwrap_or(i64::MAX),
        };
        let rows = if let Some(ns) = namespace {
            let sql = format!(
                "SELECT {MEMORY_READ_COLUMNS}
                 FROM memories
                 WHERE namespace = $1
                   AND memory_kind = 'reflection'
                   AND mentioned_entity_id = $2
                   {lifecycle_vis}
                   AND NOT EXISTS (
                       SELECT 1
                       FROM memory_links ml
                       JOIN memories other
                         ON other.id = CASE WHEN ml.source_id = memories.id THEN ml.target_id ELSE ml.source_id END
                       WHERE (ml.source_id = memories.id OR ml.target_id = memories.id)
                         AND ml.relation = 'contradicts'
                         AND (ml.valid_until IS NULL OR ml.valid_until > NOW())
                         AND other.lifecycle_state NOT IN ('tombstoned', 'quarantined', 'contaminated')
                   )
                 ORDER BY
                   CASE WHEN metadata->>'attest_level' = 'agent_attested' THEN 1 ELSE 0 END DESC,
                   CASE WHEN metadata->'corroboration'->>'status' = 'established' THEN 1 ELSE 0 END DESC,
                   priority DESC,
                   created_at DESC
                 LIMIT $3"
            );
            sqlx::query(&sql)
                .bind(ns)
                .bind(entity_id)
                .bind(sql_cap)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| to_store_err("load_reflections_for_entity", e))?
        } else {
            let sql = format!(
                "SELECT {MEMORY_READ_COLUMNS}
                 FROM memories
                 WHERE memory_kind = 'reflection'
                   AND mentioned_entity_id = $1
                   {lifecycle_vis}
                   AND NOT EXISTS (
                       SELECT 1
                       FROM memory_links ml
                       JOIN memories other
                         ON other.id = CASE WHEN ml.source_id = memories.id THEN ml.target_id ELSE ml.source_id END
                       WHERE (ml.source_id = memories.id OR ml.target_id = memories.id)
                         AND ml.relation = 'contradicts'
                         AND (ml.valid_until IS NULL OR ml.valid_until > NOW())
                         AND other.lifecycle_state NOT IN ('tombstoned', 'quarantined', 'contaminated')
                   )
                 ORDER BY
                   CASE WHEN metadata->>'attest_level' = 'agent_attested' THEN 1 ELSE 0 END DESC,
                   CASE WHEN metadata->'corroboration'->>'status' = 'established' THEN 1 ELSE 0 END DESC,
                   priority DESC,
                   created_at DESC
                 LIMIT $2"
            );
            sqlx::query(&sql)
                .bind(entity_id)
                .bind(sql_cap)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| to_store_err("load_reflections_for_entity_any_ns", e))?
        };

        let mut out = Vec::with_capacity(limit.min(rows.len()));
        for row in &rows {
            if out.len() >= limit {
                break;
            }
            let mem = Self::row_to_memory(row)?;
            if ai_memory_core::visibility::admit_derived_source(
                &mem,
                reader,
                ai_memory_core::visibility::DerivedSourceUse::Read,
            )
            .is_ok()
            {
                out.push(mem);
            }
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn persist_persona_atomic_inner(
        &self,
        persona_mem: &Memory,
        source_ids: &[String],
        agent_id: &str,
        signature: Option<&[u8]>,
        attest_level: &str,
        signer: Option<&ai_memory_security::identity::keypair::AgentKeypair>,
    ) -> StoreResult<String> {
        self.gate_record_stop().await?;
        let now = chrono::Utc::now();
        let created_dt = chrono::DateTime::parse_from_rfc3339(&persona_mem.created_at)
            .map(|d| d.with_timezone(&chrono::Utc))
            .unwrap_or(now);
        let tags_json =
            serde_json::to_value(&persona_mem.tags).map_err(|e| StoreError::IntegrityFailed {
                detail: format!("serialize persona tags: {e}"),
            })?;
        let mut metadata = persona_mem.metadata.clone();
        if let Some(obj) = metadata.as_object_mut() {
            obj.entry("why_trace".to_string())
                .or_insert_with(|| serde_json::json!("substrate:persona_generated"));
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("persist_persona_atomic begin", e))?;
        let pg_ra_rt = self.row_attest_runtime();
        if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
        }

        let persona_id: String = sqlx::query_scalar(
            "INSERT INTO memories (
                id, tier, namespace, title, content, tags, priority, confidence,
                source, access_count, created_at, updated_at, metadata,
                reflection_depth, memory_kind, entity_id, persona_version,
                confidence_source, lifecycle_state, kind_provenance
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8,
                $9, 0, $10, $10, $11,
                0, 'persona', $12, $13,
                $14, 'open', $15
            ) RETURNING id",
        )
        .bind(&persona_mem.id)
        .bind(persona_mem.tier.as_str())
        .bind(&persona_mem.namespace)
        .bind(&persona_mem.title)
        .bind(&persona_mem.content)
        .bind(&tags_json)
        .bind(persona_mem.priority.clamp(1, 10))
        .bind(persona_mem.confidence.clamp(0.0, 1.0))
        .bind(&persona_mem.source)
        .bind(created_dt)
        .bind(&metadata)
        .bind(persona_mem.entity_id.as_deref())
        .bind(persona_mem.persona_version)
        .bind(persona_mem.confidence_source.as_str())
        .bind(ai_memory_core::models::sal_pure::extract_kind_provenance(
            persona_mem,
        ))
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| to_store_err("persist_persona_atomic insert memory", e))?;
        if let Some(ref rt) = pg_ra_rt {
            super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                None,
                &[&persona_id],
            )
            .await?;
        }

        let rel = MemoryLinkRelation::DerivedFrom.as_str();
        let edge_created_dt = super::truncate_to_microseconds(created_dt);
        let created_at_str =
            ai_memory_security::identity::attest::canonical_created_at_stamp(edge_created_dt);
        let lineage_on = ai_memory_security::config::lineage_dag_enabled();
        let source_cid: Option<String> = if lineage_on {
            sqlx::query_scalar::<_, Option<String>>(super::SQL_SELECT_CID_BY_ID)
                .bind(&persona_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| to_store_err("persist_persona_atomic read source cid", e))?
                .flatten()
        } else {
            None
        };
        for src_id in source_ids {
            let target_cid: Option<String> = if lineage_on {
                sqlx::query_scalar::<_, Option<String>>(super::SQL_SELECT_CID_BY_ID)
                    .bind(src_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("persist_persona_atomic read target cid", e))?
                    .flatten()
            } else {
                None
            };
            let (link_sig, link_attest, link_obs): (Option<Vec<u8>>, &str, Option<&str>) =
                match signer {
                    Some(kp) if kp.can_sign() => {
                        let signable_v2 = ai_memory_security::identity::sign::SignableLinkV2 {
                            v1: ai_memory_security::identity::sign::SignableLink {
                                src_id: &persona_id,
                                dst_id: src_id,
                                relation: rel,
                                observed_by: Some(&kp.agent_id),
                                created_at: Some(&created_at_str),
                                valid_from: Some(&created_at_str),
                                valid_until: None,
                            },
                            source_cid: source_cid.as_deref(),
                            target_cid: target_cid.as_deref(),
                        };
                        let sig =
                            ai_memory_security::identity::sign::sign_link_v2(kp, &signable_v2)
                                .map_err(|e| StoreError::IntegrityFailed {
                                    detail: format!("sign persona derived_from link v2: {e}"),
                                })?;
                        (
                            Some(sig),
                            ai_memory_core::models::AttestLevel::SelfSigned.as_str(),
                            Some(kp.agent_id.as_str()),
                        )
                    }
                    _ => (
                        None,
                        ai_memory_core::models::AttestLevel::Unsigned.as_str(),
                        None,
                    ),
                };
            let link_ins = sqlx::query(
                "INSERT INTO memory_links
                    (source_id, target_id, relation, created_at, valid_from,
                     observed_by, signature, attest_level, source_cid, target_cid)
                 VALUES ($1, $2, $3, $4, $4, $5, $6, $7, $8, $9)
                 ON CONFLICT (source_id, target_id, relation) DO NOTHING",
            )
            .bind(&persona_id)
            .bind(src_id)
            .bind(rel)
            .bind(edge_created_dt)
            .bind(link_obs)
            .bind(link_sig.as_deref())
            .bind(link_attest)
            .bind(source_cid.as_deref())
            .bind(target_cid.as_deref())
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("persist_persona_atomic insert link", e))?;
            if link_ins.rows_affected() > 0
                && let Some(ref rt) = pg_ra_rt
            {
                super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                    rt,
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_MEMORY_LINKS,
                    None,
                    &[&persona_id, src_id.as_str(), rel],
                )
                .await?;
            }
        }

        let mut hasher = Sha256::new();
        hasher.update(persona_id.as_bytes());
        hasher.update(b"\x1f");
        for src in source_ids {
            hasher.update(src.as_bytes());
            hasher.update(b"\x1f");
        }
        let ph = hasher.finalize().to_vec();
        let event_id = uuid::Uuid::new_v4().to_string();
        let anchor = pg_append_signed_event_with_chain_in_tx(
            &mut tx,
            PgSignedEventInsert {
                id: &event_id,
                agent_id,
                event_type: ai_memory_security::signed_events::event_types::PERSONA_GENERATED,
                payload_hash: &ph,
                signature,
                attest_level,
                timestamp: now,
                cause_hash: None,
            },
        )
        .await
        .map_err(|e| to_store_err("persist_persona_atomic append signed_event", e))?;

        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("persist_persona_atomic commit", e))?;

        Ok(persona_id)
    }
}
