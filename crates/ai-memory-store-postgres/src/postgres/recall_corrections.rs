// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10839` — PostgreSQL 19 twin for batched `supersedes` / `contradicts`
//! recall annotations (single `= ANY($1)` query, zero N+1),
//! `auto_close_superseded` claim closure, and retracted/superseded recall.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use sqlx::Row as _;

use super::{MEMORY_READ_COLUMNS, PostgresStore, to_store_err};
use ai_memory_core::models::{
    LifecycleState, Memory, MemoryLinkRelation, RecallAnnotations, RecallCorrectionRef,
};
use ai_memory_sal::{CallerContext, StoreResult};

impl PostgresStore {
    /// `#10839` — Single batched SQL query fetching active `supersedes`
    /// (incoming `superseded_by`) and `contradicts` (incoming/outgoing
    /// `contradicted_by`) summary refs for all returned memory IDs (zero N+1).
    pub(super) async fn batch_recall_correction_annotations_pg(
        &self,
        ctx: &CallerContext,
        ids: &[&str],
        namespace: Option<&str>,
        as_agent: Option<&str>,
    ) -> StoreResult<HashMap<String, RecallAnnotations>> {
        let mut out: HashMap<String, RecallAnnotations> = HashMap::new();
        if ids.is_empty() {
            return Ok(out);
        }

        let id_vec: Vec<String> = ids.iter().map(|s| (*s).to_string()).collect();
        let now_dt = Utc::now();
        let rel_supersedes = MemoryLinkRelation::Supersedes.as_str();
        let rel_contradicts = MemoryLinkRelation::Contradicts.as_str();
        let lifecycle_vis = ai_memory_core::models::lifecycle_visible_clause("other");

        let sql = format!(
            "SELECT ml.target_id AS anchor_id, ml.relation, other.id AS other_id, other.title, \
                    other.created_at AS other_created_at, other.lifecycle_state, other.valid_from, \
                    other.valid_until, other.namespace, other.metadata \
             FROM memory_links ml \
             JOIN memories other ON other.id = ml.source_id \
             WHERE ml.relation IN ($2, $3) \
               AND ml.target_id = ANY($1) \
               AND (ml.valid_until IS NULL OR ml.valid_until > $4) \
               AND (other.expires_at IS NULL OR other.expires_at > $4) \
               {lifecycle_vis} \
             UNION ALL \
             SELECT ml.source_id AS anchor_id, ml.relation, other.id AS other_id, other.title, \
                    other.created_at AS other_created_at, other.lifecycle_state, other.valid_from, \
                    other.valid_until, other.namespace, other.metadata \
             FROM memory_links ml \
             JOIN memories other ON other.id = ml.target_id \
             WHERE ml.relation = $3 \
               AND ml.source_id = ANY($1) \
               AND (ml.valid_until IS NULL OR ml.valid_until > $4) \
               AND (other.expires_at IS NULL OR other.expires_at > $4) \
               {lifecycle_vis} \
             ORDER BY other_created_at DESC, other_id ASC"
        );

        let rows = sqlx::query(&sql)
            .bind(&id_vec)
            .bind(rel_supersedes)
            .bind(rel_contradicts)
            .bind(now_dt)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("batch_recall_correction_annotations", e))?;

        let caller = (!ctx.bypass_visibility).then(|| ctx.effective_principal());
        let mut seen: HashSet<(String, String, String)> = HashSet::new();

        for row in &rows {
            let anchor_id: String = row
                .try_get(0)
                .map_err(|e| to_store_err("annotation anchor_id", e))?;
            let relation: String = row
                .try_get(1)
                .map_err(|e| to_store_err("annotation relation", e))?;
            let other_id: String = row
                .try_get(2)
                .map_err(|e| to_store_err("annotation other_id", e))?;
            let other_title: String = row
                .try_get(3)
                .map_err(|e| to_store_err("annotation other_title", e))?;
            let other_created_at: DateTime<Utc> = row
                .try_get(4)
                .map_err(|e| to_store_err("annotation created_at", e))?;
            let other_lifecycle: Option<String> = row.try_get(5).ok().flatten();
            let other_valid_from: Option<String> = row.try_get(6).ok().flatten();
            let other_valid_until: Option<String> = row.try_get(7).ok().flatten();
            let other_ns: String = row
                .try_get(8)
                .map_err(|e| to_store_err("annotation namespace", e))?;
            let other_meta: serde_json::Value = row
                .try_get::<Option<serde_json::Value>, _>(9)
                .ok()
                .flatten()
                .unwrap_or_else(|| serde_json::json!({}));

            let probe = Memory {
                id: other_id.clone(),
                namespace: other_ns,
                metadata: other_meta,
                ..Memory::default()
            };
            if !ctx.bypass_visibility
                && !ai_memory_core::visibility::is_readable_on_query_with_scope(
                    &probe, caller, namespace, as_agent,
                )
            {
                continue;
            }
            if !seen.insert((anchor_id.clone(), relation.clone(), other_id.clone())) {
                continue;
            }
            let corr = RecallCorrectionRef {
                id: other_id,
                title: other_title,
                relation: relation.clone(),
                created_at: other_created_at.to_rfc3339(),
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

        Ok(out)
    }

    /// `#10839` — Close a superseded target claim on PostgreSQL (`valid_until` +
    /// `lifecycle_state = 'abandoned'`), gated by record-stop and caller
    /// ownership, with row-attestation parity.
    pub(super) async fn close_superseded_memory_pg(
        &self,
        ctx: &CallerContext,
        target_id: &str,
        closed_at: &str,
    ) -> StoreResult<bool> {
        self.gate_record_stop().await?;
        let canon_closed = ai_memory_core::validate::canonical_rfc3339(closed_at);
        let now_dt = Utc::now();
        let tombstoned = LifecycleState::Tombstoned.as_str();

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("close_superseded_memory begin", e))?;

        Self::assert_caller_owns_for_mutation_on(
            &mut *tx,
            ctx,
            target_id,
            "supersede_close",
            "supersede_close requires owner",
            false,
        )
        .await?;

        let pg_ra_rt = self.row_attest_runtime();
        let ra_old = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            super::row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                &[target_id],
            )
            .await?
        } else {
            None
        };

        let affected = sqlx::query(
            "UPDATE memories \
             SET valid_until = CASE \
                     WHEN valid_until IS NULL OR valid_until > $1 THEN $1 \
                     ELSE valid_until \
                 END, \
                 lifecycle_state = CASE \
                     WHEN lifecycle_state IN ('open', 'active', 'blocked', 'done', 'abandoned') THEN $2 \
                     ELSE lifecycle_state \
                 END, \
                 updated_at = $3, \
                 version = version + 1 \
             WHERE id = $4",
        )
        .bind(&canon_closed)
        .bind(tombstoned)
        .bind(now_dt)
        .bind(target_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("close_superseded_memory update", e))?
        .rows_affected();

        if affected > 0
            && let Some(ref rt) = pg_ra_rt
        {
            super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_old,
                &[target_id],
            )
            .await?;
        }
        tx.commit()
            .await
            .map_err(|e| to_store_err("close_superseded_memory commit", e))?;
        Ok(affected > 0)
    }

    /// `#10839` — Query retracted or superseded claims matching `context` /
    /// `namespace` on PostgreSQL (parity with SQLite
    /// `recall_retracted_or_superseded`).
    pub(super) async fn recall_retracted_or_superseded_pg(
        &self,
        ctx: &CallerContext,
        context: &str,
        namespace: Option<&str>,
        limit: usize,
        as_agent: Option<&str>,
    ) -> StoreResult<Vec<(Memory, f64)>> {
        let or_tsq = super::recall::build_or_tsquery(context);
        if or_tsq.is_empty() {
            return Ok(Vec::new());
        }
        let now_dt = Utc::now();
        let now_iso = ai_memory_core::validate::canonical_rfc3339(&now_dt.to_rfc3339());
        let abandoned = LifecycleState::Abandoned.as_str();
        let tombstoned = LifecycleState::Tombstoned.as_str();
        let rel_supersedes = MemoryLinkRelation::Supersedes.as_str();
        let limit_i = i64::try_from(limit.min(50)).unwrap_or(50);

        let sql = format!(
            "SELECT {cols}, (ts_rank(tsv, to_tsquery('english', $1)) + 1.0)::float8 AS score \
             FROM memories \
             WHERE tsv @@ to_tsquery('english', $1) \
               AND ($2::text IS NULL OR namespace = $2) \
               AND ( \
                   lifecycle_state IN ($3, $4) \
                   OR (valid_until IS NOT NULL AND valid_until <= $5) \
                   OR EXISTS ( \
                       SELECT 1 FROM memory_links ml \
                       WHERE ml.target_id = memories.id \
                         AND ml.relation = $6 \
                         AND (ml.valid_until IS NULL OR ml.valid_until > $7) \
                   ) \
               ) \
             ORDER BY score DESC, updated_at DESC \
             LIMIT $8",
            cols = MEMORY_READ_COLUMNS,
        );

        let rows = sqlx::query(&sql)
            .bind(&or_tsq)
            .bind(namespace)
            .bind(abandoned)
            .bind(tombstoned)
            .bind(&now_iso)
            .bind(rel_supersedes)
            .bind(now_dt)
            .bind(limit_i)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("recall_retracted_or_superseded", e))?;

        let caller = (!ctx.bypass_visibility).then(|| ctx.effective_principal());
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let mem = Self::row_to_memory(row)?;
            if !ctx.bypass_visibility
                && !ai_memory_core::visibility::is_readable_on_query_with_scope(
                    &mem, caller, namespace, as_agent,
                )
            {
                continue;
            }
            let score: f64 = row.try_get("score").unwrap_or(1.0);
            out.push((mem, score));
        }
        Ok(out)
    }
}
