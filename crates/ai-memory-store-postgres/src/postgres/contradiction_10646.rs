// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 (G-07 / #3927) — PostgreSQL Contradiction Producer.
//!
//! Atomically persists a canonical `contradicts` edge and stamps
//! `metadata.contradiction_soft_loser = true` (plus `contradiction_conserved`,
//! `contradiction_winner_id`, and `contradiction_score`) on PostgreSQL so the
//! `#3927` `0.5x` soft-loser down-weighting in PG `recall_hybrid` is live on
//! PostgreSQL deployments, and provides the SAL curator contradiction pass
//! (`run_contradiction_pass_pg`) backed by the calibrated `[decision]` slot.

use super::{PostgresStore, StoreResult, to_store_err};
use ai_memory_core::models::decision_provider::{
    CONTRADICTION_SCORE_KEY, DecisionProvider, pick_contradiction_winner_loser,
};
use ai_memory_core::models::{Memory, MemoryLinkRelation, field_names};
use ai_memory_sal::{CallerContext, Filter, MemoryStoreCore};

/// Summary of one [`PostgresStore::run_contradiction_pass_pg`] sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContradictionPassReport {
    /// Candidate pairs evaluated via the `[decision]` provider.
    pub pairs_evaluated: usize,
    /// Pairs judged as non-abstained contradictions.
    pub contradictions_found: usize,
    /// Pairs where the provider failed closed (`abstained == true`).
    pub abstained: usize,
    /// Contradictions conserved (`contradicts` edge + `contradiction_soft_loser` stamp).
    pub conserved: usize,
}

impl PostgresStore {
    /// #10646 (G-07 / #3927) — Atomically conserve a detected contradiction on
    /// PostgreSQL:
    /// 1. Insert the canonical `contradicts` edge `(min(a,b), max(a,b))` into
    ///    `memory_links` (`ON CONFLICT DO NOTHING`, idempotent).
    /// 2. Atomically merge `contradiction_conserved = true`,
    ///    `contradiction_soft_loser = true`, `contradiction_winner_id = winner_id`,
    ///    and optional `contradiction_score` into `loser.metadata` (`FOR UPDATE`),
    ///    preserving `updated_at` and incrementing `version` so PG `recall_hybrid`
    ///    immediately applies the `0.5x` soft-loser down-weight.
    ///
    /// Gated by `gate_record_stop` in its own body (B7/B8 record-stop fence).
    ///
    /// # Errors
    ///
    /// Propagates record-stop refusal or any PostgreSQL transaction/query error.
    pub async fn conserve_contradiction_pg(
        &self,
        loser_id: &str,
        winner_id: &str,
        score: Option<f64>,
    ) -> StoreResult<bool> {
        self.gate_record_stop().await?;
        let (canonical_src, canonical_tgt) = if loser_id <= winner_id {
            (loser_id, winner_id)
        } else {
            (winner_id, loser_id)
        };

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("conserve_contradiction_pg begin", e))?;

        // Lock loser row first to confirm existence before creating the edge.
        let exists: Option<(String,)> =
            sqlx::query_as("SELECT id FROM memories WHERE id = $1 FOR UPDATE")
                .bind(loser_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| to_store_err("conserve_contradiction_pg lock loser", e))?;
        if exists.is_none() {
            return Ok(false);
        }

        // 1. Canonical `contradicts` edge (idempotent).
        sqlx::query(
            "INSERT INTO memory_links (source_id, target_id, relation, created_at) \
             VALUES ($1, $2, $3, NOW()) \
             ON CONFLICT (source_id, target_id, relation) DO NOTHING",
        )
        .bind(canonical_src)
        .bind(canonical_tgt)
        .bind(MemoryLinkRelation::Contradicts.as_str())
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("conserve_contradiction_pg insert link", e))?;

        // 2. Atomic jsonb merge of soft-loser markers (preserving updated_at).
        let mut patch = serde_json::Map::new();
        patch.insert(
            field_names::CONTRADICTION_CONSERVED.to_string(),
            serde_json::Value::Bool(true),
        );
        patch.insert(
            field_names::CONTRADICTION_SOFT_LOSER.to_string(),
            serde_json::Value::Bool(true),
        );
        patch.insert(
            field_names::CONTRADICTION_WINNER_ID.to_string(),
            serde_json::Value::String(winner_id.to_string()),
        );
        if let Some(s) = score.filter(|v| v.is_finite()) {
            patch.insert(
                CONTRADICTION_SCORE_KEY.to_string(),
                serde_json::json!(s.clamp(0.0, 1.0)),
            );
        }
        let patch_val = serde_json::Value::Object(patch);

        let updated = sqlx::query(
            "UPDATE memories \
                SET metadata = (CASE WHEN jsonb_typeof(metadata) = 'object' \
                                     THEN metadata ELSE '{}'::jsonb END) || $1::jsonb, \
                    version = version + 1 \
              WHERE id = $2",
        )
        .bind(&patch_val)
        .bind(loser_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("conserve_contradiction_pg stamp loser", e))?
        .rows_affected();

        tx.commit()
            .await
            .map_err(|e| to_store_err("conserve_contradiction_pg commit", e))?;
        Ok(updated == 1)
    }

    /// #10646 (G-07) — Reverse a conserved contradiction on PostgreSQL: remove
    /// the canonical `contradicts` edge and clear the `contradiction_*` markers
    /// from `loser_id`'s metadata, preserving `updated_at`.
    ///
    /// # Errors
    ///
    /// Propagates record-stop refusal or any PostgreSQL transaction/query error.
    pub async fn reverse_conserve_contradiction_pg(
        &self,
        loser_id: &str,
        winner_id: &str,
    ) -> StoreResult<()> {
        self.gate_record_stop().await?;
        let (canonical_src, canonical_tgt) = if loser_id <= winner_id {
            (loser_id, winner_id)
        } else {
            (winner_id, loser_id)
        };

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("reverse_conserve_contradiction_pg begin", e))?;

        sqlx::query(
            "DELETE FROM memory_links \
              WHERE source_id = $1 AND target_id = $2 AND relation = $3",
        )
        .bind(canonical_src)
        .bind(canonical_tgt)
        .bind(MemoryLinkRelation::Contradicts.as_str())
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("reverse_conserve_contradiction_pg delete link", e))?;

        sqlx::query(
            "UPDATE memories \
                SET metadata = CASE WHEN jsonb_typeof(metadata) = 'object' \
                                    THEN metadata - $1::text - $2::text - $3::text - $4::text \
                                    ELSE '{}'::jsonb END, \
                    version = version + 1 \
              WHERE id = $5",
        )
        .bind(field_names::CONTRADICTION_CONSERVED)
        .bind(field_names::CONTRADICTION_SOFT_LOSER)
        .bind(field_names::CONTRADICTION_WINNER_ID)
        .bind(CONTRADICTION_SCORE_KEY)
        .bind(loser_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("reverse_conserve_contradiction_pg clear loser", e))?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("reverse_conserve_contradiction_pg commit", e))?;
        Ok(())
    }

    /// #10646 (G-07 / #3927) — SAL curator contradiction pass on PostgreSQL:
    /// lists up to `limit` memories in `namespace`, evaluates candidate pairs
    /// through the calibrated `[decision]` `provider` under `abstain_threshold`,
    /// and atomically conserves every non-abstained contradiction via
    /// [`Self::conserve_contradiction_pg`].
    ///
    /// # Errors
    ///
    /// Propagates storage list, decision provider, or conservation errors.
    pub async fn run_contradiction_pass_pg(
        &self,
        ctx: &CallerContext,
        namespace: &str,
        limit: usize,
        provider: std::sync::Arc<dyn DecisionProvider>,
        abstain_threshold: f64,
    ) -> StoreResult<ContradictionPassReport> {
        let filter = {
            let mut __f = Filter::default();
            __f.namespace = Some(namespace.to_string());
            __f.limit = limit.clamp(1, 200);
            __f
        };
        let memories: Vec<Memory> = self.list(ctx, &filter).await?;
        let mut report = ContradictionPassReport::default();

        for i in 0..memories.len() {
            for j in (i + 1)..memories.len() {
                let a = &memories[i];
                let b = &memories[j];
                report.pairs_evaluated += 1;
                let prov = std::sync::Arc::clone(&provider);
                let content_a = a.content.clone();
                let content_b = b.content.clone();
                let outcome = tokio::task::spawn_blocking(move || {
                    prov.judge_contradiction(&content_a, &content_b, abstain_threshold)
                })
                .await
                .map_err(|e| super::StoreError::BackendUnavailable {
                    backend: "decision".to_string(),
                    detail: format!("decision worker join error: {e}"),
                    sqlstate: None,
                })?
                .map_err(|e| super::StoreError::BackendUnavailable {
                    backend: "decision".to_string(),
                    detail: format!("decision provider failed: {e}"),
                    sqlstate: None,
                })?;
                if outcome.abstained {
                    report.abstained += 1;
                    continue;
                }
                if outcome.is_contradiction() {
                    report.contradictions_found += 1;
                    let (winner, loser) = pick_contradiction_winner_loser(a, b);
                    if self
                        .conserve_contradiction_pg(&loser.id, &winner.id, Some(outcome.confidence))
                        .await?
                    {
                        report.conserved += 1;
                    }
                }
            }
        }
        Ok(report)
    }
}
