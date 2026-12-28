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
        if loser_id == winner_id {
            return Err(ai_memory_sal::StoreError::InvalidInput {
                detail: "conserve_contradiction_pg: loser_id and winner_id must be distinct"
                    .to_string(),
            });
        }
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

        // #10830 (`DATA-P2-10`) — lock BOTH endpoints in deterministic byte
        // (`COLLATE "C"`, matching `lock_order_4329.rs`) order and enforce
        // lifecycle visibility so quarantined/archived/tombstoned rows can
        // never be conserved into a contradiction edge.
        let (first_id, second_id) = (canonical_src, canonical_tgt);
        let endpoint_rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT id, lifecycle_state FROM memories \
              WHERE id IN ($1, $2) ORDER BY id COLLATE \"C\" ASC FOR UPDATE",
        )
        .bind(first_id)
        .bind(second_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| to_store_err("conserve_contradiction_pg lock endpoints", e))?;
        let mut loser_visible = false;
        let mut winner_visible = false;
        for (row_id, ls_raw) in &endpoint_rows {
            let visible = ai_memory_core::models::LifecycleState::from_str(ls_raw)
                .is_some_and(ai_memory_core::models::LifecycleState::is_recall_visible);
            if row_id == loser_id {
                loser_visible = visible;
            }
            if row_id == winner_id {
                winner_visible = visible;
            }
        }
        if !loser_visible || !winner_visible {
            tx.rollback()
                .await
                .map_err(|e| to_store_err("conserve_contradiction_pg rollback", e))?;
            return Ok(false);
        }

        // 1. Canonical `contradicts` edge (idempotent).
        let now = super::PgWriteClock::now()?.instant();
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_loser = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            super::row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                &[loser_id],
            )
            .await?
        } else {
            None
        };
        let link_inserted = sqlx::query(
            "INSERT INTO memory_links (source_id, target_id, relation, created_at, valid_from) \
             VALUES ($1, $2, $3, $4, $4) \
             ON CONFLICT (source_id, target_id, relation) DO NOTHING",
        )
        .bind(canonical_src)
        .bind(canonical_tgt)
        .bind(MemoryLinkRelation::Contradicts.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("conserve_contradiction_pg insert link", e))?
        .rows_affected();
        if link_inserted > 0
            && let Some(ref rt) = pg_ra_rt
        {
            super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORY_LINKS,
                None,
                &[
                    canonical_src,
                    canonical_tgt,
                    MemoryLinkRelation::Contradicts.as_str(),
                ],
            )
            .await?;
        }

        // #10830 (`DATA-P2-10`) — project newly-inserted `contradicts` edge
        // into Apache AGE (with SAVEPOINT + durable outbox fallback on AGE
        // runtime failure, matching `PostgresStore::link_internal`).
        if link_inserted > 0 && matches!(self.kg_backend, super::KgBackend::Age) {
            let rel = MemoryLinkRelation::Contradicts.as_str();
            if matches!(
                ai_memory_security::config::age_projection_mode(),
                ai_memory_security::config::AgeProjectionMode::Deferred
            ) {
                sqlx::query(
                    "INSERT INTO kg_projection_outbox (source_id, target_id, relation) \
                     VALUES ($1, $2, $3)",
                )
                .bind(canonical_src)
                .bind(canonical_tgt)
                .bind(rel)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("conserve_contradiction_pg enqueue outbox", e))?;
            } else {
                sqlx::query("SAVEPOINT age_contradiction_projection")
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("savepoint age_contradiction_projection", e))?;
                match super::perf_10730_10732::project_link_into_age_cached_for(
                    &mut tx,
                    &self.age_graph_name,
                    canonical_src,
                    canonical_tgt,
                    rel,
                    Some(now),
                    None,
                    self.age_session_ready,
                    Some(&self.age_graph_ensured),
                )
                .await
                {
                    Ok(()) => {
                        sqlx::query("RELEASE SAVEPOINT age_contradiction_projection")
                            .execute(&mut *tx)
                            .await
                            .map_err(|e| {
                                to_store_err("release savepoint age_contradiction_projection", e)
                            })?;
                    }
                    Err(e) if super::is_age_runtime_failure(&e) => {
                        sqlx::query("ROLLBACK TO SAVEPOINT age_contradiction_projection")
                            .execute(&mut *tx)
                            .await
                            .map_err(|e2| {
                                to_store_err("rollback savepoint age_contradiction_projection", e2)
                            })?;
                        super::age_graph::record_failed_age_projection(
                            &mut tx,
                            "conserve_contradiction_pg",
                            canonical_src,
                            canonical_tgt,
                            rel,
                            &e,
                        )
                        .await?;
                    }
                    Err(e) => {
                        sqlx::query("ROLLBACK TO SAVEPOINT age_contradiction_projection")
                            .execute(&mut *tx)
                            .await
                            .map_err(|e2| {
                                to_store_err("rollback savepoint age_contradiction_projection", e2)
                            })?;
                        return Err(e);
                    }
                }
            }
        }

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
        if updated > 0
            && let Some(ref rt) = pg_ra_rt
        {
            super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_old_loser,
                &[loser_id],
            )
            .await?;
        }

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
        let pg_ra_rt = self.row_attest_runtime();
        let (ra_old_link, ra_old_loser) = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let old_l = super::row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORY_LINKS,
                &[
                    canonical_src,
                    canonical_tgt,
                    MemoryLinkRelation::Contradicts.as_str(),
                ],
            )
            .await?;
            let old_m = super::row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                &[loser_id],
            )
            .await?;
            (old_l, old_m)
        } else {
            (None, None)
        };

        let deleted = sqlx::query(
            "DELETE FROM memory_links \
              WHERE source_id = $1 AND target_id = $2 AND relation = $3",
        )
        .bind(canonical_src)
        .bind(canonical_tgt)
        .bind(MemoryLinkRelation::Contradicts.as_str())
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("reverse_conserve_contradiction_pg delete link", e))?
        .rows_affected();
        if deleted > 0
            && let Some(ref rt) = pg_ra_rt
            && let Some(ref old_l) = ra_old_link
        {
            Self::attest_pg_row_delete_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORY_LINKS,
                old_l,
            )
            .await?;
        }

        // #10830 (`DATA-P2-10`) — remove only the `contradicts` edge from AGE
        // inside a savepoint so other relations between the pair stay intact.
        if deleted > 0 && matches!(self.kg_backend, super::KgBackend::Age) {
            sqlx::query("SAVEPOINT age_contradiction_unproject")
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("savepoint age_contradiction_unproject", e))?;
            let unproj_res: StoreResult<()> = async {
                if !self.age_session_ready {
                    super::load_age_tolerated(&mut tx).await?;
                    sqlx::query(super::SQL_SET_AGE_SEARCH_PATH)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| {
                            to_store_err("set search_path (unproject_contradiction)", e)
                        })?;
                }
                let cypher_sql = format!(
                    "SELECT r FROM cypher('{}', \
                     $$ MATCH (s:Memory {{id: $src}})-[r:contradicts]->(t:Memory {{id: $dst}}) \
                        DELETE r RETURN r $$, $1) AS (r agtype)",
                    self.age_graph_name
                );
                let params =
                    super::age_params_jsonb(&[("src", canonical_src), ("dst", canonical_tgt)]);
                sqlx::query(&cypher_sql)
                    .bind(super::Agtype(params))
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("unproject contradicts edge from AGE", e))?;
                Ok(())
            }
            .await;
            match unproj_res {
                Ok(()) => {
                    sqlx::query("RELEASE SAVEPOINT age_contradiction_unproject")
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| {
                            to_store_err("release savepoint age_contradiction_unproject", e)
                        })?;
                }
                Err(e) if super::is_age_runtime_failure(&e) => {
                    sqlx::query("ROLLBACK TO SAVEPOINT age_contradiction_unproject")
                        .execute(&mut *tx)
                        .await
                        .map_err(|e2| {
                            to_store_err("rollback savepoint age_contradiction_unproject", e2)
                        })?;
                    tracing::warn!(
                        target: super::TRACE_TARGET_KG,
                        source_id = %canonical_src,
                        target_id = %canonical_tgt,
                        err = %e,
                        "AGE contradicts edge unprojection skipped on reverse_conserve_contradiction_pg"
                    );
                }
                Err(e) => {
                    sqlx::query("ROLLBACK TO SAVEPOINT age_contradiction_unproject")
                        .execute(&mut *tx)
                        .await
                        .map_err(|e2| {
                            to_store_err("rollback savepoint age_contradiction_unproject", e2)
                        })?;
                    return Err(e);
                }
            }
        }

        let cleared = sqlx::query(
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
        .map_err(|e| to_store_err("reverse_conserve_contradiction_pg clear loser", e))?
        .rows_affected();
        if cleared > 0
            && let Some(ref rt) = pg_ra_rt
        {
            super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_old_loser,
                &[loser_id],
            )
            .await?;
        }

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
