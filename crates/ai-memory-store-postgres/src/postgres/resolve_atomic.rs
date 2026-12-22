// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10816` — Postgres atomic resolve (`winner supersedes loser` + loser
//! `Demote | Archive` + winner TTL touch) in a single transaction, matching
//! SQLite `storage::links::resolve_link_atomic_signed`.

use super::*;
use ai_memory_core::models::{
    MemoryLinkRelation, RESOLVE_DEMOTE_CONFIDENCE, RESOLVE_DEMOTE_PRIORITY, ResolveMode,
    ResolveOutcome, field_names,
};

const RESOLVE_LINK_FUNNEL: &str = "resolve_link_atomic";

impl PostgresStore {
    /// Atomically insert `winner_id supersedes loser_id`, apply `mode` to the
    /// loser (`Demote` sets `priority = 1, confidence = 0.1`; `Archive`
    /// snapshots `memory_links` into `archived_memory_links`, snapshots the
    /// loser into `archived_memories` with `archive_reason = "superseded"`, and
    /// deletes the live loser row), and refresh the winner's TTL inside a
    /// single transaction.
    ///
    /// # Errors
    ///
    /// Fails closed on active record-stop, missing endpoints, caller
    /// ownership/visibility refusal, link validation/signing failure, or any
    /// SQL error (rolling back the whole transaction).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) async fn resolve_link_atomic_inner(
        &self,
        ctx: &CallerContext,
        winner_id: &str,
        loser_id: &str,
        mode: ResolveMode,
        keypair: Option<&ai_memory_security::identity::keypair::AgentKeypair>,
        short_extend: i64,
        mid_extend: i64,
    ) -> StoreResult<ResolveOutcome> {
        self.gate_record_stop().await?;
        let link = MemoryLink {
            source_id: winner_id.to_string(),
            target_id: loser_id.to_string(),
            relation: MemoryLinkRelation::Supersedes,
            created_at: String::new(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin resolve_link_atomic tx", e))?;

        // #4210 — lock both endpoints in ascending ID order before any gate,
        // mutation, or FK key-share to prevent deadlock with concurrent writes.
        let ends = lock_order_4209::link_endpoint_locks(winner_id, loser_id);
        lock_order_4209::lock_memories_in_id_order(&mut tx, &ends)
            .await
            .map_err(|e| to_store_err("lock resolve_link_atomic endpoints", e))?;

        let rows: Vec<(String, String, serde_json::Value)> =
            sqlx::query_as("SELECT id, namespace, metadata FROM memories WHERE id = ANY($1)")
                .bind(&[winner_id, loser_id][..])
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| to_store_err("load resolve_link_atomic endpoints", e))?;

        let find_ep = |id: &str, role: &str| -> StoreResult<(String, serde_json::Value)> {
            rows.iter()
                .find(|(rid, _, _)| rid == id)
                .map(|(_, ns, meta)| (ns.clone(), meta.clone()))
                .ok_or_else(|| StoreError::NotFound {
                    id: format!("{role} memory not found: {id}"),
                })
        };
        let (winner_ns, winner_meta) = find_ep(winner_id, "winner")?;
        let (loser_ns, loser_meta) = find_ep(loser_id, "loser")?;

        // Enforce owner gates on BOTH winner (source) and loser (target) inside
        // the locked transaction so a non-owner cannot demote/archive another
        // agent's memory via resolve.
        write_locks::pg_owner_gate(
            ctx,
            &winner_meta,
            winner_id,
            RESOLVE_LINK_FUNNEL,
            &winner_ns,
        )?;
        write_locks::pg_owner_gate(ctx, &loser_meta, loser_id, RESOLVE_LINK_FUNNEL, &loser_ns)?;

        // #7101 — preserve configured schema search_path across `link_internal_in_tx`
        // in case its tail AGE projection calls `SET LOCAL search_path`.
        let saved_search_path: String = sqlx::query_scalar("SELECT current_setting('search_path')")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| to_store_err("read search_path before resolve link", e))?;

        let (attest_level, _outcome, audit_anchor) = self
            .link_internal_in_tx(&mut tx, ctx, &link, PgLinkWrite::Sign(keypair))
            .await?;

        sqlx::query("SELECT set_config('search_path', $1, true)")
            .bind(&saved_search_path)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("restore search_path after resolve link", e))?;

        let (loser_demoted, loser_archived) = match mode {
            ResolveMode::Demote => {
                let res = sqlx::query(
                    "UPDATE memories
                     SET priority = $1, confidence = $2, updated_at = NOW()
                     WHERE id = $3",
                )
                .bind(RESOLVE_DEMOTE_PRIORITY)
                .bind(RESOLVE_DEMOTE_CONFIDENCE)
                .bind(loser_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("resolve_link_atomic demote loser", e))?;
                if res.rows_affected() != 1 {
                    return Err(StoreError::NotFound {
                        id: loser_id.to_string(),
                    });
                }
                (true, false)
            }
            ResolveMode::Archive => {
                // Snapshot the loser's edges (including the freshly inserted
                // `supersedes` edge) into `archived_memory_links` BEFORE the
                // cascade DELETE reaps live `memory_links`.
                sqlx::query(
                    "INSERT INTO archived_memory_links (
                         source_id, target_id, relation, created_at, valid_from,
                         valid_until, observed_by, signature, attest_level,
                         archived_at, source_cid, target_cid
                     )
                     SELECT ml.source_id, ml.target_id, ml.relation, ml.created_at,
                            ml.valid_from, ml.valid_until, ml.observed_by, ml.signature,
                            ml.attest_level, NOW(), ml.source_cid, ml.target_cid
                     FROM memory_links ml
                     WHERE ml.source_id = $1 OR ml.target_id = $1
                     ON CONFLICT (source_id, target_id, relation) DO NOTHING",
                )
                .bind(loser_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("resolve_link_atomic snapshot loser links", e))?;

                pg_replace_archive_snapshot_in_tx(
                    &mut tx,
                    loser_id,
                    field_names::ARCHIVE_REASON_SUPERSEDED,
                    RESOLVE_LINK_FUNNEL,
                )
                .await?;

                let del = sqlx::query("DELETE FROM memories WHERE id = $1")
                    .bind(loser_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("resolve_link_atomic delete loser", e))?;
                if del.rows_affected() != 1 {
                    return Err(StoreError::NotFound {
                        id: loser_id.to_string(),
                    });
                }
                (false, true)
            }
        };

        // Refresh winner's TTL floor (never pulls expiry earlier).
        let touch = sqlx::query(
            "UPDATE memories SET
                access_count = LEAST(LEAST(access_count, 1000000) + 1, 1000000),
                last_accessed_at = NOW(),
                expires_at = CASE
                    WHEN tier = 'long' THEN expires_at
                    WHEN tier = 'short' AND expires_at IS NOT NULL
                        THEN GREATEST(expires_at, NOW() + ($1::bigint * INTERVAL '1 second'))
                    WHEN tier = 'mid' AND expires_at IS NOT NULL
                        THEN GREATEST(expires_at, NOW() + ($2::bigint * INTERVAL '1 second'))
                    ELSE expires_at
                END
             WHERE id = $3",
        )
        .bind(short_extend)
        .bind(mid_extend)
        .bind(winner_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("resolve_link_atomic touch winner", e))?;
        if touch.rows_affected() != 1 {
            return Err(StoreError::NotFound {
                id: winner_id.to_string(),
            });
        }

        pg_commit_and_emit(tx, audit_anchor)
            .await
            .map_err(|e| to_store_err("commit resolve_link_atomic tx", e))?;

        // Best-effort post-commit #3324 contamination hook (parity with `link_signed_inner`).
        self.stamp_on_reflection_supersedes_pg(ctx, &link).await;

        Ok(ResolveOutcome {
            attest_level,
            mode,
            loser_demoted,
            loser_archived,
        })
    }
}
