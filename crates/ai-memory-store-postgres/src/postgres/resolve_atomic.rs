// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10816` — Postgres atomic resolve (`winner supersedes loser` + loser
//! `Demote | Archive` + winner TTL touch + link quota) in a single
//! transaction, matching SQLite `storage::links::resolve_link_atomic_signed`.

use super::*;
use ai_memory_core::models::{
    LifecycleState, MemoryKind, MemoryLinkRelation, RESOLVE_DEMOTE_CONFIDENCE,
    RESOLVE_DEMOTE_PRIORITY, ResolveMode, ResolveOutcome, field_names,
};

const RESOLVE_LINK_FUNNEL: &str = "resolve_link_atomic";

impl PostgresStore {
    /// Atomically check and increment `agent_quotas.current_links_today` inside
    /// `tx` with UTC midnight day-roll parity to SQLite `quotas::check_and_record`.
    async fn check_and_record_link_quota_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        agent_id: &str,
        namespace: &str,
    ) -> StoreResult<()> {
        self.gate_record_stop().await?;
        if agent_id.is_empty() {
            return Ok(());
        }
        let pg_ra_rt = self.row_attest_runtime();
        let old_quota = if pg_ra_rt.is_some() {
            row_attest_pg::read_pg_row_by_text_pk_in_tx(
                tx,
                ai_memory_sal::row_attest::TABLE_AGENT_QUOTAS,
                &[agent_id, namespace],
            )
            .await?
        } else {
            None
        };
        let now = Utc::now();
        let defaults = quota_defaults();
        sqlx::query(
            "INSERT INTO agent_quotas (
             agent_id, namespace,
             max_memories_per_day, max_storage_bytes, max_links_per_day,
             current_memories_today, current_storage_bytes, current_links_today,
             day_started_at, created_at, updated_at
         ) VALUES ($1, $2, $3, $4, $5, 0, 0, 0, $6, $6, $6)
         ON CONFLICT (agent_id, namespace) DO NOTHING",
        )
        .bind(agent_id)
        .bind(namespace)
        .bind(defaults.max_memories_per_day)
        .bind(defaults.max_storage_bytes)
        .bind(defaults.max_links_per_day)
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(|e| to_store_err("ensure agent_quotas row for resolve link", e))?;

        let updated = sqlx::query(
            "UPDATE agent_quotas SET
             current_links_today = CASE
                 WHEN date_trunc('day', day_started_at) = date_trunc('day', $3)
                     THEN current_links_today + 1
                 ELSE 1
             END,
             current_memories_today = CASE
                 WHEN date_trunc('day', day_started_at) = date_trunc('day', $3)
                     THEN current_memories_today
                 ELSE 0
             END,
             day_started_at = CASE
                 WHEN date_trunc('day', day_started_at) = date_trunc('day', $3)
                     THEN day_started_at
                 ELSE $3
             END,
             updated_at = $3
         WHERE agent_id = $1 AND namespace = $2
           AND (
               CASE WHEN date_trunc('day', day_started_at) = date_trunc('day', $3)
                   THEN current_links_today ELSE 0 END
           ) + 1 <= max_links_per_day",
        )
        .bind(agent_id)
        .bind(namespace)
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(|e| to_store_err("check and record resolve link quota", e))?;

        if updated.rows_affected() == 0 {
            let (current, max): (i64, i64) = sqlx::query_as(
                "SELECT
                 CASE WHEN date_trunc('day', day_started_at) = date_trunc('day', $3)
                     THEN current_links_today ELSE 0 END,
                 max_links_per_day
             FROM agent_quotas WHERE agent_id = $1 AND namespace = $2",
            )
            .bind(agent_id)
            .bind(namespace)
            .bind(now)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| to_store_err("read link quota ceiling", e))?;
            return Err(StoreError::QuotaExceeded {
                agent_id: agent_id.to_string(),
                namespace: namespace.to_string(),
                limit: "links_per_day".to_string(),
                current: current.saturating_add(1),
                max,
            });
        }
        if let Some(rt) = pg_ra_rt.as_ref() {
            row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                tx,
                ai_memory_sal::row_attest::TABLE_AGENT_QUOTAS,
                old_quota,
                &[agent_id, namespace],
            )
            .await?;
        }
        Ok(())
    }
}

impl PostgresStore {
    /// Atomically insert `winner_id supersedes loser_id`, apply `mode` to the
    /// loser (`Demote` sets `priority = 1, confidence = 0.1, version = version + 1`;
    /// `Archive` snapshots `memory_links`, severs `namespace_meta.standard_id`,
    /// emits `#1823 G6` archive revision leaf when enabled, snapshots into
    /// `archived_memories`, and deletes the live loser row), enforce link quota
    /// and forensic lifecycle immutability, and refresh the winner's TTL inside
    /// a single transaction.
    ///
    /// # Errors
    ///
    /// Fails closed on active record-stop, missing endpoints, forensic states
    /// (`Tombstoned`/`Quarantined`, or `Archive` on `Contaminated`), caller
    /// ownership/visibility refusal, quota exceeded, link validation/signing
    /// failure, or any SQL error (rolling back the whole transaction).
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

        // #10040 — arm transaction row-attestation BEFORE any mutation
        // (`agent_quotas`, `memory_links`, `memories`, `archived_memories`).
        let pg_ra_rt = self.row_attest_runtime();
        if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
        }

        // #4210 — lock both endpoints in ascending ID order before any gate,
        // mutation, or FK key-share to prevent deadlock with concurrent writes.
        let ends = lock_order_4209::link_endpoint_locks(winner_id, loser_id);
        lock_order_4209::lock_memories_in_id_order(&mut tx, &ends)
            .await
            .map_err(|e| to_store_err("lock resolve_link_atomic endpoints", e))?;

        type EndpointRow = (String, String, serde_json::Value, String, String, i64);
        let rows: Vec<EndpointRow> = sqlx::query_as(
            "SELECT id, namespace, metadata, lifecycle_state, memory_kind, version
             FROM memories WHERE id = ANY($1)",
        )
        .bind(&[winner_id, loser_id][..])
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| to_store_err("load resolve_link_atomic endpoints", e))?;

        let endpoint_not_found = |role: &str, id: &str| StoreError::NotFound {
            id: format!(
                "{role} {}: {id}",
                ai_memory_core::errors::msg::MEMORY_NOT_FOUND
            ),
        };
        let find_ep = |id: &str,
                       role: &str|
         -> StoreResult<(
            String,
            serde_json::Value,
            LifecycleState,
            MemoryKind,
            i64,
        )> {
            let Some((_, ns, meta, state_raw, kind_raw, ver)) =
                rows.iter().find(|(rid, _, _, _, _, _)| rid == id)
            else {
                return Err(endpoint_not_found(role, id));
            };
            let state =
                LifecycleState::from_str(state_raw).ok_or_else(|| StoreError::IntegrityFailed {
                    detail: format!("unknown lifecycle_state for {role}"),
                })?;
            let kind = MemoryKind::from_str(kind_raw).unwrap_or(MemoryKind::Observation);
            Ok((ns.clone(), meta.clone(), state, kind, *ver))
        };
        let (winner_ns, winner_meta, winner_state, winner_kind, _winner_ver) =
            find_ep(winner_id, "winner")?;
        let (loser_ns, loser_meta, loser_state, loser_kind, loser_ver) =
            find_ep(loser_id, "loser")?;

        // M1/L2 — enforce visibility (when `!ctx.bypass_visibility`) and owner
        // gates on BOTH winner and loser BEFORE lifecycle_state checks so a
        // non-owner cannot probe forensic states (matching `sqlite/resolve_atomic.rs`).
        if !ctx.bypass_visibility {
            let caller = ctx.effective_principal();
            if caller != ai_memory_security::identity::sentinels::DAEMON_PRINCIPAL {
                for (id, role, ns, meta) in [
                    (winner_id, "winner", &winner_ns, &winner_meta),
                    (loser_id, "loser", &loser_ns, &loser_meta),
                ] {
                    let probe = Memory {
                        id: id.to_string(),
                        namespace: ns.clone(),
                        metadata: meta.clone(),
                        ..Memory::default()
                    };
                    if !ai_memory_core::visibility::is_readable_on_query(
                        &probe,
                        Some(caller),
                        Some(ns.as_str()),
                    ) {
                        return Err(endpoint_not_found(role, id));
                    }
                }
            }
        }
        write_locks::pg_owner_gate(
            ctx,
            &winner_meta,
            winner_id,
            RESOLVE_LINK_FUNNEL,
            &winner_ns,
        )?;
        write_locks::pg_owner_gate(ctx, &loser_meta, loser_id, RESOLVE_LINK_FUNNEL, &loser_ns)?;

        // TB-S1/C3 — fail closed on frozen forensic/audit lifecycle states.
        if matches!(
            winner_state,
            LifecycleState::Tombstoned | LifecycleState::Quarantined
        ) || matches!(
            loser_state,
            LifecycleState::Tombstoned | LifecycleState::Quarantined
        ) {
            return Err(StoreError::InvalidInput {
                detail: "resolve_link_atomic refused: endpoint is tombstoned or quarantined"
                    .to_string(),
            });
        }
        if mode == ResolveMode::Archive && loser_state == LifecycleState::Contaminated {
            return Err(StoreError::InvalidInput {
                detail: "resolve_link_atomic archive refused: loser is contaminated".to_string(),
            });
        }

        // Enforce per-agent daily link quota inside the same transaction.
        self.check_and_record_link_quota_in_tx(&mut tx, ctx.effective_principal(), &winner_ns)
            .await?;

        // #7101 — preserve configured schema search_path across `link_internal_in_tx`
        // in case its tail AGE projection calls `SET LOCAL search_path`.
        let saved_search_path: String = sqlx::query_scalar("SELECT current_setting('search_path')")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| to_store_err("read search_path before resolve link", e))?;

        let (attest_level, _outcome, mut audit_anchor) = self
            .link_internal_in_tx(&mut tx, ctx, &link, PgLinkWrite::Sign(keypair))
            .await?;

        sqlx::query("SELECT set_config('search_path', $1, true)")
            .bind(&saved_search_path)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("restore search_path after resolve link", e))?;

        let mut pre_descendants: Option<Vec<String>> = None;
        let (loser_demoted, loser_archived) = match mode {
            ResolveMode::Demote => {
                let old_loser = if pg_ra_rt.is_some() {
                    row_attest_pg::read_pg_row_by_text_pk_in_tx(
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_MEMORIES,
                        &[loser_id],
                    )
                    .await?
                } else {
                    None
                };
                // TB-C5 — bump version on Demote to preserve optimistic concurrency.
                let res = sqlx::query(
                    "UPDATE memories
                     SET priority = $1, confidence = $2, updated_at = NOW(), version = version + 1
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
                if let Some(rt) = pg_ra_rt.as_ref() {
                    row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                        rt,
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_MEMORIES,
                        old_loser,
                        &[loser_id],
                    )
                    .await?;
                }
                (true, false)
            }
            ResolveMode::Archive => {
                let ra_loser_ids = [loser_id.to_string()];
                let ra_snap = if pg_ra_rt.is_some() {
                    Some(
                        row_attest_pg_helpers::PgMemoryReapSnapshot::capture(
                            &mut tx,
                            &ra_loser_ids,
                        )
                        .await?,
                    )
                } else {
                    None
                };
                // TB-R2-S1 — capture downstream lineage descendant IDs inside the
                // locked transaction BEFORE deleting `loser_id` cascades live
                // `memory_links` edges.
                let p_in_list = super::lineage::lineage_relation_in_list();
                let depth_cap = i32::try_from(ai_memory_core::models::vocab::LINEAGE_MAX_DEPTH)
                    .unwrap_or(i32::MAX);
                let q_hidden = ai_memory_core::models::quarantine_hidden_clause("m");
                let cte_sql = format!(
                    "WITH RECURSIVE lineage(node_id, depth, path) AS (
                         SELECT ml.source_id, 1, ARRAY[ml.target_id, ml.source_id]::TEXT[]
                         FROM memory_links ml
                         WHERE ml.target_id = $1 AND ml.relation IN ({p_in_list})
                         UNION ALL
                         SELECT ml.source_id, t.depth + 1, t.path || ml.source_id
                         FROM memory_links ml
                         JOIN lineage t ON ml.target_id = t.node_id
                         WHERE t.depth < $2 AND ml.relation IN ({p_in_list})
                           AND NOT (ml.source_id = ANY(t.path))
                     )
                     SELECT DISTINCT t.node_id
                     FROM lineage t
                     LEFT JOIN memories m ON m.id = t.node_id
                     WHERE 1 = 1 {q_hidden}"
                );
                let desc_ids: Vec<String> = sqlx::query_scalar(&cte_sql)
                    .bind(loser_id)
                    .bind(depth_cap)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("resolve_link_atomic capture descendants", e))?;
                pre_descendants = Some(desc_ids);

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

                // #2503 — sever any namespace_meta.standard_id pointing at the archived loser.
                let (_, severed) = erasure::pg_sever_namespace_standards_in_tx(&mut tx, loser_id)
                    .await
                    .map_err(|e| to_store_err("resolve_link_atomic sever standard", e))?;
                audit_anchor = audit_anchor.merge(severed);

                // #1823 G6 — append identity-only ARCHIVE revision leaf before DELETE.
                if ai_memory_security::config::append_only_enabled() {
                    let now_iso = ai_memory_core::models::write_clock::WriteClock::now()
                        .map_or_else(
                            |_| Utc::now().to_rfc3339(),
                            ai_memory_core::models::write_clock::WriteClock::canonical,
                        );
                    pg_emit_revision_leaf_if_enabled(
                        &mut tx,
                        loser_id,
                        ai_memory_security::revisions::RecordKind::Archive,
                        Some(loser_ver),
                        &loser_ns,
                        None,
                        &now_iso,
                    )
                    .await
                    .map_err(|e| to_store_err("resolve_link_atomic archive leaf", e))?;
                }

                // APPEND-ONLY-SANCTIONED (#1823 G6) — identity-only RecordKind::Archive
                // revision leaf emitted above in this same transaction before DELETE.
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
                if let (Some(rt), Some(snap)) = (pg_ra_rt.as_ref(), ra_snap) {
                    snap.attest_after(rt, &mut tx, &ra_loser_ids).await?;
                }
                (false, true)
            }
        };

        // Refresh winner's TTL floor (never pulls expiry earlier).
        let old_winner = if pg_ra_rt.is_some() {
            row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                &[winner_id],
            )
            .await?
        } else {
            None
        };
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
        if let Some(rt) = pg_ra_rt.as_ref() {
            row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                old_winner,
                &[winner_id],
            )
            .await?;
        }
        // Run AGE unprojection last (after all relational writes & row
        // attestations) because `unproject_memory_from_age_for` issues
        // transaction-scoped `SET LOCAL search_path = ag_catalog, ...` (#925).
        if loser_archived && matches!(self.kg_backend, KgBackend::Age) {
            unproject_memory_from_age_for(
                &mut tx,
                loser_id,
                &self.age_graph_name,
                self.age_session_ready,
            )
            .await?;
        }

        pg_commit_and_emit(tx, audit_anchor)
            .await
            .map_err(|e| to_store_err("commit resolve_link_atomic tx", e))?;

        // Best-effort post-commit #3324 contamination hook using pre-captured
        // endpoint rows AND descendant IDs so Archive mode still stamps lineage.
        let pre_src = Memory {
            id: winner_id.to_string(),
            namespace: winner_ns,
            memory_kind: winner_kind,
            metadata: winner_meta,
            ..Memory::default()
        };
        let pre_tgt = Memory {
            id: loser_id.to_string(),
            namespace: loser_ns,
            memory_kind: loser_kind,
            metadata: loser_meta,
            ..Memory::default()
        };
        self.stamp_on_reflection_supersedes_with_descendants_pg(
            ctx,
            &link,
            Some(&pre_src),
            Some(&pre_tgt),
            pre_descendants.as_deref(),
        )
        .await;

        Ok(ResolveOutcome {
            attest_level,
            mode,
            loser_demoted,
            loser_archived,
        })
    }
}
