// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use ai_memory_sal::sal_curator_reports::{
    PRUNE_CHUNK_ROWS, PRUNE_MAX_CHUNKS, PRUNE_MAX_DAYS, PruneReport, ROLLUP_MAX_ROWS_PER_DAY,
    daily_rollup_memory,
};

impl PostgresStore {
    /// #1579 A4 — single-transaction batch embedding write. One commit
    /// per chunk instead of N autocommit round-trips; the postgres twin
    /// of sqlite's `db::set_embeddings_batch`. Returns rows actually
    /// updated (a row deleted between scan and write counts 0).
    /// v1.0.0 #3345 — postgres arm of the curator-report backlog collapse.
    ///
    /// Same three steps as the sqlite twin (`curator::reports::prune_reports`),
    /// and the DAY FOLD itself is the shared pure
    /// [`daily_rollup_memory`], so the two backends
    /// cannot summarise the same day differently. What differs is only the
    /// dialect: `created_at` is a real `TIMESTAMPTZ` here, so the day bucket is
    /// `to_char(... AT TIME ZONE 'UTC')` and the retention stamp is a single
    /// set-based `created_at + make_interval(...)` per chunk instead of a
    /// per-row render (no text-format drift is possible on this backend).
    ///
    /// Never deletes; never shortens an expiry a row already carries.
    pub(super) async fn prune_curator_reports_inner(
        &self,
        ctx: &CallerContext,
        apply: bool,
    ) -> StoreResult<PruneReport> {
        // Admin-only: the collapse rewrites substrate rows across every owner.
        if !ctx.bypass_visibility {
            return Err(StoreError::PermissionDenied {
                action: "prune_curator_reports".to_string(),
                target: ai_memory_core::models::layer_consts::CURATOR_REPORTS_NAMESPACE.to_string(),
                reason: "admin context required".to_string(),
            });
        }
        let ns = ai_memory_core::models::layer_consts::CURATOR_REPORTS_NAMESPACE;
        // The backlog marker is the TIER, not a NULL expiry — see
        // `curator::reports::backlog_marker_tier`: `db::insert` backfills the
        // tier default (#1466), so legacy report rows carry `created_at + 7d`
        // and a NULL-expiry predicate would find nothing on a real store.
        let short = ai_memory_core::models::Tier::Short.as_str();
        let backlog: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM memories WHERE namespace = $1 AND tier <> $2",
        )
        .bind(ns)
        .bind(short)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("prune_curator_reports backlog", e))?;
        let mut report = PruneReport {
            backlog: usize::try_from(backlog).unwrap_or(0),
            dry_run: !apply,
            ..PruneReport::default()
        };
        if !apply || backlog == 0 {
            return Ok(report);
        }
        // B7' — parity with the gated sqlite twin
        // (`curator::reports::stamp_backlog_chunk`): a store under a
        // record-stop accepts NO writes, including this one. Gated HERE, past
        // the dry-run return, so a frozen store can still be ASKED how big its
        // backlog is — the read is not the write.
        self.gate_record_stop().await?;

        let now = Utc::now();
        let days: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS d \
               FROM memories WHERE namespace = $1 AND tier <> $2 \
              ORDER BY d ASC LIMIT $3",
        )
        .bind(ns)
        .bind(short)
        .bind(i64::try_from(PRUNE_MAX_DAYS).unwrap_or(i64::MAX))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("prune_curator_reports days", e))?;

        let mut chunk_budget = PRUNE_MAX_CHUNKS;
        for day in days {
            let contents: Vec<String> = sqlx::query_scalar(
                "SELECT content FROM memories \
                  WHERE namespace = $1 \
                    AND to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') = $2 \
                  ORDER BY created_at ASC LIMIT $3",
            )
            .bind(ns)
            .bind(&day)
            .bind(i64::try_from(ROLLUP_MAX_ROWS_PER_DAY).unwrap_or(i64::MAX))
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("prune_curator_reports day rows", e))?;
            // A body that will not parse is skipped, never fatal: one
            // malformed report must not stop the day being summarised.
            let bodies: Vec<serde_json::Value> = contents
                .iter()
                .filter_map(|c| serde_json::from_str(c).ok())
                .collect();
            if bodies.is_empty() {
                continue;
            }
            let mem = daily_rollup_memory(&day, &bodies, now);
            // G6 (#1823) — write the summary through the ROUTED create funnel,
            // never raw SQL. A re-fold of a day is a `(title, namespace)`
            // collision that REWRITES the prior summary's durable `content` in
            // place; done as a bare `INSERT … ON CONFLICT … DO UPDATE SET
            // content = EXCLUDED.content` that annihilates the previous version
            // OUTSIDE the signed `memory_revisions` ledger — exactly the P4
            // shape `append_only_spine_guard_g6` forbids, and exactly what the
            // sqlite twin avoids by going through `db::insert`.
            //
            // `Self::store` IS that funnel on this backend: it takes the
            // COW-supersede probe + ledger leaf, the governance / why_trace
            // gates, the #1466 expiry backfill and the quota transaction, and
            // it upserts on the SAME `memories_title_ns_uidx` key — so the
            // replace-not-append semantics the rollup depends on are preserved
            // while the ledger finally sees the rewrite. `ctx` is the admin
            // context this method already requires above, which is what puts
            // the write on the substrate-origin why_trace path (the sqlite
            // twin's `db::insert` implies the same posture).
            //
            // NOT annotated APPEND-ONLY-SANCTIONED: that marker is for a site
            // that must destroy content outside the ledger and can justify it.
            // This one has no such need — it can simply be routed, so it is.
            self.store(ctx, &mem).await?;
            report.days_rolled_up += 1;

            // Stamp ONLY the day just folded, chunked. Scoping the stamp to the
            // folded day is the same structural guarantee the sqlite twin
            // makes: `days` is capped at `PRUNE_MAX_DAYS`, so an unscoped stamp
            // would set an expiry on rows whose day has no summary standing
            // behind it — the one way this collapse could lose information.
            // Idempotent and resumable: the predicate IS the remaining work.
            while chunk_budget > 0 {
                chunk_budget -= 1;
                // Earliest-wins (`LEAST`): the collapse shortens over-long
                // substrate retention — that is its purpose — but never
                // lengthens the life of a row the store was already going to
                // reap. Rewriting the tier in the same statement is what makes
                // the pass idempotent: the marker moves with the retention.
                let stamped = if let Some(rt) = self.row_attest_runtime() {
                    let mut tx = self
                        .pool
                        .begin()
                        .await
                        .map_err(|e| to_store_err("prune_curator_reports stamp begin", e))?;
                    Self::mark_tx_row_attest_armed(&mut tx).await?;
                    let target_ids: Vec<String> = sqlx::query_scalar(
                        "SELECT id FROM memories \
                         WHERE namespace = $1 AND tier <> $3 \
                           AND to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') = $2 \
                         ORDER BY id LIMIT $4 FOR UPDATE",
                    )
                    .bind(ns)
                    .bind(&day)
                    .bind(short)
                    .bind(i64::try_from(PRUNE_CHUNK_ROWS).unwrap_or(i64::MAX))
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("prune_curator_reports select ids", e))?;
                    if target_ids.is_empty() {
                        tx.commit()
                            .await
                            .map_err(|e| to_store_err("prune_curator_reports commit", e))?;
                        0
                    } else {
                        let before = row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                            &mut tx,
                            ai_memory_sal::row_attest::TABLE_MEMORIES,
                            "id",
                            &target_ids,
                        )
                        .await?;
                        let n = sqlx::query(
                            "UPDATE memories \
                                SET tier = $3, \
                                    expires_at = LEAST( \
                                        COALESCE(expires_at, \
                                                 created_at + make_interval(hours => $2)), \
                                        created_at + make_interval(hours => $2)) \
                              WHERE id = ANY($1)",
                        )
                        .bind(&target_ids)
                        .bind(
                            i32::try_from(
                                ai_memory_sal::sal_curator_reports::CURATOR_REPORT_TTL_HOURS,
                            )
                            .unwrap_or(i32::MAX),
                        )
                        .bind(short)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| to_store_err("prune_curator_reports stamp", e))?
                        .rows_affected();
                        if n > 0 {
                            let after = row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                                &mut tx,
                                ai_memory_sal::row_attest::TABLE_MEMORIES,
                                "id",
                                &target_ids,
                            )
                            .await?;
                            row_attest_pg_helpers::attest_pg_diff_in_tx(
                                &rt,
                                &mut tx,
                                ai_memory_sal::row_attest::TABLE_MEMORIES,
                                before,
                                after,
                            )
                            .await?;
                        }
                        tx.commit()
                            .await
                            .map_err(|e| to_store_err("prune_curator_reports commit", e))?;
                        n
                    }
                } else {
                    sqlx::query(
                        "UPDATE memories \
                            SET tier = $5, \
                                expires_at = LEAST( \
                                    COALESCE(expires_at, \
                                             created_at + make_interval(hours => $2)), \
                                    created_at + make_interval(hours => $2)) \
                          WHERE id IN (SELECT id FROM memories \
                                        WHERE namespace = $1 AND tier <> $5 \
                                          AND to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') \
                                              = $4 \
                                        ORDER BY id LIMIT $3)",
                    )
                    .bind(ns)
                    .bind(
                        i32::try_from(ai_memory_sal::sal_curator_reports::CURATOR_REPORT_TTL_HOURS)
                            .unwrap_or(i32::MAX),
                    )
                    .bind(i64::try_from(PRUNE_CHUNK_ROWS).unwrap_or(i64::MAX))
                    .bind(&day)
                    .bind(short)
                    .execute(&self.pool)
                    .await
                    .map_err(|e| to_store_err("prune_curator_reports stamp", e))?
                    .rows_affected()
                };
                if stamped == 0 {
                    break;
                }
                report.stamped += usize::try_from(stamped).unwrap_or(0);
            }
        }
        Ok(report)
    }

    pub(super) async fn run_gc_inner(&self, archive: bool) -> StoreResult<usize> {
        self.gate_record_stop().await?;
        // #10830 (STD1-P1-6) — fold pending recall-access TTL extensions BEFORE
        // evaluating expiry, failing closed (skipping eviction) on error so
        // recently recalled memories are never wrongly evicted or crypto-erased.
        self.fold_recall_accesses_inner().await?;
        // #1026 (CRITICAL, 2026-05-21): wrap archive-INSERT + live-DELETE
        // in a single transaction. Pre-#1026 each statement auto-committed
        // on the unwrapped pool — a crash, statement_timeout, or pool
        // checkout failure between them could leave rows in BOTH tables
        // (or rows archive-copied with stale data on later re-run since
        // ON CONFLICT DO UPDATE clobbers archived_at/archive_reason).
        // Pinned by `tests/store_parity_gaps.rs::run_gc_is_transactional_1026`
        // (crash-injection: drop tx mid-flow, assert no orphans).
        let now = chrono::Utc::now();
        let cutoff = crate::test_hooks::eval_clock_at(now);
        // v1.0.0 #3520 — routed through the shared bounded-retry funnel:
        // this is the `size_gc` twin (archive-copy + link snapshot +
        // cascade DELETE + AGE unprojection in one tx), so it races a
        // concurrent bootstrap's relation-level ShareLock the same way and
        // can be picked as the deadlock victim. `cutoff` is pinned OUTSIDE the
        // loop on purpose: every attempt evaluates the SAME `expires_at <
        // $1` horizon, so a retry cannot widen the eviction set. Nothing in
        // the block below has an effect outside the transaction.
        let mut retry = tx_retry::TxRetry::new("run_gc sweep tx");
        let evicted_count: usize = loop {
            let attempt: StoreResult<usize> = async {
                let mut tx = self
                    .pool
                    .begin()
                    .await
                    .map_err(|e| to_store_err("gc begin tx", e))?;
                // #4330 — read AND lock the victim set up front, ascending by
                // `id COLLATE "C"` (CONCURRENCY-04); every later statement runs
                // over exactly that locked set, on both the archive and the
                // hard-delete path.
                let victims = lock_order_4329::lock_expired_set(&mut tx, cutoff).await?;
                let locked: Vec<String> = victims.iter().map(|(id, _, _)| id.clone()).collect();
                let pg_ra_rt = self.row_attest_runtime();
                let ra_snap = if pg_ra_rt.is_some() {
                    Self::mark_tx_row_attest_armed(&mut tx).await?;
                    Some(row_attest_pg_helpers::PgMemoryReapSnapshot::capture(&mut tx, &locked).await?)
                } else {
                    None
                };

                if archive {
                    sqlx::query(&format!(
                        "INSERT INTO archived_memories (
                            id, tier, namespace, title, content, tags, priority, confidence,
                            source, access_count, created_at, updated_at, last_accessed_at,
                            expires_at, archived_at, archive_reason, metadata,
                            embedding, embedding_dim, embedding_space, original_tier, original_expires_at,
                            -- #1025 (CRITICAL, 2026-05-21) — full v0.7.0 column carry.
                            reflection_depth, atomised_into, atom_of, memory_kind,
                            entity_id, persona_version, citations, source_uri, source_span,
                            confidence_source, confidence_signals, confidence_decayed_at,
                            -- #2196 - carry lifecycle_state through the TTL archive so a
                            -- non-open state survives archive->restore (postgres parity).
                            mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, cid, cid_genesis, authority_origin, falsifiers, review_due_at
                        )
                        SELECT id, tier, namespace, title, content, tags, priority, confidence,
                               source, access_count, created_at, updated_at, last_accessed_at,
                               expires_at, $3::timestamptz, 'ttl_expired', metadata,
                               embedding, embedding_dim, embedding_space, tier, expires_at,
                               reflection_depth, atomised_into, atom_of, memory_kind,
                               entity_id, persona_version, citations, source_uri, source_span,
                               confidence_source, confidence_signals, confidence_decayed_at,
                               mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, cid, cid_genesis, authority_origin, falsifiers, review_due_at
                        FROM memories
                        WHERE expires_at IS NOT NULL AND expires_at < $1
                          AND id = ANY($2::text[])
                        -- #2195 - LAST-WINS re-archive parity with sqlite INSERT OR REPLACE.
                        {SQL_ARCHIVE_ON_CONFLICT_LAST_WINS}"
                    ))
                    .bind(cutoff)
                    .bind(&locked)
                    .bind(now)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("gc archive copy", e))?;

                    // #3161 (v1.0.0) — DATA-LOSS CLOSE, postgres twin of the SQLite
                    // `storage::gc` snapshot. The archive copy above moves only the
                    // memory ROW; `memory_links` carries an `ON DELETE CASCADE` FK on
                    // both endpoints, so the RETURNING DELETE below reaps every edge of
                    // every TTL-evicted row and `archive_restore` used to bring the row
                    // back with an EMPTY edge graph — while `archive_by_ids` (the
                    // manual/forget funnel) has snapshotted them since #1771. Set-based
                    // over the SAME expiry predicate the DELETE uses, inside the SAME
                    // tx, BEFORE the delete. Idempotent via the PK `ON CONFLICT DO
                    // NOTHING`, so an edge already snapshotted by another funnel is
                    // left untouched.
                    sqlx::query(
                        "INSERT INTO archived_memory_links (
                             source_id, target_id, relation, created_at, valid_from,
                             valid_until, observed_by, signature, attest_level, archived_at,
                             source_cid, target_cid
                         )
                         SELECT ml.source_id, ml.target_id, ml.relation, ml.created_at,
                                ml.valid_from, ml.valid_until, ml.observed_by,
                                ml.signature, ml.attest_level, $1::timestamptz,
                                ml.source_cid, ml.target_cid
                         FROM memory_links ml
                         WHERE ml.source_id = ANY($2::text[])
                            OR ml.target_id = ANY($2::text[])
                         ON CONFLICT (source_id, target_id, relation) DO NOTHING",
                    )
                    .bind(now)
                    .bind(&locked)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("gc snapshot links", e))?;
                }

                // v1.0.0 #3177 [data-integrity/security, BLOCKING] — MANDATORY
                // tombstone + crypto-erase on the HARD-DELETE (non-archive) eviction
                // path, BEFORE the DELETE, in THIS tx.
                //
                // `grep -rn evict_tombstone_and_erase src/` matched the sqlite gc /
                // size_gc callers ONLY: the postgres twins DELETEd outright. Two
                // consequences, both prime-directive-class:
                //   * a TTL-evicted ENCRYPTED row left its per-record envelope key
                //     intact, so the retention/erasure claim held on sqlite and not on
                //     postgres — a backend-dependent erasure guarantee;
                //   * the eviction left NO forget-tombstone, so a federated peer's
                //     copy of the evicted row was accepted straight back by
                //     `apply_remote_memory` under LWW. On sqlite the tombstone refuses
                //     it. "Evicted" that silently un-evicts is data the operator
                //     believes is gone.
                //
                // When `archive` is true the row is COPIED to `archived_memories`
                // first — a recoverable MOVE, not an erasure — so no tombstone/erase
                // there, exactly as the sqlite twin reasons; the archive reaper is the
                // erasure point for archived rows.
                //
                // The victim set is read `FOR UPDATE` (ascending id, #4330) at the top
                // of this transaction and every statement below is pinned to it, so the
                // erased + tombstoned set and the deleted set cannot diverge.
                // #7241 - the audit anchor is emitted only after the COMMIT below.
                let anchor = if archive {
                    ai_memory_security::governance::audit::PendingAuditAnchor::none()
                } else {
                    crate::postgres_parity::evict_tombstone_and_erase_in_tx(&mut tx, &victims, now)
                        .await?
                };

                // #1783 — RETURNING id so the TTL-evicted set is known for AGE
                // unprojection in THIS tx. gc is the most common delete path; the
                // v70 "don't snapshot auto-eviction" restore-rationale never
                // transferred to a SECONDARY query index — a gc-evicted memory still
                // leaves a ghost :Memory node/edges that kg_query would return. (That
                // rationale is now retired outright: #3161 snapshots the edge graph
                // on this funnel too, immediately above.)
                //
                // v1.0.0 #3177 — on the HARD-DELETE path the DELETE is PINNED to the
                // exact id set that was just tombstoned + crypto-erased, rather than
                // re-evaluating `expires_at < $1` a second time. Postgres runs this tx
                // at READ COMMITTED, so a row committed by a concurrent writer between
                // the `FOR UPDATE` victim read and this statement — a fresh row that is
                // ALREADY expired, which `store` accepts — would otherwise satisfy the
                // predicate and be deleted with NO tombstone and NO erase: precisely
                // the #3177 defect, reintroduced through a race. The sqlite twin cannot
                // hit this because `BEGIN IMMEDIATE` holds the single writer lock for
                // the whole sweep; on postgres the id pin is the equivalent guarantee.
                // Such a row is simply left for the next gc tick, which tombstones it
                // properly. Since #4330 the archive path is pinned to the same locked
                // set (its archive copy, link snapshot and DELETE), so a late-expiring
                // row is never deleted without its archive copy.
                let evicted: Vec<(String, String)> = sqlx::query_as(
                    "DELETE FROM memories WHERE expires_at IS NOT NULL AND expires_at < $1 \
                       AND id = ANY($2) \
                     RETURNING id, namespace",
                )
                .bind(cutoff)
                .bind(&locked)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| to_store_err("gc delete", e))?;

                if let (Some(rt), Some(snap)) = (pg_ra_rt.as_ref(), ra_snap) {
                    snap.attest_after(rt, &mut tx, &locked).await?;
                }

                if matches!(self.kg_backend, KgBackend::Age) {
                    for (id, _) in &evicted {
                        unproject_memory_from_age_for(
                &mut tx,
                id,
                &self.age_graph_name,
                self.age_session_ready,
            )
            .await?;
                    }
                }

                // APPEND-ONLY-SANCTIONED (#1823 G6) — capture-then-compact: append
                // ONE identity-only EXPIRE leaf per TTL-evicted id IN THIS tx (the
                // DELETE ran with RETURNING, so a rollback discards leaf + delete
                // together). Gated so flag-OFF appends nothing.
                if ai_memory_security::config::append_only_enabled() {
                    let now_str = now.to_rfc3339();
                    for (id, ns) in &evicted {
                        pg_emit_revision_leaf_if_enabled(
                            &mut tx,
                            id,
                            ai_memory_security::revisions::RecordKind::Expire,
                            None,
                            ns,
                            None,
                            &now_str,
                        )
                        .await
                        .map_err(|e| to_store_err("append expire revision leaf", e))?;
                    }
                }

                pg_commit_and_emit(tx, anchor)
                    .await
                    .map_err(|e| to_store_err("gc commit", e))?;
                Ok(evicted.len())
            }
            .await;
            match attempt {
                Ok(n) => break n,
                Err(e) => retry.consider(e).await?,
            }
        };

        // #2503 — best-effort HEAL of namespace_meta dangling references.
        // This sweep used to DELETE the dangling row, which made it the back
        // door onto the reap-path confinement: a severance the delete path
        // deliberately preserved would be erased on the next gc tick, silently
        // restoring allow-on-silence. It now performs the SAME sever, so a
        // dangle always becomes SEVERED, never ABSENT, on both backends.
        if let Some(rt) = self.row_attest_runtime() {
            let _: StoreResult<()> = async {
                let mut tx = self
                    .pool
                    .begin()
                    .await
                    .map_err(|e| to_store_err("gc heal namespace_meta begin", e))?;
                Self::mark_tx_row_attest_armed(&mut tx).await?;
                let before = row_attest_pg_helpers::read_pg_all_rows_in_tx(
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_NAMESPACE_META,
                )
                .await?;
                let n = sqlx::query(SQL_HEAL_DANGLING_NAMESPACE_META)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("gc heal namespace_meta", e))?
                    .rows_affected();
                if n > 0 {
                    let after = row_attest_pg_helpers::read_pg_all_rows_in_tx(
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_NAMESPACE_META,
                    )
                    .await?;
                    row_attest_pg_helpers::attest_pg_diff_in_tx(
                        &rt,
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_NAMESPACE_META,
                        before,
                        after,
                    )
                    .await?;
                }
                tx.commit()
                    .await
                    .map_err(|e| to_store_err("gc heal namespace_meta commit", e))?;
                Ok(())
            }
            .await;
        } else {
            let _ = sqlx::query(SQL_HEAL_DANGLING_NAMESPACE_META)
                .execute(&self.pool)
                .await;
        }

        // #3011 parity (v1.0.0 batch-2) — reap caller-declared-ephemeral
        // (expired) coordination signals, the postgres twin of the sqlite gc
        // chokepoint's `crate::signals::prune_expired` call
        // (`crate::storage::gc`). Without it a postgres deployment honored
        // `signals.expires_at` on the WRITE side (the column is persisted by
        // `signal_send`) but never reaped, so ephemeral signals accumulated
        // unbounded and kept surfacing in `signal_inbox` — the documented TTL
        // contract was false on postgres.
        //
        // Deliberately OUTSIDE the #1026 transaction and best-effort
        // (WARN-only), mirroring both the sqlite posture (best-effort from the
        // gc chokepoint) and the `SQL_HEAL_DANGLING_NAMESPACE_META` sweep
        // immediately above: a failed reap degrades to "signals live one more
        // sweep", never to a rolled-back memory eviction. ERRORS-19 — the
        // discard is explicit and the failure is observed, not dropped.
        if let Err(e) = sqlx::query(SQL_PRUNE_EXPIRED_SIGNALS)
            .bind(chrono::Utc::now().timestamp())
            .execute(&self.pool)
            .await
        {
            tracing::warn!(
                target: TRACE_TARGET,
                err = %to_store_err("prune expired signals", e),
                "expired-signal prune failed (in gc); will retry next sweep"
            );
        }

        // #3464 — reap expired challenges after the memory tx; failure must not
        // roll back an otherwise valid eviction.
        let challenge_now = ai_memory_core::validate::canonical_rfc3339(&Utc::now().to_rfc3339());
        if let Err(e) = sqlx::query(SQL_PRUNE_EXPIRED_PUBKEY_CHALLENGES)
            .bind(&challenge_now)
            .execute(&self.pool)
            .await
        {
            tracing::warn!(
                target: TRACE_TARGET,
                err = %to_store_err("prune expired pubkey bind challenges", e),
                "expired-pubkey-bind-challenge prune failed (in gc); will retry next sweep"
            );
        }

        Ok(evicted_count)
    }

    pub(super) async fn size_gc_inner(
        &self,
        namespace: &str,
        max_corpus_bytes: i64,
        archive: bool,
    ) -> StoreResult<usize> {
        self.gate_record_stop().await?;
        // v0.8.0 Pillar-2.5 (#1709) — corpus byte-cap eviction, the
        // postgres twin of `crate::storage::size_gc`. Same metric
        // (`SUM(length(title)+length(content)+length(metadata))` over the
        // live rows in `namespace`), same lowest-value-first eviction
        // order, same archive-before-delete restorability. Deterministic +
        // LLM-free. A non-positive cap is a no-op.
        if max_corpus_bytes <= 0 {
            return Ok(0);
        }

        // #10830 (STD1-P1-6) — fold pending recall accesses BEFORE ranking
        // victims by tier / priority / access_count / last_accessed_at, failing
        // closed (skipping eviction) if the fold fails.
        self.fold_recall_accesses_inner().await?;

        let mut corpus: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(\
                 length(title) + length(content) + length(metadata::text)), 0)::bigint \
             FROM memories WHERE namespace = $1",
        )
        .bind(namespace)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("size_gc corpus sum", e))?;

        if corpus <= max_corpus_bytes {
            return Ok(0);
        }

        let mut evicted = 0usize;
        while corpus > max_corpus_bytes {
            // Lowest-value victim: least-durable tier first, then lowest
            // priority / access_count / last_accessed_at. NULLS FIRST on
            // last_accessed_at so never-accessed rows evict first.
            let victim: Option<(String, i64)> = sqlx::query_as(
                "SELECT id, \
                     (length(title) + length(content) + length(metadata::text))::bigint \
                 FROM memories WHERE namespace = $1 \
                 ORDER BY CASE tier \
                     WHEN 'short' THEN 0 WHEN 'mid' THEN 1 WHEN 'long' THEN 2 ELSE 3 END ASC, \
                 priority ASC, access_count ASC, last_accessed_at ASC NULLS FIRST \
                 LIMIT 1",
            )
            .bind(namespace)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("size_gc next victim", e))?;

            let Some((id, row_bytes)) = victim else {
                break;
            };

            // One transaction per victim: archive-INSERT + live-DELETE, the
            // same atomicity contract `run_gc` holds per-#1026 so a crash
            // mid-flow never leaves a row in both tables.
            //
            // v1.0.0 #3520 — routed through the shared bounded-retry
            // funnel. A concurrent bootstrap's `CREATE INDEX IF NOT
            // EXISTS` takes a relation-level ShareLock, so PostgreSQL can
            // pick THIS transaction as the deadlock victim — the observed
            // `size_gc delete victim: ... deadlock detected`. That abort
            // is a FULL rollback, and the block below has no effect
            // outside the transaction (`evicted` / `corpus` advance only
            // after the commit returns), so re-running it is a first
            // attempt against an unchanged database, never a partial
            // replay.
            let mut retry = tx_retry::TxRetry::new("size_gc victim tx");
            loop {
                let attempt: StoreResult<()> = async {
                    let mut tx = self
                        .pool
                        .begin()
                        .await
                        .map_err(|e| to_store_err("size_gc begin tx", e))?;
                    let pg_ra_rt = self.row_attest_runtime();
                    let ra_ids = [id.clone()];
                    let ra_snap = if pg_ra_rt.is_some() {
                        Self::mark_tx_row_attest_armed(&mut tx).await?;
                        Some(
                            row_attest_pg_helpers::PgMemoryReapSnapshot::capture(&mut tx, &ra_ids)
                                .await?,
                        )
                    } else {
                        None
                    };

                    // #7241 - the audit anchor is emitted only after the COMMIT below.
                    let mut anchor = ai_memory_security::governance::audit::PendingAuditAnchor::none();
                    if archive {
                        sqlx::query(&format!(
                            "INSERT INTO archived_memories (
                                id, tier, namespace, title, content, tags, priority, confidence,
                                source, access_count, created_at, updated_at, last_accessed_at,
                                expires_at, archived_at, archive_reason, metadata,
                                embedding, embedding_dim, embedding_space, original_tier, original_expires_at,
                                reflection_depth, atomised_into, atom_of, memory_kind,
                                entity_id, persona_version, citations, source_uri, source_span,
                                confidence_source, confidence_signals, confidence_decayed_at,
                                mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, cid, cid_genesis, authority_origin, falsifiers, review_due_at
                            )
                            SELECT id, tier, namespace, title, content, tags, priority, confidence,
                                   source, access_count, created_at, updated_at, last_accessed_at,
                                   expires_at, now(), 'size_gc', metadata,
                                   embedding, embedding_dim, embedding_space, tier, expires_at,
                                   reflection_depth, atomised_into, atom_of, memory_kind,
                                   entity_id, persona_version, citations, source_uri, source_span,
                                   confidence_source, confidence_signals, confidence_decayed_at,
                                   mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, cid, cid_genesis, authority_origin, falsifiers, review_due_at
                            FROM memories
                            WHERE id = $1
                            -- #2195 - LAST-WINS re-archive parity with sqlite INSERT OR REPLACE.
                            {SQL_ARCHIVE_ON_CONFLICT_LAST_WINS}"
                        ))
                        .bind(&id)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| to_store_err("size_gc archive copy", e))?;
                        // v1.0.0 #3177 / #3161 — snapshot the victim's `memory_links`
                        // into `archived_memory_links` BEFORE the same-tx cascade
                        // DELETE reaps them (FK `ON DELETE CASCADE`). Release already
                        // inlined this SQL (#3161); this cluster routes it through
                        // the `postgres_parity` helper so `forget` / `archive_by_ids`
                        // / `size_gc` share one snapshot funnel.
                        crate::postgres_parity::archive_links_for_memory_in_tx(&mut tx, &id).await?;
                    } else {
                        // v1.0.0 #3177 [data-integrity/security, BLOCKING] —
                        // MANDATORY tombstone + crypto-erase on the byte-cap
                        // HARD-DELETE eviction, BEFORE the DELETE, in THIS tx. Same
                        // defect and same reasoning as the `run_gc` twin above: the
                        // sqlite `size_gc` has called `evict_tombstone_and_erase`
                        // unconditionally on this branch since #1956, the postgres
                        // twin DELETEd outright — leaving an encrypted row's key
                        // intact and no federation resurrection guard.
                        let evict_agent: Option<String> =
                            sqlx::query_scalar(super::cv_b2_b5_b6::SQL_SELECT_MEMORY_OWNER_AGENT_ID)
                                .bind(&id)
                                .fetch_optional(&mut *tx)
                                .await
                                .map_err(|e| to_store_err("size_gc read evict agent", e))?
                                .flatten();
                        let victim = [(id.clone(), namespace.to_string(), evict_agent)];
                        anchor = crate::postgres_parity::evict_tombstone_and_erase_in_tx(
                            &mut tx,
                            &victim,
                            chrono::Utc::now(),
                        )
                        .await?;
                    }

                    // APPEND-ONLY-SANCTIONED (#1823 G6) — capture-then-compact:
                    // append ONE identity-only EVICT leaf for this victim IN THIS
                    // tx BEFORE the delete. The inline literal is routed through the
                    // SQL_DELETE_MEMORY_BY_ID SSOT (#1823 worklist). Gated so
                    // flag-OFF appends nothing.
                    if ai_memory_security::config::append_only_enabled() {
                        pg_emit_revision_leaf_if_enabled(
                            &mut tx,
                            &id,
                            ai_memory_security::revisions::RecordKind::Evict,
                            None,
                            namespace,
                            None,
                            &chrono::Utc::now().to_rfc3339(),
                        )
                        .await
                        .map_err(|e| to_store_err("append evict revision leaf", e))?;
                    }
                    sqlx::query(SQL_DELETE_MEMORY_BY_ID)
                        .bind(&id)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| to_store_err("size_gc delete victim", e))?;

                    if let (Some(rt), Some(snap)) = (pg_ra_rt.as_ref(), ra_snap) {
                        snap.attest_after(rt, &mut tx, &ra_ids).await?;
                    }

                    // #1783 — remove the evicted victim's AGE projection in this tx.
                    if matches!(self.kg_backend, KgBackend::Age) {
                        unproject_memory_from_age_for(
                &mut tx,
                &id,
                &self.age_graph_name,
                self.age_session_ready,
            )
            .await?;
                    }

                    pg_commit_and_emit(tx, anchor)
                        .await
                        .map_err(|e| to_store_err("size_gc commit", e))?;
                    Ok(())
                }
                .await;
                match attempt {
                    Ok(()) => break,
                    Err(e) => retry.consider(e).await?,
                }
            }

            evicted += 1;
            corpus -= row_bytes;
        }

        // #2503 — best-effort HEAL of namespace_meta dangling references, same
        // shape as run_gc's trailing sweep (sever, never delete).
        if let Some(rt) = self.row_attest_runtime() {
            let _: StoreResult<()> = async {
                let mut tx = self
                    .pool
                    .begin()
                    .await
                    .map_err(|e| to_store_err("gc heal namespace_meta begin", e))?;
                Self::mark_tx_row_attest_armed(&mut tx).await?;
                let before = row_attest_pg_helpers::read_pg_all_rows_in_tx(
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_NAMESPACE_META,
                )
                .await?;
                let n = sqlx::query(SQL_HEAL_DANGLING_NAMESPACE_META)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("gc heal namespace_meta", e))?
                    .rows_affected();
                if n > 0 {
                    let after = row_attest_pg_helpers::read_pg_all_rows_in_tx(
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_NAMESPACE_META,
                    )
                    .await?;
                    row_attest_pg_helpers::attest_pg_diff_in_tx(
                        &rt,
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_NAMESPACE_META,
                        before,
                        after,
                    )
                    .await?;
                }
                tx.commit()
                    .await
                    .map_err(|e| to_store_err("gc heal namespace_meta commit", e))?;
                Ok(())
            }
            .await;
        } else {
            let _ = sqlx::query(SQL_HEAL_DANGLING_NAMESPACE_META)
                .execute(&self.pool)
                .await;
        }

        Ok(evicted)
    }
}
