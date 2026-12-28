// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// v0.7.0.1 S79 — sanitize a free-text recall query into an OR-joined
/// `tsquery` lexeme list compatible with PostgreSQL's
/// `to_tsquery('english', $1)`.
///
/// Mirrors the SQLite `sanitize_fts_query(_, true)` contract used by
/// `db::recall_hybrid` so postgres-backed daemons return the same
/// candidate pool the FTS5 path returns: every token is wrapped in a
/// quoted lexeme and the lexemes are OR-joined with `|`. The previous
/// `plainto_tsquery('english', $1)` implementation AND-joins every
/// lemma, which surfaces as empty recall on multi-token queries
/// whose terms never co-occur in a single row (HALT v0.7.0 R1 S79:
/// `cat sleeping`, `rust ownership`, `compile time safety` returned
/// zero rows even when the namespace held semantically-related
/// content).
///
/// Sanitization rules:
///   * collapse Unicode whitespace into a single ASCII space
///   * strip every char that is NOT an ASCII alphanumeric or one of
///     `_-` — this blocks the FTS5/tsquery operator surface
///     (`& | ! ( ) : * ' "`) so a malicious query can't smuggle a
///     boolean expression past the matcher
///   * filter out tokens shorter than 2 chars after sanitization
///     (keeps stop-word noise out of the matcher; matches the
///     SQLite minimum-token-length convention)
///   * cap to 16 tokens so a pathologically long query can't blow
///     up the planner
///   * fall back to a sentinel `'_empty_'` lexeme when every token
///     was dropped — `to_tsquery` rejects an empty string with a
///     parse error and we want a clean "no results" rather than a
///     500.
pub(super) fn build_or_tsquery(query: &str) -> String {
    const MAX_TOKENS: usize = 16;
    let tokens: Vec<String> = query
        .split_whitespace()
        .map(|raw| {
            raw.chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect::<String>()
        })
        .filter(|t| t.len() >= 2)
        .take(MAX_TOKENS)
        .map(|t| format!("'{}'", t.to_lowercase()))
        .collect();
    if tokens.is_empty() {
        return "'_empty_'".to_string();
    }
    tokens.join(" | ")
}

impl PostgresStore {
    /// v0.7.0 Gap 3 (issue #886) — insert one or more
    /// `recall_observations` rows under a single `recall_id`. Postgres
    /// twin of [`crate::observations::record_recall`].
    ///
    /// Idempotent via `ON CONFLICT (recall_id, memory_id) DO NOTHING`
    /// — replaying the same recall is a no-op rather than a
    /// constraint violation.
    ///
    /// `candidates` is a slice of `(memory_id, retriever, rank, score)`
    /// tuples. Returns the number of rows actually inserted (excludes
    /// ON CONFLICT no-ops).
    ///
    /// # Round-trip shape (#2581, v1.0.0)
    ///
    /// This is ONE statement regardless of `candidates.len()`. Pre-#2581 it
    /// was `BEGIN` + one `INSERT` PER CANDIDATE + `COMMIT`, so a recall cost
    /// `2 + limit` network round trips and recall was **O(limit) in round
    /// trips** — measured on the live tier at 20.6 / 48.7 / 85.3 ms for
    /// 10 / 25 / 50 candidates, against a FLAT 4.3 / 4.9 / 5.2 ms for the
    /// batched form. The ledger is the only write a (otherwise pure, #1869
    /// P0-1) recall performs, so that cost landed directly on read latency.
    ///
    /// **This is a LATENCY fix only — the ledger rows are byte-identical.**
    /// Same eight columns, same values, same `folded = FALSE`, same
    /// `observed_at` default, same `ON CONFLICT (recall_id, memory_id) DO
    /// NOTHING` disposition, same all-or-nothing atomicity, and the same
    /// returned count of rows ACTUALLY inserted. Verified on the live tier:
    /// an intra-batch duplicate `memory_id` behaves identically in both
    /// forms — the first entry inserts and the second is a silent conflict
    /// no-op (first-wins), because `DO NOTHING` treats a repeated
    /// speculative insertion within one command as a conflict.
    ///
    /// The explicit transaction is gone because a SINGLE statement already
    /// carries the identical all-or-nothing guarantee under postgres'
    /// implicit transaction — `BEGIN; <one statement>; COMMIT;` adds two
    /// round trips and nothing else. `observed_at` still lands identical
    /// across every row of a call (it defaults to `now()`, which is the
    /// transaction timestamp — one transaction either way).
    ///
    /// ## Do NOT convert this to `ON CONFLICT ... DO UPDATE`
    ///
    /// `DO NOTHING` is what makes the batched form tolerate an intra-batch
    /// duplicate. `DO UPDATE` raises `21000: ON CONFLICT DO UPDATE command
    /// cannot affect row a second time` for the SAME input the per-row loop
    /// accepted — turning a duplicate candidate id into a hard failure on
    /// an APPEND-ONLY AUDIT surface. If the ledger ever needs update
    /// semantics, de-duplicate `candidates` by `memory_id` FIRST.
    pub async fn recall_observation_insert(
        &self,
        recall_id: &str,
        candidates: &[(String, String, i64, f64)],
        agent_id: Option<&str>,
        namespace: Option<&str>,
    ) -> StoreResult<usize> {
        if candidates.is_empty() {
            return Ok(0);
        }
        // v1.0.0 (#1953) — recall is unconditionally pure: the
        // deprecated AI_MEMORY_RECALL_TOUCH_SYNC=1 legacy flag (which
        // used to pre-mark rows `folded = TRUE` when the recall had
        // already touched synchronously) was removed. Every inserted
        // row now lands `folded = FALSE` and the always-running fold
        // applies the ladders exactly once.
        let folded = false;

        // #2581 — UNNEST over four parallel arrays rather than a multi-row
        // `VALUES` list. `candidates` is bounded by `LIST_MAX_LIMIT`, so a
        // VALUES form would emit up to ~5k bind parameters AND a DIFFERENT
        // SQL string per candidate count — thrashing sqlx's per-connection
        // prepared-statement cache and sitting one order of magnitude below
        // the extended protocol's hard 65535-parameter ceiling. UNNEST is
        // EIGHT parameters for any N, one cached plan forever. The four
        // per-call-constant values (`recall_id`, `agent_id`, `namespace`,
        // `folded`) are hoisted to scalars instead of being replicated into
        // arrays. Matches the existing `UNNEST($1::text[], …)` house shape
        // used by `set_embeddings_batch` and the title/namespace probe.
        let memory_ids: Vec<&str> = candidates.iter().map(|c| c.0.as_str()).collect();
        let retrievers: Vec<&str> = candidates.iter().map(|c| c.1.as_str()).collect();
        let ranks: Vec<i64> = candidates.iter().map(|c| c.2).collect();
        let scores: Vec<f64> = candidates.iter().map(|c| c.3).collect();

        // The array element types are cast EXPLICITLY: `rank` is BIGINT and
        // `score` is DOUBLE PRECISION in the schema, and leaving either to
        // inference would let a future column-type change bind silently
        // wrong. `rank` is also a reserved-ish window-function name, so the
        // UNNEST alias calls it `rnk` and the INSERT column list names the
        // real column — no bare ambiguous `rank` in a table alias.
        if let Some(rt) = self.row_attest_runtime() {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("insert recall_observation begin", e))?;
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let before = row_attest_pg_helpers::read_pg_rows_by_col_eq_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_RECALL_OBSERVATIONS,
                "recall_id",
                recall_id,
            )
            .await?;
            let written = sqlx::query(
                "INSERT INTO recall_observations
                    (recall_id, memory_id, retriever, rank, score, agent_id, namespace, folded)
                 SELECT $1, u.memory_id, u.retriever, u.rnk, u.score, $6, $7, $8
                   FROM UNNEST($2::text[], $3::text[], $4::bigint[], $5::float8[])
                        AS u(memory_id, retriever, rnk, score)
                 ON CONFLICT (recall_id, memory_id) DO NOTHING",
            )
            .bind(recall_id)
            .bind(&memory_ids)
            .bind(&retrievers)
            .bind(&ranks)
            .bind(&scores)
            .bind(agent_id)
            .bind(namespace)
            .bind(folded)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("insert recall_observation", e))?
            .rows_affected();
            if written > 0 {
                let after = row_attest_pg_helpers::read_pg_rows_by_col_eq_in_tx(
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_RECALL_OBSERVATIONS,
                    "recall_id",
                    recall_id,
                )
                .await?;
                row_attest_pg_helpers::attest_pg_diff_in_tx(
                    &rt,
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_RECALL_OBSERVATIONS,
                    before,
                    after,
                )
                .await?;
            }
            tx.commit()
                .await
                .map_err(|e| to_store_err("insert recall_observation commit", e))?;
            return Ok(usize::try_from(written).unwrap_or(0));
        }
        let written = sqlx::query(
            "INSERT INTO recall_observations
                (recall_id, memory_id, retriever, rank, score, agent_id, namespace, folded)
             SELECT $1, u.memory_id, u.retriever, u.rnk, u.score, $6, $7, $8
               FROM UNNEST($2::text[], $3::text[], $4::bigint[], $5::float8[])
                    AS u(memory_id, retriever, rnk, score)
             ON CONFLICT (recall_id, memory_id) DO NOTHING",
        )
        .bind(recall_id)
        .bind(&memory_ids)
        .bind(&retrievers)
        .bind(&ranks)
        .bind(&scores)
        .bind(agent_id)
        .bind(namespace)
        .bind(folded)
        .execute(&self.pool)
        .await
        .map_err(|e| to_store_err("insert recall_observation", e))?
        .rows_affected();
        Ok(usize::try_from(written).unwrap_or(0))
    }

    /// v0.7.0 Gap 3 (issue #886) — TTL-based prune of the
    /// `recall_observations` ledger. Postgres twin of
    /// [`crate::observations::gc::prune`].
    ///
    /// Deletes every row whose `observed_at` is older than `ttl_days`
    /// days. Returns the count of rows pruned. Safe to invoke
    /// concurrently with `recall_observation_insert`.
    pub async fn recall_observation_gc(&self, ttl_days: i64) -> StoreResult<usize> {
        let cutoff = chrono::Utc::now() - chrono::Duration::days(ttl_days.max(1));
        self.recall_observation_prune_guarded(cutoff, Self::RECALL_OBSERVATION_PRUNE_CHUNK_LIMIT)
            .await
    }

    /// Maximum rows deleted per chunk in [`Self::recall_observation_prune_guarded`]
    /// (`#10830` `PERF-P1-5`), bounding per-statement lock duration and WAL spikes.
    pub const RECALL_OBSERVATION_PRUNE_CHUNK_LIMIT: i64 = 5_000;

    /// v0.9.0 P0-1 (#1869) + PERF-P1-5 (#10830) — folded-guarded ledger prune
    /// shared by the inherent + trait `recall_observation_gc` twins. Deletes in
    /// bounded `ctid` chunks (`chunk_limit`, clamped to `>= 1`; production callers
    /// pass [`Self::RECALL_OBSERVATION_PRUNE_CHUNK_LIMIT`]) so multi-week runs
    /// never hold long table-wide delete locks or bloat WAL spikes. Folded rows
    /// prune silently; unfolded rows older than the same cutoff are ALSO pruned
    /// (age-capped safety valve) with a WARN. Mirrors
    /// [`crate::observations::gc::prune_before`].
    pub async fn recall_observation_prune_guarded(
        &self,
        cutoff: chrono::DateTime<Utc>,
        chunk_limit: i64,
    ) -> StoreResult<usize> {
        let limit = chunk_limit.max(1);
        let pg_ra_rt = self.row_attest_runtime();
        let mut folded: u64 = 0;
        loop {
            let deleted = if let Some(ref rt) = pg_ra_rt {
                let mut tx = self
                    .pool
                    .begin()
                    .await
                    .map_err(|e| to_store_err("recall_observation_gc (folded) begin", e))?;
                Self::mark_tx_row_attest_armed(&mut tx).await?;
                let keys: Vec<(String, String)> = sqlx::query_as(
                    "SELECT recall_id, memory_id FROM recall_observations \
                     WHERE observed_at < $1 AND folded LIMIT $2 FOR UPDATE",
                )
                .bind(cutoff)
                .bind(limit)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| to_store_err("recall_observation_gc (folded) select", e))?;
                if keys.is_empty() {
                    tx.commit()
                        .await
                        .map_err(|e| to_store_err("recall_observation_gc (folded) commit", e))?;
                    0
                } else {
                    let mut before = Vec::with_capacity(keys.len());
                    for (rid, mid) in &keys {
                        if let Some(row) = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                            &mut tx,
                            ai_memory_sal::row_attest::TABLE_RECALL_OBSERVATIONS,
                            &[rid.as_str(), mid.as_str()],
                        )
                        .await?
                        {
                            before.push(row);
                        }
                    }
                    let rids: Vec<&str> = keys.iter().map(|(r, _)| r.as_str()).collect();
                    let mids: Vec<&str> = keys.iter().map(|(_, m)| m.as_str()).collect();
                    let n = sqlx::query(
                        "DELETE FROM recall_observations ro \
                         USING UNNEST($1::text[], $2::text[]) AS k(recall_id, memory_id) \
                         WHERE ro.recall_id = k.recall_id AND ro.memory_id = k.memory_id",
                    )
                    .bind(&rids)
                    .bind(&mids)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("recall_observation_gc (folded)", e))?
                    .rows_affected();
                    row_attest_pg_helpers::attest_pg_diff_in_tx(
                        rt,
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_RECALL_OBSERVATIONS,
                        before,
                        Vec::new(),
                    )
                    .await?;
                    tx.commit()
                        .await
                        .map_err(|e| to_store_err("recall_observation_gc (folded) commit", e))?;
                    n
                }
            } else {
                sqlx::query(
                    "DELETE FROM recall_observations \
                     WHERE ctid IN ( \
                         SELECT ctid FROM recall_observations \
                         WHERE observed_at < $1 AND folded \
                         LIMIT $2 \
                     )",
                )
                .bind(cutoff)
                .bind(limit)
                .execute(&self.pool)
                .await
                .map_err(|e| to_store_err("recall_observation_gc (folded)", e))?
                .rows_affected()
            };
            if deleted == 0 {
                break;
            }
            folded = folded.saturating_add(deleted);
            tokio::task::yield_now().await;
        }
        let warn_unfolded = |count: u64| {
            if count > 0 {
                tracing::warn!(
                    target: TRACE_TARGET,
                    "recall_observations pruner deleted {count} UNFOLDED row(s) older than \
                     the ledger TTL — their access signal is lost. The fold loop appears dead \
                     or unwired; check AI_MEMORY_ACCESS_FOLD_INTERVAL_SECS and the daemon's \
                     postgres fold loop."
                );
            }
        };
        let mut unfolded: u64 = 0;
        loop {
            let deleted = if let Some(ref rt) = pg_ra_rt {
                let res: StoreResult<u64> = async {
                    let mut tx = self.pool.begin().await.map_err(|e| {
                        to_store_err("recall_observation_gc (unfolded valve) begin", e)
                    })?;
                    Self::mark_tx_row_attest_armed(&mut tx).await?;
                    let keys: Vec<(String, String)> = sqlx::query_as(
                        "SELECT recall_id, memory_id FROM recall_observations \
                         WHERE observed_at < $1 AND NOT folded LIMIT $2 FOR UPDATE",
                    )
                    .bind(cutoff)
                    .bind(limit)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("recall_observation_gc (unfolded) select", e))?;
                    if keys.is_empty() {
                        tx.commit().await.map_err(|e| {
                            to_store_err("recall_observation_gc (unfolded) commit", e)
                        })?;
                        return Ok(0);
                    }
                    let mut before = Vec::with_capacity(keys.len());
                    for (rid, mid) in &keys {
                        if let Some(row) = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                            &mut tx,
                            ai_memory_sal::row_attest::TABLE_RECALL_OBSERVATIONS,
                            &[rid.as_str(), mid.as_str()],
                        )
                        .await?
                        {
                            before.push(row);
                        }
                    }
                    let rids: Vec<&str> = keys.iter().map(|(r, _)| r.as_str()).collect();
                    let mids: Vec<&str> = keys.iter().map(|(_, m)| m.as_str()).collect();
                    let n = sqlx::query(
                        "DELETE FROM recall_observations ro \
                         USING UNNEST($1::text[], $2::text[]) AS k(recall_id, memory_id) \
                         WHERE ro.recall_id = k.recall_id AND ro.memory_id = k.memory_id",
                    )
                    .bind(&rids)
                    .bind(&mids)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("recall_observation_gc (unfolded valve)", e))?
                    .rows_affected();
                    row_attest_pg_helpers::attest_pg_diff_in_tx(
                        rt,
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_RECALL_OBSERVATIONS,
                        before,
                        Vec::new(),
                    )
                    .await?;
                    tx.commit()
                        .await
                        .map_err(|e| to_store_err("recall_observation_gc (unfolded) commit", e))?;
                    Ok(n)
                }
                .await;
                match res {
                    Ok(n) => n,
                    Err(e) => {
                        warn_unfolded(unfolded);
                        return Err(e);
                    }
                }
            } else {
                match sqlx::query(
                    "DELETE FROM recall_observations \
                     WHERE ctid IN ( \
                         SELECT ctid FROM recall_observations \
                         WHERE observed_at < $1 AND NOT folded \
                         LIMIT $2 \
                     )",
                )
                .bind(cutoff)
                .bind(limit)
                .execute(&self.pool)
                .await
                {
                    Ok(res) => res.rows_affected(),
                    Err(e) => {
                        warn_unfolded(unfolded);
                        return Err(to_store_err("recall_observation_gc (unfolded valve)", e));
                    }
                }
            };
            if deleted == 0 {
                break;
            }
            unfolded = unfolded.saturating_add(deleted);
            tokio::task::yield_now().await;
        }
        warn_unfolded(unfolded);
        Ok(usize::try_from(folded.saturating_add(unfolded)).unwrap_or(usize::MAX))
    }

    /// v0.9.0 P0-1 (#1869) + NHI-P0-1 (#10830) — postgres confidence-decay
    /// stamp shared by [`MemoryStore::touch_after_recall`] and the FOLD job.
    /// #1572 parity contract preserved verbatim, extended with NHI-P0-1
    /// exemptions: rows with `tier = 'long'`, `memory_kind IN ('persona',
    /// 'reflection')`, or `metadata->'corroboration'->>'status' = 'established'`
    /// are excluded from the UPDATE so core directives never collapse toward
    /// zero or bloat `row_attestations`. Failures degrade to a WARN — decay is
    /// opportunistic, never a recall/fold failure.
    pub(super) async fn apply_confidence_decay_stamp(&self, ids: &[String]) {
        if ids.is_empty() || !ai_memory_sal::sal_signals::decay_enabled() {
            return;
        }
        #[allow(clippy::cast_precision_loss)]
        let secs_per_day = ai_memory_core::SECS_PER_DAY as f64;
        // #10403 — write the canonical microsecond-floored clock so a decayed
        // row round-trips byte-for-byte through export/import on both backends.
        let now_stamp = WriteClock::now().map_or_else(
            |_| ai_memory_core::models::sal_pure::truncate_to_microseconds(Utc::now()).to_rfc3339(),
            WriteClock::canonical,
        );
        let source = ai_memory_core::models::ConfidenceSource::Decayed.as_str();
        // NHI-P0-1 (#10830) — canonical SSOT exemption values matching SQLite
        // `confidence::decay::is_exempt_from_decay`.
        let exempt_tier = ai_memory_core::models::Tier::Long.as_str();
        let exempt_kind_persona = ai_memory_core::models::MemoryKind::Persona.as_str();
        let exempt_kind_reflection = ai_memory_core::models::MemoryKind::Reflection.as_str();
        let corroboration_key =
            ai_memory_core::models::config_section_types::CORROBORATION_METADATA_KEY;
        let established_status =
            ai_memory_sal::sal_signals::CorroborationStatus::Established.as_str();
        // n15 — when per-namespace half-life overrides are configured,
        // the divisor becomes a `CASE namespace ... ELSE default END`
        // so the postgres bulk path applies the SAME per-namespace
        // half-life the sqlite per-id path does (no backend drift).
        // The common case (no overrides) keeps the original simple
        // single-half-life UPDATE. QueryBuilder makes the dynamic
        // CASE injection-safe (every namespace + half-life is a bind).
        const CTX_CONFIDENCE_DECAY_UPDATE: &str = "confidence decay update";
        let pg_ra_rt = self.row_attest_runtime();
        let result: StoreResult<()> = if let Some(ref rt) = pg_ra_rt {
            async {
                let mut tx = self
                    .pool
                    .begin()
                    .await
                    .map_err(|e| to_store_err("confidence decay begin", e))?;
                Self::mark_tx_row_attest_armed(&mut tx).await?;
                let before = row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_MEMORIES,
                    "id",
                    ids,
                )
                .await?;
                let affected = if let Some(overrides) =
                    ai_memory_sal::sal_signals::namespace_half_life_overrides()
                {
                    let mut qb = sqlx::QueryBuilder::new(
                        "UPDATE memories SET confidence = LEAST(GREATEST(confidence * POWER(2.0, -(\
                     GREATEST(EXTRACT(EPOCH FROM (NOW() - COALESCE(confidence_decayed_at::timestamptz, \
                     created_at))), 0.0) / ",
                    );
                    qb.push_bind(secs_per_day);
                    qb.push(") / (CASE namespace");
                    for (ns, hl) in overrides {
                        qb.push(" WHEN ");
                        qb.push_bind(ns.clone());
                        qb.push(" THEN ");
                        qb.push_bind(*hl);
                    }
                    qb.push(" ELSE ");
                    qb.push_bind(ai_memory_core::models::vocab::DEFAULT_HALF_LIFE_DAYS);
                    qb.push(" END))), 0.0), 1.0), confidence_source = ");
                    qb.push_bind(source);
                    qb.push(", confidence_decayed_at = ");
                    qb.push_bind(now_stamp.clone());
                    qb.push(" WHERE id = ANY(");
                    qb.push_bind(ids);
                    qb.push(") AND COALESCE(tier, '') <> ");
                    qb.push_bind(exempt_tier);
                    qb.push(" AND COALESCE(memory_kind, '') NOT IN (");
                    qb.push_bind(exempt_kind_persona);
                    qb.push(", ");
                    qb.push_bind(exempt_kind_reflection);
                    qb.push(") AND COALESCE(metadata->");
                    qb.push_bind(corroboration_key);
                    qb.push("->>'status', '') <> ");
                    qb.push_bind(established_status);
                    qb.build()
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| to_store_err(CTX_CONFIDENCE_DECAY_UPDATE, e))?
                        .rows_affected()
                } else {
                    sqlx::query(
                        "UPDATE memories SET
                        confidence = LEAST(GREATEST(
                            confidence * POWER(2.0, -(
                                GREATEST(EXTRACT(EPOCH FROM
                                    (NOW() - COALESCE(confidence_decayed_at::timestamptz,
                                                      created_at))), 0.0)
                                / $2) / $3),
                            0.0), 1.0),
                        confidence_source = $4,
                        confidence_decayed_at = $5
                     WHERE id = ANY($1)
                       AND COALESCE(tier, '') <> $6
                       AND COALESCE(memory_kind, '') NOT IN ($7, $8)
                       AND COALESCE(metadata->$9->>'status', '') <> $10",
                    )
                    .bind(ids)
                    .bind(secs_per_day)
                    .bind(ai_memory_core::models::vocab::DEFAULT_HALF_LIFE_DAYS)
                    .bind(source)
                    .bind(now_stamp)
                    .bind(exempt_tier)
                    .bind(exempt_kind_persona)
                    .bind(exempt_kind_reflection)
                    .bind(corroboration_key)
                    .bind(established_status)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| to_store_err(CTX_CONFIDENCE_DECAY_UPDATE, e))?
                    .rows_affected()
                };
                if affected > 0 {
                    let after = row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_MEMORIES,
                        "id",
                        ids,
                    )
                    .await?;
                    row_attest_pg_helpers::attest_pg_diff_in_tx(
                        rt,
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_MEMORIES,
                        before,
                        after,
                    )
                    .await?;
                }
                tx.commit()
                    .await
                    .map_err(|e| to_store_err("confidence decay commit", e))?;
                Ok(())
            }
            .await
        } else {
            let res = if let Some(overrides) =
                ai_memory_sal::sal_signals::namespace_half_life_overrides()
            {
                let mut qb = sqlx::QueryBuilder::new(
                    "UPDATE memories SET confidence = LEAST(GREATEST(confidence * POWER(2.0, -(\
                 GREATEST(EXTRACT(EPOCH FROM (NOW() - COALESCE(confidence_decayed_at::timestamptz, \
                 created_at))), 0.0) / ",
                );
                qb.push_bind(secs_per_day);
                qb.push(") / (CASE namespace");
                for (ns, hl) in overrides {
                    qb.push(" WHEN ");
                    qb.push_bind(ns.clone());
                    qb.push(" THEN ");
                    qb.push_bind(*hl);
                }
                qb.push(" ELSE ");
                qb.push_bind(ai_memory_core::models::vocab::DEFAULT_HALF_LIFE_DAYS);
                qb.push(" END))), 0.0), 1.0), confidence_source = ");
                qb.push_bind(source);
                qb.push(", confidence_decayed_at = ");
                qb.push_bind(now_stamp.clone());
                qb.push(" WHERE id = ANY(");
                qb.push_bind(ids);
                qb.push(") AND COALESCE(tier, '') <> ");
                qb.push_bind(exempt_tier);
                qb.push(" AND COALESCE(memory_kind, '') NOT IN (");
                qb.push_bind(exempt_kind_persona);
                qb.push(", ");
                qb.push_bind(exempt_kind_reflection);
                qb.push(") AND COALESCE(metadata->");
                qb.push_bind(corroboration_key);
                qb.push("->>'status', '') <> ");
                qb.push_bind(established_status);
                qb.build().execute(&self.pool).await
            } else {
                sqlx::query(
                    "UPDATE memories SET
                    confidence = LEAST(GREATEST(
                        confidence * POWER(2.0, -(
                            GREATEST(EXTRACT(EPOCH FROM
                                (NOW() - COALESCE(confidence_decayed_at::timestamptz,
                                                  created_at))), 0.0)
                            / $2) / $3),
                        0.0), 1.0),
                    confidence_source = $4,
                    confidence_decayed_at = $5
                 WHERE id = ANY($1)
                   AND COALESCE(tier, '') <> $6
                   AND COALESCE(memory_kind, '') NOT IN ($7, $8)
                   AND COALESCE(metadata->$9->>'status', '') <> $10",
                )
                .bind(ids)
                .bind(secs_per_day)
                .bind(ai_memory_core::models::vocab::DEFAULT_HALF_LIFE_DAYS)
                .bind(source)
                .bind(now_stamp)
                .bind(exempt_tier)
                .bind(exempt_kind_persona)
                .bind(exempt_kind_reflection)
                .bind(corroboration_key)
                .bind(established_status)
                .execute(&self.pool)
                .await
            };
            res.map(|_| ())
                .map_err(|e| to_store_err(CTX_CONFIDENCE_DECAY_UPDATE, e))
        };
        if let Err(e) = result {
            tracing::warn!(
                target: TRACE_TARGET,
                "confidence decay touch failed for {} memories: {e}",
                ids.len()
            );
        }
    }

    pub(super) async fn search_inner(
        &self,
        ctx: &CallerContext,
        query: &str,
        filter: &Filter,
    ) -> StoreResult<Vec<Memory>> {
        // #3185 / #3127 — ONE postgres keyword-search SSOT. The inherent
        // `search_with_source_uri` carries the union of sqlite's
        // predicates (since/until, source_uri, G7, visibility, tags,
        // agent_id, expiry, lifecycle) plus the 6-factor blend this
        // trait method used to own. HTTP / MCP production callers land
        // here; passing `filter.source_uri` (None when unset) keeps the
        // compose path from silently dropping the URI filter.
        // #3174 clamp-and-WARN lives inside that SSOT — do not re-open
        // a second search funnel here.
        self.search_with_source_uri(ctx, query, filter, filter.source_uri.as_deref())
            .await
    }

    // ----- v0.7.0 Wave-3 Continuation 2 — full hybrid recall ---------
    //
    // Mirrors db::recall_hybrid (sqlite path) on top of pgvector +
    // tsvector + ts_rank. The 6-factor FTS sub-score matches the
    // shape SQLite produces; the semantic component comes from
    // (1 - cosine_distance) over the `embedding` column; the adaptive
    // blend (semantic_weight 0.50→0.15 by content length) plus tier
    // decay matches sqlite byte-for-byte at the trait surface.

    /// Returns `true` when `pool` has at least two connections available
    /// without queueing (`max_connections >= 2` and `free >= 2`), so running
    /// FTS + ANN concurrently via `tokio::try_join!` will not saturate the
    /// pool (`DATA-P0-3` / `#10830`).
    pub(super) fn has_concurrent_recall_headroom(pool: &sqlx::PgPool) -> bool {
        let max_conns = pool.options().get_max_connections();
        if max_conns < 2 {
            return false;
        }
        let idle = u32::try_from(pool.num_idle()).unwrap_or(u32::MAX);
        let active = pool.size().saturating_sub(idle);
        max_conns.saturating_sub(active) >= 2
    }

    pub(super) async fn recall_hybrid_inner(
        &self,
        ctx: &CallerContext,
        query: &str,
        query_embedding: Option<&[f32]>,
        filter: &Filter,
    ) -> StoreResult<Vec<(Memory, f64)>> {
        let limit_eff: i64 = if filter.limit == 0 {
            RECALL_FALLBACK_LIMIT_I64
        } else {
            i64::try_from(
                filter
                    .limit
                    .min(ai_memory_core::models::vocab::LIST_MAX_LIMIT),
            )
            .unwrap_or(RECALL_FALLBACK_LIMIT_I64)
        };
        // Pull a wider FTS candidate pool (3x limit) so the blend has
        // material to rank, mirroring sqlite at db.rs:4757.
        let fts_pool: i64 = (limit_eff * 3).max(30);
        let tags_first: Option<&str> = filter.tags_any.first().map(String::as_str);
        let caller = ctx.effective_principal();
        let caller_opt: Option<&str> = if ctx.bypass_visibility {
            None
        } else {
            Some(caller)
        };
        let now_sql = crate::test_hooks::eval_clock_pg_now_sql();
        // #10749 — execute the FTS candidate pool and ANN pgvector semantic
        // pool concurrently via `tokio::try_join!`. Both futures borrow
        // `&self.pool` independently (no shared `&mut PgConnection`), release
        // their connection after each `fetch_all` (deadlock-free even at
        // `max_connections = 1`), propagate the first `StoreError`, and merge
        // into `scored` identically before deterministic score+id sorting.
        let fts_fut = self.recall_hybrid_fts_perf(
            ctx,
            query,
            query_embedding.is_some(),
            filter,
            limit_eff,
            fts_pool,
            caller,
            caller_opt,
            &now_sql,
        );
        let ann_fut = async {
            let Some(qe) = query_embedding else {
                return Ok(Vec::new());
            };
            // Semantic candidates via pgvector cosine_distance. We use the
            // `<=>` operator (cosine distance) and convert to similarity as
            // `1 - distance`. The 0.2 cosine gate matches sqlite's
            // db::recall_hybrid (S18 iteration: relaxed 0.3 → 0.2 to admit
            // legitimately-related content with phrasing variance).
            let ann_pool: i64 = (limit_eff * 5).max(50);
            let qvec = pgvector::Vector::from(qe.to_vec());
            // #910 SAL-level scope=private gate via $9.
            sqlx::query(&format!(
                "SELECT {cols}, (1.0 - (embedding <=> $1)) AS cosine_sim,
                          octet_length(content) AS content_len
                 FROM memories
                 WHERE embedding IS NOT NULL
                   AND ($2::text IS NULL OR namespace = $2)
                   AND ($3::text IS NULL OR tier = $3)
                   AND ($4::text IS NULL OR tags @> to_jsonb(ARRAY[$4]))
                   AND ($5::text IS NULL OR agent_id_idx = $5)
                   AND ($6::timestamptz IS NULL OR created_at >= $6)
                   AND ($7::timestamptz IS NULL OR created_at <= $7)
                   AND (expires_at IS NULL OR expires_at > {now_sql})
                   AND (1.0 - (embedding <=> $1)) > 0.2
                   AND (
                       $9::text IS NULL
                       OR scope_idx <> 'private'
                       OR agent_id_idx = $9
                       OR target_agent_id_idx = $9
                   )
                   -- v1.0.0 #2167 §3.4 — the embedding-space gate as a SQL
                   -- predicate: a stored vector is scored ONLY when its
                   -- provenance token equals the active fingerprint ($10).
                   AND embedding_space = $10
                   -- v1.0.0 #1834 — claim-bitemporal AS-OF ($11); half-open
                   -- [valid_from, valid_until) END-EXCLUSIVE; NULL = unbounded.
                   AND (
                       $11::text IS NULL
                       OR ((valid_from IS NULL OR valid_from <= $11)
                           AND (valid_until IS NULL OR valid_until > $11))
                   )
                   {lifecycle_vis}
                 ORDER BY embedding <=> $1
                 LIMIT $8",
                // v1.0.0 R19/A3 (#1948) — fail-closed lifecycle allow-list (semantic pool).
                // v1.0.0 #2585 — explicit projection (see MEMORY_READ_COLUMNS).
                cols = MEMORY_READ_COLUMNS,
                lifecycle_vis = ai_memory_core::models::lifecycle_visible_clause(""),
            ))
            .bind(&qvec)
            .bind(filter.namespace.as_ref())
            .bind(filter.tier.as_ref().map(Tier::as_str))
            .bind(tags_first)
            // #1720 A7 PARITY (semantic pool): bind ONLY the explicit author
            // filter here; `ctx.as_agent` drives visibility via `$9`, never
            // authorship.
            .bind(filter.agent_id.as_ref())
            .bind(filter.since)
            .bind(filter.until)
            .bind(ann_pool)
            .bind(caller_opt)
            .bind(filter.active_embedding_space.as_ref())
            // v1.0.0 #1834 — claim-bitemporal AS-OF ($11).
            .bind(ai_memory_core::validate::canonical_valid_time_opt(
                filter.valid_at.as_deref(),
            ))
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("recall_hybrid semantic pool", e))
        };

        // DATA-P0-3 (#10830): only run FTS + ANN concurrently via
        // `tokio::try_join!` when the pool has headroom for both queries
        // (`max_connections >= 2` and at least 2 connections available without
        // queueing). Under pool saturation or `max_connections = 1`, degrade
        // cleanly to sequential execution so hybrid recall never doubles peak
        // connection demand into acquire-timeout cascades.
        let ((max_fts, mut scored), sem_rows) =
            if query_embedding.is_some() && Self::has_concurrent_recall_headroom(&self.pool) {
                tokio::try_join!(fts_fut, ann_fut)?
            } else {
                let fts = fts_fut.await?;
                let sem = ann_fut.await?;
                (fts, sem)
            };

        for r in &sem_rows {
            // #2383 (N1) — discovery scan: skip undecryptable rows, never deny the batch.
            let Some(mem) = Self::row_to_memory_scan(r)? else {
                continue;
            };
            let cosine: f64 = r.try_get("cosine_sim").unwrap_or(0.0);
            let content_len: i64 = r.try_get::<i32, _>(COL_CONTENT_LEN).map_or_else(
                |_| {
                    r.try_get::<i64, _>(COL_CONTENT_LEN)
                        .unwrap_or_else(|_| i64::try_from(mem.content.len()).unwrap_or(0))
                },
                i64::from,
            );
            scored
                .entry(mem.id.clone())
                .and_modify(|entry| {
                    if cosine > entry.2 {
                        entry.2 = cosine;
                    }
                })
                .or_insert((mem, 0.0, cosine, content_len));
        }

        // Adaptive blend: semantic_weight 0.50 (≤500 chars) → 0.15
        // (≥5000 chars). Same lerp formula as sqlite (db.rs:4990).
        let mut results: Vec<(Memory, f64)> = scored
            .into_values()
            .map(|(mem, fts_score, cosine, content_len)| {
                let norm_fts = if max_fts > 0.0 {
                    fts_score / max_fts
                } else {
                    0.0
                };
                #[allow(clippy::cast_precision_loss)]
                let cl = content_len as f64;
                let semantic_weight = if cl <= 500.0 {
                    0.50
                } else if cl >= 5000.0 {
                    0.15
                } else {
                    0.50 - 0.35 * ((cl - 500.0) / 4500.0)
                };
                let blended = semantic_weight * cosine + (1.0 - semantic_weight) * norm_fts;
                // #3927 — the G7 soft-loser down-weight on the FUSED score,
                // the sqlite hybrid twin's placement (#2338): an FTS-pool-only
                // SQL penalty would leave the loser fully ranked via cosine.
                let penalty = ai_memory_core::models::sal_pure::soft_loser_penalty(&mem.metadata);
                (mem, blended * penalty)
            })
            .collect();

        // v0.9.0 P0-1 (#1869) — determinism, parity with the sqlite
        // `blend_and_rank` fix. `scored` is a `HashMap`, so
        // `into_values()` yields candidates in per-instance random-seed
        // order; a score-only stable sort would preserve that order for
        // tied blended scores, so two recalls over an IDENTICAL corpus
        // could return the same set in a different order. The unique-`id`
        // secondary key makes the ranking a total order independent of
        // iteration seed (the sqlite twin caught this on the macOS runner).
        results.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.id.cmp(&b.0.id))
        });
        // Belt-and-suspenders: drop any row that slipped past the SQL
        // predicate (defense-in-depth against SQL drift). Filter then
        // truncate so the limit reflects what the caller can actually
        // see.
        if !ctx.bypass_visibility {
            results.retain(|(m, _)| {
                ai_memory_core::visibility::is_readable_on_query(
                    m,
                    Some(caller),
                    Some(m.namespace.as_str()),
                )
            });
        }
        results.truncate(filter.limit.max(1));
        // v1.0.0 #3180 [data-integrity, BLOCKING] — append the RECALL ACCESS
        // LEDGER, the postgres twin of the sqlite `SqliteStore::recall_hybrid`
        // `record_recall_with_identity` call (v0.9.0 P0-1 / #1869).
        //
        // Pre-#3180 this method ended `results.truncate(..); Ok(results)`:
        // `recall_observation_insert`'s ONLY caller was the separate
        // `record_recall_observation` trait method, so SAL recall on postgres
        // produced ZERO access observations. The observation ledger is what
        // the memory LIFECYCLE runs on — TTL extension, mid→long promotion,
        // priority decay all fold from these rows — so on every pg-backed
        // fleet the lifecycle was frozen: memories never aged, never promoted,
        // never decayed, and nothing reported that they weren't. A silent
        // core-behaviour divergence, not a missing feature.
        //
        // Appended on the POST-filter, POST-truncate set so an observation is
        // recorded for exactly the rows the caller actually received (the
        // sqlite twin's post-filter placement), ranked from 1 in returned
        // order. `retriever` is `hybrid`/`keyword` on the same
        // `query_embedding.is_some()` test sqlite uses.
        //
        // Best-effort by DESIGN, matching sqlite: a ledger failure is WARNed
        // and the recall still returns. Recall is a READ; failing it because a
        // downstream signal could not be recorded would trade a working read
        // for a bookkeeping row. The discard is explicit, never a dropped
        // `Result` (ERRORS-19).
        //
        // `skip_access_ledger`: HTTP postgres sets this so the handler, not
        // this method, is the single writer — it records the POST-form4 /
        // kinds / rerank set under the `recall_id` the response echoes.
        // Recording here AND in the handler double-counted every HTTP hit
        // (two recall_ids) and the access fold amplified recall 2×.
        if !filter.skip_access_ledger {
            let candidates: Vec<(String, String, i64, f64)> = results
                .iter()
                .enumerate()
                .map(|(i, (m, score))| {
                    (
                        m.id.clone(),
                        if query_embedding.is_some() {
                            "hybrid"
                        } else {
                            "keyword"
                        }
                        .to_string(),
                        i64::try_from(i + 1).unwrap_or(i64::MAX),
                        *score,
                    )
                })
                .collect();
            if !candidates.is_empty() {
                let recall_id = uuid::Uuid::new_v4().to_string();
                if let Err(e) = self
                    .recall_observation_insert(
                        &recall_id,
                        &candidates,
                        Some(ctx.effective_principal()),
                        filter.namespace.as_deref(),
                    )
                    .await
                {
                    tracing::warn!(
                        "recall_hybrid (SAL-postgres): ledger append failed (non-fatal): {e}"
                    );
                }
            }
        }
        // #3323 + #1953 recall-purity — recall is PURE: it may append only to
        // the append-only `recall_observations` ledger (above), never mutate
        // `token_cost_counters`. The prior in-line `record_recall_pg` call here
        // wrote the counter table on the recall path, which violated the
        // recall-purity invariant (#1953). RECALL token/cost is now DERIVED
        // from that ledger at rollup time (see the `crate::cost::postgres`
        // rollups), the postgres twin of the SQLite change.
        Ok(results)
    }

    pub(super) async fn touch_after_recall_inner(&self, ids: &[String]) -> StoreResult<()> {
        if ids.is_empty() {
            return Ok(());
        }
        // Touch ops (atomic): increment access_count and extend the TTL
        // floor (1h short / 1d mid). No tier promotion and no priority
        // ladder since v1.0.0 Boids item 1 (see the SQL notes below).
        //
        // Wave-2 Tier-A4 (#852) — collapsed three sequential UPDATEs
        // into a single statement with CASE expressions. The previous
        // implementation issued one prepare+execute roundtrip per
        // operation (3 prepares, 3 executes, plus an explicit
        // transaction); the single-UPDATE form removes the per-call
        // tx framing (statement-level atomicity covers it) and brings
        // the wire cost to one parse + one bind + one execute. The
        // SQL preserves the original semantics exactly:
        //
        //   * access_count = LEAST(access_count + 1, 1_000_000)
        //   * last_accessed_at = NOW()
        //   * expires_at — extension FLOOR per tier (#1607, the
        //     postgres twin of the sqlite #1596 fix):
        //     GREATEST(expires_at, NOW() + window) with 1h short /
        //     1d mid windows. An access can extend a row's life
        //     but can never move its expiry EARLIER — the pre-#1607
        //     replacement form pulled a fresh mid-tier row's +7d
        //     create-time backstop in to now+1d on first recall.
        //   * tier / updated_at / priority — NO LONGER TOUCHED.
        //     v1.0.0 Boids item 1 (5-agent vote 4d3ea1c5) removed the
        //     mid→long auto-promotion, the promotion updated_at rewrite
        //     and the priority decade ladder from this recall MAINTENANCE
        //     verb (sqlite touch/touch_many/fold parity): recall
        //     popularity can no longer rewrite a row's tier, recency or
        //     priority. `memory_promote` is the sole tier-raising verb.
        //
        // All CASE predicates read the pre-UPDATE row values per the
        // SQL standard (RHS of SET evaluates against the OLD row),
        // so the `access_count + 1` / `LEAST(...)` arithmetic
        // mirrors what the original ordered sequence saw.
        if let Some(rt) = self.row_attest_runtime() {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("touch_after_recall begin", e))?;
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let before = row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                "id",
                ids,
            )
            .await?;
            let affected = sqlx::query(
                "UPDATE memories SET
                    access_count = LEAST(LEAST(access_count, 1000000) + 1, 1000000),
                    last_accessed_at = NOW(),
                    expires_at = CASE
                        WHEN tier = 'long' THEN expires_at
                        WHEN tier = 'short' AND expires_at IS NOT NULL
                            THEN GREATEST(expires_at, NOW() + INTERVAL '1 hour')
                        WHEN tier = 'mid' AND expires_at IS NOT NULL
                            THEN GREATEST(expires_at, NOW() + INTERVAL '1 day')
                        ELSE expires_at
                    END
                 WHERE id = ANY($1)",
            )
            .bind(ids)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("touch_after_recall", e))?
            .rows_affected();
            if affected > 0 {
                let after = row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_MEMORIES,
                    "id",
                    ids,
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
                .map_err(|e| to_store_err("touch_after_recall commit", e))?;
        } else {
            sqlx::query(
                "UPDATE memories SET
                    access_count = LEAST(LEAST(access_count, 1000000) + 1, 1000000),
                    last_accessed_at = NOW(),
                    expires_at = CASE
                        WHEN tier = 'long' THEN expires_at
                        WHEN tier = 'short' AND expires_at IS NOT NULL
                            THEN GREATEST(expires_at, NOW() + INTERVAL '1 hour')
                        WHEN tier = 'mid' AND expires_at IS NOT NULL
                            THEN GREATEST(expires_at, NOW() + INTERVAL '1 day')
                        ELSE expires_at
                    END
                 WHERE id = ANY($1)",
            )
            .bind(ids)
            .execute(&self.pool)
            .await
            .map_err(|e| to_store_err("touch_after_recall", e))?;
        }

        // #1572 (M1 residual) — postgres parity for the sqlite
        // recall-path confidence-decay touch. #1869 hoisted the block
        // into [`Self::apply_confidence_decay_stamp`] so the FOLD job
        // applies the IDENTICAL stamp when the sync flag is off —
        // gating this method without carrying the stamp into the fold
        // would silently re-introduce the never-decays bug on postgres.
        self.apply_confidence_decay_stamp(ids).await;

        Ok(())
    }

    pub(super) async fn list_recall_observations_inner(
        &self,
        scope: ai_memory_sal::sal_signals::ObservationScope<'_>,
        recall_id: Option<&str>,
        consumed: Option<bool>,
        since: Option<&str>,
        until: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_sal::sal_signals::Observation>> {
        use sqlx::Row;
        // Postgres twin of `crate::observations::list_observations`.
        // Dynamic filters via QueryBuilder so each predicate is a bound
        // parameter (no string interpolation of caller input).
        let mut qb: sqlx::QueryBuilder<sqlx::Postgres> = sqlx::QueryBuilder::new(
            "SELECT recall_id, memory_id, retriever, rank, score, consumed, \
                    observed_at, consumed_at, consumed_by_memory_id, \
                    agent_id, namespace, folded \
               FROM recall_observations WHERE TRUE",
        );
        // #9366 — a row is returned only to its own agent (or to `All`).
        if let Some(agent) = scope.agent_filter() {
            qb.push(" AND agent_id = ").push_bind(agent.to_string());
        }
        if let Some(rid) = recall_id {
            qb.push(" AND recall_id = ").push_bind(rid.to_string());
        }
        if let Some(c) = consumed {
            qb.push(" AND consumed = ").push_bind(c);
        }
        if let Some(s) = since {
            qb.push(" AND observed_at >= ").push_bind(s.to_string());
        }
        if let Some(u) = until {
            qb.push(" AND observed_at <= ").push_bind(u.to_string());
        }
        let lim_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        // v1.0.0 #2615 — total order on the audit ledger, identical to the
        // sqlite twin (`crate::observations::list_observations`): all rows a
        // single recall appends share `observed_at`, so `rank` then `memory_id`
        // narrow ties within one recall_id — but this surface also accepts
        // `recall_id = None` (unfiltered) and the table's PRIMARY KEY is
        // `(recall_id, memory_id)`, so `recall_id ASC` is the FINAL key needed
        // for a genuinely total order across recall_ids. `memory_id` and
        // `recall_id` are TEXT on postgres and not guaranteed canonical UUIDs
        // (same #1724-class risk as the `memories.id` tiebreak in `list`), so
        // both are pinned `COLLATE "C"` to byte-order identically to sqlite
        // BINARY.
        qb.push(" ORDER BY observed_at DESC, rank ASC, memory_id COLLATE \"C\" ASC, recall_id COLLATE \"C\" ASC LIMIT ")
            .push_bind(lim_i64);
        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("list_recall_observations", e))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            let observed_at: chrono::DateTime<chrono::Utc> = r
                .try_get("observed_at")
                .map_err(|e| to_store_err("obs.observed_at", e))?;
            let consumed_at: Option<chrono::DateTime<chrono::Utc>> = r
                .try_get("consumed_at")
                .map_err(|e| to_store_err("obs.consumed_at", e))?;
            out.push(ai_memory_sal::sal_signals::Observation {
                recall_id: r
                    .try_get("recall_id")
                    .map_err(|e| to_store_err("obs.recall_id", e))?,
                memory_id: r
                    .try_get("memory_id")
                    .map_err(|e| to_store_err("obs.memory_id", e))?,
                retriever: r
                    .try_get("retriever")
                    .map_err(|e| to_store_err("obs.retriever", e))?,
                rank: r.try_get("rank").map_err(|e| to_store_err("obs.rank", e))?,
                score: r
                    .try_get("score")
                    .map_err(|e| to_store_err("obs.score", e))?,
                consumed: r
                    .try_get("consumed")
                    .map_err(|e| to_store_err("obs.consumed", e))?,
                observed_at: observed_at.to_rfc3339(),
                consumed_at: consumed_at.map(|t| t.to_rfc3339()),
                consumed_by_memory_id: r.try_get("consumed_by_memory_id").ok(),
                // #2989 — surface the v58 identity binding + v77 fold state
                // (postgres twin of the sqlite `list_observations` mapping).
                agent_id: r.try_get("agent_id").ok(),
                namespace: r.try_get("namespace").ok(),
                folded: r
                    .try_get("folded")
                    .map_err(|e| to_store_err("obs.folded", e))?,
            });
        }
        Ok(out)
    }

    pub(super) async fn record_recall_observation_inner(
        &self,
        recall_id: &str,
        candidates: &[(String, String, i64, f64)],
        agent_id: Option<&str>,
        namespace: Option<&str>,
    ) -> StoreResult<usize> {
        // #1705 — delegates to the inherent twin (no longer dead code).
        self.recall_observation_insert(recall_id, candidates, agent_id, namespace)
            .await
    }

    pub(super) async fn mark_recall_consumed_inner(
        &self,
        recall_id: &str,
        cited_memory_ids: &[String],
        consumed_by: &str,
        consuming_agent: Option<&str>,
    ) -> StoreResult<usize> {
        // #1705 — postgres twin of `crate::observations::mark_consumed_guarded`.
        // Idempotent: only flips rows still `consumed = FALSE`; the
        // `(agent_id IS NULL OR agent_id = $5)` guard rejects cross-agent
        // recall_id replay (NULL → unbound legacy row flips for any caller).
        if cited_memory_ids.is_empty() {
            return Ok(0);
        }
        let now = chrono::Utc::now();
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin mark_recall_consumed tx", e))?;
        let pg_ra_rt = self.row_attest_runtime();
        if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
        }
        let mut flipped: usize = 0;
        for mid in cited_memory_ids {
            let ra_old_obs = if pg_ra_rt.is_some() {
                row_attest_pg::read_pg_row_by_text_pk_in_tx(
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_RECALL_OBSERVATIONS,
                    &[recall_id, mid.as_str()],
                )
                .await?
            } else {
                None
            };
            let n = sqlx::query(
                "UPDATE recall_observations
                    SET consumed = TRUE, consumed_at = $1, consumed_by_memory_id = $2
                  WHERE recall_id = $3 AND memory_id = $4 AND consumed = FALSE
                    AND (agent_id IS NULL OR agent_id = $5)",
            )
            .bind(now)
            .bind(consumed_by)
            .bind(recall_id)
            .bind(mid)
            .bind(consuming_agent)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("mark recall_observation consumed", e))?
            .rows_affected();
            if n > 0
                && let Some(ref rt) = pg_ra_rt
            {
                row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                    rt,
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_RECALL_OBSERVATIONS,
                    ra_old_obs,
                    &[recall_id, mid.as_str()],
                )
                .await?;
            }
            flipped += usize::try_from(n).unwrap_or(0);
        }
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit mark_recall_consumed tx", e))?;
        Ok(flipped)
    }

    pub(super) async fn fold_recall_accesses_inner(&self) -> StoreResult<usize> {
        // Wave-2 B10 — mid→long promote is a record-plane mutation.
        self.gate_record_stop().await?;
        // v0.9.0 P0-1 (#1869) — postgres FOLD: batch-apply the legacy
        // touch ladders from unfolded ledger rows in ONE data-modifying
        // CTE statement per chunk, so the mark and the count derive
        // from the SAME snapshot: `marked` flips `folded` and RETURNS
        // exactly the rows it flipped (a concurrent fold that loses the
        // row-lock race re-checks `NOT folded` post-lock and flips
        // nothing, so its aggregate is empty and it bumps nothing —
        // no double-count, no lost rows). Chunked to
        // `db::FOLD_CHUNK_MEMORIES` distinct memories per statement
        // with a zero-work early return (vote condition 4).
        //
        // Ladders mirror `touch_after_recall` (Wave-2 Tier-A4 CASE
        // style) exactly, generalised from n=1 to n=COUNT(*), with the
        // TTL floor-extension anchored on MAX(observed_at) (the last
        // recall dominates the legacy per-recall GREATEST chain):
        // access cap 1M; mid→long promotion at access_count' >= 5
        // (expires NULL + updated_at bump); priority + decades crossed
        // capped at 10.
        let chunk_limit =
            i64::try_from(ai_memory_core::models::vocab::FOLD_CHUNK_MEMORIES).unwrap_or(i64::MAX);
        let mut total = 0_usize;
        loop {
            let has_unfolded: Option<i32> =
                sqlx::query_scalar("SELECT 1 FROM recall_observations WHERE NOT folded LIMIT 1")
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|e| to_store_err("fold: unfolded probe", e))?;
            if has_unfolded.is_none() {
                break;
            }
            // APPEND-ONLY-SANCTIONED (#1823 G6 / #1869 P0-1) —
            // forward-compat documentation for the append-only
            // discipline: this UPDATE is the explicit FOLD maintenance
            // verb applying metadata-only access bookkeeping (the same
            // sanction class as the legacy touch); it never rewrites
            // memory content.
            const CTX_FOLD_RECALL_ACCESSES: &str = "fold_recall_accesses";
            let folded_ids: Vec<String> = if let Some(rt) = self.row_attest_runtime() {
                let mut tx = self
                    .pool
                    .begin()
                    .await
                    .map_err(|e| to_store_err("fold_recall_accesses begin", e))?;
                Self::mark_tx_row_attest_armed(&mut tx).await?;
                let batch_ids: Vec<String> = sqlx::query_scalar(
                    "SELECT memory_id FROM recall_observations \
                     WHERE NOT folded GROUP BY memory_id ORDER BY memory_id LIMIT $1",
                )
                .bind(chunk_limit)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| to_store_err("fold_recall_accesses batch ids", e))?;
                if batch_ids.is_empty() {
                    tx.commit()
                        .await
                        .map_err(|e| to_store_err("fold_recall_accesses empty commit", e))?;
                    Vec::new()
                } else {
                    let before_obs = row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_RECALL_OBSERVATIONS,
                        "memory_id",
                        &batch_ids,
                    )
                    .await?;
                    let before_mem = row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_MEMORIES,
                        "id",
                        &batch_ids,
                    )
                    .await?;
                    let ids: Vec<String> =
                        sqlx::query_scalar(fold_accesses::FOLD_RECALL_ACCESSES_PG_SQL)
                            .bind(chunk_limit)
                            .fetch_all(&mut *tx)
                            .await
                            .map_err(|e| to_store_err(CTX_FOLD_RECALL_ACCESSES, e))?;
                    let mut all_ids = batch_ids;
                    for id in &ids {
                        if !all_ids.contains(id) {
                            all_ids.push(id.clone());
                        }
                    }
                    let after_obs = row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_RECALL_OBSERVATIONS,
                        "memory_id",
                        &all_ids,
                    )
                    .await?;
                    row_attest_pg_helpers::attest_pg_diff_in_tx(
                        &rt,
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_RECALL_OBSERVATIONS,
                        before_obs,
                        after_obs,
                    )
                    .await?;
                    let after_mem = row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_MEMORIES,
                        "id",
                        &all_ids,
                    )
                    .await?;
                    row_attest_pg_helpers::attest_pg_diff_in_tx(
                        &rt,
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_MEMORIES,
                        before_mem,
                        after_mem,
                    )
                    .await?;
                    tx.commit()
                        .await
                        .map_err(|e| to_store_err("fold_recall_accesses commit", e))?;
                    ids
                }
            } else {
                sqlx::query_scalar(fold_accesses::FOLD_RECALL_ACCESSES_PG_SQL)
                    .bind(chunk_limit)
                    .fetch_all(&self.pool)
                    .await
                    .map_err(|e| to_store_err(CTX_FOLD_RECALL_ACCESSES, e))?
            };

            if folded_ids.is_empty() {
                // Unfolded rows existed at the probe but a concurrent
                // fold consumed them between probe and statement — done.
                break;
            }
            // #1572 / vote condition 2 — the decay stamp moves off the
            // recall path onto the fold; omitting it here would
            // re-introduce the postgres never-decays bug.
            self.apply_confidence_decay_stamp(&folded_ids).await;
            total += folded_ids.len();
            if folded_ids.len() < ai_memory_core::models::vocab::FOLD_CHUNK_MEMORIES {
                break; // drained
            }
        }
        Ok(total)
    }

    pub(super) async fn get_embedding_inner(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<Vec<f32>>> {
        // Read the stored pgvector `embedding` column for `id`. The outer
        // Option is "row exists?"; the inner is "embedding non-NULL?" (a
        // keyword-tier / never-embedded / store-time-skipped row is NULL).
        // Both collapse to `None`, matching SQLite's `db::get_embedding`.
        let v: Option<Option<pgvector::Vector>> =
            sqlx::query_scalar("SELECT embedding FROM memories WHERE id = $1 LIMIT 1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| to_store_err("get_embedding", e))?;
        Ok(v.flatten().map(|vec| vec.to_vec()))
    }

    pub(super) async fn get_embedding_with_space_inner(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<(Vec<f32>, Option<String>)>> {
        // v1.0.0 #2167 (#2181) — the stored vector PLUS its `embedding_space`
        // provenance token so the curator `ConsolidationPass` never merges a
        // cross-space pair (mismatched-space-blocks-merge). The outer Option
        // is "row exists?"; a NULL embedding collapses to `None` (matching
        // `get_embedding`). `embedding_space` is carried verbatim (`None` =
        // SQL NULL / unverified).
        let row: Option<(Option<pgvector::Vector>, Option<String>)> =
            sqlx::query_as("SELECT embedding, embedding_space FROM memories WHERE id = $1 LIMIT 1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| to_store_err("get_embedding_with_space", e))?;
        Ok(row.and_then(|(emb, space)| emb.map(|vec| (vec.to_vec(), space))))
    }
}

#[cfg(test)]
mod recall_pool_guard_10830_tests {
    use super::*;

    /// DATA-P0-3 (#10830) — `recall_hybrid` on a `max_connections = 1` pool
    /// runs FTS + ANN sequentially via `has_concurrent_recall_headroom` instead
    /// of self-deadlocking inside `tokio::try_join!`.
    #[tokio::test]
    async fn recall_hybrid_does_not_self_deadlock_with_max_connections_1_10830() {
        let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let cfg = PoolConfig {
            max_connections: 1,
            acquire_timeout_secs: 2,
            ..PoolConfig::default()
        };
        let store =
            PostgresStore::connect_with_dim_and_timeout(&url, DEFAULT_EMBEDDING_DIM, 30_000, cfg)
                .await
                .expect("connect with max_connections=1");
        assert!(
            !PostgresStore::has_concurrent_recall_headroom(store.pool()),
            "single-connection pool must not claim concurrent recall headroom"
        );
        let q = vec![0.1_f32; DEFAULT_EMBEDDING_DIM as usize];
        let ctx = CallerContext::for_admin("ai:recall-10830");
        let mut filter = Filter::default();
        filter.namespace = Some("ns-10830-recall".to_string());
        filter.limit = 5;
        let res = store
            .recall_hybrid_inner(&ctx, "pool headroom test", Some(&q), &filter)
            .await;
        assert!(
            res.is_ok(),
            "recall_hybrid on max_connections=1 must not pool-timeout: {res:?}"
        );
        store.pool().close().await;
    }
}
