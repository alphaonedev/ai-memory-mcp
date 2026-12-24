// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3323 — Postgres twin of the token/cost accounting increment
//! funnels and rollups. Same model, same `token_cost_counters` relation,
//! same best-effort posture as the SQLite path in the parent module: a
//! metering failure is logged and swallowed, never surfaced to the caller
//! (advisory, disposable — North Star: degrade, never corrupt).

use std::collections::BTreeMap;

use sqlx::PgPool;

use super::{
    AttributionAccumulator, CostMetricsSummary, CostQuery, CostReport, CostRollup, SCOPE_LINEAGE,
    SCOPE_NAMESPACE, publish_metrics_into,
};
use crate::models::Memory;

/// Embedded Postgres DDL doc twin, sourced by `migrate_v93`.
pub const MIGRATION_V93_POSTGRES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0050_v93_token_cost_counters.sql"
));

/// Upsert both the namespace and lineage WRITE deltas in one statement
/// (#10733 `PERF-4B`). `SCOPE_NAMESPACE` (`'namespace'`) and `SCOPE_LINEAGE`
/// (`'lineage'`) always yield distinct `(scope_kind, scope_key)` primary keys,
/// even when `namespace == memory_id`, so a single multi-row `INSERT ... ON
/// CONFLICT DO UPDATE` never conflicts with itself and acquires locks in the
/// consistent global order `(namespace, lineage)` (`CONCURRENCY-04`).
/// `LEAST(..)` mirrors the SQLite `MIN(..)` saturation clamp.
const WRITE_UPSERT_SQL: &str = "INSERT INTO token_cost_counters \
    (scope_kind, scope_key, tokens_written, write_events, tokens_recalled, recall_events, updated_at) \
    VALUES ($1, $2, $5, $6, 0, 0, now()), ($3, $4, $5, $6, 0, 0, now()) \
    ON CONFLICT (scope_kind, scope_key) DO UPDATE SET \
        tokens_written = LEAST(token_cost_counters.tokens_written + EXCLUDED.tokens_written, 9223372036854775807), \
        write_events   = LEAST(token_cost_counters.write_events + EXCLUDED.write_events, 9223372036854775807), \
        updated_at     = now()";

/// Upsert one scope's RECALL delta.
const RECALL_UPSERT_SQL: &str = "INSERT INTO token_cost_counters \
    (scope_kind, scope_key, tokens_written, write_events, tokens_recalled, recall_events, updated_at) \
    VALUES ($1, $2, 0, 0, $3, $4, now()) \
    ON CONFLICT (scope_kind, scope_key) DO UPDATE SET \
        tokens_recalled = LEAST(token_cost_counters.tokens_recalled + EXCLUDED.tokens_recalled, 9223372036854775807), \
        recall_events   = LEAST(token_cost_counters.recall_events + EXCLUDED.recall_events, 9223372036854775807), \
        updated_at      = now()";

/// Best-effort: attribute one LOCAL-authorship write to its namespace and
/// its own lineage node. Runs OUTSIDE the store's transaction (on the
/// shared pool) so a metering failure can never roll the durable write
/// back and never extends the write's lock window.
pub async fn record_write_pg(pool: &PgPool, mem: &Memory, memory_id: &str) {
    let tokens = clamp_tokens(crate::models::tokens::count_memory_tokens(mem));
    if let Err(e) = try_record_write(pool, &mem.namespace, memory_id, tokens).await {
        tracing::debug!(target: "cost", "token/cost write metering skipped (non-fatal, pg): {e}");
    }
}

async fn try_record_write(
    pool: &PgPool,
    namespace: &str,
    memory_id: &str,
    tokens: i64,
) -> Result<(), sqlx::Error> {
    // #10733 (PERF-4B): coalesce both scope upserts into one transaction with
    // transaction-scoped `SET LOCAL synchronous_commit = off` (valid because
    // `token_cost_counters` is explicitly advisory, disposable derived data,
    // never memory truth; `SET LOCAL` reverts automatically at COMMIT/ROLLBACK).
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL synchronous_commit = off")
        .execute(&mut *tx)
        .await?;
    sqlx::query(WRITE_UPSERT_SQL)
        .bind(SCOPE_NAMESPACE)
        .bind(namespace)
        .bind(SCOPE_LINEAGE)
        .bind(memory_id)
        .bind(tokens)
        .bind(1_i64)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Best-effort: attribute a served recall set to each result's namespace
/// and lineage node, aggregated per scope so an N-result recall pays a
/// bounded number of upserts.
pub async fn record_recall_pg(pool: &PgPool, results: &[(Memory, f64)]) {
    if results.is_empty() {
        return;
    }
    if let Err(e) = try_record_recall(pool, results).await {
        tracing::debug!(target: "cost", "token/cost recall metering skipped (non-fatal, pg): {e}");
    }
}

async fn try_record_recall(pool: &PgPool, results: &[(Memory, f64)]) -> Result<(), sqlx::Error> {
    // (scope_kind, scope_key) -> (tokens, events)
    let mut agg: std::collections::BTreeMap<(&str, String), (i64, i64)> =
        std::collections::BTreeMap::new();
    for (mem, _score) in results {
        let tokens = clamp_tokens(crate::models::tokens::count_memory_tokens(mem));
        accumulate(&mut agg, SCOPE_NAMESPACE, mem.namespace.clone(), tokens);
        accumulate(&mut agg, SCOPE_LINEAGE, mem.id.clone(), tokens);
    }
    for ((kind, key), (tokens, events)) in agg {
        sqlx::query(RECALL_UPSERT_SQL)
            .bind(kind)
            .bind(key)
            .bind(tokens)
            .bind(events)
            .execute(pool)
            .await?;
    }
    Ok(())
}

fn accumulate(
    agg: &mut std::collections::BTreeMap<(&'static str, String), (i64, i64)>,
    kind: &'static str,
    key: String,
    tokens: i64,
) {
    let entry = agg.entry((kind, key)).or_insert((0, 0));
    entry.0 = entry.0.saturating_add(tokens);
    entry.1 = entry.1.saturating_add(1);
}

// v1.0.0 #3323 hotfix (#1953 recall-purity) — postgres twin of the SQLite
// derive-at-rollup model: RECALL cost is DERIVED from the append-only
// `recall_observations` ledger (never written on the pure recall path). One
// ledger row is one served result; the served memory's content is tokenized
// (cl100k) in-process because a token count is not expressible in SQL. Every
// derive is BEST-EFFORT: a query error contributes zero rather than failing
// the rollup (advisory — degrade, never corrupt).

/// Ledger-derived recalled `(tokens, events)` for one namespace.
async fn derive_namespace_recall_pg(pool: &PgPool, namespace: &str) -> (i64, i64) {
    async fn inner(pool: &PgPool, namespace: &str) -> Result<(i64, i64), sqlx::Error> {
        let contents: Vec<(String,)> = sqlx::query_as(
            "SELECT m.content FROM recall_observations ro \
             JOIN memories m ON m.id = ro.memory_id WHERE m.namespace = $1",
        )
        .bind(namespace)
        .fetch_all(pool)
        .await?;
        let mut acc = (0_i64, 0_i64);
        for (content,) in contents {
            acc.0 = acc
                .0
                .saturating_add(clamp_tokens(crate::models::tokens::count_tokens_cl100k(
                    &content,
                )));
            acc.1 = acc.1.saturating_add(1);
        }
        Ok(acc)
    }
    inner(pool, namespace).await.unwrap_or_else(|e| {
        tracing::debug!(target: "cost", "recall-ledger derive (namespace, pg) skipped (non-fatal): {e}");
        (0, 0)
    })
}

/// Ledger-derived recalled `(tokens, events)` per namespace, one pass.
async fn derive_all_namespace_recall_pg(
    pool: &PgPool,
) -> std::collections::BTreeMap<String, (i64, i64)> {
    async fn inner(
        pool: &PgPool,
    ) -> Result<std::collections::BTreeMap<String, (i64, i64)>, sqlx::Error> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT m.namespace, m.content FROM recall_observations ro \
             JOIN memories m ON m.id = ro.memory_id",
        )
        .fetch_all(pool)
        .await?;
        let mut map: std::collections::BTreeMap<String, (i64, i64)> =
            std::collections::BTreeMap::new();
        for (ns, content) in rows {
            let entry = map.entry(ns).or_insert((0_i64, 0_i64));
            entry.0 =
                entry
                    .0
                    .saturating_add(clamp_tokens(crate::models::tokens::count_tokens_cl100k(
                        &content,
                    )));
            entry.1 = entry.1.saturating_add(1);
        }
        Ok(map)
    }
    inner(pool).await.unwrap_or_else(|e| {
        tracing::debug!(target: "cost", "recall-ledger derive (all-namespace, pg) skipped (non-fatal): {e}");
        std::collections::BTreeMap::new()
    })
}

/// Best-effort: derive optional caller-reported LLM spend attribution for one
/// namespace from PostgreSQL `memories.metadata` JSONB.
async fn derive_namespace_attribution_pg(
    pool: &PgPool,
    namespace: &str,
) -> (Option<String>, Option<u64>) {
    async fn inner(
        pool: &PgPool,
        namespace: &str,
    ) -> Result<(Option<String>, Option<u64>), sqlx::Error> {
        let rows: Vec<(serde_json::Value,)> = sqlx::query_as(
            "SELECT metadata FROM memories \
             WHERE namespace = $1 \
               AND (metadata ? 'cost_attribution' OR metadata ? 'estimated_usd_micros')",
        )
        .bind(namespace)
        .fetch_all(pool)
        .await?;
        let mut acc = AttributionAccumulator::default();
        for (val,) in rows {
            acc.fold_metadata(&val);
        }
        Ok(acc.finish())
    }
    inner(pool, namespace).await.unwrap_or_else(|e| {
        tracing::debug!(
            target: "cost",
            "llm-spend-attribution derive (namespace, pg) skipped (non-fatal): {e}"
        );
        (None, None)
    })
}

/// Best-effort: derive optional caller-reported LLM spend attribution per
/// namespace across PostgreSQL `memories.metadata` JSONB.
async fn derive_all_namespace_attribution_pg(
    pool: &PgPool,
) -> BTreeMap<String, (Option<String>, Option<u64>)> {
    async fn inner(
        pool: &PgPool,
    ) -> Result<BTreeMap<String, (Option<String>, Option<u64>)>, sqlx::Error> {
        let rows: Vec<(String, serde_json::Value)> = sqlx::query_as(
            "SELECT namespace, metadata FROM memories \
             WHERE metadata ? 'cost_attribution' OR metadata ? 'estimated_usd_micros'",
        )
        .fetch_all(pool)
        .await?;
        let mut acc_by_ns: BTreeMap<String, AttributionAccumulator> = BTreeMap::new();
        for (ns, val) in rows {
            let entry = acc_by_ns.entry(ns).or_default();
            entry.fold_metadata(&val);
        }
        Ok(acc_by_ns
            .into_iter()
            .filter(|(_, acc)| !acc.is_empty())
            .map(|(ns, acc)| (ns, acc.finish()))
            .collect())
    }
    inner(pool).await.unwrap_or_else(|e| {
        tracing::debug!(
            target: "cost",
            "llm-spend-attribution derive (all-namespace, pg) skipped (non-fatal): {e}"
        );
        BTreeMap::new()
    })
}

/// Best-effort: derive optional caller-reported LLM spend attribution across
/// an explicit PostgreSQL memory-id closure.
async fn derive_ids_attribution_pg(
    pool: &PgPool,
    node_ids: &[&str],
) -> (Option<String>, Option<u64>) {
    if node_ids.is_empty() {
        return (None, None);
    }
    match sqlx::query_as::<_, (serde_json::Value,)>(
        "SELECT metadata FROM memories \
         WHERE id = ANY($1) \
           AND (metadata ? 'cost_attribution' OR metadata ? 'estimated_usd_micros')",
    )
    .bind(node_ids)
    .fetch_all(pool)
    .await
    {
        Ok(rows) => {
            let mut acc = AttributionAccumulator::default();
            for (val,) in rows {
                acc.fold_metadata(&val);
            }
            acc.finish()
        }
        Err(e) => {
            tracing::debug!(
                target: "cost",
                "llm-spend-attribution derive (lineage, pg) skipped (non-fatal): {e}"
            );
            (None, None)
        }
    }
}

/// The per-namespace rollup for one namespace, or `None` if never metered.
///
/// # Errors
///
/// Propagates any `sqlx` error.
pub async fn namespace_rollup_pg(
    pool: &PgPool,
    namespace: &str,
) -> Result<Option<CostRollup>, sqlx::Error> {
    let row: Option<(i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT tokens_written, tokens_recalled, write_events, recall_events \
         FROM token_cost_counters WHERE scope_kind = $1 AND scope_key = $2",
    )
    .bind(SCOPE_NAMESPACE)
    .bind(namespace)
    .fetch_optional(pool)
    .await?;
    // #1953 recall-purity — fold the ledger-derived recall onto the stored
    // write counters (recall no longer writes the counter table).
    let (dr_tokens, dr_events) = derive_namespace_recall_pg(pool, namespace).await;
    let (model, estimated_usd_micros) = derive_namespace_attribution_pg(pool, namespace).await;
    match row {
        Some((w, r, we, re)) => Ok(Some(CostRollup {
            scope_kind: SCOPE_NAMESPACE.to_string(),
            scope_key: namespace.to_string(),
            tokens_written: w,
            tokens_recalled: r.saturating_add(dr_tokens),
            write_events: we,
            recall_events: re.saturating_add(dr_events),
            model,
            estimated_usd_micros,
        })),
        None if dr_events == 0 && model.is_none() && estimated_usd_micros.is_none() => Ok(None),
        None => Ok(Some(CostRollup {
            scope_kind: SCOPE_NAMESPACE.to_string(),
            scope_key: namespace.to_string(),
            tokens_written: 0,
            tokens_recalled: dr_tokens,
            write_events: 0,
            recall_events: dr_events,
            model,
            estimated_usd_micros,
        })),
    }
}

/// Every per-namespace rollup, most-expensive first.
///
/// # Errors
///
/// Propagates any `sqlx` error.
pub async fn all_namespace_rollups_pg(pool: &PgPool) -> Result<Vec<CostRollup>, sqlx::Error> {
    let rows: Vec<(String, i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT scope_key, tokens_written, tokens_recalled, write_events, recall_events \
         FROM token_cost_counters WHERE scope_kind = $1",
    )
    .bind(SCOPE_NAMESPACE)
    .fetch_all(pool)
    .await?;
    // #1953 recall-purity — merge stored write counters with ledger-derived
    // recall figures (including recall-only namespaces), rank in-process.
    let mut by_ns: BTreeMap<String, CostRollup> = rows
        .into_iter()
        .map(|(key, w, r, we, re)| {
            (
                key.clone(),
                CostRollup {
                    scope_kind: SCOPE_NAMESPACE.to_string(),
                    scope_key: key,
                    tokens_written: w,
                    tokens_recalled: r,
                    write_events: we,
                    recall_events: re,
                    model: None,
                    estimated_usd_micros: None,
                },
            )
        })
        .collect();
    for (ns, (dr_tokens, dr_events)) in derive_all_namespace_recall_pg(pool).await {
        let entry = by_ns.entry(ns.clone()).or_insert_with(|| CostRollup {
            scope_kind: SCOPE_NAMESPACE.to_string(),
            scope_key: ns,
            tokens_written: 0,
            tokens_recalled: 0,
            write_events: 0,
            recall_events: 0,
            model: None,
            estimated_usd_micros: None,
        });
        entry.tokens_recalled = entry.tokens_recalled.saturating_add(dr_tokens);
        entry.recall_events = entry.recall_events.saturating_add(dr_events);
    }
    for (ns, (model, estimated_usd_micros)) in derive_all_namespace_attribution_pg(pool).await {
        let entry = by_ns.entry(ns.clone()).or_insert_with(|| CostRollup {
            scope_kind: SCOPE_NAMESPACE.to_string(),
            scope_key: ns,
            tokens_written: 0,
            tokens_recalled: 0,
            write_events: 0,
            recall_events: 0,
            model: None,
            estimated_usd_micros: None,
        });
        entry.model = model;
        entry.estimated_usd_micros = estimated_usd_micros;
    }
    let mut out: Vec<CostRollup> = by_ns.into_values().collect();
    out.sort_by(|a, b| {
        b.tokens_total()
            .cmp(&a.tokens_total())
            .then_with(|| a.scope_key.cmp(&b.scope_key))
    });
    Ok(out)
}

/// Resolve the deduplicated lineage closure (`root_id` plus every provenance
/// descendant up to `max_depth` hops) from PostgreSQL `memory_links`.
///
/// # Errors
///
/// Propagates any `sqlx` error.
pub async fn lineage_descendant_ids_pg(
    pool: &PgPool,
    root_id: &str,
    max_depth: usize,
) -> Result<Vec<String>, sqlx::Error> {
    // #10830 (STD2-P0-2) — bounded O(V + E) level-by-level BFS replacing the
    // exponential `UNION ALL` recursive CTE. Caps discovered descendants at
    // `LINEAGE_MAX_NODES` (failing closed with `sqlx::Error::Protocol`).
    let p_in_list = crate::models::MemoryLinkRelation::LINEAGE
        .iter()
        .map(|r| format!("'{}'", r.as_str()))
        .collect::<Vec<_>>()
        .join(", ");
    let step_limit = i64::try_from(crate::models::vocab::LINEAGE_MAX_NODES.saturating_add(2))
        .unwrap_or(i64::MAX);
    let sql = format!(
        "SELECT DISTINCT ml.source_id \
         FROM memory_links ml \
         WHERE ml.target_id = ANY($1::text[]) AND ml.relation IN ({p_in_list}) \
         LIMIT $2"
    );
    let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
    visited.insert(root_id.to_string());
    let mut frontier: Vec<String> = vec![root_id.to_string()];

    for _depth in 1..=max_depth {
        if frontier.is_empty() {
            break;
        }
        let children: Vec<String> = sqlx::query_scalar(&sql)
            .bind(&frontier)
            .bind(step_limit)
            .fetch_all(pool)
            .await?;
        if children.len() > crate::models::vocab::LINEAGE_MAX_NODES.saturating_add(1) {
            return Err(sqlx::Error::Protocol(format!(
                "lineage_descendant_ids_pg exceeded LINEAGE_MAX_NODES ({})",
                crate::models::vocab::LINEAGE_MAX_NODES
            )));
        }
        let mut next_frontier: Vec<String> = Vec::new();
        for child_id in children {
            if visited.insert(child_id.clone()) {
                if visited.len().saturating_sub(1) > crate::models::vocab::LINEAGE_MAX_NODES {
                    return Err(sqlx::Error::Protocol(format!(
                        "lineage_descendant_ids_pg exceeded LINEAGE_MAX_NODES ({})",
                        crate::models::vocab::LINEAGE_MAX_NODES
                    )));
                }
                next_frontier.push(child_id);
            }
        }
        frontier = next_frontier;
    }

    let mut out: Vec<String> = visited.into_iter().collect();
    out.sort();
    Ok(out)
}

/// The per-lineage-ROOT rollup: `root_id` plus every memory reachable
/// through the `derives_from` provenance DAG (up to `max_depth` hops),
/// summed. Mirrors the SQLite `storage::lineage_descendants` DESCENDANTS
/// semantics (edges `target -> source`, relation in the lineage subset)
/// with a `path`-array cycle guard.
///
/// # Errors
///
/// Propagates any `sqlx` error.
pub async fn lineage_rollup_pg(
    pool: &PgPool,
    root_id: &str,
    max_depth: usize,
) -> Result<CostRollup, sqlx::Error> {
    let node_ids = lineage_descendant_ids_pg(pool, root_id, max_depth).await?;
    let node_refs: Vec<&str> = node_ids.iter().map(String::as_str).collect();
    lineage_nodes_rollup_pg(pool, root_id, &node_refs).await
}

/// #3946 — roll up an already selected closure. Containment supplies its exact
/// relational node set so costs cannot follow a different projection, depth,
/// or quarantine filter. `ANY` also prevents duplicate ids from double billing.
pub async fn lineage_nodes_rollup_pg(
    pool: &PgPool,
    root_id: &str,
    node_ids: &[&str],
) -> Result<CostRollup, sqlx::Error> {
    let (w, r, we, re): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT COALESCE(SUM(tokens_written), 0)::bigint, \
                COALESCE(SUM(tokens_recalled), 0)::bigint, \
                COALESCE(SUM(write_events), 0)::bigint, \
                COALESCE(SUM(recall_events), 0)::bigint \
         FROM token_cost_counters WHERE scope_kind = $1 AND scope_key = ANY($2)",
    )
    .bind(SCOPE_LINEAGE)
    .bind(node_ids)
    .fetch_one(pool)
    .await?;

    // #1953 recall-purity — derive recall from the ledger over the SAME node
    // set (recall no longer writes the counter table). Best-effort.
    let (dr_tokens, dr_events) = match sqlx::query_as::<_, (String,)>(
        "SELECT m.content FROM recall_observations ro \
         JOIN memories m ON m.id = ro.memory_id WHERE ro.memory_id = ANY($1)",
    )
    .bind(node_ids)
    .fetch_all(pool)
    .await
    {
        Ok(contents) => {
            let mut acc = (0_i64, 0_i64);
            for (content,) in contents {
                acc.0 =
                    acc.0
                        .saturating_add(clamp_tokens(crate::models::tokens::count_tokens_cl100k(
                            &content,
                        )));
                acc.1 = acc.1.saturating_add(1);
            }
            acc
        }
        Err(e) => {
            tracing::debug!(target: "cost", "recall-ledger derive (lineage, pg) skipped (non-fatal): {e}");
            (0, 0)
        }
    };

    let (model, estimated_usd_micros) = derive_ids_attribution_pg(pool, node_ids).await;

    Ok(CostRollup {
        scope_kind: SCOPE_LINEAGE.to_string(),
        scope_key: root_id.to_string(),
        tokens_written: w,
        tokens_recalled: r.saturating_add(dr_tokens),
        write_events: we,
        recall_events: re.saturating_add(dr_events),
        model,
        estimated_usd_micros,
    })
}

/// Execute a validated [`CostQuery`] against PostgreSQL and return the
/// canonical [`CostReport`].
///
/// # Errors
///
/// Propagates any `sqlx` error.
pub async fn execute_query_pg(pool: &PgPool, query: &CostQuery) -> Result<CostReport, sqlx::Error> {
    match query {
        CostQuery::Namespace { namespace } => {
            let rollup = namespace_rollup_pg(pool, namespace).await?;
            Ok(CostReport::from_namespace(namespace, rollup.as_ref()))
        }
        CostQuery::Lineage { root_id, max_depth } => {
            let rollup = lineage_rollup_pg(pool, root_id, *max_depth).await?;
            Ok(CostReport::from_lineage(root_id, *max_depth, &rollup))
        }
        CostQuery::AllNamespaces => {
            let rollups = all_namespace_rollups_pg(pool).await?;
            Ok(CostReport::from_all_namespaces(&rollups))
        }
    }
}

/// Compute scalar Prometheus cost gauge totals from PostgreSQL.
///
/// # Errors
///
/// Propagates any `sqlx` error.
pub async fn summarize_pg(pool: &PgPool) -> Result<CostMetricsSummary, sqlx::Error> {
    let rollups = all_namespace_rollups_pg(pool).await?;
    let (rows_total,): (i64,) = sqlx::query_as("SELECT COUNT(*)::bigint FROM token_cost_counters")
        .fetch_one(pool)
        .await?;
    Ok(CostMetricsSummary::from_rollups(&rollups, rows_total))
}

/// Best-effort refresh of the scalar Prometheus cost gauges from PostgreSQL
/// onto an explicit metrics registry handle.
pub async fn refresh_metrics_pg_into(
    metrics: &crate::metrics::Metrics,
    pool: &PgPool,
    now_unix: i64,
) -> Option<CostMetricsSummary> {
    match summarize_pg(pool).await {
        Ok(summary) => {
            publish_metrics_into(metrics, &summary, now_unix);
            Some(summary)
        }
        Err(e) => {
            tracing::debug!(
                target: "cost",
                "cost metrics gauge refresh (pg) skipped (non-fatal): {e}"
            );
            None
        }
    }
}

/// Best-effort refresh of the scalar Prometheus cost gauges from PostgreSQL
/// onto the process-global metrics registry.
pub async fn refresh_metrics_pg(pool: &PgPool, now_unix: i64) -> Option<CostMetricsSummary> {
    refresh_metrics_pg_into(crate::metrics::registry(), pool, now_unix).await
}

fn clamp_tokens(tokens: usize) -> i64 {
    i64::try_from(tokens).unwrap_or(i64::MAX)
}
