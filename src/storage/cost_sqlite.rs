// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SQLite write/query entrypoints for token/cost accounting (`#3323`,
//! `#10733`), lifted from `src/cost/mod.rs` so `cost` (L1) never references
//! `storage` (L3).

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, params};

use crate::cost::{
    CostQuery, CostReport, CostRollup, RECALL_UPSERT_SQL, SCOPE_LINEAGE, SCOPE_NAMESPACE,
    WRITE_UPSERT_SQL, accumulate, all_namespace_rollups, clamp_tokens, lineage_nodes_rollup,
    namespace_rollup, now_rfc3339,
};
use crate::models::Memory;

/// Best-effort: attribute a durable write to the memory's namespace counter
/// and its own lineage node. A failure (e.g. a partial-schema fixture with
/// no counter table) is logged at debug and swallowed — advisory metering
/// must never fail a durable write (North Star). Runs on the caller's
/// write connection, so it commits atomically with the insert's tx.
pub fn record_write_sqlite(conn: &Connection, mem: &Memory, memory_id: &str) {
    if let Err(e) = try_record_write(conn, mem, memory_id) {
        tracing::debug!(target: "cost", "token/cost write metering skipped (non-fatal): {e}");
    }
}

fn try_record_write(conn: &Connection, mem: &Memory, memory_id: &str) -> rusqlite::Result<()> {
    let tokens = clamp_tokens(crate::models::tokens::count_memory_tokens(mem));
    let now = now_rfc3339();
    // #10733 (PERF-4B): coalesce the two scope upserts into one WriteTxn when
    // called standalone in autocommit; when invoked inside `insert_inner`'s
    // WriteTxn (`!conn.is_autocommit()`), join the enclosing transaction directly.
    let txn = if conn.is_autocommit() {
        Some(crate::storage::connection::WriteTxn::begin(conn)?)
    } else {
        None
    };
    let mut stmt = conn.prepare_cached(WRITE_UPSERT_SQL)?;
    stmt.execute(params![SCOPE_NAMESPACE, mem.namespace, tokens, 1_i64, now])?;
    stmt.execute(params![SCOPE_LINEAGE, memory_id, tokens, 1_i64, now])?;
    drop(stmt);
    if let Some(txn) = txn {
        txn.commit()?;
    }
    Ok(())
}

/// Best-effort: attribute a served recall set to each result's namespace
/// and lineage node. Deltas are AGGREGATED per scope in-process so a
/// 50-result recall spanning one namespace pays one namespace upsert, not
/// fifty. A failure is logged at debug and swallowed.
pub fn record_recall_sqlite(conn: &Connection, results: &[(Memory, f64)]) {
    if results.is_empty() {
        return;
    }
    if let Err(e) = try_record_recall(conn, results) {
        tracing::debug!(target: "cost", "token/cost recall metering skipped (non-fatal): {e}");
    }
}

fn try_record_recall(conn: &Connection, results: &[(Memory, f64)]) -> rusqlite::Result<()> {
    // (scope_kind, scope_key) -> (tokens, events)
    let mut agg: BTreeMap<(&str, &str), (i64, i64)> = BTreeMap::new();
    for (mem, _score) in results {
        let tokens = clamp_tokens(crate::models::tokens::count_memory_tokens(mem));
        accumulate(&mut agg, SCOPE_NAMESPACE, &mem.namespace, tokens);
        accumulate(&mut agg, SCOPE_LINEAGE, &mem.id, tokens);
    }
    if agg.is_empty() {
        return Ok(());
    }
    let now = now_rfc3339();
    // #10733 (PERF-4B) sibling: coalesce aggregated recall upserts into one
    // WriteTxn when called in autocommit.
    let txn = if conn.is_autocommit() {
        Some(crate::storage::connection::WriteTxn::begin(conn)?)
    } else {
        None
    };
    let mut stmt = conn.prepare_cached(RECALL_UPSERT_SQL)?;
    for ((kind, key), (tokens, events)) in agg {
        stmt.execute(params![kind, key, tokens, events, now])?;
    }
    drop(stmt);
    if let Some(txn) = txn {
        txn.commit()?;
    }
    Ok(())
}

/// Sum cost counters for `root_id` plus its lineage descendants up to
/// `max_depth`.
///
/// # Errors
///
/// Propagates lineage-traversal errors from `storage::lineage_descendants`
/// and any `rusqlite` error from the counter read.
pub fn lineage_rollup(
    conn: &Connection,
    root_id: &str,
    max_depth: usize,
) -> anyhow::Result<CostRollup> {
    // Distinct node set: the root plus its provenance descendants. A DAG
    // can reach a node by multiple paths, so dedupe to never double-count.
    let mut ids: BTreeSet<String> = BTreeSet::new();
    ids.insert(root_id.to_string());
    for node in crate::storage::lineage_descendants(conn, root_id, max_depth)? {
        ids.insert(node.id);
    }
    lineage_nodes_rollup(conn, root_id, &ids)
}

/// Execute a validated [`CostQuery`] against SQLite and return the canonical
/// [`CostReport`].
///
/// # Errors
///
/// Propagates SQLite query or lineage-traversal errors.
pub fn execute_query_sqlite(conn: &Connection, query: &CostQuery) -> anyhow::Result<CostReport> {
    match query {
        CostQuery::Namespace { namespace } => {
            let rollup = namespace_rollup(conn, namespace)?;
            Ok(CostReport::from_namespace(namespace, rollup.as_ref()))
        }
        CostQuery::Lineage { root_id, max_depth } => {
            let rollup = lineage_rollup(conn, root_id, *max_depth)?;
            Ok(CostReport::from_lineage(root_id, *max_depth, &rollup))
        }
        CostQuery::AllNamespaces => {
            let rollups = all_namespace_rollups(conn)?;
            Ok(CostReport::from_all_namespaces(&rollups))
        }
    }
}
