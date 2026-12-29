// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.1 (`#10730`, `#10732`, `#10733`) — PostgreSQL 19.0 + Apache AGE
//! performance and precision-parity helpers:
//!
//! - `#10730` (`PERF-1` + `PERF-2`): materialized `to_tsquery` CTE (`CROSS JOIN q`
//!   so PG 19.0 keeps GIN `Bitmap Index Scan` under generic prepared plans),
//!   `ts_rank_cd(m.tsv, q.tsq, 33)` cover-density ranking (length-normalized +
//!   `[0, 1)` bounded for precision & `recall_scoring_parity`), `ctid -> LIMIT ->
//!   Tid Scan` late materialization, dynamic sargable `WHERE` clauses using stored
//!   generated index columns (`scope_idx`, `agent_id_idx`, `target_agent_id_idx`),
//!   and progressive `AND -> 2-of-K -> OR` query fallback.
//! - `#10732` (`PERF-4A`): one-time `after_connect` AGE session setup (`LOAD 'age'`
//!   + trailing `ag_catalog` preserving `#3055`/`#7101` create-target order),
//!   per-store `age_graph_ensured` fast path, batched `get_many_pg`, fused
//!   `consolidate` `ORDER BY id COLLATE "C" FOR UPDATE` lock+fetch, and batched
//!   tombstone/link/AGE-projection writes.
//! - `#10733` (`PERF-4B`): read-only single-query governance fast path that skips
//!   `BEGIN`/`ROLLBACK` when no `pending_actions` row needs to be inserted, while
//!   escalating to the full H10 transaction whenever `Pending` or an explicit
//!   `parent_namespace` graft is encountered.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, Utc};
use sqlx::Row;

use super::{
    AGE_GRAPH_ORPHAN_LAST_ERROR_PREFIX, Agtype, CallerContext, EFFECTIVE_CONFIDENCE_PG_SQL, Filter,
    KgBackend, MEMORY_READ_COLUMNS, Memory, PG_ERR_ALREADY_EXISTS, PgSignedEventInsert,
    PostgresStore, SQL_LOAD_AGE, SQL_SELECT_ID_BY_NS_TITLE, SQL_SET_AGE_SEARCH_PATH, StoreError,
    StoreResult, age_params_jsonb, age_stamp, governance_corrupt_4285, is_age_runtime_failure,
    load_age_tolerated, normalize_app_search_path, pg_append_signed_event_with_chain_in_tx,
    pg_emit_consolidate_leaf_if_enabled, record_failed_age_projection, to_store_err,
    truncate_to_microseconds,
};

/// PostgreSQL `ts_rank_cd` normalization flag `33` (`1 | 32`): divide rank by
/// `1 + log(document_length)` and map into `[0, 1)`. Eliminates single-term
/// false-positive contamination while preserving `recall_scoring_parity`.
pub(super) const PG_TS_RANK_CD_NORM_FLAG: i32 = 33;

/// Maximum sanitized tokens folded into a PG `to_tsquery` string.
const PG_FTS_MAX_TOKENS: usize = 16;

/// Maximum token count for emitting a pairwise `2-of-K` intermediate stage.
const PG_FTS_MAX_PAIRWISE_TOKENS: usize = 5;

/// PostgreSQL schema name for Apache AGE.
const AG_CATALOG_SCHEMA: &str = "ag_catalog";

/// Column alias for `octet_length(content)` in `recall_hybrid`.
const COL_CONTENT_LEN_PERF: &str = "content_len";

/// Substring present in AGE errors when the `memory_graph` projection is missing.
const AGE_GRAPH_MISSING_SUBSTR: &str = "does not exist";

/// Extract sanitized, lowercased, single-quoted lexemes from a raw query string.
/// Matches `build_or_tsquery`'s exact tokenization contract.
pub(super) fn extract_query_lexemes(query: &str) -> Vec<String> {
    query
        .split_whitespace()
        .map(|raw| {
            raw.chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect::<String>()
        })
        .filter(|t| t.len() >= 2)
        .take(PG_FTS_MAX_TOKENS)
        .map(|t| format!("'{}'", t.to_lowercase()))
        .collect()
}

/// Build progressive `to_tsquery('english', ...)` stages from strictest to
/// broadest:
/// - `0..=1` unique tokens: `[or_tsquery]` (1 stage)
/// - `2` unique tokens: `[AND, OR]`
/// - `3..=5` unique tokens: `[AND, 2-of-K, OR]`
/// - `>5` unique tokens: `[AND, OR]`
pub(super) fn build_tsquery_stages(query: &str) -> Vec<String> {
    let raw = extract_query_lexemes(query);
    if raw.len() <= 1 {
        return vec![super::build_or_tsquery(query)];
    }
    let mut unique: Vec<String> = Vec::with_capacity(raw.len());
    for tok in raw {
        if !unique.contains(&tok) {
            unique.push(tok);
        }
    }
    if unique.len() == 1 {
        return unique;
    }
    let and_q = unique.join(" & ");
    let or_q = unique.join(" | ");
    if unique.len() >= 3 && unique.len() <= PG_FTS_MAX_PAIRWISE_TOKENS {
        let mut pairs: Vec<String> = Vec::with_capacity(unique.len() * (unique.len() - 1) / 2);
        for i in 0..unique.len() {
            for j in (i + 1)..unique.len() {
                pairs.push(format!("({} & {})", unique[i], unique[j]));
            }
        }
        vec![and_q, pairs.join(" | "), or_q]
    } else {
        vec![and_q, or_q]
    }
}

/// Choose the PostgreSQL full-text ranking function for a staged tsquery.
///
/// Conjunctive (`&`) and single-term stages keep `ts_rank_cd` (cover-density
/// rewards term proximity on narrow all-term matches). Disjunctive (`|`)
/// fallback stages (`2-of-K` pairwise and full `OR`) use `ts_rank` with the
/// same length-normalization flag (`33`), avoiding `ts_rank_cd`'s
/// O(matches * positions^2) CPU spike across thousands of broad OR candidates
/// (verified via `EXPLAIN (ANALYZE, BUFFERS)` on PG 19.0 10K recall:
/// 111.38 ms -> 15.64 ms after GIN flush, 111.38 ms -> 26.75 ms pre-flush).
pub(super) fn pg_fts_rank_fn_for_tsquery(tsq: &str) -> &'static str {
    if tsq.contains('|') {
        "ts_rank"
    } else {
        "ts_rank_cd"
    }
}

/// Append `ag_catalog` at the END of a normalized `search_path` if not already
/// present. Keeps the first app/test schema first (`#3055`, `#7101`) while
/// allowing unqualified `cypher()` / `agtype` / `create_graph()` resolution.
pub(super) fn append_ag_catalog_if_missing(path: &str) -> Option<String> {
    let entries: Vec<&str> = path
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if entries.is_empty() {
        return None;
    }
    let has_ag = entries
        .iter()
        .any(|s| *s == AG_CATALOG_SCHEMA || *s == "\"ag_catalog\"");
    if has_ag {
        return None;
    }
    let mut out = entries.join(", ");
    out.push_str(", ");
    out.push_str(AG_CATALOG_SCHEMA);
    Some(out)
}

/// `#10830` (`DR-P2-2`) — default Apache AGE graph name used for the `public`
/// schema (and legacy callers).
pub(super) const DEFAULT_AGE_GRAPH_NAME: &str = "memory_graph";

/// Prefix for non-`public` schema-scoped Apache AGE graph names (`DR-P2-2`).
const AGE_GRAPH_SCHEMA_PREFIX: &str = "memory_graph_";

/// PostgreSQL maximum identifier length (`NAMEDATALEN - 1`).
const PG_MAX_IDENT_LEN: usize = 63;

/// `#10830` (`DATA-P2-11`) — true when `shared_preload_libraries` already
/// lists `age`, allowing `after_connect` to skip `LOAD 'age'` completely and
/// eliminate non-superuser `42501 permission denied for function load` server
/// log noise.
#[must_use]
pub fn shared_preload_includes_age(setting: &str) -> bool {
    setting.split(',').any(|raw| {
        let trimmed = raw.trim().trim_matches('"').trim_matches('\'').trim();
        trimmed.eq_ignore_ascii_case("age")
    })
}

/// `#10830` (`DR-P2-2`) — derive the Apache AGE graph name for PostgreSQL
/// `schema`. `public`, `ag_catalog` (AGE's own catalog schema when prepended
/// to `search_path`), and empty inputs map to the canonical `"memory_graph"`.
/// Any lowercase ASCII `[a-z0-9_]` non-`public` schema whose prefixed name
/// fits within PostgreSQL's 63-byte identifier limit maps to
/// `"memory_graph_<schema>"`; mixed-case, hyphenated, non-ASCII, or long
/// schema names map to a deterministic sanitized prefix + 12-hex SHA-256
/// digest (strictly lowercase `[a-z0-9_]` and <= 63 bytes) so multi-schema
/// deployments never collide with `public` or with each other.
#[must_use]
pub fn age_graph_name_for_schema(schema: &str) -> String {
    let trimmed = schema.trim().trim_matches('"');
    if trimmed.is_empty() || trimmed == "public" || trimmed == AG_CATALOG_SCHEMA {
        return DEFAULT_AGE_GRAPH_NAME.to_string();
    }
    let is_simple_lower = trimmed
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if is_simple_lower && AGE_GRAPH_SCHEMA_PREFIX.len() + trimmed.len() <= PG_MAX_IDENT_LEN {
        return format!("{AGE_GRAPH_SCHEMA_PREFIX}{trimmed}");
    }
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(trimmed.as_bytes());
    let mut hash_hex = String::with_capacity(12);
    for byte in &digest[..6] {
        use std::fmt::Write as _;
        let _ = write!(hash_hex, "{byte:02x}");
    }
    let sanitized: String = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let candidate = format!("{AGE_GRAPH_SCHEMA_PREFIX}{sanitized}");
    let keep = (PG_MAX_IDENT_LEN - 1 - hash_hex.len()).min(candidate.len());
    format!("{}_{hash_hex}", &candidate[..keep])
}

/// `#10830` (`DR-P2-2`) — detect the active schema on `pool` and map it to its
/// scoped AGE graph name. Falls back to [`DEFAULT_AGE_GRAPH_NAME`] on probe
/// error so connection bootstrap never fails closed on an observability query.
pub(super) async fn detect_age_graph_name_pool(pool: &sqlx::PgPool) -> String {
    match sqlx::query_scalar::<_, Option<String>>("SELECT current_schema()")
        .fetch_one(pool)
        .await
    {
        Ok(Some(schema)) => age_graph_name_for_schema(&schema),
        _ => DEFAULT_AGE_GRAPH_NAME.to_string(),
    }
}

/// One-time per-physical-connection setup run inside `PgPoolOptions::after_connect`.
///
/// 1. Normalizes `search_path` (`#3055`) so the app/test schema wins creates.
/// 2. When `ag_catalog` exists and `shared_preload_libraries` does NOT already
///    preload `age` (`DATA-P2-11`), runs tolerated `LOAD 'age'` once per
///    connection; always appends `ag_catalog` at the END of `search_path`
///    (preserving `#7101` per-test-schema isolation while eliminating per-query
///    `SAVEPOINT + LOAD + SET LOCAL search_path`).
/// 3. Applies `statement_timeout` and `lock_timeout` when `stmt_secs != 0`.
pub(super) async fn configure_connection_after_connect(
    conn: &mut sqlx::PgConnection,
    stmt_secs: u64,
    lock_secs: u64,
) -> Result<(), sqlx::Error> {
    use sqlx::Executor;

    let (current, has_ag_catalog, preload_libs, is_superuser): (String, bool, String, bool) =
        sqlx::query_as(
            "SELECT current_setting('search_path'), \
             EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'ag_catalog'), \
             COALESCE((SELECT setting FROM pg_settings WHERE name = 'shared_preload_libraries'), ''), \
             current_setting('is_superuser') = 'on'",
        )
        .fetch_one(&mut *conn)
        .await?;

    let mut effective_path = normalize_app_search_path(&current).unwrap_or_else(|| current.clone());
    if has_ag_catalog {
        // #10830 (`DATA-P2-11`) — only superusers may execute `LOAD 'age'`,
        // and even superusers skip it when `shared_preload_libraries` already
        // preloads `age`. Reading `pg_settings` instead of
        // `current_setting('shared_preload_libraries', true)` avoids SQLSTATE
        // 42501 (`permission denied to examine "shared_preload_libraries"`)
        // on non-superuser daemon roles, which would otherwise fail every
        // `after_connect` callback.
        if is_superuser
            && !shared_preload_includes_age(&preload_libs)
            && let Err(err) = conn.execute(SQL_LOAD_AGE).await
        {
            tracing::debug!(
                target: super::TRACE_TARGET_KG,
                err = %err,
                "after_connect: LOAD 'age' skipped (shared_preload_libraries or role restriction)"
            );
        }
        if let Some(with_ag) = append_ag_catalog_if_missing(&effective_path) {
            effective_path = with_ag;
        }
    }

    if effective_path != current {
        sqlx::query("SELECT set_config('search_path', $1, false)")
            .bind(&effective_path)
            .execute(&mut *conn)
            .await?;
    }

    if stmt_secs == 0 {
        return Ok(());
    }
    let stmt_ms = stmt_secs.saturating_mul(ai_memory_core::MILLIS_PER_SEC);
    let lock_ms = lock_secs.saturating_mul(ai_memory_core::MILLIS_PER_SEC);
    let sql = format!("SET statement_timeout = {stmt_ms}; SET lock_timeout = {lock_ms};");
    conn.execute(sql.as_str()).await.map(|_| ())
}

/// Bind parameters for dynamic sargable `WHERE` construction.
enum DynParam<'a> {
    Text(&'a str),
    Timestamp(DateTime<Utc>),
    Int64(i64),
}

fn push_param<'a>(params: &mut Vec<DynParam<'a>>, val: DynParam<'a>) -> usize {
    params.push(val);
    params.len()
}

fn bind_dyn_params<'a>(
    mut q: sqlx::query::Query<'a, sqlx::Postgres, sqlx::postgres::PgArguments>,
    params: Vec<DynParam<'a>>,
) -> sqlx::query::Query<'a, sqlx::Postgres, sqlx::postgres::PgArguments> {
    for p in params {
        q = match p {
            DynParam::Text(s) => q.bind(s),
            DynParam::Timestamp(ts) => q.bind(ts),
            DynParam::Int64(n) => q.bind(n),
        };
    }
    q
}

/// Prefix `MEMORY_READ_COLUMNS` with `m.` so outer `JOIN memories m` projections
/// never collide with CTE columns.
fn prefixed_memory_read_columns() -> String {
    MEMORY_READ_COLUMNS
        .split(',')
        .map(|col| format!("m.{}", col.trim()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Source row pre-fetched and `FOR UPDATE`-locked during `consolidate`.
pub(super) struct ConsolidateSourceRow {
    pub id: String,
    pub namespace: String,
    pub version: i64,
    pub cid: Option<String>,
    pub priority: i32,
    pub confidence: f64,
    pub access_count: i64,
    pub tags: Vec<String>,
    pub citations: Vec<ai_memory_core::models::Citation>,
    pub metadata: serde_json::Value,
    pub lifecycle_state: ai_memory_core::models::LifecycleState,
    pub authority_origin: ai_memory_core::models::AuthorityOrigin,
}

/// Inputs for batched tombstone + link + AGE projection in `consolidate`.
pub(super) struct ConsolidateTombstoneBatch<'a> {
    pub new_id: &'a str,
    pub new_row_cid: Option<&'a str>,
    pub consolidator_agent_id: &'a str,
    pub now: DateTime<Utc>,
    pub sources: &'a [&'a ConsolidateSourceRow],
}

/// Ensure the schema-scoped AGE graph (`graph_name`) exists once per store
/// (skipping `SAVEPOINT + create_graph` on steady-state calls when
/// `age_graph_ensured` is already `true`).
pub(super) async fn ensure_age_graph_in_tx_cached_for(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    graph_name: &str,
    age_graph_ensured: Option<&AtomicBool>,
) -> StoreResult<()> {
    if age_graph_ensured.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Ok(());
    }
    sqlx::query("SAVEPOINT bootstrap_memory_graph")
        .execute(&mut **tx)
        .await
        .map_err(|e| to_store_err("savepoint bootstrap_memory_graph", e))?;
    match sqlx::query("SELECT create_graph($1)")
        .bind(graph_name)
        .execute(&mut **tx)
        .await
    {
        Ok(_) => {
            sqlx::query("RELEASE SAVEPOINT bootstrap_memory_graph")
                .execute(&mut **tx)
                .await
                .map_err(|e| to_store_err("release savepoint bootstrap_memory_graph", e))?;
            Ok(())
        }
        Err(e) => {
            let msg = e.to_string();
            sqlx::query("ROLLBACK TO SAVEPOINT bootstrap_memory_graph")
                .execute(&mut **tx)
                .await
                .map_err(|err| to_store_err("rollback savepoint bootstrap_memory_graph", err))?;
            sqlx::query("RELEASE SAVEPOINT bootstrap_memory_graph")
                .execute(&mut **tx)
                .await
                .map_err(|err| to_store_err("release savepoint bootstrap_memory_graph", err))?;
            if !msg.contains(PG_ERR_ALREADY_EXISTS) {
                return Err(to_store_err("create_graph memory_graph (project_link)", e));
            }
            let orphan_sig = format!("schema \"{graph_name}\" already exists").to_ascii_lowercase();
            if msg.to_ascii_lowercase().contains(&orphan_sig) {
                match super::age_graph::age_graph_registry_present_tx_for(tx, graph_name).await {
                    Ok(false) => {
                        return Err(StoreError::BackendUnavailable {
                            backend: "postgres".to_string(),
                            sqlstate: None,
                            detail: format!(
                                "{AGE_GRAPH_ORPHAN_LAST_ERROR_PREFIX} the {graph_name} schema exists but its ag_catalog.ag_graph registry row is absent — create_graph cannot succeed against an orphan schema; an operator must repair the AGE registry (docs/kg-backend-fallback.md)"
                            ),
                        });
                    }
                    Ok(true) => {
                        if let Some(flag) = age_graph_ensured {
                            flag.store(true, Ordering::Release);
                        }
                    }
                    Err(_) => {}
                }
            } else if let Some(flag) = age_graph_ensured {
                flag.store(true, Ordering::Release);
            }
            Ok(())
        }
    }
}

/// Reset `age_graph_ensured` if an AGE error indicates the graph disappeared at
/// runtime (e.g. external `drop_graph` / DB reset), so the next call self-heals.
fn maybe_clear_age_graph_cache(err: &sqlx::Error, age_graph_ensured: Option<&AtomicBool>) {
    if let Some(flag) = age_graph_ensured
        && err
            .to_string()
            .to_ascii_lowercase()
            .contains(AGE_GRAPH_MISSING_SUBSTR)
    {
        flag.store(false, Ordering::Release);
    }
}

/// Fast AGE link projection targeting `graph_name` (`DR-P2-2`): skips per-call
/// `LOAD 'age'`, `SET LOCAL search_path`, and `SAVEPOINT + create_graph` when
/// `age_session_ready` and `age_graph_ensured` are active.
#[allow(clippy::too_many_arguments)]
pub(super) async fn project_link_into_age_cached_for(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    graph_name: &str,
    source_id: &str,
    target_id: &str,
    relation: &str,
    valid_from: Option<DateTime<Utc>>,
    valid_until: Option<DateTime<Utc>>,
    age_session_ready: bool,
    age_graph_ensured: Option<&AtomicBool>,
) -> StoreResult<()> {
    let valid_from = valid_from.map(age_stamp);
    let valid_until = valid_until.map(age_stamp);
    if relation.is_empty()
        || !relation
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        return Err(StoreError::InvalidInput {
            detail: format!(
                "invalid relation for AGE projection: {relation:?} (must be [a-z0-9_]+)"
            ),
        });
    }

    if !age_session_ready {
        load_age_tolerated(tx).await?;
        sqlx::query(SQL_SET_AGE_SEARCH_PATH)
            .execute(&mut **tx)
            .await
            .map_err(|e| to_store_err("set search_path (project_link)", e))?;
    }

    ensure_age_graph_in_tx_cached_for(tx, graph_name, age_graph_ensured).await?;

    let node_sql = format!(
        "SELECT n FROM cypher('{graph_name}', $$ MERGE (n:Memory {{id: $id}}) RETURN n $$, $1) \
         AS (n agtype)"
    );
    for id in [source_id, target_id] {
        let params = age_params_jsonb(&[("id", id)]);
        if let Err(e) = sqlx::query(&node_sql)
            .bind(Agtype(params))
            .fetch_all(&mut **tx)
            .await
        {
            maybe_clear_age_graph_cache(&e, age_graph_ensured);
            return Err(to_store_err("project memory node into AGE", e));
        }
    }

    let mut set_clauses: Vec<&str> = Vec::new();
    let mut edge_pairs: Vec<(&str, &str)> =
        vec![("src", source_id), ("dst", target_id), ("rel", relation)];
    if let Some(vf) = valid_from.as_deref() {
        set_clauses.push("r.valid_from = $valid_from");
        edge_pairs.push((ai_memory_core::models::field_names::VALID_FROM, vf));
    }
    if let Some(vu) = valid_until.as_deref() {
        set_clauses.push("r.valid_until = $valid_until");
        edge_pairs.push((ai_memory_core::models::field_names::VALID_UNTIL, vu));
    }
    let set_fragment = if set_clauses.is_empty() {
        String::new()
    } else {
        format!(" SET {}", set_clauses.join(", "))
    };
    let edge_cypher = format!(
        "MATCH (a:Memory {{id: $src}}), (b:Memory {{id: $dst}}) \
         MERGE (a)-[r:{relation} {{relation: $rel}}]->(b){set_fragment} RETURN r"
    );
    let edge_sql =
        format!("SELECT r FROM cypher('{graph_name}', $$ {edge_cypher} $$, $1) AS (r agtype)");
    let edge_params = age_params_jsonb(&edge_pairs);
    if let Err(e) = sqlx::query(&edge_sql)
        .bind(Agtype(edge_params))
        .fetch_all(&mut **tx)
        .await
    {
        maybe_clear_age_graph_cache(&e, age_graph_ensured);
        return Err(to_store_err("project memory edge into AGE", e));
    }

    Ok(())
}

/// Batch AGE projection for `consolidate`: merges the consolidated destination
/// node ONCE, then merges each target node + `derived_from` edge in a single
/// prepared Cypher statement, skipping per-edge `LOAD 'age'`, `SET LOCAL`, and
/// `create_graph` savepoints.
async fn project_consolidate_edges_into_age_inner(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    graph_name: &str,
    source_id: &str,
    target_ids: &[&str],
    now: DateTime<Utc>,
    age_session_ready: bool,
    age_graph_ensured: &AtomicBool,
) -> StoreResult<()> {
    if target_ids.is_empty() {
        return Ok(());
    }
    if !age_session_ready {
        load_age_tolerated(tx).await?;
        sqlx::query(SQL_SET_AGE_SEARCH_PATH)
            .execute(&mut **tx)
            .await
            .map_err(|e| to_store_err("set search_path (project_consolidate)", e))?;
    }
    ensure_age_graph_in_tx_cached_for(tx, graph_name, Some(age_graph_ensured)).await?;

    let src_sql = format!(
        "SELECT n FROM cypher('{graph_name}', $$ MERGE (n:Memory {{id: $id}}) RETURN n $$, $1) \
         AS (n agtype)"
    );
    let src_params = age_params_jsonb(&[("id", source_id)]);
    if let Err(e) = sqlx::query(&src_sql)
        .bind(Agtype(src_params))
        .fetch_all(&mut **tx)
        .await
    {
        maybe_clear_age_graph_cache(&e, Some(age_graph_ensured));
        return Err(to_store_err("project consolidate source node into AGE", e));
    }

    let rel = ai_memory_core::models::MemoryLinkRelation::DerivedFrom.as_str();
    let valid_from_stamp = age_stamp(now);
    let edge_sql = format!(
        "SELECT r FROM cypher('{graph_name}', \
         $$ MATCH (a:Memory {{id: $src}}) \
            MERGE (b:Memory {{id: $dst}}) \
            MERGE (a)-[r:derived_from {{relation: $rel}}]->(b) \
            SET r.valid_from = $valid_from RETURN r $$, $1) AS (r agtype)"
    );
    for target_id in target_ids {
        let edge_params = age_params_jsonb(&[
            ("src", source_id),
            ("dst", target_id),
            ("rel", rel),
            (
                ai_memory_core::models::field_names::VALID_FROM,
                &valid_from_stamp,
            ),
        ]);
        if let Err(e) = sqlx::query(&edge_sql)
            .bind(Agtype(edge_params))
            .fetch_all(&mut **tx)
            .await
        {
            maybe_clear_age_graph_cache(&e, Some(age_graph_ensured));
            return Err(to_store_err("project consolidate edge into AGE", e));
        }
    }
    Ok(())
}

impl PostgresStore {
    /// `#10732` — single-query batch fetch for `MemoryStore::get_many`.
    /// Enforces the exact same `#2402` lifecycle and `#910` visibility gates as
    /// `PostgresStore::get`, folding invisible rows into absence.
    pub(super) async fn get_many_pg(
        &self,
        ctx: &CallerContext,
        ids: &[String],
    ) -> StoreResult<HashMap<String, Memory>> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        let mut unique: Vec<&str> = Vec::with_capacity(ids.len());
        let mut seen: HashSet<&str> = HashSet::with_capacity(ids.len());
        for id in ids {
            if seen.insert(id.as_str()) {
                unique.push(id.as_str());
            }
        }
        let sql = format!("SELECT {MEMORY_READ_COLUMNS} FROM memories WHERE id = ANY($1)");
        let rows = sqlx::query(&sql)
            .bind(&unique)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("select many by id", e))?;
        let mut out = HashMap::with_capacity(rows.len());
        for r in &rows {
            let mem = Self::row_to_memory(r)?;
            if mem.lifecycle_state.is_recall_visible()
                && (ctx.bypass_visibility
                    || ai_memory_core::visibility::is_readable_on_query(
                        &mem,
                        Some(ctx.effective_principal()),
                        Some(mem.namespace.as_str()),
                    ))
            {
                out.insert(mem.id.clone(), mem);
            }
        }
        Ok(out)
    }

    /// `#10730` (`PERF-1` + `PERF-2`) — optimized `search_with_source_uri`:
    /// materialized `to_tsquery` CTE (`CROSS JOIN q` -> GIN `Bitmap Index Scan`),
    /// `ts_rank_cd(m.tsv, q.tsq, 33)`, `ctid -> LIMIT -> Tid Scan` late
    /// materialization, sargable dynamic `WHERE` predicates over stored generated
    /// index columns, and progressive `AND -> 2-of-K -> OR` fallback.
    pub(super) async fn search_with_source_uri_perf(
        &self,
        ctx: &CallerContext,
        query: &str,
        filter: &Filter,
        source_uri: Option<&str>,
    ) -> StoreResult<Vec<Memory>> {
        let limit_usize = filter
            .limit
            .clamp(1, ai_memory_core::models::vocab::LIST_MAX_LIMIT);
        let limit: i64 = i64::try_from(limit_usize).unwrap_or(50);
        let caller = ctx.effective_principal();
        let caller_opt: Option<&str> = if ctx.bypass_visibility {
            None
        } else {
            Some(caller)
        };
        let tags_first: Option<&str> = filter.tags_any.first().map(String::as_str);
        let uri = source_uri.or(filter.source_uri.as_deref());
        let cols = prefixed_memory_read_columns();
        let lifecycle_vis = ai_memory_core::models::lifecycle_visible_clause("m");

        // Empty query + source_uri: skip FTS entirely (list_by_source_uri twin).
        if query.trim().is_empty() && uri.is_some() {
            let rows = self
                .run_search_stage(
                    None,
                    filter,
                    uri,
                    caller_opt,
                    tags_first,
                    limit,
                    &cols,
                    &lifecycle_vis,
                )
                .await?;
            return self.decode_and_filter_search_rows(ctx, caller, rows, limit_usize);
        }

        let stages = build_tsquery_stages(query);
        let mut collected: Vec<Memory> = Vec::with_capacity(limit_usize);
        let mut seen_ids: HashSet<String> = HashSet::with_capacity(limit_usize);

        for tsq in &stages {
            let rows = self
                .run_search_stage(
                    Some(tsq.as_str()),
                    filter,
                    uri,
                    caller_opt,
                    tags_first,
                    limit,
                    &cols,
                    &lifecycle_vis,
                )
                .await?;
            let decoded = self.decode_and_filter_search_rows(ctx, caller, rows, limit_usize)?;
            for mem in decoded {
                if seen_ids.insert(mem.id.clone()) {
                    collected.push(mem);
                    if collected.len() >= limit_usize {
                        return Ok(collected);
                    }
                }
            }
        }
        Ok(collected)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_search_stage(
        &self,
        tsquery: Option<&str>,
        filter: &Filter,
        uri: Option<&str>,
        caller_opt: Option<&str>,
        tags_first: Option<&str>,
        limit: i64,
        cols: &str,
        lifecycle_vis: &str,
    ) -> StoreResult<Vec<sqlx::postgres::PgRow>> {
        let mut params: Vec<DynParam<'_>> = Vec::with_capacity(10);
        let mut where_parts: Vec<String> = Vec::with_capacity(10);

        let (cte_prefix, from_clause, rank_expr) = if let Some(tsq) = tsquery {
            let p_tsq = push_param(&mut params, DynParam::Text(tsq));
            let rank_fn = pg_fts_rank_fn_for_tsquery(tsq);
            where_parts.push("m.tsv @@ q.tsq".to_string());
            (
                format!("WITH q AS MATERIALIZED (SELECT to_tsquery('english', ${p_tsq}) AS tsq), "),
                "FROM memories m CROSS JOIN q",
                format!("{rank_fn}(m.tsv, q.tsq, {PG_TS_RANK_CD_NORM_FLAG})"),
            )
        } else {
            ("WITH ".to_string(), "FROM memories m", "0.0".to_string())
        };

        if let Some(ns) = filter.namespace.as_deref() {
            let p = push_param(&mut params, DynParam::Text(ns));
            where_parts.push(format!("m.namespace = ${p}"));
        }
        if let Some(tier) = filter.tier.as_ref() {
            let p = push_param(&mut params, DynParam::Text(tier.as_str()));
            where_parts.push(format!("m.tier = ${p}"));
        }
        where_parts.push("(m.expires_at IS NULL OR m.expires_at > NOW())".to_string());
        if let Some(since) = filter.since {
            let p = push_param(&mut params, DynParam::Timestamp(since));
            where_parts.push(format!("m.created_at >= ${p}"));
        }
        if let Some(until) = filter.until {
            let p = push_param(&mut params, DynParam::Timestamp(until));
            where_parts.push(format!("m.created_at <= ${p}"));
        }
        if let Some(u) = uri {
            let p = push_param(&mut params, DynParam::Text(u));
            where_parts.push(format!("m.source_uri = ${p}"));
        }
        if let Some(c) = caller_opt {
            let p = push_param(&mut params, DynParam::Text(c));
            where_parts.push(format!(
                "(m.scope_idx <> 'private' OR m.agent_id_idx = ${p} OR m.target_agent_id_idx = ${p})"
            ));
        }
        if let Some(tag) = tags_first {
            let p = push_param(&mut params, DynParam::Text(tag));
            where_parts.push(format!("m.tags @> to_jsonb(ARRAY[${p}::text])"));
        }
        if let Some(aid) = filter.agent_id.as_deref() {
            let p = push_param(&mut params, DynParam::Text(aid));
            where_parts.push(format!("m.agent_id_idx = ${p}"));
        }
        let p_limit = push_param(&mut params, DynParam::Int64(limit));

        let sql = format!(
            "{cte_prefix}top AS (
                SELECT m.ctid AS row_ctid,
                       (({rank_expr}
                         + (m.priority * 0.5)
                         + (LEAST(m.access_count, {cap}) * 0.1)
                         + ({EFFECTIVE_CONFIDENCE_PG_SQL} * 2.0)
                         + CASE m.tier
                               WHEN 'long' THEN 3.0
                               WHEN 'mid'  THEN 1.0
                               ELSE 0.0
                           END
                         + (1.0 / (1.0 +
                             EXTRACT(EPOCH FROM (NOW() - m.updated_at)) / 86400.0 * 0.1))
                        )
                        * (CASE WHEN (m.metadata->>'contradiction_soft_loser') = 'true'
                                THEN {soft_loser_factor} ELSE 1.0 END)
                       )::double precision AS top_rank,
                       m.priority AS top_priority,
                       m.updated_at AS top_updated_at
                {from_clause}
                WHERE {where_sql}
                  {lifecycle_vis}
                ORDER BY top_rank DESC, top_priority DESC, top_updated_at DESC
                LIMIT ${p_limit}
            )
            SELECT {cols}, top.top_rank AS rank
            FROM top
            JOIN memories m ON m.ctid = top.row_ctid
            ORDER BY top.top_rank DESC, top.top_priority DESC, top.top_updated_at DESC",
            where_sql = where_parts.join(" AND "),
            soft_loser_factor = ai_memory_core::models::vocab::SOFT_LOSER_SCORE_FACTOR,
            cap = ai_memory_core::models::ACCESS_SCORE_CAP,
            cte_prefix = cte_prefix,
            rank_expr = rank_expr,
            from_clause = from_clause,
            lifecycle_vis = lifecycle_vis,
            cols = cols,
        );
        bind_dyn_params(sqlx::query(&sql), params)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("search_with_source_uri", e))
    }

    fn decode_and_filter_search_rows(
        &self,
        ctx: &CallerContext,
        caller: &str,
        rows: Vec<sqlx::postgres::PgRow>,
        cap: usize,
    ) -> StoreResult<Vec<Memory>> {
        let mut out = Vec::with_capacity(rows.len().min(cap));
        for r in &rows {
            let Some(mem) = Self::row_to_memory_scan(r)? else {
                continue;
            };
            if ctx.bypass_visibility
                || ai_memory_core::visibility::is_readable_on_query(
                    &mem,
                    Some(caller),
                    Some(mem.namespace.as_str()),
                )
            {
                out.push(mem);
            }
        }
        Ok(out)
    }

    /// `#10730` (`PERF-1` + `PERF-2`) — optimized FTS candidate pool for
    /// `recall_hybrid`: materialized `to_tsquery` CTE (`CROSS JOIN q` -> GIN),
    /// `ts_rank_cd(m.tsv, q.tsq, 33)`, `ctid -> LIMIT -> Tid Scan` late
    /// materialization, sargable dynamic `WHERE` predicates over generated
    /// index columns, and progressive `AND -> 2-of-K -> OR` fallback.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn recall_hybrid_fts_perf(
        &self,
        ctx: &CallerContext,
        query: &str,
        has_embedding: bool,
        filter: &Filter,
        limit_eff: i64,
        fts_pool: i64,
        caller: &str,
        caller_opt: Option<&str>,
        now_sql: &str,
    ) -> StoreResult<(f64, HashMap<String, (Memory, f64, f64, i64)>)> {
        let stages = build_tsquery_stages(query);
        let cols = prefixed_memory_read_columns();
        let lifecycle_vis = ai_memory_core::models::lifecycle_visible_clause("m");
        let tags_first: Option<&str> = filter.tags_any.first().map(String::as_str);
        let valid_at_canon =
            ai_memory_core::validate::canonical_valid_time_opt(filter.valid_at.as_deref());

        let limit_eff_usize = usize::try_from(limit_eff).unwrap_or(10).max(1);
        let fts_pool_usize = usize::try_from(fts_pool).unwrap_or(30).max(1);

        let mut max_fts: f64 = 1.0;
        let mut scored: HashMap<String, (Memory, f64, f64, i64)> = HashMap::new();
        let mut visible_non_loser_count: usize = 0;

        for tsq in &stages {
            let fts_rows = self
                .run_recall_fts_stage(
                    tsq,
                    filter,
                    tags_first,
                    caller_opt,
                    valid_at_canon.as_deref(),
                    fts_pool,
                    now_sql,
                    &cols,
                    &lifecycle_vis,
                )
                .await?;

            for r in &fts_rows {
                let Some(mem) = Self::row_to_memory_scan(r)? else {
                    continue;
                };
                let fts_score: f64 = r.try_get("fts_score").unwrap_or(0.0);
                let content_len: i64 = r.try_get::<i32, _>(COL_CONTENT_LEN_PERF).map_or_else(
                    |_| {
                        r.try_get::<i64, _>(COL_CONTENT_LEN_PERF)
                            .unwrap_or_else(|_| i64::try_from(mem.content.len()).unwrap_or(0))
                    },
                    i64::from,
                );
                if fts_score > max_fts {
                    max_fts = fts_score;
                }
                let is_visible = ctx.bypass_visibility
                    || ai_memory_core::visibility::is_readable_on_query(
                        &mem,
                        Some(caller),
                        Some(mem.namespace.as_str()),
                    );
                let is_soft_loser =
                    (ai_memory_core::models::sal_pure::soft_loser_penalty(&mem.metadata) - 1.0)
                        .abs()
                        > f64::EPSILON;
                let id = mem.id.clone();
                if let Some(existing) = scored.get_mut(&id) {
                    if fts_score > existing.1 {
                        existing.1 = fts_score;
                    }
                } else {
                    if is_visible && !is_soft_loser {
                        visible_non_loser_count += 1;
                    }
                    scored.insert(id, (mem, fts_score, 0.0, content_len));
                }
            }

            // Early-exit when strict stage already satisfied the requested pool:
            // keyword-only recall stops once `limit_eff` visible non-loser rows
            // match all terms; hybrid recall stops once `fts_pool` candidates exist.
            if (!has_embedding && visible_non_loser_count >= limit_eff_usize)
                || scored.len() >= fts_pool_usize
            {
                break;
            }
        }

        Ok((max_fts, scored))
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_recall_fts_stage(
        &self,
        tsq: &str,
        filter: &Filter,
        tags_first: Option<&str>,
        caller_opt: Option<&str>,
        valid_at: Option<&str>,
        fts_pool: i64,
        now_sql: &str,
        cols: &str,
        lifecycle_vis: &str,
    ) -> StoreResult<Vec<sqlx::postgres::PgRow>> {
        let mut params: Vec<DynParam<'_>> = Vec::with_capacity(10);
        let p_tsq = push_param(&mut params, DynParam::Text(tsq));
        let mut where_parts: Vec<String> = Vec::with_capacity(10);
        where_parts.push("m.tsv @@ q.tsq".to_string());

        if let Some(ns) = filter.namespace.as_deref() {
            let p = push_param(&mut params, DynParam::Text(ns));
            where_parts.push(format!("m.namespace = ${p}"));
        }
        if let Some(tier) = filter.tier.as_ref() {
            let p = push_param(&mut params, DynParam::Text(tier.as_str()));
            where_parts.push(format!("m.tier = ${p}"));
        }
        if let Some(tag) = tags_first {
            let p = push_param(&mut params, DynParam::Text(tag));
            where_parts.push(format!("m.tags @> to_jsonb(ARRAY[${p}::text])"));
        }
        if let Some(aid) = filter.agent_id.as_deref() {
            let p = push_param(&mut params, DynParam::Text(aid));
            where_parts.push(format!("m.agent_id_idx = ${p}"));
        }
        if let Some(since) = filter.since {
            let p = push_param(&mut params, DynParam::Timestamp(since));
            where_parts.push(format!("m.created_at >= ${p}"));
        }
        if let Some(until) = filter.until {
            let p = push_param(&mut params, DynParam::Timestamp(until));
            where_parts.push(format!("m.created_at <= ${p}"));
        }
        where_parts.push(format!(
            "(m.expires_at IS NULL OR m.expires_at > {now_sql})"
        ));
        if let Some(c) = caller_opt {
            let p = push_param(&mut params, DynParam::Text(c));
            where_parts.push(format!(
                "(m.scope_idx <> 'private' OR m.agent_id_idx = ${p} OR m.target_agent_id_idx = ${p})"
            ));
        }
        if let Some(va) = valid_at {
            let p = push_param(&mut params, DynParam::Text(va));
            where_parts.push(format!(
                "((m.valid_from IS NULL OR m.valid_from <= ${p}) \
                  AND (m.valid_until IS NULL OR m.valid_until > ${p}))"
            ));
        }
        let p_limit = push_param(&mut params, DynParam::Int64(fts_pool));
        let rank_fn = pg_fts_rank_fn_for_tsquery(tsq);

        let sql = format!(
            "WITH q AS MATERIALIZED (SELECT to_tsquery('english', ${p_tsq}) AS tsq),
             top AS (
                 SELECT m.ctid AS row_ctid,
                        ({rank_fn}(m.tsv, q.tsq, {PG_TS_RANK_CD_NORM_FLAG})
                         + (m.priority * 0.5)
                         + (LEAST(m.access_count, {cap}) * 0.1)
                         + ({EFFECTIVE_CONFIDENCE_PG_SQL} * 2.0)
                         + CASE m.tier
                               WHEN 'long' THEN 3.0
                               WHEN 'mid'  THEN 1.0
                               ELSE 0.0
                           END
                         + (1.0 / (1.0 +
                             EXTRACT(EPOCH FROM (NOW() - m.updated_at)) / 86400.0 * 0.1))
                        )::double precision AS top_fts_score
                 FROM memories m
                 CROSS JOIN q
                 WHERE {where_sql}
                   {lifecycle_vis}
                 ORDER BY top_fts_score DESC
                 LIMIT ${p_limit}
             )
             SELECT {cols}, top.top_fts_score AS fts_score,
                    octet_length(m.content) AS {COL_CONTENT_LEN_PERF}
             FROM top
             JOIN memories m ON m.ctid = top.row_ctid
             ORDER BY top.top_fts_score DESC",
            where_sql = where_parts.join(" AND "),
            cap = ai_memory_core::models::ACCESS_SCORE_CAP,
            lifecycle_vis = lifecycle_vis,
            cols = cols,
        );
        bind_dyn_params(sqlx::query(&sql), params)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("recall_hybrid fts pool", e))
    }

    /// `#10730` — materialized `plainto_tsquery` + `ts_rank_cd(..., 33)` + `ctid`
    /// late materialization for `find_contradictions`.
    pub(super) async fn find_contradictions_perf(
        &self,
        title: &str,
        namespace: &str,
    ) -> StoreResult<Vec<Memory>> {
        let cols = prefixed_memory_read_columns();
        let rows = sqlx::query(&format!(
            "WITH q AS MATERIALIZED (SELECT plainto_tsquery('english', $1) AS tsq),
             top AS (
                 SELECT m.ctid AS row_ctid,
                        ts_rank_cd(m.tsv, q.tsq, {PG_TS_RANK_CD_NORM_FLAG}) AS top_rank
                 FROM memories m
                 CROSS JOIN q
                 WHERE m.namespace = $2
                   AND m.tsv @@ q.tsq
                   {lifecycle_vis}
                 ORDER BY top_rank DESC
                 LIMIT 5
             )
             SELECT {cols}
             FROM top
             JOIN memories m ON m.ctid = top.row_ctid
             ORDER BY top.top_rank DESC",
            lifecycle_vis = ai_memory_core::models::lifecycle_visible_clause("m"),
        ))
        .bind(title)
        .bind(namespace)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("find_contradictions", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            if let Some(mem) = Self::row_to_memory_scan(r)? {
                out.push(mem);
            }
        }
        Ok(out)
    }

    /// `#10732` — fuse source row locking (`ORDER BY id COLLATE "C" FOR UPDATE`,
    /// preserving `#4209` CONCURRENCY-04 deadlock-free ascending bytewise lock
    /// order) and column fetch into ONE statement for `consolidate`.
    pub(super) async fn consolidate_lock_and_fetch_sources(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        ids: &[String],
    ) -> StoreResult<HashMap<String, ConsolidateSourceRow>> {
        let rows = sqlx::query(
            "SELECT id, namespace, tags, priority, confidence, access_count, \
                    metadata, cid, version, lifecycle_state, citations, authority_origin \
             FROM memories \
             WHERE id = ANY($1) \
             ORDER BY id COLLATE \"C\" \
             FOR UPDATE",
        )
        .bind(ids)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| to_store_err("consolidate lock and fetch sources", e))?;

        let mut map = HashMap::with_capacity(rows.len());
        for row in rows {
            let id: String = row
                .try_get("id")
                .map_err(|e| to_store_err("read source id", e))?;
            let namespace: String = row
                .try_get("namespace")
                .map_err(|e| to_store_err("read source namespace", e))?;
            let version: i64 = row
                .try_get("version")
                .map_err(|e| to_store_err("read source version", e))?;
            let cid: Option<String> = row
                .try_get("cid")
                .map_err(|e| to_store_err(super::ERR_READ_SOURCE_CID, e))?;
            let priority: i32 = row
                .try_get::<Option<i32>, _>("priority")
                .map_err(|e| to_store_err("read source priority", e))?
                .unwrap_or(5);
            let confidence: f64 = row
                .try_get::<Option<f64>, _>("confidence")
                .map_err(|e| to_store_err("read source confidence", e))?
                .unwrap_or(ai_memory_core::models::DEFAULT_CONFIDENCE);
            let access_count: i64 = row
                .try_get::<Option<i64>, _>(ai_memory_core::models::field_names::ACCESS_COUNT)
                .map_err(|e| to_store_err("read source access_count", e))?
                .unwrap_or(0);
            let tags_json: serde_json::Value = row
                .try_get::<Option<serde_json::Value>, _>("tags")
                .map_err(|e| to_store_err("read source tags", e))?
                .unwrap_or_else(|| serde_json::json!([]));
            let mut tags = Vec::new();
            if let Some(tag_values) = tags_json.as_array() {
                for t in tag_values {
                    if let Some(s) = t.as_str() {
                        tags.push(s.to_string());
                    }
                }
            }
            let metadata: serde_json::Value = row
                .try_get::<Option<serde_json::Value>, _>("metadata")
                .map_err(|e| to_store_err("read source metadata", e))?
                .unwrap_or_else(|| serde_json::json!({}));
            let lifecycle_raw: Option<String> = row
                .try_get(ai_memory_core::models::field_names::LIFECYCLE_STATE)
                .map_err(|e| to_store_err("read source lifecycle_state", e))?;
            let lifecycle_state = match lifecycle_raw {
                None => ai_memory_core::models::LifecycleState::Open,
                Some(raw) => ai_memory_core::models::LifecycleState::from_str(&raw)
                    .unwrap_or(ai_memory_core::models::LifecycleState::Quarantined),
            };
            let citations_raw: Option<String> = row
                .try_get("citations")
                .map_err(|e| to_store_err("read source citations", e))?;
            let citations: Vec<ai_memory_core::models::Citation> = citations_raw
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default();
            let authority_origin = row
                .try_get::<Option<String>, _>(ai_memory_core::models::field_names::AUTHORITY_ORIGIN)
                .map_err(|e| to_store_err("read source authority_origin", e))?
                .as_deref()
                .and_then(ai_memory_core::models::AuthorityOrigin::parse_str)
                .unwrap_or_default();
            map.insert(
                id.clone(),
                ConsolidateSourceRow {
                    id,
                    namespace,
                    version,
                    cid,
                    priority,
                    confidence,
                    access_count,
                    tags,
                    citations,
                    metadata,
                    lifecycle_state,
                    authority_origin,
                },
            );
        }
        Ok(map)
    }

    /// `#10732` — batched tombstone disposition for `consolidate`:
    /// emits consolidate leaves using pre-fetched `(namespace, version)`, batch-
    /// inserts `derived_from` links via `UNNEST ... RETURNING target_id`, appends
    /// `#7092` `memory_link.created` signed events for newly inserted edges,
    /// batch-tombstones sources with the `#3691` guarded lifecycle check, and
    /// projects into AGE via a single batch savepoint + cached `age_graph_ensured`.
    pub(super) async fn consolidate_tombstone_sources_batch_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        batch: &ConsolidateTombstoneBatch<'_>,
    ) -> StoreResult<ai_memory_security::governance::audit::PendingAuditAnchor> {
        // B7/B9 record-stop recheck inside tx (rides the #3276 1 s TTL cache
        // already refreshed by `consolidate_with_expected_versions` -> 0 DB RTs).
        self.gate_record_stop().await?;
        if batch.sources.is_empty() {
            return Ok(ai_memory_security::governance::audit::PendingAuditAnchor::none());
        }

        // #3691 parity — fail closed on duplicate source IDs (pre-patch PG and
        // SQLite tombstoned sequentially, so a second occurrence of the same ID
        // hit 0 recall-visible rows and aborted the entire transaction).
        let mut seen_sources: HashSet<&str> = HashSet::with_capacity(batch.sources.len());
        for src in batch.sources {
            if !seen_sources.insert(src.id.as_str()) {
                return Err(StoreError::InvalidTransition {
                    detail: ai_memory_sal::sal_types::consolidate_source_hidden(&src.id)
                        .to_string(),
                });
            }
        }

        // 1. Emit per-source CONSOLIDATE revision leaves if enabled (using
        //    already-locked `(namespace, version)` — zero extra SELECTs).
        if ai_memory_security::revisions::consolidate_leaf_enabled() {
            for src in batch.sources {
                pg_emit_consolidate_leaf_if_enabled(
                    tx,
                    &src.id,
                    Some(src.version),
                    &src.namespace,
                    Some(batch.consolidator_agent_id),
                    &chrono::Utc::now().to_rfc3339(),
                )
                .await
                .map_err(|e| to_store_err("append consolidate revision leaf", e))?;
            }
        }

        // 2. Batch INSERT `derived_from` edges preserving caller order via
        //    `WITH ORDINALITY`.
        let edge_now = truncate_to_microseconds(batch.now);
        let target_ids: Vec<&str> = batch.sources.iter().map(|s| s.id.as_str()).collect();
        let target_id_strings: Vec<String> = batch.sources.iter().map(|s| s.id.clone()).collect();
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_sources = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(tx).await?;
            super::row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                "id",
                &target_id_strings,
            )
            .await?
        } else {
            Vec::new()
        };
        let target_cids: Vec<Option<&str>> =
            batch.sources.iter().map(|s| s.cid.as_deref()).collect();
        let rel = ai_memory_core::models::MemoryLinkRelation::DerivedFrom.as_str();
        let mut inserted_targets: HashSet<String> = sqlx::query_scalar(
            "INSERT INTO memory_links
                 (source_id, target_id, relation, created_at, valid_from,
                  attest_level, source_cid, target_cid)
             SELECT $1, u.target_id, $2, $3, $3, $4, $5, u.target_cid
             FROM UNNEST($6::text[], $7::text[]) WITH ORDINALITY AS u(target_id, target_cid, ord)
             ORDER BY u.ord
             ON CONFLICT (source_id, target_id, relation) DO NOTHING
             RETURNING target_id",
        )
        .bind(batch.new_id)
        .bind(rel)
        .bind(edge_now)
        .bind(ai_memory_core::models::AttestLevel::Unsigned.as_str())
        .bind(batch.new_row_cid)
        .bind(&target_ids)
        .bind(&target_cids)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| to_store_err("consolidate insert derived_from edges", e))?
        .into_iter()
        .collect();
        if let Some(ref rt) = pg_ra_rt {
            for src in batch.sources {
                if inserted_targets.contains(src.id.as_str()) {
                    super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                        rt,
                        tx,
                        ai_memory_sal::row_attest::TABLE_MEMORY_LINKS,
                        None,
                        &[batch.new_id, src.id.as_str(), rel],
                    )
                    .await?;
                }
            }
        }

        // 3. `#7092` — append one `memory_link.created` signed event per NEW edge
        //    in caller order, inside the same tx (`.remove` guarantees at-most-once
        //    emission per edge as defense-in-depth).
        let mut link_audit_anchor =
            ai_memory_security::governance::audit::PendingAuditAnchor::none();
        for src in batch.sources {
            if inserted_targets.remove(src.id.as_str()) {
                let payload_hash =
                    ai_memory_security::identity::attest::consolidate_edge_audit_payload_hash(
                        batch.new_id,
                        &src.id,
                        edge_now,
                    )
                    .map_err(|e| StoreError::IntegrityFailed {
                        detail: format!("consolidate link audit canonical_cbor: {e}"),
                    })?;
                let event_id = uuid::Uuid::new_v4().to_string();
                let appended = pg_append_signed_event_with_chain_in_tx(
                    tx,
                    PgSignedEventInsert {
                        id: &event_id,
                        agent_id: "unknown",
                        event_type:
                            ai_memory_security::signed_events::event_types::MEMORY_LINK_CREATED,
                        payload_hash: &payload_hash,
                        signature: None,
                        attest_level: ai_memory_core::models::AttestLevel::Unsigned.as_str(),
                        timestamp: chrono::Utc::now(),
                        cause_hash: None,
                    },
                )
                .await
                .map_err(|e| to_store_err("consolidate append memory_link.created", e))?;
                link_audit_anchor = std::mem::take(&mut link_audit_anchor).merge(appended);
            }
        }

        // 4. `#3691` — guarded batch tombstone UPDATE: every non-self source must
        //    be recall-visible; any hidden source aborts the entire cluster.
        let mut updated_ids: HashSet<String> = sqlx::query_scalar(&format!(
            "UPDATE memories SET lifecycle_state = $1, updated_at = $2 \
             WHERE id = ANY($3) {} RETURNING id",
            ai_memory_core::models::lifecycle_visible_clause("")
        ))
        .bind(ai_memory_core::models::LifecycleState::Tombstoned.as_str())
        .bind(batch.now)
        .bind(&target_ids)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| to_store_err("consolidate tombstone sources", e))?
        .into_iter()
        .collect();
        for src in batch.sources {
            if !updated_ids.remove(src.id.as_str()) {
                return Err(StoreError::InvalidTransition {
                    detail: ai_memory_sal::sal_types::consolidate_source_hidden(&src.id)
                        .to_string(),
                });
            }
        }
        if let Some(ref rt) = pg_ra_rt {
            let after_sources = super::row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                "id",
                &target_id_strings,
            )
            .await?;
            super::row_attest_pg_helpers::attest_pg_diff_in_tx(
                rt,
                tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_old_sources,
                after_sources,
            )
            .await?;
        }

        // 5. Project lineage edges into AGE (deferred batch outbox or sync batch).
        if matches!(self.kg_backend, KgBackend::Age) {
            if matches!(
                ai_memory_security::config::age_projection_mode(),
                ai_memory_security::config::AgeProjectionMode::Deferred
            ) {
                sqlx::query(
                    "INSERT INTO kg_projection_outbox (source_id, target_id, relation) \
                     SELECT $1, u.target_id, $2 FROM UNNEST($3::text[]) AS u(target_id)",
                )
                .bind(batch.new_id)
                .bind(rel)
                .bind(&target_ids)
                .execute(&mut **tx)
                .await
                .map_err(|e| to_store_err("enqueue kg_projection_outbox", e))?;
            } else {
                sqlx::query("SAVEPOINT age_consolidate_projection")
                    .execute(&mut **tx)
                    .await
                    .map_err(|e| to_store_err("savepoint age_consolidate_projection", e))?;
                match project_consolidate_edges_into_age_inner(
                    tx,
                    &self.age_graph_name,
                    batch.new_id,
                    &target_ids,
                    batch.now,
                    self.age_session_ready,
                    &self.age_graph_ensured,
                )
                .await
                {
                    Ok(()) => {
                        sqlx::query("RELEASE SAVEPOINT age_consolidate_projection")
                            .execute(&mut **tx)
                            .await
                            .map_err(|e| {
                                to_store_err("release savepoint age_consolidate_projection", e)
                            })?;
                    }
                    Err(e) if is_age_runtime_failure(&e) => {
                        sqlx::query("ROLLBACK TO SAVEPOINT age_consolidate_projection")
                            .execute(&mut **tx)
                            .await
                            .map_err(|e2| {
                                to_store_err("rollback savepoint age_consolidate_projection", e2)
                            })?;
                        for tid in &target_ids {
                            record_failed_age_projection(
                                tx,
                                "consolidate_lineage_edge",
                                batch.new_id,
                                tid,
                                rel,
                                &e,
                            )
                            .await?;
                        }
                    }
                    Err(e) => {
                        sqlx::query("ROLLBACK TO SAVEPOINT age_consolidate_projection")
                            .execute(&mut **tx)
                            .await
                            .map_err(|e2| {
                                to_store_err("rollback savepoint age_consolidate_projection", e2)
                            })?;
                        return Err(e);
                    }
                }
            }
        }

        Ok(link_audit_anchor)
    }

    /// `#10733` (`PERF-4B`) — read-only single-query fast path for
    /// `enforce_governance_action`.
    ///
    /// Returns `Ok(Some(decision))` when the decision is fully resolved without
    /// writing `pending_actions` (Allow / Deny / Advisory), eliminating the
    /// 5-round-trip `BEGIN` / chain-walk / `ROLLBACK` sequence on every write to
    /// an ungoverned or Allow/Deny-governed namespace.
    ///
    /// Returns `Ok(None)` when the namespace has an explicit `parent_namespace`
    /// graft OR when `Enforce` mode resolves to `Pending` (so the caller
    /// escalates to the atomic H10 read-write transaction).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn enforce_governance_action_fast_pg(
        &self,
        mode: ai_memory_security::config::PermissionsMode,
        action: ai_memory_sal::GovernedAction,
        namespace: &str,
        agent_id: &str,
        memory_owner: Option<&str>,
        payload: &serde_json::Value,
        capability: Option<&ai_memory_security::governance::capability::CapabilityToken>,
    ) -> StoreResult<Option<ai_memory_core::models::GovernanceDecision>> {
        use ai_memory_core::models::{GovernanceDecision, GovernanceLevel};
        use ai_memory_security::config::PermissionsMode;

        // Compute the static `/` hierarchy in Rust first (`#4477` over-depth
        // check matches `governance_chain_4477::build_chain_on` verbatim).
        let mut chain = vec!["*".to_string()];
        let root_ns: Option<String> = if namespace == "*" {
            None
        } else {
            let hierarchy = ai_memory_security::governance::chain_depth::slash_chain(namespace)
                .map_err(|e| {
                    StoreError::Backend(ai_memory_sal::BoxBackendError::new(e.reason()))
                })?;
            let root = hierarchy.first().cloned();
            for entry in hierarchy {
                if !chain.contains(&entry) {
                    chain.push(entry);
                }
            }
            root
        };

        // ONE read-only pooled query fetches namespace_meta + standard memory
        // metadata + standard owner for the entire static `/` chain.
        let rows: Vec<(
            String,
            Option<String>,
            Option<String>,
            Option<serde_json::Value>,
            Option<String>,
        )> = sqlx::query_as(
            "SELECT nm.namespace, nm.parent_namespace, nm.standard_id, \
                    m.metadata, m.metadata->>'agent_id' \
             FROM namespace_meta nm \
             LEFT JOIN memories m ON m.id = nm.standard_id \
             WHERE nm.namespace = ANY($1)",
        )
        .bind(&chain)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("enforce_governance_action fast lookup", e))?;

        let model_action = match action {
            ai_memory_sal::GovernedAction::Store => ai_memory_core::models::GovernedAction::Store,
            ai_memory_sal::GovernedAction::Delete => ai_memory_core::models::GovernedAction::Delete,
            ai_memory_sal::GovernedAction::Promote => {
                ai_memory_core::models::GovernedAction::Promote
            }
            ai_memory_sal::GovernedAction::Reflect => {
                ai_memory_core::models::GovernedAction::Reflect
            }
        };

        // Fast path for the 99% ungoverned case: zero rows in `namespace_meta`
        // across `*` and the entire `/` hierarchy => no parent graft, no policy,
        // not severed.
        if rows.is_empty() {
            return Ok(Some(ungoverned_fast_decision(
                mode,
                model_action,
                agent_id,
                namespace,
            )));
        }

        // Index fetched rows by namespace.
        let mut by_ns: HashMap<
            String,
            (
                Option<String>,
                Option<String>,
                Option<serde_json::Value>,
                Option<String>,
            ),
        > = HashMap::with_capacity(rows.len());
        for (ns, parent_ns, std_id, meta, owner) in rows {
            by_ns.insert(ns, (parent_ns, std_id, meta, owner));
        }

        // If `root_ns` declares an explicit `parent_namespace`, defer to the
        // full H10 chain walker (preserves `#2542` graft entitlement + `#4477`
        // explicit-parent depth checks verbatim).
        if let Some(root) = root_ns.as_deref()
            && by_ns
                .get(root)
                .and_then(|(parent_ns, _, _, _)| parent_ns.as_deref())
                .is_some()
        {
            return Ok(None);
        }

        // Walk leaf -> root to resolve policy and severed state identically to
        // the transactional path.
        let mut resolved_policy: Option<ai_memory_core::models::GovernancePolicy> = None;
        let mut severed = false;
        for ns in chain.iter().rev() {
            let Some((_, std_id_opt, meta_opt, _)) = by_ns.get(ns) else {
                continue;
            };
            let Some(standard_id) = std_id_opt.as_deref() else {
                severed = true;
                continue;
            };
            let Some(meta) = meta_opt.as_ref() else {
                severed = true;
                continue;
            };
            let (policy, corrupt) = governance_corrupt_4285::parse_level(ns, standard_id, meta);
            severed |= corrupt;
            if let Some(p) = policy {
                resolved_policy = Some(p);
                break;
            }
        }
        let resolved_policy = match (resolved_policy, severed) {
            (Some(p), true) => Some(p.with_severed_standard_floor()),
            (Some(p), false) => Some(p),
            (None, true) => Some(
                ai_memory_core::models::GovernancePolicy::default().with_severed_standard_floor(),
            ),
            (None, false) => None,
        };

        let Some(policy) = resolved_policy else {
            return Ok(Some(ungoverned_fast_decision(
                mode,
                model_action,
                agent_id,
                namespace,
            )));
        };

        let level = match action {
            ai_memory_sal::GovernedAction::Store | ai_memory_sal::GovernedAction::Reflect => {
                &policy.core.write
            }
            ai_memory_sal::GovernedAction::Delete => &policy.core.delete,
            ai_memory_sal::GovernedAction::Promote => &policy.core.promote,
        };

        // Resolve `ns_owner` leaf -> root from the same already-fetched rows.
        let mut ns_owner: Option<&str> = None;
        for ns in chain.iter().rev() {
            if let Some((_, Some(_), Some(_), Some(owner))) = by_ns.get(ns) {
                ns_owner = Some(owner.as_str());
                break;
            }
        }

        let registered_agent_check = if matches!(level, GovernanceLevel::Registered) {
            let title = ai_memory_core::models::agent_registration_title(agent_id);
            let row: Option<(String,)> = sqlx::query_as(SQL_SELECT_ID_BY_NS_TITLE)
                .bind(ai_memory_core::models::AGENTS_NAMESPACE)
                .bind(&title)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| to_store_err("is_registered_agent (fast)", e))?;
            row.is_some()
        } else {
            false
        };

        let mut decision = match level {
            GovernanceLevel::Any => GovernanceDecision::Allow,
            GovernanceLevel::Registered => {
                if registered_agent_check {
                    GovernanceDecision::Allow
                } else {
                    GovernanceDecision::Deny(
                        ai_memory_security::governance::GovernanceRefusal::new(
                            model_action,
                            GovernanceLevel::Registered,
                            agent_id,
                            format!(
                                "agent '{agent_id}' is not registered for namespace '{namespace}'"
                            ),
                        )
                        .with_namespace(namespace),
                    )
                }
            }
            GovernanceLevel::Owner => {
                let owner_to_compare = match action {
                    ai_memory_sal::GovernedAction::Store
                    | ai_memory_sal::GovernedAction::Reflect => ns_owner,
                    ai_memory_sal::GovernedAction::Delete
                    | ai_memory_sal::GovernedAction::Promote => memory_owner,
                };
                match owner_to_compare {
                    Some(o) if o == agent_id => GovernanceDecision::Allow,
                    Some(o) => GovernanceDecision::Deny(
                        ai_memory_security::governance::GovernanceRefusal::new(
                            model_action,
                            GovernanceLevel::Owner,
                            agent_id,
                            format!(
                                "owner-only namespace '{namespace}': caller '{agent_id}' is not '{o}'"
                            ),
                        )
                        .with_namespace(namespace)
                        .with_owner(o),
                    ),
                    None => GovernanceDecision::Deny(
                        ai_memory_security::governance::GovernanceRefusal::new(
                            model_action,
                            GovernanceLevel::Owner,
                            agent_id,
                            super::MSG_OWNER_ACTION_NO_RESOLVABLE_OWNER,
                        )
                        .with_namespace(namespace),
                    ),
                }
            }
            GovernanceLevel::Approve => {
                if matches!(ns_owner, Some(o) if o == agent_id) {
                    GovernanceDecision::Allow
                } else {
                    GovernanceDecision::Pending(String::new())
                }
            }
        };

        if matches!(action, ai_memory_sal::GovernedAction::Store)
            && matches!(decision, GovernanceDecision::Allow)
            && let Some(required) = policy.core.required_scope
            && let Some(refusal) = ai_memory_security::governance::required_scope_refusal(
                required,
                payload,
                model_action,
                policy.core.write.clone(),
                agent_id,
                namespace,
            )
        {
            decision = GovernanceDecision::Deny(refusal);
        }

        if mode == PermissionsMode::Advisory {
            return Ok(Some(GovernanceDecision::Allow));
        }

        let decision = ai_memory_security::governance::capability::apply_at_gate(
            decision,
            model_action,
            namespace,
            agent_id,
            capability,
        );

        // Escalate to the atomic H10 transaction ONLY when a `pending_actions`
        // row must be inserted.
        if matches!(decision, GovernanceDecision::Pending(_)) {
            return Ok(None);
        }

        Ok(Some(decision))
    }
}

fn ungoverned_fast_decision(
    mode: ai_memory_security::config::PermissionsMode,
    model_action: ai_memory_core::models::GovernedAction,
    agent_id: &str,
    namespace: &str,
) -> ai_memory_core::models::GovernanceDecision {
    if mode == ai_memory_security::config::PermissionsMode::Advisory
        || !ai_memory_security::governance::require_governed_namespace()
    {
        return ai_memory_core::models::GovernanceDecision::Allow;
    }
    tracing::warn!(
        target: ai_memory_security::governance::GOVERNANCE_GATE_TRACE_TARGET,
        namespace = %namespace,
        agent_id = %agent_id,
        env = ai_memory_security::governance::ENV_REQUIRE_GOVERNED_NAMESPACE,
        "permissions.mode=enforce + strict admission posture: REFUSING a write into \
         a namespace whose chain resolves no governance policy"
    );
    ai_memory_core::models::GovernanceDecision::Deny(
        ai_memory_security::governance::ungoverned_namespace_refusal(
            model_action,
            agent_id,
            namespace,
        ),
    )
}

#[cfg(test)]
mod pg_fts_rank_selector_tests {
    use super::{build_tsquery_stages, pg_fts_rank_fn_for_tsquery};

    #[test]
    fn conjunctive_and_single_term_keep_ts_rank_cd_while_disjunctive_uses_ts_rank() {
        assert_eq!(pg_fts_rank_fn_for_tsquery("alpha"), "ts_rank_cd");
        assert_eq!(
            pg_fts_rank_fn_for_tsquery("alpha & beta & gamma"),
            "ts_rank_cd"
        );
        assert_eq!(
            pg_fts_rank_fn_for_tsquery("(alpha & beta) | (alpha & gamma)"),
            "ts_rank"
        );
        assert_eq!(
            pg_fts_rank_fn_for_tsquery("alpha | beta | gamma"),
            "ts_rank"
        );

        let stages = build_tsquery_stages("codename_001 schema_migration latency target");
        assert_eq!(stages.len(), 3);
        assert_eq!(pg_fts_rank_fn_for_tsquery(&stages[0]), "ts_rank_cd");
        assert_eq!(pg_fts_rank_fn_for_tsquery(&stages[1]), "ts_rank");
        assert_eq!(pg_fts_rank_fn_for_tsquery(&stages[2]), "ts_rank");
    }
}
