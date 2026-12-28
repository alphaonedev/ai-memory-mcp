// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10830 (`S3-P0-4`): reusable PostgreSQL row-attestation snapshot & diff
//! helpers shared across all 23 attested PostgreSQL tables.
//!
//! Extracted into a sibling submodule of [`super::row_attest_pg`] so
//! `row_attest_pg.rs` stays focused on the trigger DDL, arming funnel, and
//! verifier while staying clear of source-ratchet / `QUAL-10` size ceilings.

use std::collections::BTreeMap;

use ai_memory_sal::StoreResult;
use ai_memory_sal::row_attest::{
    CanonicalRow, Cell, TABLE_ARCHIVED_MEMORIES, TABLE_FORGET_TOMBSTONES, TABLE_MEMORIES,
    TABLE_MEMORY_LINKS, TABLE_MEMORY_TRANSCRIPT_LINKS, TABLE_NAMESPACE_META,
    TABLE_RECALL_OBSERVATIONS, encode_key, row_digest, spec_for,
};
use sqlx::{Postgres, Transaction};

use super::row_attest_pg::{
    ERR_UNKNOWN_ATTESTED_TABLE, PgRowAttestRuntime, decode_pg_spec_row, pg_cols_sql, quote_ident,
    read_pg_row_by_text_pk_in_tx, read_pg_table_cells, refusal, table_pk_cols,
};
use super::{PostgresStore, to_store_err};

pub(super) const TABLE_ACTIONS: &str = "actions";
pub(super) const TABLE_ACTION_EDGES: &str = "action_edges";
pub(super) const TABLE_AGENT_API_KEYS: &str = "agent_api_keys";
pub(super) const TABLE_AGENT_PUBKEY_HISTORY: &str = "agent_pubkey_history";
pub(super) const TABLE_ARCHIVED_MEMORY_LINKS: &str = "archived_memory_links";
pub(super) const TABLE_ENTITY_ALIASES: &str = "entity_aliases";
pub(super) const TABLE_LEASES: &str = "leases";
pub(crate) const TABLE_MEMORY_TRANSCRIPTS: &str = "memory_transcripts";
pub(super) const TABLE_OFFLOADED_BLOBS: &str = "offloaded_blobs";
pub(super) const TABLE_PENDING_ACTIONS: &str = "pending_actions";
pub(super) const TABLE_ROUTINE_RUNS: &str = "routine_runs";
pub(super) const TABLE_SUBSCRIPTION_DLQ: &str = "subscription_dlq";

const COL_CONSUMED_BY_MEMORY_ID: &str = "consumed_by_memory_id";
const COL_STANDARD_ID: &str = "standard_id";

/// Read one row of `table` by a single integer (`BIGINT`) primary key on `tx`.
pub(super) async fn read_pg_row_by_int_pk_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    table: &str,
    pk: i64,
) -> StoreResult<Option<Vec<Cell>>> {
    let spec = spec_for(table).ok_or_else(|| refusal(ERR_UNKNOWN_ATTESTED_TABLE))?;
    let pk_cols = table_pk_cols(spec);
    if pk_cols.len() != 1 {
        return Err(refusal("int primary key arity mismatch"));
    }
    let sql = format!(
        "SELECT {} FROM {} WHERE {} = $1",
        pg_cols_sql(spec),
        quote_ident(spec.table),
        quote_ident(pk_cols[0]),
    );
    let row = sqlx::query(&sql)
        .bind(pk)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| to_store_err(&format!("row_attest pg read int pk {}", spec.table), e))?;
    row.as_ref()
        .map(|r| decode_pg_spec_row(r, spec))
        .transpose()
}

/// Read one row of `table` by a composite `(TEXT, BIGINT)` primary key on `tx`
/// (e.g. `agent_pubkey_history(agent_id, version)`).
pub(super) async fn read_pg_row_by_text_int_pk_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    table: &str,
    k1: &str,
    k2: i64,
) -> StoreResult<Option<Vec<Cell>>> {
    let spec = spec_for(table).ok_or_else(|| refusal(ERR_UNKNOWN_ATTESTED_TABLE))?;
    let pk_cols = table_pk_cols(spec);
    if pk_cols.len() != 2 {
        return Err(refusal("text+int primary key arity mismatch"));
    }
    let sql = format!(
        "SELECT {} FROM {} WHERE {} = $1 AND {} = $2",
        pg_cols_sql(spec),
        quote_ident(spec.table),
        quote_ident(pk_cols[0]),
        quote_ident(pk_cols[1]),
    );
    let row = sqlx::query(&sql)
        .bind(k1)
        .bind(k2)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| to_store_err(&format!("row_attest pg read text+int pk {}", spec.table), e))?;
    row.as_ref()
        .map(|r| decode_pg_spec_row(r, spec))
        .transpose()
}

/// Read all rows of `table` matching `WHERE <col> = $1` (text value) on `tx`.
pub(super) async fn read_pg_rows_by_col_eq_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    table: &str,
    col: &str,
    val: &str,
) -> StoreResult<Vec<Vec<Cell>>> {
    let spec = spec_for(table).ok_or_else(|| refusal(ERR_UNKNOWN_ATTESTED_TABLE))?;
    let sql = format!(
        "SELECT {} FROM {} WHERE {} = $1",
        pg_cols_sql(spec),
        quote_ident(spec.table),
        quote_ident(col),
    );
    let rows = sqlx::query(&sql)
        .bind(val)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| to_store_err(&format!("row_attest pg read col eq {}", spec.table), e))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        out.push(decode_pg_spec_row(r, spec)?);
    }
    Ok(out)
}

/// Read all rows of `table` matching `WHERE <col> = ANY($1::text[])` on `tx`.
pub(crate) async fn read_pg_rows_by_col_in_text_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    table: &str,
    col: &str,
    vals: &[String],
) -> StoreResult<Vec<Vec<Cell>>> {
    if vals.is_empty() {
        return Ok(Vec::new());
    }
    let spec = spec_for(table).ok_or_else(|| refusal(ERR_UNKNOWN_ATTESTED_TABLE))?;
    let sql = format!(
        "SELECT {} FROM {} WHERE {} = ANY($1::text[])",
        pg_cols_sql(spec),
        quote_ident(spec.table),
        quote_ident(col),
    );
    let rows = sqlx::query(&sql)
        .bind(vals)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| to_store_err(&format!("row_attest pg read col in {}", spec.table), e))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        out.push(decode_pg_spec_row(r, spec)?);
    }
    Ok(out)
}

/// Read all rows of `table` matching `WHERE <c1> = ANY($1) OR <c2> = ANY($1)` on `tx`.
pub(super) async fn read_pg_rows_by_any_col_in_text_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    table: &str,
    cols: &[&str],
    vals: &[String],
) -> StoreResult<Vec<Vec<Cell>>> {
    if vals.is_empty() || cols.is_empty() {
        return Ok(Vec::new());
    }
    let spec = spec_for(table).ok_or_else(|| refusal(ERR_UNKNOWN_ATTESTED_TABLE))?;
    let where_sql = cols
        .iter()
        .map(|c| format!("{} = ANY($1::text[])", quote_ident(c)))
        .collect::<Vec<_>>()
        .join(" OR ");
    let sql = format!(
        "SELECT {} FROM {} WHERE {}",
        pg_cols_sql(spec),
        quote_ident(spec.table),
        where_sql,
    );
    let rows = sqlx::query(&sql)
        .bind(vals)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| to_store_err(&format!("row_attest pg read any col in {}", spec.table), e))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        out.push(decode_pg_spec_row(r, spec)?);
    }
    Ok(out)
}

/// Read all rows of `table` matching `WHERE <col> <= $1` (integer) on `tx`.
pub(super) async fn read_pg_rows_by_col_le_int_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    table: &str,
    col: &str,
    val: i64,
) -> StoreResult<Vec<Vec<Cell>>> {
    let spec = spec_for(table).ok_or_else(|| refusal(ERR_UNKNOWN_ATTESTED_TABLE))?;
    let sql = format!(
        "SELECT {} FROM {} WHERE {} <= $1",
        pg_cols_sql(spec),
        quote_ident(spec.table),
        quote_ident(col),
    );
    let rows = sqlx::query(&sql)
        .bind(val)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| to_store_err(&format!("row_attest pg read col le {}", spec.table), e))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        out.push(decode_pg_spec_row(r, spec)?);
    }
    Ok(out)
}

/// Read all rows of `table` on `tx`.
pub(super) async fn read_pg_all_rows_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    table: &str,
) -> StoreResult<Vec<Vec<Cell>>> {
    let spec = spec_for(table).ok_or_else(|| refusal(ERR_UNKNOWN_ATTESTED_TABLE))?;
    read_pg_table_cells(tx, spec).await
}

/// Read one row of `memories` by `(namespace, title)` on `tx`.
pub(super) async fn read_pg_memory_by_ns_title_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    namespace: &str,
    title: &str,
) -> StoreResult<Option<Vec<Cell>>> {
    let spec = spec_for(TABLE_MEMORIES).ok_or_else(|| refusal(ERR_UNKNOWN_ATTESTED_TABLE))?;
    let sql = format!(
        "SELECT {} FROM {} WHERE namespace = $1 AND title = $2 LIMIT 1",
        pg_cols_sql(spec),
        quote_ident(spec.table),
    );
    let row = sqlx::query(&sql)
        .bind(namespace)
        .bind(title)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| to_store_err("row_attest pg read memory ns+title", e))?;
    row.as_ref()
        .map(|r| decode_pg_spec_row(r, spec))
        .transpose()
}

/// Diff `before` and `after` canonical row snapshots for `table` by encoded
/// primary key, emitting delete / insert / update / transition attestations
/// inside `tx` while skipping rows whose canonical digest did not change.
pub(crate) async fn attest_pg_diff_in_tx(
    rt: &PgRowAttestRuntime,
    tx: &mut Transaction<'_, Postgres>,
    table: &str,
    before: Vec<Vec<Cell>>,
    after: Vec<Vec<Cell>>,
) -> StoreResult<()> {
    if before.is_empty() && after.is_empty() {
        return Ok(());
    }
    let spec = spec_for(table).ok_or_else(|| refusal(ERR_UNKNOWN_ATTESTED_TABLE))?;
    let mut before_map: BTreeMap<Vec<u8>, Vec<Cell>> = BTreeMap::new();
    for cells in before {
        before_map.insert(encode_key(spec, &cells), cells);
    }
    let mut after_map: BTreeMap<Vec<u8>, Vec<Cell>> = BTreeMap::new();
    for cells in after {
        after_map.insert(encode_key(spec, &cells), cells);
    }
    for (k, old_cells) in &before_map {
        if !after_map.contains_key(k) {
            PostgresStore::attest_pg_row_delete_in_tx(rt, tx, table, old_cells).await?;
        }
    }
    for (k, new_cells) in &after_map {
        match before_map.get(k) {
            None => {
                PostgresStore::attest_pg_row_upsert_in_tx(rt, tx, table, None, new_cells).await?;
            }
            Some(old_cells) => {
                if old_cells == new_cells {
                    continue;
                }
                let old_d = CanonicalRow::parse(spec, old_cells)
                    .map(|r| row_digest(&r))
                    .ok();
                let new_d = CanonicalRow::parse(spec, new_cells)
                    .map(|r| row_digest(&r))
                    .ok();
                if old_d.is_none() || old_d != new_d {
                    PostgresStore::attest_pg_row_upsert_in_tx(
                        rt,
                        tx,
                        table,
                        Some(old_cells),
                        new_cells,
                    )
                    .await?;
                }
            }
        }
    }
    Ok(())
}

/// Re-read one row by text PK after DML and emit the corresponding insert,
/// update/transition (skipping unchanged digests), or delete attestation.
pub(crate) async fn attest_pg_text_pk_after_in_tx(
    rt: &PgRowAttestRuntime,
    tx: &mut Transaction<'_, Postgres>,
    table: &str,
    old_cells: Option<Vec<Cell>>,
    pk_vals: &[&str],
) -> StoreResult<()> {
    let new_cells = read_pg_row_by_text_pk_in_tx(tx, table, pk_vals).await?;
    let before = old_cells.into_iter().collect();
    let after = new_cells.into_iter().collect();
    attest_pg_diff_in_tx(rt, tx, table, before, after).await
}

/// Pre-image snapshot for any transaction that deletes, archives, severs, or
/// tombstones a known set of `memories` IDs (covering all `ON DELETE CASCADE`
/// attested tables as well as archive / tombstone / `namespace_meta` tables).
pub(super) struct PgMemoryReapSnapshot {
    pub(super) memories: Vec<Vec<Cell>>,
    pub(super) memory_links: Vec<Vec<Cell>>,
    pub(super) recall_observations: Vec<Vec<Cell>>,
    pub(super) memory_transcript_links: Vec<Vec<Cell>>,
    pub(super) namespace_meta: Vec<Vec<Cell>>,
    pub(super) archived_memories: Vec<Vec<Cell>>,
    pub(super) archived_memory_links: Vec<Vec<Cell>>,
    pub(super) forget_tombstones: Vec<Vec<Cell>>,
}

impl PgMemoryReapSnapshot {
    pub(super) async fn capture(
        tx: &mut Transaction<'_, Postgres>,
        ids: &[String],
    ) -> StoreResult<Self> {
        if ids.is_empty() {
            return Ok(Self::empty());
        }
        let memories = read_pg_rows_by_col_in_text_in_tx(tx, TABLE_MEMORIES, "id", ids).await?;
        let memory_links = read_pg_rows_by_any_col_in_text_in_tx(
            tx,
            TABLE_MEMORY_LINKS,
            &["source_id", "target_id"],
            ids,
        )
        .await?;
        let recall_observations = read_pg_rows_by_any_col_in_text_in_tx(
            tx,
            TABLE_RECALL_OBSERVATIONS,
            &["memory_id", COL_CONSUMED_BY_MEMORY_ID],
            ids,
        )
        .await?;
        let memory_transcript_links =
            read_pg_rows_by_col_in_text_in_tx(tx, TABLE_MEMORY_TRANSCRIPT_LINKS, "memory_id", ids)
                .await?;
        let namespace_meta =
            read_pg_rows_by_col_in_text_in_tx(tx, TABLE_NAMESPACE_META, COL_STANDARD_ID, ids)
                .await?;
        let archived_memories =
            read_pg_rows_by_col_in_text_in_tx(tx, TABLE_ARCHIVED_MEMORIES, "id", ids).await?;
        let archived_memory_links = read_pg_rows_by_any_col_in_text_in_tx(
            tx,
            TABLE_ARCHIVED_MEMORY_LINKS,
            &["source_id", "target_id"],
            ids,
        )
        .await?;
        let forget_tombstones =
            read_pg_rows_by_col_in_text_in_tx(tx, TABLE_FORGET_TOMBSTONES, "memory_id", ids)
                .await?;
        Ok(Self {
            memories,
            memory_links,
            recall_observations,
            memory_transcript_links,
            namespace_meta,
            archived_memories,
            archived_memory_links,
            forget_tombstones,
        })
    }

    pub(super) fn empty() -> Self {
        Self {
            memories: Vec::new(),
            memory_links: Vec::new(),
            recall_observations: Vec::new(),
            memory_transcript_links: Vec::new(),
            namespace_meta: Vec::new(),
            archived_memories: Vec::new(),
            archived_memory_links: Vec::new(),
            forget_tombstones: Vec::new(),
        }
    }

    pub(super) async fn attest_after(
        self,
        rt: &PgRowAttestRuntime,
        tx: &mut Transaction<'_, Postgres>,
        ids: &[String],
    ) -> StoreResult<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let after_mem = read_pg_rows_by_col_in_text_in_tx(tx, TABLE_MEMORIES, "id", ids).await?;
        attest_pg_diff_in_tx(rt, tx, TABLE_MEMORIES, self.memories, after_mem).await?;

        let after_links = read_pg_rows_by_any_col_in_text_in_tx(
            tx,
            TABLE_MEMORY_LINKS,
            &["source_id", "target_id"],
            ids,
        )
        .await?;
        attest_pg_diff_in_tx(rt, tx, TABLE_MEMORY_LINKS, self.memory_links, after_links).await?;

        let after_obs = read_pg_rows_by_any_col_in_text_in_tx(
            tx,
            TABLE_RECALL_OBSERVATIONS,
            &["memory_id", COL_CONSUMED_BY_MEMORY_ID],
            ids,
        )
        .await?;
        attest_pg_diff_in_tx(
            rt,
            tx,
            TABLE_RECALL_OBSERVATIONS,
            self.recall_observations,
            after_obs,
        )
        .await?;

        let after_tl =
            read_pg_rows_by_col_in_text_in_tx(tx, TABLE_MEMORY_TRANSCRIPT_LINKS, "memory_id", ids)
                .await?;
        attest_pg_diff_in_tx(
            rt,
            tx,
            TABLE_MEMORY_TRANSCRIPT_LINKS,
            self.memory_transcript_links,
            after_tl,
        )
        .await?;

        // Re-read every namespace_meta row that pointed at any of `ids` by its
        // primary key (`namespace`), since severing sets `standard_id = NULL`.
        let ns_keys: Vec<String> = self
            .namespace_meta
            .iter()
            .filter_map(|r| match r.first() {
                Some(Cell::Text(s)) => Some(s.clone()),
                _ => None,
            })
            .collect();
        if !ns_keys.is_empty() {
            let after_ns =
                read_pg_rows_by_col_in_text_in_tx(tx, TABLE_NAMESPACE_META, "namespace", &ns_keys)
                    .await?;
            attest_pg_diff_in_tx(rt, tx, TABLE_NAMESPACE_META, self.namespace_meta, after_ns)
                .await?;
        }

        let after_arch =
            read_pg_rows_by_col_in_text_in_tx(tx, TABLE_ARCHIVED_MEMORIES, "id", ids).await?;
        attest_pg_diff_in_tx(
            rt,
            tx,
            TABLE_ARCHIVED_MEMORIES,
            self.archived_memories,
            after_arch,
        )
        .await?;

        let after_arch_links = read_pg_rows_by_any_col_in_text_in_tx(
            tx,
            TABLE_ARCHIVED_MEMORY_LINKS,
            &["source_id", "target_id"],
            ids,
        )
        .await?;
        attest_pg_diff_in_tx(
            rt,
            tx,
            TABLE_ARCHIVED_MEMORY_LINKS,
            self.archived_memory_links,
            after_arch_links,
        )
        .await?;

        let after_tombs =
            read_pg_rows_by_col_in_text_in_tx(tx, TABLE_FORGET_TOMBSTONES, "memory_id", ids)
                .await?;
        attest_pg_diff_in_tx(
            rt,
            tx,
            TABLE_FORGET_TOMBSTONES,
            self.forget_tombstones,
            after_tombs,
        )
        .await?;
        Ok(())
    }
}
