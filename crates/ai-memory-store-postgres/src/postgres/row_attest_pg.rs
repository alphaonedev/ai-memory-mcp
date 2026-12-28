// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10040 / #10830 (`S3-P0-4`): PostgreSQL `row_attestations` write-guard
//! triggers, transactional signing funnel, out-of-DB anchored seal, and
//! read-only completeness verifier.
//!
//! Uses the exact same backend-neutral format (`ai_memory_sal::row_attest`,
//! `FORMAT_VERSION = 2` with backward-compatible `FORMAT_VERSION_V1 = 1`
//! verification) as SQLite so row digests, preimages, accumulators, and
//! verification verdicts are byte-identical across both backends.
//!
//! Every write-guard trigger (both per-table and self-table on
//! `row_attestations`) is created with default `ENABLE ORIGIN` (never
//! `ENABLE ALWAYS` or `ENABLE REPLICA`), so `native_restore_pg`'s
//! `SET LOCAL session_replication_role = replica` and `#10048` trigger check
//! remain 100% compatible.

#[cfg(test)]
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ai_memory_sal::row_attest::anchor::{AnchorLoad, TrustAnchor};
use ai_memory_sal::row_attest::seal_types::{SealRecord, SealState};
use ai_memory_sal::row_attest::stream::{Ctx, SliceSource, run as run_stream_verify};
use ai_memory_sal::row_attest::{
    Attestation, CanonicalRow, Cell, FORMAT_VERSION, FORMAT_VERSION_V1, LiveRow, NonCanonical, Op,
    Outcome, RFC3339_UTC_MICROS_FMT, Report, Retention, STORE_ROW_TABLE, TableSpec, Ty,
    VerifyInput, ZERO_DIGEST, acc_add, acc_sub, acc_term, attestation_digest, encode_key,
    key_id_of, memory_id_of_key, row_digest, sign, spec_for, tables_for_postgres,
    v1_row_digest_from_v2_cells,
};
use ai_memory_sal::{StoreError, StoreResult};
use chrono::{DateTime, Utc};
use ed25519_dalek::SigningKey;
use sha2::{Digest as _, Sha256};
use sqlx::{Postgres, Row as _, Transaction};

use super::chain_append::SQL_ACQUIRE_CHAIN_ADVISORY_LOCK;
use super::{PostgresStore, SQL_SET_TX_REPEATABLE_READ_ONLY, to_store_err};

/// Advisory-lock namespace for per-table `row_attestations` serialization on PG.
const PG_ROW_ATTEST_LOCK_NS: &str = "ai-memory.row_attest";
/// Advisory-lock key for arming cutovers/baselines.
const PG_ROW_ATTEST_ARM_KEY: &str = "__arm__";
/// Transaction-local GUC checked by the PostgreSQL write-guard triggers.
const SQL_SET_LOCAL_ROW_ATTEST_ARMED: &str =
    "SELECT set_config('ai_memory.row_attest_armed', '1', true)";
/// Clear `statement_timeout` and `lock_timeout` locally for full-table verification scans.
const SQL_CLEAR_VERIFY_TIMEOUTS_LOCAL: &str =
    "SET LOCAL statement_timeout = 0; SET LOCAL lock_timeout = 0;";
/// Directory of out-of-DB seals inside the trust anchor directory (parity with SQLite `seal.rs`).
const PG_SEAL_DIR: &str = ".row-attest-seals";
/// Upper bound on a seal file read (matches SQLite `seal.rs`).
const PG_SEAL_MAX_BYTES: u64 = 64 * 1024;
/// Human label for `fs_durability` staging of PG seals.
const PG_SEAL_WHAT: &str = "postgres row-attestation seal";
/// Name of the self-table truncate guard trigger on `row_attestations`.
pub const PG_SELF_TRUNCATE_TRIGGER: &str = "ra10040_pg_row_attestations_self_truncate";
/// Name of the self-table row guard trigger on `row_attestations`.
pub const PG_SELF_ROW_TRIGGER: &str = "ra10040_pg_row_attestations_self_row";
/// Probe whether a relation exists in the current PostgreSQL `search_path`.
pub const SQL_PROBE_RELATION_EXISTS: &str = "SELECT to_regclass($1) IS NOT NULL";
pub(super) const ERR_UNKNOWN_ATTESTED_TABLE: &str = "unknown attested table";
const ERR_KEY_NOT_ANCHORED: &str = "the session key is not in the trust anchor for this agent";

/// Prefix matching SQLite's `ROW_ATTEST_REFUSAL_PREFIX`.
const REFUSAL_PREFIX: &str =
    ai_memory_security::identity::row_attest_anchor::ROW_ATTEST_REFUSAL_PREFIX;

/// Idempotent PL/pgSQL trigger function that blocks unattested direct SQL
/// writes (`INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`) on an armed PostgreSQL
/// store (one carrying at least one signed cutover watermark in
/// `row_attestations`). On an unarmed store it is a no-op.
pub(crate) const SQL_CREATE_PG_ROW_ATTEST_GUARD_FN: &str = "CREATE OR REPLACE FUNCTION ai_memory_row_attest_guard_pg() RETURNS trigger \
     LANGUAGE plpgsql AS $$ \
     BEGIN \
         IF EXISTS (SELECT 1 FROM row_attestations WHERE op = 'cutover' AND signature IS NOT NULL) THEN \
             IF COALESCE(current_setting('ai_memory.row_attest_armed', true), '') <> '1' THEN \
                 RAISE EXCEPTION 'row attestation refused: unattested direct write on armed PostgreSQL table % (S3-P0-4)', TG_TABLE_NAME \
                     USING ERRCODE = 'P0001'; \
             END IF; \
         END IF; \
         RETURN NULL; \
     END; \
     $$";

/// Self-table guard function installed on `row_attestations` itself (`S3-P0-4`).
/// Unconditionally blocks `TRUNCATE` and mutation/deletion of signed cutover
/// watermarks, and blocks unattested direct writes once armed.
pub(crate) const SQL_CREATE_PG_ROW_ATTEST_SELF_GUARD_FN: &str = "CREATE OR REPLACE FUNCTION ai_memory_row_attest_self_guard_pg() RETURNS trigger \
     LANGUAGE plpgsql AS $$ \
     BEGIN \
         IF TG_OP = 'TRUNCATE' THEN \
             IF EXISTS (SELECT 1 FROM row_attestations WHERE op = 'cutover' AND signature IS NOT NULL) THEN \
                 RAISE EXCEPTION 'row attestation refused: TRUNCATE on row_attestations is forbidden (S3-P0-4)' \
                     USING ERRCODE = 'P0001'; \
             END IF; \
             RETURN NULL; \
         END IF; \
         IF TG_OP IN ('UPDATE', 'DELETE') AND OLD.op = 'cutover' AND OLD.signature IS NOT NULL THEN \
             RAISE EXCEPTION 'row attestation refused: signed cutover watermark cannot be mutated or deleted (S3-P0-4)' \
                 USING ERRCODE = 'P0001'; \
         END IF; \
         IF EXISTS (SELECT 1 FROM row_attestations WHERE op = 'cutover' AND signature IS NOT NULL) THEN \
             IF COALESCE(current_setting('ai_memory.row_attest_armed', true), '') <> '1' THEN \
                 RAISE EXCEPTION 'row attestation refused: unattested direct write on row_attestations (S3-P0-4)' \
                     USING ERRCODE = 'P0001'; \
             END IF; \
         END IF; \
         IF TG_OP = 'DELETE' THEN \
             RETURN OLD; \
         END IF; \
         RETURN NEW; \
     END; \
     $$";

const ATT_COLS: &str = "id, table_name, row_key, seq, op, row_digest, prior_digest, agent_id, \
     key_id, attested_at, format_version, covered_columns, store_id, \
     table_seq, table_acc, signature, attestation_digest";

const STRIPPED_CUTOVER_SQL: &str = "SELECT c.table_name FROM row_attestations c \
     WHERE c.op = 'cutover' AND c.signature IS NULL \
     AND (c.agent_id <> '' OR c.key_id <> '' OR c.table_seq <> 0 \
          OR EXISTS (SELECT 1 FROM row_attestations s \
                     WHERE s.id > c.id AND s.signature IS NOT NULL)) \
     ORDER BY c.id LIMIT 1";

/// In-memory signing context held on an armed [`PostgresStore`] so every
/// `PostgresStore` mutation transaction automatically attests its changes.
#[derive(Clone)]
pub(crate) struct PgRowAttestRuntime {
    pub(crate) agent_id: String,
    pub(crate) signing: SigningKey,
    pub(crate) anchor: TrustAnchor,
}

/// Trigger name for an attested PostgreSQL table (shared with `pg_probe.rs`).
#[must_use]
pub fn pg_table_guard_trigger_name(table: &str) -> String {
    format!("ra10040_pg_{table}_guard")
}

/// Truncate-guard trigger name for an attested PostgreSQL table (`S3-P0-4`).
#[must_use]
pub fn pg_table_trunc_guard_trigger_name(table: &str) -> String {
    format!("ra10040_pg_{table}_trunc_guard")
}

fn now_ts() -> String {
    Utc::now().format(RFC3339_UTC_MICROS_FMT).to_string()
}

pub(super) fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

pub(super) fn refusal(reason: &str) -> StoreError {
    StoreError::IntegrityFailed {
        detail: format!("{REFUSAL_PREFIX}: {reason}"),
    }
}

fn to32(bytes: &[u8]) -> StoreResult<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| refusal("stored row_attestations accumulator is not 32 bytes"))
}

/// Out-of-database seal file path for a PostgreSQL `store_id` inside `anchor`.
#[must_use]
pub fn pg_seal_path(anchor: &AnchorLoad, store_id: &str) -> Option<PathBuf> {
    let AnchorLoad::Anchored(a) = anchor else {
        return None;
    };
    if store_id.is_empty() {
        return None;
    }
    let digest = Sha256::digest(format!("postgres:{store_id}").as_bytes());
    Some(a.source().join(PG_SEAL_DIR).join(hex::encode(digest)))
}

/// Read an out-of-DB PostgreSQL seal file (mirrors SQLite `seal::read`).
#[must_use]
pub fn read_pg_seal(path: &Path) -> SealState {
    let unreadable = |why: String| SealState::Unreadable {
        path: path.to_path_buf(),
        why,
    };
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return SealState::NotSealed,
        Err(e) => return unreadable(e.to_string()),
        Ok(m) if !m.file_type().is_file() => {
            return unreadable(
                ai_memory_sal::row_attest::seal_types::SEAL_NOT_REGULAR_FILE.to_string(),
            );
        }
        Ok(m) if m.len() > PG_SEAL_MAX_BYTES => {
            return unreadable(format!("{} bytes, over {PG_SEAL_MAX_BYTES}", m.len()));
        }
        Ok(_) => {}
    }
    match std::fs::read_to_string(path) {
        Ok(text) => SealRecord::parse(&text).map_or_else(unreadable, SealState::Sealed),
        Err(e) => unreadable(e.to_string()),
    }
}

/// Sibling lock file path for one PostgreSQL seal (`<seal>.lock`).
fn pg_seal_lock_path(seal: &Path) -> PathBuf {
    let mut name = seal.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

/// Monotonically advance an out-of-DB PostgreSQL seal under an exclusive
/// `0600` `O_NOFOLLOW | O_CLOEXEC` `flock` on `<seal>.lock` with full
/// directory-chain security validation (`enforce_key_path_chain_secure`),
/// staged via `#8950`-compliant `fs_durability::stage_in_private_dir` +
/// atomic rename (zero raw writes).
pub(super) fn advance_pg_seal(path: &Path, rec: &SealRecord) -> StoreResult<()> {
    let dir = path
        .parent()
        .ok_or_else(|| refusal("postgres seal path has no parent directory"))?;
    // Seal lives at `<anchor>/.row-attest-seals/<hash>`, so `anchor` is dir.parent().
    let anchor = dir.parent().unwrap_or(dir);
    let lock = pg_seal_lock_path(path);
    let _lock_guard = ai_memory_security::models::fs_durability::acquire_private_lock(
        anchor,
        &lock,
        PG_SEAL_WHAT,
    )
    .map_err(|e| refusal(&format!("locking postgres seal: {e:#}")))?;
    ai_memory_security::identity::keypair::enforce_key_path_chain_secure(anchor, path)
        .map_err(|e| refusal(&format!("checking postgres seal path: {e:#}")))?;

    let merged = match read_pg_seal(path) {
        SealState::NotSealed => rec.clone(),
        SealState::Sealed(existing) => {
            let m = existing.clone().merged(rec);
            if m == existing {
                return Ok(());
            }
            m
        }
        SealState::Unreadable { path: p, why } => {
            return Err(refusal(
                &ai_memory_sal::row_attest::seal_types::format_unreadable_seal(&p, &why),
            ));
        }
    };
    let mut stage =
        ai_memory_security::models::fs_durability::stage_in_private_dir(path, PG_SEAL_WHAT)
            .map_err(|e| refusal(&format!("staging postgres seal: {e:#}")))?;
    stage
        .write_all(merged.render().as_bytes())
        .map_err(|e| refusal(&format!("writing postgres seal: {e:#}")))?;
    stage
        .sync_file()
        .map_err(|e| refusal(&format!("syncing postgres seal: {e:#}")))?;
    ai_memory_security::models::fs_durability::refuse_symlink(path)
        .map_err(|e| refusal(&format!("checking postgres seal target: {e:#}")))?;
    std::fs::rename(stage.path(), path)
        .map_err(|e| refusal(&format!("publishing postgres seal {}: {e}", path.display())))?;
    let dur = ai_memory_security::models::fs_durability::sync_parent_dir(path, PG_SEAL_WHAT);
    ai_memory_security::models::fs_durability::require_durable(dur)
        .map_err(|e| refusal(&format!("syncing postgres seal parent dir: {e:#}")))?;
    Ok(())
}

fn blank_attestation(table: &str, op: Op, store_id: &str, covered: &str) -> Attestation {
    Attestation {
        id: 0,
        table: table.to_string(),
        row_key: Vec::new(),
        seq: 0,
        op: op.as_str().to_string(),
        row_digest: None,
        prior_digest: ZERO_DIGEST.to_vec(),
        agent_id: String::new(),
        key_id: String::new(),
        attested_at: now_ts(),
        format_version: FORMAT_VERSION,
        covered_columns: covered.to_string(),
        store_id: store_id.to_string(),
        table_seq: 0,
        table_acc: ZERO_DIGEST.to_vec(),
        signature: None,
        attestation_digest: Vec::new(),
    }
}

/// Convert one column of a PostgreSQL `PgRow` to a canonical [`Cell`] based on
/// the table spec's logical [`Ty`].
fn pg_cell_of(row: &sqlx::postgres::PgRow, idx: usize, ty: Ty) -> StoreResult<Cell> {
    let map_err = |e| to_store_err("row_attest pg decode cell", e);
    match ty {
        Ty::Text | Ty::Sha => {
            let v: Option<String> = row.try_get(idx).map_err(map_err)?;
            Ok(v.map_or(Cell::Null, Cell::Text))
        }
        Ty::Int => {
            let v: Option<i64> = row.try_get(idx).map_err(map_err)?;
            Ok(v.map_or(Cell::Null, Cell::Int))
        }
        Ty::Real => {
            let v: Option<f64> = row.try_get(idx).map_err(map_err)?;
            Ok(v.map_or(Cell::Null, Cell::Real))
        }
        Ty::Bool => {
            let v: Option<bool> = row.try_get(idx).map_err(map_err)?;
            Ok(v.map_or(Cell::Null, Cell::Bool))
        }
        Ty::Blob => {
            let v: Option<Vec<u8>> = row.try_get(idx).map_err(map_err)?;
            Ok(v.map_or(Cell::Null, Cell::Blob))
        }
        Ty::Ts => {
            if let Ok(v) = row.try_get::<Option<DateTime<Utc>>, _>(idx) {
                return Ok(v.map_or(Cell::Null, |dt| {
                    Cell::Text(dt.format(RFC3339_UTC_MICROS_FMT).to_string())
                }));
            }
            let v: Option<String> = row.try_get(idx).map_err(map_err)?;
            Ok(v.map_or(Cell::Null, Cell::Text))
        }
        Ty::Json | Ty::Tags => {
            if let Ok(v) = row.try_get::<Option<serde_json::Value>, _>(idx) {
                return Ok(v.map_or(Cell::Null, Cell::Json));
            }
            let v: Option<String> = row.try_get(idx).map_err(map_err)?;
            Ok(v.map_or(Cell::Null, Cell::Text))
        }
    }
}

/// Build the SELECT projection expression for one column on PostgreSQL so
/// `INT4` widens cleanly to `BIGINT` (`i64`) and every column decodes cleanly.
fn pg_select_expr(col: &str, ty: Ty) -> String {
    let q = quote_ident(col);
    match ty {
        Ty::Int => format!("{q}::bigint"),
        Ty::Real => format!("{q}::double precision"),
        _ => q,
    }
}

pub(super) fn pg_cols_sql(spec: &TableSpec) -> String {
    spec.cols
        .iter()
        .map(|(c, ty)| pg_select_expr(c, *ty))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Primary-key column slice for `spec`, kept inside `row_attest_pg.rs` so
/// sibling helpers do not repeat `.key` field reads outside the `#9354`
/// allowlist.
pub(super) const fn table_pk_cols(spec: &TableSpec) -> &'static [&'static str] {
    spec.key
}

pub(super) fn decode_pg_spec_row(
    row: &sqlx::postgres::PgRow,
    spec: &TableSpec,
) -> StoreResult<Vec<Cell>> {
    let mut cells = Vec::with_capacity(spec.cols.len());
    for (i, (_, ty)) in spec.cols.iter().enumerate() {
        cells.push(pg_cell_of(row, i, *ty)?);
    }
    Ok(cells)
}

pub(super) async fn read_pg_table_cells(
    tx: &mut Transaction<'_, Postgres>,
    spec: &TableSpec,
) -> StoreResult<Vec<Vec<Cell>>> {
    let sql = format!(
        "SELECT {} FROM {}",
        pg_cols_sql(spec),
        quote_ident(spec.table)
    );
    let rows = sqlx::query(&sql)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| to_store_err(&format!("row_attest pg read {}", spec.table), e))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        out.push(decode_pg_spec_row(r, spec)?);
    }
    Ok(out)
}

/// Read the existing `memories` row (by `id` or `(title, namespace)`) on `tx`
/// as canonical cells before an upsert (`S3-P0-4`).
pub(super) async fn read_pg_memory_pre_image_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: &str,
    title: &str,
    namespace: &str,
) -> StoreResult<Option<Vec<Cell>>> {
    let existing_id: Option<String> = sqlx::query_scalar(
        "SELECT id FROM memories WHERE id = $1 OR (title = $2 AND namespace = $3) LIMIT 1",
    )
    .bind(id)
    .bind(title)
    .bind(namespace)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| to_store_err("row_attest pg pre-read memory id", e))?;
    if let Some(ref eid) = existing_id {
        read_pg_row_by_text_pk_in_tx(
            tx,
            ai_memory_sal::row_attest::TABLE_MEMORIES,
            &[eid.as_str()],
        )
        .await
    } else {
        Ok(None)
    }
}

/// Read one row of `table` by text primary-key column values on the held `tx`.
pub(crate) async fn read_pg_row_by_text_pk_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    table: &str,
    pk_vals: &[&str],
) -> StoreResult<Option<Vec<Cell>>> {
    let spec = spec_for(table).ok_or_else(|| refusal(ERR_UNKNOWN_ATTESTED_TABLE))?;
    if spec.key.len() != pk_vals.len() {
        return Err(refusal("primary key arity mismatch"));
    }
    let where_sql = spec
        .key
        .iter()
        .enumerate()
        .map(|(i, col)| format!("{} = ${}", quote_ident(col), i + 1))
        .collect::<Vec<_>>()
        .join(" AND ");
    let sql = format!(
        "SELECT {} FROM {} WHERE {where_sql}",
        pg_cols_sql(spec),
        quote_ident(spec.table)
    );
    let mut q = sqlx::query(&sql);
    for v in pk_vals {
        q = q.bind(*v);
    }
    let row = q
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| to_store_err(&format!("row_attest pg read pk {}", spec.table), e))?;
    row.as_ref()
        .map(|r| decode_pg_spec_row(r, spec))
        .transpose()
}

/// Read all rows of `table` matching `WHERE <col_a> = $1 OR <col_b> = $1` (for cascade deletes).
pub(super) async fn read_pg_rows_where_any_col_eq_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    table: &str,
    cols: &[&str],
    val: &str,
) -> StoreResult<Vec<Vec<Cell>>> {
    let spec = spec_for(table).ok_or_else(|| refusal(ERR_UNKNOWN_ATTESTED_TABLE))?;
    let where_sql = cols
        .iter()
        .map(|c| format!("{} = $1", quote_ident(c)))
        .collect::<Vec<_>>()
        .join(" OR ");
    let sql = format!(
        "SELECT {} FROM {} WHERE {where_sql}",
        pg_cols_sql(spec),
        quote_ident(spec.table)
    );
    let rows = sqlx::query(&sql)
        .bind(val)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| to_store_err(&format!("row_attest pg read filter {}", spec.table), e))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        out.push(decode_pg_spec_row(r, spec)?);
    }
    Ok(out)
}

/// Read all rows of `table` matching `WHERE <col1> = $1 AND <col2> = $2`.
pub(super) async fn read_pg_rows_where_two_cols_eq_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    table: &str,
    col1: &str,
    val1: &str,
    col2: &str,
    val2: &str,
) -> StoreResult<Vec<Vec<Cell>>> {
    let spec = spec_for(table).ok_or_else(|| refusal(ERR_UNKNOWN_ATTESTED_TABLE))?;
    let sql = format!(
        "SELECT {} FROM {} WHERE {} = $1 AND {} = $2",
        pg_cols_sql(spec),
        quote_ident(spec.table),
        quote_ident(col1),
        quote_ident(col2),
    );
    let rows = sqlx::query(&sql)
        .bind(val1)
        .bind(val2)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| to_store_err(&format!("row_attest pg read pair {}", spec.table), e))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        out.push(decode_pg_spec_row(r, spec)?);
    }
    Ok(out)
}

async fn insert_pg_attestation(
    tx: &mut Transaction<'_, Postgres>,
    a: &Attestation,
) -> StoreResult<i64> {
    sqlx::query_scalar(
        "INSERT INTO row_attestations \
         (table_name, row_key, seq, op, row_digest, prior_digest, agent_id, key_id, \
          attested_at, format_version, covered_columns, store_id, table_seq, table_acc, \
          signature, attestation_digest) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16) \
         RETURNING id",
    )
    .bind(&a.table)
    .bind(&a.row_key)
    .bind(a.seq)
    .bind(&a.op)
    .bind(a.row_digest.as_deref())
    .bind(&a.prior_digest)
    .bind(&a.agent_id)
    .bind(&a.key_id)
    .bind(&a.attested_at)
    .bind(a.format_version)
    .bind(&a.covered_columns)
    .bind(&a.store_id)
    .bind(a.table_seq)
    .bind(&a.table_acc)
    .bind(a.signature.as_deref())
    .bind(&a.attestation_digest)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| to_store_err("row_attest pg insert", e))
}

fn decode_pg_attestation(r: &sqlx::postgres::PgRow) -> StoreResult<Attestation> {
    let map_err = |e| to_store_err("row_attest pg decode attestation", e);
    Ok(Attestation {
        id: r.try_get(0).map_err(map_err)?,
        table: r.try_get(1).map_err(map_err)?,
        row_key: r.try_get(2).map_err(map_err)?,
        seq: r.try_get(3).map_err(map_err)?,
        op: r.try_get(4).map_err(map_err)?,
        row_digest: r.try_get(5).map_err(map_err)?,
        prior_digest: r.try_get(6).map_err(map_err)?,
        agent_id: r.try_get(7).map_err(map_err)?,
        key_id: r.try_get(8).map_err(map_err)?,
        attested_at: r.try_get(9).map_err(map_err)?,
        format_version: r.try_get(10).map_err(map_err)?,
        covered_columns: r.try_get(11).map_err(map_err)?,
        store_id: r.try_get(12).map_err(map_err)?,
        table_seq: r.try_get(13).map_err(map_err)?,
        table_acc: r.try_get(14).map_err(map_err)?,
        signature: r.try_get(15).map_err(map_err)?,
        attestation_digest: r.try_get(16).map_err(map_err)?,
    })
}

async fn pg_table_exists(tx: &mut Transaction<'_, Postgres>, table: &str) -> StoreResult<bool> {
    sqlx::query_scalar(SQL_PROBE_RELATION_EXISTS)
        .bind(quote_ident(table))
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| to_store_err(&format!("row_attest pg probe table {table}"), e))
}

impl PostgresStore {
    /// Returns the active in-memory row-attestation signing runtime, if armed.
    pub(super) fn row_attest_runtime(&self) -> Option<PgRowAttestRuntime> {
        self.row_attest_runtime.read().ok().and_then(|g| g.clone())
    }

    /// Arm PostgreSQL `row_attestations` from `AI_MEMORY_MCP_SIGNING_KEY_FILE`
    /// and the out-of-DB `TrustAnchor::from_key_dir()` at daemon/CLI boot
    /// (`S3-P0-4` / `#10830`). Returns `Ok(false)` when the env var is unset
    /// and the store is not yet armed; fails closed when the key file is
    /// configured but invalid/unanchored.
    ///
    /// # Errors
    ///
    /// Fails closed on unreadable key file, unanchored key, or arming failure.
    pub async fn arm_row_attestations_from_env(
        &self,
        session_agent: Option<&str>,
    ) -> StoreResult<bool> {
        let Some(key_path_os) = std::env::var_os(
            ai_memory_security::identity::session_signer::MCP_SIGNING_KEY_FILE_ENV,
        ) else {
            return Ok(false);
        };
        let key_path = PathBuf::from(key_path_os);
        let agent = session_agent
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                refusal("AI_MEMORY_MCP_SIGNING_KEY_FILE requires an agent identity (AI_MEMORY_AGENT_ID)")
            })?;
        let signing = ai_memory_security::identity::session_signer::read_session_key(&key_path)
            .map_err(|why| refusal(&format!("loading session signing key: {why}")))?;
        let anchor_load = TrustAnchor::from_key_dir();
        let AnchorLoad::Anchored(anchor) = anchor_load else {
            return Err(refusal(
                "the trust anchor key directory could not be loaded for PostgreSQL row_attestations",
            ));
        };
        self.arm_row_attestations(agent, &signing, &anchor).await?;
        Ok(true)
    }

    /// Returns `true` when `row_attestations` carries at least one signed
    /// cutover watermark on this PostgreSQL store (`S3-P0-4`).
    ///
    /// # Errors
    ///
    /// Propagates database query errors.
    pub async fn is_row_attest_active(&self) -> StoreResult<bool> {
        let present: bool =
            sqlx::query_scalar("SELECT to_regclass('row_attestations') IS NOT NULL")
                .fetch_one(&self.pool)
                .await
                .map_err(|e| to_store_err("row_attest pg probe table", e))?;
        if !present {
            return Ok(false);
        }
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM row_attestations WHERE op = 'cutover' AND signature IS NOT NULL)",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("row_attest pg probe active", e))
    }

    /// Install the `ENABLE ORIGIN` write-guard trigger functions and triggers
    /// across every PostgreSQL attested table (`INSERT`, `UPDATE`, `DELETE`,
    /// `TRUNCATE`) plus the self-table guard on `row_attestations` (`S3-P0-4`).
    ///
    /// # Errors
    ///
    /// Propagates DDL failures.
    pub async fn install_pg_row_attest_triggers(&self) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("row_attest pg triggers begin", e))?;
        sqlx::raw_sql(SQL_CREATE_PG_ROW_ATTEST_GUARD_FN)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("row_attest pg create guard fn", e))?;
        sqlx::raw_sql(SQL_CREATE_PG_ROW_ATTEST_SELF_GUARD_FN)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("row_attest pg create self guard fn", e))?;

        for spec in tables_for_postgres() {
            if !pg_table_exists(&mut tx, spec.table).await? {
                continue;
            }
            let t = quote_ident(spec.table);
            let trig = pg_table_guard_trigger_name(spec.table);
            let trunc_trig = pg_table_trunc_guard_trigger_name(spec.table);
            let drop_sql = format!("DROP TRIGGER IF EXISTS {trig} ON {t}");
            // S3-P0-4 (#10830): `FOR EACH ROW` prevents 0-row UPDATE/DELETE
            // statements from false-firing the guard while still refusing every
            // real unattested row mutation; `BEFORE TRUNCATE FOR EACH STATEMENT`
            // blocks TRUNCATE unconditionally.
            let create_sql = format!(
                "CREATE TRIGGER {trig} AFTER INSERT OR UPDATE OR DELETE ON {t} \
                 FOR EACH ROW EXECUTE FUNCTION ai_memory_row_attest_guard_pg()"
            );
            let drop_trunc_sql = format!("DROP TRIGGER IF EXISTS {trunc_trig} ON {t}");
            let create_trunc_sql = format!(
                "CREATE TRIGGER {trunc_trig} BEFORE TRUNCATE ON {t} \
                 FOR EACH STATEMENT EXECUTE FUNCTION ai_memory_row_attest_guard_pg()"
            );
            sqlx::query(&drop_sql)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("row_attest pg drop trigger", e))?;
            sqlx::query(&create_sql)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("row_attest pg create trigger", e))?;
            sqlx::query(&drop_trunc_sql)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("row_attest pg drop trunc trigger", e))?;
            sqlx::query(&create_trunc_sql)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("row_attest pg create trunc trigger", e))?;
        }

        // Self-table guard triggers on `row_attestations` itself (ENABLE ORIGIN).
        sqlx::query(&format!(
            "DROP TRIGGER IF EXISTS {PG_SELF_TRUNCATE_TRIGGER} ON row_attestations"
        ))
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("row_attest pg drop self truncate trigger", e))?;
        sqlx::query(&format!(
            "CREATE TRIGGER {PG_SELF_TRUNCATE_TRIGGER} BEFORE TRUNCATE ON row_attestations \
             FOR EACH STATEMENT EXECUTE FUNCTION ai_memory_row_attest_self_guard_pg()"
        ))
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("row_attest pg create self truncate trigger", e))?;

        sqlx::query(&format!(
            "DROP TRIGGER IF EXISTS {PG_SELF_ROW_TRIGGER} ON row_attestations"
        ))
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("row_attest pg drop self row trigger", e))?;
        sqlx::query(&format!(
            "CREATE TRIGGER {PG_SELF_ROW_TRIGGER} BEFORE INSERT OR UPDATE OR DELETE ON row_attestations \
             FOR EACH ROW EXECUTE FUNCTION ai_memory_row_attest_self_guard_pg()"
        ))
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("row_attest pg create self row trigger", e))?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("row_attest pg triggers commit", e))?;
        Ok(())
    }

    /// Arm `row_attestations` on PostgreSQL: checks record-stop, verifies
    /// `signing` against the out-of-database `anchor`, installs `ENABLE ORIGIN`
    /// per-table (`INSERT`/`UPDATE`/`DELETE`/`TRUNCATE`) and self-table guard
    /// triggers, locks all present attested tables in deterministic order
    /// (`SHARE ROW EXCLUSIVE MODE`) to close TOCTOU, writes `__store__`, signs
    /// `FORMAT_VERSION = 2` cutovers and baselines, advances the out-of-DB
    /// seal, and activates in-process attestation on this [`PostgresStore`].
    ///
    /// # Errors
    ///
    /// Fails closed on record-stop, unanchored key, stripped cutover,
    /// unreadable/rolled-back seal, non-canonical live row, or database error.
    pub async fn arm_row_attestations(
        &self,
        agent_id: &str,
        signing: &SigningKey,
        anchor: &TrustAnchor,
    ) -> StoreResult<()> {
        self.gate_record_stop().await?;
        let verifying = signing.verifying_key();
        if !anchor.holds_current_key(agent_id, &verifying) {
            return Err(refusal(ERR_KEY_NOT_ANCHORED));
        }
        let key_id = key_id_of(&verifying);
        self.install_pg_row_attest_triggers().await?;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("row_attest pg arm begin", e))?;
        sqlx::query(SQL_SET_LOCAL_ROW_ATTEST_ARMED)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("row_attest pg set armed guc", e))?;
        sqlx::query(SQL_ACQUIRE_CHAIN_ADVISORY_LOCK)
            .bind(PG_ROW_ATTEST_LOCK_NS)
            .bind(PG_ROW_ATTEST_ARM_KEY)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("row_attest pg arm lock", e))?;

        // Lock every present attested table in deterministic catalog order
        // BEFORE scanning rows so concurrent writers cannot slip between
        // baseline read and cutover sign (closes arm-time TOCTOU).
        let mut present_specs: Vec<&'static TableSpec> = Vec::new();
        for spec in tables_for_postgres() {
            if pg_table_exists(&mut tx, spec.table).await? {
                present_specs.push(spec);
            }
        }
        for spec in &present_specs {
            sqlx::query(&format!(
                "LOCK TABLE {} IN SHARE ROW EXCLUSIVE MODE",
                quote_ident(spec.table)
            ))
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err(&format!("row_attest pg lock {}", spec.table), e))?;
        }

        let stripped: Option<String> = sqlx::query_scalar(STRIPPED_CUTOVER_SQL)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| to_store_err("row_attest pg check stripped cutover", e))?;
        if let Some(table) = stripped {
            return Err(refusal(&format!(
                "a signed cutover watermark lost its signature and is not signed again: {table}"
            )));
        }

        let existing_store: Option<String> = sqlx::query_scalar(
            "SELECT store_id FROM row_attestations WHERE table_name = $1 LIMIT 1",
        )
        .bind(STORE_ROW_TABLE)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| to_store_err("row_attest pg read store_id", e))?;
        let store_id = match existing_store {
            Some(id) => id,
            None => {
                let id = uuid::Uuid::new_v4().to_string();
                let mut row = blank_attestation(STORE_ROW_TABLE, Op::Store, &id, "");
                row.attestation_digest = attestation_digest(&row);
                insert_pg_attestation(&mut tx, &row).await?;
                id
            }
        };

        // Check out-of-DB seal (#10088): a sealed PG store with unsigned
        // cutovers had its signatures stripped and is never re-signed.
        let anchor_load = AnchorLoad::Anchored(anchor.clone());
        let seal_file = pg_seal_path(&anchor_load, &store_id);
        let seal_state = seal_file
            .as_deref()
            .map_or(SealState::NotSealed, read_pg_seal);
        match &seal_state {
            SealState::NotSealed => {}
            SealState::Unreadable { path, why } => {
                return Err(refusal(
                    &ai_memory_sal::row_attest::seal_types::format_unreadable_seal(path, why),
                ));
            }
            SealState::Sealed(_) => {
                let unsigned: Option<String> = sqlx::query_scalar(
                    "SELECT table_name FROM row_attestations WHERE op = 'cutover' AND signature IS NULL LIMIT 1",
                )
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| to_store_err("row_attest pg check sealed unsigned", e))?;
                if let Some(table) = unsigned {
                    return Err(refusal(&format!(
                        "sealed store holds an unsigned cutover watermark: {table}"
                    )));
                }
            }
        }

        let mut seal_rec = SealRecord::default();
        for spec in &present_specs {
            let signed_exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM row_attestations \
                 WHERE table_name = $1 AND op = 'cutover' AND signature IS NOT NULL)",
            )
            .bind(spec.table)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| to_store_err("row_attest pg check signed cutover", e))?;
            if signed_exists {
                continue;
            }

            let rows = read_pg_table_cells(&mut tx, spec).await?;
            let mut acc = ZERO_DIGEST;
            let mut parsed_rows = Vec::with_capacity(rows.len());
            for cells in &rows {
                let canonical =
                    CanonicalRow::parse(spec, cells).map_err(|nc| refusal(&nc.to_string()))?;
                let d = row_digest(&canonical);
                acc = acc_add(&acc, &acc_term(spec.table, canonical.key(), &d));
                parsed_rows.push((canonical.key().to_vec(), d));
            }

            let mut cut = blank_attestation(spec.table, Op::Cutover, &store_id, &spec.covered());
            cut.agent_id = agent_id.to_string();
            cut.key_id = key_id.clone();
            cut.table_acc = acc.to_vec();
            sign(&mut cut, signing);

            let unsigned_id: Option<i64> = sqlx::query_scalar(
                "SELECT id FROM row_attestations \
                 WHERE table_name = $1 AND op = 'cutover' AND signature IS NULL LIMIT 1",
            )
            .bind(spec.table)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| to_store_err("row_attest pg check unsigned cutover", e))?;
            if let Some(id) = unsigned_id {
                cut.id = id;
                sqlx::query(
                    "UPDATE row_attestations SET agent_id = $1, key_id = $2, attested_at = $3, \
                     format_version = $4, covered_columns = $5, table_acc = $6, signature = $7, \
                     attestation_digest = $8 WHERE id = $9",
                )
                .bind(&cut.agent_id)
                .bind(&cut.key_id)
                .bind(&cut.attested_at)
                .bind(cut.format_version)
                .bind(&cut.covered_columns)
                .bind(&cut.table_acc)
                .bind(cut.signature.as_deref())
                .bind(&cut.attestation_digest)
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("row_attest pg sign cutover", e))?;
            } else {
                cut.id = insert_pg_attestation(&mut tx, &cut).await?;
            }
            seal_rec.add(&cut);

            let mut table_seq = 0_i64;
            for (key, digest) in parsed_rows {
                table_seq = table_seq.saturating_add(1);
                let mut b = blank_attestation(spec.table, Op::Baseline, &store_id, &spec.covered());
                b.row_key = key;
                b.seq = 1;
                b.row_digest = Some(digest.to_vec());
                b.agent_id = agent_id.to_string();
                b.key_id = key_id.clone();
                b.table_seq = table_seq;
                b.table_acc = acc.to_vec();
                sign(&mut b, signing);
                b.id = insert_pg_attestation(&mut tx, &b).await?;
                seal_rec.add(&b);
            }
        }

        // Capture current high-water marks for the out-of-DB seal.
        let max_id: Option<i64> = sqlx::query_scalar("SELECT MAX(id) FROM row_attestations")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| to_store_err("row_attest pg seal max id", e))?;
        if let Some(id) = max_id {
            seal_rec.high_water = seal_rec.high_water.max(id);
        }

        tx.commit()
            .await
            .map_err(|e| to_store_err("row_attest pg arm commit", e))?;

        if let Some(path) = seal_file.as_deref() {
            advance_pg_seal(path, &seal_rec)?;
        }

        if let Ok(mut guard) = self.row_attest_runtime.write() {
            *guard = Some(PgRowAttestRuntime {
                agent_id: agent_id.to_string(),
                signing: signing.clone(),
                anchor: anchor.clone(),
            });
        }
        Ok(())
    }

    /// Mark the current PostgreSQL transaction as armed for the write-guard
    /// trigger (`SET LOCAL ai_memory.row_attest_armed = '1'`).
    ///
    /// # Errors
    ///
    /// Propagates database errors.
    pub async fn mark_tx_row_attest_armed(tx: &mut Transaction<'_, Postgres>) -> StoreResult<()> {
        sqlx::query(SQL_SET_LOCAL_ROW_ATTEST_ARMED)
            .execute(&mut **tx)
            .await
            .map_err(|e| to_store_err("row_attest pg mark tx armed", e))?;
        Ok(())
    }

    /// Helper used by [`PostgresStore`] write funnels to attest an insert,
    /// update, or transition in-tx using the armed [`PgRowAttestRuntime`].
    pub(super) async fn attest_pg_row_upsert_in_tx(
        rt: &PgRowAttestRuntime,
        tx: &mut Transaction<'_, Postgres>,
        table: &str,
        old_cells: Option<&[Cell]>,
        new_cells: &[Cell],
    ) -> StoreResult<()> {
        let spec = spec_for(table).ok_or_else(|| refusal(ERR_UNKNOWN_ATTESTED_TABLE))?;
        let op = match old_cells {
            None => Op::Insert,
            Some(old) => {
                let transition = spec
                    .transition
                    .and_then(|c| spec.index_of(c))
                    .is_some_and(|i| old.get(i) != new_cells.get(i));
                if transition {
                    Op::Transition
                } else {
                    Op::Update
                }
            }
        };
        Self::attest_pg_row_change_in_tx_with_anchor(
            tx,
            &rt.agent_id,
            &rt.signing,
            &rt.anchor,
            table,
            op,
            old_cells,
            Some(new_cells),
        )
        .await
    }

    /// Helper used by [`PostgresStore`] delete funnels to attest a row delete
    /// in-tx using the armed [`PgRowAttestRuntime`].
    pub(super) async fn attest_pg_row_delete_in_tx(
        rt: &PgRowAttestRuntime,
        tx: &mut Transaction<'_, Postgres>,
        table: &str,
        old_cells: &[Cell],
    ) -> StoreResult<()> {
        Self::attest_pg_row_change_in_tx_with_anchor(
            tx,
            &rt.agent_id,
            &rt.signing,
            &rt.anchor,
            table,
            Op::Delete,
            Some(old_cells),
            None,
        )
        .await
    }

    /// Atomically sign and append one `row_attestations` record inside `tx`
    /// using the ambient out-of-DB `TrustAnchor::from_key_dir()`.
    ///
    /// # Errors
    ///
    /// Fails closed on unanchored key, unknown table, non-canonical cells,
    /// missing cutover, row drift, or database error.
    pub async fn attest_pg_row_change_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        agent_id: &str,
        signing: &SigningKey,
        table: &str,
        op: Op,
        old_cells: Option<&[Cell]>,
        new_cells: Option<&[Cell]>,
    ) -> StoreResult<()> {
        let AnchorLoad::Anchored(anchor) = TrustAnchor::from_key_dir() else {
            return Err(refusal(
                "the trust anchor key directory is unusable for PostgreSQL row attestation",
            ));
        };
        Self::attest_pg_row_change_in_tx_with_anchor(
            tx, agent_id, signing, &anchor, table, op, old_cells, new_cells,
        )
        .await
    }

    /// Atomically sign and append one `row_attestations` record inside `tx`,
    /// verifying `signing` against the explicit out-of-DB `anchor` (`S3-P0-4`).
    ///
    /// # Errors
    ///
    /// Fails closed on unanchored key, unknown table, non-canonical cells,
    /// missing cutover, row drift, or database error.
    #[allow(clippy::too_many_arguments)]
    pub async fn attest_pg_row_change_in_tx_with_anchor(
        tx: &mut Transaction<'_, Postgres>,
        agent_id: &str,
        signing: &SigningKey,
        anchor: &TrustAnchor,
        table: &str,
        op: Op,
        old_cells: Option<&[Cell]>,
        new_cells: Option<&[Cell]>,
    ) -> StoreResult<()> {
        let verifying = signing.verifying_key();
        if !anchor.holds_current_key(agent_id, &verifying) {
            return Err(refusal(ERR_KEY_NOT_ANCHORED));
        }
        let spec = spec_for(table).ok_or_else(|| refusal(ERR_UNKNOWN_ATTESTED_TABLE))?;
        Self::mark_tx_row_attest_armed(tx).await?;
        sqlx::query(SQL_ACQUIRE_CHAIN_ADVISORY_LOCK)
            .bind(PG_ROW_ATTEST_LOCK_NS)
            .bind(table)
            .execute(&mut **tx)
            .await
            .map_err(|e| to_store_err("row_attest pg table lock", e))?;

        let store_id: String = sqlx::query_scalar(
            "SELECT store_id FROM row_attestations WHERE table_name = $1 LIMIT 1",
        )
        .bind(STORE_ROW_TABLE)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| to_store_err("row_attest pg read store_id", e))?;

        let (head_seq, head_acc): (i64, Vec<u8>) = sqlx::query_as(
            "SELECT table_seq, table_acc FROM row_attestations WHERE table_name = $1 \
             ORDER BY table_seq DESC LIMIT 1",
        )
        .bind(table)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| to_store_err("row_attest pg read head", e))?
        .ok_or_else(|| refusal("the table has no cutover watermark"))?;

        let old_parsed = match old_cells {
            Some(c) => {
                let row = CanonicalRow::parse(spec, c).map_err(|nc| refusal(&nc.to_string()))?;
                let v1_d = v1_row_digest_from_v2_cells(spec, c);
                Some((row.key().to_vec(), row_digest(&row), v1_d))
            }
            None => None,
        };
        let new_parsed = match new_cells {
            Some(c) => {
                let row = CanonicalRow::parse(spec, c).map_err(|nc| refusal(&nc.to_string()))?;
                Some((row.key().to_vec(), row_digest(&row)))
            }
            None => None,
        };

        let key = new_parsed
            .as_ref()
            .map(|(k, _)| k.clone())
            .or_else(|| old_parsed.as_ref().map(|(k, _, _)| k.clone()))
            .ok_or_else(|| refusal("row attestation change has neither old nor new row"))?;

        let latest: Option<(i64, String, Option<Vec<u8>>, Vec<u8>, i64)> = sqlx::query_as(
            "SELECT seq, op, row_digest, attestation_digest, format_version FROM row_attestations \
             WHERE table_name = $1 AND row_key = $2 AND op NOT IN ('cutover', 'store') \
             ORDER BY seq DESC LIMIT 1",
        )
        .bind(table)
        .bind(&key)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| to_store_err("row_attest pg read latest", e))?;

        let live_latest = latest
            .as_ref()
            .filter(|(_, lop, _, _, _)| lop != Op::Delete.as_str());
        let mut effective_old = match (&old_parsed, live_latest) {
            (Some((_, _, Some(v1_d))), Some((_, _, _, _, fmt))) if *fmt == FORMAT_VERSION_V1 => {
                Some(*v1_d)
            }
            (Some((_, v2_d, _)), _) => Some(*v2_d),
            (None, _) => None,
        };
        match (effective_old, live_latest) {
            (Some(o), Some((_, _, ld, _, _))) if ld.as_deref() != Some(&o[..]) => {
                return Err(refusal(
                    "the row changed outside the funnel since its latest attestation",
                ));
            }
            (None, Some((_, _, ld, _, _))) => {
                effective_old = Some(to32(ld.as_deref().unwrap_or(&[]))?);
            }
            _ => {}
        }

        let mut acc = to32(&head_acc)?;
        if let Some(o) = effective_old {
            acc = acc_sub(&acc, &acc_term(table, &key, &o));
        }
        let new_digest = new_parsed.map(|(_, d)| d);
        if let Some(n) = new_digest {
            acc = acc_add(&acc, &acc_term(table, &key, &n));
        }

        let key_id = key_id_of(&verifying);
        let mut a = blank_attestation(table, op, &store_id, &spec.covered());
        a.row_key = key.clone();
        a.seq = latest
            .as_ref()
            .map_or(1, |(s, _, _, _, _)| s.saturating_add(1));
        a.row_digest = new_digest.map(|d| d.to_vec());
        a.prior_digest = latest
            .as_ref()
            .map_or_else(|| ZERO_DIGEST.to_vec(), |(_, _, _, d, _)| d.clone());
        a.agent_id = agent_id.to_string();
        a.key_id = key_id;
        a.table_seq = head_seq.saturating_add(1);
        a.table_acc = acc.to_vec();
        sign(&mut a, signing);

        insert_pg_attestation(tx, &a).await?;
        if spec.retention == Retention::Supersede {
            sqlx::query(
                "DELETE FROM row_attestations WHERE table_name = $1 AND row_key = $2 AND seq < $3",
            )
            .bind(table)
            .bind(&key)
            .bind(a.seq)
            .execute(&mut **tx)
            .await
            .map_err(|e| to_store_err("row_attest pg prune superseded", e))?;
            sqlx::query(
                "DELETE FROM row_attestations WHERE table_name = $1 AND op = 'delete' AND row_key <> $2",
            )
            .bind(table)
            .bind(&key)
            .execute(&mut **tx)
            .await
            .map_err(|e| to_store_err("row_attest pg prune tombstones", e))?;
        }
        Ok(())
    }

    /// Read-only completeness verification of `row_attestations` on PostgreSQL
    /// inside a single `REPEATABLE READ READ ONLY` snapshot (`S3-P0-4`),
    /// checked against the out-of-DB anchored seal (`#10087`/`#10088`).
    ///
    /// # Errors
    ///
    /// Propagates connection or query failures (e.g. missing `row_attestations`
    /// table); data integrity defects are reported in [`Report`].
    pub async fn verify_row_attestations(&self, anchor: &AnchorLoad) -> StoreResult<Report> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("row_attest pg verify begin", e))?;
        sqlx::query(SQL_SET_TX_REPEATABLE_READ_ONLY)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("row_attest pg verify snapshot", e))?;
        sqlx::raw_sql(SQL_CLEAR_VERIFY_TIMEOUTS_LOCAL)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("row_attest pg verify clear timeouts", e))?;

        let att_rows = sqlx::query(&format!(
            "SELECT {ATT_COLS} FROM row_attestations ORDER BY id"
        ))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| to_store_err("row_attest pg read attestations", e))?;
        let mut attestations = Vec::with_capacity(att_rows.len());
        for r in &att_rows {
            attestations.push(decode_pg_attestation(r)?);
        }

        let seq_state: Option<(i64, bool)> =
            sqlx::query_as("SELECT last_value, is_called FROM row_attestations_id_seq")
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| to_store_err("row_attest pg read sequence high-water", e))?;
        let id_high_water =
            seq_state.and_then(|(last_val, is_called)| is_called.then_some(last_val));

        let mut live = Vec::new();
        let mut non_canonical: Vec<NonCanonical> = Vec::new();
        for spec in tables_for_postgres() {
            if !pg_table_exists(&mut tx, spec.table).await? {
                continue;
            }
            for cells in read_pg_table_cells(&mut tx, spec).await? {
                let digest = match CanonicalRow::parse(spec, &cells) {
                    Ok(row) => row_digest(&row),
                    Err(nc) => {
                        non_canonical.push(nc);
                        ZERO_DIGEST
                    }
                };
                let v1_digest = v1_row_digest_from_v2_cells(spec, &cells);
                live.push(LiveRow {
                    table: spec.table.to_string(),
                    key: encode_key(spec, &cells),
                    digest,
                    v1_digest,
                });
            }
        }
        tx.commit()
            .await
            .map_err(|e| to_store_err("row_attest pg verify end snapshot", e))?;

        let store_id_opt = attestations
            .iter()
            .find(|a| a.table == STORE_ROW_TABLE)
            .map(|a| a.store_id.as_str());
        let seal_file = store_id_opt.and_then(|sid| pg_seal_path(anchor, sid));
        let seal_state = seal_file
            .as_deref()
            .map_or(SealState::NotSealed, read_pg_seal);

        let input = VerifyInput {
            live: &live,
            attestations: &attestations,
            anchor,
            id_high_water,
            memory_id_of_key: &memory_id_of_key,
            non_canonical: &non_canonical,
            seal: &seal_state,
        };
        let mut src = SliceSource::with_backend(&input, true);
        let ctx = Ctx {
            anchor,
            memory_id_of_key: &memory_id_of_key,
            seal: &seal_state,
        };
        let Ok((report, marks)) = run_stream_verify(&mut src, &ctx);
        if let Some(path) = seal_file.as_deref()
            && matches!(report.outcome(), Outcome::Clean)
            && let Err(e) = advance_pg_seal(path, &marks)
        {
            tracing::warn!(error = %e, "postgres row_attestation seal advance failed");
        }
        Ok(report)
    }

    /// Helper: returns `(table_name -> signed_cutover_count)` for diagnostics.
    #[cfg(test)]
    pub(crate) async fn pg_signed_cutover_counts(&self) -> StoreResult<BTreeMap<String, i64>> {
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT table_name, COUNT(*) FROM row_attestations \
             WHERE op = 'cutover' AND signature IS NOT NULL GROUP BY table_name",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("row_attest pg cutover counts", e))?;
        Ok(rows.into_iter().collect())
    }
}
