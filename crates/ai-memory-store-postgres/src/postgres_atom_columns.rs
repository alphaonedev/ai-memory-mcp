// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10034 — postgres half of the `memory_atom_columns[]` restore sidecar.
//!
//! Hosted beside `src/store/postgres.rs` (QUAL-10 ceiling) as free functions
//! over a `PgPool`, the [`crate::store::postgres_export_page`] pattern. The
//! `SQLite` half is [`crate::portability::atom_columns`]; the reason texts are
//! shared so both backends refuse with the same words.
//!
//! `atomised_into` is `INTEGER` on postgres and the wire type is `i64`
//! (`ArchivedMemoryDto` parity, vote A-1): a value outside `i32` refuses the
//! whole apply with an exact reason rather than truncating.

use sqlx::{PgPool, Row};

use crate::postgres::to_store_err;
use ai_memory_sal::sal_portability::atom_columns_pure::{
    parent_present_sql, parent_state_sql, reason_atomised_into_range, reason_row_absent,
    record_absent, state_label,
};
use ai_memory_sal::sal_portability_dto::{AtomColumnsApplied, AtomColumnsDto};
use ai_memory_sal::{StoreError, StoreResult};

const OP_READ_ATOM_COLUMNS_DECODE: &str = "read_atom_columns decode";
const COL_KIND_PROVENANCE: &str = "kind_provenance";

/// Read the four columns of the live rows `ids` names, in `ids` order. Absent
/// rows and rows whose four columns are all NULL get no entry (vote A-2).
///
/// # Errors
///
/// The backend error, as [`StoreError`].
pub(crate) async fn read(pool: &PgPool, ids: &[String]) -> StoreResult<Vec<AtomColumnsDto>> {
    let mut out = Vec::new();
    for id in ids {
        let row = sqlx::query(
            "SELECT atomised_into::BIGINT AS atomised_into, atom_of, \
             mentioned_entity_id, kind_provenance FROM memories WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| to_store_err(ai_memory_sal::OP_READ_ATOM_COLUMNS, e))?;
        let Some(row) = row else { continue };
        let entry = AtomColumnsDto {
            id: id.clone(),
            atomised_into: row
                .try_get(ai_memory_core::models::field_names::ATOMISED_INTO)
                .map_err(|e| to_store_err(OP_READ_ATOM_COLUMNS_DECODE, e))?,
            atom_of: row
                .try_get("atom_of")
                .map_err(|e| to_store_err(OP_READ_ATOM_COLUMNS_DECODE, e))?,
            mentioned_entity_id: row
                .try_get(ai_memory_core::models::field_names::MENTIONED_ENTITY_ID)
                .map_err(|e| to_store_err(OP_READ_ATOM_COLUMNS_DECODE, e))?,
            kind_provenance: row
                .try_get(COL_KIND_PROVENANCE)
                .map_err(|e| to_store_err(OP_READ_ATOM_COLUMNS_DECODE, e))?,
        };
        if !entry.is_all_null() {
            out.push(entry);
        }
    }
    Ok(out)
}

/// Whether the live row `id` has all four atomisation columns NULL (or is absent),
/// checked on a caller-provided executor (such as an open import transaction /
/// savepoint for #10400).
pub(crate) async fn read_all_null_on<'e, E>(executor: E, id: &str) -> StoreResult<bool>
where
    E: sqlx::PgExecutor<'e>,
{
    let row = sqlx::query(
        "SELECT atomised_into::BIGINT AS atomised_into, atom_of, \
         mentioned_entity_id, kind_provenance FROM memories WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(executor)
    .await
    .map_err(|e| to_store_err(ai_memory_sal::OP_READ_ATOM_COLUMNS, e))?;
    let Some(row) = row else {
        return Ok(true);
    };
    let entry = AtomColumnsDto {
        id: id.to_string(),
        atomised_into: row
            .try_get(ai_memory_core::models::field_names::ATOMISED_INTO)
            .map_err(|e| to_store_err(OP_READ_ATOM_COLUMNS_DECODE, e))?,
        atom_of: row
            .try_get("atom_of")
            .map_err(|e| to_store_err(OP_READ_ATOM_COLUMNS_DECODE, e))?,
        mentioned_entity_id: row
            .try_get(ai_memory_core::models::field_names::MENTIONED_ENTITY_ID)
            .map_err(|e| to_store_err(OP_READ_ATOM_COLUMNS_DECODE, e))?,
        kind_provenance: row
            .try_get(COL_KIND_PROVENANCE)
            .map_err(|e| to_store_err(OP_READ_ATOM_COLUMNS_DECODE, e))?,
    };
    Ok(entry.is_all_null())
}

/// Write every entry on a caller-owned transaction (#10400). A missing row
/// refuses the whole call ([`StoreError::InvalidInput`] with the exact reason)
/// so the caller's transaction rolls back on drop. #10411 F1 (3-agent vote
/// (71472661)): an entry whose `atom_of` parent is not recall-visible is
/// written with `atom_of` NULL, its other three columns intact, and is counted
/// and named in the outcome, with the same rule and words as the `SQLite` apply.
///
/// # Errors
///
/// [`StoreError::InvalidInput`] on a refusal, otherwise the backend error.
pub(crate) async fn apply_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    entries: &[AtomColumnsDto],
) -> StoreResult<AtomColumnsApplied> {
    let mut out = AtomColumnsApplied::default();
    if entries.is_empty() {
        return Ok(out);
    }
    for e in entries {
        let atomised_into = match e.atomised_into {
            None => None,
            Some(v) => Some(i32::try_from(v).map_err(|_| StoreError::InvalidInput {
                detail: reason_atomised_into_range(&e.id, v),
            })?),
        };
        let mut atom_of = e.atom_of.as_deref();
        if let Some(target) = atom_of {
            // #10411 F3b — the shared rule: present only when visible.
            let present = sqlx::query(&parent_present_sql("$1"))
                .bind(target)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|err| to_store_err("apply_atom_columns parent", err))?
                .is_some();
            if !present {
                let found: Option<String> = sqlx::query_scalar(&parent_state_sql("$1"))
                    .bind(target)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(|err| to_store_err("apply_atom_columns parent state", err))?;
                record_absent(
                    &mut out.parents_absent,
                    &e.id,
                    target,
                    found.as_deref().map(state_label),
                );
                atom_of = None;
            }
        }
        let changed = sqlx::query(
            "UPDATE memories SET atomised_into = $2, atom_of = $3, \
             mentioned_entity_id = $4, \
             kind_provenance = $5 WHERE id = $1",
        )
        .bind(&e.id)
        .bind(atomised_into)
        .bind(atom_of)
        .bind(e.mentioned_entity_id.as_deref())
        .bind(e.kind_provenance.as_deref())
        .execute(&mut **tx)
        .await
        .map_err(|err| to_store_err("apply_atom_columns update", err))?
        .rows_affected();
        if changed == 0 {
            return Err(StoreError::InvalidInput {
                detail: reason_row_absent(&e.id),
            });
        }
        out.applied = out.applied.saturating_add(1);
    }
    Ok(out)
}

/// Write every entry in ONE transaction, or none. A missing row refuses the
/// whole call ([`StoreError::InvalidInput`] with the exact reason) and the
/// transaction rolls back on drop.
///
/// # Errors
///
/// [`StoreError::InvalidInput`] on a refusal, otherwise the backend error.
pub(crate) async fn apply(
    pool: &PgPool,
    entries: &[AtomColumnsDto],
    ra_rt: Option<&crate::postgres::row_attest_pg::PgRowAttestRuntime>,
) -> StoreResult<AtomColumnsApplied> {
    if entries.is_empty() {
        return Ok(AtomColumnsApplied::default());
    }
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| to_store_err("apply_atom_columns begin", e))?;
    let ids: Vec<String> = entries.iter().map(|e| e.id.clone()).collect();
    let ra_before = if ra_rt.is_some() {
        crate::postgres::PostgresStore::mark_tx_row_attest_armed(&mut tx).await?;
        crate::postgres::row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
            &mut tx,
            ai_memory_sal::row_attest::TABLE_MEMORIES,
            "id",
            &ids,
        )
        .await?
    } else {
        Vec::new()
    };
    let out = apply_in_tx(&mut tx, entries).await?;
    if let Some(rt) = ra_rt {
        let ra_after = crate::postgres::row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
            &mut tx,
            ai_memory_sal::row_attest::TABLE_MEMORIES,
            "id",
            &ids,
        )
        .await?;
        crate::postgres::row_attest_pg_helpers::attest_pg_diff_in_tx(
            rt,
            &mut tx,
            ai_memory_sal::row_attest::TABLE_MEMORIES,
            ra_before,
            ra_after,
        )
        .await?;
    }
    tx.commit()
        .await
        .map_err(|e| to_store_err("apply_atom_columns commit", e))?;
    Ok(out)
}
