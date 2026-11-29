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

use crate::portability::atom_columns::{
    parent_present_sql, reason_atom_of_absent, reason_atomised_into_range, reason_row_absent,
};
use crate::portability::dto::AtomColumnsDto;
use crate::store::postgres::to_store_err;
use crate::store::{StoreError, StoreResult};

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
        .map_err(|e| to_store_err("read_atom_columns", e))?;
        let Some(row) = row else { continue };
        let entry = AtomColumnsDto {
            id: id.clone(),
            atomised_into: row
                .try_get("atomised_into")
                .map_err(|e| to_store_err("read_atom_columns decode", e))?,
            atom_of: row
                .try_get("atom_of")
                .map_err(|e| to_store_err("read_atom_columns decode", e))?,
            mentioned_entity_id: row
                .try_get("mentioned_entity_id")
                .map_err(|e| to_store_err("read_atom_columns decode", e))?,
            kind_provenance: row
                .try_get("kind_provenance")
                .map_err(|e| to_store_err("read_atom_columns decode", e))?,
        };
        if !entry.is_all_null() {
            out.push(entry);
        }
    }
    Ok(out)
}

/// Write every entry in ONE transaction, or none. A missing row or a missing
/// `atom_of` parent refuses the whole call ([`StoreError::InvalidInput`] with
/// the exact reason) and the transaction rolls back on drop.
///
/// # Errors
///
/// [`StoreError::InvalidInput`] on a refusal, otherwise the backend error.
pub(crate) async fn apply(pool: &PgPool, entries: &[AtomColumnsDto]) -> StoreResult<usize> {
    if entries.is_empty() {
        return Ok(0);
    }
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| to_store_err("apply_atom_columns begin", e))?;
    let mut applied = 0usize;
    for e in entries {
        let atomised_into = match e.atomised_into {
            None => None,
            Some(v) => Some(i32::try_from(v).map_err(|_| StoreError::InvalidInput {
                detail: reason_atomised_into_range(&e.id, v),
            })?),
        };
        if let Some(target) = e.atom_of.as_deref() {
            // #10411 F3b — the shared rule: present only when visible.
            let present = sqlx::query(&parent_present_sql("$1"))
                .bind(target)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|err| to_store_err("apply_atom_columns parent", err))?
                .is_some();
            if !present {
                return Err(StoreError::InvalidInput {
                    detail: reason_atom_of_absent(&e.id, target),
                });
            }
        }
        let changed = sqlx::query(
            "UPDATE memories SET atomised_into = $2, atom_of = $3, \
             mentioned_entity_id = $4, \
             kind_provenance = $5 WHERE id = $1",
        )
        .bind(&e.id)
        .bind(atomised_into)
        .bind(e.atom_of.as_deref())
        .bind(e.mentioned_entity_id.as_deref())
        .bind(e.kind_provenance.as_deref())
        .execute(&mut *tx)
        .await
        .map_err(|err| to_store_err("apply_atom_columns update", err))?
        .rows_affected();
        if changed == 0 {
            return Err(StoreError::InvalidInput {
                detail: reason_row_absent(&e.id),
            });
        }
        applied += 1;
    }
    tx.commit()
        .await
        .map_err(|e| to_store_err("apply_atom_columns commit", e))?;
    Ok(applied)
}
