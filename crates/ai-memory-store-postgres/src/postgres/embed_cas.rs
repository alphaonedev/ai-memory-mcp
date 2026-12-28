// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8907 — compare-and-set vector write for re-embed after content updates
//! (I-1 of NOTICE-FIX-9284-r1). Own submodule so `src/store/postgres.rs` stays
//! within its `qual_10` module-size ceiling.

use sqlx::Row as _;

use super::{PostgresStore, to_store_err};
use ai_memory_sal::{StoreError, StoreResult};

impl PostgresStore {
    /// Column name for the optional encrypted envelope on `memories`.
    const COL_ENCRYPTED_ENVELOPE: &str = "encrypted_envelope";
    /// Operation label for [`Self::read_document_snapshot`].
    const OP_READ_DOCUMENT_SNAPSHOT: &str = "read_document_snapshot";

    /// The stored document bytes of row `id` (`None` when absent or not
    /// recall-visible).
    ///
    /// # Errors
    /// The database error.
    pub async fn read_document_snapshot(
        &self,
        id: &str,
    ) -> StoreResult<Option<ai_memory_sal::sal_embed::DocumentSnapshot>> {
        let sql = format!(
            "SELECT title, content, encrypted_envelope FROM memories \
             WHERE id = $1 {}",
            ai_memory_core::models::lifecycle_visible_clause("")
        );
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err(Self::OP_READ_DOCUMENT_SNAPSHOT, e))?;
        row.map(|r| {
            Ok(ai_memory_sal::sal_embed::DocumentSnapshot {
                title: r.try_get("title")?,
                content: r.try_get("content")?,
                envelope: r.try_get(Self::COL_ENCRYPTED_ENVELOPE)?,
            })
        })
        .transpose()
        .map_err(|e: sqlx::Error| to_store_err(Self::OP_READ_DOCUMENT_SNAPSHOT, e))
    }

    /// ONE statement: the vector and its space land only while row `id`
    /// still holds `expected`. Returns the rows affected; `0` means another
    /// writer moved the document on and nothing was written.
    ///
    /// # Errors
    /// The record-stop gate, an empty vector or space (#3085), or the
    /// database error.
    pub async fn update_embedding_if_document(
        &self,
        id: &str,
        embedding: &[f32],
        space: &str,
        expected: &ai_memory_sal::sal_embed::DocumentSnapshot,
    ) -> StoreResult<u64> {
        self.gate_record_stop().await?;
        if embedding.is_empty() {
            return Err(StoreError::InvalidInput {
                detail: "update_embedding_if_document: a conditional write needs a vector (#8907)"
                    .to_string(),
            });
        }
        ai_memory_sal::reject_unattributed_space(
            ai_memory_sal::sal_embed::OP_UPDATE_EMBEDDING_IF_DOCUMENT,
            space,
        )?;
        // APPEND-ONLY-SANCTIONED (#1823 G6): #8907 CAS re-embed updates derived
        // vector columns (embedding, embedding_space) only when title, content,
        // and encrypted_envelope still match the snapshot that was embedded.
        if self.row_attest_runtime().is_some() {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("update_embedding_if_document begin", e))?;
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let done = sqlx::query(
                "UPDATE memories SET embedding = $2, embedding_space = $3 WHERE id = $1 \
                 AND title = $4 AND content = $5 AND encrypted_envelope IS NOT DISTINCT FROM $6",
            )
            .bind(id)
            .bind(pgvector::Vector::from(embedding.to_vec()))
            .bind(space)
            .bind(&expected.title)
            .bind(&expected.content)
            .bind(expected.envelope.as_deref())
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                to_store_err(ai_memory_sal::sal_embed::OP_UPDATE_EMBEDDING_IF_DOCUMENT, e)
            })?;
            tx.commit()
                .await
                .map_err(|e| to_store_err("update_embedding_if_document commit", e))?;
            return Ok(done.rows_affected());
        }
        let done = sqlx::query(
            "UPDATE memories SET embedding = $2, embedding_space = $3 WHERE id = $1 \
             AND title = $4 AND content = $5 AND encrypted_envelope IS NOT DISTINCT FROM $6",
        )
        .bind(id)
        .bind(pgvector::Vector::from(embedding.to_vec()))
        .bind(space)
        .bind(&expected.title)
        .bind(&expected.content)
        .bind(expected.envelope.as_deref())
        .execute(&self.pool)
        .await
        .map_err(|e| to_store_err(ai_memory_sal::sal_embed::OP_UPDATE_EMBEDDING_IF_DOCUMENT, e))?;
        Ok(done.rows_affected())
    }
}
