// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10521` / H-7 — Transactional PostgreSQL `re-seal` helper enforcing
//! record-stop gating (`gate_record_stop`), row-level `FOR UPDATE` locking,
//! and `#10040` / `S3-P0-4` row attestation (`mark_tx_row_attest_armed` +
//! `attest_pg_text_pk_after_in_tx`) in a single ACID transaction.

use ai_memory_sal::row_attest::{TABLE_ARCHIVED_MEMORIES, TABLE_MEMORIES};
use ai_memory_sal::{StoreError, StoreResult};

use super::row_attest_pg::read_pg_row_by_text_pk_in_tx;
use super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx;
use super::{PostgresStore, to_store_err};

/// Action decided by the caller's envelope classifier/re-sealer callback for
/// each encrypted row scanned by [`PostgresStore::reseal_encrypted_envelopes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgReSealAction {
    /// Row is already Envelope v3 (`0x06`).
    AlreadyV3,
    /// Row is crypto-erased (`0x04`).
    SkippedErased,
    /// Row uses another envelope format (e.g. `0x05` scope envelope).
    SkippedOther,
    /// Row should be upgraded to the returned Envelope v3 (`0x06`) bytes.
    Reseal(Vec<u8>),
}

/// Counts returned by [`PostgresStore::reseal_encrypted_envelopes`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PgReSealCounts {
    pub scanned: u64,
    pub resealed: u64,
    pub already_v3: u64,
    pub skipped_erased: u64,
    pub skipped_other: u64,
}

impl PostgresStore {
    /// Re-seal encrypted rows across `memories` and `archived_memories` inside
    /// one PostgreSQL transaction with `FOR UPDATE` row locks, fail-closed
    /// record-stop gating, and in-tx `#10040` row re-attestation (`H-7`).
    ///
    /// # Errors
    /// Fails closed on active record-stop (when `!dry_run`), active
    /// `row_attestations` without an armed signer (when `!dry_run`), callback
    /// errors, or database errors (rolling back the transaction).
    pub async fn reseal_encrypted_envelopes<F>(
        &self,
        agent_filter: Option<&str>,
        dry_run: bool,
        mut reseal_row: F,
    ) -> StoreResult<PgReSealCounts>
    where
        F: FnMut(&str, &str, &str, &[u8]) -> Result<PgReSealAction, String>,
    {
        let pg_ra_rt = if dry_run {
            None
        } else {
            self.gate_record_stop().await?;
            let rt = self.row_attest_runtime();
            if rt.is_none() && self.is_row_attest_active().await? {
                return Err(StoreError::IntegrityFailed {
                    detail: "re-seal refused: PostgreSQL row_attestations is active on this store \
                             but no signing key is armed (configure AI_MEMORY_MCP_SIGNING_KEY_FILE)"
                        .to_string(),
                });
            }
            rt
        };

        let mut counts = PgReSealCounts::default();
        let mut tx = self
            .pool()
            .begin()
            .await
            .map_err(|e| to_store_err("begin PG re-seal tx", e))?;

        if !dry_run && pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
        }

        for table in [TABLE_MEMORIES, TABLE_ARCHIVED_MEMORIES] {
            let select_sql = format!(
                "SELECT id, metadata->>'agent_id', encrypted_envelope \
                 FROM {table} WHERE encrypted_envelope IS NOT NULL ORDER BY id FOR UPDATE"
            );
            let rows: Vec<(String, Option<String>, Vec<u8>)> = sqlx::query_as(&select_sql)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| to_store_err(&format!("scan {table} for re-seal"), e))?;

            for (id, owner_opt, env_bytes) in rows {
                let owner = owner_opt.unwrap_or_default();
                if let Some(filter) = agent_filter
                    && owner != filter
                {
                    continue;
                }
                counts.scanned += 1;
                match reseal_row(table, &id, &owner, &env_bytes) {
                    Ok(PgReSealAction::AlreadyV3) => counts.already_v3 += 1,
                    Ok(PgReSealAction::SkippedErased) => counts.skipped_erased += 1,
                    Ok(PgReSealAction::SkippedOther) => counts.skipped_other += 1,
                    Ok(PgReSealAction::Reseal(new_env)) => {
                        counts.resealed += 1;
                        if !dry_run {
                            let old_cells = if pg_ra_rt.is_some() {
                                read_pg_row_by_text_pk_in_tx(&mut tx, table, &[&id]).await?
                            } else {
                                None
                            };
                            let update_sql =
                                format!("UPDATE {table} SET encrypted_envelope = $1 WHERE id = $2");
                            sqlx::query(&update_sql)
                                .bind(&new_env)
                                .bind(&id)
                                .execute(&mut *tx)
                                .await
                                .map_err(|e| {
                                    to_store_err(&format!("update {table}.{id} re-seal"), e)
                                })?;
                            if let Some(ref rt) = pg_ra_rt {
                                attest_pg_text_pk_after_in_tx(
                                    rt,
                                    &mut tx,
                                    table,
                                    old_cells,
                                    &[&id],
                                )
                                .await?;
                            }
                        }
                    }
                    Err(msg) => {
                        let _ = tx.rollback().await;
                        return Err(StoreError::InvalidInput { detail: msg });
                    }
                }
            }
        }

        if dry_run {
            let _ = tx.rollback().await;
        } else {
            tx.commit()
                .await
                .map_err(|e| to_store_err("commit PG re-seal tx", e))?;
        }
        Ok(counts)
    }
}
