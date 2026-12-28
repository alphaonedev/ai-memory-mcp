// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #4208 — the evidence-bound route-OUT dequarantine-on-attest (postgres twin
//! of [`crate::storage::dequarantine_if_verified_unit`]).
//!
//! The row is read `FOR UPDATE` and released on the SAME transaction, and only
//! when the stored row shows the content of the unit this node verified
//! ([`crate::models::persisted_is_verified_unit`]). A verified unit that lost
//! the newer-wins merge leaves never-attested content on the row, so the
//! quarantine stays (fail closed); a concurrent writer cannot swap the content
//! between the check and the release.

use super::{PostgresStore, SQL_SELECT_MEMORY_ROW_BY_ID_FOR_UPDATE, to_store_err};
use ai_memory_core::models::{LifecycleState, Memory};
use ai_memory_sal::StoreResult;

impl PostgresStore {
    /// See the module doc. Returns `true` when a quarantine was cleared.
    ///
    /// # Errors
    /// A record-stop refusal, a read / decrypt failure (fail closed: the row
    /// stays quarantined) or the UPDATE error.
    pub(super) async fn dequarantine_verified_in_tx(
        &self,
        id: &str,
        verified_inbound: &Memory,
    ) -> StoreResult<bool> {
        self.gate_record_stop().await?;
        if ai_memory_core::models::dequarantine::disable_auto_dequarantine_enabled() {
            return Ok(false);
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("dequarantine_verified begin tx", e))?;
        let row = sqlx::query(&SQL_SELECT_MEMORY_ROW_BY_ID_FOR_UPDATE)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| to_store_err("dequarantine_verified read row", e))?;
        let Some(row) = row else {
            let _ = tx.rollback().await;
            return Ok(false);
        };
        let persisted = Self::row_to_memory(&row)?;
        if persisted.lifecycle_state != LifecycleState::Quarantined
            || ai_memory_core::models::dequarantine::is_peer_reputation_quarantined(&persisted)
            || !ai_memory_core::models::persisted_is_verified_unit(&persisted, verified_inbound)
        {
            let _ = tx.rollback().await;
            return Ok(false);
        }
        // `#10830` (`SEC-P1-7`) — preserve inbound contamination on release:
        // `Quarantined` with `metadata.contamination` transitions to
        // `Contaminated`, never `Open`.
        let target_state = if persisted
            .metadata
            .get(ai_memory_core::models::vocab::CONTAMINATION_METADATA_KEY)
            .is_some_and(|v| !v.is_null())
        {
            LifecycleState::Contaminated
        } else {
            LifecycleState::Open
        };
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_mem = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            super::row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                &[id],
            )
            .await?
        } else {
            None
        };
        let released = sqlx::query(
            "UPDATE memories SET lifecycle_state = $1, updated_at = NOW(), version = version + 1 \
             WHERE id = $2 AND lifecycle_state = $3",
        )
        .bind(target_state.as_str())
        .bind(id)
        .bind(LifecycleState::Quarantined.as_str())
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("dequarantine_verified", e))?
        .rows_affected()
            > 0;
        if released && let Some(ref rt) = pg_ra_rt {
            super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_old_mem,
                &[id],
            )
            .await?;
        }
        tx.commit()
            .await
            .map_err(|e| to_store_err("dequarantine_verified commit", e))?;
        Ok(released)
    }

    /// #2402 + #3945 — list held (`quarantined` and/or `contaminated`) memories
    /// on Postgres with optional SQL-level `state` filter applied BEFORE `LIMIT`.
    pub(super) async fn list_quarantined_in_pg(
        &self,
        namespace: Option<&str>,
        state: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<ai_memory_core::models::QuarantinedMemory>> {
        use chrono::{DateTime, Utc};
        let q = LifecycleState::Quarantined.as_str();
        let c = LifecycleState::Contaminated.as_str();
        let normalized_state = state
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let (s1, s2): (&str, &str) = match normalized_state.as_deref() {
            Some(s) if s == q => (q, q),
            Some(s) if s == c => (c, c),
            Some(_) => return Ok(Vec::new()),
            None => (q, c),
        };
        #[allow(clippy::type_complexity)]
        let rows: Vec<(
            String,
            String,
            String,
            String,
            String,
            DateTime<Utc>,
            DateTime<Utc>,
            String,
        )> = match namespace {
            Some(ns) => {
                sqlx::query_as(
                    "SELECT id, namespace, title, source, memory_kind, created_at, updated_at, lifecycle_state \
                       FROM memories WHERE lifecycle_state IN ($1, $2) AND namespace = $3 \
                      ORDER BY updated_at DESC LIMIT $4",
                )
                .bind(s1)
                .bind(s2)
                .bind(ns)
                .bind(limit)
                .fetch_all(&self.pool)
                .await
            }
            None => {
                sqlx::query_as(
                    "SELECT id, namespace, title, source, memory_kind, created_at, updated_at, lifecycle_state \
                       FROM memories WHERE lifecycle_state IN ($1, $2) \
                      ORDER BY updated_at DESC LIMIT $3",
                )
                .bind(s1)
                .bind(s2)
                .bind(limit)
                .fetch_all(&self.pool)
                .await
            }
        }
        .map_err(|e| to_store_err("list quarantined memories", e))?;
        Ok(rows
            .into_iter()
            .map(
                |(
                    id,
                    namespace,
                    title,
                    source,
                    memory_kind,
                    created_at,
                    updated_at,
                    lifecycle_state,
                )| {
                    ai_memory_core::models::QuarantinedMemory {
                        id,
                        namespace,
                        title,
                        source,
                        memory_kind,
                        created_at: created_at.to_rfc3339(),
                        updated_at: updated_at.to_rfc3339(),
                        lifecycle_state,
                    }
                },
            )
            .collect())
    }

    /// #9150 — read `content` of a held row on Postgres for content-hash
    /// verification prior to `operator_dequarantine`.
    pub(super) async fn get_content_for_quarantine_release_pg(
        &self,
        id: &str,
    ) -> StoreResult<Option<String>> {
        sqlx::query_scalar::<_, String>("SELECT content FROM memories WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("get_content_for_quarantine_release", e))
    }
}
