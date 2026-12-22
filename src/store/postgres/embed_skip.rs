// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Postgres twins of the `#3344` durable embed-skip cache helpers.
//!
//! Hosted under `crate::store::postgres` (#10749 Phase 3C) so Postgres
//! depends strictly on backend-agnostic SAL leaf primitives
//! (`crate::store::sal_embed`) rather than `crate::storage::embed_skip`.
//! Re-exported from `crate::storage::embed_skip::postgres` for compatibility.

use std::collections::HashMap;

use sqlx::{PgPool, Row};

use crate::encryption::agent_encryption_key_fingerprint;
use crate::store::sal_embed::{
    EMBED_SKIP_TABLE as TABLE, EmbedSkipAmortisation, EmbedSkipReason, log_remembered_once,
};

const SQL_INSERT_IGNORE: &str = "INSERT INTO embed_skip \
    (memory_id, agent_id, key_fingerprint, reason, created_at) \
    VALUES ($1, $2, $3, $4, now()) \
    ON CONFLICT (memory_id) DO NOTHING";

const SQL_SELECT_ALL: &str = "SELECT memory_id, agent_id, key_fingerprint, reason FROM embed_skip";

const SQL_DELETE_BY_ID: &str = "DELETE FROM embed_skip WHERE memory_id = $1";

const SQL_COUNT: &str = "SELECT COUNT(*) FROM embed_skip";

/// Amortised stale-marker invalidation + once-per-process boot summary.
/// The walk decision is taken (and the mutex dropped) before the `.await`
/// (CONCURRENCY-20).
pub async fn prepare_scan(pool: &PgPool, amort: &EmbedSkipAmortisation) {
    if amort.should_walk() {
        match invalidate_stale(pool).await {
            Ok(_) => {
                amort.bump_walk();
                amort.mark_walked();
            }
            Err(e) => {
                tracing::warn!(error = %e, "embed skip stale-invalidate failed (#3344)");
            }
        }
    }
    match count(pool).await {
        Ok(n) => log_remembered_once(n),
        Err(e) => tracing::warn!(error = %e, "embed skip count failed (#3344)"),
    }
}

async fn count(pool: &PgPool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(SQL_COUNT).fetch_one(pool).await
}

async fn invalidate_stale(pool: &PgPool) -> Result<usize, sqlx::Error> {
    let rows = sqlx::query(SQL_SELECT_ALL).fetch_all(pool).await?;
    let mut fp_by_agent: HashMap<String, String> = HashMap::new();
    let mut n = 0usize;
    for row in rows {
        let id: String = row.try_get("memory_id")?;
        let agent_id: String = row.try_get("agent_id")?;
        let stored_fp: String = row.try_get("key_fingerprint")?;
        let reason_raw: String = row.try_get("reason")?;
        let stale = match EmbedSkipReason::from_stored(&reason_raw) {
            Some(EmbedSkipReason::Undecryptable) => {
                let live = fp_by_agent
                    .entry(agent_id.clone())
                    .or_insert_with(|| agent_encryption_key_fingerprint(&agent_id));
                stored_fp != *live
            }
            Some(EmbedSkipReason::Oversize) => false,
            None => true,
        };
        if stale {
            sqlx::query(SQL_DELETE_BY_ID)
                .bind(&id)
                .execute(pool)
                .await?;
            n = n.saturating_add(1);
        }
    }
    Ok(n)
}

/// Best-effort persist. Returns whether this was a new insert.
pub async fn record_best_effort(
    pool: &PgPool,
    memory_id: &str,
    agent_id: &str,
    reason: EmbedSkipReason,
) -> bool {
    let fp = match reason {
        EmbedSkipReason::Undecryptable => agent_encryption_key_fingerprint(agent_id),
        EmbedSkipReason::Oversize => EmbedSkipReason::Oversize.as_str().to_string(),
    };
    match sqlx::query(SQL_INSERT_IGNORE)
        .bind(memory_id)
        .bind(agent_id)
        .bind(&fp)
        .bind(reason.as_str())
        .execute(pool)
        .await
    {
        Ok(res) => res.rows_affected() > 0,
        Err(e) => {
            tracing::warn!(
                error = %e,
                memory_id,
                table = TABLE,
                "embed skip persist failed (#3344)"
            );
            true
        }
    }
}
