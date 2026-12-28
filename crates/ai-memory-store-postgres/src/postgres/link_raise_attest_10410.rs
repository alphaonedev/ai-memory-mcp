// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10410 (Option B, R-1..R-6) — PostgreSQL atomic link attestation raise.
//!
//! Runs inside ONE `sqlx::Transaction`:
//! 1. Locks the target row in `memory_links` (or `archived_memory_links`) with
//!    `FOR UPDATE`.
//! 2. Evaluates the candidate level solely through the shared
//!    [`evaluate_link_raise_candidate`] (`reconcile_imported_link_claim_with` +
//!    closed [`AttestLevel::link_raise_rank`] strict monotonic check).
//! 3. Executes a null-safe (`IS NOT DISTINCT FROM`) CAS `UPDATE` guarding EVERY
//!    non-`attest_level` column plus `attest_level = $old`; 0 rows matched
//!    returns `StoreError::Conflict` and rolls back.
//! 4. Appends the `signed_events` row (`event_type = "link.attest_raised"`)
//!    inside the SAME transaction via [`pg_append_signed_event_with_chain_in_tx`];
//!    audit failure rolls back the `UPDATE` atomically.

use chrono::{DateTime, Utc};
use sqlx::Row as _;

use super::{
    PgSignedEventInsert, PostgresStore, pg_append_signed_event_with_chain_in_tx, to_store_err,
};
use ai_memory_sal::sal_attest::{
    RaiseLinkAttestError, RaiseLinkAttestOutcome, RaiseLinkAttestRequest, RaiseLinkTestFault,
    StoredLinkSnapshot, evaluate_link_raise_candidate,
};
use ai_memory_sal::{StoreError, StoreResult};
use ai_memory_security::signed_events::{event_types, payload_hash};

struct PgStoredLink {
    snapshot: StoredLinkSnapshot,
    created_at_dt: DateTime<Utc>,
    valid_from_dt: Option<DateTime<Utc>>,
    valid_until_dt: Option<DateTime<Utc>>,
    archived_at_dt: Option<DateTime<Utc>>,
}

fn map_raise_err(err: RaiseLinkAttestError) -> StoreError {
    match err {
        RaiseLinkAttestError::NotFound => StoreError::NotFound { id: String::new() },
        RaiseLinkAttestError::Conflict(detail) => StoreError::Conflict { id: detail },
        RaiseLinkAttestError::InvalidInput(detail) => StoreError::InvalidInput { detail },
        RaiseLinkAttestError::Database(detail) => StoreError::BackendUnavailable {
            backend: "postgres".to_string(),
            detail,
            sqlstate: None,
        },
    }
}

impl PostgresStore {
    /// #10410 — raise a stored link's `attest_level` atomically with its
    /// `link.attest_raised` signed-event audit row (supports deterministic R-6
    /// fault injection).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`], [`StoreError::Conflict`],
    /// [`StoreError::InvalidInput`], or [`StoreError::BackendUnavailable`].
    pub async fn raise_link_attestation_with_fault(
        &self,
        req: &RaiseLinkAttestRequest,
        fault: RaiseLinkTestFault,
    ) -> StoreResult<RaiseLinkAttestOutcome> {
        self.gate_record_stop().await?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin raise_link_attestation tx", e))?;

        let stored =
            read_pg_link_snapshot(&mut tx, req)
                .await?
                .ok_or_else(|| StoreError::NotFound {
                    id: format!("{}|{}|{}", req.source_id, req.target_id, req.relation),
                })?;

        let eval = evaluate_link_raise_candidate(&stored.snapshot, req).map_err(map_raise_err)?;
        let pg_ra_rt = self.row_attest_runtime();
        let ra_table = if req.archived {
            super::row_attest_pg_helpers::TABLE_ARCHIVED_MEMORY_LINKS
        } else {
            ai_memory_sal::row_attest::TABLE_MEMORY_LINKS
        };
        let ra_old_link = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            super::row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                ra_table,
                &[&req.source_id, &req.target_id, &req.relation],
            )
            .await?
        } else {
            None
        };

        if fault == RaiseLinkTestFault::MutateBeforeCas {
            let mutate_sql = if req.archived {
                "UPDATE archived_memory_links SET source_cid = 'fault-concurrent-cas' \
                 WHERE source_id = $1 AND target_id = $2 AND relation = $3"
            } else {
                "UPDATE memory_links SET source_cid = 'fault-concurrent-cas' \
                 WHERE source_id = $1 AND target_id = $2 AND relation = $3"
            };
            sqlx::query(mutate_sql)
                .bind(&req.source_id)
                .bind(&req.target_id)
                .bind(&req.relation)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("fault mutate link before CAS", e))?;
        }

        // R-2: null-safe (`IS NOT DISTINCT FROM`) CAS `WHERE` guard on ALL
        // non-`attest_level` columns plus `attest_level = $old`.
        let rows_affected = if req.archived {
            sqlx::query(
                "UPDATE archived_memory_links \
                 SET attest_level = $1 \
                 WHERE source_id = $2 AND target_id = $3 AND relation = $4 \
                   AND attest_level = $5 \
                   AND created_at IS NOT DISTINCT FROM $6 \
                   AND valid_from IS NOT DISTINCT FROM $7 \
                   AND valid_until IS NOT DISTINCT FROM $8 \
                   AND observed_by IS NOT DISTINCT FROM $9 \
                   AND signature IS NOT DISTINCT FROM $10 \
                   AND source_cid IS NOT DISTINCT FROM $11 \
                   AND target_cid IS NOT DISTINCT FROM $12 \
                   AND archived_at IS NOT DISTINCT FROM $13",
            )
            .bind(eval.new_level.as_str())
            .bind(&stored.snapshot.source_id)
            .bind(&stored.snapshot.target_id)
            .bind(&stored.snapshot.relation)
            .bind(&stored.snapshot.attest_level)
            .bind(stored.created_at_dt)
            .bind(stored.valid_from_dt)
            .bind(stored.valid_until_dt)
            .bind(stored.snapshot.observed_by.as_deref())
            .bind(stored.snapshot.signature.as_deref())
            .bind(stored.snapshot.source_cid.as_deref())
            .bind(stored.snapshot.target_cid.as_deref())
            .bind(stored.archived_at_dt)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("cas update archived_memory_links", e))?
            .rows_affected()
        } else {
            sqlx::query(
                "UPDATE memory_links \
                 SET attest_level = $1 \
                 WHERE source_id = $2 AND target_id = $3 AND relation = $4 \
                   AND attest_level = $5 \
                   AND created_at IS NOT DISTINCT FROM $6 \
                   AND valid_from IS NOT DISTINCT FROM $7 \
                   AND valid_until IS NOT DISTINCT FROM $8 \
                   AND observed_by IS NOT DISTINCT FROM $9 \
                   AND signature IS NOT DISTINCT FROM $10 \
                   AND source_cid IS NOT DISTINCT FROM $11 \
                   AND target_cid IS NOT DISTINCT FROM $12",
            )
            .bind(eval.new_level.as_str())
            .bind(&stored.snapshot.source_id)
            .bind(&stored.snapshot.target_id)
            .bind(&stored.snapshot.relation)
            .bind(&stored.snapshot.attest_level)
            .bind(stored.created_at_dt)
            .bind(stored.valid_from_dt)
            .bind(stored.valid_until_dt)
            .bind(stored.snapshot.observed_by.as_deref())
            .bind(stored.snapshot.signature.as_deref())
            .bind(stored.snapshot.source_cid.as_deref())
            .bind(stored.snapshot.target_cid.as_deref())
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("cas update memory_links", e))?
            .rows_affected()
        };

        if rows_affected == 0 {
            return Err(StoreError::Conflict {
                id: "concurrent modification detected: CAS guard matched 0 rows".to_string(),
            });
        }
        if let Some(ref rt) = pg_ra_rt {
            super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                ra_table,
                ra_old_link,
                &[&req.source_id, &req.target_id, &req.relation],
            )
            .await?;
        }

        // R-4: append `signed_events` (`link.attest_raised`) inside the SAME tx.
        if fault == RaiseLinkTestFault::FailAuditAppend {
            return Err(StoreError::BackendUnavailable {
                backend: "postgres".to_string(),
                detail: "injected audit append failure (testing rollback)".to_string(),
                sqlstate: None,
            });
        }

        let actor = if req.actor.trim().is_empty() {
            "operator".to_string()
        } else {
            req.actor.clone()
        };
        let now_dt = Utc::now();
        let now_str = now_dt.to_rfc3339();
        let event = ai_memory_security::signed_events::with_daemon_signature(
            payload_hash(&eval.preimage),
            actor,
            event_types::LINK_ATTEST_RAISED.to_string(),
            now_str,
            None,
        );
        let appended = pg_append_signed_event_with_chain_in_tx(
            &mut tx,
            PgSignedEventInsert {
                id: &event.id,
                agent_id: &event.agent_id,
                event_type: &event.event_type,
                payload_hash: &event.payload_hash,
                signature: event.signature.as_deref(),
                attest_level: &event.attest_level,
                timestamp: now_dt,
                cause_hash: None,
            },
        )
        .await
        .map_err(|e| to_store_err("append link.attest_raised signed_event", e))?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("commit raise_link_attestation tx", e))?;
        appended.emit_after_commit();

        Ok(RaiseLinkAttestOutcome {
            source_id: stored.snapshot.source_id,
            target_id: stored.snapshot.target_id,
            relation: stored.snapshot.relation,
            archived: req.archived,
            old_level: eval.old_level,
            new_level: eval.new_level,
            verifying_key_id: eval.verifying_key_id,
            signature_sha256: eval.signature_sha256,
            event_id: event.id,
        })
    }
}

async fn read_pg_link_snapshot(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    req: &RaiseLinkAttestRequest,
) -> StoreResult<Option<PgStoredLink>> {
    let sql = if req.archived {
        "SELECT source_id, target_id, relation, created_at, valid_from, valid_until, \
                observed_by, signature, COALESCE(attest_level, 'unsigned') AS attest_level, \
                source_cid, target_cid, archived_at \
         FROM archived_memory_links \
         WHERE source_id = $1 AND target_id = $2 AND relation = $3 \
         FOR UPDATE"
    } else {
        "SELECT source_id, target_id, relation, created_at, valid_from, valid_until, \
                observed_by, signature, COALESCE(attest_level, 'unsigned') AS attest_level, \
                source_cid, target_cid, NULL::timestamptz AS archived_at \
         FROM memory_links \
         WHERE source_id = $1 AND target_id = $2 AND relation = $3 \
         FOR UPDATE"
    };
    let row = sqlx::query(sql)
        .bind(&req.source_id)
        .bind(&req.target_id)
        .bind(&req.relation)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| to_store_err("read link snapshot for raise", e))?;

    let Some(r) = row else {
        return Ok(None);
    };
    let created_at_dt: DateTime<Utc> = r
        .try_get(3)
        .map_err(|e| to_store_err("read link col 3", e))?;
    let valid_from_dt: Option<DateTime<Utc>> = r
        .try_get(4)
        .map_err(|e| to_store_err("read link col 4", e))?;
    let valid_until_dt: Option<DateTime<Utc>> = r
        .try_get(5)
        .map_err(|e| to_store_err("read link col 5", e))?;
    let archived_at_dt: Option<DateTime<Utc>> = r
        .try_get(11)
        .map_err(|e| to_store_err("read link col 11", e))?;

    let created_at =
        ai_memory_security::identity::attest::canonical_created_at_stamp(created_at_dt);
    let valid_from =
        valid_from_dt.map(ai_memory_security::identity::attest::canonical_created_at_stamp);
    let valid_until =
        valid_until_dt.map(ai_memory_security::identity::attest::canonical_created_at_stamp);
    let archived_at =
        archived_at_dt.map(ai_memory_security::identity::attest::canonical_created_at_stamp);

    Ok(Some(PgStoredLink {
        snapshot: StoredLinkSnapshot {
            source_id: r
                .try_get(0)
                .map_err(|e| to_store_err("read link col 0", e))?,
            target_id: r
                .try_get(1)
                .map_err(|e| to_store_err("read link col 1", e))?,
            relation: r
                .try_get(2)
                .map_err(|e| to_store_err("read link col 2", e))?,
            created_at,
            valid_from,
            valid_until,
            observed_by: r
                .try_get(6)
                .map_err(|e| to_store_err("read link col 6", e))?,
            signature: r
                .try_get(7)
                .map_err(|e| to_store_err("read link col 7", e))?,
            attest_level: r
                .try_get(8)
                .map_err(|e| to_store_err("read link col 8", e))?,
            source_cid: r
                .try_get(9)
                .map_err(|e| to_store_err("read link col 9", e))?,
            target_cid: r
                .try_get(10)
                .map_err(|e| to_store_err("read link col 10", e))?,
            archived_at,
        },
        created_at_dt,
        valid_from_dt,
        valid_until_dt,
        archived_at_dt,
    }))
}
