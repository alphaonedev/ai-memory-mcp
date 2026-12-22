// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9147 / #9149 / #9150 — the postgres twin of the sqlite receiver
//! lifecycle MERGE BARRIER (`crate::storage::receiver_merge_barrier`), in its
//! own child module (`postgres.rs` is at its `qual_10` budget).
//!
//! The probe runs INSIDE the funnel's transaction, after the funnel's
//! title-slot advisory lock and `FOR UPDATE` row lock, so the verdict and the
//! write it gates are one atomic unit. The barrier states and their order
//! (tombstoned, then archived-without-live, then held) are identical to the
//! sqlite probe so the two backends cannot drift.

use super::*;
use ai_memory_sal::sal_types::ReceiverMergeBarrier;

/// `true` when the id is archived on this node and has no live row (#9149).
const SQL_ARCHIVED_WITHOUT_LIVE: &str = "SELECT EXISTS(SELECT 1 FROM archived_memories WHERE id = $1) \
     AND NOT EXISTS(SELECT 1 FROM memories WHERE id = $1)";

/// The lifecycle state of the live row by id (#9150).
pub(super) const SQL_LIFECYCLE_BY_ID: &str = "SELECT lifecycle_state FROM memories WHERE id = $1";

/// Probe the receiver merge barrier for an inbound row inside `tx`.
/// `title_slot` is the `(title, namespace)` an upsert would land on (`None`
/// for a same-id overwrite).
///
/// # Errors
///
/// The probe's sqlx error; the caller rolls back (a probe that cannot decide
/// never lets the write through).
pub(super) async fn pg_receiver_merge_barrier(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    memory_id: &str,
    title_slot: Option<(&str, &str)>,
) -> Result<Option<ReceiverMergeBarrier>, sqlx::Error> {
    let tombstoned: bool = sqlx::query_scalar(federation_3075::SQL_FORGET_TOMBSTONE_EXISTS)
        .bind(memory_id)
        .fetch_one(&mut **tx)
        .await?;
    if tombstoned {
        return Ok(Some(ReceiverMergeBarrier::Tombstoned));
    }
    let archived: bool = sqlx::query_scalar(SQL_ARCHIVED_WITHOUT_LIVE)
        .bind(memory_id)
        .fetch_one(&mut **tx)
        .await?;
    if archived {
        return Ok(Some(ReceiverMergeBarrier::Archived));
    }
    let mut states: Vec<String> = sqlx::query_scalar(SQL_LIFECYCLE_BY_ID)
        .bind(memory_id)
        .fetch_all(&mut **tx)
        .await?;
    if let Some((title, namespace)) = title_slot {
        let sql = format!(
            "SELECT lifecycle_state FROM memories \
             WHERE title = $1 AND namespace = $2 AND {}",
            ai_memory_core::models::TITLE_SLOT_INDEX_PREDICATE
        );
        let slot: Vec<String> = sqlx::query_scalar(&sql)
            .bind(title)
            .bind(namespace)
            .fetch_all(&mut **tx)
            .await?;
        states.extend(slot);
    }
    Ok(states
        .iter()
        .filter_map(|s| ai_memory_core::models::LifecycleState::from_str(s))
        .find(|s| ai_memory_core::models::crdt_merge::is_node_local_lifecycle(*s))
        .map(ReceiverMergeBarrier::Held))
}

/// #9187 / #3901 — postgres twin of
/// [`crate::storage::cross_id_verified_slot_holder`]: the live
/// `(title, namespace)` slot holder (read `FOR UPDATE`, under the title-slot
/// advisory lock) a VERIFIED push of an id with no live row may merge into
/// through the same-id pipeline. `None` (the caller keeps the
/// `apply_remote_memory` fall-through, whose slot barrier drops) when the push
/// is unverified, the inbound id carries its own barrier (tombstone /
/// archived copy), or no other id holds the slot. The caller still applies
/// [`crate::storage::is_cross_id_yield_holder`] to the decoded row
/// (`quarantined`, same author).
///
/// # Errors
///
/// The probe's sqlx error; the caller rolls back.
pub(super) async fn pg_cross_id_slot_holder_row(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    inbound: &Memory,
    receiver_verified: bool,
) -> Result<Option<sqlx::postgres::PgRow>, sqlx::Error> {
    if !receiver_verified
        || pg_receiver_merge_barrier(tx, &inbound.id, None)
            .await?
            .is_some()
    {
        return Ok(None);
    }
    let Some(pre) =
        pg_probe_federation_merge_preimage(tx, &inbound.title, &inbound.namespace).await?
    else {
        return Ok(None);
    };
    if pre.id == inbound.id {
        return Ok(None);
    }
    sqlx::query(&SQL_SELECT_MEMORY_ROW_BY_ID_FOR_UPDATE)
        .bind(&pre.id)
        .fetch_optional(&mut **tx)
        .await
}

/// #9147 — the archived half of a federated deletion, inside the deletion's
/// transaction: purge every `archived_memories` copy of `id` so no restore
/// path can republish the deleted content, and — when no live row reached
/// [`pg_hard_delete_in_tx`]'s tombstone (`live_deleted == false`) — write the
/// signed forget tombstone here, bound to the archived namespace, so LWW
/// cannot re-admit the id. Returns the number of archived rows purged.
///
/// # Errors
///
/// The sqlx error of any statement; the caller rolls the deletion back.
pub(super) async fn pg_purge_archived_copy_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: &str,
    archived_namespace: Option<&str>,
    live_deleted: bool,
) -> Result<u64, sqlx::Error> {
    let Some(namespace) = archived_namespace else {
        return Ok(0);
    };
    if !live_deleted {
        let now_str = chrono::Utc::now().to_rfc3339();
        let signable =
            ai_memory_sal::sal_types::forget_tombstone_signable_bytes(id, namespace, &now_str);
        let signature: Option<Vec<u8>> = ai_memory_security::governance::daemon_signer::sign(
            ai_memory_security::governance::daemon_signer::DaemonDomain::Tombstone,
            &signable,
        )
        .map(|(s, _)| s);
        sqlx::query(SQL_INSERT_FORGET_TOMBSTONE)
            .bind(id)
            .bind(namespace)
            .bind(&now_str)
            .bind(None::<String>)
            .bind(&signature)
            .execute(&mut **tx)
            .await?;
    }
    Ok(sqlx::query(SQL_DELETE_ARCHIVED_MEMORY_BY_ID)
        .bind(id)
        .execute(&mut **tx)
        .await?
        .rows_affected())
}

/// v108 (#9187) - `federation_nonce_claims`, the federation nonce claim
/// table: the `(key_fp, nonce_fp)` PRIMARY KEY is the atomic arbiter and
/// the only index; rows are never pruned (additive, idempotent, no
/// backfill, NoLoss). Lives in this submodule to keep `postgres.rs` inside
/// its `qual_10` module-size budget.
pub(super) async fn migrate_v108(pool: &sqlx::PgPool) -> ai_memory_sal::StoreResult<()> {
    debug_assert!(
        super::MIGRATION_V108_FEDERATION_NONCE_CLAIMS.contains("federation_nonce_claims"),
        "v108 doc twin must create federation_nonce_claims"
    );
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| super::to_store_err("begin v108 federation-nonce-claims migration tx", e))?;

    sqlx::raw_sql(super::MIGRATION_V108_FEDERATION_NONCE_CLAIMS)
        .execute(&mut *tx)
        .await
        .map_err(|e| super::to_store_err("apply v108 federation-nonce-claims migration", e))?;

    super::record_schema_version(&mut tx, 108).await?;
    tx.commit()
        .await
        .map_err(|e| super::to_store_err("commit v108 migration", e))?;

    tracing::info!(
        target: super::TRACE_TARGET,
        "schema migration v108 applied (#9187: federation_nonce_claims - the \
         (key_fp, nonce_fp) federation nonce claim table)"
    );
    Ok(())
}
