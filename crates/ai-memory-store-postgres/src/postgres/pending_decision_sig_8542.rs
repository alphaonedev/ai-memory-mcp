// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8542 — PostgreSQL v109 migration for `pending_actions.decision_sig` and
//! `pending_actions.decision_sig_version`. Lives in its own submodule to keep
//! `src/store/postgres.rs` inside its `qual_10` module-size budget.

use chrono::{DateTime, Utc};
use sqlx::Row as _;

use super::field_names;
use ai_memory_core::models::vocab::{COL_DECISION_SIG, COL_DECISION_SIG_VERSION};
use ai_memory_sal::StoreResult;

/// v109 (#8542): add nullable `decision_sig` (BYTEA) and
/// `decision_sig_version` (INTEGER) to `pending_actions`.
const MIGRATION_V109_PENDING_DECISION_SIG: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/postgres/0065_v109_pending_decision_sig.sql"
));

/// Apply schema migration v109 on PostgreSQL (idempotent `ADD COLUMN IF NOT EXISTS`).
///
/// # Errors
/// Propagates any `sqlx` transaction or DDL error.
pub(super) async fn migrate_v109(pool: &sqlx::PgPool) -> StoreResult<()> {
    debug_assert!(
        MIGRATION_V109_PENDING_DECISION_SIG.contains(COL_DECISION_SIG),
        "v109 doc twin must add decision_sig"
    );
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| super::to_store_err("begin v109 pending-decision-sig migration tx", e))?;

    sqlx::raw_sql(MIGRATION_V109_PENDING_DECISION_SIG)
        .execute(&mut *tx)
        .await
        .map_err(|e| super::to_store_err("apply v109 pending-decision-sig migration", e))?;

    super::record_schema_version(&mut tx, 109).await?;
    tx.commit()
        .await
        .map_err(|e| super::to_store_err("commit v109 migration", e))?;

    tracing::info!(
        target: super::TRACE_TARGET,
        "schema migration v109 applied (#8542: pending_actions.decision_sig + decision_sig_version)"
    );
    Ok(())
}

/// v1.0.0 #3180 / #8542 — map one `pending_actions` row to a
/// [`crate::models::PendingAction`] with verified `decision_attestation`.
///
/// # Errors
/// Propagates a column read/decode error.
pub(super) fn pg_row_to_pending_action(
    r: &sqlx::postgres::PgRow,
) -> StoreResult<ai_memory_core::models::PendingAction> {
    let id: String = r
        .try_get("id")
        .map_err(|e| super::to_store_err("read id", e))?;
    let requested_at: DateTime<Utc> = r
        .try_get(field_names::REQUESTED_AT)
        .map_err(|e| super::to_store_err("read requested_at", e))?;
    let decided_at: Option<DateTime<Utc>> = r
        .try_get(field_names::DECIDED_AT)
        .map_err(|e| super::to_store_err("read decided_at", e))?;
    let approvals_v: serde_json::Value = r
        .try_get("approvals")
        .unwrap_or(serde_json::Value::Array(vec![]));
    let approvals: Vec<ai_memory_core::models::Approval> =
        serde_json::from_value(approvals_v).unwrap_or_default();
    let status: String = r
        .try_get("status")
        .map_err(|e| super::to_store_err("read status", e))?;
    let decided_by: Option<String> = r.try_get(field_names::DECIDED_BY).unwrap_or(None);
    let decided_at_str = decided_at.map(ai_memory_core::models::sal_pure::format_utc_micros);
    let decision_sig: Option<Vec<u8>> = r.try_get(COL_DECISION_SIG).unwrap_or(None);
    let decision_sig_version: Option<i32> = r.try_get(COL_DECISION_SIG_VERSION).unwrap_or(None);
    let decision_attestation = ai_memory_sal::sal_signing::attest_decision_row(
        &id,
        &status,
        decided_by.as_deref(),
        decided_at_str.as_deref(),
        &approvals,
        decision_sig.as_deref(),
        decision_sig_version,
    );
    Ok(ai_memory_core::models::PendingAction {
        id,
        action_type: r
            .try_get::<String, _>(field_names::ACTION_TYPE)
            .map_err(|e| super::to_store_err("read action_type", e))?,
        memory_id: r.try_get::<Option<String>, _>("memory_id").unwrap_or(None),
        namespace: r
            .try_get::<String, _>("namespace")
            .map_err(|e| super::to_store_err(super::READ_NAMESPACE, e))?,
        payload: r
            .try_get::<serde_json::Value, _>("payload")
            .unwrap_or(serde_json::Value::Null),
        requested_by: r
            .try_get::<String, _>(field_names::REQUESTED_BY)
            .map_err(|e| super::to_store_err("read requested_by", e))?,
        requested_at: requested_at.to_rfc3339(),
        status,
        decided_by,
        decided_at: decided_at_str,
        approvals,
        decision_attestation,
    })
}
