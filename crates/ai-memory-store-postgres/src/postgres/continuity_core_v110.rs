// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 (`#10835`, `#10837`, `#10838`) — PostgreSQL schema migration v110
//! (Day-1 Continuity Core). Lives in its own submodule to stay inside the
//! `qual_10` module-size budget.

use ai_memory_core::models::field_names;
use ai_memory_sal::StoreResult;

/// v110 (`#10835`, `#10837`, `#10838`): add `authority_origin` and `falsifiers`
/// to `memories` and `archived_memories`, and ensure `governance_rules` carries
/// `pinned BOOLEAN NOT NULL DEFAULT FALSE`.
const MIGRATION_V110_CONTINUITY_CORE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0066_v110_continuity_core.sql"
));

/// Apply schema migration v110 on PostgreSQL (idempotent DDL, NoLoss).
///
/// # Errors
/// Propagates any `sqlx` transaction or DDL error.
pub(super) async fn migrate_v110(pool: &sqlx::PgPool) -> StoreResult<()> {
    debug_assert!(
        MIGRATION_V110_CONTINUITY_CORE.contains(field_names::AUTHORITY_ORIGIN),
        "v110 doc twin must add authority_origin"
    );
    debug_assert!(
        MIGRATION_V110_CONTINUITY_CORE.contains(field_names::FALSIFIERS),
        "v110 doc twin must add falsifiers"
    );
    debug_assert!(
        MIGRATION_V110_CONTINUITY_CORE.contains(field_names::PINNED),
        "v110 doc twin must add governance_rules.pinned"
    );
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| super::to_store_err("begin v110 continuity-core migration tx", e))?;

    sqlx::raw_sql(MIGRATION_V110_CONTINUITY_CORE)
        .execute(&mut *tx)
        .await
        .map_err(|e| super::to_store_err("apply v110 continuity-core migration", e))?;

    super::record_schema_version(&mut tx, 110).await?;
    tx.commit()
        .await
        .map_err(|e| super::to_store_err("commit v110 migration", e))?;

    tracing::info!(
        target: super::TRACE_TARGET,
        "schema migration v110 applied (#10835/#10837/#10838: authority_origin, falsifiers, governance_rules.pinned)"
    );
    Ok(())
}
