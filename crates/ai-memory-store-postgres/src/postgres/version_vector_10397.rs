// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10397 — PostgreSQL local vs. source-row `metadata.version_vector` stamping.

use sqlx::Row as _;

use super::{PgWriteClock, to_store_err};
use ai_memory_core::models::Memory;
use ai_memory_sal::StoreResult;

/// #10397 — how [`super::PostgresStore::pg_store_in_tx`] stamps `metadata.version_vector`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PgVersionVectorMode {
    LocalDerived,
    PreserveSource,
}

/// #10397 — derive `metadata.version_vector` on a LOCAL PostgreSQL write funnel.
pub(super) fn local_derived_stamped_metadata(
    metadata: &serde_json::Value,
    prior_stored_metadata: Option<&serde_json::Value>,
    updated_at: PgWriteClock,
    write_now: PgWriteClock,
) -> serde_json::Value {
    let mut stamped = metadata.clone();
    ai_memory_core::models::stamp_local_version_vector(
        &mut stamped,
        prior_stored_metadata,
        ai_memory_security::identity::node_id::local_node_identity(),
        &updated_at.instant().to_rfc3339(),
        write_now.instant(),
    );
    // #10830 (`DIST-P1-3`) — `_local_restored_at` is stamped exclusively by
    // local `restore_archived*`; strip it at the shared PG stamping choke point
    // (covers `batch.rs`, `turns_recovery.rs`, `reflect.rs`, `store_write*.rs`,
    // `update_archive.rs`, and imports).
    ai_memory_core::models::crdt_merge::strip_caller_local_restored_at(&mut stamped);
    stamped
}

/// #10397 / #9944 — preserve an exported/imported row's `metadata.version_vector`
/// verbatim when already present; only stamp a legacy row that carries no
/// `version_vector` (bounded against far-future clock skew like local writes).
pub(super) fn preserve_source_stamped_metadata(
    metadata: &serde_json::Value,
    updated_at: PgWriteClock,
    write_now: PgWriteClock,
) -> serde_json::Value {
    let has_valid_vv = metadata
        .get(ai_memory_core::models::field_names::VERSION_VECTOR)
        .and_then(|v| serde_json::from_value::<ai_memory_core::models::VectorClock>(v.clone()).ok())
        .is_some_and(|vc| !vc.entries.is_empty());
    if has_valid_vv {
        let mut preserved = metadata.clone();
        ai_memory_core::models::crdt_merge::strip_caller_local_restored_at(&mut preserved);
        return preserved;
    }
    local_derived_stamped_metadata(metadata, None, updated_at, write_now)
}

/// #10397 — look up the existing stored row's `metadata` for `(title, namespace)`.
pub(super) async fn pg_existing_metadata_by_title_ns(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    title: &str,
    namespace: &str,
) -> StoreResult<Option<serde_json::Value>> {
    let row =
        sqlx::query("SELECT metadata FROM memories WHERE title = $1 AND namespace = $2 LIMIT 1")
            .bind(title)
            .bind(namespace)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| to_store_err("read prior version_vector metadata", e))?;
    Ok(row.and_then(|r| r.try_get::<serde_json::Value, _>("metadata").ok()))
}

/// #10397 — derive `metadata.version_vector` on a LOCAL PG upsert funnel.
pub(super) async fn pg_local_stamped_for_upsert(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    memory: &Memory,
    write_clock: PgWriteClock,
) -> StoreResult<serde_json::Value> {
    let prior = pg_existing_metadata_by_title_ns(tx, &memory.title, &memory.namespace).await?;
    Ok(local_derived_stamped_metadata(
        &memory.metadata,
        prior.as_ref(),
        write_clock,
        PgWriteClock::now()?,
    ))
}
