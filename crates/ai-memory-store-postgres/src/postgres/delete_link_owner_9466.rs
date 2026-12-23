// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9466 — PostgreSQL `delete_link` owner-read gate helper (`qual_10` budget).

use sqlx::{Postgres, Transaction};

use super::to_store_err;
use ai_memory_sal::{
    CallerContext, DELETE_LINK_SOURCE_LOOKUP, DELETE_LINK_TARGET_LOOKUP, LinkEndpoint, StoreResult,
    delete_link_gate, delete_link_owner_sql,
};
use ai_memory_security::identity::owner_stamp::{MutationSite, funnel};

/// `(jsonb_typeof(field), field text)` of one owner field.
type OwnerCols = (Option<String>, Option<String>);

/// The source row's owner and addressee [`OwnerCols`], flattened.
type SourceCols = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// Read both endpoint rows `FOR SHARE` inside the caller's DELETE transaction
/// and run the shared [`delete_link_gate`] predicate (#9466 / #3275).
pub(super) async fn check_delete_link_owner(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &CallerContext,
    source_id: &str,
    target_id: &str,
) -> StoreResult<bool> {
    if ctx.bypass_visibility {
        return Ok(true);
    }

    let source: Option<SourceCols> = sqlx::query_as(pg_delete_link_owner_sql(
        source_id,
        "SELECT jsonb_typeof(metadata->'agent_id'), metadata->>'agent_id', \
         jsonb_typeof(metadata->'target_agent_id'), metadata->>'target_agent_id' \
         FROM memories WHERE id = $1 FOR SHARE",
    ))
    .bind(source_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| to_store_err(DELETE_LINK_SOURCE_LOOKUP, e))?;

    let target: Option<OwnerCols> = sqlx::query_as(pg_delete_link_owner_sql(
        target_id,
        "SELECT jsonb_typeof(metadata->'agent_id'), metadata->>'agent_id' \
         FROM memories WHERE id = $1 FOR SHARE",
    ))
    .bind(target_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| to_store_err(DELETE_LINK_TARGET_LOOKUP, e))?;

    let source = source.as_ref().map_or(
        LinkEndpoint::Absent,
        |(owner_type, owner, addressee_type, addressee)| {
            LinkEndpoint::of_pg(
                owner_type.as_deref(),
                owner.as_deref(),
                addressee_type.as_deref(),
                addressee.as_deref(),
            )
        },
    );

    let target = target
        .as_ref()
        .map_or(LinkEndpoint::Absent, |(owner_type, owner)| {
            LinkEndpoint::of_pg(owner_type.as_deref(), owner.as_deref(), None, None)
        });

    delete_link_gate(
        source,
        target,
        source_id,
        ctx.effective_principal(),
        MutationSite::postgres(funnel::UNLINK),
    )
}

#[cfg(any(test, feature = "test-support"))]
fn pg_delete_link_owner_sql(id: &str, sql: &'static str) -> &'static str {
    if ai_memory_sal::delete_link_owner_9466::take_read_fault(id) {
        return ai_memory_sal::delete_link_owner_9466::READ_FAULT_SQL;
    }
    delete_link_owner_sql(id, sql)
}

#[cfg(not(any(test, feature = "test-support")))]
fn pg_delete_link_owner_sql(id: &str, sql: &'static str) -> &'static str {
    delete_link_owner_sql(id, sql)
}
