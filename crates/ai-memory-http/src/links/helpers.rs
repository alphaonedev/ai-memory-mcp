// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! ≤600-LOC target.
//!
//! Functions in this module:
//!   - `verify_link_handler`    (POST   /api/v1/links/verify)
//!   - `create_link`            (POST   /api/v1/links)
//!   - `delete_link`            (DELETE /api/v1/links)
//!   - `get_links`              (GET    /api/v1/links/{id})

#![allow(clippy::too_many_lines)]

use crate::identity::owner_stamp::LinkEndpoint;
use crate::models::LinkBody;

/// Explicitly parse a JSON object into [`LinkBody`] without
/// `serde_json::from_value`, avoiding CodeQL `rust/unsafe-deserialization`
/// findings on untrusted HTTP JSON bodies.
pub(super) fn parse_link_body(raw: &serde_json::Value) -> Result<LinkBody, String> {
    let obj = raw
        .as_object()
        .ok_or_else(|| "expected JSON object body".to_string())?;
    let opt_str = |key: &str| -> Result<Option<String>, String> {
        match obj.get(key) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(format!("invalid type for field `{key}`: expected string")),
        }
    };
    let opt_bool = |key: &str| -> Result<Option<bool>, String> {
        match obj.get(key) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::Bool(b)) => Ok(Some(*b)),
            Some(_) => Err(format!("invalid type for field `{key}`: expected boolean")),
        }
    };
    Ok(LinkBody {
        source_id: opt_str(crate::mcp::param_names::SOURCE_ID)?,
        from: opt_str("from")?,
        target_id: opt_str(crate::mcp::param_names::TARGET_ID)?,
        to: opt_str("to")?,
        relation: opt_str(crate::mcp::param_names::RELATION)?,
        rel_type: opt_str("rel_type")?,
        auto_close_superseded: opt_bool(crate::models::field_names::AUTO_CLOSE_SUPERSEDED)?,
    })
}

/// v0.7.0 G-PHASE-E-1 (#706) — canonical field whitelist for the
/// `/api/v1/links` create + delete bodies. Includes the canonical names
/// and the S82 aliases (`from` / `to` / `rel_type`). Any field outside
/// this set surfaces as a structured `unknown_field` 400 rather than
/// being silently defaulted (the pre-#706 behaviour, where a typoed
/// `link_type` would land a link with `relation = "related_to"`).
pub(super) const ALLOWED_LINK_BODY_FIELDS: &[&str] = &[
    "source_id",
    "from",
    "target_id",
    "to",
    "relation",
    "rel_type",
    crate::models::field_names::AUTO_CLOSE_SUPERSEDED,
];

/// Shared structured 400 error tag for rejected unknown JSON body keys.
pub(super) const ERR_UNKNOWN_FIELD: &str = "unknown_field";

/// v0.7.0 G-PHASE-E-1 (#706) — closed set of relation values accepted
/// by the SQL CHECK constraint on `memory_links.relation` (migration
/// 0027). Used to surface a structured `invalid_relation` 400 from the
/// HTTP handler before the INSERT crashes with a generic CHECK error.
pub(super) const ALLOWED_LINK_RELATIONS: &[&str] = &[
    crate::models::MemoryLinkRelation::RelatedTo.as_str(),
    crate::models::MemoryLinkRelation::Supersedes.as_str(),
    crate::models::MemoryLinkRelation::Contradicts.as_str(),
    crate::models::MemoryLinkRelation::DerivedFrom.as_str(),
    crate::models::MemoryLinkRelation::ReflectsOn.as_str(),
];

/// Return the list of unknown fields in `raw` against
/// [`ALLOWED_LINK_BODY_FIELDS`]. Returns `None` when every key is
/// recognised (including the empty-body case) so callers can use
/// `if let Some(unknown) = …` to branch cleanly into the 400 path.
pub(super) fn unknown_link_body_fields(raw: &serde_json::Value) -> Option<Vec<String>> {
    let obj = raw.as_object()?;
    let mut unknown: Vec<String> = obj
        .keys()
        .filter(|k| !ALLOWED_LINK_BODY_FIELDS.contains(&k.as_str()))
        .cloned()
        .collect();
    if unknown.is_empty() {
        None
    } else {
        unknown.sort();
        Some(unknown)
    }
}

/// #9466 — one endpoint of the sqlite `DELETE /api/v1/links` decision: an
/// absent row is `Absent`, a present row is classified from its `metadata`
/// AS STORED, and a present row whose stored column did not decode is
/// `LinkEndpoint::UNDECODABLE` (never `{}`).
pub(super) fn stored_endpoint<'a>(
    row: Option<&crate::models::Memory>,
    stored: Option<&'a serde_json::Value>,
) -> LinkEndpoint<'a> {
    LinkEndpoint::of_stored(row.map(|_| stored))
}

/// #9466 — the `metadata` column of one endpoint row AS STORED, for the
/// sqlite `DELETE /api/v1/links` owner decision: `Some(value)` when it is
/// JSON text, `None` when it is anything else (the decision reads that as an
/// undecodable owner, never as `{}`), and `None` for an absent row too (the
/// caller already knows absence from `db::get`).
pub(super) fn endpoint_metadata_as_stored(
    conn: &rusqlite::Connection,
    id: &str,
) -> rusqlite::Result<Option<serde_json::Value>> {
    use rusqlite::OptionalExtension as _;
    let raw: Option<rusqlite::types::Value> = conn
        .query_row(
            crate::storage::MEMORY_METADATA_BY_ID_SQL,
            rusqlite::params![id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(match raw {
        Some(rusqlite::types::Value::Text(text)) => serde_json::from_str(&text).ok(),
        _ => None,
    })
}

/// `#10839` — pre-authorize target ownership on PostgreSQL before creating a
/// `supersedes` link with `auto_close_superseded=true`.
#[cfg(feature = "sal")]
pub(super) async fn authorize_pg_auto_close_target(
    app: &crate::handlers::AppState,
    ctx: &crate::store::CallerContext,
    caller: &str,
    target_id: &str,
) -> Result<crate::models::Memory, axum::response::Response> {
    match app.store.get(ctx, target_id).await {
        Ok(tgt) => {
            if !crate::identity::owner_stamp::metadata_admits_mutation(
                &tgt.metadata,
                target_id,
                caller,
                true,
                crate::identity::owner_stamp::MutationSite::postgres(
                    crate::identity::owner_stamp::funnel::LINK,
                ),
            ) {
                return Err(crate::handlers::parity::owner_gate_refusal(
                    crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY,
                    Some(caller),
                    crate::handlers::parity::RefusedResource::Memory(target_id),
                ));
            }
            Ok(tgt)
        }
        Err(crate::store::StoreError::NotFound { .. }) => {
            Err(crate::handlers::parity::not_visible_refusal(
                crate::handlers::parity::RefusedResource::Memory(target_id),
            ))
        }
        Err(e) => Err(crate::handlers::store_err_to_response(e)),
    }
}

/// `#10839` — pre-authorize target ownership on SQLite before creating a
/// `supersedes` link with `auto_close_superseded=true`.
pub(super) fn authorize_sqlite_auto_close_target(
    conn: &rusqlite::Connection,
    caller: &str,
    target_id: &str,
) -> Result<crate::models::Memory, axum::response::Response> {
    use crate::handlers::parity::{RefusedResource, not_visible_refusal, owner_gate_refusal};
    let target = match crate::db::get(conn, target_id) {
        Ok(Some(m)) => m,
        Ok(None) => return Err(not_visible_refusal(RefusedResource::Memory(target_id))),
        Err(error) => return Err(crate::handlers::errors::handler_error_500(&error)),
    };
    if caller != crate::identity::sentinels::DAEMON_PRINCIPAL
        && !crate::identity::owner_stamp::metadata_admits_mutation(
            &target.metadata,
            target_id,
            caller,
            true,
            crate::identity::owner_stamp::MutationSite::sqlite(
                crate::identity::owner_stamp::funnel::LINK,
            ),
        )
    {
        return Err(owner_gate_refusal(
            crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY,
            Some(caller),
            RefusedResource::Memory(target_id),
        ));
    }
    Ok(target)
}

/// #8994 / `#10830` (`PERF-P1-3`) — check that the caller can READ the
/// PostgreSQL `create_link` source, returning `Ok(Some(source_mem))`.
#[cfg(feature = "sal")]
pub(super) async fn fetch_pg_create_link_source(
    app: &crate::handlers::AppState,
    headers: &axum::http::HeaderMap,
    caller: &str,
    source_id: &str,
) -> Result<Option<crate::models::Memory>, axum::response::Response> {
    use crate::handlers::parity::{RefusedResource, not_visible_refusal};
    if caller == crate::identity::sentinels::DAEMON_PRINCIPAL {
        return Ok(None);
    }
    let ctx = crate::handlers::parity::http_caller_ctx_checked(headers, None)?;
    match app.store.get(&ctx, source_id).await {
        Ok(mem) => Ok(Some(mem)),
        Err(crate::store::StoreError::NotFound { .. }) => Err(not_visible_refusal(
            RefusedResource::SourceMemory(source_id),
        )),
        Err(e) => Err(crate::handlers::store_err_to_response(e)),
    }
}

/// `#10830` (`PERF-P1-3`) — test whether an already-fetched endpoint row is
/// readable under `ctx`.
#[cfg(feature = "sal")]
pub(super) fn pg_endpoint_readable_for_ctx(
    mem: &crate::models::Memory,
    ctx: &crate::store::CallerContext,
) -> bool {
    let principal = ctx.effective_principal();
    ctx.bypass_visibility
        || principal == crate::identity::sentinels::DAEMON_PRINCIPAL
        || crate::visibility::is_readable_on_query(mem, Some(principal), Some(&mem.namespace))
}
