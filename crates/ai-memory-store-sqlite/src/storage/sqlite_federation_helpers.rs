// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite (`&rusqlite::Connection`) helpers shared by `store` (L3) and
//! `federation` (L4) without upward dependencies.
//!
//! Zero upward refs to L4/L5. Origin modules under `src/federation/` re-export
//! these items so all existing paths remain unchanged (single SSOT).

use std::collections::HashSet;

use anyhow::{Context, Result};
use rusqlite::{Connection, params};

use crate::models::LifecycleState;
#[cfg(feature = "sal")]
use crate::models::federation_store_dto::InboundTaintOp;
use crate::models::federation_store_dto::{
    REASON_INBOUND_ANCESTOR, REASON_KEY, ReflectionOrigin, TRACE_TARGET, is_lineage_relation,
    reflection_origin_from_memory,
};
use crate::storage::{
    CONTAMINATION_METADATA_KEY, LINEAGE_MAX_DEPTH, StampAuthority, contamination_marker, get,
    get_any, lineage_ancestors, record_stop, stamp_contaminated_descendants_as,
};

// ---------------------------------------------------------------------------
// Reflection origin lookup (`federation::reflection_bookkeeping`, L2-2)
// ---------------------------------------------------------------------------

/// v0.7.0 L2-2 — read-side lookup for the [`ReflectionOrigin`] record
/// of a memory by id. Backs the MCP `memory_reflection_origin` tool.
///
/// Returns `Ok(None)` when the id does not exist; returns a populated
/// record (with `is_reflection = false`) when the id exists but is not
/// a reflection — callers can then surface a clean "this memory is not
/// a reflection" response rather than a 404, which keeps the MCP tool's
/// shape uniform across reflection / non-reflection inputs.
///
/// # Errors
///
/// Wrapped rusqlite/SQL errors from the underlying `storage::get` call.
pub fn reflection_origin(conn: &Connection, id: &str) -> Result<Option<ReflectionOrigin>> {
    let mem = match get(conn, id).context("storage::get for reflection_origin")? {
        Some(m) => m,
        None => return Ok(None),
    };
    Ok(Some(reflection_origin_from_memory(&mem)))
}

// ---------------------------------------------------------------------------
// Inbound ancestor taint SQLite helpers (`federation::inbound_taint`, G-05)
// ---------------------------------------------------------------------------

/// Check whether `id` exists locally on SQLite with `lifecycle_state = 'contaminated'`.
fn is_contaminated_sqlite(conn: &Connection, id: &str) -> Result<bool> {
    Ok(get_any(conn, id)?.is_some_and(|m| m.lifecycle_state == LifecycleState::Contaminated))
}

/// Find any locally `contaminated` provenance ancestor of `memory_id` on
/// SQLite, checking:
/// 1. Direct candidate parents in `extra_parents` (and their bounded local
///    provenance ancestors via `lineage_ancestors`), and
/// 2. Existing local provenance ancestors of `memory_id` in `memory_links`.
pub fn find_contaminated_ancestor_sqlite(
    conn: &Connection,
    memory_id: &str,
    extra_parents: &[String],
) -> Result<Option<String>> {
    let mut visited = HashSet::<String>::new();

    for parent_id in extra_parents {
        if visited.insert(parent_id.clone()) && is_contaminated_sqlite(conn, parent_id)? {
            return Ok(Some(parent_id.clone()));
        }
        if let Ok(ancestors) = lineage_ancestors(conn, parent_id, LINEAGE_MAX_DEPTH) {
            for node in ancestors {
                if visited.insert(node.id.clone()) && is_contaminated_sqlite(conn, &node.id)? {
                    return Ok(Some(node.id));
                }
            }
        }
    }

    if let Ok(ancestors) = lineage_ancestors(conn, memory_id, LINEAGE_MAX_DEPTH) {
        for node in ancestors {
            if visited.insert(node.id.clone()) && is_contaminated_sqlite(conn, &node.id)? {
                return Ok(Some(node.id));
            }
        }
    }

    Ok(None)
}

/// Stamp `memory_id` (and any of its local provenance descendants) `Contaminated`
/// on SQLite when an inbound row or link connects it to a locally-contaminated
/// ancestor.
///
/// Idempotent and non-destructive: skips rows already `Contaminated`,
/// `Quarantined`, or `Tombstoned`, and bumps `version = version + 1`.
pub fn stamp_inbound_contaminated_sqlite(
    conn: &Connection,
    memory_id: &str,
    contaminated_from: &str,
) -> Result<bool> {
    record_stop::gate_storage_conn(conn)?;
    let Some(existing) = get_any(conn, memory_id)? else {
        return Ok(false);
    };
    let cur = existing.lifecycle_state;
    let cur_str = cur.as_str();
    let mut stamped_self = false;
    let already_has_marker = existing
        .metadata
        .get(CONTAMINATION_METADATA_KEY)
        .is_some_and(|v| !v.is_null());
    let should_stamp = match cur {
        LifecycleState::Tombstoned => false,
        LifecycleState::Contaminated | LifecycleState::Quarantined => !already_has_marker,
        _ => true,
    };
    if should_stamp {
        let now = chrono::Utc::now().to_rfc3339();
        let extra = [(
            REASON_KEY,
            serde_json::Value::String(REASON_INBOUND_ANCESTOR.to_string()),
        )];
        let prior_state = if cur == LifecycleState::Quarantined {
            LifecycleState::Open
        } else {
            cur
        };
        let target_state = if cur == LifecycleState::Quarantined {
            LifecycleState::Quarantined
        } else {
            LifecycleState::Contaminated
        };
        let mut meta = if existing.metadata.is_object() {
            existing.metadata
        } else {
            serde_json::json!({})
        };
        if let Some(map) = meta.as_object_mut() {
            map.insert(
                CONTAMINATION_METADATA_KEY.to_string(),
                contamination_marker::build(prior_state, contaminated_from, &now, &extra),
            );
        }
        let meta_ser = serde_json::to_string(&meta)?;
        let n = conn.execute(
            "UPDATE memories SET lifecycle_state = ?1, metadata = ?2, updated_at = ?3, \
             version = version + 1 WHERE id = ?4 AND lifecycle_state = ?5",
            params![target_state.as_str(), meta_ser, now, memory_id, cur_str],
        )?;
        stamped_self = n == 1;
        if stamped_self {
            tracing::warn!(
                target: TRACE_TARGET,
                memory_id = %memory_id,
                contaminated_from = %contaminated_from,
                preserved_quarantine = (cur == LifecycleState::Quarantined),
                "federation receive: stamped local row contaminated from inbound \
                 contaminated ancestor (#10646 G-05 / #10830 SEC-P1-7)"
            );
        }
    }
    // Cascade to any local provenance descendants of `memory_id` as well.
    let _ = stamp_contaminated_descendants_as(
        conn,
        memory_id,
        LINEAGE_MAX_DEPTH,
        StampAuthority::Admin,
    )?;
    Ok(stamped_self)
}

/// After applying an inbound link `(source_id -> target_id, relation)` on
/// SQLite, if `relation` is a provenance edge and `target_id` is locally
/// `contaminated`, stamp `source_id` and its local descendants `Contaminated`.
pub fn propagate_inbound_link_taint_sqlite(
    conn: &Connection,
    source_id: &str,
    target_id: &str,
    relation: &str,
) -> Result<bool> {
    if !is_lineage_relation(relation) {
        return Ok(false);
    }
    if !is_contaminated_sqlite(conn, target_id)? {
        return Ok(false);
    }
    stamp_inbound_contaminated_sqlite(conn, source_id, target_id)
}

/// Dispatch [`InboundTaintOp`] against a SQLite connection.
#[cfg(feature = "sal")]
pub fn inbound_taint_op_sqlite(
    conn: &Connection,
    op: InboundTaintOp<'_>,
) -> Result<Option<String>> {
    match op {
        InboundTaintOp::FindContaminatedAncestor {
            memory_id,
            extra_parents,
        } => find_contaminated_ancestor_sqlite(conn, memory_id, extra_parents),
        InboundTaintOp::StampContaminated {
            memory_id,
            contaminated_from,
        } => {
            if stamp_inbound_contaminated_sqlite(conn, memory_id, contaminated_from)? {
                Ok(Some(memory_id.to_string()))
            } else {
                Ok(None)
            }
        }
        InboundTaintOp::PropagateLink {
            source_id,
            target_id,
            relation,
        } => {
            if propagate_inbound_link_taint_sqlite(conn, source_id, target_id, relation)? {
                Ok(Some(source_id.to_string()))
            } else {
                Ok(None)
            }
        }
    }
}
