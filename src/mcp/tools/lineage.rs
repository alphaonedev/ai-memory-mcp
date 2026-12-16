// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_lineage` handler (v0.9.0 G13-mem, #1859).
//!
//! The memory-derivation lineage-DAG query surface: walks the provenance
//! subset P = {`derived_from`, `reflects_on`, `derives_from`} of
//! `memory_links` from a root memory, returning its ANCESTORS (the older
//! memories it was derived from, transitively) or DESCENDANTS (the newer
//! memories derived from it). Tombstoned ancestors ARE included — a
//! consolidated-away source is still an ancestor; conserving it is the
//! whole point of the lineage-DAG.

use crate::mcp::tool_schema::McpTool;
use crate::{db, validate};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

/// v0.9.0 G13-mem (#1859) — the `direction` wire literal for an
/// ancestors walk (the default).
pub const LINEAGE_DIRECTION_ANCESTORS: &str = "ancestors";
/// v0.9.0 G13-mem (#1859) — the `direction` wire literal for a
/// descendants walk.
pub const LINEAGE_DIRECTION_DESCENDANTS: &str = "descendants";

/// v0.9.0 G13-mem (#1859) — request body for `memory_lineage`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct LineageRequest {
    /// Root memory id to walk from.
    pub id: String,

    /// "ancestors" (default) or "descendants".
    #[serde(default)]
    pub direction: Option<String>,

    /// Max hops, default 5, ceiling 5.
    #[serde(default)]
    pub max_depth: Option<i64>,
}

/// v0.9.0 G13-mem (#1859) — `McpTool` impl for `memory_lineage`.
#[allow(dead_code)]
pub struct LineageTool;

impl McpTool for LineageTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_LINEAGE
    }
    fn description() -> &'static str {
        "Walk a memory's derivation lineage (ancestors or descendants) over provenance links."
    }
    fn docs() -> &'static str {
        "G13: directional walk over the provenance relations derived_from/reflects_on/derives_from. \
         Returns {id, cid, relation, depth} per node; tombstoned ancestors included. max_depth<=5."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<LineageRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Graph.name()
    }
}

/// v0.9.0 G13-mem (#1859) — `memory_lineage` handler. Backend dispatch
/// lives in the SAL: the SQLite path goes through `db::lineage_ancestors`
/// / `db::lineage_descendants` (recursive CTE); a Postgres deployment
/// routes through `PostgresStore::lineage_traverse`, which dispatches on
/// the resolved [`crate::store::KgBackend`] (AGE Cypher when installed —
/// with the deferred-projection CTE reroute — recursive CTE otherwise).
/// The wire shape is identical across backends: `nodes` is a
/// shortest-hop-deduplicated list of `{id, cid, relation, depth}` ordered
/// by depth then id.
pub fn handle_lineage(
    conn: &rusqlite::Connection,
    params: &Value,
    caller: Option<&str>,
) -> Result<Value, String> {
    let id = params["id"]
        .as_str()
        .ok_or(crate::errors::msg::ID_REQUIRED)?;
    validate::validate_id(id).map_err(|e| e.to_string())?;

    // #3498: naming an anchor explicitly requests its namespace.
    // Use the unfiltered row so hidden lifecycle states
    // cannot skip the source check (#3270); lookup failures fail closed.
    {
        match db::get_any(conn, id) {
            Ok(Some(mem))
                if !crate::visibility::is_readable_on_query(&mem, caller, Some(&mem.namespace)) =>
            {
                return Err(crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER.to_string());
            }
            // Visible row (incl. the owner's own hidden root) or a genuinely
            // absent root → proceed unchanged.
            Ok(_) => {}
            Err(e) => {
                tracing::error!("handle_lineage: root ownership lookup failed: {e}");
                return Err(crate::errors::msg::INTERNAL_SERVER_ERROR.to_string());
            }
        }
    }

    let direction = params[crate::mcp::param_names::DIRECTION]
        .as_str()
        .unwrap_or(LINEAGE_DIRECTION_ANCESTORS);
    let max_depth = params["max_depth"]
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(db::LINEAGE_MAX_DEPTH);

    let nodes = match direction {
        LINEAGE_DIRECTION_ANCESTORS => db::lineage_ancestors(conn, id, max_depth),
        LINEAGE_DIRECTION_DESCENDANTS => db::lineage_descendants(conn, id, max_depth),
        other => {
            return Err(format!(
                "invalid direction '{other}' (expected '{LINEAGE_DIRECTION_ANCESTORS}' or \
                 '{LINEAGE_DIRECTION_DESCENDANTS}')"
            ));
        }
    }
    // Depth-budget violations keep their message verbatim through the
    // funnel typed refusal root (the kg_query/find_paths convention) so
    // callers can tell "you asked for too much" from a real fault; driver
    // faults render as the storage class.
    .map_err(|e| crate::mcp::error_text::mcp_foreign_err("lineage", e))?;

    let nodes: Vec<_> = nodes
        .into_iter()
        .filter(|node| {
            matches!(db::get_any(conn, &node.id), Ok(Some(mem))
            if crate::visibility::is_readable_on_query(&mem, caller, None))
        })
        .collect();

    // v1.0.0 R20 (#1958) — surface the root's read-time min-propagated trust
    // tier: min(own attest_level, all recorded ancestors' attest_levels) over
    // P. It is a property of the root (its ancestry), independent of the walk
    // direction, so it is computed once here. ESTIMABLE — bounded by recorded
    // provenance completeness.
    let propagated_trust = db::propagated_trust_tier(conn, id, db::LINEAGE_MAX_DEPTH)
        .map(|t| t.as_str())
        .unwrap_or_else(|_| crate::trust::TrustTier::Unattested.as_str());

    Ok(json!({
        "id": id,
        "direction": direction,
        "nodes": nodes,
        "count": nodes.len(),
        "propagated_trust": propagated_trust,
    }))
}

#[cfg(test)]
mod g13_1859_tests {
    //! G13-mem (#1859) — schema-parity + handler behavior for
    //! `memory_lineage`.
    use super::*;
    use crate::mcp::d1_4_985_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn memory_lineage_parity_1859() {
        let derived = derived_props_for::<LineageRequest>();
        assert_property_set_parity("memory_lineage", &derived);
        assert_descriptions_match("memory_lineage", &derived);
    }

    #[test]
    fn memory_lineage_tool_metadata_1859() {
        assert_eq!(LineageTool::name(), "memory_lineage");
        assert_eq!(LineageTool::family(), "graph");
    }

    #[test]
    fn memory_lineage_rejects_missing_id_and_bad_direction() {
        let conn = db::open(std::path::Path::new(":memory:")).unwrap();
        let err = handle_lineage(&conn, &json!({}), None).unwrap_err();
        assert_eq!(err, crate::errors::msg::ID_REQUIRED);

        let err = handle_lineage(
            &conn,
            &json!({"id": "11111111-1111-4111-8111-111111111111", "direction": "sideways"}),
            None,
        )
        .unwrap_err();
        assert!(err.contains("invalid direction"), "got: {err}");
    }

    #[test]
    fn memory_lineage_empty_walk_returns_zero_count() {
        let conn = db::open(std::path::Path::new(":memory:")).unwrap();
        let mem = crate::models::Memory {
            id: "22222222-2222-4222-8222-222222222222".to_string(),
            title: "root".to_string(),
            content: "no provenance".to_string(),
            created_at: chrono::Utc::now().to_rfc3339(),
            updated_at: chrono::Utc::now().to_rfc3339(),
            ..Default::default()
        };
        db::insert(&conn, &mem).unwrap();
        let out = handle_lineage(&conn, &json!({"id": mem.id}), None).unwrap();
        assert_eq!(out["count"], 0);
        assert_eq!(out["direction"], "ancestors");
        assert!(out["nodes"].as_array().unwrap().is_empty());
    }

    /// Insert a row owned by `owner`, then raw-tombstone it (bypassing the
    /// transition gate, exactly as the consolidation / quarantine system
    /// paths do), so `db::get` hides it but `db::get_any` still sees it.
    fn seed_owned_tombstoned(conn: &rusqlite::Connection, id: &str, owner: &str) {
        let mut mem = crate::models::Memory {
            id: id.to_string(),
            title: "private root".to_string(),
            content: "secret ancestry".to_string(),
            created_at: chrono::Utc::now().to_rfc3339(),
            updated_at: chrono::Utc::now().to_rfc3339(),
            ..Default::default()
        };
        mem.metadata = json!({ "agent_id": owner });
        db::insert(conn, &mem).unwrap();
        conn.execute(
            "UPDATE memories SET lifecycle_state = 'tombstoned' WHERE id = ?1",
            rusqlite::params![id],
        )
        .unwrap();
    }

    /// v1.0.0 #3270 — the caller-owns gate is TOTAL over a HIDDEN root. Before
    /// the fix, `db::get` returned `Ok(None)` for a tombstoned row, so the
    /// `if let Ok(Some(mem))` chain skipped the gate and a NON-owner walked the
    /// owner's conserved ancestry. The gate now reads unfiltered: a non-owner
    /// is refused, the owner still gets through.
    #[test]
    fn memory_lineage_hidden_root_refuses_non_owner_and_admits_owner() {
        let conn = db::open(std::path::Path::new(":memory:")).unwrap();
        let id = "33333333-3333-4333-8333-333333333333";
        seed_owned_tombstoned(&conn, id, "alice");

        // Non-owner is refused (was: silently walked the hidden root).
        let err = handle_lineage(&conn, &json!({ "id": id }), Some("bob")).unwrap_err();
        assert_eq!(
            err,
            crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER,
            "a non-owner must be refused the hidden root's lineage (no cross-principal disclosure)"
        );

        // Owner keeps access to their own tombstoned root's conserved lineage.
        let out = handle_lineage(&conn, &json!({ "id": id }), Some("alice")).unwrap();
        assert_eq!(out["count"], 0);
    }
}
