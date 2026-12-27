// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_find_paths` handler.

use crate::param_names;
use crate::tool_schema::McpTool;
use crate::{db, validate};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

// --- D1.4 (#985): per-tool McpTool impl for `memory_find_paths` (graph family) ---

/// v0.7.0 #972 D1.4 (#985) — request body for `memory_find_paths`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct FindPathsRequest {
    /// Path origin.
    pub source_id: String,

    /// Path destination.
    pub target_id: String,

    /// Max hops, default 4, ceiling 7.
    #[serde(default)]
    pub max_depth: Option<i64>,

    /// Max paths (shortest-first), default 10, ceiling 50.
    #[serde(default)]
    pub max_results: Option<i64>,

    /// When true, include historically-invalidated edges.
    #[serde(default)]
    pub include_invalidated: Option<bool>,
}

/// v0.7.0 #972 D1.4 (#985) — `McpTool` impl for `memory_find_paths`.
#[allow(dead_code)]
pub struct FindPathsTool;

impl McpTool for FindPathsTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_FIND_PATHS
    }
    fn description() -> &'static str {
        "Enumerate up to N paths through the KG between two memories (BFS, max_depth<=7)."
    }
    fn docs() -> &'static str {
        "J7: undirected BFS over memory_links with cycle detection. Returns id chains source-first. max_depth<=7, max_results<=50."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<FindPathsRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Graph.name()
    }
}

/// v0.7 J7 — `memory_find_paths` handler. Enumerates up to `max_results`
/// paths through the KG between two memories using BFS with cycle
/// detection. Backend dispatch lives in the SAL — the SQLite path goes
/// through `db::find_paths` (recursive CTE); a Postgres deployment
/// would route through `PostgresStore::find_paths` which dispatches on
/// the resolved [`crate::store::KgBackend`] (Cypher when AGE is
/// installed, recursive CTE otherwise). The wire shape is identical
/// across backends: `paths` is a list of id chains where each chain
/// has `source_id` first and `target_id` last.
pub fn handle_find_paths(
    conn: &rusqlite::Connection,
    params: &Value,
    caller: Option<&str>,
) -> Result<Value, String> {
    let source_id = params["source_id"]
        .as_str()
        .ok_or(crate::errors::msg::SOURCE_ID_REQUIRED)?;
    let target_id = params["target_id"]
        .as_str()
        .ok_or(crate::errors::msg::TARGET_ID_REQUIRED)?;
    validate::validate_id(source_id).map_err(|e| e.to_string())?;
    validate::validate_id(target_id).map_err(|e| e.to_string())?;

    // #3498: naming an anchor explicitly requests its namespace.
    // Use the unfiltered row so hidden lifecycle states
    // cannot skip the source check (#3270); lookup failures fail closed.
    {
        match db::get_any(conn, source_id) {
            Ok(Some(mem))
                if !crate::visibility::is_readable_on_query(&mem, caller, Some(&mem.namespace)) =>
            {
                return Err(crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER.to_string());
            }
            Ok(_) => {}
            Err(e) => {
                tracing::error!("handle_find_paths: source ownership lookup failed: {e}");
                return Err(crate::errors::msg::INTERNAL_SERVER_ERROR.to_string());
            }
        }
    }

    // #3171 — both are declared `integer` (i64) but read via `as_u64`, so a
    // schema-valid NEGATIVE read as ABSENT and silently took the server
    // default (`max_depth` 4 / `max_results` 10) — a caller asking for a
    // narrower traversal got a WIDER one, with a success response.
    let max_depth = crate::param_guard::optional_non_negative_u64(params, param_names::MAX_DEPTH)?
        .and_then(|n| usize::try_from(n).ok());
    let max_results =
        crate::param_guard::optional_non_negative_u64(params, param_names::MAX_RESULTS)?
            .and_then(|n| usize::try_from(n).ok());
    // NHI-P3-T7 (v0.7.0 NHI testing): default to "current view" —
    // exclude edges whose `valid_until` lies in the past. Caller can
    // pass `include_invalidated=true` to traverse the full historical
    // link graph (still covered by `memory_kg_timeline`).
    let include_invalidated = params[crate::models::field_names::INCLUDE_INVALIDATED]
        .as_bool()
        .unwrap_or(false);

    let paths = db::find_paths(
        conn,
        source_id,
        target_id,
        max_depth,
        max_results,
        include_invalidated,
    )
    // Match the kg_query convention: a depth-budget violation is OUR typed
    // `StorageError::TraversalBudgetExceeded`, which the #3713 funnel passes
    // through verbatim so callers can distinguish "you asked for too much"
    // from a real fault; a driver fault is logged and rendered as its class.
    .map_err(|e| crate::error_text::mcp_foreign_err("find_paths", e))?;

    let paths: Vec<_> = paths
        .into_iter()
        .filter(|path| {
            path.iter().all(|id| {
                matches!(db::get_any(conn, id), Ok(Some(mem))
                if mem.lifecycle_state.is_recall_visible()
                    && crate::visibility::is_readable_on_query(
                        &mem,
                        caller,
                        (id == source_id || id == target_id).then_some(mem.namespace.as_str()),
                    ))
            })
        })
        .collect();

    Ok(json!({
        "source_id": source_id,
        "target_id": target_id,
        "paths": paths,
        "count": paths.len(),
    }))
}

#[cfg(test)]
mod d1_4_985_tests {
    //! D1.4 (#985) — schema-parity for `memory_find_paths`.
    use super::*;
    use crate::d1_4_985_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn memory_find_paths_parity_985() {
        let derived = derived_props_for::<FindPathsRequest>();
        assert_property_set_parity("memory_find_paths", &derived);
        assert_descriptions_match("memory_find_paths", &derived);
    }

    #[test]
    fn memory_find_paths_tool_metadata_985() {
        assert_eq!(FindPathsTool::name(), "memory_find_paths");
        assert_eq!(FindPathsTool::family(), "graph");
    }

    /// v1.0.0 #3270 — the source-owner gate is TOTAL over a HIDDEN source. A
    /// non-owner must be refused before the id-chain walk even when the source
    /// row is tombstoned (which #3235 made `db::get` hide, silently skipping
    /// the pre-fix gate).
    #[test]
    fn memory_find_paths_hidden_source_refuses_non_owner() {
        let conn = db::open(std::path::Path::new(":memory:")).unwrap();
        let source_id = "44444444-4444-4444-8444-444444444444";
        let target_id = "55555555-5555-4555-8555-555555555555";
        let mut src = crate::models::Memory {
            id: source_id.to_string(),
            title: "private source".to_string(),
            content: "secret".to_string(),
            created_at: chrono::Utc::now().to_rfc3339(),
            updated_at: chrono::Utc::now().to_rfc3339(),
            ..Default::default()
        };
        src.metadata = json!({ "agent_id": "alice" });
        db::insert(&conn, &src).unwrap();
        conn.execute(
            "UPDATE memories SET lifecycle_state = 'tombstoned' WHERE id = ?1",
            rusqlite::params![source_id],
        )
        .unwrap();

        let err = handle_find_paths(
            &conn,
            &json!({ "source_id": source_id, "target_id": target_id }),
            Some("bob"),
        )
        .unwrap_err();
        assert_eq!(err, crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER);

        // Owner still proceeds (empty path set, not an authz refusal).
        let out = handle_find_paths(
            &conn,
            &json!({ "source_id": source_id, "target_id": target_id }),
            Some("alice"),
        )
        .unwrap();
        assert_eq!(out["count"], 0);
    }
}
