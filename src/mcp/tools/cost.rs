// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_cost` handler — v1.0.0 #3323 (G-12).
//!
//! Read-only live cost observability surface over the `#3323` per-namespace
//! and per-lineage token/cost accounting counters (`token_cost_counters`),
//! derived recall ledger (`recall_observations`), and optional caller-reported
//! LLM spend attribution (`metadata.cost_attribution`).
//!
//! Stays live under record-stop (pure read, zero database mutations).

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use crate::cost::{CostQuery, CostReport};
use crate::mcp::param_names;
use crate::mcp::registry::McpTool;
use crate::storage as db;

/// Request body for `memory_cost` (no `deny_unknown_fields` per MCP convention).
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct CostRequest {
    /// Restrict cost report to one namespace (mutually exclusive with
    /// `lineage_id` and `all_namespaces`).
    #[serde(default)]
    pub namespace: Option<String>,

    /// Roll up cost across a memory's derivation lineage: `lineage_id` root
    /// plus its `derives_from` provenance descendants (mutually exclusive with
    /// `namespace` and `all_namespaces`).
    #[serde(default)]
    pub lineage_id: Option<String>,

    /// Max provenance-DAG depth for `lineage_id` (1..=5, default 5).
    #[serde(default)]
    pub max_depth: Option<usize>,

    /// Return cost rollups across all metered namespaces ordered most-expensive
    /// first. Default when neither `namespace` nor `lineage_id` is supplied.
    #[serde(default)]
    pub all_namespaces: Option<bool>,
}

/// `McpTool` registration for `memory_cost`.
#[allow(dead_code)]
pub struct CostTool;

impl McpTool for CostTool {
    fn name() -> &'static str {
        crate::mcp::registry::tool_names::MEMORY_COST
    }

    fn description() -> &'static str {
        "Inspect live per-namespace or per-lineage token/cost rollups and optional LLM spend attribution (read-only)."
    }

    fn docs() -> &'static str {
        "#3323 (G-12) read-only cost observability. Pass `namespace` for one namespace rollup, \
         `lineage_id` (with optional `max_depth` 1..=5) for a root + provenance-descendants \
         cascade rollup, or `all_namespaces: true` (default when no selector is passed) for all \
         metered namespaces ordered most-expensive first. Reports deterministic cl100k content-token \
         metering (`tokens_written`, `tokens_recalled`, `micro_usd`, `usd`) plus optional \
         caller-reported LLM spend attribution (`model`, `estimated_usd_micros`) when attached in \
         memory metadata. Pure read — stays live under record-stop."
    }

    fn input_schema() -> Value {
        crate::mcp::registry::input_schema_for::<CostRequest>()
    }

    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// Closed-vocabulary error enum for `memory_cost` (satisfies QUAL-6 typed-error
/// discipline and guarantees zero foreign DB/SQLite error text can ever cross
/// the MCP caller boundary).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CostToolError {
    InvalidInput(String),
    NotFound(String),
    Forbidden,
    Internal,
}

impl CostToolError {
    /// Convert to a closed-vocabulary MCP caller error string without exposing
    /// any foreign database or I/O error text.
    #[must_use]
    pub fn into_caller_message(self) -> String {
        match self {
            Self::InvalidInput(msg) => msg,
            Self::NotFound(id) => crate::errors::msg::not_found(&id),
            Self::Forbidden => crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER.to_string(),
            Self::Internal => crate::errors::msg::INTERNAL_SERVER_ERROR.to_string(),
        }
    }
}

impl std::fmt::Display for CostToolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidInput(msg) => f.write_str(msg),
            Self::NotFound(id) => f.write_str(&crate::errors::msg::not_found(id)),
            Self::Forbidden => f.write_str(crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER),
            Self::Internal => f.write_str(crate::errors::msg::INTERNAL_SERVER_ERROR),
        }
    }
}

impl std::error::Error for CostToolError {}

/// MCP `memory_cost` handler.
///
/// Under a multi-tenant caller (`caller = Some(agent_id)`), `lineage_id` mode
/// enforces [`crate::visibility::is_readable_on_query`] on the lineage root and
/// filters descendants to the caller's readable closure so a tenant cannot
/// probe a foreign private cascade's cost.
///
/// # Errors
///
/// Returns a closed-vocabulary [`CostToolError`] on invalid/conflicting
/// parameters, unauthorized lineage root access, or substrate read failure.
pub fn handle_cost(
    conn: &rusqlite::Connection,
    params: &Value,
    caller: Option<&str>,
) -> Result<Value, CostToolError> {
    let namespace = params.get(param_names::NAMESPACE).and_then(Value::as_str);
    let lineage_id = params.get(param_names::LINEAGE_ID).and_then(Value::as_str);
    let all_namespaces = params
        .get(param_names::ALL_NAMESPACES)
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let max_depth = match params.get(param_names::MAX_DEPTH) {
        None | Some(Value::Null) => None,
        Some(v) => {
            let raw = v.as_u64().ok_or_else(|| {
                CostToolError::InvalidInput(
                    "invalid max_depth: expected non-negative integer".to_string(),
                )
            })?;
            Some(usize::try_from(raw).unwrap_or(usize::MAX))
        }
    };

    let query = CostQuery::parse(namespace, lineage_id, max_depth, all_namespaces)
        .map_err(|e| CostToolError::InvalidInput(e.to_string()))?;

    let report = match &query {
        CostQuery::Lineage { root_id, max_depth } => {
            if let Some(caller_id) = caller {
                // Multi-tenant MCP posture (#1800 / #3549): enforce root
                // readability via the one shared read funnel, then roll up
                // only the caller-readable closure so private foreign
                // descendants are never summed into the caller's figure.
                match db::get_any(conn, root_id) {
                    Ok(Some(root)) => {
                        if !crate::visibility::is_readable_on_query(
                            &root,
                            Some(caller_id),
                            Some(&root.namespace),
                        ) {
                            return Err(CostToolError::Forbidden);
                        }
                    }
                    Ok(None) => {
                        return Err(CostToolError::NotFound(root_id.clone()));
                    }
                    Err(e) => {
                        tracing::error!(
                            op = "cost_lineage_root_lookup",
                            error = %e,
                            "handle_cost failed"
                        );
                        return Err(CostToolError::Internal);
                    }
                }
                let mut visible_ids = BTreeSet::new();
                visible_ids.insert(root_id.clone());
                let descendants =
                    db::lineage_descendants(conn, root_id, *max_depth).map_err(|e| {
                        tracing::error!(
                            op = "lineage_descendants",
                            error = %e,
                            "handle_cost failed"
                        );
                        CostToolError::Internal
                    })?;
                for node in descendants {
                    match db::get_any(conn, &node.id) {
                        Ok(Some(mem))
                            if crate::visibility::is_readable_on_query(
                                &mem,
                                Some(caller_id),
                                Some(&mem.namespace),
                            ) =>
                        {
                            visible_ids.insert(node.id);
                        }
                        Ok(_) => {}
                        Err(e) => {
                            tracing::error!(
                                op = "cost_lineage_node_lookup",
                                error = %e,
                                "handle_cost failed"
                            );
                            return Err(CostToolError::Internal);
                        }
                    }
                }
                let rollup = crate::cost::lineage_nodes_rollup(conn, root_id, &visible_ids)
                    .map_err(|e| {
                        tracing::error!(
                            op = "lineage_nodes_rollup",
                            error = %e,
                            "handle_cost failed"
                        );
                        CostToolError::Internal
                    })?;
                CostReport::from_lineage(root_id, *max_depth, &rollup)
            } else {
                crate::cost::execute_query_sqlite(conn, &query).map_err(|e| {
                    tracing::error!(op = "cost_query", error = %e, "handle_cost failed");
                    CostToolError::Internal
                })?
            }
        }
        CostQuery::Namespace { .. } | CostQuery::AllNamespaces => {
            crate::cost::execute_query_sqlite(conn, &query).map_err(|e| {
                tracing::error!(op = "cost_query", error = %e, "handle_cost failed");
                CostToolError::Internal
            })?
        }
    };

    serde_json::to_value(&report).map_err(|e| {
        tracing::error!(op = "cost_serialize", error = %e, "handle_cost failed");
        CostToolError::Internal
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cost::{LlmSpendAttribution, attach_llm_spend_attribution};
    use crate::models::{Memory, MemoryLinkRelation, Tier};
    use serde_json::json;

    fn fresh_conn() -> rusqlite::Connection {
        db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
    }

    fn seed_mem(
        conn: &rusqlite::Connection,
        id: &str,
        ns: &str,
        content: &str,
        agent: &str,
        scope: &str,
        attr: Option<LlmSpendAttribution>,
    ) {
        let mut metadata = json!({ "agent_id": agent, "scope": scope });
        if let Some(a) = attr {
            assert!(attach_llm_spend_attribution(&mut metadata, &a));
        }
        let m = Memory {
            id: id.to_string(),
            namespace: ns.to_string(),
            title: id.to_string(),
            content: content.to_string(),
            tier: Tier::Long,
            metadata,
            created_at: "2026-02-01T00:00:00+00:00".to_string(),
            updated_at: "2026-02-01T00:00:00+00:00".to_string(),
            ..Memory::default()
        };
        db::insert(conn, &m).expect("insert memory");
    }

    #[test]
    fn cost_tool_metadata_is_power_family() {
        assert_eq!(CostTool::name(), "memory_cost");
        assert_eq!(CostTool::family(), "power");
        let schema = CostTool::input_schema();
        let props = schema["properties"].as_object().expect("properties object");
        for key in ["namespace", "lineage_id", "max_depth", "all_namespaces"] {
            assert!(props.contains_key(key), "schema missing property {key}");
        }
    }

    #[test]
    fn handle_cost_namespace_and_all_namespaces_with_attribution() {
        let conn = fresh_conn();
        seed_mem(
            &conn,
            "m-alpha",
            "team/alpha",
            "alpha content body with several tokens for metering",
            "ai:alice",
            "team",
            Some(LlmSpendAttribution {
                model: Some("claude-sonnet-4-6".to_string()),
                estimated_usd_micros: Some(25_000),
            }),
        );
        seed_mem(
            &conn,
            "m-beta",
            "team/beta",
            "beta short",
            "ai:bob",
            "team",
            None,
        );

        let ns_resp = handle_cost(&conn, &json!({"namespace": "team/alpha"}), None).expect("ns ok");
        assert_eq!(ns_resp["mode"].as_str(), Some("namespace"));
        assert_eq!(ns_resp["found"].as_bool(), Some(true));
        assert_eq!(
            ns_resp["rollup"]["model"].as_str(),
            Some("claude-sonnet-4-6")
        );
        assert_eq!(
            ns_resp["rollup"]["estimated_usd_micros"].as_u64(),
            Some(25_000)
        );
        assert_eq!(
            ns_resp["rollup"]["attribution_source"].as_str(),
            Some("content_tokens_and_caller_reported")
        );

        let all_resp = handle_cost(&conn, &json!({"all_namespaces": true}), None).expect("all ok");
        assert_eq!(all_resp["mode"].as_str(), Some("all_namespaces"));
        assert_eq!(all_resp["count"].as_u64(), Some(2));
        assert_eq!(
            all_resp["total_estimated_usd_micros"].as_u64(),
            Some(25_000)
        );
    }

    #[test]
    fn handle_cost_lineage_enforces_visibility_for_caller() {
        let conn = fresh_conn();
        seed_mem(
            &conn,
            "root-shared",
            "team/a",
            "shared root memory text",
            "ai:alice",
            "collective",
            None,
        );
        seed_mem(
            &conn,
            "child-private-bob",
            "team/a",
            "bob private secret child memory text that alice must not count",
            "ai:bob",
            "private",
            Some(LlmSpendAttribution {
                model: Some("gpt-5".to_string()),
                estimated_usd_micros: Some(99_000),
            }),
        );
        db::create_link(
            &conn,
            "child-private-bob",
            "root-shared",
            MemoryLinkRelation::DerivesFrom.as_str(),
        )
        .expect("link");

        // Operator (caller = None) sees full cascade including private descendant.
        let op = handle_cost(&conn, &json!({"lineage_id": "root-shared"}), None).expect("op ok");
        assert_eq!(op["rollup"]["write_events"].as_i64(), Some(2));
        assert_eq!(op["rollup"]["estimated_usd_micros"].as_u64(), Some(99_000));

        // Caller alice sees shared root but NOT bob's private descendant.
        let alice = handle_cost(
            &conn,
            &json!({"lineage_id": "root-shared"}),
            Some("ai:alice"),
        )
        .expect("alice ok");
        assert_eq!(alice["rollup"]["write_events"].as_i64(), Some(1));
        assert!(alice["rollup"].get("estimated_usd_micros").is_none());

        // Caller alice probing bob's private root directly is refused.
        let err = handle_cost(
            &conn,
            &json!({"lineage_id": "child-private-bob"}),
            Some("ai:alice"),
        )
        .expect_err("foreign private root must be refused");
        assert_eq!(
            err.to_string(),
            crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER
        );
    }

    #[test]
    fn handle_cost_rejects_invalid_and_conflicting_inputs() {
        let conn = fresh_conn();
        let err = handle_cost(
            &conn,
            &json!({"namespace": "team/a", "lineage_id": "id-1"}),
            None,
        )
        .expect_err("conflicting selectors must fail");
        assert!(
            err.to_string()
                .contains("cannot specify both namespace and lineage_id"),
            "got: {err}"
        );

        let err = handle_cost(&conn, &json!({"lineage_id": "id-1", "max_depth": 0}), None)
            .expect_err("zero max_depth must fail");
        assert!(
            err.to_string().contains("max_depth must be >= 1"),
            "got: {err}"
        );

        let err = handle_cost(&conn, &json!({"lineage_id": "id-1", "max_depth": -1}), None)
            .expect_err("negative max_depth must fail");
        assert!(err.to_string().contains("invalid max_depth"), "got: {err}");
    }
}
