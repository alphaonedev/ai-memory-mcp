// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_quota_status` handler.

use crate::mcp::param_names;
use serde_json::{Value, json};

/// v0.7 K8 — MCP handler for `memory_quota_status`. Reports per-agent
/// quota usage (memories/day, storage bytes, links/day) for the
/// operator-facing surface.
///
/// ## Argument shape
///
/// - `agent_id` (optional) — restrict to one agent. When omitted,
///   every quota row in the substrate is returned.
/// - `namespace` (optional, v0.7.0 #1156) — restrict to one namespace.
///   When supplied alongside `agent_id`, returns that single
///   `(agent_id, namespace)` row (auto-inserting a default row if the
///   tuple has none). When supplied without `agent_id`, returns every
///   row in that namespace. When omitted alongside `agent_id`, returns
///   the **aggregate** view: counters summed across every namespace
///   the agent has written into, with `namespace = "_global"`. When
///   omitted alongside `agent_id` omitted, returns every row in the
///   substrate sorted by `(agent_id ASC, namespace ASC)`.
///
/// Family: `Power` (operator-scoped, not data-plane).
///
/// NSA CSI MCP recommendation (c) — defense-in-depth blast-radius
/// controls. Per-namespace allotments bound a compromised agent's
/// reach without affecting their write capacity in unrelated
/// namespaces.
pub fn handle_quota_status(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    let caller =
        crate::identity::resolve_mcp_read_visibility_caller().map_err(|e| e.to_string())?;
    let is_admin = caller
        .as_deref()
        .is_some_and(crate::identity::is_admin_agent);
    handle_quota_status_with_caller(conn, params, caller.as_deref(), is_admin)
}

/// #10788 — caller-bound entry point for `memory_quota_status`.
///
/// When `caller` is `Some(bound)` and `!is_admin` (non-operator caller), an
/// explicit `agent_id` that differs from `bound` is refused fail-closed, and an
/// omitted `agent_id` is bound strictly to `bound` so no other agent's quota
/// rows can be enumerated. Operators (`caller.is_none()` local single-operator
/// stdio or `is_admin == true`) retain cross-agent and full-list reads.
pub(crate) fn handle_quota_status_with_caller(
    conn: &rusqlite::Connection,
    params: &Value,
    caller: Option<&str>,
    is_admin: bool,
) -> Result<Value, String> {
    let requested_agent_id = params.get(param_names::AGENT_ID).and_then(Value::as_str);
    let namespace = params.get(param_names::NAMESPACE).and_then(Value::as_str);

    // #3171 — VALIDATE at the boundary. Pre-fix both were passed straight into
    // the quota lookup unvalidated, so an arbitrary string (control chars,
    // 100 KB, path-traversal) became a durable `agent_quotas` key.
    if let Some(aid) = requested_agent_id {
        crate::validate::validate_agent_id_shape(aid).map_err(|e| e.to_string())?;
    }
    if let Some(ns) = namespace {
        crate::validate::validate_namespace(ns).map_err(|e| e.to_string())?;
    }

    // #10788 — bind non-operator callers strictly to their resolved agent_id.
    let agent_id = if let Some(bound) = caller.filter(|_| !is_admin) {
        if let Some(aid) = requested_agent_id
            && aid != bound
        {
            return Err(format!(
                "agent_id mismatch: caller '{bound}' may only inspect quota status for itself \
                 (requested '{aid}')"
            ));
        }
        Some(bound)
    } else {
        requested_agent_id
    };

    match (agent_id, namespace) {
        // Single (agent, namespace) row.
        (Some(aid), Some(ns)) => {
            // #3171 — a REPORTING read must not WRITE. `get_status` calls
            // `ensure_row`, which `INSERT OR IGNORE`s a row for whatever
            // `(agent_id, namespace)` the caller names — an ungated
            // row-injection primitive on an unauthenticated MCP surface. The
            // `peek_*` twins return the identical wire shape from a
            // synthesised default; the real write paths still materialise the
            // row on the first actual write, so no accounting is lost.
            let row = crate::quotas::peek_status(conn, aid, ns)
                .map_err(|e| crate::mcp::error_text::mcp_foreign_err("peek_status", e))?;
            Ok(json!({
                "agent_id": aid,
                "namespace": ns,
                "quota": row,
            }))
        }
        // Per-agent aggregate (rolled-up across every namespace).
        (Some(aid), None) => {
            let row = crate::storage::quotas_sqlite::peek_aggregate_status(conn, aid)
                .map_err(|e| crate::mcp::error_text::mcp_foreign_err("peek_aggregate_status", e))?;
            Ok(json!({
                "agent_id": aid,
                "namespace": crate::quotas::GLOBAL_NAMESPACE,
                "quota": row,
            }))
        }
        // Per-namespace listing (every agent that has written in this ns).
        (None, Some(ns)) => {
            let rows = crate::quotas::list_status(conn, Some(ns))
                .map_err(|e| crate::mcp::error_text::mcp_foreign_err("list_status", e))?;
            Ok(json!({
                "count": rows.len(),
                "namespace": ns,
                "quotas": rows,
            }))
        }
        // Full substrate listing.
        (None, None) => {
            let rows = crate::quotas::list_status(conn, None)
                .map_err(|e| crate::mcp::error_text::mcp_foreign_err("list_status", e))?;
            Ok(json!({
                "count": rows.len(),
                "quotas": rows,
            }))
        }
    }
}

// --- D1.5 (#986): per-tool McpTool impl for memory_quota_status ---

use crate::mcp::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_quota_status`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct QuotaStatusRequest {
    /// Restrict to one agent.
    #[serde(default)]
    pub agent_id: Option<String>,
    /// Restrict to one namespace (v0.7.0 #1156 — per-namespace K8
    /// dimension). When supplied with `agent_id`, returns the single
    /// `(agent_id, namespace)` row. When supplied without `agent_id`,
    /// returns every agent's row in that namespace. When omitted,
    /// the aggregate view is returned for an agent_id or the full
    /// substrate listing otherwise.
    #[serde(default)]
    pub namespace: Option<String>,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_quota_status`.
#[allow(dead_code)]
pub struct QuotaStatusTool;

impl McpTool for QuotaStatusTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_QUOTA_STATUS
    }
    fn description() -> &'static str {
        "Report per-agent + per-namespace quota usage (read-only)."
    }
    fn docs() -> &'static str {
        "K8/#1156: per-agent + per-namespace quota usage (memories/day, \
         storage bytes, links/day). Omit agent_id for all. Omit namespace \
         for the aggregate view (sum across namespaces). Supply both for \
         the single row. #3171: a pure READ — it materialises no quota row for an \
         (agent_id, namespace) pair that has never been written to; an unwritten pair \
         reports the configured defaults with zero usage. Non-operator callers \
         are bound to their resolved agent_id (cross-agent reads are refused); \
         operators may read any agent or list all."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<QuotaStatusRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

#[cfg(test)]
mod d1_5_986_tests {
    //! D1.5 (#986) — schema parity for `memory_quota_status`.
    //! Shared helpers live at [`crate::mcp::parity_test_helpers`].
    use super::*;
    use crate::mcp::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn quota_status_parity_986() {
        let derived = derived_props_for::<QuotaStatusRequest>();
        assert_property_set_parity("memory_quota_status", &derived);
        assert_descriptions_match("memory_quota_status", &derived);
    }

    #[test]
    fn quota_status_tool_metadata_986() {
        assert_eq!(QuotaStatusTool::name(), "memory_quota_status");
        assert_eq!(QuotaStatusTool::family(), "power");
    }
}

#[cfg(test)]
mod tests {
    //! Coverage C-2 — focused tests for `handle_quota_status`.
    //!
    //! Four paths to cover:
    //! - per-(agent, namespace): a missing row auto-inserts and
    //!   surfaces the default quota
    //! - per-agent aggregate (no namespace): rolls up across namespaces
    //! - per-namespace listing (no agent_id): filters to one namespace
    //! - full listing: returns every row in the substrate

    use super::*;
    use crate::storage as db;

    fn fresh_conn() -> rusqlite::Connection {
        db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
    }

    /// #3171 — `peek_*` no longer INSERT-on-read. List tests must seed
    /// via a real write (`record_op` → `ensure_row`).
    fn seed_quota_row(conn: &rusqlite::Connection, agent_id: &str, namespace: &str) {
        crate::storage::quotas_sqlite::record_op(
            conn,
            agent_id,
            namespace,
            crate::quotas::QuotaOp::Memory { bytes: 1 },
        )
        .expect("seed quota row");
    }

    #[test]
    fn per_agent_returns_aggregate_for_unknown_id() {
        let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
        let conn = fresh_conn();
        let resp = handle_quota_status(&conn, &json!({"agent_id": "ai:alice"})).expect("ok");
        assert_eq!(resp["agent_id"].as_str(), Some("ai:alice"));
        // No explicit namespace → aggregate view with `_global` label.
        assert_eq!(resp["namespace"].as_str(), Some("_global"));
        let quota = &resp["quota"];
        assert!(quota.is_object());
        assert_eq!(quota["agent_id"].as_str(), Some("ai:alice"));
        // Defaults should set non-zero ceilings.
        assert!(quota["max_memories_per_day"].as_i64().unwrap_or(0) > 0);
    }

    #[test]
    fn per_agent_namespace_returns_single_row() {
        let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
        let conn = fresh_conn();
        let resp = handle_quota_status(
            &conn,
            &json!({"agent_id": "ai:alice", "namespace": "team/policies"}),
        )
        .expect("ok");
        assert_eq!(resp["agent_id"].as_str(), Some("ai:alice"));
        assert_eq!(resp["namespace"].as_str(), Some("team/policies"));
        let quota = &resp["quota"];
        assert_eq!(quota["namespace"].as_str(), Some("team/policies"));
    }

    #[test]
    fn list_path_returns_count_and_rows() {
        let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
        let conn = fresh_conn();
        seed_quota_row(&conn, "ai:bob", crate::quotas::GLOBAL_NAMESPACE);
        seed_quota_row(&conn, "ai:carol", crate::quotas::GLOBAL_NAMESPACE);
        let resp = handle_quota_status(&conn, &json!({})).expect("ok");
        assert!(resp["count"].as_u64().unwrap() >= 2);
        let quotas = resp["quotas"].as_array().expect("quotas array");
        assert!(quotas.len() >= 2);
    }

    #[test]
    fn list_path_namespace_filter_only_returns_matching_rows() {
        let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
        let conn = fresh_conn();
        seed_quota_row(&conn, "ai:bob", "team/policies");
        seed_quota_row(&conn, "ai:carol", "team/policies");
        seed_quota_row(&conn, "ai:bob", "alice/scratch");
        let resp = handle_quota_status(&conn, &json!({"namespace": "team/policies"})).expect("ok");
        assert_eq!(resp["namespace"].as_str(), Some("team/policies"));
        let quotas = resp["quotas"].as_array().expect("quotas array");
        assert_eq!(quotas.len(), 2, "peek must not have been the seed");
        for q in quotas {
            assert_eq!(q["namespace"].as_str(), Some("team/policies"));
        }
    }

    #[test]
    fn list_path_empty_db_returns_zero() {
        let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
        let conn = fresh_conn();
        let resp = handle_quota_status(&conn, &json!({})).expect("ok");
        assert_eq!(resp["count"].as_u64(), Some(0));
        assert_eq!(resp["quotas"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn per_agent_idempotent_repeated_reads() {
        let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
        let conn = fresh_conn();
        let one = handle_quota_status(&conn, &json!({"agent_id": "ai:dup"})).expect("ok1");
        let two = handle_quota_status(&conn, &json!({"agent_id": "ai:dup"})).expect("ok2");
        assert_eq!(one["agent_id"], two["agent_id"]);
        assert_eq!(
            one["quota"]["max_memories_per_day"],
            two["quota"]["max_memories_per_day"]
        );
    }

    #[test]
    fn non_operator_cannot_read_other_agent_10788() {
        let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
        let conn = fresh_conn();
        seed_quota_row(&conn, "ai:alice", "team/alpha");
        seed_quota_row(&conn, "ai:bob", "team/alpha");

        for params in [
            json!({"agent_id": "ai:bob"}),
            json!({"agent_id": "ai:bob", "namespace": "team/alpha"}),
        ] {
            let err = handle_quota_status_with_caller(&conn, &params, Some("ai:alice"), false)
                .unwrap_err();
            assert!(
                err.contains("agent_id mismatch"),
                "expected mismatch refusal, got: {err}"
            );
        }
    }

    #[test]
    fn non_operator_omitted_agent_id_scoped_to_self_10788() {
        let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
        let conn = fresh_conn();
        seed_quota_row(&conn, "ai:alice", "team/alpha");
        seed_quota_row(&conn, "ai:bob", "team/alpha");

        let agg = handle_quota_status_with_caller(&conn, &json!({}), Some("ai:alice"), false)
            .expect("scoped aggregate ok");
        assert_eq!(agg["agent_id"].as_str(), Some("ai:alice"));
        assert_eq!(agg["namespace"].as_str(), Some("_global"));
        assert!(agg["quotas"].is_null(), "must not return bulk list");
        assert_eq!(agg["quota"]["current_memories_today"].as_i64(), Some(1));

        let ns_row = handle_quota_status_with_caller(
            &conn,
            &json!({"namespace": "team/alpha"}),
            Some("ai:alice"),
            false,
        )
        .expect("scoped namespace row ok");
        assert_eq!(ns_row["agent_id"].as_str(), Some("ai:alice"));
        assert_eq!(ns_row["namespace"].as_str(), Some("team/alpha"));
        assert!(ns_row["quotas"].is_null(), "must not return bulk list");
    }

    #[test]
    fn non_operator_can_read_own_agent_10788() {
        let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
        let conn = fresh_conn();
        seed_quota_row(&conn, "ai:alice", "team/alpha");

        let resp = handle_quota_status_with_caller(
            &conn,
            &json!({"agent_id": "ai:alice", "namespace": "team/alpha"}),
            Some("ai:alice"),
            false,
        )
        .expect("self read ok");
        assert_eq!(resp["agent_id"].as_str(), Some("ai:alice"));
        assert_eq!(resp["quota"]["current_memories_today"].as_i64(), Some(1));
    }

    #[test]
    fn operator_retains_cross_agent_and_list_reads_10788() {
        let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
        let conn = fresh_conn();
        seed_quota_row(&conn, "ai:alice", "team/alpha");
        seed_quota_row(&conn, "ai:bob", "team/alpha");

        // Enrolled admin with resolved caller retains cross-agent + list reads.
        let bob = handle_quota_status_with_caller(
            &conn,
            &json!({"agent_id": "ai:bob"}),
            Some("ai:ops"),
            true,
        )
        .expect("admin cross-agent read ok");
        assert_eq!(bob["agent_id"].as_str(), Some("ai:bob"));

        let list = handle_quota_status_with_caller(&conn, &json!({}), Some("ai:ops"), true)
            .expect("admin list ok");
        assert_eq!(list["count"].as_u64(), Some(2));

        // Local single-operator posture (caller = None) retains list reads.
        let local_list = handle_quota_status_with_caller(&conn, &json!({}), None, false)
            .expect("local operator list ok");
        assert_eq!(local_list["count"].as_u64(), Some(2));
    }
}
