// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10816` — MCP `memory_resolve` tool handler.
//!
//! Atomically records `winner_id supersedes loser_id`, either demotes
//! (`priority = 1, confidence = 0.1`) or archives (`archive_reason =
//! "superseded"`, preserving edges in `archived_memory_links`) the loser, and
//! refreshes the winner's TTL in a single SQLite write transaction.

use crate::models::{
    MID_TTL_EXTEND_SECS, MemoryLinkRelation, ResolveMode, SHORT_TTL_EXTEND_SECS, field_names,
};
use crate::param_names;
use crate::tool_schema::McpTool;
use crate::{db, validate};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;

/// Request body for `memory_resolve`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ResolveRequest {
    /// Winning (authoritative) memory ID.
    pub winner_id: String,

    /// Losing (superseded) memory ID.
    pub loser_id: String,

    /// Disposition for the loser memory: `"demote"` (default) or `"archive"`.
    #[serde(default)]
    #[schemars(description = "Loser disposition: 'demote' (default) or 'archive'.")]
    pub mode: Option<String>,

    /// Optional actor hint for audit/governance (bound to caller under multi-tenant posture).
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// `McpTool` registration for `memory_resolve`.
#[allow(dead_code)]
pub struct ResolveTool;

impl McpTool for ResolveTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_RESOLVE
    }
    fn description() -> &'static str {
        "Atomically supersede memory."
    }
    fn docs() -> &'static str {
        "Atomic supersede: links winner_id->loser_id, applies mode ('demote' sets priority=1/confidence=0.1; 'archive' moves loser + edges to archive), refreshes winner TTL. Owner-gated (#1786/#1929)."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<ResolveRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Graph.name()
    }
}

const SUPERSEDES_REL: &str = MemoryLinkRelation::Supersedes.as_str();
const SOURCE_LOOKUP_FAILED: &str = "memory_resolve winner lookup failed";
const LOSER_LOOKUP_FAILED: &str = "memory_resolve loser lookup failed";

/// Typed error returned by [`handle_resolve`] (`QUAL-6` / `#3688`).
/// Every storage failure is already closed-vocabulary sanitized via
/// `crate::error_text::mcp_foreign_err` before construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveToolError(String);

impl ResolveToolError {
    /// Convert into the caller-facing MCP error string.
    #[must_use]
    pub fn into_wire_message(self) -> String {
        self.0
    }
}

impl std::fmt::Display for ResolveToolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ResolveToolError {}

impl From<String> for ResolveToolError {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for ResolveToolError {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

pub fn handle_resolve(
    conn: &rusqlite::Connection,
    db_path: &Path,
    params: &Value,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
    read_caller: Option<&str>,
    vector_index: Option<&dyn crate::hnsw::VectorSearchIndex>,
) -> Result<Value, ResolveToolError> {
    let winner_id = params[param_names::WINNER_ID]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("winner_id is required")?;
    let loser_id = params[param_names::LOSER_ID]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("loser_id is required")?;
    let mode = match params.get(param_names::MODE) {
        None | Some(Value::Null) => ResolveMode::Demote,
        Some(Value::String(s)) if s == ResolveMode::Demote.as_str() => ResolveMode::Demote,
        Some(Value::String(s)) if s == ResolveMode::Archive.as_str() => ResolveMode::Archive,
        Some(Value::String(s)) => {
            return Err(ResolveToolError(format!(
                "invalid mode '{s}': expected 'demote' or 'archive'"
            )));
        }
        Some(_) => {
            return Err(ResolveToolError::from(
                "mode must be a string ('demote' or 'archive')",
            ));
        }
    };
    let agent_id_hint = params[param_names::AGENT_ID].as_str();

    validate::RequestValidator::validate_link_triple(winner_id, loser_id, SUPERSEDES_REL)
        .map_err(|e| ResolveToolError(e.to_string()))?;

    let winner_mem = db::get(conn, winner_id).map_err(|e| {
        ResolveToolError(crate::error_text::mcp_foreign_err(SOURCE_LOOKUP_FAILED, e))
    })?;
    let loser_mem = db::get(conn, loser_id).map_err(|e| {
        ResolveToolError(crate::error_text::mcp_foreign_err(LOSER_LOOKUP_FAILED, e))
    })?;
    let link_namespace = winner_mem.as_ref().map_or_else(
        || crate::quotas::GLOBAL_NAMESPACE.to_string(),
        |mem| mem.namespace.clone(),
    );

    // #1786 / #1929 — caller must own BOTH winner and loser when caller identity is bound.
    let caller_owned = read_caller
        .map(str::to_string)
        .or_else(crate::identity::resolve_read_visibility_caller);
    if let Some(ref caller) = caller_owned {
        let _ = crate::link::check_link_owner_and_target_gates(
            conn,
            loser_id,
            SUPERSEDES_REL,
            winner_mem.as_ref(),
            caller,
        )?;
    }

    // Charge QuotaOp::Link to the authenticated caller (not the winner row's stored owner).
    #[allow(clippy::collapsible_if)]
    if let Some(ref aid) = caller_owned {
        if let Err(e) = crate::storage::quotas_sqlite::check_and_record(
            conn,
            aid,
            &link_namespace,
            crate::quotas::QuotaOp::Link,
        ) {
            return Err(ResolveToolError(crate::error_text::mcp_foreign_err(
                "handle_resolve",
                e,
            )));
        }
    }

    // #10816 (TB-R2-S1) — capture `reflects_on` dependents and downstream
    // lineage descendant IDs BEFORE `ResolveMode::Archive` deletes `loser_id`
    // and cascades live `memory_links`.
    let (pre_dependents, pre_descendants) = if mode == ResolveMode::Archive {
        let deps = crate::storage::sqlite_kg_bridges::list_dependents_of_invalidated_internal(
            conn, loser_id,
        )
        .ok();
        let descs =
            crate::storage::lineage_descendants(conn, loser_id, crate::db::LINEAGE_MAX_DEPTH)
                .ok()
                .map(|nodes| nodes.into_iter().map(|n| n.id).collect::<Vec<_>>());
        (deps, descs)
    } else {
        (None, None)
    };

    let outcome = match db::resolve_link_atomic_signed(
        conn,
        winner_id,
        loser_id,
        mode,
        active_keypair,
        SHORT_TTL_EXTEND_SECS,
        MID_TTL_EXTEND_SECS,
    ) {
        Ok(o) => o,
        Err(e) => {
            if let Some(ref aid) = caller_owned
                && let Err(re) = crate::quotas::refund_op(
                    conn,
                    aid,
                    &link_namespace,
                    crate::quotas::QuotaOp::Link,
                )
            {
                crate::quotas::log_refund_op_failed(aid, &re);
            }
            return Err(ResolveToolError(crate::error_text::mcp_foreign_err(
                "handle_resolve",
                e,
            )));
        }
    };

    if outcome.loser_archived
        && let Some(idx) = vector_index
    {
        idx.remove(loser_id);
    }

    let (event_namespace, event_agent_id) = crate::write_events::link_event_origin(conn, winner_id);
    crate::write_events::link_created(
        conn,
        db_path,
        winner_id,
        &event_namespace,
        event_agent_id.as_deref(),
        &crate::subscriptions::LinkCreatedEventDetails {
            target_id: loser_id.to_string(),
            relation: SUPERSEDES_REL.to_string(),
        },
    );
    let (invalidation_notified, contaminated_stamped) =
        crate::link::run_post_link_hooks_with_snapshot(
            conn,
            winner_id,
            loser_id,
            SUPERSEDES_REL,
            agent_id_hint,
            event_agent_id.as_deref(),
            winner_mem.as_ref(),
            loser_mem.as_ref(),
            pre_dependents,
            pre_descendants.as_deref(),
            || caller_owned.clone(),
        );

    Ok(json!({
        "resolved": true,
        "winner_id": winner_id,
        "loser_id": loser_id,
        "relation": SUPERSEDES_REL,
        "mode": outcome.mode.as_str(),
        (field_names::LOSER_DEMOTED): outcome.loser_demoted,
        (field_names::LOSER_ARCHIVED): outcome.loser_archived,
        "invalidation_notified": invalidation_notified,
        "contaminated_stamped": contaminated_stamped,
        (field_names::ATTEST_LEVEL): outcome.attest_level,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_conn(tag: &str) -> (tempfile::TempDir, rusqlite::Connection, std::path::PathBuf) {
        let dir = tempfile::Builder::new()
            .prefix(tag)
            .tempdir()
            .expect("tempdir");
        let path = dir.path().join("mem.db");
        let conn = db::open(&path).expect("open db");
        (dir, conn, path)
    }

    fn seed(conn: &rusqlite::Connection, id: &str, owner: &str, priority: i32, confidence: f64) {
        let mem = crate::models::Memory {
            id: id.into(),
            namespace: "global".into(),
            title: id.into(),
            content: format!("content-{id}"),
            tier: crate::models::Tier::Mid,
            priority,
            confidence,
            metadata: json!({"agent_id": owner}),
            created_at: "2026-07-14T00:00:00+00:00".into(),
            updated_at: "2026-07-14T00:00:00+00:00".into(),
            ..crate::models::Memory::default()
        };
        db::insert(conn, &mem).expect("insert");
    }

    #[test]
    fn memory_resolve_demote_and_archive_10816() {
        let (_dir, conn, path) = test_conn("mcp-resolve-10816-");
        seed(&conn, "w-dem", "alice", 5, 0.9);
        seed(&conn, "l-dem", "alice", 4, 0.85);
        let resp = handle_resolve(
            &conn,
            &path,
            &json!({"winner_id": "w-dem", "loser_id": "l-dem"}),
            None,
            Some("alice"),
            None,
        )
        .expect("demote resolve succeeds");
        assert_eq!(resp["resolved"], true);
        assert_eq!(resp["mode"], "demote");
        assert_eq!(resp["loser_demoted"], true);
        assert_eq!(resp["loser_archived"], false);
        let loser = db::get(&conn, "l-dem").unwrap().unwrap();
        assert_eq!(loser.priority, 1);
        assert!((loser.confidence - 0.1).abs() < 1e-9);

        seed(&conn, "w-arch", "alice", 5, 0.9);
        seed(&conn, "l-arch", "alice", 4, 0.85);
        let arch = handle_resolve(
            &conn,
            &path,
            &json!({"winner_id": "w-arch", "loser_id": "l-arch", "mode": "archive"}),
            None,
            Some("alice"),
            None,
        )
        .expect("archive resolve succeeds");
        assert_eq!(arch["mode"], "archive");
        assert_eq!(arch["loser_archived"], true);
        assert!(db::get(&conn, "l-arch").unwrap().is_none());
    }

    #[test]
    fn memory_resolve_refuses_cross_owner_and_bad_mode_10816() {
        let (_dir, conn, path) = test_conn("mcp-resolve-auth-10816-");
        seed(&conn, "w-own", "alice", 5, 0.9);
        seed(&conn, "l-bob", "bob", 4, 0.85);
        assert!(
            handle_resolve(
                &conn,
                &path,
                &json!({"winner_id": "w-own", "loser_id": "l-bob"}),
                None,
                Some("alice"),
                None,
            )
            .is_err(),
            "cross-owner resolve must fail closed"
        );
        assert_eq!(db::get(&conn, "l-bob").unwrap().unwrap().priority, 4);
        assert!(
            handle_resolve(
                &conn,
                &path,
                &json!({"winner_id": "w-own", "loser_id": "l-bob", "mode": "nuke"}),
                None,
                Some("alice"),
                None,
            )
            .is_err(),
            "invalid mode must be rejected"
        );
    }

    #[test]
    fn memory_resolve_archive_preserves_invalidation_and_contamination_10816() {
        let (_dir, conn, path) = test_conn("mcp-resolve-arch-cascade-10816-");
        let mk_kind = |id: &str, kind: crate::models::MemoryKind| crate::models::Memory {
            id: id.into(),
            namespace: "global".into(),
            title: id.into(),
            content: format!("content-{id}"),
            tier: crate::models::Tier::Long,
            priority: 4,
            confidence: 0.9,
            memory_kind: kind,
            metadata: json!({"agent_id": "alice"}),
            created_at: "2026-07-14T00:00:00+00:00".into(),
            updated_at: "2026-07-14T00:00:00+00:00".into(),
            ..crate::models::Memory::default()
        };
        db::insert(
            &conn,
            &mk_kind("w-ref", crate::models::MemoryKind::Reflection),
        )
        .unwrap();
        db::insert(
            &conn,
            &mk_kind("l-ref", crate::models::MemoryKind::Reflection),
        )
        .unwrap();
        db::insert(
            &conn,
            &mk_kind("dep-reflects", crate::models::MemoryKind::Observation),
        )
        .unwrap();
        db::insert(
            &conn,
            &mk_kind("child-derived", crate::models::MemoryKind::Observation),
        )
        .unwrap();
        db::create_link(&conn, "dep-reflects", "l-ref", "reflects_on").unwrap();
        db::create_link(&conn, "child-derived", "l-ref", "derived_from").unwrap();

        let resp = handle_resolve(
            &conn,
            &path,
            &json!({"winner_id": "w-ref", "loser_id": "l-ref", "mode": "archive"}),
            None,
            Some("alice"),
            None,
        )
        .expect("archive resolve succeeds");

        assert_eq!(resp["loser_archived"], true);
        assert!(db::get(&conn, "l-ref").unwrap().is_none());
        let notified: Vec<&str> = resp["invalidation_notified"]
            .as_array()
            .expect("invalidation_notified array")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(
            notified.contains(&"dep-reflects"),
            "Archive resolve must notify pre-existing reflects_on dependent: {notified:?}"
        );
        assert!(
            resp["contaminated_stamped"].as_u64().unwrap_or(0) >= 1,
            "Archive resolve must stamp derived_from child contaminated: {resp}"
        );
        let child = crate::storage::get_any(&conn, "child-derived")
            .unwrap()
            .expect("child row present");
        assert_eq!(
            child.lifecycle_state,
            crate::models::LifecycleState::Contaminated
        );
    }
}
