// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 L2-2 (S6-M1) — MCP `memory_reflection_origin` handler.
//!
//! Returns the cross-peer federation provenance for a reflection
//! memory: which peer delivered the row to this host, who originally
//! signed it, the depth it carried in transit, and the receiver's
//! local cap at arrival time. See
//! [`crate::federation::reflection_bookkeeping`] for the substrate
//! contract.

use crate::models::field_names;
use serde_json::{Value, json};

/// MCP `memory_reflection_origin` handler. Returns the structured
/// origin record for a memory id, or a clean "this memory is not a
/// reflection" envelope when the id exists but `reflection_depth == 0`.
///
/// Wire shape:
///
/// ```json
/// {
///   "memory_id": "...",
///   "peer_origin": "ai:peer-a@host:pid-1234",
///   "signing_agent": "ai:claude@host:pid-1234",
///   "original_depth": 2,
///   "local_depth_at_arrival": 3,
///   "is_reflection": true
/// }
/// ```
///
/// On unknown id → returns the error string `"memory not found: <id>"`,
/// which the MCP layer surfaces as a SUCCESSFUL JSON-RPC result with
/// `isError: true` and that text body — NOT as a JSON-RPC `-32602`
/// (#3171: the old `-32602` claim here was false; see the error-envelope
/// convention on `crate::tools::atomise`). Non-reflection ids return a
/// well-formed envelope with `is_reflection = false` so callers can
/// branch without parsing the error path.
pub fn handle_reflection_origin(
    conn: &rusqlite::Connection,
    params: &Value,
    caller: Option<&str>,
) -> Result<Value, String> {
    let memory_id = params["memory_id"]
        .as_str()
        .ok_or(crate::errors::msg::MEMORY_ID_REQUIRED)?;
    if memory_id.is_empty() {
        return Err(crate::errors::msg::MEMORY_ID_EMPTY.to_string());
    }
    // v1.0.0 #3600 — fetch the row ONCE, gate it through the per-row scope
    // predicate naming its OWN namespace (the #3549 read-funnel contract),
    // and derive the origin record from the fetched row. A row the caller
    // cannot read answers the SAME `memory not found` text an unknown id
    // does, so peer / signing provenance is not an existence oracle over
    // another tenant's private reflections (the #3426 leak-resistant shape).
    let mem = crate::storage::get(conn, memory_id)
        .map_err(|e| crate::error_text::mcp_foreign_err("reflection_origin substrate error", e))?;
    let origin = mem
        .filter(|m| crate::visibility::is_readable_on_query(m, caller, Some(m.namespace.as_str())))
        .map(|m| crate::federation::reflection_bookkeeping::reflection_origin_from_memory(&m));
    match origin {
        Some(record) => Ok(json!({
            "memory_id": record.memory_id,
            (field_names::PEER_ORIGIN): record.peer_origin,
            (field_names::SIGNING_AGENT): record.signing_agent,
            (field_names::ORIGINAL_DEPTH): record.original_depth,
            (field_names::LOCAL_DEPTH_AT_ARRIVAL): record.local_depth_at_arrival,
            (field_names::IS_REFLECTION): record.is_reflection,
        })),
        None => Err(crate::errors::msg::memory_not_found(memory_id)),
    }
}

// --- D1.5 (#986): per-tool McpTool impl for memory_reflection_origin ---

use crate::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_reflection_origin`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ReflectionOriginRequest {
    /// Memory ID.
    pub memory_id: String,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_reflection_origin`.
#[allow(dead_code)]
pub struct ReflectionOriginTool;

impl McpTool for ReflectionOriginTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_REFLECTION_ORIGIN
    }
    fn description() -> &'static str {
        "Inspect the cross-peer provenance of a reflection memory."
    }
    fn docs() -> &'static str {
        "L2-2 (S6-M1): {memory_id, peer_origin, signing_agent, original_depth, local_depth_at_arrival, is_reflection}. Non-reflections return envelope with is_reflection=false. Unknown ids => error."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<ReflectionOriginRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

#[cfg(test)]
mod d1_5_986_tests {
    //! D1.5 (#986) — schema parity for `memory_reflection_origin`.
    //! Shared helpers live at [`crate::parity_test_helpers`].
    use super::*;
    use crate::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn reflection_origin_parity_986() {
        let derived = derived_props_for::<ReflectionOriginRequest>();
        assert_property_set_parity("memory_reflection_origin", &derived);
        assert_descriptions_match("memory_reflection_origin", &derived);
    }

    #[test]
    fn reflection_origin_tool_metadata_986() {
        assert_eq!(ReflectionOriginTool::name(), "memory_reflection_origin");
        assert_eq!(ReflectionOriginTool::family(), "power");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage as db;

    fn fresh_db() -> rusqlite::Connection {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        db::open(tmp.path()).expect("db::open")
    }

    #[test]
    fn handle_unknown_id_returns_not_found() {
        let conn = fresh_db();
        let err =
            handle_reflection_origin(&conn, &json!({"memory_id": "nope-id"}), None).unwrap_err();
        assert!(err.contains("not found"), "expected not-found error: {err}");
    }

    #[test]
    fn handle_missing_param_returns_error() {
        let conn = fresh_db();
        let err = handle_reflection_origin(&conn, &json!({}), None).unwrap_err();
        assert!(err.contains("memory_id"), "expected param error: {err}");
    }

    #[test]
    fn handle_non_reflection_returns_envelope_with_flag() {
        let conn = fresh_db();
        // Insert a plain memory (depth = 0).
        let now = chrono::Utc::now().to_rfc3339();
        let mem = crate::models::Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: crate::models::Tier::Mid,
            namespace: "test".to_string(),
            title: "plain".to_string(),
            content: "body".to_string(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({"agent_id": "ai:test"}),
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        };
        let id = db::insert(&conn, &mem).expect("insert");
        let out = handle_reflection_origin(&conn, &json!({"memory_id": id}), None).unwrap();
        assert_eq!(out["is_reflection"].as_bool(), Some(false));
        assert_eq!(out["original_depth"].as_i64(), Some(0));
    }
}

#[cfg(test)]
mod authority_gate_3600_tests {
    //! v1.0.0 #3600 — DENIED / ALLOWED matrix for the `memory_reflection_origin`
    //! read gate: another owner's private reflection answers the SAME
    //! not-found text an unknown id does; the owner reads its provenance.
    use super::*;
    use crate::storage as db;

    fn seed_private_reflection(conn: &rusqlite::Connection, owner: &str) -> String {
        let now = chrono::Utc::now().to_rfc3339();
        let mem = crate::models::Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: crate::models::Tier::Mid,
            namespace: "test".to_string(),
            title: "reflection".to_string(),
            content: "body".to_string(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: json!({"agent_id": owner, "scope": "private"}),
            reflection_depth: 1,
            memory_kind: crate::models::MemoryKind::Reflection,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        };
        db::insert(conn, &mem).expect("insert")
    }

    #[test]
    fn foreign_owner_private_reflection_is_not_found_for_another_caller_3600() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let conn = db::open(tmp.path()).expect("db::open");
        let id = seed_private_reflection(&conn, "ai:alice");
        let err =
            handle_reflection_origin(&conn, &json!({"memory_id": id}), Some("ai:bob")).unwrap_err();
        assert_eq!(
            err,
            crate::errors::msg::memory_not_found(&id),
            "must be byte-identical to the unknown-id text (no existence oracle)"
        );
    }

    #[test]
    fn owner_reads_their_reflection_provenance_3600() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let conn = db::open(tmp.path()).expect("db::open");
        let id = seed_private_reflection(&conn, "ai:alice");
        let out = handle_reflection_origin(&conn, &json!({"memory_id": id}), Some("ai:alice"))
            .expect("owner reads");
        assert_eq!(out["is_reflection"].as_bool(), Some(true));
        assert_eq!(out["signing_agent"].as_str(), Some("ai:alice"));
    }
}
