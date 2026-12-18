// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP agent-registration and agent-list handlers.

use crate::identity::object_owner::{
    MutationPrincipal, authorize_owner_mutation, funnel as object_funnel, owner_metadata,
};
use crate::mcp::param_guard;
use crate::mcp::param_names;
use crate::models::field_names;
use crate::{db, validate};
use serde_json::{Value, json};
/// MCP `memory_agent_register` substrate handler.
///
/// #3363 — promoted from `pub(super)` to `pub` (re-exported by
/// `crate::mcp`) so the caller-principal-binding regression suite can drive
/// the `caller_agent_id` denied/allowed paths from the integration-test crate.
///
/// # Errors
/// Returns a substrate error string when `agent_id` / `agent_type` are
/// missing or fail validation, when the wire `caller_agent_id` disagrees with
/// the enforced caller (#3363), with
/// [`crate::errors::msg::CALLER_DOES_NOT_OWN_OBJECT`] when an enforced caller
/// re-registers an existing identity other than itself (#8775), or when the
/// storage write fails.
pub fn handle_agent_register(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    let agent_id = params["agent_id"].as_str().ok_or("agent_id is required")?;
    let agent_type = params[param_names::AGENT_TYPE]
        .as_str()
        .ok_or("agent_type is required")?;
    let capabilities: Vec<String> = params[param_names::CAPABILITIES]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    validate::validate_agent_id(agent_id).map_err(|e| e.to_string())?;
    validate::validate_agent_type(agent_type).map_err(|e| e.to_string())?;
    validate::validate_capabilities(&capabilities).map_err(|e| e.to_string())?;

    // #3372 — re-registering an existing agent with a DIFFERENT `agent_type` or
    // `capabilities` silently OVERWROTE identity metadata: no error, no record of
    // the prior value (the reown shape, cf. #3694). The docs promise only
    // "refreshes last_seen_at; preserves registered_at". Refuse a type/capability
    // change unless the caller explicitly opts in with `update: true`; when they
    // do, the prior values are recorded in the audit row below.
    // `update` is type-strict (#3171 shape): absent → false; a PRESENT
    // non-boolean (the string "true", or 1) is refused, not read as false.
    let update = param_guard::optional_bool(params, "update")?.unwrap_or(false);
    // A targeted single-agent lookup — registration is a boot-path call for
    // every agent in a fleet, so a full `_agents` scan per register is not
    // acceptable (review).
    let existing = db::get_agent(conn, agent_id)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("get_agent", e))?;
    // #8775 — a roster entry is owned by its own `agent_id`: an enforced
    // caller (`AI_MEMORY_AGENT_ID`) may re-register (refresh, or change with
    // `update: true`) only itself, never overwrite another identity's entry.
    // Minting a NEW entry stays as shipped (#3363): ownership is the id, so
    // the named agent re-registers its own entry whoever minted it. The roster
    // is readable by every caller (`memory_agent_list`), so the distinct
    // refusal reveals nothing the caller cannot already read.
    if existing.is_some() {
        authorize_owner_mutation(
            &MutationPrincipal::from_process_env(),
            &owner_metadata(agent_id),
            agent_id,
            object_funnel::AGENT_REGISTER,
        )?;
    }
    let identity_change = existing.as_ref().is_some_and(|ex| {
        let (mut had, mut want) = (ex.capabilities.clone(), capabilities.clone());
        had.sort();
        want.sort();
        ex.agent_type != agent_type || had != want
    });
    if identity_change && !update {
        let ex = existing.as_ref().expect("identity_change implies existing");
        return Err(format!(
            "agent '{agent_id}' is already registered as '{}' with {:?}; re-registering with a \
             different type or capabilities is refused — the prior identity would be lost with no \
             record. Pass update:true to change it (the prior values are then recorded in the audit).",
            ex.agent_type, ex.capabilities
        ));
    }

    // #913 (security-medium / SOC2, 2026-05-19) — admin/state-change
    // audit. Registering an agent_id mints a new principal in the
    // `_agents` namespace; emit the forensic-chain row BEFORE the
    // storage write so the audit trail captures intent regardless of
    // downstream storage outcome. Mirrors the #911 HTTP fix.
    //
    // #3363 — the forensic actor is BOUND to the enforced caller. Pre-#3363
    // `resolve_agent_id` gave the wire `caller_agent_id` precedence over the
    // `AI_MEMORY_AGENT_ID` identity, so a caller could mint a principal and
    // sign the audit row as somebody else; the failure branch also swallowed a
    // shape-invalid value into `ANONYMOUS_INVALID` instead of refusing.
    let caller = crate::identity::resolve_governance_subject(
        params[param_names::CALLER_AGENT_ID].as_str(),
        None,
        "register agents",
    )
    .map_err(|e| e.to_string())?;
    crate::governance::audit::record_decision(
        &caller,
        "allow",
        crate::governance::action_labels::REGISTER_AGENT,
        "",
        // #3372 — an update that CHANGES an existing identity records what it
        // replaced, so the prior value is never silently lost. Rendered through
        // the #3647 builder: `opt_ident` / `opt_idents` render `null` when
        // nothing was replaced, so BOTH keys are always present and a reader
        // can tell "no prior value" from "field did not exist yet".
        crate::governance::audit::ForensicPayload::new()
            .ident("new_agent_id", agent_id)
            .ident(field_names::AGENT_TYPE, agent_type)
            .idents(field_names::CAPABILITIES, &capabilities)
            .opt_ident(
                "prior_agent_type",
                existing
                    .as_ref()
                    .filter(|_| identity_change)
                    .map(|e| e.agent_type.as_str()),
            )
            .opt_idents(
                "prior_capabilities",
                existing
                    .as_ref()
                    .filter(|_| identity_change)
                    .map(|e| &e.capabilities),
            ),
    );

    let id = db::register_agent(conn, agent_id, agent_type, &capabilities)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("register_agent", e))?;

    Ok(json!({
        (field_names::REGISTERED): true,
        "id": id,
        "agent_id": agent_id,
        (field_names::AGENT_TYPE): agent_type,
        (field_names::CAPABILITIES): capabilities,
    }))
}

pub(super) fn handle_agent_list(conn: &rusqlite::Connection) -> Result<Value, String> {
    let agents = db::list_agents(conn).map_err(|e| {
        crate::mcp::error_text::mcp_foreign_err(crate::mcp::error_text::site::LIST_AGENTS, e)
    })?;
    Ok(json!({
        "count": agents.len(),
        "agents": agents,
    }))
}

// --- D1.5 (#986): per-tool McpTool impls for the 2 meta-family agent tools ---

use crate::mcp::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_agent_register`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct AgentRegisterRequest {
    /// Agent id (same validation as metadata.agent_id).
    pub agent_id: String,

    /// Curated: human, system, ai:<model>. Open-form: any ai:<name>.
    pub agent_type: String,

    /// Capability tags.
    #[serde(default)]
    pub capabilities: Vec<String>,

    /// #3171 — the id recorded as the ACTOR that registered this agent
    /// (governance audit subject). Honoured since #913, undeclared until the
    /// tool-contract audit. Distinct from `agent_id`, which is the principal
    /// BEING registered. #3363 — under the multi-tenant posture
    /// (`AI_MEMORY_AGENT_ID` set) it is BOUND to the caller: a differing value
    /// is refused rather than signed into the forensic chain.
    #[serde(default)]
    pub caller_agent_id: Option<String>,

    /// #3372 — allow a re-registration that changes `agent_type` or
    /// `capabilities` (refused otherwise; the prior values are audited).
    #[serde(default)]
    pub update: bool,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_agent_register`.
#[allow(dead_code)]
pub struct AgentRegisterTool;

impl McpTool for AgentRegisterTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_AGENT_REGISTER
    }
    fn description() -> &'static str {
        "Register an agent in the reserved _agents namespace."
    }
    fn docs() -> &'static str {
        "Register agent (agent_type, capabilities) in _agents. Refreshes last_seen_at; preserves registered_at. agent_id is CLAIMED, not attested — pair with attestation for security boundary."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<AgentRegisterRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Meta.name()
    }
}

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_agent_list`. The
/// legacy schema is `properties: {}` — empty struct.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct AgentListRequest {}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_agent_list`.
#[allow(dead_code)]
pub struct AgentListTool;

impl McpTool for AgentListTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_AGENT_LIST
    }
    fn description() -> &'static str {
        "List every registered agent."
    }
    fn docs() -> &'static str {
        "List agents (ordered by registered_at)."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<AgentListRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Meta.name()
    }
}

#[cfg(test)]
mod d1_5_986_tests {
    //! D1.5 (#986) — schema parity for the agent-family tools
    //! (`memory_agent_register`, `memory_agent_list`).
    //! Shared helpers live at [`crate::mcp::parity_test_helpers`].
    use super::*;
    use crate::mcp::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn agent_register_parity_986() {
        let derived = derived_props_for::<AgentRegisterRequest>();
        assert_property_set_parity("memory_agent_register", &derived);
        assert_descriptions_match("memory_agent_register", &derived);
    }

    #[test]
    fn agent_register_tool_metadata_986() {
        assert_eq!(AgentRegisterTool::name(), "memory_agent_register");
        assert_eq!(AgentRegisterTool::family(), "meta");
    }

    #[test]
    fn agent_list_parity_986() {
        let derived = derived_props_for::<AgentListRequest>();
        assert_property_set_parity("memory_agent_list", &derived);
        assert_descriptions_match("memory_agent_list", &derived);
    }

    #[test]
    fn agent_list_tool_metadata_986() {
        assert_eq!(AgentListTool::name(), "memory_agent_list");
        assert_eq!(AgentListTool::family(), "meta");
    }
}

// ---- C-5 (#699): unit coverage for the `pub(super)` handlers. The MCP
// dispatch layer covers the happy paths; these focus on the validator
// `.map_err(...)` arms that map domain errors into `Err(String)` for the
// MCP envelope — the missing branches at lib-tier 91.30%. ----
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn open_conn() -> rusqlite::Connection {
        crate::db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
    }

    #[test]
    fn agent_register_refuses_silent_identity_overwrite_3372() {
        // #3372 — re-registering an existing agent_id with a DIFFERENT type/caps
        // must be REFUSED (the reown shape), not silently overwrite the identity.
        // `update: true` opts in; an idempotent re-register still refreshes.
        // #3916 — the wire `caller_agent_id` is BOUND to `AI_MEMORY_AGENT_ID`
        // when set, so a sibling lib test exporting `ai:bob` mid-window made the
        // first register refuse. Hold the AGENT-ID env lock (the one every
        // mutator of that variable takes) for the test; read side only.
        let _agent_id_env = crate::identity::agent_id_env_test_lock();
        let conn = open_conn();
        handle_agent_register(
            &conn,
            &json!({"agent_id": "ai:alice", "agent_type": "ai:worker",
                    "capabilities": ["recall"], "caller_agent_id": "ai:alice"}),
        )
        .expect("first register");
        // differing re-register WITHOUT update -> refused (before any overwrite).
        let err = handle_agent_register(
            &conn,
            &json!({"agent_id": "ai:alice", "agent_type": "ai:admin",
                    "capabilities": ["admin"], "caller_agent_id": "ai:alice"}),
        )
        .unwrap_err();
        assert!(
            err.contains("refused") && err.contains("update:true"),
            "#3372: differing re-register must be refused pointing at update:true, got: {err}"
        );
        // A PRESENT wrong-typed `update` is refused as such, never read as false
        // (the caller who typed the string "true" learns why, not "pass update:true").
        for bad in [json!("true"), json!(1)] {
            let err = handle_agent_register(
                &conn,
                &json!({"agent_id": "ai:dup-3372", "agent_type": "ai:worker-v2",
                        "capabilities": ["recall"], "update": bad}),
            )
            .expect_err("#3372: a wrong-typed update must be refused");
            assert!(
                err.contains("update must be a boolean"),
                "#3372: got: {err}"
            );
        }
        // the stored identity is UNCHANGED by the refused call.
        let a = crate::db::list_agents(&conn)
            .unwrap()
            .into_iter()
            .find(|a| a.agent_id == "ai:alice")
            .expect("alice present");
        assert_eq!(a.agent_type, "ai:worker");
        assert_eq!(a.capabilities, vec!["recall".to_string()]);
        // CONTROL 1 — identical re-register still succeeds (refresh, no change).
        handle_agent_register(
            &conn,
            &json!({"agent_id": "ai:alice", "agent_type": "ai:worker",
                    "capabilities": ["recall"], "caller_agent_id": "ai:alice"}),
        )
        .expect("#3372: identical re-register still refreshes");
        // CONTROL 2 — explicit update:true applies the change.
        handle_agent_register(
            &conn,
            &json!({"agent_id": "ai:alice", "agent_type": "ai:admin",
                    "capabilities": ["admin"], "update": true, "caller_agent_id": "ai:alice"}),
        )
        .expect("#3372: update:true applies the change");
        let a = crate::db::list_agents(&conn)
            .unwrap()
            .into_iter()
            .find(|a| a.agent_id == "ai:alice")
            .expect("alice present");
        assert_eq!(
            a.agent_type, "ai:admin",
            "#3372: update:true changes the type"
        );
    }

    #[test]
    fn handle_agent_register_missing_agent_id_errors() {
        let conn = open_conn();
        let err = handle_agent_register(&conn, &json!({"agent_type": "ai:bot"})).unwrap_err();
        assert!(err.contains("agent_id"), "got: {err}");
    }

    #[test]
    fn handle_agent_register_missing_agent_type_errors() {
        let conn = open_conn();
        let err = handle_agent_register(&conn, &json!({"agent_id": "alice"})).unwrap_err();
        assert!(err.contains("agent_type"), "got: {err}");
    }

    #[test]
    fn handle_agent_register_invalid_agent_id_maps_validator_error() {
        // Empty agent_id is parsed (as_str returns Some("")) and then
        // validated; the validator rejects empty IDs. Covers the
        // `validate_agent_id(...).map_err(...)` Err arm.
        let conn = open_conn();
        let err = handle_agent_register(&conn, &json!({"agent_id": "", "agent_type": "ai:bot"}))
            .unwrap_err();
        assert!(err.contains("agent_id"), "got: {err}");
    }

    #[test]
    fn handle_agent_register_invalid_capabilities_maps_validator_error() {
        // Capability strings have validation rules; an empty string is
        // rejected. Covers `validate_capabilities(...).map_err(...)`.
        let conn = open_conn();
        let err = handle_agent_register(
            &conn,
            &json!({
                "agent_id": "alice",
                "agent_type": "ai:bot",
                "capabilities": [""],
            }),
        )
        .unwrap_err();
        // Either capability-specific or empty-string complaint.
        assert!(!err.is_empty(), "expected non-empty error message");
    }

    #[test]
    fn handle_agent_register_capabilities_defaults_when_absent() {
        // When `capabilities` is absent, the `.unwrap_or_default()`
        // branch fires (line 23). Together with a happy-path
        // registration this hits the success-return JSON body.
        let conn = open_conn();
        let result =
            handle_agent_register(&conn, &json!({"agent_id": "bob", "agent_type": "ai:bot"}))
                .expect("register should succeed without capabilities");
        assert_eq!(result["registered"], true);
        assert_eq!(result["agent_id"], "bob");
        assert!(result["capabilities"].is_array());
        assert_eq!(result["capabilities"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn handle_agent_list_on_empty_db_returns_zero_count() {
        let conn = open_conn();
        let result = handle_agent_list(&conn).expect("list should succeed");
        assert_eq!(result["count"], 0);
        assert!(result["agents"].is_array());
    }
}
