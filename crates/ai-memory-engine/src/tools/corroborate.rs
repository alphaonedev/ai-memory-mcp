// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_corroborate` handler (`#10646` `G-03b` / `#3266` R1).
//!
//! Mutating tool in `Family::Power` (exposed in `Profile::power()` and
//! `Profile::full()`, absent from `Profile::core()`). Uses a QUAL-6
//! closed-vocabulary error type ([`CorroborateToolError`]) so zero foreign DB
//! error text ever reaches the caller.

use crate::corroboration::{
    CorroborateInput, CorroborationError, active_corroboration_config, corroborate_sqlite,
};
use crate::param_names;
use crate::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::fmt;

/// Request body for `memory_corroborate`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct CorroborateRequest {
    /// Target memory ID to corroborate.
    pub id: String,

    /// Optional model family label (e.g. `claude`, `gpt`, `gemini`, `grok`, `llama`).
    #[serde(default)]
    pub model_family: Option<String>,

    /// Optional verification rationale / evidence note.
    #[serde(default)]
    pub evidence: Option<String>,

    /// Optional corroborating source memory ID (validated and linked as `related_to`).
    #[serde(default)]
    pub source_memory_id: Option<String>,

    /// Optional canonical source URI cited by this corroborator (#10840 deduplication).
    #[serde(default)]
    pub source_uri: Option<String>,

    /// Optional actor identity (bound to enforced caller when `AI_MEMORY_AGENT_ID` is set).
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// `McpTool` implementation for `memory_corroborate` (`Family::Power`).
#[allow(dead_code)]
pub struct CorroborateTool;

impl McpTool for CorroborateTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_CORROBORATE
    }
    fn description() -> &'static str {
        "Record multi-writer corroboration on a memory and advance asserted -> corroborated -> established."
    }
    fn docs() -> &'static str {
        "#10646 G-03b. Rejects self-corroboration and duplicate writers; applies same-model-family discount so monoculture echo cannot reach established; promotes to corroborated at required_corroboration distinct writers and established with >=2 distinct model families or operator endorsement. Record-stop gated; appends signed memory.corroborated event."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<CorroborateRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// Closed-vocabulary error enum for `memory_corroborate` (QUAL-6 compliant;
/// zero raw SQLite/storage text can ever be carried or rendered).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorroborateToolError {
    IdRequired,
    InvalidIdentity(String),
    RecordStopped,
    SelfCorroboration,
    DuplicateCorroboration,
    InvalidInput(String),
    MemoryNotFound,
    SourceMemoryNotFound,
    MemoryNotCorroboratable(crate::models::LifecycleState),
    LimitReached,
    StorageFailed,
    DurabilityAttachFailed,
}

impl CorroborateToolError {
    /// Render this closed-vocabulary error into an MCP error string.
    #[must_use]
    pub fn into_wire_message(self) -> String {
        match self {
            Self::IdRequired => crate::errors::msg::ID_REQUIRED.to_string(),
            Self::InvalidIdentity(msg) => msg,
            Self::RecordStopped => "RECORD_STOPPED: record plane is stopped".to_string(),
            Self::SelfCorroboration => {
                "self_corroboration_rejected: a writer cannot corroborate its own memory"
                    .to_string()
            }
            Self::DuplicateCorroboration => {
                "duplicate_corroboration_rejected: writer has already corroborated this memory"
                    .to_string()
            }
            Self::InvalidInput(reason) => format!("invalid_corroboration_input: {reason}"),
            Self::MemoryNotFound => "memory_not_found: memory not found".to_string(),
            Self::SourceMemoryNotFound => {
                "source_memory_not_found: source memory not found".to_string()
            }
            Self::MemoryNotCorroboratable(state) => format!(
                "memory_not_corroboratable: memory in lifecycle state '{}' cannot be corroborated",
                state.as_str()
            ),
            Self::LimitReached => {
                "corroboration_limit_reached: memory reached maximum corroboration entries"
                    .to_string()
            }
            Self::StorageFailed => {
                "corroboration_storage_error: corroboration storage operation failed".to_string()
            }
            Self::DurabilityAttachFailed => {
                "corroboration_storage_error: failed to attach write durability receipt".to_string()
            }
        }
    }
}

impl fmt::Display for CorroborateToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.clone().into_wire_message())
    }
}

impl std::error::Error for CorroborateToolError {}

fn map_corroboration_error(err: CorroborationError) -> CorroborateToolError {
    match err {
        CorroborationError::RecordStopped { .. } => CorroborateToolError::RecordStopped,
        CorroborationError::SelfCorroboration => CorroborateToolError::SelfCorroboration,
        CorroborationError::DuplicateCorroboration => CorroborateToolError::DuplicateCorroboration,
        CorroborationError::InvalidInput(reason) => CorroborateToolError::InvalidInput(reason),
        CorroborationError::MemoryNotFound => CorroborateToolError::MemoryNotFound,
        CorroborationError::SourceMemoryNotFound => CorroborateToolError::SourceMemoryNotFound,
        CorroborationError::MemoryNotCorroboratable { state } => {
            CorroborateToolError::MemoryNotCorroboratable(state)
        }
        CorroborationError::LimitReached => CorroborateToolError::LimitReached,
        CorroborationError::Storage(detail) => {
            tracing::error!(
                target: crate::corroboration::CORROBORATION_TRACE_TARGET,
                error = %detail,
                "MCP memory_corroborate storage failure"
            );
            CorroborateToolError::StorageFailed
        }
    }
}

/// Handle `memory_corroborate` on SQLite.
///
/// `#10830` (`STD2-NHI-P0-1`): requires a server/session-bound identity
/// (`AI_MEMORY_AGENT_ID` or an active session signer); never derives
/// `writer_id` or `operator_endorsed` from untrusted `params["agent_id"]`.
///
/// # Errors
///
/// Returns a closed-vocabulary [`CorroborateToolError`].
pub fn handle_corroborate(
    conn: &rusqlite::Connection,
    params: &Value,
    _mcp_client: Option<&str>,
) -> Result<Value, CorroborateToolError> {
    if crate::storage::record_stop::gate_storage_conn(conn).is_err() {
        return Err(CorroborateToolError::RecordStopped);
    }

    let id = params[param_names::ID]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(CorroborateToolError::IdRequired)?;

    let bound_caller = crate::identity::resolve_read_visibility_caller().or_else(|| {
        crate::identity::session_signer::session_signer().map(|s| s.agent_id().to_string())
    });
    let Some(writer_id) = bound_caller else {
        return Err(CorroborateToolError::InvalidIdentity(
            "attested_identity_required: MCP memory_corroborate requires a bound session identity (AI_MEMORY_AGENT_ID or session signer); caller-supplied params.agent_id is refused"
                .to_string(),
        ));
    };

    if let Some(requested) = params[param_names::AGENT_ID]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        crate::validate::validate_agent_id(requested)
            .map_err(|e| CorroborateToolError::InvalidIdentity(e.to_string()))?;
        if !requested.eq_ignore_ascii_case(&writer_id) {
            return Err(CorroborateToolError::InvalidIdentity(format!(
                "agent_id mismatch: caller '{writer_id}' may only corroborate as itself (requested '{requested}')"
            )));
        }
    }

    let model_family = params[param_names::MODEL_FAMILY]
        .as_str()
        .map(str::to_string);
    let source_uri = params[crate::models::field_names::SOURCE_URI].as_str();
    let evidence = crate::corroboration::merge_source_uri_into_evidence(
        params[param_names::EVIDENCE].as_str().map(str::to_string),
        source_uri,
    );
    let source_memory_id = params[param_names::SOURCE_MEMORY_ID]
        .as_str()
        .map(str::to_string);

    // `operator_endorsed` is derived strictly from the server-bound identity.
    let operator_endorsed = crate::identity::is_admin_agent(&writer_id);
    let policy = active_corroboration_config();

    let input = CorroborateInput {
        memory_id: id.to_string(),
        writer_id,
        model_family,
        evidence,
        source_memory_id,
        operator_endorsed,
    };

    let outcome = corroborate_sqlite(conn, &input, policy).map_err(map_corroboration_error)?;

    let mut receipt = json!({
        "memory_id": outcome.memory_id,
        (crate::corroboration::FIELD_PREVIOUS_STATUS): outcome.previous_status.as_str(),
        "status": outcome.status.as_str(),
        "promoted": outcome.promoted,
        (crate::corroboration::CORROBORATION_METADATA_KEY): outcome.record,
    });
    crate::storage::connection::synchronous::sqlite_write_durability(conn)
        .and_then(|durability| durability.attach(&mut receipt))
        .map_err(|err| {
            tracing::error!(
                target: crate::corroboration::CORROBORATION_TRACE_TARGET,
                error = %err,
                "MCP memory_corroborate durability receipt failure"
            );
            CorroborateToolError::DurabilityAttachFailed
        })?;

    Ok(receipt)
}
