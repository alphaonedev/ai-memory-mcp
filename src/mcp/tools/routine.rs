// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.8.0 Pillar 1 (#1709) — `memory_routine_*` MCP stdio tools. Thin wrappers
//! over the `crate::routines` sqlite free-functions that expose the
//! parameterised action+edge-template substrate (ROADMAP §11.4) to MCP callers.
//! Mirrors the `crate::checkpoints` / `mcp::tools::checkpoint` split: the
//! handlers hold a bare `rusqlite::Connection` (not a SAL store), so they call
//! the free-functions directly. `handle_routine_freeze` additionally takes the
//! dispatch context's `active_keypair` so the freeze-attestation is
//! Ed25519-signed in place via [`crate::routines::routine_freeze`] when a
//! signing keypair is available.
//!
//! A routine is created in the `Draft` state with a JSON `template` carrying
//! `{{parameter}}` placeholders; it must be `Frozen` (immutable, regulatory
//! hold) before it can be `run`. A run materialises the template under a
//! concrete `{{param}} -> value` argument binding into first-class
//! `crate::actions` rows (+ their DAG edges), recording the created action ids
//! on the run row. Materialisation is fail-safe: ANY parse error records the
//! run as `Failed` (with the error string) rather than panicking or losing the
//! run record.

use crate::identity::keypair::AgentKeypair;
use crate::identity::object_owner::{
    MutationPrincipal, authorize_owner_mutation, funnel as object_funnel, owner_metadata,
};
use crate::mcp::param_names;
use crate::models::{AttestLevel, Routine, RoutineRun, RoutineRunState, RoutineState};
use serde_json::{Value, json};

/// JSON response field carrying the serialized routine object (SSOT for the
/// repeated output key across the `memory_routine_*` handlers).
const RESP_ROUTINE: &str = "routine";

/// JSON response field carrying the serialized routine-run object (SSOT for the
/// repeated output key across the `memory_routine_*` handlers).
const RESP_RUN: &str = "run";

/// MCP handler for `memory_routine_create`. Builds a [`crate::models::Routine`]
/// from the request params in the [`crate::models::RoutineState::Draft`] state,
/// inserts it, and returns the created routine as JSON plus its id.
///
/// # Errors
/// Returns an error string when `namespace` / `name` are missing, or the
/// stringified `rusqlite` error on insert failure.
pub fn handle_routine_create(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    let namespace = params
        .get(param_names::NAMESPACE)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "namespace is required".to_string())?
        .to_string();
    let mut name = params
        .get(param_names::NAME)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "name is required".to_string())?
        .to_string();
    let mut template = params
        .get(param_names::TEMPLATE)
        .cloned()
        .unwrap_or_else(|| json!({}));
    let parameters = params
        .get(param_names::PARAMETERS)
        .cloned()
        .unwrap_or_else(|| json!([]));
    let created_by = params
        .get(param_names::CREATED_BY)
        .and_then(Value::as_str)
        .map(str::to_string);
    let mut metadata = params
        .get(param_names::METADATA)
        .cloned()
        .unwrap_or_else(|| json!({}));

    // #2998 — validate namespace + bound the name / template sizes + resolve an
    // always-attributed actor. #2994 — screen the caller-origin credential
    // vectors (name / template / metadata) before the direct insert.
    crate::coordination_guard::require_namespace(&namespace)?;
    crate::coordination_guard::require_text(
        param_names::NAME,
        &name,
        crate::coordination_guard::MAX_TEXT_FIELD_BYTES,
    )?;
    crate::coordination_guard::require_payload_size(param_names::TEMPLATE, &template)?;
    let created_by = crate::coordination_guard::resolve_actor(created_by.as_deref())?;
    crate::secret_screen::screen_text_field_for_caller(&mut name).map_err(|r| r.to_string())?;
    crate::secret_screen::screen_json_field_for_caller(&mut template).map_err(|r| r.to_string())?;
    if !metadata.is_null() {
        crate::secret_screen::screen_json_field_for_caller(&mut metadata)
            .map_err(|r| r.to_string())?;
    }

    let r = Routine {
        id: uuid::Uuid::new_v4().to_string(),
        namespace,
        name,
        template,
        parameters,
        state: RoutineState::Draft,
        created_by,
        created_at: chrono::Utc::now().timestamp(),
        frozen_at: None,
        signature: vec![],
        signer_pubkey: vec![],
        metadata,
    };

    crate::routines::routine_insert(conn, &r)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("routine_insert", e))?;

    // #1722 — coordination observability: best-effort audit row for the
    // create, attributed to the creating agent (`created_by`, "" when
    // unspecified). Identity = routine id / name / "create".
    crate::coordination_audit::emit(
        conn,
        crate::coordination_audit::ROUTINE_CREATE,
        &r.created_by,
        &[&r.id, &r.name, "create"],
    );

    Ok(json!({
        (param_names::ID): r.id,
        (RESP_ROUTINE): serde_json::to_value(&r).map_err(|e| e.to_string())?,
    }))
}

/// MCP handler for `memory_routine_freeze`. Flips a routine Draft → Frozen
/// (idempotent on an already-frozen routine), attesting the frozen template in
/// place when `keypair` is `Some` and `can_sign()`. Returns the frozen routine
/// plus the resulting attestation level (`self_signed` vs `unsigned`).
///
/// # Errors
/// Returns an error string when `id` is missing, when no row matches the id,
/// [`crate::errors::msg::CALLER_DOES_NOT_OWN_OBJECT`] when the resolved
/// caller is not the routine's creator (#8774), or on the stringified
/// `rusqlite` update error.
pub fn handle_routine_freeze(
    conn: &rusqlite::Connection,
    params: &Value,
    keypair: Option<&AgentKeypair>,
) -> Result<Value, String> {
    let id = params
        .get(param_names::ID)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "id is required".to_string())?;
    // #8774 — only the routine's creator may freeze it. `created_by` is
    // written once at create and never updated, so this read cannot race the
    // freeze below into checking a different owner.
    let Some(existing) = crate::routines::routine_get(conn, id)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("routine_freeze get", e))?
    else {
        return Err(format!("routine not found: {id}"));
    };
    let principal = MutationPrincipal::from_process_env();
    authorize_owner_mutation(
        &principal,
        &owner_metadata(&existing.created_by),
        &existing.id,
        object_funnel::ROUTINE_FREEZE,
    )?;
    let now = chrono::Utc::now().timestamp();

    let frozen = crate::routines::routine_freeze(conn, id, now, keypair)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("routine_freeze", e))?;
    match frozen {
        None => Err(format!("routine not found: {id}")),
        Some(r) => {
            // #1722 — coordination observability: best-effort audit row for the
            // freeze, attributed to the routine's creating agent
            // (`created_by`). Identity = routine id / creator / "freeze".
            crate::coordination_audit::emit(
                conn,
                crate::coordination_audit::ROUTINE_FREEZE,
                &r.created_by,
                &[&r.id, &r.created_by, "freeze"],
            );
            let attest_level = if r.signature.is_empty() {
                AttestLevel::Unsigned.as_str()
            } else {
                AttestLevel::SelfSigned.as_str()
            };
            Ok(json!({
                (RESP_ROUTINE): serde_json::to_value(&r).map_err(|e| e.to_string())?,
                (crate::models::field_names::ATTEST_LEVEL): attest_level,
            }))
        }
    }
}

/// MCP handler for `memory_routine_run`. Materialises a FROZEN routine under a
/// concrete argument binding into first-class action (+ edge) rows, recording
/// the created action ids on a `routine_runs` row.
///
/// The run row is created in the `Running` state BEFORE materialisation so a
/// materialisation failure is recorded (state `Failed`, with the error string)
/// rather than lost — the handler returns `Ok` carrying the failed run plus the
/// error, never a hard `Err` that would discard the run record.
///
/// # Errors
/// Returns an error string when the routine id / arguments are missing, when no
/// routine matches the id, when the routine is not `Frozen`, or on a
/// stringified `rusqlite` error inserting the run row.
pub fn handle_routine_run(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    let routine_id = params
        .get(param_names::ROUTINE_ID)
        .or_else(|| params.get(param_names::ID))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "routine_id is required".to_string())?;
    let arguments = params
        .get(param_names::ARGUMENTS)
        .filter(|v| v.is_object())
        .ok_or_else(|| "arguments is required (a JSON object of {{param}} -> value)".to_string())?;
    crate::coordination_guard::require_payload_size(param_names::ARGUMENTS, arguments)?;

    // (1) Load the routine; it must exist AND be frozen before a run.
    let routine = crate::routines::routine_get(conn, routine_id)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("routine_get", e))?
        .ok_or_else(|| format!("routine not found: {routine_id}"))?;
    if routine.state != RoutineState::Frozen {
        return Err(crate::routines::ROUTINE_NOT_FROZEN.to_string());
    }

    let actor = crate::routines::materialization::authorize_run(&routine.created_by, None)
        .map_err(|e| e.to_string())?;

    // (2) Insert the run row in the Running state before materialising.
    let now = chrono::Utc::now().timestamp();
    let run = RoutineRun {
        id: uuid::Uuid::new_v4().to_string(),
        routine_id: routine_id.to_string(),
        namespace: routine.namespace.clone(),
        arguments: arguments.clone(),
        state: RoutineRunState::Running,
        created_action_ids: json!([]),
        started_at: now,
        finished_at: None,
        error: None,
        metadata: json!({"agent_id": actor}),
    };
    let run_id = crate::routines::run_insert(conn, &run)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("run_insert", e))?;

    // #1722 — coordination observability: best-effort audit row for the run,
    // attributed to the admitted caller, also used for actions and quota.
    // Identity = routine id / run id / "run". Emitted once the run row is
    // recorded (it persists in both the failed and completed paths below).
    crate::coordination_audit::emit(
        conn,
        crate::coordination_audit::ROUTINE_RUN,
        &actor,
        &[routine_id, &run_id, "run"],
    );

    // (3) Materialise the template — a SINGLE match folds the success /
    // failure paths so the failed run is always recorded, never lost.
    match crate::routines::materialization::materialize_template(conn, &routine, arguments, now) {
        Err(err) => {
            let failed = crate::routines::run_set_state(
                conn,
                &run_id,
                RoutineRunState::Failed,
                Some(now),
                None,
                Some(&err),
            )
            .map_err(|e| crate::mcp::error_text::mcp_foreign_err(SITE_HANDLE_ROUTINE_RUN, e))?;
            Ok(json!({
                (RESP_RUN): serde_json::to_value(&failed).map_err(|e| crate::mcp::error_text::mcp_foreign_err(SITE_HANDLE_ROUTINE_RUN, e))?,
                "error": err,
            }))
        }
        Ok(created_action_ids) => {
            let ids_json = json!(created_action_ids);
            let completed = crate::routines::run_set_state(
                conn,
                &run_id,
                RoutineRunState::Completed,
                Some(now),
                Some(&ids_json),
                None,
            )
            .map_err(|e| crate::mcp::error_text::mcp_foreign_err(SITE_HANDLE_ROUTINE_RUN, e))?;
            Ok(json!({
                (RESP_RUN): serde_json::to_value(&completed).map_err(|e| crate::mcp::error_text::mcp_foreign_err(SITE_HANDLE_ROUTINE_RUN, e))?,
                "created_action_ids": ids_json,
            }))
        }
    }
}

/// MCP handler for `memory_routine_status`. Fetches a routine run by id. The
/// `run` field is `null` when no row matches, mirroring how
/// `memory_checkpoint_verify` reports an absent row.
///
/// # Errors
/// Returns an error string when `run_id` is missing, or the stringified
/// `rusqlite` error on query failure.
pub fn handle_routine_status(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    let run_id = params
        .get(param_names::RUN_ID)
        .or_else(|| params.get(param_names::ID))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "run_id is required".to_string())?;
    let found = crate::routines::run_get(conn, run_id)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("run_get", e))?;
    Ok(json!({
        (RESP_RUN): match found {
            Some(r) => serde_json::to_value(&r).map_err(|e| e.to_string())?,
            None => Value::Null,
        },
    }))
}

/// MCP handler for `memory_routine_list`. Lists a namespace's routines,
/// newest-first, optionally narrowed by `state`, capped at `limit` (default 50).
///
/// # Errors
/// Returns `"namespace is required"` when `namespace` is missing/blank,
/// `"invalid state: .."` when the `state` filter names no known variant
/// (#3171), or the stringified `rusqlite` error on query failure.
pub fn handle_routine_list(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    let namespace = crate::mcp::param_guard::require_str(params, param_names::NAMESPACE)?;
    // #3171 — an UNKNOWN `state` used to DROP the filter and return every
    // routine, including FROZEN ones a caller filtering for `draft` must not
    // treat as editable. Reject the unknown discriminant instead.
    let state =
        crate::mcp::param_guard::optional_enum(params, param_names::STATE, RoutineState::from_str)?;
    let limit = params
        .get(param_names::LIMIT)
        .and_then(Value::as_i64)
        .unwrap_or(50);
    let limit = usize::try_from(limit).unwrap_or(50);

    let routines = crate::routines::routine_list(conn, namespace, state, limit)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("routine_list", e))?;
    Ok(json!({
        "routines": serde_json::to_value(&routines).map_err(|e| e.to_string())?,
    }))
}

// --- per-tool McpTool impls (v0.8.0 Pillar 1, #1709) ---

use crate::mcp::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;

// pm-v3.1 hardcoded-literal ratchet: a string spelled 2+ times in this file is named once.
const SITE_HANDLE_ROUTINE_RUN: &str = "handle_routine_run";

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_routine_create`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct RoutineCreateRequest {
    pub namespace: String,

    pub name: String,

    /// JSON action+edge declarations carrying `{{parameter}}` placeholders.
    /// Defaults to `{}`.
    #[serde(default)]
    pub template: Value,

    /// JSON array of declared parameter names. Defaults to `[]`.
    #[serde(default)]
    pub parameters: Value,

    /// Agent id that created the routine.
    #[serde(default)]
    pub created_by: Option<String>,

    /// Arbitrary JSON metadata. Defaults to `{}`.
    #[serde(default)]
    pub metadata: Value,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_routine_freeze`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct RoutineFreezeRequest {
    pub id: String,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_routine_run`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct RoutineRunRequest {
    pub routine_id: String,

    /// Concrete `{{param}} -> value` bindings substituted into the template.
    pub arguments: Value,

    /// #3171 — legacy alias for `routine_id`. Honoured but undeclared until
    /// the tool-contract audit; prefer `routine_id`.
    #[serde(default)]
    pub id: Option<String>,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_routine_status`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct RoutineStatusRequest {
    pub run_id: String,

    /// #3171 — legacy alias for `run_id`. Honoured but undeclared until the
    /// tool-contract audit; prefer `run_id`.
    #[serde(default)]
    pub id: Option<String>,
}

/// v0.8.0 Pillar 1 (#1709) — request body for `memory_routine_list`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct RoutineListRequest {
    pub namespace: String,

    /// Narrow to a single lifecycle state (`draft` / `frozen`) when set.
    #[serde(default)]
    #[schemars(schema_with = "crate::mcp::schema_enum::routine_state_optional")]
    pub state: Option<String>,

    #[serde(default)]
    pub limit: Option<i64>,
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_routine_create`.
#[allow(dead_code)]
pub struct RoutineCreateTool;

impl McpTool for RoutineCreateTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_ROUTINE_CREATE
    }
    fn description() -> &'static str {
        "Create a draft routine — a parameterised action+edge template (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): create a routine in the draft state from a JSON template with `{{parameter}}` placeholders; freeze it before it can be run."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<RoutineCreateRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_routine_freeze`.
#[allow(dead_code)]
pub struct RoutineFreezeTool;

impl McpTool for RoutineFreezeTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_ROUTINE_FREEZE
    }
    fn description() -> &'static str {
        "Freeze a routine (draft -> frozen), Ed25519-attested when signing (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): freeze a routine into its immutable regulatory-hold form; the frozen template self-signs when a signing keypair is available."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<RoutineFreezeRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_routine_run`.
#[allow(dead_code)]
pub struct RoutineRunTool;

impl McpTool for RoutineRunTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_ROUTINE_RUN
    }
    fn description() -> &'static str {
        "Run a frozen routine — materialise its template into action rows (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): materialise a frozen routine under a concrete argument binding into first-class action+edge rows; a malformed template records the run as failed rather than panicking."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<RoutineRunRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_routine_status`.
#[allow(dead_code)]
pub struct RoutineStatusTool;

impl McpTool for RoutineStatusTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_ROUTINE_STATUS
    }
    fn description() -> &'static str {
        "Fetch a routine run by id, with its state and created action ids (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): fetch a routine run by id; the run field is null when no row matches."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<RoutineStatusRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.8.0 Pillar 1 (#1709) — `McpTool` impl for `memory_routine_list`.
#[allow(dead_code)]
pub struct RoutineListTool;

impl McpTool for RoutineListTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_ROUTINE_LIST
    }
    fn description() -> &'static str {
        "List a namespace's routines by state, newest-first (#1709)."
    }
    fn docs() -> &'static str {
        "Pillar 1 (#1709): list a namespace's routines, optionally narrowed by lifecycle state, newest-first."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<RoutineListRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

#[cfg(test)]
#[path = "routine_d1_6_1709_tests.rs"]
mod routine_d1_6_1709_tests;
#[cfg(test)]
#[path = "routine_handler_tests.rs"]
mod routine_handler_tests;

#[cfg(test)]
#[path = "routine/freeze_3616.rs"]
mod freeze_3616;
