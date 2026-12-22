// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_skill_retire` handler (#2024 — operator-authorized skill
//! retire/unretire lifecycle).
//!
//! RETIRE hides a skill lineage from discovery (`memory_skill_list`) and
//! BLOCKS re-registration onto it (`register_core` refuses inside its
//! `BEGIN IMMEDIATE` tx), while keeping the rows addressable by id
//! (activation-by-id stays allowed, consistent with the
//! superseded-stays-addressable contract — the flag is surfaced, not a
//! hard block). UNRETIRE reverses it. Both are fully reversible; the
//! hard-delete / purge half of a lifecycle is deliberately DEFERRED
//! (out of scope for #2024).
//!
//! Default target is the whole `(namespace, name)` LINEAGE — every row
//! in the version chain is stamped so `memory_skill_get` is truthful for
//! superseded versions too. An optional single-version target by
//! `skill_id` retires just that row. Re-retiring an already-retired
//! target is idempotent: it succeeds with `affected = 0`, never an
//! error.
//!
//! Authz: no admin gate on the MCP/CLI path, matching
//! `handle_skill_register`; the HTTP surface (`skill_retire_route`)
//! layers `require_admin` on top. #8771: every row a retire, unretire or
//! purge changes must be owned by the resolved caller
//! ([`crate::identity::object_owner::authorize_owner_mutation`]). Every mutation runs inside one
//! `BEGIN IMMEDIATE` transaction; a daemon-signed `signed_events` row
//! (`skill.retired` / `skill.unretired`) is appended in the same tx, and
//! a forensic `record_decision` row is emitted before the mutation.

use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension as _, params};
use serde_json::{Value, json};

use crate::identity::keypair::AgentKeypair;
use crate::identity::object_owner::{
    MutationPrincipal, authorize_owner_mutation, funnel as object_funnel, stored_owner_metadata,
};
use crate::models::field_names;
use crate::signed_events::{append_signed_event_no_tx, event_types, payload_hash};

// ---------------------------------------------------------------------------
// Shared by-id retire surfacing helper
// ---------------------------------------------------------------------------

/// #2024 — set the `retired` flag (plus `retired_at` / `retired_by` /
/// `retire_reason` when the row is retired) on a by-id skill response, so
/// every by-id read surface (`memory_skill_get`, `_export`,
/// `_compositional_context`) can honor a retirement. Best-effort: a
/// missing row or SQL hiccup leaves `response` unchanged.
pub(crate) fn apply_retired_fields(conn: &Connection, skill_id: &str, response: &mut Value) {
    let row: Option<(Option<i64>, Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT retired_at, retired_by, retire_reason FROM skills WHERE id = ?1",
            [skill_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok();
    if let Some((retired_at, retired_by, retire_reason)) = row {
        response[field_names::RETIRED] = json!(retired_at.is_some());
        if let Some(ts) = retired_at {
            response[field_names::RETIRED_AT] = json!(ts);
            if let Some(by) = retired_by {
                response[field_names::RETIRED_BY] = json!(by);
            }
            if let Some(reason) = retire_reason {
                response[field_names::RETIRE_REASON] = json!(reason);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// #8771 owner gate over the rows a lifecycle call changes
// ---------------------------------------------------------------------------

/// #8771 — admit the lifecycle mutation only when `principal` owns every row
/// it changes: the one version `single_id`, else every version of the
/// `(namespace, name)` lineage. Runs on the caller's `BEGIN IMMEDIATE` tx so
/// the rows checked are the rows mutated. A row that fails to decode aborts
/// the call (fail closed, per ERRORS-19).
fn gate_skill_rows(
    txn: &Connection,
    namespace: &str,
    name: &str,
    single_id: Option<&str>,
    principal: &MutationPrincipal,
    funnel: &'static str,
) -> anyhow::Result<()> {
    let rows: Vec<(String, String)> = if let Some(id) = single_id {
        txn.query_row("SELECT id, metadata FROM skills WHERE id = ?1", [id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()
        .map_err(|e| {
            anyhow::anyhow!(crate::mcp::error_text::mcp_foreign_err(
                "skill owner-gate id SELECT",
                e
            ))
        })?
        .into_iter()
        .collect()
    } else {
        let mut stmt = txn
            .prepare("SELECT id, metadata FROM skills WHERE namespace = ?1 AND name = ?2")
            .map_err(|e| {
                anyhow::anyhow!(crate::mcp::error_text::mcp_foreign_err(
                    "skill owner-gate prepare",
                    e
                ))
            })?;
        stmt.query_map(params![namespace, name], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| {
                anyhow::anyhow!(crate::mcp::error_text::mcp_foreign_err(
                    "skill owner-gate query",
                    e
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|e| {
                anyhow::anyhow!(crate::mcp::error_text::mcp_foreign_err(
                    "skill owner-gate row",
                    e
                ))
            })?
    };
    for (id, metadata) in &rows {
        authorize_owner_mutation(principal, &stored_owner_metadata(metadata), id, funnel)
            .map_err(crate::errors::refusal)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

/// MCP `memory_skill_retire` substrate handler.
///
/// `active_keypair` is accepted for surface-symmetry with the other
/// skill write handlers; the audit row is DAEMON-signed (the
/// governance-toggle lane, like `governance.rule_disabled`) via the
/// process-wide audit key, not the caller keypair.
///
/// # Errors
/// Returns a substrate error string when neither `skill_id` nor a
/// `(namespace, name)` pair is supplied, or a `skill_id` names no row, and
/// [`crate::errors::msg::CALLER_DOES_NOT_OWN_OBJECT`] when `principal` is not
/// the recorded owner of every row the call would change (#8771).
///
/// `principal` is the resolved caller: MCP stdio and the CLI pass
/// [`MutationPrincipal::from_process_env`], the admin-gated HTTP route
/// [`MutationPrincipal::Granted`]; never a wire `agent_id`.
pub fn handle_skill_retire(
    conn: &Connection,
    params: &Value,
    active_keypair: Option<&AgentKeypair>,
    principal: &MutationPrincipal,
) -> Result<Value, String> {
    let _ = active_keypair;

    let unretire = params["unretire"].as_bool().unwrap_or(false);
    let reason = params["reason"].as_str().filter(|s| !s.is_empty());
    // #3363 — `caller` becomes the durable `retired_by` provenance column, the
    // forensic audit actor and the signed-event agent. BIND it to the enforced
    // caller so a wire `agent_id` cannot forge who retired a skill.
    let caller = crate::identity::resolve_governance_subject(
        params["agent_id"].as_str(),
        None,
        "retire skills",
    )
    .map_err(|e| e.to_string())?;

    // Validate the request shape BEFORE taking the write lock.
    let skill_id = params["skill_id"].as_str().filter(|s| !s.is_empty());
    let lineage_key = if skill_id.is_some() {
        None
    } else {
        let ns = params["namespace"].as_str().filter(|s| !s.is_empty());
        let nm = params["name"].as_str().filter(|s| !s.is_empty());
        match (ns, nm) {
            (Some(ns), Some(nm)) => Some((ns.to_string(), nm.to_string())),
            _ => {
                return Err("memory_skill_retire requires either 'skill_id' or both \
                            'namespace' and 'name'"
                    .to_string());
            }
        }
    };
    let action = if unretire { "unretire" } else { "retire" };

    // All reads, the #8771 owner gate and the mutations run inside ONE BEGIN
    // IMMEDIATE tx (mirrors register_core): the write lock serialises us
    // against a concurrent register/retire so the retire REFUSE in
    // register_core cannot race a silent revive, the owner stamps checked are
    // the ones the UPDATE changes (no TOCTOU), and the RAII drop of `tx`
    // rolls back on any early `?` return.
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| {
        crate::mcp::error_text::mcp_foreign_err("skill retire BEGIN IMMEDIATE", e)
    })?;
    let txn: &Connection = &tx;

    // Resolve the target: a single version by `skill_id`, else the whole
    // (namespace, name) lineage.
    let (namespace, name, single_id): (String, String, Option<String>) = if let Some(id) = skill_id
    {
        let found: Option<(String, String)> = txn
            .query_row(
                "SELECT namespace, name FROM skills WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| crate::mcp::error_text::mcp_foreign_err("skill retire id SELECT", e))?;
        let Some((ns, nm)) = found else {
            return Err(crate::errors::msg::skill_not_found(id));
        };
        (ns, nm, Some(id.to_string()))
    } else {
        let (ns, nm) = lineage_key.unwrap_or_default();
        (ns, nm, None)
    };

    // #8771 — every row this call changes must be owned by the principal.
    gate_skill_rows(
        txn,
        &namespace,
        &name,
        single_id.as_deref(),
        principal,
        object_funnel::SKILL_RETIRE,
    )
    .map_err(|e| e.to_string())?;

    // Forensic decision row BEFORE the mutation (mirrors skill_register).
    crate::governance::audit::record_decision(
        &caller,
        "allow",
        if unretire {
            "skill_unretire"
        } else {
            "skill_retire"
        },
        "",
        crate::governance::audit::ForensicPayload::new()
            .ident_or_commit("namespace", &namespace)
            .ident("name", &name)
            .opt_ident("skill_id", single_id.as_deref())
            .opt_commit("reason", reason),
    );

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    // Idempotent: the predicate excludes already-in-the-target-state rows,
    // so a re-retire / re-unretire lands `affected = 0` and still succeeds.
    let affected = if unretire {
        if let Some(ref id) = single_id {
            txn.execute(
                "UPDATE skills SET retired_at = NULL, retired_by = NULL, retire_reason = NULL \
                 WHERE id = ?1 AND retired_at IS NOT NULL",
                params![id],
            )
        } else {
            txn.execute(
                "UPDATE skills SET retired_at = NULL, retired_by = NULL, retire_reason = NULL \
                 WHERE namespace = ?1 AND name = ?2 AND retired_at IS NOT NULL",
                params![namespace, name],
            )
        }
    } else if let Some(ref id) = single_id {
        txn.execute(
            "UPDATE skills SET retired_at = ?1, retired_by = ?2, retire_reason = ?3 \
             WHERE id = ?4 AND retired_at IS NULL",
            params![now_secs, caller, reason, id],
        )
    } else {
        txn.execute(
            "UPDATE skills SET retired_at = ?1, retired_by = ?2, retire_reason = ?3 \
             WHERE namespace = ?4 AND name = ?5 AND retired_at IS NULL",
            params![now_secs, caller, reason, namespace, name],
        )
    }
    .map_err(|e| format!("skill retire UPDATE: {e}"))?;

    // Daemon-signed audit event in the SAME tx (governance-toggle lane).
    let event_type = if unretire {
        event_types::SKILL_UNRETIRED
    } else {
        event_types::SKILL_RETIRED
    };
    let event_payload = json!({
        "namespace": namespace,
        "name": name,
        "skill_id": single_id,
        "action": action,
        "affected": affected,
        "retired_by": caller,
    });
    let event_bytes = serde_json::to_vec(&event_payload).unwrap_or_default();
    let event = crate::signed_events::with_daemon_signature(
        payload_hash(&event_bytes),
        caller.clone(),
        event_type.to_string(),
        chrono::Utc::now().to_rfc3339(),
        None,
    );
    // Best-effort audit row (unchanged); #7241 - its anchor is emitted only
    // after the COMMIT.
    let anchor = append_signed_event_no_tx(txn, &event).unwrap_or_else(|e| {
        tracing::warn!("skill retire: audit append skipped (best-effort): {e:#}");
        crate::governance::audit::PendingAuditAnchor::none()
    });

    tx.commit()
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("skill retire COMMIT", e))?;
    anchor.emit_after_commit();

    let flag = if unretire {
        field_names::UNRETIRED
    } else {
        field_names::RETIRED
    };
    let mut response = json!({
        flag: true,
        "action": action,
        "namespace": namespace,
        "name": name,
        "affected": affected,
    });
    if let Some(id) = single_id {
        response["skill_id"] = json!(id);
    }
    if !unretire {
        response[field_names::RETIRED_AT] = json!(now_secs);
        response[field_names::RETIRED_BY] = json!(caller);
    }
    Ok(response)
}

// ---------------------------------------------------------------------------
// Hard delete / purge (#2024 — the irreversible, deliberately-explicit op)
// ---------------------------------------------------------------------------

/// MCP `memory_skill_delete` substrate handler — hard-purge an ENTIRE
/// skill lineage.
///
/// Target is always the whole `(namespace, name)` lineage (every version),
/// so NO `superseded_by` pointer is ever left dangling — a partial
/// mid-chain delete is deliberately unsupported. A by-`skill_id` request
/// resolves the id to its `(namespace, name)` and purges the whole
/// lineage.
///
/// SAFETY GATE: purge is irreversible, so it is refused unless the lineage
/// is already RETIRED (`retired_at IS NOT NULL` on every version) OR the
/// request carries `force = true`. The default two-step retire→delete flow
/// makes accidental purge of an active skill impossible.
///
/// AUDIT-SAFE ERASURE: inside one `BEGIN IMMEDIATE` tx a daemon-signed
/// `skill.purged` `signed_events` row (carrying the purged ids + their
/// `digest` hex + namespace/name) is appended BEFORE the `DELETE` — the
/// `signed_events` table has NO FK to `skills`, so the tamper-evident
/// audit record survives the content erasure (the forget-tombstone /
/// cid-genesis-nulled-on-erase pattern). `skill_resources` rows cascade
/// via `ON DELETE CASCADE`.
///
/// `active_keypair` is accepted for surface-symmetry; the audit row is
/// daemon-signed via the process-wide audit key.
///
/// # Errors
/// Returns a substrate error string when no target is supplied, a
/// `skill_id` names no row, the lineage does not exist (`SKILL_NOT_FOUND`),
/// or the lineage is not retired and `force` was not set, and
/// [`crate::errors::msg::CALLER_DOES_NOT_OWN_OBJECT`] when `principal` is not
/// the recorded owner of every version of the lineage (#8771).
///
/// `principal` is the resolved caller, as for [`handle_skill_retire`].
pub fn handle_skill_delete(
    conn: &Connection,
    params: &Value,
    active_keypair: Option<&AgentKeypair>,
    principal: &MutationPrincipal,
) -> Result<Value, String> {
    let _ = active_keypair;

    let force = params["force"].as_bool().unwrap_or(false);
    // #3363 — `caller` becomes the durable `purged_by` provenance on the hard
    // purge and its forensic audit actor. BIND it to the enforced caller.
    let caller = crate::identity::resolve_governance_subject(
        params["agent_id"].as_str(),
        None,
        "delete skills",
    )
    .map_err(|e| e.to_string())?;

    // Validate the request shape BEFORE taking the write lock.
    let skill_id = params["skill_id"].as_str().filter(|s| !s.is_empty());
    let lineage_key = if skill_id.is_some() {
        None
    } else {
        let ns = params["namespace"].as_str().filter(|s| !s.is_empty());
        let nm = params["name"].as_str().filter(|s| !s.is_empty());
        match (ns, nm) {
            (Some(ns), Some(nm)) => Some((ns.to_string(), nm.to_string())),
            _ => {
                return Err("memory_skill_delete requires either 'skill_id' or both \
                            'namespace' and 'name'"
                    .to_string());
            }
        }
    };

    // #8771 — the lineage read, the owner gate, the retired-or-force gate and
    // the DELETE all run inside ONE BEGIN IMMEDIATE tx, so the rows checked
    // are exactly the rows purged (no TOCTOU with a concurrent register).
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| {
        crate::mcp::error_text::mcp_foreign_err("skill delete BEGIN IMMEDIATE", e)
    })?;
    let txn: &Connection = &tx;

    // Resolve the target lineage. A by-id request purges the WHOLE lineage
    // that id belongs to (never a partial-chain delete).
    let (namespace, name): (String, String) = if let Some(id) = skill_id {
        let found: Option<(String, String)> = txn
            .query_row(
                "SELECT namespace, name FROM skills WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| crate::mcp::error_text::mcp_foreign_err("skill_delete id SELECT", e))?;
        match found {
            Some(t) => t,
            None => return Err(crate::errors::msg::skill_not_found(id)),
        }
    } else {
        lineage_key.unwrap_or_default()
    };

    // Gather the lineage rows (id + digest + retired state + owner stamp).
    // A row that fails to decode aborts the purge (fail closed, ERRORS-19):
    // it would otherwise be deleted without its digest on the signed record
    // and without its owner checked.
    let rows: Vec<(String, Vec<u8>, Option<i64>, String)> = {
        let mut stmt = txn
            .prepare(
                "SELECT id, digest, retired_at, metadata FROM skills \
                 WHERE namespace = ?1 AND name = ?2",
            )
            .map_err(|e| crate::mcp::error_text::mcp_foreign_err("skill_delete prepare", e))?;
        let out = stmt
            .query_map(params![namespace, name], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .map_err(|e| crate::mcp::error_text::mcp_foreign_err("skill_delete query", e))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|e| crate::mcp::error_text::mcp_foreign_err("skill_delete row", e))?;
        out
    };

    if rows.is_empty() {
        // Idempotent: unknown lineage → SKILL_NOT_FOUND (404 on HTTP).
        return Err(crate::errors::msg::skill_not_found(&format!(
            "{namespace}/{name}"
        )));
    }

    // #8771 — a purge erases every version: the principal must own them all.
    // Checked BEFORE the retired-or-force gate so a non-owner learns nothing
    // about the lineage's retire state.
    for (id, _, _, metadata) in &rows {
        authorize_owner_mutation(
            principal,
            &stored_owner_metadata(metadata),
            id,
            object_funnel::SKILL_DELETE,
        )?;
    }

    // SAFETY GATE — require the lineage to be already RETIRED unless forced.
    let all_retired = rows
        .iter()
        .all(|(_, _, retired_at, _)| retired_at.is_some());
    if !force && !all_retired {
        return Err(format!(
            "skill lineage '{namespace}/{name}' is not retired; retire it first \
             (memory_skill_retire) or pass force=true to purge an active lineage"
        ));
    }

    let skill_ids: Vec<String> = rows.iter().map(|(id, _, _, _)| id.clone()).collect();
    let digests: Vec<String> = rows.iter().map(|(_, d, _, _)| hex::encode(d)).collect();

    // Forensic decision row BEFORE the mutation.
    crate::governance::audit::record_decision(
        &caller,
        "allow",
        "skill_delete",
        "",
        crate::governance::audit::ForensicPayload::new()
            .ident_or_commit("namespace", &namespace)
            .ident("name", &name)
            .idents("skill_ids", &skill_ids)
            .flag("force", force),
    );

    // Emit the signed PURGE audit row BEFORE the delete (the row outlives
    // the erased content — signed_events has no FK to skills).
    let event_payload = json!({
        "namespace": namespace,
        "name": name,
        "skill_ids": skill_ids,
        "digests": digests,
        "action": "purge",
        "purged_by": caller,
    });
    let event_bytes = serde_json::to_vec(&event_payload).unwrap_or_default();
    let event = crate::signed_events::with_daemon_signature(
        payload_hash(&event_bytes),
        caller.clone(),
        event_types::SKILL_PURGED.to_string(),
        chrono::Utc::now().to_rfc3339(),
        None,
    );
    // Best-effort audit row (unchanged); #7241 - its anchor is emitted only
    // after the COMMIT.
    let anchor = append_signed_event_no_tx(txn, &event).unwrap_or_else(|e| {
        tracing::warn!("skill purge: audit append skipped (best-effort): {e:#}");
        crate::governance::audit::PendingAuditAnchor::none()
    });

    // Purge the whole lineage; skill_resources cascade via ON DELETE CASCADE.
    let affected = txn
        .execute(
            "DELETE FROM skills WHERE namespace = ?1 AND name = ?2",
            params![namespace, name],
        )
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("skill_delete DELETE", e))?;

    tx.commit()
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("skill delete COMMIT", e))?;
    anchor.emit_after_commit();

    Ok(json!({
        "purged": true,
        "namespace": namespace,
        "name": name,
        "affected": affected,
        "skill_ids": skill_ids,
    }))
}

// --- D1.5 (#986): per-tool McpTool impl for memory_skill_retire ---

use crate::mcp::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;

/// #2024 — request body for `memory_skill_retire`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct SkillRetireRequest {
    /// Namespace of the lineage to (un)retire. Paired with `name` to
    /// target the whole (namespace, name) version chain. Omit when
    /// targeting a single version by `skill_id`.
    #[serde(default)]
    pub namespace: Option<String>,

    /// Name of the lineage to (un)retire (paired with `namespace`).
    #[serde(default)]
    pub name: Option<String>,

    /// Target a SINGLE version by id instead of the whole lineage.
    #[serde(default)]
    pub skill_id: Option<String>,

    /// Optional free-form reason recorded on the retired rows + audit.
    #[serde(default)]
    pub reason: Option<String>,

    /// `true` = UNRETIRE (clear the retire stamp); `false` (default) =
    /// RETIRE.
    #[serde(default)]
    pub unretire: bool,

    /// Operator/agent id performing the action (operator-as-actor).
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// #2024 — `McpTool` impl for `memory_skill_retire`.
#[allow(dead_code)]
pub struct SkillRetireTool;

impl McpTool for SkillRetireTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_SKILL_RETIRE
    }
    fn description() -> &'static str {
        "Retire (hide + block re-register) or unretire a skill lineage."
    }
    fn docs() -> &'static str {
        "#2024: reversible RETIRE/UNRETIRE. Default target = whole (namespace,name) lineage; \
         optional single version by skill_id. Idempotent (affected=0). Set unretire=true to reverse."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<SkillRetireRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Other.name()
    }
}

/// #2024 — request body for `memory_skill_delete` (hard purge).
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct SkillDeleteRequest {
    /// Namespace of the lineage to purge (paired with `name`).
    #[serde(default)]
    pub namespace: Option<String>,

    /// Name of the lineage to purge (paired with `namespace`).
    #[serde(default)]
    pub name: Option<String>,

    /// A skill id whose WHOLE lineage is purged (resolved to its
    /// (namespace, name); never a partial-chain delete).
    #[serde(default)]
    pub skill_id: Option<String>,

    /// `true` bypasses the retire-first safety gate and purges an active
    /// (un-retired) lineage. Default `false` requires the lineage to be
    /// retired first.
    #[serde(default)]
    pub force: bool,

    /// Operator/agent id performing the action (operator-as-actor).
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// #2024 — `McpTool` impl for `memory_skill_delete`.
#[allow(dead_code)]
pub struct SkillDeleteTool;

impl McpTool for SkillDeleteTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_SKILL_DELETE
    }
    fn description() -> &'static str {
        "Hard-purge an entire skill lineage (irreversible; retire-first gated)."
    }
    fn docs() -> &'static str {
        "#2024: IRREVERSIBLE purge of the whole (namespace,name) lineage (all versions + resources). \
         Refused unless the lineage is already retired OR force=true. Emits a signed skill.purged audit row \
         that survives the erasure. #8771: when the process identity is set \
         (AI_MEMORY_AGENT_ID), only the recorded owner of every version may purge it \
         (\"caller does not own this object\" otherwise); the HTTP twin requires the \
         admin role instead."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<SkillDeleteRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Other.name()
    }
}

#[cfg(test)]
mod d1_5_986_tests {
    //! #2024 — schema parity for `memory_skill_retire` + `memory_skill_delete`.
    //! Shared helpers live at [`crate::mcp::parity_test_helpers`].
    use super::*;
    use crate::mcp::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn skill_retire_parity_986() {
        let derived = derived_props_for::<SkillRetireRequest>();
        assert_property_set_parity("memory_skill_retire", &derived);
        assert_descriptions_match("memory_skill_retire", &derived);
    }

    #[test]
    fn skill_retire_tool_metadata_986() {
        assert_eq!(SkillRetireTool::name(), "memory_skill_retire");
        assert_eq!(SkillRetireTool::family(), "other");
    }

    #[test]
    fn skill_delete_parity_986() {
        let derived = derived_props_for::<SkillDeleteRequest>();
        assert_property_set_parity("memory_skill_delete", &derived);
        assert_descriptions_match("memory_skill_delete", &derived);
    }

    #[test]
    fn skill_delete_tool_metadata_986() {
        assert_eq!(SkillDeleteTool::name(), "memory_skill_delete");
        assert_eq!(SkillDeleteTool::family(), "other");
    }
}
