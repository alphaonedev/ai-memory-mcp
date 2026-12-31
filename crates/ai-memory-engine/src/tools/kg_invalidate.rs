// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_kg_invalidate` handler.

use crate::models::field_names;
use crate::param_names;
use crate::tool_schema::McpTool;
use crate::{db, validate};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;

// --- D1.4 (#985): per-tool McpTool impl for `memory_kg_invalidate` (graph family) ---

/// v0.7.0 #972 D1.4 (#985) — request body for `memory_kg_invalidate`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct KgInvalidateRequest {
    /// Source memory ID.
    pub source_id: String,

    /// Target memory ID.
    pub target_id: String,

    /// Relation label.
    pub relation: String,

    /// RFC3339 supersession instant. Default now.
    #[serde(default)]
    pub valid_until: Option<String>,

    /// #3171 — operator-as-actor: the id recorded as the ACTOR of this
    /// operation (audit / provenance). Honoured since before v1.0.0 but
    /// undeclared until the tool-contract audit. Under the multi-tenant
    /// posture (`AI_MEMORY_AGENT_ID` set) it is BOUND to the caller.
    #[serde(default)]
    pub agent_id: Option<String>,

    /// G-09b (#10646) — when `true`, atomically stamp downstream memories
    /// derived from the invalidated edge's endpoints as `Contaminated`
    /// (bounded by `LINEAGE_MAX_DEPTH`, respecting caller authority). Default
    /// `false` preserves exact-triple-only invalidation.
    #[serde(default)]
    pub cascade: Option<bool>,
}

/// v0.7.0 #972 D1.4 (#985) — `McpTool` impl for `memory_kg_invalidate`.
#[allow(dead_code)]
pub struct KgInvalidateTool;

impl McpTool for KgInvalidateTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_KG_INVALIDATE
    }
    fn description() -> &'static str {
        "Invalidate KG link."
    }
    fn docs() -> &'static str {
        "Pillar 2 / Stream C: set valid_until on (source_id, target_id, relation). valid_until \
         defaults to now. Response carries previous_valid_until; found:false when no match. \
         #3171: on a SIGNED link this PERMANENTLY clears the signing surface — `signature` is \
         set to NULL and `attest_level` to `unsigned`, with no archived copy of the original \
         attestation (a signed audit row records the prior signature). NOT idempotent when \
         valid_until is omitted: each call re-stamps `now`. Exact-triple only by default; pass \
         `cascade: true` to propagate `Contaminated` taint to dependent memories."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<KgInvalidateRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Graph.name()
    }
}

/// SEC-2 / COV-8 (Cluster D, issue #767) — `pub` so the integration
/// test fleet can drive the handler directly. The function is still
/// only registered as the MCP `memory_kg_invalidate` tool; visibility
/// is the only thing that changed.
pub fn handle_kg_invalidate(
    conn: &rusqlite::Connection,
    db_path: &Path,
    params: &Value,
) -> Result<Value, String> {
    let source_id = params["source_id"]
        .as_str()
        .ok_or(crate::errors::msg::SOURCE_ID_REQUIRED)?;
    let target_id = params["target_id"]
        .as_str()
        .ok_or(crate::errors::msg::TARGET_ID_REQUIRED)?;
    let relation = params["relation"].as_str().ok_or("relation is required")?;
    validate::RequestValidator::validate_link_triple(source_id, target_id, relation)
        .map_err(|e| e.to_string())?;
    // `#9029` — validate `valid_until` with its own field name and reject
    // empty or non-string values rather than silently dropping them to `None`.
    let valid_until = match params.get(param_names::VALID_UNTIL) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                return Err(
                    "valid_until must be an RFC3339 timestamp (got empty string)".to_string(),
                );
            }
            validate::validate_rfc3339_timestamp(param_names::VALID_UNTIL, t)
                .map_err(|e| e.to_string())?;
            Some(t)
        }
        Some(_) => return Err("valid_until must be an RFC3339 timestamp string".to_string()),
    };

    // #9708: resolve the enforced caller and read the source row ONCE via
    // `db::get_any` (unfiltered by lifecycle state, matching the #3270 authz
    // rule so a hidden/contaminated/archived/quarantined/tombstoned row keeps
    // its real namespace and owner instead of collapsing into `None`).
    //
    // A failed read is ALWAYS returned as a sanitized error (never folded into
    // `DEFAULT_NAMESPACE`). An absent source row (orphan edge) refuses
    // fail-closed with `SOURCE_MEMORY_NOT_FOUND` (matching the HTTP twin in
    // `src/handlers/kg.rs`) whenever an enforced caller is active OR K9/K10
    // permission rules (static or synthetic) are active, so neither the K9/K10
    // namespace scope nor the #1778 owner gate can ever be bypassed by an
    // orphan edge.
    let enforced_caller = crate::identity::resolve_read_visibility_caller();
    let source_mem = db::get_any(conn, source_id)
        .map_err(|e| crate::error_text::mcp_foreign_err("kg_invalidate source lookup", e))?;
    if source_mem.is_none()
        && (enforced_caller.is_some()
            || !crate::permissions::active_permission_rules().is_empty()
            || !crate::approvals::list_synthetic_rules().is_empty())
    {
        return Err(crate::errors::msg::SOURCE_MEMORY_NOT_FOUND.into());
    }

    // v0.7.0 K9 (#628 H5/H6/I1 follow-up): the unified permission
    // pipeline must gate `kg_invalidate` symmetrically with
    // `handle_link`. Without this gate, a cross-tenant call could
    // NULL another tenant's signed-link signature (H5 supersession
    // semantic clears the signature row). Scope evaluation by the
    // *source* memory's namespace — same convention as `handle_link`
    // — so the same `[permissions.rules] action_type = "link"` rule
    // applies to both create-link and invalidate-link.
    {
        use crate::permissions::{Op, PermissionContext};
        let link_ns = source_mem.as_ref().map_or_else(
            || crate::DEFAULT_NAMESPACE.to_string(),
            |m| m.namespace.clone(),
        );
        // #3171 — bind the K9 permission SUBJECT to the enforced-read caller
        // (see `resolve_governance_subject`). This op NULLs a signed link's
        // `signature` and resets `attest_level` to `unsigned` permanently, so a
        // caller-chosen subject means a caller-chosen permission verdict on an
        // irreversible attestation downgrade.
        let agent_id = crate::identity::resolve_governance_subject(
            params[param_names::AGENT_ID].as_str(),
            None,
            "invalidate a link",
        )
        .map_err(|e| e.to_string())?;
        let ctx = PermissionContext {
            op: Op::MemoryLink,
            namespace: link_ns,
            agent_id,
            payload: json!({
                "source_id": source_id,
                "target_id": target_id,
                "relation": relation,
                "operation": "invalidate",
            }),
        };
        match crate::hooks::permission_eval::evaluate_permissions(&ctx, &[]) {
            crate::permissions::Decision::Allow | crate::permissions::Decision::Modify(_) => {}
            crate::permissions::Decision::Deny(reason) => {
                return Err(crate::governance::deny_message(
                    crate::governance::action_labels::KG_INVALIDATE,
                    crate::governance::DenyGate::PermissionRule,
                    &reason,
                ));
            }
            crate::permissions::Decision::Ask(prompt) => {
                return Ok(json!({
                    "status": "ask",
                    "reason": prompt,
                    "action": crate::governance::action_labels::KG_INVALIDATE,
                    "source_id": source_id,
                    "target_id": target_id,
                }));
            }
        }
    }

    // #1778 / #9708 — owner gate: refuse invalidating a link ROOTED at a
    // source memory owned by a DIFFERENT agent, or whose source row is absent.
    // Keyed on the enforced-read caller (`resolve_read_visibility_caller`) so
    // it fires ONLY when AI_MEMORY_AGENT_ID is set (multi-tenant opt-in);
    // single-operator trust-all default unchanged.
    if let Some(ref caller) = enforced_caller {
        let Some(ref src) = source_mem else {
            return Err(crate::errors::msg::SOURCE_MEMORY_NOT_FOUND.into());
        };
        if !crate::identity::owner_stamp::caller_owns_for_mutation(
            src,
            caller,
            false,
            crate::identity::owner_stamp::MutationSite::sqlite(
                crate::identity::owner_stamp::funnel::KG_INVALIDATE,
            ),
        ) {
            return Err(crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY.into());
        }
    }

    // #3203 — stamp the ACTING principal on the `memory_link.invalidated`
    // audit leaf. Deliberately the ENFORCED read-visibility caller (the
    // daemon-authenticated identity the #1778 owner gate directly above keys
    // on), NOT the self-asserted `arguments["agent_id"]` request field — an
    // audit ACTOR must never be forgeable from the wire. `None` (no enforced
    // identity configured) records the `system` sentinel rather than
    // borrowing the edge's original attester, which is what this used to do.
    let actor = crate::identity::resolve_read_visibility_caller();
    // #10012 — with a session signer installed, storage decides on the edge
    // as read inside the invalidation's own transaction: the session's own
    // verifying edge is re-sealed, a broken or foreign signature is refused,
    // an unsigned edge stays unsigned (strict mode refuses it). A session
    // never signs for another agent or over bytes it did not seal.
    let resign = crate::identity::session_signer::session_keypair();
    match db::invalidate_link_resigned(
        conn,
        source_id,
        target_id,
        relation,
        valid_until,
        actor.as_deref(),
        resign.as_ref(),
    )
    .map_err(|e| crate::error_text::mcp_foreign_err("invalidate_link", e))?
    {
        Some(res) => {
            // v0.7 J4 / G14 — emit `memory_link_invalidated` webhook
            // event AFTER the supersession is persisted. Mirrors the
            // `memory_link_created` dispatch in `handle_link`: pull
            // namespace + agent_id from the source memory so
            // subscribers see the canonical envelope, then flatten
            // the supersession-specific details (target/relation +
            // both timestamps) into the payload. This is the G14
            // audit-edge pattern — every invalidation surfaces as a
            // replayable event without requiring a separate audit
            // table on the SQLite path.
            let (event_namespace, event_agent_id) = match db::get(conn, source_id) {
                Ok(Some(mem)) => {
                    let owner = mem
                        .metadata
                        .get(param_names::AGENT_ID)
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    (mem.namespace, owner)
                }
                _ => (crate::DEFAULT_NAMESPACE.to_string(), None),
            };
            let details = serde_json::to_value(crate::subscriptions::LinkInvalidatedEventDetails {
                target_id: target_id.to_string(),
                relation: relation.to_string(),
                valid_until: res.valid_until.clone(),
                previous_valid_until: res.previous_valid_until.clone(),
            })
            .ok();
            crate::subscriptions::dispatch_event_with_details(
                conn,
                crate::subscriptions::webhook_events::MEMORY_LINK_INVALIDATED,
                source_id,
                &event_namespace,
                event_agent_id.as_deref(),
                db_path,
                details,
            );

            let cascade = params
                .get("cascade")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut resp = json!({
                "found": true,
                "source_id": source_id,
                "target_id": target_id,
                "relation": relation,
                (field_names::VALID_UNTIL): res.valid_until,
                (field_names::PREVIOUS_VALID_UNTIL): res.previous_valid_until,
            });
            if cascade {
                let authority = actor.as_deref().map_or(
                    crate::storage::StampAuthority::Admin,
                    crate::storage::StampAuthority::Caller,
                );
                let mut stamped = crate::storage::stamp_contaminated_descendants_as(
                    conn,
                    source_id,
                    crate::db::LINEAGE_MAX_DEPTH,
                    authority,
                )
                .map_err(|e| crate::error_text::mcp_foreign_err("cascade_contaminate", e))?
                .stamped;
                if target_id != source_id {
                    let target_admitted = authority == crate::storage::StampAuthority::Admin
                        || db::get(conn, target_id).ok().flatten().is_some_and(|t| {
                            authority.admits(
                                &t.metadata,
                                &t.id,
                                crate::identity::owner_stamp::MutationSite::sqlite(
                                    crate::identity::owner_stamp::funnel::KG_INVALIDATE,
                                ),
                            )
                        });
                    if target_admitted {
                        stamped += crate::storage::stamp_contaminated_descendants_as(
                            conn,
                            target_id,
                            crate::db::LINEAGE_MAX_DEPTH,
                            authority,
                        )
                        .map_err(|e| crate::error_text::mcp_foreign_err("cascade_contaminate", e))?
                        .stamped;
                    }
                }
                resp["cascade"] = json!(true);
                resp[crate::storage::contamination_marker::CONTAMINATED_STAMPED_FIELD] =
                    json!(stamped);
            }

            Ok(resp)
        }
        None => Ok(json!({
            "found": false,
            "source_id": source_id,
            "target_id": target_id,
            "relation": relation,
        })),
    }
}

#[cfg(test)]
mod d1_4_985_tests {
    //! D1.4 (#985) — schema-parity for `memory_kg_invalidate`.
    use super::*;
    use crate::d1_4_985_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn memory_kg_invalidate_parity_985() {
        let derived = derived_props_for::<KgInvalidateRequest>();
        assert_property_set_parity("memory_kg_invalidate", &derived);
        assert_descriptions_match("memory_kg_invalidate", &derived);
    }

    #[test]
    fn memory_kg_invalidate_tool_metadata_985() {
        assert_eq!(KgInvalidateTool::name(), "memory_kg_invalidate");
        assert_eq!(KgInvalidateTool::family(), "graph");
    }
}
