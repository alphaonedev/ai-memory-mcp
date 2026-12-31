// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic routine template planning and authorization (#3359,
//! #10749 Phase 3C).
//!
//! Lifted out of `crate::routines::materialization` so `store::postgres`
//! depends strictly on backend-agnostic SAL leaf primitives instead of the
//! SQLite-oriented `routines` module. `crate::routines::materialization`
//! re-exports these items for compatibility.

use crate::identity::verify::verify_routine_freeze;
use crate::models::{Action, ActionState, EdgeType, Routine, RoutineState};
use crate::sal_workflows::{freeze_signable, json_sha256};
use serde_json::{Value, json};

/// Parse an optional integer `priority` field from a routine template action
/// spec without depending upward on `mcp::param_guard` (#3374 parity).
fn optional_i64_field(params: &Value, key: &str) -> Result<Option<i64>, String> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| format!("{key} must be an integer")),
    }
}

/// An ownerless legacy routine cannot be admitted for an enforced caller.
pub const ROUTINE_OWNER_UNKNOWN: &str = "ROUTINE_OWNER_UNKNOWN";

/// Backend-agnostic freeze-attestation verification (mirrors
/// `crate::routines::verify` without depending on `rusqlite`).
fn verify_routine(r: &Routine) -> bool {
    if r.signature.is_empty() || r.signer_pubkey.is_empty() {
        return false;
    }
    let template_hash = json_sha256(&r.template);
    let parameters_hash = json_sha256(&r.parameters);
    verify_routine_freeze(
        &freeze_signable(r, &template_hash, &parameters_hash),
        &r.signature,
        &r.signer_pubkey,
    )
}

/// Resolve owner-only run admission before any run, audit, DAG or quota write.
/// SAL supplies its authenticated `agent_id`; `as_agent` and admin visibility
/// bypasses do not grant execution. An absent caller retains the MCP/local
/// single-operator identity ladder (#3506, ERRORS-09).
///
/// # Errors
/// Refuses unknown owners under an enforced caller, invalid identities and
/// caller/owner mismatches using the existing governance-subject contract.
pub fn authorize_run(owner: &str, caller: Option<&str>) -> anyhow::Result<String> {
    let enforced = crate::identity::resolve_mcp_read_visibility_caller()?;
    if owner.is_empty() && (enforced.is_some() || caller.is_some()) {
        anyhow::bail!(ROUTINE_OWNER_UNKNOWN);
    }
    let actor = crate::identity::resolve_governance_subject(Some(owner), None, "run routine")?;
    if let Some(caller) = caller {
        crate::validate::validate_agent_id(caller)?;
        let caller =
            crate::identity::resolve_governance_subject(Some(caller), None, "run routine")?;
        if caller != actor {
            anyhow::bail!(
                "agent_id mismatch: caller '{caller}' may only run routine as itself \
                 (requested '{actor}')"
            );
        }
    }
    Ok(actor)
}

pub struct Materialization {
    pub actions: Vec<Action>,
    pub edges: Vec<(String, String, EdgeType)>,
}

/// Bound substitutions while allocating, including repeated placeholders and
/// replacements that introduce a later placeholder. Each field gets the same
/// serialized JSON ceiling as a direct create; the direct validator also checks
/// the narrower title/kind limits after substitution.
fn substitute_field(
    v: &Value,
    arguments: &serde_json::Map<String, Value>,
    field: &str,
) -> Result<Value, FieldLimitError> {
    let mut remaining = crate::coordination_guard::MAX_PAYLOAD_BYTES;
    substitute_placeholders(v, arguments, field, &mut remaining)
}

#[derive(Debug)]
struct FieldLimitError {
    field: String,
}

impl std::fmt::Display for FieldLimitError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} exceeds the materialised field limit",
            self.field
        )
    }
}

impl std::error::Error for FieldLimitError {}

fn field_limit_error(field: &str) -> FieldLimitError {
    FieldLimitError {
        field: field.to_string(),
    }
}

fn consume_budget(remaining: &mut usize, bytes: usize, field: &str) -> Result<(), FieldLimitError> {
    *remaining = remaining
        .checked_sub(bytes)
        .ok_or_else(|| field_limit_error(field))?;
    Ok(())
}

fn substitute_placeholders(
    v: &Value,
    arguments: &serde_json::Map<String, Value>,
    field: &str,
    remaining: &mut usize,
) -> Result<Value, FieldLimitError> {
    match v {
        Value::String(s) => {
            let mut out = s.clone();
            for (key, val) in arguments {
                let needle = format!("{{{{{key}}}}}");
                let count = out.matches(&needle).count();
                if count > 0 {
                    let replacement = val.as_str().map_or_else(|| val.to_string(), str::to_string);
                    let expanded = out
                        .len()
                        .checked_sub(count.saturating_mul(needle.len()))
                        .and_then(|n| {
                            count
                                .checked_mul(replacement.len())
                                .and_then(|extra| n.checked_add(extra))
                        })
                        .ok_or_else(|| field_limit_error(field))?;
                    if expanded > *remaining {
                        return Err(field_limit_error(field));
                    }
                    out = out.replace(&needle, &replacement);
                }
            }
            let out = Value::String(out);
            consume_budget(remaining, out.to_string().len(), field)?;
            Ok(out)
        }
        Value::Array(arr) => {
            consume_budget(remaining, 2 + arr.len().saturating_sub(1), field)?;
            arr.iter()
                .map(|v| substitute_placeholders(v, arguments, field, remaining))
                .collect::<Result<Vec<_>, _>>()
                .map(Value::Array)
        }
        Value::Object(map) => {
            consume_budget(remaining, 2 + map.len().saturating_sub(1), field)?;
            let mut out = serde_json::Map::with_capacity(map.len());
            for (key, val) in map {
                consume_budget(
                    remaining,
                    Value::String(key.clone()).to_string().len() + 1,
                    field,
                )?;
                out.insert(
                    key.clone(),
                    substitute_placeholders(val, arguments, field, remaining)?,
                );
            }
            Ok(Value::Object(out))
        }
        other => {
            consume_budget(remaining, other.to_string().len(), field)?;
            Ok(other.clone())
        }
    }
}

pub fn plan(
    routine: &Routine,
    arguments: &Value,
    now: i64,
    caller: Option<&str>,
) -> Result<Materialization, String> {
    let actor = authorize_run(&routine.created_by, caller).map_err(|e| e.to_string())?;
    if routine.state != RoutineState::Frozen {
        return Err(crate::models::vocab::ROUTINE_NOT_FROZEN.to_string());
    }
    // #3616: present attestations must verify, including legacy untagged or
    // incomplete pairs. Never downgrade a failed attestation to unsigned.
    if (!routine.signature.is_empty() || !routine.signer_pubkey.is_empty())
        && !verify_routine(routine)
    {
        return Err(
            "routine freeze attestation verification failed; review the template and parameters, then re-freeze with memory_routine_freeze using an active signing key before running"
                .to_string(),
        );
    }
    crate::coordination_guard::require_payload_size("template", &routine.template)?;
    crate::coordination_guard::require_payload_size("arguments", arguments)?;
    let arguments = arguments
        .as_object()
        .ok_or_else(|| "arguments must be a JSON object".to_string())?;
    let template = routine
        .template
        .as_object()
        .ok_or_else(|| "routine template must be a JSON object".to_string())?;

    // #3010 — REJECT unknown top-level template keys instead of silently
    // dropping them. `materialize_template` recognizes only `actions` + `edges`;
    // pre-fix a template of `{steps:[...]}` materialized ZERO actions yet the run
    // still reported `state:completed, error:null` (indistinguishable from a run
    // that did its job — the #2444 shape), and `{actions,edges,UNKNOWN_KEY}`
    // dropped UNKNOWN_KEY. The check runs BEFORE any action is inserted so an
    // unrecognized-key template is an ATOMIC reject (no partial materialisation),
    // recorded as a Failed run by the caller.
    const RECOGNIZED_KEYS: [&str; 2] = ["actions", "edges"];
    for key in template.keys() {
        if !RECOGNIZED_KEYS.contains(&key.as_str()) {
            return Err(format!(
                "unrecognized template key '{key}' (recognized keys: actions, edges)"
            ));
        }
    }

    let mut planned_actions = Vec::new();
    let mut planned_edges = Vec::new();

    if let Some(actions_val) = template.get("actions") {
        let actions = actions_val
            .as_array()
            .ok_or_else(|| "template `actions` must be an array".to_string())?;
        for (i, spec) in actions.iter().enumerate() {
            let spec_obj = spec
                .as_object()
                .ok_or_else(|| format!("template action [{i}] must be an object"))?;
            let kind_raw = spec_obj
                .get("kind")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("template action [{i}] is missing a string `kind`"))?;
            let title_raw = spec_obj
                .get("title")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("template action [{i}] is missing a string `title`"))?;
            let kind =
                match substitute_field(&Value::String(kind_raw.to_string()), arguments, "kind")
                    .map_err(|e| e.to_string())?
                {
                    Value::String(s) => s,
                    _ => kind_raw.to_string(),
                };
            let title =
                match substitute_field(&Value::String(title_raw.to_string()), arguments, "title")
                    .map_err(|e| e.to_string())?
                {
                    Value::String(s) => s,
                    _ => title_raw.to_string(),
                };
            let payload = spec_obj
                .get("payload")
                .map(|p| substitute_field(p, arguments, "payload"))
                .transpose()
                .map_err(|e| e.to_string())?
                .unwrap_or_else(|| json!({}));
            let priority = optional_i64_field(spec, "priority")?.unwrap_or(0);

            let action = Action {
                id: uuid::Uuid::new_v4().to_string(),
                namespace: routine.namespace.clone(),
                kind,
                state: ActionState::Pending,
                title,
                payload,
                priority,
                agent_id: Some(actor.clone()),
                claimed_by: None,
                vector_clock: json!({}),
                metadata: spec_obj
                    .get("metadata")
                    .map(|v| substitute_field(v, arguments, "metadata"))
                    .transpose()
                    .map_err(|e| e.to_string())?
                    .unwrap_or_else(|| json!({})),
                created_at: now,
                updated_at: now,
            };
            planned_actions.push(action);
        }
    }

    if let Some(edges_val) = template.get("edges") {
        let edges = edges_val
            .as_array()
            .ok_or_else(|| "template `edges` must be an array".to_string())?;
        for (i, spec) in edges.iter().enumerate() {
            let spec_obj = spec
                .as_object()
                .ok_or_else(|| format!("template edge [{i}] must be an object"))?;
            let from_idx = spec_obj
                .get("from")
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("template edge [{i}] needs a numeric `from` index"))?;
            let to_idx = spec_obj
                .get("to")
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("template edge [{i}] needs a numeric `to` index"))?;
            let from_action = planned_actions
                .get(usize::try_from(from_idx).unwrap_or(usize::MAX))
                .ok_or_else(|| {
                    format!("template edge [{i}] `from` index {from_idx} out of range")
                })?;
            let to_action = planned_actions
                .get(usize::try_from(to_idx).unwrap_or(usize::MAX))
                .ok_or_else(|| format!("template edge [{i}] `to` index {to_idx} out of range"))?;
            let edge_type = match spec_obj.get("type") {
                None => EdgeType::Sibling,
                Some(value) => value
                    .as_str()
                    .and_then(EdgeType::from_str)
                    .ok_or_else(|| format!("template edge [{i}] has invalid edge type"))?,
            };
            planned_edges.push((from_action.id.clone(), to_action.id.clone(), edge_type));
        }
    }

    if planned_actions.is_empty() {
        return Err(
            "routine template materialised zero actions (no `actions` entries)".to_string(),
        );
    }
    Ok(Materialization {
        actions: planned_actions,
        edges: planned_edges,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frozen_routine(template: Value) -> Routine {
        Routine {
            id: "rt-1".to_string(),
            namespace: "ns".to_string(),
            name: "test".to_string(),
            template,
            parameters: json!([]),
            state: RoutineState::Frozen,
            created_by: "ai:alice".to_string(),
            created_at: 100,
            frozen_at: Some(100),
            signature: Vec::new(),
            signer_pubkey: Vec::new(),
            metadata: json!({}),
        }
    }

    #[test]
    fn sal_routine_plan_substitutes_actions_and_edges() {
        let rt = frozen_routine(json!({
            "actions": [
                {"kind": "step", "title": "first {{x}}", "payload": {"v": "{{x}}"}, "priority": 2},
                {"kind": "step", "title": "second"}
            ],
            "edges": [{"from": 0, "to": 1, "type": "blocks"}]
        }));
        let out = plan(&rt, &json!({"x": "alpha"}), 200, Some("ai:alice")).expect("plan ok");
        assert_eq!(out.actions.len(), 2);
        assert_eq!(out.actions[0].title, "first alpha");
        assert_eq!(out.actions[0].payload, json!({"v": "alpha"}));
        assert_eq!(out.actions[0].priority, 2);
        assert_eq!(out.edges.len(), 1);
        assert_eq!(out.edges[0].2, EdgeType::Blocks);
    }

    #[test]
    fn sal_routine_plan_rejects_draft_unknown_key_and_bad_attestation() {
        let mut draft = frozen_routine(json!({"actions": [{"kind": "k", "title": "t"}]}));
        draft.state = RoutineState::Draft;
        assert!(
            plan(&draft, &json!({}), 200, Some("ai:alice"))
                .err()
                .expect("draft refused")
                .contains("frozen")
        );

        let unknown = frozen_routine(json!({"steps": []}));
        assert!(
            plan(&unknown, &json!({}), 200, Some("ai:alice"))
                .err()
                .expect("unknown key refused")
                .contains("unrecognized template key")
        );

        let mut bad_sig = frozen_routine(json!({"actions": [{"kind": "k", "title": "t"}]}));
        bad_sig.signature = vec![0_u8; 64];
        assert!(
            plan(&bad_sig, &json!({}), 200, Some("ai:alice"))
                .err()
                .expect("bad sig refused")
                .contains("attestation verification failed")
        );
    }

    #[test]
    fn sal_routine_plan_rejects_owner_mismatch_and_ownerless_caller() {
        let rt = frozen_routine(json!({"actions": [{"kind": "k", "title": "t"}]}));
        assert!(
            plan(&rt, &json!({}), 200, Some("ai:bob"))
                .err()
                .expect("mismatch refused")
                .contains("agent_id mismatch")
        );

        let mut ownerless = rt;
        ownerless.created_by.clear();
        assert!(
            plan(&ownerless, &json!({}), 200, Some("ai:alice"))
                .err()
                .expect("ownerless refused")
                .contains(ROUTINE_OWNER_UNKNOWN)
        );
    }

    #[test]
    fn sal_routine_plan_covers_array_scalar_substitution_default_edge_and_validation_errors() {
        // Array + scalar (bool/num/null) placeholder substitution and omitted edge `type` -> Sibling.
        let rt = frozen_routine(json!({
            "actions": [
                {
                    "kind": "step",
                    "title": "first",
                    "payload": {
                        "items": ["{{v}}", 42, true, null],
                        "num": 7
                    }
                },
                {"kind": "step", "title": "second"}
            ],
            "edges": [{"from": 0, "to": 1}]
        }));
        let out = plan(&rt, &json!({"v": "ok"}), 200, Some("ai:alice")).expect("plan ok");
        assert_eq!(
            out.actions[0].payload["items"],
            json!(["ok", 42, true, null])
        );
        assert_eq!(out.edges.len(), 1);
        assert_eq!(out.edges[0].2, EdgeType::Sibling);

        // Non-object arguments and non-object template
        assert!(
            plan(&rt, &json!([]), 200, Some("ai:alice"))
                .err()
                .expect("non-object args")
                .contains("arguments must be a JSON object")
        );
        let bad_tpl = frozen_routine(json!("not-an-object"));
        assert!(
            plan(&bad_tpl, &json!({}), 200, Some("ai:alice"))
                .err()
                .expect("non-object template")
                .contains("routine template must be a JSON object")
        );

        // Invalid action specs: non-object, missing kind, missing title
        for (tpl, substr) in [
            (json!({"actions": ["not-obj"]}), "must be an object"),
            (
                json!({"actions": [{"title": "t"}]}),
                "missing a string `kind`",
            ),
            (
                json!({"actions": [{"kind": "k"}]}),
                "missing a string `title`",
            ),
            (
                json!({"actions": [{"kind": "k", "title": "t"}], "edges": "not-arr"}),
                "template `edges` must be an array",
            ),
            (
                json!({"actions": [{"kind": "k", "title": "t"}], "edges": ["not-obj"]}),
                "template edge [0] must be an object",
            ),
            (
                json!({"actions": [{"kind": "k", "title": "t"}], "edges": [{"to": 0}]}),
                "needs a numeric `from` index",
            ),
            (
                json!({"actions": [{"kind": "k", "title": "t"}], "edges": [{"from": 0}]}),
                "needs a numeric `to` index",
            ),
            (
                json!({"actions": [{"kind": "k", "title": "t"}], "edges": [{"from": 9, "to": 0}]}),
                "`from` index 9 out of range",
            ),
            (
                json!({"actions": [{"kind": "k", "title": "t"}], "edges": [{"from": 0, "to": 9}]}),
                "`to` index 9 out of range",
            ),
        ] {
            let err = plan(&frozen_routine(tpl), &json!({}), 200, Some("ai:alice"))
                .err()
                .expect("invalid template must fail");
            assert!(err.contains(substr), "got '{err}', want '{substr}'");
        }
    }
}
