// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Action parsing and rule JSON rendering helpers for `ai-memory rules`.

use crate::governance::agent_action::{AgentAction, action_kinds as ak};
use crate::governance::rules_store::{self, Rule};
use crate::models::field_names;
use anyhow::{Context, Result, bail};
use std::path::PathBuf;

/// Resolve the caller's agent_id for `created_by` provenance. Uses
/// the same NHI vocabulary as the rest of the CLI. Falls back to a
/// process-bound id if env / clientInfo resolution fails.
pub(super) fn resolve_agent_id() -> String {
    crate::identity::resolve_agent_id(None, None)
        .unwrap_or_else(|_| format!("anonymous:pid-{}", std::process::id()))
}

/// Build an [`AgentAction`] from `kind` + JSON payload. Used by
/// `rules check` to mirror the harness PreToolUse hook input.
pub(super) fn build_action(kind: &str, payload_json: &str) -> Result<AgentAction> {
    let payload: serde_json::Value = serde_json::from_str(payload_json)
        .with_context(|| format!("rules check: payload is not valid JSON: {payload_json}"))?;
    match kind {
        ak::BASH => {
            let command = payload
                .get("command")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("bash payload requires `command` string"))?
                .to_string();
            let cwd = payload
                .get("cwd")
                .and_then(|v| v.as_str())
                .map(PathBuf::from);
            Ok(AgentAction::Bash { command, cwd })
        }
        ak::FILESYSTEM_WRITE => {
            let path = payload
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("filesystem_write payload requires `path` string"))?
                .to_string();
            let byte_estimate = payload
                .get("byte_estimate")
                .and_then(serde_json::Value::as_u64);
            Ok(AgentAction::FilesystemWrite {
                path: PathBuf::from(path),
                byte_estimate,
            })
        }
        ak::NETWORK_REQUEST => {
            let host = payload
                .get("host")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("network_request payload requires `host` string"))?
                .to_string();
            let scheme = payload
                .get("scheme")
                .and_then(|v| v.as_str())
                .unwrap_or("https")
                .to_string();
            Ok(AgentAction::NetworkRequest { host, scheme })
        }
        ak::PROCESS_SPAWN => {
            let binary = payload
                .get("binary")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("process_spawn payload requires `binary` string"))?
                .to_string();
            let args = payload
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            Ok(AgentAction::ProcessSpawn { binary, args })
        }
        "custom" => {
            let custom_kind = payload
                .get(field_names::CUSTOM_KIND)
                .or_else(|| payload.get("kind"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("custom payload requires `custom_kind` string"))?
                .to_string();
            Ok(AgentAction::Custom {
                custom_kind,
                payload,
            })
        }
        other => bail!("rules check: unknown kind `{other}`"),
    }
}

/// Render a [`Rule`] as JSON for CLI output. The signature is
/// base64-encoded (URL-safe, no padding) so the JSON is operator-
/// readable. Empty signature ⇒ null.
pub(super) fn rule_to_json(rule: &Rule) -> serde_json::Value {
    rule_to_json_with_pubkey(rule, rules_store::resolve_operator_pubkey().as_ref())
}

/// v1.0.0 #3430 — [`rule_to_json`] with the operator verifying key
/// hoisted out, so `rules list` resolves it ONCE for the whole table
/// instead of per row.
pub(super) fn rule_to_json_with_pubkey(
    rule: &Rule,
    operator_pubkey: Option<&ed25519_dalek::VerifyingKey>,
) -> serde_json::Value {
    use base64::Engine;
    let sig_b64 = rule
        .signature
        .as_ref()
        .map(|b| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b));
    // v1.0.0 #3430 — the REAL enforcement verdict, from the SAME
    // predicate the engine applies at load time. `enabled` alone is a
    // lie once an operator pubkey is resolved: a signed row whose
    // signature no longer verifies (e.g. `enabled` flipped after
    // `rules sign-seed`) reads `enabled: true` here while the engine
    // silently drops it.
    let enforcement = rules_store::enforcement_state(rule, operator_pubkey);
    serde_json::json!({
        "id": rule.id,
        "kind": rule.kind,
        "matcher": rule.matcher,
        "severity": rule.severity,
        "reason": rule.reason,
        "namespace": rule.namespace,
        (field_names::CREATED_BY): rule.created_by,
        (field_names::CREATED_AT): rule.created_at,
        "enabled": rule.enabled,
        "signature_b64": sig_b64,
        (field_names::ATTEST_LEVEL): rule.attest_level,
        // v1.0.0 #3031 — `true` when this rule's matcher can never fire for
        // ANY action of its kind (malformed JSON, or no field the kind
        // recognises). Such a rule enforces NOTHING; pre-#3031 that was
        // invisible here and indistinguishable from a rule that simply did
        // not match. `rules add` now refuses to mint one, so a `true` here
        // means a legacy row or an out-of-band DB edit.
        "inert": crate::governance::agent_action::rule_matcher_is_inert(rule),
        // v1.0.0 #3430 — `enforced` is the only honest answer to "is
        // this rule live?"; `enforcement_state` names WHY when it is
        // not. The MCP `memory_rule_list` tool projects the SAME two
        // fields from the SAME predicate (the #3027 divergence class).
        "enforced": enforcement.is_enforced(),
        "enforcement_state": enforcement.as_str(),
    })
}
