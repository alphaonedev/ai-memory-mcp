// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Governance metadata merge, corruption rendering, path hierarchy discovery,
//! and get-standard response assembly split from `src/mcp/tools/namespace.rs`.

use crate::models::GovernancePolicy;
use crate::models::field_names;
use crate::namespace_standard;
use crate::param_names;
use crate::{db, validate};
use serde_json::{Value, json};

/// Error-context label of the get-standard read surface.
const CTX_NAMESPACE_GET_STANDARD: &str = "namespace_get_standard";

/// Typed error carrier for `get_standard_inner`; unwrapped to `String` at the
/// `pub fn handle_namespace_get_standard` wrapper in `namespace.rs` so
/// `QUAL_6_CEILING` stays unchanged.
#[derive(Debug)]
pub(super) struct NamespaceGetError(pub(super) String);

impl NamespaceGetError {
    pub(super) fn into_string(self) -> String {
        self.0
    }
}

impl std::fmt::Display for NamespaceGetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NamespaceGetError {}

/// Inner body of [`super::handle_namespace_get_standard`].
pub(super) fn get_standard_inner(
    conn: &rusqlite::Connection,
    params: &Value,
    caller: Option<&str>,
) -> Result<Value, NamespaceGetError> {
    let namespace = params["namespace"]
        .as_str()
        .ok_or_else(|| NamespaceGetError(crate::errors::msg::NAMESPACE_REQUIRED.to_string()))?;
    validate::validate_namespace(namespace).map_err(|e| NamespaceGetError(e.to_string()))?;

    // Task 1.6 + #3395: --inherit returns the full resolved chain, most-general-first.
    // Strict boolean validation: reject non-boolean values (e.g. `"true"`, `1`)
    // instead of silently coercing them to `false`.
    let inherit = match params.get("inherit") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(NamespaceGetError("inherit must be a boolean".to_string()));
        }
    };
    if inherit {
        let chain = namespace_standard::build_namespace_chain(conn, namespace);
        let mut standards: Vec<Value> = Vec::new();
        let mut withheld: usize = 0;
        for link in &chain {
            match db::get_namespace_standard_state(conn, link).map_err(|e| {
                NamespaceGetError(crate::error_text::mcp_foreign_err(
                    CTX_NAMESPACE_GET_STANDARD,
                    e,
                ))
            })? {
                db::NamespaceStandardRow::Unbound => {}
                // `#3030` — surface severed chain entries distinctly with the
                // effective Owner-floored governance policy.
                db::NamespaceStandardRow::Severed => {
                    standards.push(json!({
                        "namespace": link,
                        (field_names::STANDARD_ID): null,
                        "severed": true,
                        (field_names::GOVERNANCE): severed_governance_response(),
                        "warning": "namespace standard was severed (standard memory deleted); writes are owner-floored until re-bound or cleared",
                    }));
                }
                db::NamespaceStandardRow::Bound(_) => {
                    match namespace_standard::lookup_namespace_standard(conn, link, caller) {
                        namespace_standard::StandardLookup::Absent => {}
                        namespace_standard::StandardLookup::Withheld => withheld += 1,
                        namespace_standard::StandardLookup::Visible(std) => {
                            let gov = match std["id"].as_str() {
                                Some(sid) => {
                                    standard_governance_response(conn, sid, &std["metadata"])
                                        .map_err(|e| {
                                            NamespaceGetError(crate::error_text::mcp_foreign_err(
                                                CTX_NAMESPACE_GET_STANDARD,
                                                e,
                                            ))
                                        })?
                                }
                                None => extract_governance(&std),
                            };
                            let entry = json!({
                                "namespace": link,
                                (field_names::STANDARD_ID): std["id"].clone(),
                                "title": std["title"].clone(),
                                "content": std["content"].clone(),
                                "priority": std["priority"].clone(),
                                (field_names::GOVERNANCE): gov,
                            });
                            standards.push(entry);
                        }
                    }
                }
            }
        }
        let mut resp = json!({
            "namespace": namespace,
            "chain": chain,
            "standards": standards,
            "count": standards.len(),
        });
        if withheld > 0 {
            resp[field_names::STANDARDS_WITHHELD] = json!(withheld);
        }
        return Ok(resp);
    }

    // `#3030` — 3-state probe distinguishes Severed (`standard_id IS NULL` row
    // enforcing Owner floor) from Unbound (no row) and Bound (`standard_id`).
    let state = db::get_namespace_standard_state(conn, namespace).map_err(|e| {
        NamespaceGetError(crate::error_text::mcp_foreign_err(
            CTX_NAMESPACE_GET_STANDARD,
            e,
        ))
    })?;
    match state {
        db::NamespaceStandardRow::Bound(id) => {
            match namespace_standard::lookup_namespace_standard(conn, namespace, caller) {
                namespace_standard::StandardLookup::Visible(std) => {
                    let gov =
                        standard_governance_response(conn, &id, &std["metadata"]).map_err(|e| {
                            NamespaceGetError(crate::error_text::mcp_foreign_err(
                                CTX_NAMESPACE_GET_STANDARD,
                                e,
                            ))
                        })?;
                    Ok(json!({
                        "namespace": namespace,
                        (field_names::STANDARD_ID): id,
                        "title": std["title"].clone(),
                        "content": std["content"].clone(),
                        "priority": std["priority"].clone(),
                        (field_names::GOVERNANCE): gov,
                    }))
                }
                namespace_standard::StandardLookup::Withheld => Ok(json!({
                    "namespace": namespace,
                    (field_names::STANDARD_ID): null,
                    (field_names::STANDARDS_WITHHELD): 1,
                })),
                namespace_standard::StandardLookup::Absent => Ok(
                    json!({"namespace": namespace, (field_names::STANDARD_ID): id, "warning": "standard memory not found — may have been deleted"}),
                ),
            }
        }
        db::NamespaceStandardRow::Severed => Ok(json!({
            "namespace": namespace,
            (field_names::STANDARD_ID): null,
            "severed": true,
            (field_names::GOVERNANCE): severed_governance_response(),
            "warning": "namespace standard was severed (standard memory deleted); writes are owner-floored until re-bound or cleared",
        })),
        db::NamespaceStandardRow::Unbound => {
            Ok(json!({"namespace": namespace, (field_names::STANDARD_ID): null}))
        }
    }
}

/// v0.7.0 #1326 — build the governance blob returned by the
/// `memory_namespace_get_standard` MCP response.
///
/// Composes the typed [`GovernancePolicy`] default-or-resolved
/// serialisation as the base (so well-known fields like `write`,
/// `promote`, `delete`, `approver`, `inherit` always populate even
/// when omitted by the operator), then overlays the raw
/// `metadata.governance` JSON keys on top so caller-supplied
/// off-struct fields (`require_approval_above_depth`,
/// `skill_promotion_min_depth`, future extension keys) survive the
/// round-trip.
///
/// The pre-#1326 path returned only the typed-struct serialisation,
/// dropping every off-struct field on the floor. The L1-8 approval
/// gate (`storage::resolve_require_approval_above_depth`) read the
/// field directly from `metadata.governance`, so the gate kept firing
/// correctly — but operators inspecting the get-standard surface saw
/// an incomplete policy blob and could not confirm their gate was
/// stored.
pub fn merge_governance_for_response(metadata: &Value) -> Value {
    // Step 1: typed-struct base. Resolves to defaults when no
    // governance metadata is present (matches pre-#1326 behaviour
    // for the well-known-fields surface).
    //
    // #4285 — a corrupt standard (whole `metadata` not an object, or
    // `metadata.governance` failing the typed deserialise) is a SEVERED level in
    // enforcement (Owner floor). The read MUST agree: report that effective
    // floored policy plus `corrupt: true`, never the permissive default
    // (`write: any`) the pre-#4285 read showed. The raw stored keys are NOT
    // overlaid (an unparseable policy's fields are not honoured), and the
    // reason is a fixed category — never the stored value (#4285 F3).
    // `#3395` — When a standard carries no `metadata.governance` policy,
    // return `Value::Null` rather than fabricating a synthetic default policy.
    let base = match crate::db::classify_standard_metadata_value(metadata) {
        crate::db::StandardMetadata::NoGovernance => return Value::Null,
        crate::db::StandardMetadata::Policy(p, _) => *p,
        crate::db::StandardMetadata::Corrupt(reason) => {
            return corrupt_governance_response(reason);
        }
    };
    let mut merged = serde_json::to_value(&base)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();

    // Step 2: overlay raw `metadata.governance` keys so off-struct
    // fields survive. Iterate over the raw JSON object and insert
    // every key that wasn't already produced by the typed serialisation
    // (keys present in both are byte-equal because the typed struct
    // was deserialised from the same JSON).
    if let Some(raw) = metadata
        .get(param_names::GOVERNANCE)
        .and_then(Value::as_object)
    {
        for (k, v) in raw {
            merged.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    Value::Object(merged)
}

/// `#3030` — Effective Owner-floored governance policy surfaced for a severed
/// namespace standard (`standard_id IS NULL`).
#[must_use]
pub fn severed_governance_response() -> Value {
    serde_json::to_value(GovernancePolicy::default().with_severed_standard_floor())
        .unwrap_or(Value::Null)
}

/// #4285 — the get-standard governance block for a CORRUPT standard: the
/// effective (severed, Owner-floored) policy enforcement applies, marked
/// `corrupt: true` with a value-free `corrupt_reason`.
pub(crate) fn corrupt_governance_response(reason: crate::db::CorruptReason) -> Value {
    let mut out = serde_json::to_value(GovernancePolicy::default().with_severed_standard_floor())
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    out.insert("corrupt".to_string(), Value::Bool(true));
    out.insert(
        "corrupt_reason".to_string(),
        Value::String(reason.to_string()),
    );
    Value::Object(out)
}

/// #4285 — the governance block for a resolved standard on the sqlite read
/// surface. The lenient row mapper turns a whole-`metadata` cell that is not a
/// JSON object into `{}`, so the RAW column is classified first: corrupt there
/// is reported as corrupt (floored), exactly as enforcement treats it.
fn standard_governance_response(
    conn: &rusqlite::Connection,
    standard_id: &str,
    metadata: &Value,
) -> anyhow::Result<Value> {
    Ok(
        match crate::db::standard_metadata_corruption(conn, standard_id)? {
            Some(reason) => corrupt_governance_response(reason),
            None => merge_governance_for_response(metadata),
        },
    )
}

/// Task 1.8 — extract metadata.governance from a serialized memory value,
/// resolving to the default policy when missing or invalid. Used by the
/// `--inherit` get-standard path and tool responses.
///
/// v0.7.0 #1326 — surfaces the FULL `metadata.governance` JSON blob
/// (typed default fields + caller-supplied off-struct fields like
/// `require_approval_above_depth`). The pre-#1326 path returned only
/// the typed [`GovernancePolicy`] whitelist, dropping every off-struct
/// field. See [`merge_governance_for_response`] for the merge contract.
pub fn extract_governance(mem_val: &Value) -> Value {
    let Some(meta) = mem_val.get(param_names::METADATA) else {
        return Value::Null;
    };
    merge_governance_for_response(meta)
}

/// Auto-register namespace parent chain from the filesystem path.
/// Walks from cwd up to home dir, checks if each directory name has a namespace
/// standard set, and registers the parent chain.
///
/// Example: cwd = /home/user/monorepo/frontend
///   → checks "frontend" (cwd), "monorepo" (parent), stops at home dir
///   → if "monorepo" has a standard, sets `parent_namespace` of "frontend" to "monorepo"
#[allow(dead_code)]
pub fn auto_register_path_hierarchy(conn: &rusqlite::Connection, namespace: &str) {
    // Only run if this namespace doesn't already have an explicit parent
    if db::get_namespace_parent(conn, namespace).is_some() {
        return;
    }
    let Ok(cwd) = std::env::current_dir() else {
        return;
    };
    let home = dirs::home_dir().unwrap_or_default();
    // Walk up from parent of cwd (cwd itself IS the namespace)
    let mut current = cwd.parent().map(std::path::Path::to_path_buf);
    while let Some(dir) = current {
        // Stop at or above home directory
        if dir == home || !dir.starts_with(&home) {
            break;
        }
        if let Some(dir_name) = dir.file_name().and_then(|n| n.to_str()) {
            // Check if this directory name has a namespace standard
            if db::get_namespace_standard(conn, dir_name)
                .ok()
                .flatten()
                .is_some()
            {
                // Found a parent with a standard — register it
                let now = chrono::Utc::now().to_rfc3339();
                let _ = conn.execute(
                    "UPDATE namespace_meta SET parent_namespace = ?1, updated_at = ?2 WHERE namespace = ?3 AND parent_namespace IS NULL",
                    rusqlite::params![dir_name, now, namespace],
                );
                tracing::info!(
                    "auto-registered parent namespace: {} -> {}",
                    namespace,
                    dir_name
                );
                break;
            }
        }
        current = dir.parent().map(std::path::Path::to_path_buf);
    }
}

/// v0.7.0 G-PHASE-E-2 (#707) — merge an incoming governance JSON blob
/// onto an existing one, key-by-key. The incoming blob's keys override
/// the existing ones; keys present only on the existing blob (e.g. an
/// operator-set `require_approval_above_depth`) survive untouched.
///
/// Both sides are treated as JSON objects — non-object inputs (or
/// missing `existing`) collapse to "use the incoming side wholesale".
/// Returns a fresh `serde_json::Value::Object` so the caller can
/// re-serialise without aliasing the input slots.
pub(super) fn merge_governance_fields(
    existing: Option<&serde_json::Value>,
    incoming: &serde_json::Value,
) -> serde_json::Value {
    let mut merged = serde_json::Map::new();
    if let Some(existing_obj) = existing.and_then(serde_json::Value::as_object) {
        for (k, v) in existing_obj {
            merged.insert(k.clone(), v.clone());
        }
    }
    if let Some(incoming_obj) = incoming.as_object() {
        for (k, v) in incoming_obj {
            merged.insert(k.clone(), v.clone());
        }
    } else {
        // Incoming is not an object — fall back to the incoming value
        // wholesale so callers can still pass primitives through (the
        // typed deserialise on the caller side will reject anything
        // structurally wrong).
        return incoming.clone();
    }
    serde_json::Value::Object(merged)
}
