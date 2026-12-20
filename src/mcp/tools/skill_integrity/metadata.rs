// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8832 — substrate-reserved metadata checks and register-side scope binding
//! validation for skills.
//!
//! Separated from `skill_integrity.rs` as a pure structural split so the
//! register-side metadata rules live in one focused module with no SQLite,
//! zstd, or Ed25519 dependencies. All items are re-exported verbatim by
//! `crate::mcp::skill_integrity`.

use serde_json::{Value, json};

use crate::errors::msg;
use crate::models::namespace::MemoryScope;

/// #8832 — metadata key carrying a skill's scope binding
/// (`{"scope": <scope>, "agent_id": <owner>}`). It is part of the signed
/// digest surface whenever it is present, so stripping or widening it fails
/// the read-side integrity check.
pub(in crate::mcp) const VISIBILITY_META_KEY: &str = "_visibility";

/// #8832 — the prefix of every substrate-reserved metadata key. A key in
/// this namespace carries authorization or integrity state that only the
/// substrate stamps (today the scope binding [`VISIBILITY_META_KEY`]), so
/// `memory_skill_register` refuses caller-supplied metadata that carries one
/// at any depth, with one exception: `memory_skill_export` emits the
/// top-level scope binding into the SKILL.md, and register accepts it back
/// only in the exact promote shape for the AUTHENTICATED principal
/// ([`check_register_metadata`]; 3-agent vote (71472661) B 3-0).
pub(in crate::mcp) const RESERVED_META_KEY_PREFIX: &str = "_";

/// `true` when `key` is in the substrate-reserved metadata namespace.
#[must_use]
pub(in crate::mcp) fn is_reserved_meta_key(key: &str) -> bool {
    key.starts_with(RESERVED_META_KEY_PREFIX)
}

/// #8832 — `true` when `value` carries a substrate-reserved key at any
/// depth. Iterative (an explicit stack), so a deeply nested input costs
/// linear time and no recursion depth.
#[must_use]
pub(in crate::mcp) fn carries_reserved_meta_key(value: &Value) -> bool {
    let mut stack: Vec<&Value> = vec![value];
    while let Some(node) = stack.pop() {
        match node {
            Value::Object(map) => {
                if map.keys().any(|key| is_reserved_meta_key(key)) {
                    return true;
                }
                stack.extend(map.values());
            }
            Value::Array(items) => stack.extend(items),
            _ => {}
        }
    }
    false
}

/// #8832 — why `memory_skill_register` refused caller-supplied metadata.
/// A type, so each refusal class maps to one fixed message and one wire code
/// (ERRORS-09), and no message ever echoes a principal id back to the caller.
/// The HTTP register route downcasts it to pick the status and `code`
/// (the `AGENT_ID_MISMATCH` pattern of `src/handlers/create.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegisterMetadataRefusal {
    /// A substrate-reserved key other than the top-level scope binding, at
    /// any depth (a nested `_visibility` included).
    ReservedKey,
    /// The top-level scope binding is not exactly the shape promote stamps:
    /// an object with exactly the keys `scope` and `agent_id`, both strings.
    MalformedBinding,
    /// The binding scope is not a canonical `MemoryScope::as_str()` token
    /// (unknown, differently cased, or the legacy-broad federation token).
    ScopeInvalid,
    /// The scope binding names a principal other than the registering one.
    ForeignBinding,
    /// The binding scope is one the registering principal is not a member
    /// of in the skill's namespace (it could not read its own skill).
    ScopeNotMember,
    /// No resolved principal (anonymous, unset/host default, or a reserved
    /// identity): no binding is accepted at all.
    UnresolvedPrincipal,
    /// A bound register would supersede a current skill of the same
    /// namespace and name that is not bound to the same principal.
    ShadowsExisting,
}

impl RegisterMetadataRefusal {
    /// The fixed caller-facing refusal text for this class.
    #[must_use]
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::ReservedKey => msg::SKILL_RESERVED_METADATA_KEY,
            Self::MalformedBinding => msg::SKILL_VISIBILITY_BINDING_MALFORMED,
            Self::ScopeInvalid => msg::SKILL_VISIBILITY_SCOPE_INVALID,
            Self::ForeignBinding => msg::SKILL_VISIBILITY_BINDING_FOREIGN,
            Self::ScopeNotMember => msg::SKILL_VISIBILITY_SCOPE_NOT_MEMBER,
            Self::UnresolvedPrincipal => msg::SKILL_VISIBILITY_PRINCIPAL_UNRESOLVED,
            Self::ShadowsExisting => msg::SKILL_VISIBILITY_SHADOWS_EXISTING,
        }
    }

    /// The typed wire code for this class (`error_codes::*`).
    #[must_use]
    pub(crate) const fn code(self) -> &'static str {
        use crate::errors::error_codes;
        match self {
            Self::ForeignBinding => error_codes::AGENT_ID_MISMATCH,
            Self::UnresolvedPrincipal => error_codes::IDENTITY_REQUIRED,
            Self::ShadowsExisting => error_codes::CONFLICT,
            Self::ReservedKey
            | Self::MalformedBinding
            | Self::ScopeInvalid
            | Self::ScopeNotMember => error_codes::VALIDATION_FAILED,
        }
    }
}

impl std::fmt::Display for RegisterMetadataRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for RegisterMetadataRefusal {}

/// The prefix of every synthesized anonymous principal
/// (`anonymous:req-…`, `anonymous:invalid`, the `anonymous:<disc>` default).
const ANONYMOUS_PRINCIPAL_PREFIX: &str = "anonymous:";

/// #8832 (B-10) — `true` when `principal` is a resolved agent identity that
/// may own a scope binding. Refused: the empty id, every synthesized
/// anonymous id, the durable host default (`host:<hostname>`, the identity
/// of an unset `AI_MEMORY_AGENT_ID`, which differs per host and names no
/// agent), and any id `validate_agent_id` refuses (the reserved sentinels
/// such as `system` and `daemon`, the hub scope).
#[must_use]
pub(crate) fn principal_is_resolved(principal: &str) -> bool {
    !(principal.is_empty()
        || principal.starts_with(ANONYMOUS_PRINCIPAL_PREFIX)
        || principal.starts_with(crate::federation::identity::resolver::HOSTNAME_IDENTITY_PREFIX)
        || crate::validate::validate_agent_id(principal).is_err())
}

/// #8832 — the register-side rule for substrate-reserved metadata, the ONE
/// check every register surface (HTTP, MCP, CLI) runs.
///
/// It runs on the parsed `serde_json::Value` that is stored and digested,
/// never on raw text. The only reserved key a caller may supply is the
/// top-level scope binding ([`VISIBILITY_META_KEY`]), and only when it is the
/// promote shape for the AUTHENTICATED `principal`
/// (3-agent vote (71472661) B 3-0): an object with exactly the keys `scope`
/// and `agent_id`, both strings; `agent_id` byte-equal to `principal` (no
/// case or Unicode folding); `scope` a canonical scope token the principal
/// is a member of in `namespace`. No binding is accepted without a resolved
/// principal. `principal` is the authenticated caller context, never a
/// request field or the skill body.
///
/// The invariant: `agent_id` comes only from the authenticated principal;
/// `scope` is caller-declared, validated, and narrowing only relative to an
/// unbound register (an unbound skill is readable by every caller). A
/// register-path binding is NOT evidence of promote's narrowest-scope
/// derivation, and grants nothing a plain register does not. Every other
/// reserved key, at any depth, is refused.
///
/// # Errors
/// The [`RegisterMetadataRefusal`] class of the first offending form.
pub(crate) fn check_register_metadata(
    metadata: &Value,
    namespace: &str,
    principal: &str,
) -> Result<(), RegisterMetadataRefusal> {
    let Value::Object(top) = metadata else {
        return if carries_reserved_meta_key(metadata) {
            Err(RegisterMetadataRefusal::ReservedKey)
        } else {
            Ok(())
        };
    };
    for (key, value) in top {
        if key == VISIBILITY_META_KEY {
            check_register_binding(value, namespace, principal)?;
        } else if is_reserved_meta_key(key) || carries_reserved_meta_key(value) {
            return Err(RegisterMetadataRefusal::ReservedKey);
        }
    }
    Ok(())
}

/// #8832 (B-8) — run [`check_register_metadata`] on the final metadata that
/// is stored and digested, then re-stamp the binding's `agent_id` from the
/// authenticated `principal` (the check already proved it byte-equal, so the
/// stored value is written from the authenticated context, never copied from
/// caller input).
///
/// # Errors
/// The [`RegisterMetadataRefusal`] class of the first offending form.
pub(crate) fn bind_register_metadata(
    metadata: &mut Value,
    namespace: &str,
    principal: &str,
) -> Result<(), RegisterMetadataRefusal> {
    check_register_metadata(metadata, namespace, principal)?;
    if let Some(Value::Object(binding)) = metadata.get_mut(VISIBILITY_META_KEY) {
        binding.insert(
            crate::META_KEY_AGENT_ID.to_string(),
            Value::String(principal.to_string()),
        );
    }
    Ok(())
}

/// The exact-shape check of a caller-supplied scope binding. The principal
/// is checked for resolution first (B-10: no binding at all without one),
/// then the shape, then the scope token, so a malformed binding never
/// reveals whether the id it names matched; membership is checked last.
fn check_register_binding(
    binding: &Value,
    namespace: &str,
    principal: &str,
) -> Result<(), RegisterMetadataRefusal> {
    if !principal_is_resolved(principal) {
        return Err(RegisterMetadataRefusal::UnresolvedPrincipal);
    }
    let Value::Object(map) = binding else {
        return Err(RegisterMetadataRefusal::MalformedBinding);
    };
    let (Some(Value::String(scope)), Some(Value::String(agent_id))) = (
        map.get(crate::META_KEY_SCOPE),
        map.get(crate::META_KEY_AGENT_ID),
    ) else {
        return Err(RegisterMetadataRefusal::MalformedBinding);
    };
    if map.len() != BINDING_KEY_COUNT {
        return Err(RegisterMetadataRefusal::MalformedBinding);
    }
    if MemoryScope::from_str(scope).is_none_or(|parsed| parsed.as_str() != scope.as_str()) {
        return Err(RegisterMetadataRefusal::ScopeInvalid);
    }
    if agent_id.as_bytes() != principal.as_bytes() {
        return Err(RegisterMetadataRefusal::ForeignBinding);
    }
    let own = json!({ crate::META_KEY_SCOPE: scope, crate::META_KEY_AGENT_ID: principal });
    if !crate::visibility::is_visible_by_fields("", namespace, &own, principal) {
        return Err(RegisterMetadataRefusal::ScopeNotMember);
    }
    Ok(())
}

/// The number of keys in a promote-stamped scope binding (`scope`, `agent_id`).
const BINDING_KEY_COUNT: usize = 2;

/// #8832 (B-12) — the `agent_id` a stored metadata blob's scope binding
/// names, or `None` for an unbound (or malformed-binding) row.
#[must_use]
pub(crate) fn binding_owner(metadata: &Value) -> Option<&str> {
    metadata
        .get(VISIBILITY_META_KEY)?
        .get(crate::META_KEY_AGENT_ID)?
        .as_str()
}

/// #8832 (B-12) — may a register carrying `new_metadata` supersede the
/// current row whose stored metadata is `prev_metadata`? An unbound register
/// keeps the historic supersede rule. A bound register may supersede only a
/// row bound to the same principal: an unbound or other-bound row's readers
/// cannot be proven a subset of the new binding's, so superseding it would
/// hide (shadow) another principal's visible skill. Fail closed: an
/// unparseable stored blob counts as not the same principal.
#[must_use]
pub(crate) fn bound_register_may_supersede(new_metadata: &Value, prev_metadata: &str) -> bool {
    let Some(new_owner) = binding_owner(new_metadata) else {
        return true;
    };
    serde_json::from_str::<Value>(prev_metadata)
        .ok()
        .as_ref()
        .and_then(binding_owner)
        .is_some_and(|prev_owner| prev_owner.as_bytes() == new_owner.as_bytes())
}
