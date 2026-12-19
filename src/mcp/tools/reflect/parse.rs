// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Argument parsing and owner resolution for MCP `memory_reflect`.

use crate::db;
use crate::mcp::param_guard;
use crate::mcp::param_names;
use crate::models::Tier;
use crate::models::field_names;
use serde_json::Value;

/// v0.7.1 #1665 — desugar the top-level `entity_id` convenience param
/// into the canonical `metadata.entity_id` key.
///
/// Precedence is **metadata-wins**: when `metadata.entity_id` is already
/// present and non-blank it is left untouched, and a differing top-level
/// alias is logged at warn-level (shadowed). A blank / whitespace-only
/// `top_level` is treated as absent (mirrors the trim+non-empty filter the
/// write-time extractor applies in `crate::storage::extract_mentioned_entity_id`
/// and the runtime resolver in `crate::hooks::post_reflect::auto_persona::resolve_entity_id`).
///
/// Called by the unified reflect parser ([`parse_reflect_input`]), which
/// serves both the SQLite MCP/HTTP path (`handle_reflect_caller` /
/// `handle_reflect`) and the Postgres SAL HTTP path (`handle_reflect_http`),
/// before the [`db::ReflectInput`] is built, so the binding rides through
/// identically on every backend AND through the L1-8 pending → execute
/// round-trip (the payload serialises the already-desugared `input.metadata`).
pub(super) fn fold_entity_id_into_metadata(metadata: &mut Value, top_level: Option<&str>) {
    let Some(alias) = top_level.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    let existing = metadata
        .get(field_names::ENTITY_ID)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match existing {
        Some(present) => {
            if present != alias {
                tracing::warn!(
                    target: crate::storage::reflect::REFLECT_TRACE_TARGET,
                    "top-level entity_id alias shadowed by metadata.entity_id (using metadata)"
                );
            }
        }
        None => {
            if !metadata.is_object() {
                *metadata = serde_json::json!({});
            }
            metadata[field_names::ENTITY_ID] = Value::String(alias.to_string());
        }
    }
}

/// #3171 / #3423 — resolve the OWNER stamped into a reflection's
/// `metadata.agent_id`, i.e. the principal every later owner gate compares
/// against. THE one rule, called by the unified reflect parser
/// ([`parse_reflect_input`]) for both the SQLite MCP/HTTP path
/// (`handle_reflect_caller` / `handle_reflect`) and the Postgres SAL HTTP path
/// (`handle_reflect_http`), so the two backends can never attribute the same
/// request differently.
///
/// - `authenticated_caller` is a TRANSPORT-authenticated principal, not a wire
///   field: on HTTP it is the `X-Agent-Id` identity resolved through
///   `handlers::parity::resolve_caller_agent_id` (validated, and under an
///   enrolled posture bound by the `identity_binding` IDOR gate, with any body
///   `agent_id` only a refinement that must MATCH). When `Some`, it IS the
///   owner.
///
///   It deliberately BYPASSES the #3171 `resolve_governance_subject` binding.
///   That binding exists to stop a SELF-ASSERTED wire value from overriding the
///   process identity (`AI_MEMORY_AGENT_ID`) on the MCP/CLI surfaces, where the
///   process IS the principal. On HTTP the process is the SERVER and the
///   principal is per-request, so putting an authenticated tenant through the
///   wire binding would judge them against the daemon's own env id and refuse
///   every legitimate reflect on a daemon that sets one.
///
/// - `None` is every pre-#3423 caller, byte-for-byte: the #3171 binding runs
///   exactly as before, so an MCP/CLI wire `agent_id` that disagrees with the
///   enforced caller is still refused and the single-operator default is
///   unchanged.
///
/// # Errors
/// An `agent_id` validation failure, or the #3171 mismatch refusal.
pub(super) fn resolve_reflect_owner(
    explicit_agent_id: Option<&str>,
    mcp_client: Option<&str>,
    authenticated_caller: Option<&str>,
) -> Result<String, String> {
    match authenticated_caller {
        // Re-validated so an authenticated id still cannot be a reserved
        // sentinel (#977) or a malformed string.
        Some(c) => {
            crate::validate::validate_agent_id(c).map_err(|e| e.to_string())?;
            Ok(c.to_string())
        }
        None => {
            crate::identity::resolve_governance_subject(explicit_agent_id, mcp_client, "reflect")
                .map_err(|e| e.to_string())
        }
    }
}

/// #3390 — the type-strict OPTIONAL fields of a reflect request, parsed once
/// in [`parse_reflect_input`] for both the SQLite MCP/HTTP path
/// (`handle_reflect_caller` / `handle_reflect`) and the Postgres SAL HTTP path
/// (`handle_reflect_http`).
struct ReflectOptionals {
    tier: Tier,
    namespace: Option<String>,
    priority: i32,
    confidence: f64,
    tags: Vec<String>,
}

/// #3390 — TYPE-STRICT and RANGE-STRICT optionals: an ABSENT key still takes
/// its default, but a PRESENT wrong-typed value is REFUSED (the discipline the
/// sibling tools apply through `param_guard`), and a correctly-typed value
/// outside its documented domain is refused too. Pre-fix every optional was
/// read with `.as_T().unwrap_or(default)` — `tier: 123` became "mid",
/// `priority: "high"` became 5, `tags: "notarray"` became `[]`,
/// `confidence: "hi"` became 1.0 — and a `priority` that fit an i64 but not
/// an i32 (3_000_000_000) was silently written as 5: the caller asked for one
/// thing, the system stored another, and said nothing.
///
/// # Errors
/// The field-naming refusal for a present wrong-typed or out-of-range value.
fn parse_reflect_optionals(params: &Value) -> Result<ReflectOptionals, String> {
    let tier_str = param_guard::optional_str(params, "tier")?.unwrap_or(Tier::Mid.as_str());
    let tier =
        Tier::from_str(tier_str).ok_or_else(|| crate::errors::msg::invalid("tier", tier_str))?;
    let namespace = param_guard::optional_str(params, "namespace")?.map(str::to_string);
    // The documented domain is 1..=10 (`validate::validate_priority`); an
    // integer outside it — including one that does not fit an i32 — is refused
    // with that domain, never defaulted.
    let priority = match param_guard::optional_i64(params, "priority")? {
        None => 5,
        Some(raw) => {
            let p = i32::try_from(raw)
                .map_err(|_| format!("priority must be between 1 and 10 (got {raw})"))?;
            crate::validate::validate_priority(p).map_err(|e| e.to_string())?;
            p
        }
    };
    let confidence = match params.get(param_names::CONFIDENCE) {
        None | Some(Value::Null) => 1.0,
        Some(v) => v.as_f64().ok_or("confidence must be a number")?,
    };
    let tags: Vec<String> = match params.get("tags") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => v
            .as_array()
            .ok_or("tags must be an array of strings")?
            .iter()
            .map(|t| {
                t.as_str()
                    .map(String::from)
                    .ok_or("tags must be an array of strings")
            })
            .collect::<Result<_, _>>()?,
    };
    Ok(ReflectOptionals {
        tier,
        namespace,
        priority,
        confidence,
        tags,
    })
}

/// Parse a `memory_reflect` request `Value` into a [`db::ReflectInput`]
/// plus the optional caller-asserted `depth` (#1325). Shared by the
/// sqlite MCP path (`handle_reflect`) and the postgres SAL HTTP path
/// (`crate::handlers::route_1111::handle_reflect_http`) so the wire
/// argument contract lives in exactly one place.
///
/// `authenticated_caller` is the #3423 transport-authenticated principal —
/// `None` for every wire/MCP caller. See [`resolve_reflect_owner`].
///
/// # Errors
/// Returns a wire-ready error string when a required field is missing
/// or malformed (`source_ids`, `title`, `content`, `tier`, `depth`).
pub(crate) fn parse_reflect_input(
    params: &Value,
    mcp_client: Option<&str>,
    authenticated_caller: Option<&str>,
) -> Result<(db::ReflectInput, Option<i64>), String> {
    let source_ids_arr = params[param_names::SOURCE_IDS]
        .as_array()
        .ok_or("source_ids is required (array of memory IDs)")?;
    if source_ids_arr.is_empty() {
        return Err("source_ids cannot be empty".to_string());
    }
    let mut source_ids: Vec<String> = Vec::with_capacity(source_ids_arr.len());
    for (i, v) in source_ids_arr.iter().enumerate() {
        match v.as_str() {
            Some(s) => source_ids.push(s.to_string()),
            None => return Err(format!("source_ids[{i}] must be a string")),
        }
    }
    let title = params["title"]
        .as_str()
        .ok_or(crate::errors::msg::TITLE_REQUIRED)?
        .to_string();
    let content = params["content"]
        .as_str()
        .ok_or(crate::errors::msg::CONTENT_REQUIRED)?
        .to_string();
    // #3390 — the optionals are parsed ONCE, in `parse_reflect_optionals`,
    // for both entry points (one concept, one definition).
    let ReflectOptionals {
        tier,
        namespace,
        priority,
        confidence,
        tags,
    } = parse_reflect_optionals(params)?;
    let mut metadata = if params["metadata"].is_object() {
        params["metadata"].clone()
    } else {
        serde_json::json!({})
    };
    // #8443 (arXiv 2610.38209): `content_principal` is server-stamped; a
    // caller-supplied value is dropped on this ingress.
    crate::role_grounding::strip_content_principal(&mut metadata);
    // v0.7.0 #1325 — caller-asserted depth cap. When the caller passes
    // `depth: N`, the substrate-computed depth (max(source depths) + 1)
    // MUST equal `N` or the call is refused with the stable error slug
    // `CALLER_DEPTH_MISMATCH`. This honors the docstring example
    // (`{"source_ids": […], "depth": 1}`) without silently accepting
    // the field. Omission preserves backward-compat: the substrate
    // computes depth as before.
    let caller_depth: Option<i64> = params
        .get(param_names::DEPTH)
        .and_then(serde_json::Value::as_i64);
    if let Some(d) = caller_depth {
        if d < 0 {
            return Err(format!(
                "CALLER_DEPTH_MISMATCH: depth must be a non-negative integer (got depth={d})"
            ));
        }
    }
    // NHI: resolve agent_id via the same precedence chain memory_store
    // uses, so the reflection memory's `metadata.agent_id` is consistent
    // with regular stores.
    let explicit_agent_id = params["agent_id"].as_str().or_else(|| {
        metadata
            .get(param_names::AGENT_ID)
            .and_then(serde_json::Value::as_str)
    });
    let agent_id = resolve_reflect_owner(explicit_agent_id, mcp_client, authenticated_caller)?;
    // v0.7.1 #1665 — desugar the top-level `entity_id` convenience param
    // into `metadata.entity_id` before building the input, so the binding
    // is identical across both reflect parsers and the L1-8 round-trip.
    fold_entity_id_into_metadata(&mut metadata, params[param_names::ENTITY_ID].as_str());
    let input = db::ReflectInput {
        source_ids,
        title,
        content,
        namespace,
        tier,
        tags,
        priority,
        confidence,
        // v0.7.x (issue #1175): vendor-neutral substrate default.
        // The pre-#1175 hardcode of `"claude"` was a heterogeneous-NHI
        // monoculture defect (forensic queries on `source = 'claude'`
        // silently missed every reflection minted by a non-Anthropic
        // NHI). Vendor identification continues to live in
        // `metadata.agent_id` via the `ai:<client>@<host>:pid-<pid>`
        // resolution ladder — `source` is now the role-categorical
        // value `"nhi"` for every AI NHI write regardless of vendor.
        source: crate::validate::DEFAULT_NHI_SOURCE.to_string(),
        agent_id,
        metadata,
    };
    Ok((input, caller_depth))
}
