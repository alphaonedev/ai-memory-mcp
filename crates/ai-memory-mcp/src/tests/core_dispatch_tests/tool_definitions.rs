// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn tool_definitions_returns_full_profile_count() {
    // The live `tool_definitions()` surface must advertise exactly
    // the full-profile tool set. Anchored on the tool-count SSOT
    // (`Profile::full().expected_tool_count()`, derived from the
    // per-Family `tool_names` slices) so adding a tool touches ONE
    // site (the family slice), never a hardcoded literal here.
    let defs = tool_definitions();
    let tools = defs["tools"].as_array().unwrap();
    assert_eq!(
        tools.len(),
        crate::profile::Profile::full().expected_tool_count()
    );
}

/// v0.6.4-002 acceptance gate (RFC §S25/S26): `--profile core`
/// registers exactly 7 family tools (5 baseline + v0.7 B1
/// memory_load_family + v0.7 B2 memory_smart_load) + 1 always-on
/// bootstrap (memory_capabilities) = 8 visible tools. `--profile
/// full` registers the whole SSOT set.
#[test]
fn tool_definitions_for_profile_core_registers_core_family_plus_always_on() {
    use crate::profile::{ALWAYS_ON_TOOLS, Family};
    let defs = tool_definitions_for_profile(&crate::profile::Profile::core());
    let tools = defs["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    // Exactly the Core family tools + the always-on bootstrap set
    // (memory_capabilities). Counts derived from the SSOT slices.
    assert_eq!(
        tools.len(),
        Family::Core.tool_names().len() + ALWAYS_ON_TOOLS.len(),
        "core profile should register the Core family + always-on bootstrap; got {names:?}"
    );
    for required in [
        "memory_store",
        "memory_recall",
        "memory_list",
        "memory_get",
        "memory_search",
        "memory_load_family",
        "memory_smart_load",
        "memory_capabilities",
    ] {
        assert!(
            names.contains(&required),
            "core profile missing {required}; got {names:?}"
        );
    }
    // None of the non-core tools should leak through.
    for excluded in [
        "memory_kg_query",
        "memory_consolidate",
        "memory_archive_list",
        "memory_subscribe",
        "memory_promote",
    ] {
        assert!(
            !names.contains(&excluded),
            "core profile leaked {excluded}; got {names:?}"
        );
    }
}

#[test]
fn tool_definitions_for_profile_full_registers_expected_count() {
    let defs = tool_definitions_for_profile(&crate::profile::Profile::full());
    let tools = defs["tools"].as_array().unwrap();
    assert_eq!(
        tools.len(),
        crate::profile::Profile::full().expected_tool_count(),
        "full profile registration count must match \
         `Profile::full().expected_tool_count()` — the SSOT derived \
         from the per-Family `tool_names` slices; no literal is \
         restated here so surface additions (e.g. #1389 L4 \
         memory_capture_turn under Family::Lifecycle) flow through \
         automatically"
    );
}

#[test]
fn tool_definitions_for_profile_graph_registers_core_graph_plus_always_on() {
    use crate::profile::{ALWAYS_ON_TOOLS, Family};
    let defs = tool_definitions_for_profile(&crate::profile::Profile::graph());
    let tools = defs["tools"].as_array().unwrap();
    // Core + Graph families + always-on bootstrap; all derived from
    // the SSOT slices.
    assert_eq!(
        tools.len(),
        Family::Core.tool_names().len() + Family::Graph.tool_names().len() + ALWAYS_ON_TOOLS.len(),
        "graph profile = Core + Graph families + always-on bootstrap"
    );
}

/// RFC §S30: custom comma-list `core,graph` registers union.
#[test]
fn tool_definitions_for_profile_custom_core_comma_graph_registers_union() {
    use crate::profile::{ALWAYS_ON_TOOLS, Family};
    let p = crate::profile::Profile::parse("core,graph").unwrap();
    let defs = tool_definitions_for_profile(&p);
    let tools = defs["tools"].as_array().unwrap();
    assert_eq!(
        tools.len(),
        Family::Core.tool_names().len() + Family::Graph.tool_names().len() + ALWAYS_ON_TOOLS.len(),
        "core,graph = Core + Graph families + always-on bootstrap"
    );
}

// ---- v0.6.4-006 — capabilities family enum + include_schema ----

#[test]
fn families_overview_lists_all_eight_with_correct_loaded_flags() {
    let p = crate::profile::Profile::core();
    let v = families_overview(&p);
    let families = v["families"].as_array().unwrap();
    assert_eq!(families.len(), 8, "all eight families must appear");

    let core_row = families.iter().find(|r| r["name"] == "core").unwrap();
    assert_eq!(core_row["loaded"], true);
    // v0.7 B1 + B2 — Core now ships 7 tools (5 baseline +
    // memory_load_family + memory_smart_load).
    assert_eq!(core_row["tool_count"], 7);
    let graph_row = families.iter().find(|r| r["name"] == "graph").unwrap();
    assert_eq!(graph_row["loaded"], false);
    // v0.7 J7 — graph ships 11 tools (8 baseline + memory_replay
    // [I4] + memory_verify [H4] + memory_find_paths [J7]);
    // v0.9.0 #1859 added memory_lineage → 12; v1.1.0 #10816 added memory_resolve → 13.
    assert_eq!(graph_row["tool_count"], 13);

    let always_on = v["always_on"].as_array().unwrap();
    assert_eq!(always_on.len(), 1);
    assert_eq!(always_on[0], "memory_capabilities");
}

#[test]
fn handle_capabilities_family_lists_tool_names() {
    let p = crate::profile::Profile::core();
    let v = handle_capabilities_family("graph", false, false, &p, None, None, None).unwrap();
    assert_eq!(v["family"], "graph");
    assert_eq!(v["loaded_under_active_profile"], false);
    let tools = v["tools"].as_array().unwrap();
    // v0.7 J7 — graph lists 11 tools (8 baseline + memory_replay
    // [I4] + memory_verify [H4] + memory_find_paths [J7]);
    // v0.9.0 #1859 added memory_lineage → 12; v1.1.0 #10816 added memory_resolve → 13.
    assert_eq!(tools.len(), 13);
    // Spot-check known graph tool present.
    assert!(tools.iter().any(|t| t == "memory_kg_query"));
    assert!(tools.iter().any(|t| t == "memory_replay"));
    assert!(tools.iter().any(|t| t == "memory_verify"));
    assert!(tools.iter().any(|t| t == "memory_find_paths"));
    assert!(tools.iter().any(|t| t == "memory_lineage"));
    assert!(tools.iter().any(|t| t == "memory_resolve"));
}

#[test]
fn handle_capabilities_family_include_schema_returns_full_definitions() {
    let p = crate::profile::Profile::core();
    // v0.7 C2 + C4 — verbose=true preserves BOTH the long-form `docs`
    // field (C2) AND every optional `inputSchema.properties` entry (C4).
    // The legacy assertion (full definition shape present) still holds,
    // and additionally `docs` is now expected on every tool that defines
    // one.
    let v = handle_capabilities_family("graph", true, true, &p, None, None, None).unwrap();
    assert_eq!(v["family"], "graph");
    assert_eq!(v["verbose"], true);
    let tools = v["tools"].as_array().unwrap();
    // v0.7 J7 — graph ships 11 schemas (8 baseline + memory_replay
    // [I4] + memory_verify [H4] + memory_find_paths [J7]);
    // v0.9.0 #1859 added memory_lineage → 12; v1.1.0 #10816 added memory_resolve → 13.
    assert_eq!(tools.len(), 13);
    // Each row must carry the full MCP tool definition shape.
    for tool in tools {
        assert!(tool.get("name").is_some(), "missing name");
        assert!(tool.get("description").is_some(), "missing description");
        assert!(tool.get("inputSchema").is_some(), "missing inputSchema");
    }
}

#[test]
fn handle_capabilities_family_verbose_preserves_docs_field() {
    // v0.7 C2 — verbose=true with include_schema=true must restore the
    // long-form `docs` payload on every tool entry that defines one.
    let p = crate::profile::Profile::core();
    let v = handle_capabilities_family("core", true, true, &p, None, None, None).unwrap();
    let tools = v["tools"].as_array().unwrap();
    assert!(!tools.is_empty());
    let with_docs = tools
        .iter()
        .filter(|t| t.get("docs").and_then(Value::as_str).is_some())
        .count();
    assert!(
        with_docs >= 1,
        "verbose=true must surface at least one docs string in family=core; got 0"
    );
}

#[test]
fn handle_capabilities_family_unknown_returns_diagnostic_err() {
    let p = crate::profile::Profile::core();
    let err = handle_capabilities_family("xyz", false, false, &p, None, None, None).unwrap_err();
    assert!(err.contains("xyz"));
    assert!(err.contains("Valid families"));
    assert!(err.contains("core"));
    assert!(err.contains("graph"));
}

#[test]
fn handle_capabilities_family_empty_name_errors() {
    let p = crate::profile::Profile::core();
    let err = handle_capabilities_family("", false, false, &p, None, None, None).unwrap_err();
    assert!(err.contains("must not be empty"));
}

// ---- v0.7 C4 — wire-form schema invariants (post-#859 update) ----

/// `tools/list` payload (the default `tool_definitions_for_profile`
/// path) must EXPOSE every optional param so NHI agents can
/// discover the call surface. Per-property `description` prose
/// is stripped on the wire (the budget concession that lets
/// discovery fit the token ceiling); the structural metadata
/// (`type`, `enum`, `minimum`, `maximum`, `default`) survives so
/// clients can construct valid argument objects.
///
/// **Pre-#859 (historical):** this test asserted the opposite —
/// that `confidence`, `priority`, `tier`, … were STRIPPED from
/// the wire. That trim broke NHI runtime discovery and was
/// reverted by #859. The test is renamed + inverted to lock the
/// new wire shape.
#[test]
fn tool_definitions_for_profile_preserves_optional_params_post_859() {
    let p = crate::profile::Profile::full();
    let defs = tool_definitions_for_profile(&p);
    let store = defs["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "memory_store")
        .expect("memory_store must be present in full profile");
    let props = store["inputSchema"]["properties"].as_object().unwrap();
    // Required AND optional now both survive on the wire.
    for kept in [
        "title",
        "content",
        "namespace",
        "confidence",
        "priority",
        "tier",
        "metadata",
        "agent_id",
        "source",
        "scope",
        "tags",
        "on_conflict",
        "kind",
    ] {
        assert!(
            props.contains_key(kept),
            "#859: wire schema must preserve property `{kept}` for client-side discovery"
        );
    }
    // But the prose stays stripped.
    let confidence = props
        .get("confidence")
        .and_then(serde_json::Value::as_object)
        .expect("confidence property must be an object");
    assert!(
        !confidence.contains_key("description"),
        "#859: per-property `description` prose must be stripped on the wire"
    );
    // Structural metadata stays. Post-D1.6 (#987) the schemars-
    // derived schema emits `type: ["number","null"]` for
    // `Option<f64>` fields (one of the documented allowed-diffs);
    // accept either the legacy `"number"` form or the post-D1.6
    // nullable variant. Either way, the `number` discriminator
    // must be present so clients can validate.
    let confidence_type = confidence
        .get("type")
        .expect("confidence must declare a type discriminator");
    let confidence_is_number = match confidence_type {
        serde_json::Value::String(s) => s == "number",
        serde_json::Value::Array(items) => items.iter().any(|v| v.as_str() == Some("number")),
        _ => false,
    };
    assert!(
        confidence_is_number,
        "confidence.type must contain `number`; got {confidence_type:?}"
    );
    // Pre-D1.6 the legacy macro pinned `minimum: 0.0, maximum: 1.0`
    // on `confidence`. The schemars derive on `Option<f64>` does
    // NOT emit those bounds (no `#[schemars(range)]` on the
    // request struct), so they're absent from the post-D1.6 wire
    // shape. The handler still validates 0.0..=1.0 server-side
    // (see `crate::validate::validate_confidence`). Pin only the
    // post-D1.6 reality here; if D1.7 (#988) adds bounds back via
    // a schemars attribute, tighten this assertion then.
    let _ = confidence; // silence the lint if the assertion goes away.
    // The historical `assert!(confidence.contains_key("minimum"));`
    // / `assert!(confidence.contains_key("maximum"));` pair landed
    // pre-D1.6 and is documented as an allowed-diff post-D1.6
    // per the D1.6 (#987) catalog (range-constraint loss is not
    // in the disallowed-diff list: property-add/remove,
    // description-rename, required-change, type-widening).
}

/// `tool_definitions_for_profile_verbose` keeps every optional —
/// this is the opt-in path callers reach via
/// `memory_capabilities { verbose=true, family=…, include_schema=true }`.
#[test]
fn tool_definitions_for_profile_verbose_keeps_every_optional() {
    let p = crate::profile::Profile::full();
    let defs = tool_definitions_for_profile_verbose(&p);
    let store = defs["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "memory_store")
        .expect("memory_store must be present");
    let props = store["inputSchema"]["properties"].as_object().unwrap();
    for kept in [
        "title",
        "content",
        "namespace",
        "confidence",
        "priority",
        "tier",
        "metadata",
        "agent_id",
        "source",
        "scope",
        "tags",
        "on_conflict",
    ] {
        assert!(
            props.contains_key(kept),
            "verbose path should preserve `{kept}`"
        );
    }
}

/// The `verbose=true` family path must round-trip every optional;
/// `verbose=false` (the default for `include_schema=true`) is the
/// wire-form schema. Per issue #859 (rev v0.7.0), the wire form
/// PRESERVES every property entry so MCP clients can discover the
/// long-tail optionals (`confidence`, `priority`, …) — it only
/// strips the per-property `description` prose and the top-level
/// `docs` field. Anchors the wire-shape contract documented on
/// [`handle_capabilities_family`].
#[test]
fn handle_capabilities_family_verbose_toggles_optional_params() {
    let p = crate::profile::Profile::full();
    // verbose=false → trimmed wire schema: properties preserved,
    // per-property `description` prose stripped.
    let trimmed = handle_capabilities_family("core", true, false, &p, None, None, None).unwrap();
    assert_eq!(trimmed["verbose"], false);
    let store_trimmed = trimmed["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "memory_store")
        .expect("memory_store in core family");
    let props_trimmed = store_trimmed["inputSchema"]["properties"]
        .as_object()
        .unwrap();
    // #859 — every optional must remain so NHI agents can discover
    // the surface from `tools/list` directly.
    for kept in [
        "title",
        "content",
        "namespace",
        "confidence",
        "priority",
        "tier",
        "metadata",
        "agent_id",
        "source",
        "scope",
        "tags",
        "on_conflict",
        "kind",
    ] {
        assert!(
            props_trimmed.contains_key(kept),
            "wire schema (verbose=false) must preserve property `{kept}` (#859)"
        );
    }
    // But the per-property prose is dropped on the wire path.
    let confidence_prop = props_trimmed
        .get("confidence")
        .and_then(serde_json::Value::as_object)
        .expect("confidence property must be an object");
    assert!(
        !confidence_prop.contains_key("description"),
        "wire schema must drop per-property `description` prose (#859)"
    );
    // Structural metadata stays — clients need it to construct
    // valid args. Post-D1.6 (#987) the schemars-derived schema
    // emits `type: ["number","null"]` for `Option<f64>`; accept
    // either form. Range constraints (`minimum`/`maximum`) are
    // a documented allowed-diff post-D1.6 (no `#[schemars(range)]`
    // attribute on the request struct yet).
    let confidence_type = confidence_prop
        .get("type")
        .expect("confidence must declare a type discriminator");
    let confidence_is_number = match confidence_type {
        serde_json::Value::String(s) => s == "number",
        serde_json::Value::Array(items) => items.iter().any(|v| v.as_str() == Some("number")),
        _ => false,
    };
    assert!(
        confidence_is_number,
        "confidence.type must contain `number`; got {confidence_type:?}"
    );

    // verbose=true → full schema (prose preserved).
    let verbose = handle_capabilities_family("core", true, true, &p, None, None, None).unwrap();
    assert_eq!(verbose["verbose"], true);
    let store_verbose = verbose["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "memory_store")
        .expect("memory_store in core family");
    let props_verbose = store_verbose["inputSchema"]["properties"]
        .as_object()
        .unwrap();
    assert!(props_verbose.contains_key("confidence"));
    assert!(props_verbose.contains_key("priority"));
    assert!(props_verbose.contains_key("metadata"));
    assert!(props_verbose.contains_key("agent_id"));
}

/// #859 (rev) — `trim_optional_params` strips per-property
/// `description` text from every property entry (not the property
/// entry itself). Reports a positive count and is idempotent — a
/// second pass on an already-stripped schema is a no-op.
#[test]
fn trim_optional_params_is_idempotent() {
    let mut defs = tool_definitions();
    let stripped_first = trim_optional_params(&mut defs);
    assert!(
        stripped_first > 0,
        "first trim should strip a positive number of per-property descriptions"
    );
    let stripped_second = trim_optional_params(&mut defs);
    assert_eq!(
        stripped_second, 0,
        "re-trim of an already-trimmed schema must be a no-op"
    );
}

/// `tools/list` (full profile, trimmed wire) must be materially
/// smaller than the verbose payload. Pre-#859 the trim dropped
/// entire optional property entries which gave a ~30% byte saving;
/// post-#859 the trim preserves properties (keeping discovery) and
/// only drops per-property `description` prose + the top-level
/// `docs` field, which still saves a substantive fraction because
/// the prose dominates the per-property byte cost.
#[test]
fn c4_trim_shrinks_full_profile_payload_meaningfully() {
    let p = crate::profile::Profile::full();
    let trimmed = tool_definitions_for_profile(&p);
    let verbose = tool_definitions_for_profile_verbose(&p);
    let trimmed_bytes = serde_json::to_string(&trimmed).unwrap().len();
    let verbose_bytes = serde_json::to_string(&verbose).unwrap().len();
    assert!(
        trimmed_bytes < verbose_bytes,
        "trimmed ({trimmed_bytes}B) must be smaller than verbose ({verbose_bytes}B)"
    );
    let saved_pct = (verbose_bytes - trimmed_bytes) as f64 / verbose_bytes as f64 * 100.0;
    // Post-#859 floor — `tool_definitions_for_profile_verbose`
    // already strips `docs` (via `strip_docs_from_tools`) and the
    // recursive per-property description walker, so the only
    // additional savings the trimmed path delivers is
    // `wire_compact_descriptions` truncating each tool's
    // top-level `description` to the first sentence (typically
    // ~28 chars). That's ~5-10% of the verbose total; the 5%
    // gate flags a regression in the wire compactor itself. The
    // absolute token-budget ceiling is pinned separately by
    // `tests/c2_tool_docs_field.rs`.
    assert!(
        saved_pct >= 5.0,
        "trim should save >=5% of full-profile bytes via top-level description \
         compaction; got {saved_pct:.1}% (verbose={verbose_bytes}B, \
         trimmed={trimmed_bytes}B) — `wire_compact_descriptions` may be broken"
    );
}

#[test]
fn tool_definitions_include_check_duplicate() {
    let defs = tool_definitions();
    let tools = defs["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"memory_check_duplicate"));
}

#[test]
fn tool_definitions_include_entity_registry_tools() {
    let defs = tool_definitions();
    let tools = defs["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"memory_entity_register"));
    assert!(names.contains(&"memory_entity_get_by_alias"));
}

#[test]
fn tool_definitions_include_kg_timeline() {
    let defs = tool_definitions();
    let tools = defs["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"memory_kg_timeline"));
}

#[test]
fn tool_definitions_include_kg_invalidate() {
    let defs = tool_definitions();
    let tools = defs["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"memory_kg_invalidate"));
}

#[test]
fn tool_definitions_include_kg_query() {
    let defs = tool_definitions();
    let tools = defs["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"memory_kg_query"));
}

#[test]
fn tool_definitions_include_agent_register_and_list() {
    let defs = tool_definitions();
    let names: Vec<&str> = defs["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"memory_agent_register"));
    assert!(names.contains(&"memory_agent_list"));
}

#[test]
fn tool_definitions_include_notify_and_inbox() {
    // v0.6.0.0 agent-to-agent messaging primitive.
    let defs = tool_definitions();
    let names: Vec<&str> = defs["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"memory_notify"));
    assert!(names.contains(&"memory_inbox"));
}

#[test]
fn inbox_namespace_is_prefixed() {
    assert_eq!(crate::inbox_namespace("alice"), "_inbox/alice");
    assert_eq!(
        crate::inbox_namespace("ai:claude-opus-4.7"),
        "_inbox/ai:claude-opus-4.7"
    );
}

#[test]
fn tool_definitions_all_have_names() {
    let defs = tool_definitions();
    let tools = defs["tools"].as_array().unwrap();
    for tool in tools {
        assert!(tool["name"].as_str().unwrap().starts_with("memory_"));
    }
}

#[test]
fn tool_definitions_recall_has_toon_default() {
    // Post-D1.6 (#987) — the `format` field is `Option<String>` on
    // the schemars-derived `RecallRequest`, so `default` is `null`
    // (one of the documented allowed-diffs). The functional default
    // ("toon_compact" when the caller omits `format`) is enforced
    // at the handler boundary, not at the wire schema. We assert
    // the property still ships on the wire (clients discover it)
    // and that an enum constraint is present.
    let defs = tool_definitions();
    let tools = defs["tools"].as_array().unwrap();
    let recall = tools.iter().find(|t| t["name"] == "memory_recall").unwrap();
    let format_schema = &recall["inputSchema"]["properties"]["format"];
    assert!(format_schema.is_object(), "format schema must be present");
    // Either legacy ("toon_compact") or post-D1.6 (null) default
    // is acceptable per the D1.6 allowed-diffs catalog.
    let default = &format_schema["default"];
    assert!(
        default.is_null() || default.as_str() == Some("toon_compact"),
        "format default must be null (post-D1.6 Option<T>) or \"toon_compact\" (legacy); \
         got {default:?}"
    );
}

/// v0.7.0 (issue #518) — pin the `memory_recall` tool schema for
/// the new `session_default` boolean. Post-D1.6 (#987) the
/// schemars-derived schema emits `type: ["boolean","null"]` +
/// `default: null` for the `Option<bool>` request field
/// (allowed-diff per the D1.6 catalog). The handler-side
/// functional default remains `false`; the description must still
/// mention `[agents.defaults.recall_scope]` so clients discover
/// the splice contract through `tools/list`.
#[test]
fn tool_definitions_recall_advertises_session_default_issue_518() {
    let defs = tool_definitions();
    let tools = defs["tools"].as_array().unwrap();
    let recall = tools
        .iter()
        .find(|t| t["name"] == "memory_recall")
        .expect("memory_recall tool must be defined");
    let props = &recall["inputSchema"]["properties"];
    let session_default = &props["session_default"];
    // Accept either the legacy `"boolean"` form or the post-D1.6
    // nullable `["boolean","null"]` variant; both surface the
    // `boolean` discriminator.
    let session_default_type = &session_default["type"];
    let is_boolean = match session_default_type {
        serde_json::Value::String(s) => s == "boolean",
        serde_json::Value::Array(items) => items.iter().any(|v| v.as_str() == Some("boolean")),
        _ => false,
    };
    assert!(
        is_boolean,
        "session_default.type must contain `boolean`; got {session_default_type:?}"
    );
    // Default is `false` (legacy) or `null` (post-D1.6 Option<T>).
    let default = &session_default["default"];
    assert!(
        default.is_null() || default.as_bool() == Some(false),
        "session_default default must be null (post-D1.6) or false (legacy); got {default:?}"
    );
    assert!(
        session_default["description"]
            .as_str()
            .is_some_and(|d| d.contains("agents.defaults.recall_scope")),
        "session_default description must mention [agents.defaults.recall_scope] — got {session_default:?}"
    );
}
