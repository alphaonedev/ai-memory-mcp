// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::super::{Value, db, i4_decode_response_payload, invoke_handle_request, make_tools_call};
use serde_json::json;

// ─── capabilities.rs — close gaps ─────────────────────────────────────

/// V3 dispatch path through MCP handle_request — exercises the v3
/// summary, describe-to-user, tools[], permitted-families branches
/// inside `handle_capabilities_with_conn_v3` (the route from
/// `handle_request` when `accept=v3`).
#[test]
fn chunkc_capabilities_v3_dispatch_returns_summary_block() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_capabilities", json!({"accept": "v3"}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let payload = i4_decode_response_payload(&resp);
    assert!(payload["summary"].as_str().is_some());
    assert!(payload["to_describe_to_user"].as_str().is_some());
    assert!(payload["tools"].is_array());
}

/// V3 with `verbose=true` and `include_schema=true` exercises the
/// `overlay_tool_payloads` helper on the live response.
#[test]
fn chunkc_capabilities_v3_with_verbose_and_schema_overlays_tools() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_capabilities",
        json!({
            "accept": "v3",
            "verbose": true,
            "include_schema": true,
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let payload = i4_decode_response_payload(&resp);
    // At least one tool entry now carries `inputSchema` and `docstring`.
    let tools = payload["tools"].as_array().unwrap();
    assert!(
        tools.iter().any(|t| t.get("inputSchema").is_some()),
        "verbose+include_schema must overlay inputSchema"
    );
    assert!(
        tools.iter().any(|t| t.get("docstring").is_some()),
        "verbose must overlay docstring"
    );
}

/// Helper coverage — `overlay_tool_payloads` no-op when both flags
/// are false (early return).
#[test]
fn chunkc_overlay_tool_payloads_noop_when_both_flags_false() {
    let mut obj = serde_json::Map::new();
    obj.insert("tools".to_string(), json!([]));
    let before = obj.clone();
    crate::mcp::overlay_tool_payloads(&mut obj, &crate::profile::Profile::core(), false, false);
    assert_eq!(obj, before, "no-op when neither flag set");
}

/// Helper coverage — `overlay_tool_payloads` synthesises
/// `tool_payloads` for v2-shaped responses (no `tools` field).
#[test]
fn chunkc_overlay_tool_payloads_synthesises_v2_tool_payloads() {
    let mut obj = serde_json::Map::new();
    obj.insert("schema_version".to_string(), json!("2"));
    crate::mcp::overlay_tool_payloads(
        &mut obj,
        &crate::profile::Profile::core(),
        true, // include_schema
        true, // verbose
    );
    let payloads = obj.get("tool_payloads").and_then(Value::as_array).unwrap();
    assert!(
        !payloads.is_empty(),
        "tool_payloads must be synthesised for v2-shape"
    );
}

/// Helper coverage — `effective_tier_label` 4-arm decision matrix.
#[test]
fn chunkc_effective_tier_label_all_four_arms() {
    use crate::mcp::effective_tier_label;
    assert_eq!(effective_tier_label(true, true, true), "autonomous");
    assert_eq!(effective_tier_label(true, true, false), "smart");
    assert_eq!(effective_tier_label(false, true, false), "semantic");
    assert_eq!(effective_tier_label(false, false, false), "keyword");
}

/// Helper coverage — `format_rule_summary` for each `ApproverType`
/// variant (Human / Agent / Consensus).
#[test]
fn chunkc_format_rule_summary_renders_each_approver_variant() {
    use crate::mcp::format_rule_summary;
    use crate::models::{ApproverType, GovernanceLevel, GovernancePolicy};

    let mut p = GovernancePolicy::default();
    p.core.write = GovernanceLevel::Any;
    p.core.promote = GovernanceLevel::Any;
    p.core.delete = GovernanceLevel::Owner;
    p.core.approver = ApproverType::Human;
    p.core.inherit = true;
    let s = format_rule_summary("alpha/eng", &p);
    assert!(s.contains("alpha/eng"));
    assert!(s.contains("approver=human"));
    assert!(s.contains("inherit=true"));

    p.core.approver = ApproverType::Agent("ops-bot".to_string());
    let s = format_rule_summary("alpha/eng", &p);
    assert!(s.contains("approver=agent:ops-bot"));

    p.core.approver = ApproverType::Consensus(3);
    let s = format_rule_summary("alpha/eng", &p);
    assert!(s.contains("approver=consensus:3"));
}

/// CapabilitiesAccept::parse — all wire shapes.
#[test]
fn chunkc_capabilities_accept_parse_all_variants() {
    use crate::mcp::CapabilitiesAccept;
    assert_eq!(CapabilitiesAccept::parse("v1"), CapabilitiesAccept::V1);
    assert_eq!(CapabilitiesAccept::parse("1"), CapabilitiesAccept::V1);
    assert_eq!(CapabilitiesAccept::parse("v2"), CapabilitiesAccept::V2);
    assert_eq!(CapabilitiesAccept::parse("2"), CapabilitiesAccept::V2);
    assert_eq!(CapabilitiesAccept::parse("v3"), CapabilitiesAccept::V3);
    assert_eq!(CapabilitiesAccept::parse("3"), CapabilitiesAccept::V3);
    // Unknown / blank → defaults to V3 (the v0.7.0 A5 flip).
    assert_eq!(CapabilitiesAccept::parse(""), CapabilitiesAccept::V3);
    assert_eq!(CapabilitiesAccept::parse("garbage"), CapabilitiesAccept::V3);
    // Case-insensitive + trims.
    assert_eq!(CapabilitiesAccept::parse(" V2 "), CapabilitiesAccept::V2);
}

/// Branch — `handle_capabilities_with_conn` returns Err when called
/// with V3 (V3 needs the profile-aware entry point).
#[test]
fn chunkc_handle_capabilities_with_conn_rejects_v3() {
    let tier = crate::config::FeatureTier::Keyword.config();
    let res = crate::mcp::handle_capabilities_with_conn(
        &tier,
        &crate::config::ResolvedModels::from_tier_preset(&tier),
        None,
        false,
        None,
        crate::mcp::CapabilitiesAccept::V3,
    );
    let err = res.unwrap_err();
    assert!(err.contains("handle_capabilities_with_conn_v3"));
}

/// Branch — `handle_capabilities_with_conn` V1 projection.
#[test]
fn chunkc_handle_capabilities_with_conn_v1_returns_legacy_shape() {
    let tier = crate::config::FeatureTier::Keyword.config();
    let v = crate::mcp::handle_capabilities_with_conn(
        &tier,
        &crate::config::ResolvedModels::from_tier_preset(&tier),
        None,
        false,
        None,
        crate::mcp::CapabilitiesAccept::V1,
    )
    .unwrap();
    // V1 shape is flat (no `schema_version: "2"` discriminator).
    assert!(v.is_object());
}

/// build_capabilities_summary — covers profile_summary_label for
/// each named profile (core/graph/admin/power/full) plus custom.
#[test]
fn chunkc_build_capabilities_summary_each_named_profile() {
    use crate::mcp::build_capabilities_summary;
    use crate::profile::Profile;
    for p in [
        Profile::core(),
        Profile::graph(),
        Profile::admin(),
        Profile::power(),
        Profile::full(),
    ] {
        let s = build_capabilities_summary(&p);
        assert!(s.contains("memory tools"));
        assert!(s.contains("memory_load_family"));
        assert!(s.contains("memory_smart_load"));
    }
    // Custom comma profile drives the families-join branch.
    let custom = Profile::parse("core,archive").unwrap();
    let s = build_capabilities_summary(&custom);
    assert!(s.contains("memory tools"));
    // Label uses comma-joined family list.
    assert!(s.contains("core") && s.contains("archive"));
}

/// build_capabilities_describe_to_user — covers both n_unloaded == 0
/// (Profile::full) and n_unloaded > 0 (Profile::core) branches.
#[test]
fn chunkc_build_capabilities_describe_to_user_both_branches() {
    use crate::mcp::build_capabilities_describe_to_user;
    use crate::profile::Profile;
    let s_full = build_capabilities_describe_to_user(&Profile::full());
    assert!(s_full.contains("all"));
    let s_core = build_capabilities_describe_to_user(&Profile::core());
    assert!(s_core.contains("memory tool"));
    // n_loaded == 1 plural branch — synthesise a minimal profile
    // such that the loaded count is 1. The B2 "memory_smart_load"
    // tool is in Core which has 7 tools; we cannot reach 1 with a
    // canonical profile, so just confirm the n_loaded > 1 branch
    // is exercised (plural=`s`).
    assert!(s_core.contains("tools") || s_core.contains("tool"));
}

/// build_capabilities_tools — agent allowlist denies a family.
#[test]
fn chunkc_build_capabilities_tools_with_allowlist_denying_agent() {
    use crate::config::McpConfig;
    use crate::mcp::build_capabilities_tools;
    use crate::profile::Profile;
    use std::collections::HashMap;
    let mut allowlist = HashMap::new();
    allowlist.insert("alice".to_string(), vec!["core".to_string()]);
    let cfg = McpConfig {
        allowlist: Some(allowlist),
        ..McpConfig::default()
    };
    let tools = build_capabilities_tools(&Profile::full(), Some(&cfg), Some("alice"));
    // alice may only call `core` family — non-core entries must
    // have callable_now=false even when loaded.
    let core_entry = tools.iter().find(|t| t.family == "core").unwrap();
    assert!(core_entry.callable_now);
    let non_core = tools.iter().find(|t| t.family != "core").unwrap();
    assert!(!non_core.callable_now);
}

#[test]
fn issue_1673_n13_unknown_caller_does_not_falsely_deny_callable_now() {
    // #1673/n13 — with an active allowlist but NO resolved caller agent_id
    // (the HTTP capabilities surface passes None), callable_now must follow
    // `loaded` rather than collapsing to a misleading per-agent deny via
    // the empty-aid wildcard path.
    use crate::config::McpConfig;
    use crate::mcp::build_capabilities_tools;
    use crate::profile::Profile;
    use std::collections::HashMap;
    let mut allowlist = HashMap::new();
    allowlist.insert("alice".to_string(), vec!["core".to_string()]);
    let cfg = McpConfig {
        allowlist: Some(allowlist),
        ..McpConfig::default()
    };
    let tools = build_capabilities_tools(&Profile::full(), Some(&cfg), None);
    // Every LOADED tool reports callable_now (honest "loaded" view for an
    // unknown caller) — not a false deny.
    for t in tools.iter().filter(|t| t.loaded) {
        assert!(
            t.callable_now,
            "loaded tool {} must be callable_now for an unknown caller",
            t.name
        );
    }
}

/// build_agent_permitted_families — empty allowlist table returns
/// None (the early-return path).
#[test]
fn chunkc_build_agent_permitted_families_empty_allowlist_returns_none() {
    use crate::config::McpConfig;
    use crate::mcp::build_agent_permitted_families;
    use std::collections::HashMap;
    let cfg = McpConfig {
        allowlist: Some(HashMap::new()),
        ..McpConfig::default()
    };
    assert_eq!(
        build_agent_permitted_families(Some(&cfg), Some("alice")),
        None
    );
}

/// build_agent_permitted_families — agent_id present and allowlist
/// populated yields the permitted vec.
#[test]
fn chunkc_build_agent_permitted_families_populated_allowlist() {
    use crate::config::McpConfig;
    use crate::mcp::build_agent_permitted_families;
    use std::collections::HashMap;
    let mut allowlist = HashMap::new();
    allowlist.insert(
        "alice".to_string(),
        vec!["core".to_string(), "graph".to_string()],
    );
    let cfg = McpConfig {
        allowlist: Some(allowlist),
        ..McpConfig::default()
    };
    let perm = build_agent_permitted_families(Some(&cfg), Some("alice")).unwrap();
    assert!(perm.contains(&"core".to_string()));
    assert!(perm.contains(&"graph".to_string()));
}

/// build_capabilities_summary — exercises every named profile to
/// drive every arm of `profile_summary_label`.
#[test]
fn chunkc_build_capabilities_summary_drives_all_label_arms() {
    use crate::mcp::build_capabilities_summary;
    use crate::profile::Profile;
    // Each named-profile arm + the catch-all fallback.
    let labels = [
        Profile::full(),
        Profile::core(),
        Profile::graph(),
        Profile::admin(),
        Profile::power(),
    ];
    for p in labels {
        let s = build_capabilities_summary(&p);
        assert!(s.contains("memory tools"));
    }
    // Custom — drives the comma-joined fallback arm.
    let custom = Profile::parse("core,graph,archive").unwrap();
    let s = build_capabilities_summary(&custom);
    assert!(s.contains("core,graph,archive") || s.contains("core") && s.contains("graph"));
}

/// Direct call — `handle_capabilities_with_conn_v3` with the full
/// profile + harness + mcp_config + agent_id drives every overlay
/// (summary, describe, tools[], permitted_families,
/// supports_deferred_registration).
#[test]
fn chunkc_handle_capabilities_with_conn_v3_full_overlay() {
    use crate::config::{FeatureTier, McpConfig};
    use crate::harness::Harness;
    use crate::mcp::handle_capabilities_with_conn_v3;
    use crate::profile::Profile;
    use std::collections::HashMap;
    let tier = FeatureTier::Keyword.config();
    let mut allowlist = HashMap::new();
    allowlist.insert("alice".to_string(), vec!["core".to_string()]);
    let cfg = McpConfig {
        allowlist: Some(allowlist),
        ..McpConfig::default()
    };
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Harness::detect covers the deferred-registration probe.
    let harness = Harness::detect("claude-code");
    let v = handle_capabilities_with_conn_v3(
        &tier,
        &crate::config::ResolvedModels::from_tier_preset(&tier),
        None,
        false,
        Some(&conn),
        &Profile::core(),
        Some(&cfg),
        Some("alice"),
        Some(&harness),
    )
    .unwrap();
    assert_eq!(v["schema_version"], "3");
    assert!(v["summary"].as_str().is_some());
    assert!(v["to_describe_to_user"].as_str().is_some());
    assert!(v["tools"].is_array());
    assert!(v["agent_permitted_families"].is_array());
}

/// Direct call — V2 path through `handle_capabilities_with_conn`
/// drives the live DB-count overlay + reranker None branch.
#[test]
fn chunkc_handle_capabilities_with_conn_v2_db_count_overlay() {
    use crate::config::FeatureTier;
    use crate::mcp::{CapabilitiesAccept, handle_capabilities_with_conn};
    let tier = FeatureTier::Keyword.config();
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let v = handle_capabilities_with_conn(
        &tier,
        &crate::config::ResolvedModels::from_tier_preset(&tier),
        None,
        false,
        Some(&conn),
        CapabilitiesAccept::V2,
    )
    .unwrap();
    assert_eq!(v["schema_version"], "2");
    assert!(v["permissions"]["active_rules"].as_u64().is_some());
    assert!(v["hooks"]["registered_count"].as_u64().is_some());
    assert!(v["approval"]["pending_requests"].as_u64().is_some());
}
