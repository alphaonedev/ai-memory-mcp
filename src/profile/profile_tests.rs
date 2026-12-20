// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

// ---------- Family ----------

#[test]
fn family_all_has_eight_entries() {
    assert_eq!(Family::all().len(), 8);
}

#[test]
fn family_tool_names_cover_registry_all() {
    // Cross-module SSOT invariant (no magic number): the union of
    // every family's `tool_names` slice must be exactly the
    // canonical registry set `tool_names::ALL`. Both sides are
    // hand-maintained name lists in different modules; pinning
    // their lengths against each other catches a tool added to one
    // side but not the other. The aggregate `--profile full` count
    // is whatever this union holds — it is never asserted as a
    // literal anywhere.
    let family_total: usize = Family::all().iter().map(|f| f.tool_names().len()).sum();
    assert_eq!(
        family_total,
        crate::mcp::registry::tool_names::ALL.len(),
        "per-family tool_names slices must cover exactly the registry ALL set; \
         a tool was added to one side but not the other"
    );
}

#[test]
fn family_from_str_lowercase_canonical() {
    assert_eq!(Family::from_str("core").unwrap(), Family::Core);
    assert_eq!(Family::from_str("meta").unwrap(), Family::Meta);
    assert_eq!(Family::from_str("graph").unwrap(), Family::Graph);
}

#[test]
fn family_from_str_rejects_mixed_case() {
    assert!(matches!(
        Family::from_str("Core"),
        Err(ProfileParseError::CaseMismatch(_))
    ));
    assert!(matches!(
        Family::from_str("CORE"),
        Err(ProfileParseError::CaseMismatch(_))
    ));
}

#[test]
fn family_from_str_unknown_returns_diagnostic() {
    let err = Family::from_str("xyz").unwrap_err();
    match err {
        ProfileParseError::UnknownFamily(s) => assert_eq!(s, "xyz"),
        _ => panic!("expected UnknownFamily, got {err:?}"),
    }
}

// ---------- Profile named ----------

#[test]
fn profile_core_loads_only_core_family() {
    let p = Profile::core();
    // Core advertises exactly the Core family's tools — derived
    // from the SSOT slice, never a literal.
    assert_eq!(p.expected_tool_count(), Family::Core.tool_names().len());
    assert!(p.includes(Family::Core));
    // meta is NOT in core's family list — `memory_capabilities`
    // is bootstrapped separately as always-on per RFC S27. The
    // other meta tools (agent_register/list/session_start/stats)
    // are NOT advertised by the core profile.
    assert!(!p.includes(Family::Meta));
    assert!(!p.includes(Family::Lifecycle));
}

#[test]
fn profile_graph_loads_core_plus_graph() {
    let p = Profile::graph();
    // Graph = Core + Graph families; count derived from the SSOT
    // slices so the v0.7 surface additions can't drift this test.
    assert_eq!(
        p.expected_tool_count(),
        Family::Core.tool_names().len() + Family::Graph.tool_names().len()
    );
    assert!(p.includes(Family::Graph));
}

#[test]
fn profile_admin_loads_core_lifecycle_governance() {
    let p = Profile::admin();
    // admin = Core + Lifecycle + Governance families; count derived
    // from the SSOT slices. Graph isn't in admin, and the #1389 L4
    // memory_capture_turn addition to Lifecycle flows through
    // automatically rather than needing a literal bump here.
    assert_eq!(
        p.expected_tool_count(),
        Family::Core.tool_names().len()
            + Family::Lifecycle.tool_names().len()
            + Family::Governance.tool_names().len()
    );
}

#[test]
fn profile_power_loads_core_plus_power() {
    let p = Profile::power();
    // Power = Core + Power families; count derived from the SSOT
    // slices so every Power-family addition flows through here
    // without a literal bump.
    assert_eq!(
        p.expected_tool_count(),
        Family::Core.tool_names().len() + Family::Power.tool_names().len()
    );
}

#[test]
fn profile_full_matches_registry_all() {
    let p = Profile::full();
    // `--profile full` advertises every family. Its count is the
    // canonical registry set `tool_names::ALL` — anchored on the
    // SSOT, never a literal. This is the test that the #1389 L4
    // memory_capture_turn addition flows through automatically.
    assert_eq!(
        p.expected_tool_count(),
        crate::mcp::registry::tool_names::ALL.len()
    );

    // The `power` profile is Core + Power; same SSOT derivation.
    assert_eq!(
        Profile::power().expected_tool_count(),
        Family::Core.tool_names().len() + Family::Power.tool_names().len()
    );
}

// ---------- Profile::parse ----------

#[test]
fn parse_empty_returns_core() {
    assert_eq!(Profile::parse("").unwrap(), Profile::core());
    assert_eq!(Profile::parse("   ").unwrap(), Profile::core());
}

#[test]
fn parse_named_profiles() {
    assert_eq!(Profile::parse("core").unwrap(), Profile::core());
    assert_eq!(Profile::parse("graph").unwrap(), Profile::graph());
    assert_eq!(Profile::parse("admin").unwrap(), Profile::admin());
    assert_eq!(Profile::parse("power").unwrap(), Profile::power());
    assert_eq!(Profile::parse("full").unwrap(), Profile::full());
}

#[test]
fn parse_custom_comma_list_dedup() {
    // `core,graph` → Core + Graph families. Meta is NOT included —
    // `memory_capabilities` is always-on bootstrapped outside the
    // family map (v0.6.4-002). Count derived from the SSOT slices.
    let p = Profile::parse("core,graph").unwrap();
    assert!(p.includes(Family::Core));
    assert!(!p.includes(Family::Meta));
    assert!(p.includes(Family::Graph));
    assert_eq!(
        p.expected_tool_count(),
        Family::Core.tool_names().len() + Family::Graph.tool_names().len()
    );
}

#[test]
fn parse_custom_dedupes_repeated_token() {
    let p = Profile::parse("core,core").unwrap();
    assert_eq!(p, Profile::core());
}

#[test]
fn parse_custom_with_full_subsumes() {
    let p = Profile::parse("graph,full").unwrap();
    assert_eq!(p, Profile::full());
}

#[test]
fn parse_custom_implicitly_includes_core() {
    // Asking for just `archive` should still load core because
    // there is no legitimate profile smaller than the 7 core tools at v0.7.0.
    let p = Profile::parse("archive").unwrap();
    assert!(p.includes(Family::Core));
    assert!(p.includes(Family::Archive));
}

#[test]
fn parse_custom_unknown_family_errors() {
    let err = Profile::parse("core,xyz").unwrap_err();
    match err {
        ProfileParseError::UnknownFamily(s) => assert_eq!(s, "xyz"),
        _ => panic!("expected UnknownFamily, got {err:?}"),
    }
}

#[test]
fn parse_rejects_mixed_case() {
    assert!(matches!(
        Profile::parse("Core"),
        Err(ProfileParseError::CaseMismatch(_))
    ));
    assert!(matches!(
        Profile::parse("core,Graph"),
        Err(ProfileParseError::CaseMismatch(_))
    ));
}

#[test]
fn parse_skips_whitespace_only_tokens() {
    // `core, ,graph` should resolve to graph not error.
    let p = Profile::parse("core, ,graph").unwrap();
    assert_eq!(p, Profile::graph());
}

#[test]
fn parse_order_independence() {
    // `graph,core` resolves identically to `core,graph`.
    let a = Profile::parse("core,graph").unwrap();
    let b = Profile::parse("graph,core").unwrap();
    assert_eq!(a, b);
}

#[test]
fn parse_diagnostic_error_lists_valid_options() {
    let err = Profile::parse("xyz").unwrap_err();
    let msg = err.to_string();
    // The diagnostic must mention the valid profiles and families
    // so a confused operator can self-correct.
    assert!(msg.contains("core"));
    assert!(msg.contains("graph"));
    assert!(msg.contains("full"));
    assert!(msg.contains("xyz"));
}

#[test]
fn default_is_core() {
    assert_eq!(Profile::default(), Profile::core());
}

// ---------- Tool name → family / loads ----------

#[test]
fn family_for_tool_resolves_every_baseline_name() {
    // Source-anchored at crate::mcp::registry::tool_definitions() — if any
    // tool here is missing from `for_tool`, the family map is
    // out of sync and `--profile <family>` would silently miss it.
    let baseline = [
        // core
        "memory_store",
        "memory_recall",
        "memory_list",
        "memory_get",
        "memory_search",
        // core (v0.7 B1 addition)
        "memory_load_family",
        // core (v0.7 B2 addition)
        "memory_smart_load",
        // lifecycle
        "memory_update",
        "memory_delete",
        "memory_forget",
        "memory_gc",
        "memory_promote",
        // graph
        "memory_kg_query",
        "memory_kg_timeline",
        "memory_kg_invalidate",
        "memory_link",
        "memory_get_links",
        "memory_entity_register",
        "memory_entity_get_by_alias",
        "memory_get_taxonomy",
        // graph (v0.7.0 I4 addition)
        "memory_replay",
        // graph (v0.7 H4 addition)
        "memory_verify",
        // graph (v0.7 J7 addition)
        "memory_find_paths",
        // governance
        "memory_pending_list",
        "memory_pending_approve",
        "memory_pending_reject",
        "memory_namespace_set_standard",
        "memory_namespace_get_standard",
        "memory_namespace_clear_standard",
        "memory_subscribe",
        "memory_unsubscribe",
        // power
        "memory_consolidate",
        "memory_detect_contradiction",
        "memory_check_duplicate",
        "memory_auto_tag",
        "memory_expand_query",
        "memory_inbox",
        // power (v0.7 K7 additions — subscription reliability)
        "memory_subscription_replay",
        "memory_subscription_dlq_list",
        // power (v0.7 K8 addition — per-agent quota status)
        "memory_quota_status",
        // power (v0.7.0 Task 4/8 — substrate-native reflection primitive)
        "memory_reflect",
        // meta
        "memory_capabilities",
        "memory_agent_register",
        "memory_agent_list",
        "memory_session_start",
        "memory_stats",
        // archive
        "memory_archive_list",
        "memory_archive_purge",
        "memory_archive_restore",
        "memory_archive_stats",
        // other
        "memory_list_subscriptions",
        "memory_notify",
        // other (v0.7.0 L1-5 — Agent Skills substrate)
        "memory_skill_register",
        "memory_skill_list",
        "memory_skill_get",
        "memory_skill_resource",
        "memory_skill_export",
        // other (#2024 — operator-authorized skill retire/unretire)
        "memory_skill_retire",
        // other (#2024 — hard-delete/purge, retire-first gated)
        "memory_skill_delete",
        // other (v0.7.0 L2-6 — issue #671: reflections become skills)
        "memory_skill_promote_from_reflection",
        // v0.7.0 L2-7 (issue #672) — reflection-skill composition.
        "memory_skill_compositional_context",
        // v0.7.0 QW-1 — file-backed reflection chain export (Family::Power).
        "memory_export_reflection",
        // v0.7.0 QW-3 follow-up — context-offload substrate (Family::Power).
        "memory_offload",
        "memory_deref",
        // v0.7.0 WT-1-C (curator-pass atomisation) — Family::Power.
        "memory_atomise",
        // v0.7.0 Form 3 (#756) — multi-step ingest orchestrator.
        "memory_ingest_multistep",
        // v0.7.0 Form 5 (issue #758) — calibration sweep over the
        // shadow-mode observation table (Family::Power).
        "memory_calibrate_confidence",
        // v0.7.0 (issues #224 + #311) — Phase 3 Memory Sharing &
        // Sync RFC pulled forward per operator directive
        // `28860423-d12c-4959-bc8b-8fa9a94a33d9`.
        "memory_share",
    ];
    assert_eq!(
        baseline.len(),
        68,
        "baseline list = 43 (v0.6.3.1) + 1 (v0.7.0 I4 memory_replay) + \
         1 (v0.7 H4 memory_verify) + 1 (v0.7 B1 memory_load_family) + \
         1 (v0.7 B2 memory_smart_load) + \
         2 (v0.7 K7 memory_subscription_replay + memory_subscription_dlq_list) + \
         1 (v0.7 J7 memory_find_paths) + 1 (v0.7 K8 memory_quota_status) + \
         1 (v0.7.0 Task 4/8 memory_reflect) + \
         5 (v0.7.0 L1-5 skill tools) + \
         1 (v0.7.0 L2-6 memory_skill_promote_from_reflection) + \
         1 (v0.7.0 L2-7 memory_skill_compositional_context) + \
         1 (v0.7.0 QW-1 memory_export_reflection) + \
         2 (v0.7.0 QW-3 follow-up memory_offload + memory_deref) + \
         1 (v0.7.0 WT-1-C memory_atomise) + \
         1 (v0.7.0 Form 3 memory_ingest_multistep) + \
         1 (v0.7.0 Form 5 memory_calibrate_confidence) + \
         1 (v0.7.0 issues #224 + #311 memory_share) + \
         2 (#2024 memory_skill_retire + memory_skill_delete) = 68"
    );
    for name in baseline {
        assert!(
            Family::for_tool(name).is_some(),
            "Family::for_tool({name}) returned None — update the family map"
        );
    }
}

#[test]
fn family_for_tool_returns_none_for_unknown() {
    assert!(Family::for_tool("memory_does_not_exist").is_none());
    assert!(Family::for_tool("").is_none());
}

#[test]
fn loads_includes_core_tools_under_core_profile() {
    let p = Profile::core();
    assert!(p.loads("memory_store"));
    assert!(p.loads("memory_recall"));
    assert!(!p.loads("memory_kg_query"));
    // memory_capabilities is always-on bootstrap.
    assert!(p.loads("memory_capabilities"));
}

#[test]
fn loads_full_profile_includes_every_tool() {
    let p = Profile::full();
    // Every tool in the baseline must load under full.
    for name in [
        "memory_store",
        "memory_kg_query",
        "memory_consolidate",
        "memory_archive_list",
        "memory_notify",
        "memory_capabilities",
    ] {
        assert!(p.loads(name), "full profile should load {name}");
    }
}

#[test]
fn loads_unknown_tool_returns_false() {
    let p = Profile::full();
    assert!(!p.loads("memory_does_not_exist"));
}

#[test]
fn always_on_tools_loaded_in_every_profile() {
    for p in [
        Profile::core(),
        Profile::graph(),
        Profile::admin(),
        Profile::power(),
        Profile::full(),
    ] {
        for name in ALWAYS_ON_TOOLS {
            assert!(p.loads(name), "{name} must load in every profile");
        }
    }
}

/// #7276 — SSOT gate: a `N tools` total written in a doc comment of
/// this file must equal a count the code itself computes (a family's
/// `tool_names().len()` or a profile's `expected_tool_count()`), so
/// prose such as "from 43 tools (full) to 5 (core)" cannot rot.
#[test]
fn doc_comment_tool_totals_match_ssot_7276() {
    let mut allowed: Vec<usize> = Family::all().iter().map(|f| f.tool_names().len()).collect();
    for p in [
        Profile::core(),
        Profile::graph(),
        Profile::admin(),
        Profile::power(),
        Profile::full(),
    ] {
        allowed.push(p.expected_tool_count());
    }
    // Production halves only: tests quote stale totals on purpose.
    let mut stale: Vec<String> = Vec::new();
    let profile_names = ["core", "graph", "admin", "power", "full"];
    for (path, src) in [
        ("src/profile.rs", include_str!("../profile.rs")),
        ("src/profile/tool_tables.rs", include_str!("tool_tables.rs")),
    ] {
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        for (idx, line) in prod.lines().enumerate() {
            let t = line.trim_start();
            if !(t.starts_with("//!") || t.starts_with("///")) {
                continue;
            }
            let words: Vec<&str> = t.split_whitespace().collect();
            let bare = |w: &str| {
                w.trim_matches(|c: char| !c.is_ascii_alphanumeric())
                    .to_owned()
            };
            for (i, word) in words.iter().enumerate() {
                // A total is `N tools`, or a number tied to a profile name:
                // `N (core)` (the #7276 drifted form) or `**N** at core`.
                let next = words.get(i + 1).map_or_else(String::new, |w| bare(w));
                let after = words.get(i + 2).map_or_else(String::new, |w| bare(w));
                let tied = words.get(i + 1).is_some_and(|w| w.starts_with("tools"))
                    || profile_names.contains(&next.as_str())
                    || (next == "at" && profile_names.contains(&after.as_str()));
                let num = bare(word);
                if !tied || num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                if let Ok(n) = num.parse::<usize>()
                    && !allowed.contains(&n)
                {
                    let profile = if next == "at" { &after } else { &next };
                    stale.push(format!("{path}:{}: `{n}` tied to `{profile}`", idx + 1));
                }
            }
        }
    }
    assert!(
        stale.is_empty(),
        "doc comments carry tool totals that match no Family/Profile count {allowed:?}: {stale:?}"
    );
}
