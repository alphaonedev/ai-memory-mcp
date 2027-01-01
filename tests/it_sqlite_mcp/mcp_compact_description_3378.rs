// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #3378 — `tools/list` compacted descriptions must keep the verb-noun
//! gist. `compact_description` used a hard 32-byte cut that left labels
//! ending on a dangling `+` or preposition.
//!
//! Denied path (the 2026-09-02 MCP-sweep findings, re-verified on
//! `origin/chain/next` = 1709b0a7):
//! - `memory_quota_status` shipped `"Report per-agent +"`
//! - `memory_skill_compositional_context` shipped `"Skill body +"`
//!
//! Allowed path: those two keep `per-namespace` / `composes_with_reflections`,
//! and no compacted full-profile `tools/list` description ends on a
//! dangling last token (`+`, preposition, article, conjunction).

use ai_memory::mcp::tool_definitions_for_profile;
use ai_memory::profile::Profile;

const DANGLING_LAST_TOKENS: &[&str] = &[
    "+", "-", "/", "to", "for", "of", "with", "from", "a", "an", "the", "and", "or", "per", "by",
    "in", "on", "at", "as", "into", "onto", "between", "over", "under", "via", "vs",
];

fn last_token(s: &str) -> &str {
    let s = s.trim_end_matches(|c: char| {
        c.is_whitespace() || matches!(c, '.' | ';' | ',' | ':' | ')' | '(' | '—' | '-')
    });
    s.rsplit(|c: char| c.is_whitespace() || c == '—')
        .next()
        .unwrap_or("")
}

fn compacted_description(name: &str) -> String {
    let defs = tool_definitions_for_profile(&Profile::full());
    let tools = defs["tools"].as_array().expect("tools array");
    for tool in tools {
        if tool.get("name").and_then(|n| n.as_str()) != Some(name) {
            continue;
        }
        if let Some(desc) = tool.get("description").and_then(|d| d.as_str()) {
            return desc.to_string();
        }
    }
    panic!("missing tool {name} on tools/list")
}

#[test]
fn quota_status_does_not_end_on_plus_3378() {
    let got = compacted_description("memory_quota_status");
    assert_ne!(
        got, "Report per-agent +",
        "denied: 32-byte cut left memory_quota_status as 'Report per-agent +'"
    );
    assert!(
        !got.ends_with('+'),
        "denied: compacted quota description ends on '+': {got:?}"
    );
    assert!(
        got.contains("per-namespace"),
        "allowed: gist must keep per-namespace, got {got:?}"
    );
}

#[test]
fn skill_body_does_not_end_on_plus_3378() {
    let got = compacted_description("memory_skill_compositional_context");
    assert_ne!(
        got, "Skill body +",
        "denied: 32-byte cut left memory_skill_compositional_context as 'Skill body +'"
    );
    assert!(
        !got.ends_with('+'),
        "denied: compacted skill description ends on '+': {got:?}"
    );
    assert!(
        got.contains("composes_with_reflections"),
        "allowed: gist must keep composes_with_reflections, got {got:?}"
    );
}

#[test]
fn no_compacted_full_profile_description_ends_dangling_3378() {
    let defs = tool_definitions_for_profile(&Profile::full());
    let tools = defs["tools"].as_array().expect("tools array");
    let mut offenders: Vec<String> = Vec::new();
    for tool in tools {
        let name = tool
            .get("name")
            .and_then(|n| n.as_str())
            .unwrap_or("<unnamed>");
        let desc = tool
            .get("description")
            .and_then(|d| d.as_str())
            .unwrap_or("");
        let tok = last_token(desc);
        if DANGLING_LAST_TOKENS
            .iter()
            .any(|d| d.eq_ignore_ascii_case(tok))
        {
            offenders.push(format!("{name}: {desc:?}"));
        }
    }
    assert!(
        offenders.is_empty(),
        "compacted tools/list descriptions must not end on a dangling last token \
         (#3378):\n{}",
        offenders.join("\n")
    );
}

#[test]
fn forget_compact_does_not_keep_trailing_comma_3378() {
    let got = compacted_description("memory_forget");
    assert_ne!(
        got, "Bulk delete memories matching a pattern,",
        "denied: unit-1 word-walk left memory_forget ending on 'pattern,'"
    );
    assert!(
        !got.ends_with(',') && !got.ends_with(':'),
        "denied: compacted forget description kept trailing punctuation: {got:?}"
    );
    assert!(
        got.contains("pattern"),
        "allowed: gist must keep 'pattern', got {got:?}"
    );
}

#[test]
fn no_compacted_full_profile_description_ends_on_comma_or_colon_3378() {
    let defs = tool_definitions_for_profile(&Profile::full());
    let tools = defs["tools"].as_array().expect("tools array");
    let mut offenders: Vec<String> = Vec::new();
    for tool in tools {
        let name = tool
            .get("name")
            .and_then(|n| n.as_str())
            .unwrap_or("<unnamed>");
        let desc = tool
            .get("description")
            .and_then(|d| d.as_str())
            .unwrap_or("");
        if desc.ends_with(',') || desc.ends_with(':') {
            offenders.push(format!("{name}: {desc:?}"));
        }
    }
    assert!(
        offenders.is_empty(),
        "compacted tools/list descriptions must not end on ',' or ':' \
         (#3378 unit 2):\n{}",
        offenders.join("\n")
    );
}

#[test]
fn ordinary_tools_do_not_carry_uniform_capabilities_suffix_3378() {
    let defs = tool_definitions_for_profile(&Profile::full());
    let tools = defs["tools"].as_array().expect("tools array");
    let mut offenders: Vec<String> = Vec::new();
    for tool in tools {
        let name = tool
            .get("name")
            .and_then(|n| n.as_str())
            .unwrap_or("<unnamed>");
        if name == "memory_capabilities" {
            continue;
        }
        let desc = tool
            .get("description")
            .and_then(|d| d.as_str())
            .unwrap_or("");
        if desc.contains("See memory_capabilities") {
            offenders.push(format!("{name}: {desc:?}"));
        }
    }
    assert!(
        offenders.is_empty(),
        "ordinary tools/list descriptions must not carry a uniform \
         capabilities suffix (#3378 unit 3 ruling):\n{}",
        offenders.join("\n")
    );
}

#[test]
fn memory_capabilities_compact_is_the_verbose_pointer_3378() {
    let got = compacted_description("memory_capabilities");
    assert_eq!(
        got, "Discover runtime capabilities; full per-tool docs: verbose=true",
        "memory_capabilities compact must be the one-time verbose pointer"
    );
    assert_eq!(got.len(), 63, "specified label length, got {got:?}");
    assert!(
        got.len() <= 80,
        "capabilities compact bypasses compact_description so the ceiling \
         is COMPACT_DESCRIPTION_EXTEND_MAX, got len={} {got:?}",
        got.len()
    );
}

#[test]
fn every_registered_tool_compact_description_is_clean_and_balanced_qual_b3() {
    let defs = tool_definitions_for_profile(&Profile::full());
    let tools = defs["tools"].as_array().expect("tools array");
    assert!(!tools.is_empty(), "tool catalog must not be empty");

    let mut violations: Vec<String> = Vec::new();
    for tool in tools {
        let name = tool
            .get("name")
            .and_then(|n| n.as_str())
            .unwrap_or("<unnamed>");
        let desc = tool
            .get("description")
            .and_then(|d| d.as_str())
            .unwrap_or("");
        if desc.len() < 10 {
            violations.push(format!("{name}: too short ({desc:?})"));
        }
        if desc.len() > 80 {
            violations.push(format!("{name}: exceeds extend cap 80 ({desc:?})"));
        }
        let opens = desc.bytes().filter(|&b| b == b'(').count();
        let closes = desc.bytes().filter(|&b| b == b')').count();
        if opens != closes {
            violations.push(format!("{name}: unbalanced parentheses ({desc:?})"));
        }
        if desc.ends_with(',')
            || desc.ends_with(':')
            || desc.ends_with("...")
            || desc.ends_with('\u{2026}')
        {
            violations.push(format!("{name}: trailing punctuation/ellipsis ({desc:?})"));
        }
        let tok = last_token(desc);
        if DANGLING_LAST_TOKENS
            .iter()
            .any(|d| d.eq_ignore_ascii_case(tok))
        {
            violations.push(format!("{name}: ends dangling ({desc:?})"));
        }
    }
    assert!(
        violations.is_empty(),
        "QUAL-B3 compact description violations:\n{}",
        violations.join("\n")
    );

    assert_eq!(
        compacted_description("memory_check_agent_action"),
        "Check action vs governance_rules (#691)"
    );
    assert_eq!(
        compacted_description("memory_entity_register"),
        "Register an entity"
    );
    assert_eq!(
        compacted_description("memory_promote"),
        "Promote a memory to long"
    );
    assert_eq!(
        compacted_description("memory_archive_stats"),
        "Show archive statistics"
    );
    assert_eq!(
        compacted_description("memory_skill_retire"),
        "Retire (hide + block re-register) or unretire a skill lineage"
    );
}
