// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use ai_memory::mcp::tool_sizes::*;
use ai_memory::sizes::*;

/// CI gate per v0.6.4-005 acceptance criteria. If any tool's schema
/// crosses 1500 tokens, the whole build fails. The number is roughly
/// 2.5× today's largest tool (`memory_store` at ~620 tokens) so we have
/// runway, but not so much runway that a 3× regression slips through.
#[test]
fn no_tool_exceeds_1500_tokens() {
    let max = tool_sizes_under_ci_gate();
    assert!(
        max <= 1500,
        "v0.6.4-005 CI gate: largest tool schema is {max} tokens (limit: 1500). \
         Inspect `cargo run -- doctor --tokens --raw-table` to find the offender."
    );
}

/// Sanity: the table must be populated. Catches accidental empty
/// `tool_definitions()` regressions that would silently hide other
/// failures.
#[test]
fn table_entry_count_matches_full_profile() {
    // v0.7.0 refactor PR-2 (#793) — tool-count SSOT. Anchor the
    // assertion on `Profile::full().expected_tool_count()` (derived
    // from the per-Family `tool_names` slices) rather than a
    // hardcoded literal, so adding a new MCP tool touches ONE site
    // (the family slice) instead of N assertions across the
    // codebase.
    let n = tool_sizes().len();
    let expected = ai_memory::profile::Profile::full().expected_tool_count();
    assert_eq!(
        n, expected,
        "tool_sizes() must hold exactly {expected} tools (the full-profile \
         SSOT count); got {n}. If these diverge, a tool was added to one \
         surface but not the other."
    );
}

/// Every tool should have non-zero name + schema costs. Zero would
/// mean either an empty schema or a tokenizer wiring break.
#[test]
fn every_tool_has_nonzero_cost() {
    for t in tool_sizes() {
        assert!(t.schema_tokens > 0, "tool {} schema_tokens = 0", t.name);
        assert!(t.name_tokens > 0, "tool {} name_tokens = 0", t.name);
    }
}

/// Full-profile total cost — measured against `cl100k_base` (the
/// tokenizer Claude / GPT actually use for input accounting).
///
/// **Truthfulness note (v0.6.4-005, 2026-05-04):** the v0.6.4 RFC
/// claimed ~25,800 tokens for the full surface, derived from "~600
/// tokens/tool × 43" measured against `MiniLM`. `MiniLM` is a sentence-
/// embedding vocabulary (~30K tokens) that systematically over-counts
/// JSON by ~4× vs. `cl100k_base` (100K-token chat-completion BPE).
/// The actual measured cost in `cl100k_base` is ~6,000 tokens for
/// the full surface — still material, still worth the v0.6.4 ship,
/// but the public claims need a 4× downward correction (tracked in
/// v0.6.4-014 + v0.6.4-015 docs work).
///
/// **v0.7 C2 update (2026-05-06):** the canonical
/// `tool_definitions()` now carries an additional per-tool `docs`
/// field (long-form description + examples) that the bare
/// `tools/list` payload strips before transmission. The numbers
/// in this table reflect the **source of truth** (verbose +
/// short), not the wire payload. The bare-wire C5 budget is
/// pinned separately at ≤ 3500 tokens by
/// `tests/c2_tool_docs_field.rs::c2_tools_list_token_budget_is_under_post_859_ceiling`.
/// The savings *percentage* from `core` is unchanged; the
/// always-on payload is now ~85% smaller than the source.
#[test]
fn full_profile_total_in_honest_measured_range() {
    let total = full_profile_total_tokens();
    // **v0.7.0 #829 update.** Prior bound was 5K..=16K to soak the
    // multi-paragraph `docs` prose that every tool carried. After
    // the #829 trim every `docs` field is a single condensed
    // sentence with issue refs + tier annotations preserved.
    //
    // **v0.7.0 #987 update.** D1.6 collapsed `tool_definitions()`
    // to iterate over per-tool `McpTool` impls; the schemars-derived
    // `inputSchema` carries additional metadata the legacy
    // hand-coded macro didn't: `additionalProperties: false`,
    // `default: null` on optional fields, `$schema` reference,
    // `title`, request-struct-level `description`. Measured total
    // settles at ~15K. Hard ceiling at 17K to leave 2K headroom for
    // the next field-addition without re-bumping. Floor stays at 5K
    // to catch a wiring break that drops the catalog entirely.
    assert!(
        (5_000..=ai_memory::sizes::VERBOSE_FULL_PROFILE_CEILING_TOKENS).contains(&total),
        "full-profile total {total} tokens is outside the measured \
         cl100k_base range (5K-{}K, post-#987 D1.6; upper bound raised \
         17K->18K->20K->22K->25K->28K across the v0.8.0 #1709 Pillar-1 memory_action_* / \
         memory_lease_* / memory_routine_* , the v1.0.0 #2024 skill \
         retire/delete tool additions, and the 2026-08-22 #3171 honest-docs \
         + 26 declared properties, measured 26_691). If the schema grew intentionally, update \
         `ai_memory::sizes::VERBOSE_FULL_PROFILE_CEILING_TOKENS` (the SSOT).",
        ai_memory::sizes::VERBOSE_FULL_PROFILE_CEILING_TOKENS / 1_000
    );
}

/// Lookup by name should resolve a known tool.
#[test]
fn tool_size_resolves_memory_store() {
    let t = tool_size("memory_store").expect("memory_store should exist");
    assert!(t.total_tokens > 0);
    assert!(t.total_tokens < 1500);
}

/// Lookup of a nonexistent tool should return None, not panic.
#[test]
fn tool_size_returns_none_for_unknown() {
    assert!(tool_size("memory_does_not_exist_42").is_none());
}

/// v0.7 C4 + #859 acceptance gate: the trimmed `tools/list`
/// payload (the shape an MCP host actually receives by default)
/// must be materially smaller than the verbose ceiling AND must
/// stay under the post-#859 5000-token wire-form budget.
///
/// **History.** Pre-#859 baseline: trimmed ≈ 3456 tokens,
/// verbose ≈ 7416 tokens (~53% saved). The trim dropped every
/// optional property entry from the wire, hiding the call
/// surface from MCP clients. #859 (v0.7.0 fix) restored every
/// property entry on the wire (keeping per-property `description`
/// prose stripped + the top-level tool description compacted to
/// the first sentence) so NHI agents can discover what knobs
/// exist. Post-#859: trimmed ≈ 4500-4700 tokens, verbose ≈ 9500.
///
/// The savings now sit at ~50% (down from ~53%) because the
/// property metadata that pre-fix lived only in the verbose
/// catalog now also appears on the wire. The 5000 ceiling pins
/// the post-#859 floor with ~300 tokens of headroom for future
/// tool additions; the 25% lower bound on `saved_pct` keeps the
/// trim itself honest (a regression that re-bloated the wire
/// path with docs / per-property prose would still trip).
#[test]
#[allow(clippy::cast_precision_loss)]
fn trimmed_full_profile_total_under_post_859_ceiling() {
    let trimmed = trimmed_full_profile_total_tokens();
    let verbose = full_profile_total_tokens();
    assert!(
        trimmed < verbose,
        "trimmed total ({trimmed}) must be strictly smaller than verbose ({verbose})"
    );
    let saved_pct = (verbose - trimmed) as f64 / verbose as f64 * 100.0;
    assert!(
        saved_pct >= 25.0,
        "trim should save >=25% of full-profile tokens; got {saved_pct:.1}% \
         (verbose={verbose}, trimmed={trimmed}). Audit `strip_docs_from_tools` and \
         `wire_compact_descriptions` — if those broke the trim itself regressed."
    );
    assert!(
        trimmed <= 11_000,
        "post-#987 D1.6 trimmed full-profile total {trimmed} > 11000-token ceiling. \
         The #859 fix preserves every property entry on the wire. The post-D1.6 \
         ceiling rose from 5000 to 11000 because schemars-derived schemas carry \
         additional metadata (`additionalProperties: false`, `default: null`, \
         `$schema`, `title`, request-struct `description`) that the legacy \
         hand-coded `tool_definitions()` macro did not emit. If trimmed grew \
         beyond 11000, audit per-property `description` prose (must be stripped \
         by `strip_docs_from_tools`) and consider routing the new tool to \
         `family=power` instead of the always-on core."
    );
}

/// Trim must shrink at least one optional from at least one tool;
/// otherwise the wiring is broken (e.g. `trim_optional_params` got
/// short-circuited or the keep-list went global).
#[test]
fn trimmed_table_strictly_smaller_per_tool_where_optionals_existed() {
    let verbose: std::collections::HashMap<&str, usize> = tool_sizes()
        .iter()
        .map(|t| (t.name.as_str(), t.total_tokens))
        .collect();
    let mut at_least_one_smaller = false;
    for trimmed_tool in trimmed_tool_sizes() {
        let v = verbose
            .get(trimmed_tool.name.as_str())
            .copied()
            .unwrap_or(0);
        assert!(
            trimmed_tool.total_tokens <= v,
            "{} grew under trim ({} > {})",
            trimmed_tool.name,
            trimmed_tool.total_tokens,
            v
        );
        if trimmed_tool.total_tokens < v {
            at_least_one_smaller = true;
        }
    }
    assert!(
        at_least_one_smaller,
        "trim should shrink at least one tool; none did — wiring is broken"
    );
}
