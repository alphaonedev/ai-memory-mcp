// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

//
// Phase P6 (R1) — `budget_tokens` recall acceptance tests.
//
// These four tests are the contract for the v0.6.3.1 R1 "budget_tokens
// recall" feature recovery. They exercise `db::apply_token_budget`
// directly so the suite stays fast (no embedder, no FTS roundtrip) and
// pins the deterministic cl100k_base tokenizer-driven greedy fill.
//
// The matching CLI / HTTP / MCP surface tests live in
// `tests/integration.rs` (under "Task 1.11 / Phase P6 — Context-Budget-
// Aware Recall") and `src/mcp.rs` (`handle_recall_*` mod-tests). Keeping
// the unit-level tests here lets us run `AI_MEMORY_NO_CONFIG=1
// cargo test --test budget_tokens` as a tight feedback loop while
// iterating on the budget logic itself.

use ai_memory::db::{BudgetOutcome, apply_token_budget, count_tokens_cl100k};
use ai_memory::mcp::tool_sizes::trimmed_full_profile_total_tokens;
use ai_memory::models::ConfidenceSource;
use ai_memory::models::{Memory, Tier};
use serde_json::json;

/// v0.7 C5 — hard CI ceiling on the full-profile MCP `tools/list` payload.
///
/// C2 (split tool description from `docs` field), C3 (collapse repeated
/// schema boilerplate), and C4 (hide rarely-used optional params) together
/// drive the full-profile `cl100k_base` cost (the trimmed wire form) from
/// the v0.6.4 baseline (~7.4K tokens) down to ~2.3K post-trim. C5 locks
/// in that win so a future PR cannot silently grow the surface back toward
/// the old baseline. The 3500-token ceiling has ~1.2K of headroom over the
/// post-trim figure; future PRs that add tools or expand descriptions must
/// claw back budget elsewhere (or move the tool out of the default `core`
/// family).
///
/// **What this measures**: the cost of the bare `tools/list` MCP payload
/// — i.e. [`trimmed_full_profile_total_tokens`], which mirrors what
/// [`mcp::tool_definitions_for_profile`] actually serialises onto the wire
/// (per-tool `docs` field stripped, per-property `description` prose
/// stripped, optional params hidden — all C2/C3/C4 trims applied). This is
/// the always-on payload every MCP client pays per session.
///
/// The verbose form (with full `docs` + per-property `description` prose +
/// optional params) is reachable only via the opt-in
/// `memory_capabilities { verbose: true, family: …, include_schema: true }`
/// path; its growth is tracked separately via
/// [`ai_memory::sizes::full_profile_total_tokens`] (no CI gate — the
/// verbose path is rarely materialised and is bounded by the C2/C3/C4
/// invariants on the base table). Mismeasuring against the verbose total
/// here was the root cause of the v0.7.0 #628 15th-blocker token-budget
/// regression — see PR ref in CHANGELOG.
///
/// **Why `#[ignore]` by default?** This test is the load-bearing assertion
/// for the v0.7 schema-compaction track. Running it from a plain
/// `cargo test --test budget_tokens` invocation would couple this gate's
/// pass/fail to whether C2-C4 has fully landed on the current branch — a
/// surprising failure mode for unrelated PRs. The CI workflow
/// (`.github/workflows/token-budget.yml`) explicitly opts in via
/// `--ignored` so the gate remains enforced at the merge boundary while
/// local `cargo test` runs stay green on branches that haven't yet
/// rebased over the C2-C4 merge.
// Post-#859 update (was: 3500). #859 restored every property entry to
// the wire `tools/list` payload for NHI runtime discovery — pre-fix the
// trim dropped optional property keys entirely, which let the wire sit
// at ~3456 tokens.
//
// Post-D1.6 (#987) update: schemars derives added per-property
// descriptions + nullable type arrays; floor moved up to ~5K. Post-#1067
// (provider-agnostic LLM substrate) + #1050 (memory_share registration):
// measured ~5564 tokens 2026-05-21. Ceiling raised to 6000 with
// ~400-token headroom, matching `.github/workflows/token-budget.yml`.
//
// v0.8.0 #1709 update: the substrate grew 74 → 100 advertised tools
// (Pillar-1 coordination: signals / actions / leases / checkpoints /
// routines). The trimmed wire payload measured 6208 cl100k tokens —
// the overage is STRUCTURAL (tool names + inputSchema shape across the
// 26 new tools), not prose: `wire_compact_descriptions` already strips
// per-property descriptions + compacts every top-level description to
// ~32 chars, so description-trimming yields ~0 wire reduction. Per the
// per-tool-budget convention (~62 cl100k tokens/tool × 100 + ~300 head-
// room) and the in-tree precedent of tool-count-tied ceiling raises
// (`tests/token_budget_guard.rs` bumped the verbose ceiling 17K→22K
// across the same Pillar-1 waves), the ceiling is raised to 6500. This
// stays 4500 below the structural backstop `TRIMMED_FULL_PROFILE_CEILING_TOKENS`
// (11000, still green) — the tighter 6500 remains the "we still care
// about per-session token cost" tripwire. Decided by a 5-agent
// adversarial vote (operator crossroads protocol, #1709 comment).
// 2026-07-16 — raised 6500 -> 6650: #2024/#2037 landed the skill
// retire/delete MCP tools (memory_skill_retire + memory_skill_delete,
// 101 -> 103 advertised), whose property-restored (#859) schemas grew the
// full-profile tools/list payload to ~6563 cl100k_base tokens. 6650 = 6563
// + 87 margin; still 4350 below the 11000 structural backstop.
// 2026-07-19 — raised 6650 -> 6750: #2204 (#1834 claim-bitemporal) added
// three new optional wire params — `valid_at` on `memory_recall` +
// `memory_list`, `valid_until` on `memory_update` — which grew the
// trimmed full-profile tools/list payload to 6692 cl100k_base tokens.
// Confirmed structural, not prose: `wire_compact_descriptions` +
// `strip_docs_from_tools` already strip every per-property `description`
// on this trimmed path, so the added cost is the three property KEYS +
// their `inputSchema` type shapes, not natural-language text (the
// v0.8.0 #1709 precedent — 3 new legitimate wire fields on 3 already-
// advertised tools, not a prose regression). #2204's own PR re-blessed
// the tool-definition + per-profile snapshots but missed this ceiling.
// 6750 = 6692 + 58 margin; still 4250 below the 11000 structural
// backstop.
// 2026-08-24 — raised 6750 -> 7650: #3171 declared previously-undeclared
// MCP params on the wire (handler-reads ⊆ schema). CI measured 7567
// cl100k_base on the trimmed full-profile tools/list. Structural keys,
// not prose (trim already strips per-property descriptions). 7650 =
// 7567 + 83 margin; still 3350 below the 11000 structural backstop.
// 2026-08-31 — raised 7650 -> 7760: #3322 (#3266 MVG) added the
// `memory_swarm_rewind` tool (104th advertised entry) with a 5-property
// inputSchema (`to`, `max_depth`, `freeze_routines`, `dry_run`, `agent_id`).
// CI measured 7684 cl100k_base on the trimmed full-profile tools/list —
// structural (the new tool's name/description + property KEYS + type
// shapes), not prose (the trim already strips per-property descriptions).
// 7760 = 7684 + 76 margin; still 3240 below the 11000 structural backstop.
// 2026-09-10 — raised 7760 -> 8110 (lockstep, Conductor ruling on the
// 869b4d49 campaign): #3378 units 1-2 deliberately grew the wire — tool
// descriptions no longer cut at a dangling 32-byte boundary (extend up to
// 80 bytes) and closed params advertise their inline JSON-Schema enum
// lists from the domain enums, so MCP clients see the exact accepted
// values instead of a bare string. Measured 8029 on 869b4d49; 8110 =
// 8029 + 81 margin (~1%); still 2890 below the 11000 structural backstop.
// Lesson: the CI gate runs this #[ignore]d test explicitly; every f2
// merge-result gate for a tools/list-touching lane now runs
// `cargo test --test budget_tokens -- --ignored` as well.
// 2026-12-06 — raised 8110 -> 8230 (lockstep with .github/workflows/token-budget.yml):
// #3323 (G-12 / #10646) added the `memory_cost` read-only tool (105th advertised
// entry) with a 4-property inputSchema (`namespace`, `lineage_id`, `max_depth`,
// `all_namespaces`). Measured 8148 cl100k_base on the trimmed full-profile
// tools/list — purely structural (tool name/description + 4 property KEYS + type
// shapes; trim strips per-property descriptions). 8230 = 8148 + 82 margin (~1%).
// 2026-12-06 — raised 8230 -> 8310 (lockstep with .github/workflows/token-budget.yml):
// #10646 (G-03b) added `memory_corroborate` (106th advertised entry, Power family,
// 5-property inputSchema); still 2690 below the 11000 structural backstop.
// 2026-12-22 — raised 8310 -> 8450 (lockstep with .github/workflows/token-budget.yml):
// #10803 exposed `recall_id` and `cited_memory_ids` on `memory_store` and
// `memory_link` (4 structural property KEYS + array shapes, matching #3171/#2204
// precedent; trimmer strips per-property prose). Measured 8363 cl100k_base;
// 8450 = 8363 + 87 margin (~1%); still 2550 below the 11000 structural backstop.
const FULL_PROFILE_TOKEN_CEILING: usize = 8_450;

fn mem_with_content(id: &str, content: &str) -> Memory {
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: "test".to_string(),
        title: format!("title-{id}"),
        content: content.to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: "2026-04-29T00:00:00Z".to_string(),
        updated_at: "2026-04-29T00:00:00Z".to_string(),
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({}),
        reflection_depth: 0,
        memory_kind: ai_memory::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        ..Memory::default()
    }
}

/// Score is irrelevant to budget logic — descend monotonically so the
/// "rank order preserved" assertions hit on the obvious ordering.
fn ranked(items: &[(&str, &str)]) -> Vec<(Memory, f64)> {
    items
        .iter()
        .enumerate()
        .map(|(i, (id, content))| {
            // `i` is bounded by the small caller-provided slice length, so
            // u32 → f64 is exact here (mantissa 52 bits >> u32 max).
            let score = 1.0 - f64::from(u32::try_from(i).expect("rank fits in u32")) * 0.01;
            (mem_with_content(id, content), score)
        })
        .collect()
}

#[test]
fn budget_tokens_returns_subset_under_budget() {
    // R1 acceptance #1 — budget=10 returns ≤2 short memories. With
    // cl100k_base, "hi" is 1 token, "hello world" is 2 tokens, so
    // `["hi", "hello world", "hi", "hi", ...]` should fit ~10 of these
    // tiny items in a 10-token budget. Use longer content to exercise
    // the "stops at first overflow" path with a small subset.
    let scored = ranked(&[
        ("a", "alpha beta gamma delta"),  // ~4-5 tok
        ("b", "epsilon zeta eta theta"),  // ~4-5 tok
        ("c", "iota kappa lambda mu nu"), // ~5-6 tok — should not fit
        ("d", "more more more more"),     // dropped
    ]);
    let (out, outcome) = apply_token_budget(scored.clone(), Some(10));

    // Always at least one, always ≤ candidates.
    assert!(
        !out.is_empty(),
        "subset must be non-empty for matched input"
    );
    assert!(
        out.len() < scored.len(),
        "subset must be smaller than input"
    );

    // Tokens used must be the cl100k_base sum of the returned content.
    let recomputed: usize = out
        .iter()
        .map(|(m, _)| count_tokens_cl100k(&m.content))
        .sum();
    assert_eq!(outcome.tokens_used, recomputed);

    // Either the budget was respected, or overflow=true (top item alone
    // exceeded). With 4-5 token contents this branch should never hit.
    if !outcome.budget_overflow {
        assert!(
            outcome.tokens_used <= 10,
            "tokens_used ({}) must be <= budget (10) when not overflowing",
            outcome.tokens_used
        );
    }

    // Rank order preserved — first returned id matches first input id.
    assert_eq!(out[0].0.id, "a");

    // Dropped count tallies.
    assert_eq!(outcome.memories_dropped, scored.len() - out.len());
    assert_eq!(
        outcome.tokens_remaining,
        Some(10usize.saturating_sub(outcome.tokens_used))
    );
}

#[test]
fn budget_tokens_returns_one_memory_when_overflow() {
    // R1 acceptance #2 — when the highest-ranked memory alone exceeds
    // the budget, return it anyway with meta.budget_overflow=true. This
    // is the R1 always-return-at-least-one guarantee (no successful
    // recall ever returns zero rows when matches exist, even under a
    // pathologically tight budget).
    let big_content = "lorem ipsum ".repeat(50); // ~100+ cl100k tokens
    let scored = ranked(&[("only", &big_content)]);
    let big_tokens = count_tokens_cl100k(&big_content);
    assert!(
        big_tokens > 1,
        "fixture sanity: big content must exceed budget=1"
    );

    let (out, outcome) = apply_token_budget(scored, Some(1));
    assert_eq!(out.len(), 1, "R1: at least one memory always returned");
    assert_eq!(out[0].0.id, "only");
    assert!(outcome.budget_overflow, "overflow flag must be set");
    assert_eq!(outcome.tokens_used, big_tokens);
    assert_eq!(outcome.tokens_remaining, Some(0));
    assert_eq!(outcome.memories_dropped, 0);
}

#[test]
fn budget_tokens_zero_returns_zero_memories() {
    // R1 acceptance #3 — budget_tokens=0 ("give me nothing") returns
    // zero memories with overflow=false. Distinct from a tight-but-
    // non-zero budget which returns at least one memory under the R1
    // always-return-at-least-one guarantee.
    let scored = ranked(&[("a", "would have fit a larger budget"), ("b", "ditto")]);
    let (out, outcome) = apply_token_budget(scored.clone(), Some(0));
    assert!(out.is_empty(), "budget=0 returns zero memories");
    assert_eq!(outcome.tokens_used, 0);
    assert_eq!(outcome.tokens_remaining, Some(0));
    assert_eq!(outcome.memories_dropped, scored.len());
    assert!(
        !outcome.budget_overflow,
        "overflow=false because the user asked for nothing"
    );
}

#[test]
fn budget_tokens_unset_preserves_v063_behavior_byte_for_byte() {
    // R1 acceptance #4 — `budget_tokens=None` is the v0.6.3 baseline.
    // Every candidate is returned, in input order, with `tokens_used`
    // populated as a fast byte-heuristic tally (`content.len() / 4`)
    // for callers that want to observe the cost without enforcing it.
    // `tokens_remaining` is None (no budget), `memories_dropped` is 0,
    // `budget_overflow` is false. The cl100k_base BPE encoder is NOT
    // run on this path — running it on every recall regardless of
    // caller intent would impose a ~200 ms cold-start (BPE table
    // parse) that the bench harness's recall_hot p95 budget cannot
    // absorb. When the caller supplies a budget they're opting into
    // the precise count.
    let scored = ranked(&[
        ("a", "alpha beta gamma"),
        ("b", "delta epsilon zeta"),
        ("c", "eta theta iota"),
    ]);
    let original = scored.clone();
    let (out, outcome) = apply_token_budget(scored, None);

    assert_eq!(
        out.len(),
        original.len(),
        "unset budget returns every candidate"
    );
    for (returned, expected) in out.iter().zip(original.iter()) {
        assert_eq!(returned.0.id, expected.0.id, "rank order preserved");
        // Score is f64; compare to within an exact bit pattern since we
        // never modify the score in the budget pass.
        assert_eq!(returned.1.to_bits(), expected.1.to_bits());
    }

    // Byte heuristic — same shape as Task 1.11's pre-P6 contract.
    let expected_tokens: usize = original.iter().map(|(m, _)| m.content.len() / 4).sum();
    assert_eq!(outcome.tokens_used, expected_tokens, "byte-heuristic tally");
    assert_eq!(outcome.tokens_remaining, None, "no budget => no remaining");
    assert_eq!(outcome.memories_dropped, 0);
    assert!(!outcome.budget_overflow);
}

// ---------------------------------------------------------------------------
// Determinism — cl100k_base must produce identical counts across calls.
// ---------------------------------------------------------------------------

#[test]
fn cl100k_tokenizer_is_deterministic() {
    // Defensive — the BPE table is bundled in the crate so the count
    // must be stable across calls. If this ever drifts (e.g. a future
    // tiktoken-rs upgrade swaps tables) the budget contract breaks
    // silently; this test catches it loudly.
    let s = "The quick brown fox jumps over the lazy dog.";
    let a = count_tokens_cl100k(s);
    let b = count_tokens_cl100k(s);
    let c = count_tokens_cl100k(s);
    assert_eq!(a, b);
    assert_eq!(b, c);
    // Sanity: well above the byte-heuristic floor and well below the
    // character count. (The exact value for cl100k on this string is 10
    // — pin it so a future-tiktoken regression jumps out in CI logs.)
    assert_eq!(a, 10, "cl100k_base count for the canonical pangram");
}

// ---------------------------------------------------------------------------
// v0.7 C5 + #859 — full-profile tools/list ceiling (5000 cl100k_base tokens
// post-#859, was 3500 pre-fix when the trim hid optional property keys).
// ---------------------------------------------------------------------------

#[test]
#[ignore = "v0.7 C5 — opt-in gate, run via `cargo test -- --ignored` or the \
            `.github/workflows/token-budget.yml` C5 step. Depends on C2-C4 \
            having landed on the branch."]
fn full_profile_tools_list_under_post_859_ceiling() {
    let total = trimmed_full_profile_total_tokens();
    assert!(
        total <= FULL_PROFILE_TOKEN_CEILING,
        "v0.7 C5 + #859 CI gate: full-profile tools/list payload is {total} cl100k_base \
         tokens (ceiling: {FULL_PROFILE_TOKEN_CEILING}). #859 restored every property \
         entry to the wire for NHI runtime discovery; the trim now only strips \
         per-property `description` prose + compacts the top-level tool description. \
         Inspect `cargo run --release -- doctor --tokens --raw-table` to find the \
         tool whose schema grew, or audit `wire_compact_descriptions` in \
         `src/mcp/registry.rs` for the prose-strip step."
    );
}

#[test]
fn budget_outcome_round_trips_meta_fields() {
    // Smoke test — every public field on BudgetOutcome is populated as
    // expected for a happy-path subset. Catches struct-field renames
    // that would otherwise only surface at the JSON surface layer.
    let scored = ranked(&[
        ("a", "alpha"),
        ("b", "beta gamma"),
        ("c", "delta epsilon zeta eta theta iota"), // largest, won't fit
    ]);
    let (out, outcome): (Vec<_>, BudgetOutcome) = apply_token_budget(scored.clone(), Some(5));

    assert!(!out.is_empty());
    assert!(outcome.tokens_used > 0);
    assert!(outcome.tokens_remaining.is_some());
    assert!(outcome.memories_dropped <= scored.len());
}
