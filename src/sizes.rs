// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.6.4-005 — Static schema-size table.
//!
//! Computes the per-tool BPE token cost of every MCP tool registered by
//! `crate::mcp::tool_definitions`, using the `tiktoken-rs` `cl100k_base`
//! tokenizer (the same BPE Claude/GPT use for context-window accounting,
//! and the same one v0.6.3.1 P6/R1 already wires for `budget_tokens`).
//!
//! The table is computed lazily on first access and cached behind a
//! `OnceLock`. The cost of the first call is one full pass over every
//! tool schema (~7 ms on Apple M2) followed by cache hits forever after.
//!
//! ## Why lazy and not literally compile-time
//!
//! The "build-time" framing in the v0.6.4 issue spec referred to the
//! desire that operators be able to query the table without running
//! the full MCP `register_tools()` dance — the runtime cache satisfies
//! that constraint. A real build-time approach would need either a
//! proc-macro or a `build.rs` that re-parsed the JSON-emitting Rust
//! source, both of which trade simplicity for marginal warm-cache
//! performance that nobody is paying for here. The lazy approach also
//! keeps the BPE table out of `cargo bench` cold paths — every place
//! that *doesn't* run `doctor --tokens` pays exactly nothing.
//!
//! ## CI gate
//!
//! `tool_sizes_under_ci_gate()` returns the largest single tool cost.
//! The unit test `no_tool_exceeds_1500_tokens` enforces the v0.6.4-005
//! acceptance gate that no individual tool definition exceeds 1500
//! tokens. The number is high enough to permit growth on the more
//! schema-heavy KG/governance tools and low enough that doubling a
//! tool's schema by accident lands in CI red.

use std::sync::OnceLock;

use serde_json::Value;
use tiktoken_rs::CoreBPE;

/// Single-tool cost report. The `total` is what counts against the
/// per-request prefix; the `name_tokens` and `schema_tokens` split is
/// useful for the doctor's diagnostic output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolSize {
    pub name: String,
    pub schema_tokens: usize,
    pub name_tokens: usize,
    pub total_tokens: usize,
}

/// pm-v3.1 PR8 (issue #1174) — shared one-shot cache for the verbose
/// table. Replaces the prior pair of function-local `static TABLE`
/// declarations (one in `tool_sizes`, one in `trimmed_tool_sizes`)
/// with a single module-level slot per shape. The cache is computed
/// lazily on first use and reused forever after.
static VERBOSE_TABLE: OnceLock<Vec<ToolSize>> = OnceLock::new();

/// pm-v3.1 PR8 (issue #1174) — shared cache for the trimmed (wire-
/// form) table, matching `VERBOSE_TABLE` above.
static TRIMMED_TABLE: OnceLock<Vec<ToolSize>> = OnceLock::new();

/// Runtime-computed table of every tool's tokenized schema cost
/// **at the verbose ceiling** — every optional param, every default,
/// every per-property description. This is the upper bound a host
/// can ever pay (only reachable via
/// `memory_capabilities { verbose=true, family=…, include_schema=true }`
/// since v0.7 C4).
///
/// Returns a static slice on every call after the first invocation
/// (which performs the one-time BPE pass).
pub fn tool_sizes() -> &'static [ToolSize] {
    VERBOSE_TABLE
        .get_or_init(|| compute_table(false))
        .as_slice()
}

/// v0.7 C4 + #859 — runtime-computed table of every tool's tokenized
/// schema cost **as actually shipped on `tools/list`**. Per-property
/// `description` prose is stripped, the top-level tool `description`
/// is compacted to the first sentence, the `docs` field is dropped,
/// but every property entry survives so MCP clients can discover the
/// call surface (per [`crate::mcp::trim_optional_params`] +
/// [`crate::mcp::strip_docs_from_tools`] + `wire_compact_descriptions`).
/// This is what an MCP host pays per request on the default code path.
///
/// **Wire-form invariant.** This table is computed by feeding the
/// output of [`crate::mcp::tool_definitions_for_profile`] (full
/// profile) into the cl100k_base tokenizer; the budget gate at
/// `tests/c2_tool_docs_field.rs::c2_tools_list_token_budget_is_under_post_859_ceiling`
/// pins the sum at ≤ 5000 cl100k tokens (post-#859 floor; was 3500
/// pre-#859 when the trim hid optional property keys entirely).
pub fn trimmed_tool_sizes() -> &'static [ToolSize] {
    TRIMMED_TABLE.get_or_init(|| compute_table(true)).as_slice()
}

/// Highest-cost tool in the verbose table. Used by the CI gate.
pub fn tool_sizes_under_ci_gate() -> usize {
    tool_sizes()
        .iter()
        .map(|t| t.total_tokens)
        .max()
        .unwrap_or(0)
}

/// Verbose (`memory_capabilities { verbose: true }` / full-profile source)
/// token-budget ceiling in cl100k tokens. SSOT for every pin:
/// `tests/token_budget_guard.rs`, `tests/mcp_tools_list_schema_discovery.rs`,
/// `tests/recall_decoration.rs`, `src/cli/doctor.rs` tokens JSON test, and
/// the `full_profile_total_in_honest_measured_range` pin in this module.
///
/// Historical: 10K (#829) → 17K (D1.6 #987) → 18K/20K/22K (v0.8.0 #1709
/// Pillar-1) → 25K (v1.0.0 #2024 skill retire/delete, 103-tool catalog
/// ~22.6K).
///
/// 2026-08-22 #3171 — 25_000 → 28_000. The MCP tool-contract audit
/// declared 26 previously-honoured-but-undeclared properties and rewrote
/// 17 `docs` strings from overclaim to honest contract (the verbose path
/// includes `docs`; the trimmed `tools/list` wire is unchanged and still
/// under 11_000). Measured 26_691; ceiling restores ~1.3K headroom,
/// matching the historical bump cadence. rust-1.98: named const, not a
/// duplicated magic number across five pins.
/// 2026-09-15 (#3372-v3): declaring the honoured `update` key on
/// `memory_agent_register` (the #3171 gate) adds its schema description to
/// the verbose path. MEASURED 28_029 on this branch's base (27_984 before —
/// 16 tokens of headroom, so any declared field crosses it). Ceiling 28_000
/// -> 28_100 (+71 headroom, lockstep on this base, never lower); the merger
/// re-takes the number on the resolved tree, where other branches' docs
/// stack (the #3730 inbox docs alone are +81).
/// 2026-12-04 (v1.0.0 GA CI Wave 1E): post-GA schema additions pushed the
/// measured verbose full-profile total to 28_411 cl100k_base tokens (111
/// tokens above 28_300; trimmed bare `tools/list` wire payload remains
/// under the 8_310 C5 ceiling). 2026-12-07 (#10646): `memory_cost` +
/// `memory_corroborate` pushed measured verbose full-profile total to 29_303;
/// ceiling 29_000 -> 30_000 (+697 headroom, SSOT across all five pins).
pub const VERBOSE_FULL_PROFILE_CEILING_TOKENS: usize = 30_000;

/// Sum of every tool's `total_tokens` (verbose schema) — the
/// worst-case prefix cost on a `verbose=true` opt-in harness with
/// `--profile full`. The actually-paid cost on the default code path
/// is reported by [`trimmed_full_profile_total_tokens`].
pub fn full_profile_total_tokens() -> usize {
    tool_sizes().iter().map(|t| t.total_tokens).sum()
}

/// v0.7 C4 — sum of every tool's `total_tokens` after the C4 trim
/// (optionals hidden). This is the bare `tools/list` payload cost
/// under `--profile full`.
pub fn trimmed_full_profile_total_tokens() -> usize {
    trimmed_tool_sizes().iter().map(|t| t.total_tokens).sum()
}

/// Lookup a single tool by name in the verbose table. `O(n)` but
/// `n ≤ 57` (v0.7.0 L1-5 added 5 skill tools).
pub fn tool_size(name: &str) -> Option<&'static ToolSize> {
    tool_sizes().iter().find(|t| t.name == name)
}

fn compute_table(trimmed: bool) -> Vec<ToolSize> {
    let bpe = bpe();
    // #859 — to keep the budget model in lockstep with the actually-
    // shipped wire payload, delegate to `tool_definitions_for_profile`
    // for the trimmed case (which now performs the full wire shape:
    // properties preserved, per-property prose stripped, top-level
    // description compacted). For the verbose case we measure the raw
    // `tool_definitions()` table as it would appear on the
    // `memory_capabilities { verbose=true }` opt-in path.
    let defs = if trimmed {
        crate::mcp::tool_definitions_for_profile(&crate::profile::Profile::full())
    } else {
        crate::mcp::tool_definitions()
    };
    let tools = defs
        .get("tools")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    tools
        .into_iter()
        .filter_map(|tool| size_one_tool(&bpe, &tool))
        .collect()
}

fn size_one_tool(bpe: &CoreBPE, tool: &Value) -> Option<ToolSize> {
    let name = tool.get("name").and_then(Value::as_str)?.to_string();
    // The cost the host pays is the serialized JSON of the entire tool
    // object — name + description + inputSchema. We use the canonical
    // serde_json serialization (no pretty-printing) because that is
    // what every MCP host transmits over stdio.
    let schema_json = serde_json::to_string(tool).ok()?;
    let schema_tokens = bpe.encode_with_special_tokens(&schema_json).len();
    let name_tokens = bpe.encode_with_special_tokens(&name).len();
    Some(ToolSize {
        name,
        schema_tokens,
        name_tokens,
        total_tokens: schema_tokens,
    })
}

fn bpe() -> CoreBPE {
    // We construct a fresh BPE on each compute_table call (only ever
    // called once) because `cl100k_base` returns an owned `CoreBPE`
    // and stashing it forever in a static would leak ~1.7 MB for a
    // table that only gets walked at startup. Cheap to throw away.
    tiktoken_rs::cl100k_base().expect("cl100k_base BPE table embedded in tiktoken-rs")
}
