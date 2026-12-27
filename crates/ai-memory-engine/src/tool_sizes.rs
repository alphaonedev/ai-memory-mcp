// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L5 MCP schema-size catalog wrappers over the pure L0 BPE sizer (`crate::sizes`).
//!
//! Computes and caches the per-tool BPE token cost of every MCP tool registered
//! by `crate::tool_definitions` / `crate::tool_definitions_for_profile`.

use std::sync::OnceLock;

pub use ai_memory_core::sizes::{ToolSize, VERBOSE_FULL_PROFILE_CEILING_TOKENS};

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
#[must_use]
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
/// call surface.
#[must_use]
pub fn trimmed_tool_sizes() -> &'static [ToolSize] {
    TRIMMED_TABLE.get_or_init(|| compute_table(true)).as_slice()
}

/// Highest-cost tool in the verbose table. Used by the CI gate.
#[must_use]
pub fn tool_sizes_under_ci_gate() -> usize {
    crate::sizes::max_tool_tokens(tool_sizes())
}

/// Sum of every tool's `total_tokens` (verbose schema) — the
/// worst-case prefix cost on a `verbose=true` opt-in harness with
/// `--profile full`. The actually-paid cost on the default code path
/// is reported by [`trimmed_full_profile_total_tokens`].
#[must_use]
pub fn full_profile_total_tokens() -> usize {
    crate::sizes::total_tokens(tool_sizes())
}

/// v0.7 C4 — sum of every tool's `total_tokens` after the C4 trim
/// (optionals hidden). This is the bare `tools/list` payload cost
/// under `--profile full`.
#[must_use]
pub fn trimmed_full_profile_total_tokens() -> usize {
    crate::sizes::total_tokens(trimmed_tool_sizes())
}

/// Lookup a single tool by name in the verbose table.
#[must_use]
pub fn tool_size(name: &str) -> Option<&'static ToolSize> {
    crate::sizes::find_tool(tool_sizes(), name)
}

fn compute_table(trimmed: bool) -> Vec<ToolSize> {
    // #859 — to keep the budget model in lockstep with the actually-
    // shipped wire payload, delegate to `tool_definitions_for_profile`
    // for the trimmed case. For the verbose case we measure the raw
    // `tool_definitions()` table as it would appear on the
    // `memory_capabilities { verbose=true }` opt-in path.
    let defs = if trimmed {
        crate::registry_wire::tool_definitions_for_profile(&crate::profile::Profile::full())
    } else {
        crate::registry_wire::tool_definitions()
    };
    crate::sizes::compute_table_from_defs(&defs)
}
