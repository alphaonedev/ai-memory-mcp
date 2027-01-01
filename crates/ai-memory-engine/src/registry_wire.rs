// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Wire-shape catalog builders, profile filtering, compact descriptions, and capabilities overlay.

use serde_json::{Value, json};

use super::registry::registered_tools;
use super::tool_schema::{RegisteredTool, tool_names};

// --- Tool definitions ---

/// Version tag for the `tools/list` response schema. Bumped whenever
/// an existing tool's shape changes in a breaking way (renamed params,
/// tightened schemas, removed options). Adding a new tool is additive
/// and does NOT require a bump. Ultrareview #351.
///
/// v0.7 C4 — bumped to `2026-05-06` because `tools/list` now ships
/// the trimmed schema by default (optional params hidden unless the
/// caller passes `verbose=true` to `memory_capabilities`). The wire
/// shape of every existing tool's `inputSchema.properties` map is
/// strictly a subset of the prior version, which is a breaking change
/// for any client that was reading the long-tail optional params off
/// `tools/list` directly. The full schema is still reachable via
/// `memory_capabilities { family=<f>, include_schema=true, verbose=true }`.
const TOOLS_VERSION: &str = "2026-05-06";

/// v0.7 C4 — tools/list optional-param trim allow-list.
///
/// **Historical (pre-#859):** optional properties (those NOT in
/// `inputSchema.required`) were dropped from the default `tools/list`
/// payload UNLESS their name appeared here. This hid the long-tail
/// optionals (`max_depth`, `relation`, `confidence`, …) from MCP
/// clients reading the wire schema directly, breaking NHI runtime
/// discovery (issue #859).
///
/// **Current (#859 / v0.7.0 fix):** every property is preserved on
/// the wire; the allow-list is retained for narrative purposes (and
/// as a marker if a future tightening reintroduces a per-name gate)
/// but is no longer consulted by [`trim_optional_params`].
#[allow(dead_code)]
const C4_KEEP_OPTIONAL_PARAMS: &[&str] = &["namespace", "format"];

/// v0.7 C4 (rev #859) — wire-schema property pruner.
///
/// **What it does on the wire-form schema:**
/// - **Preserves** every `inputSchema.properties` entry, including
///   the long-tail optionals (`max_depth`, `relation`, `valid_at`,
///   `allowed_agents`, `limit`, `include_invalidated`, …). NHI
///   agents reading `tools/list` need to DISCOVER what knobs exist
///   to set them.
/// - **Preserves** every property's structural metadata: `type`,
///   `enum`, `minimum`, `maximum`, `default`, `items`, `minItems`,
///   `maxItems`, `oneOf`. These are load-bearing for argument
///   validation on the client side.
/// - **Preserves** the `required` array — clients still need to
///   know which params are mandatory.
/// - **Strips** per-property `description` text (the prose). The
///   long-form prose is reachable via `memory_capabilities {
///   family=<f>, include_schema=true, verbose=true }`. Callers
///   that just want to know "what params does this tool accept"
///   no longer pay for the prose on every `tools/list` request.
/// - **Strips** per-property `default` values that are non-trivial
///   strings (>32 chars). Numeric / boolean / short-string defaults
///   stay (they're tiny and load-bearing for client-side argument
///   construction).
///
/// Note: per-property `description` stripping is also performed by
/// [`strip_docs_from_tools`]; running both is idempotent. This
/// function is kept as a stable entry point so call sites that
/// historically invoked it (and the budget model in
/// [`crate::sizes`]) keep their semantics aligned with the wire.
///
/// **Why this changed (#859).** Pre-#859 the function dropped entire
/// optional property keys (everything not in `required` + the small
/// allow-list `[namespace, format]`), which produced
/// `memory_kg_query.inputSchema.properties = {source_id}` on the
/// wire — agents could not see that `max_depth`, `valid_at`,
/// `allowed_agents`, `limit`, `include_invalidated` were valid
/// params at all. The fix restores discovery by keeping every
/// property entry on the wire and trimming only the prose.
///
/// Returns the count of property entries whose `description` was
/// stripped — useful for telemetry / acceptance assertions in tests.
/// (Pre-#859 this counted dropped property entries; same shape,
/// different denominator.)
pub fn trim_optional_params(defs: &mut Value) -> usize {
    let Some(tools) = defs.get_mut("tools").and_then(Value::as_array_mut) else {
        return 0;
    };
    let mut stripped = 0_usize;
    for tool in tools.iter_mut() {
        let Some(input_schema) = tool.get_mut("inputSchema") else {
            continue;
        };
        let Some(properties) = input_schema
            .get_mut("properties")
            .and_then(Value::as_object_mut)
        else {
            continue;
        };
        for (_param_name, prop_value) in properties.iter_mut() {
            // Count `description` removals before the recursive
            // walker erases them, for telemetry.
            let had_desc = prop_value
                .as_object()
                .is_some_and(|o| o.contains_key("description"));
            strip_description_recursively(prop_value);
            if had_desc {
                stripped += 1;
            }
        }
    }
    stripped
}

/// v0.6.4-006 — Build the `families` overview included in the v2
/// `memory_capabilities` response. Each entry carries:
///
/// - `name` — family identifier (`core`, `graph`, …)
/// - `tool_count` — expected tool count per the family map
/// - `loaded` — whether the family is loaded under the active profile
/// - `tools` — the canonical tool-name list for that family
///
/// This is the v0.6.4 NHI runtime-discovery surface: an agent reading
/// the response sees which families are reachable AND can decide which
/// to opt into (via `memory_capabilities --include-schema family=<f>`)
/// without restarting the MCP server.
pub fn families_overview(profile: &crate::profile::Profile) -> Value {
    use crate::profile::Family;
    let defs = tool_definitions();
    let all_tools = defs
        .get("tools")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let entries: Vec<Value> = Family::all()
        .iter()
        .map(|fam| {
            let tools_in_family: Vec<&str> = all_tools
                .iter()
                .filter_map(|t| t.get("name").and_then(Value::as_str))
                .filter(|n| Family::for_tool(n) == Some(*fam))
                .collect();
            json!({
                "name": fam.name(),
                "tool_count": tools_in_family.len(),
                "loaded": profile.includes(*fam),
                "tools": tools_in_family,
            })
        })
        .collect();
    json!({
        "schema_version": "v0.6.4-families-1",
        "always_on": crate::profile::ALWAYS_ON_TOOLS,
        "families": entries,
    })
}

/// v0.6.4-006 — Handle `memory_capabilities` invocations that pass a
/// `family=<name>` parameter. When `include_schema=false` (default),
/// returns the canonical tool-name list. When `include_schema=true`,
/// returns the full MCP-style tool definitions for each tool — the
/// caller (an NHI agent or a host like Claude Code's deferred-tools
/// path) can register them at runtime without restarting the server.
///
/// v0.6.4-008 — when `include_schema=true` AND the daemon's
/// `[mcp.allowlist]` is configured, the requesting `agent_id` must be
/// permitted by the allowlist for the requested family. Permissive
/// (no-allowlist) default preserves Tier-1 single-process behavior —
/// operators opt into the gate by writing the table.
///
/// v0.7 C2 — `verbose` controls whether the per-tool `docs` field
/// (long-form description + examples) is preserved in the response.
/// When `verbose=false` (default), `docs` is stripped, matching the
/// always-on `tools/list` shape; when `verbose=true` AND
/// `include_schema=true`, callers receive the full documentation.
/// `verbose=true` without `include_schema=true` is a no-op (the
/// name-list response carries no `docs`).
///
/// v0.7 C4 — when `include_schema=true`, the returned tool schemas
/// are now trimmed by default (optional params hidden) to match the
/// `tools/list` shape. Pass `verbose=true` to opt into the full
/// schema — every optional param, every default, every per-property
/// description. The trim/keep allow-list lives in
/// [`C4_KEEP_OPTIONAL_PARAMS`]. C2's `docs`-field strip and C4's
/// `inputSchema.properties` trim are orthogonal and both governed by
/// the same `verbose` flag.
///
/// Errors:
/// - Unknown family → `Err` with diagnostic listing valid families.
/// - Empty family name → `Err`.
/// - Allowlist deny → `Err` with structured reason.
///
/// #3818 — `tracing` target for the capability-expansion audit gate.
const CAPABILITIES_TRACE_TARGET: &str = "mcp.capabilities";

/// #3818 (Conductor ruling, option (a) — the established ratio from the 5-agent
/// vote `4d3ea1c5`): the capability-expansion audit row is an ACCESS AUDIT OF A
/// READ on a read-only-listed, ALWAYS-ON tool. Under an ENGAGED record-stop it
/// is SKIPPED and the drilldown CONTINUES — the response never depended on the
/// row (`record_capability_expansion` swallows its own error), so the schema is
/// still returned and a DENIED probe is still refused; only the audit row is
/// withheld, counted + WARNed so the gap is visible. An INDETERMINATE stop state
/// (#3877) fails closed on the write the same way. Gated at the CALL SITE, so
/// `record_capability_expansion` itself stays ungated and its B7 allowlist row
/// stays accurate.
fn record_capability_expansion_unless_stopped(
    conn: &rusqlite::Connection,
    agent_id: Option<&str>,
    family: &str,
    granted: bool,
) {
    match crate::storage::record_stop::gate_storage_conn(conn) {
        Ok(()) => crate::db::record_capability_expansion(conn, agent_id, family, granted, None),
        Err(e) => {
            crate::metrics::inc_capability_expansion_audit_suppressed();
            tracing::warn!(
                target: CAPABILITIES_TRACE_TARGET,
                agent_id = ?agent_id,
                family,
                granted,
                error = %e,
                "#3818: capability-expansion audit row SUPPRESSED under record-stop \
                 (drilldown still served; resume clears)"
            );
        }
    }
}

pub fn handle_capabilities_family(
    family_name: &str,
    include_schema: bool,
    verbose: bool,
    profile: &crate::profile::Profile,
    allowlist_cfg: Option<&crate::config::McpConfig>,
    agent_id: Option<&str>,
    audit_conn: Option<&rusqlite::Connection>,
) -> Result<Value, String> {
    use crate::profile::Family;
    if family_name.is_empty() {
        return Err("memory_capabilities: 'family' must not be empty".to_string());
    }
    let family = Family::all()
        .iter()
        .find(|f| f.name() == family_name)
        .copied()
        .ok_or_else(|| {
            let valid: Vec<&str> = Family::all().iter().map(|f| f.name()).collect();
            format!(
                "unknown family '{family_name}'. Valid families: {}.",
                valid.join(", ")
            )
        })?;

    // v0.6.4-008 — allowlist gate, only on the runtime-expansion path.
    if include_schema && let Some(mcp_cfg) = allowlist_cfg {
        use crate::config::AllowlistDecision;
        match mcp_cfg.allowlist_decision(agent_id, family.name()) {
            AllowlistDecision::Disabled | AllowlistDecision::Allow => {}
            AllowlistDecision::Deny => {
                // v0.6.4-009 — record the deny so operators can see
                // attempted-but-blocked expansion patterns.
                if let Some(conn) = audit_conn {
                    record_capability_expansion_unless_stopped(
                        conn,
                        agent_id,
                        family.name(),
                        false,
                    );
                }
                return Err(format!(
                    "agent '{}' is not permitted to expand family '{}' under \
                     [mcp.allowlist]. Ask an operator to add a matching rule \
                     to config.toml or pass an allowed agent_id.",
                    agent_id.unwrap_or("<anonymous>"),
                    family.name()
                ));
            }
        }
    }

    // v0.6.4-009 — record the grant on the include_schema=true path.
    // Lightweight name-list calls are not audited (they're informational
    // only — no schema material released).
    if include_schema && let Some(conn) = audit_conn {
        record_capability_expansion_unless_stopped(conn, agent_id, family.name(), true);
    }

    let mut defs = tool_definitions();
    // v0.7 C4 — apply the optional-param trim BEFORE filtering by
    // family when the caller did not opt into verbose. Trimming is a
    // cheap pass over every tool's `inputSchema.properties` map, so
    // running it pre-filter is fine and keeps the call site simple.
    if !verbose {
        trim_optional_params(&mut defs);
    }
    let all_tools = defs
        .get("tools")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut in_family: Vec<Value> = all_tools
        .into_iter()
        .filter(|t| {
            t.get("name")
                .and_then(Value::as_str)
                .and_then(Family::for_tool)
                == Some(family)
        })
        .collect();

    // v0.7 C2 — strip the verbose `docs` field unless the caller
    // explicitly opted into the long-form payload via `verbose=true`.
    // This keeps the family drilldown response consistent with the
    // bare `tools/list` shape by default.
    if !verbose {
        strip_docs_from_tools(&mut in_family);
    }

    if include_schema {
        Ok(json!({
            "schema_version": "v0.6.4-family-schemas-1",
            "family": family.name(),
            "loaded_under_active_profile": profile.includes(family),
            "verbose": verbose,
            "tools": in_family,
        }))
    } else {
        let names: Vec<&str> = in_family
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();
        Ok(json!({
            "schema_version": "v0.6.4-family-list-1",
            "family": family.name(),
            "loaded_under_active_profile": profile.includes(family),
            "tools": names,
        }))
    }
}

/// v0.6.4-002 — Filter `tool_definitions()` down to the tools loaded
/// under `profile`. Tools whose family is not in the profile's family
/// list are dropped from `tools[]`. `memory_capabilities` and any
/// other [`crate::profile::ALWAYS_ON_TOOLS`] are kept regardless of
/// profile so the runtime-discovery dance still works on
/// `--profile core`.
///
/// v0.7 C2 — the verbose `docs` field (long-form description + examples)
/// is stripped from each entry so the always-on `tools/list` payload
/// stays inside the C5 token budget. Callers that want the full docs
/// invoke `memory_capabilities { family=<f>, verbose: true }`, which
/// uses `tool_definitions()` directly without stripping.
///
/// v0.7 C4 — on top of the C2 docs strip, optional
/// `inputSchema.properties` are also stripped from each tool by
/// default (see [`trim_optional_params`]) so the `tools/list` payload
/// fits the v0.7 token budget. Callers that need the full schema
/// SHAPE (every optional property, every default) should call
/// [`tool_definitions_for_profile_verbose`] — noting it still strips
/// the C2 prose (`docs` + per-property `description`s; #1648) — or,
/// on the wire, pass `verbose=true` to `memory_capabilities`, whose
/// family drilldown skips both trims and so carries the prose too.
/// The C2 (description/docs) trim and the C4 (optional-params) trim
/// are orthogonal — both run on this default path; only the C4 trim
/// is skipped by [`tool_definitions_for_profile_verbose`] (its C2
/// strip runs via [`strip_docs_from_tools`]).
pub fn tool_definitions_for_profile(profile: &crate::profile::Profile) -> Value {
    // v0.7.0 #1077 — memoize per-Profile so repeat `tools/list` calls
    // are a single `Value::clone()` of the cached payload instead of
    // re-running the schemars + trim + strip + compact pipeline. The
    // catalog is build-time-fixed (schemars-derived), so no
    // invalidation is needed across the daemon lifetime.
    static CACHE: std::sync::OnceLock<
        std::sync::RwLock<std::collections::HashMap<crate::profile::Profile, Value>>,
    > = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()));
    if let Ok(read) = cache.read()
        && let Some(cached) = read.get(profile)
    {
        return cached.clone();
    }
    let defs = build_tool_definitions_for_profile(profile);
    if let Ok(mut write) = cache.write() {
        write.entry(profile.clone()).or_insert_with(|| defs.clone());
    }
    defs
}

/// v0.7.0 #1077 — cache-miss path. Pulled out of
/// [`tool_definitions_for_profile`] so the hot path is a pure
/// hashmap-read clone.
fn build_tool_definitions_for_profile(profile: &crate::profile::Profile) -> Value {
    let mut defs = tool_definitions_for_profile_verbose(profile);
    if !tools_verbose_env_enabled() {
        trim_optional_params(&mut defs);
        wire_compact_descriptions(&mut defs);
    }
    defs
}

/// #859 helper — wire-form description compaction. After
/// [`trim_optional_params`] preserves every property entry on the
/// wire (so MCP clients can DISCOVER what knobs exist), the wire
/// payload still has to fit the C5 token budget. Two strategies are
/// applied, in order:
///
/// 1. **Truncate** the top-level tool `description` to the first
///    sentence (anything before `.` / `;` / [`COMPACT_DESCRIPTION_MAX`]
///    bytes, whichever is shorter). A cut that would end on a dangling
///    preposition or `+` is extended up to
///    [`COMPACT_DESCRIPTION_EXTEND_MAX`] so the verb-noun gist
///    survives (#3378). The always-on `memory_capabilities` compact
///    is the one-time pointer at the verbose drilldown
///    ([`CAPABILITIES_COMPACT`]; #3378 unit 3). The verbose call
///    (`memory_capabilities { verbose=true }`) still carries the
///    full short-form description; the wire form stays inside the
///    budget gate at 11000 cl100k tokens (post-D1.6 schemars expansion, was 3500 in pre-D1.6 hand-coded macro).
/// 2. **Strip** numeric / boolean schema defaults that match the
///    JSON-Schema validation no-op (e.g. `"default": 0` on an
///    `integer` with `minimum: 0`). Currently no-op; left as a
///    future-proofing seam so a future tightening doesn't require
///    a fresh trimmer entry point.
fn wire_compact_descriptions(defs: &mut Value) {
    let Some(tools) = defs.get_mut("tools").and_then(Value::as_array_mut) else {
        return;
    };
    for tool in tools.iter_mut() {
        let Some(obj) = tool.as_object_mut() else {
            continue;
        };
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let Some(desc) = obj.get("description").and_then(Value::as_str) else {
            continue;
        };
        let compact = compact_tools_list_description(&name, desc);
        if compact != desc {
            obj.insert("description".to_string(), Value::String(compact));
        }
    }
}

/// Preferred `tools/list` description budget in bytes (#859).
pub const COMPACT_DESCRIPTION_MAX: usize = 32;
/// Extend budget for a dangling 32-byte cut (#3378). When the preferred
/// cut would end on a preposition or `+`, the first sentence is kept
/// if it fits; otherwise the cut walks forward a word at a time.
pub const COMPACT_DESCRIPTION_EXTEND_MAX: usize = 80;

/// Last tokens that mean the compact cut landed mid-phrase.
/// `#3378` named `'Report per-agent +'` / `'Skill body +'`; the rest
/// are the same class (`"Recall memories relevant to a"`), plus `"vs"`
/// (`QUAL-B3`: `"Check action vs"`).
const COMPACT_DANGLING_LAST_TOKENS: &[&str] = &[
    "+", "-", "/", "to", "for", "of", "with", "from", "a", "an", "the", "and", "or", "per", "by",
    "in", "on", "at", "as", "into", "onto", "between", "over", "under", "via", "vs",
];

/// Minimum trimmed prefix length before an unclosed `(` required to strip the
/// trailing parenthetical instead of extending the compact label (`QUAL-B3`).
const COMPACT_MIN_UNCLOSED_PAREN_PREFIX: usize = 10;

/// Compact `tools/list` label for the always-on bootstrap (#3378 unit 3
/// ruling). One pointer on the wire, zero per-tool suffix cost. This
/// label **bypasses** [`compact_description`] (it contains `;`, which
/// would otherwise cut the gist at the first sentence), so the length
/// pin is [`COMPACT_DESCRIPTION_EXTEND_MAX`] rather than
/// [`COMPACT_DESCRIPTION_MAX`]. Full prose / schema lives on
/// `memory_capabilities { verbose=true }`.
pub const CAPABILITIES_COMPACT: &str =
    "Discover runtime capabilities; full per-tool docs: verbose=true";

const _: () = assert!(CAPABILITIES_COMPACT.len() <= COMPACT_DESCRIPTION_EXTEND_MAX);

/// Compact a `tools/list` description. The capabilities bootstrap uses
/// [`CAPABILITIES_COMPACT`] so the pointer sits once on the always-on
/// tool; every other tool is a 32/80 gist with no uniform suffix.
pub fn compact_tools_list_description(name: &str, desc: &str) -> String {
    if name == tool_names::MEMORY_CAPABILITIES {
        CAPABILITIES_COMPACT.to_string()
    } else {
        compact_description(desc)
    }
}

/// Truncate a tool's short-form description to the first sentence
/// (or a word-boundary cut at [`COMPACT_DESCRIPTION_MAX`]), preserving
/// the verb-noun gist so display surfaces have a label.
///
/// Strategy:
/// 1. If the full description is ≤ [`COMPACT_DESCRIPTION_MAX`] bytes,
///    keep it verbatim.
/// 2. If a sentence terminator (`.` / `;`) sits at or before that
///    mark, cut just before it.
/// 3. Otherwise cut at the last whitespace before the mark so a word
///    is never split. The prefix is always a char-boundary-safe slice
///    (OWNERSHIP-15): a UTF-8 em-dash on the 32-byte edge must not
///    panic.
/// 4. If that preferred cut ends on a dangling last token (`+`,
///    preposition, article, conjunction — #3378), take the first
///    sentence when it fits in [`COMPACT_DESCRIPTION_EXTEND_MAX`],
///    else walk forward a word at a time up to that extend cap
///    (budget-by-tool: only the dangling tools spend the extra bytes).
pub fn compact_description(s: &str) -> String {
    finish_compact(compact_description_inner(s))
}

/// Strip any trailing unclosed `(` clause plus trailing `,` / `:` (and
/// surrounding whitespace) from a compact label. A word-walk can stop on a
/// token that still carries list punctuation (`memory_forget` shipped
/// `"… a pattern,"` after unit 1) or mid-parenthetical (`QUAL-B3`: e.g.
/// `"Register an entity (canonical"` -> `"Register an entity"`).
fn finish_compact(mut s: String) -> String {
    while has_unclosed_paren(&s)
        && let Some(idx) = s.rfind('(')
    {
        s.truncate(idx);
    }
    s.trim_end_matches(|c: char| matches!(c, ',' | ':') || c.is_whitespace())
        .to_string()
}

fn has_unclosed_paren(s: &str) -> bool {
    s.bytes().filter(|&b| b == b'(').count() > s.bytes().filter(|&b| b == b')').count()
}

fn strip_unclosed_paren_prefix(s: &str) -> &str {
    let mut cur = s;
    while has_unclosed_paren(cur)
        && let Some(idx) = cur.rfind('(')
    {
        cur = &cur[..idx];
    }
    cur.trim_end()
}

fn compact_description_inner(s: &str) -> String {
    if s.len() <= COMPACT_DESCRIPTION_MAX {
        return s.to_string();
    }
    let preferred = cut_at_sentence_or_word(s, COMPACT_DESCRIPTION_MAX);
    if !compact_ends_dangling(&preferred) {
        return preferred;
    }
    if let Some(sentence) = first_sentence_if_within(s, COMPACT_DESCRIPTION_EXTEND_MAX)
        && !compact_ends_dangling(&sentence)
    {
        return sentence;
    }
    let mut cut = preferred.len();
    let mut compact = preferred;
    while compact_ends_dangling(&compact) {
        let Some(next) = next_word_end(s, cut) else {
            break;
        };
        if next > COMPACT_DESCRIPTION_EXTEND_MAX {
            break;
        }
        cut = next;
        compact = s[..cut].to_string();
        if let Some(idx) = compact.find(['.', ';']) {
            compact = compact[..idx].to_string();
            break;
        }
    }
    if compact_ends_dangling(&compact) {
        drop_trailing_dangling(&compact)
    } else {
        compact
    }
}

/// Byte prefix of `s` ending on a UTF-8 char boundary (OWNERSHIP-15).
fn byte_prefix(s: &str, max_bytes: usize) -> &str {
    let mut end = max_bytes.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn cut_at_sentence_or_word(s: &str, max_bytes: usize) -> String {
    let slice = byte_prefix(s, max_bytes);
    if let Some(idx) = slice.find(['.', ';']) {
        return s[..idx].to_string();
    }
    if let Some(idx) = slice.rfind(char::is_whitespace) {
        return s[..idx].to_string();
    }
    slice.to_string()
}

fn first_sentence_if_within(s: &str, max_bytes: usize) -> Option<String> {
    let slice = byte_prefix(s, max_bytes);
    slice.find(['.', ';']).map(|idx| s[..idx].to_string())
}

fn next_word_end(s: &str, cut: usize) -> Option<usize> {
    let rest = s.get(cut..)?;
    let trimmed = rest.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let skip = rest.len() - trimmed.len();
    let word_len = trimmed
        .find(|c: char| c.is_whitespace() || c == '—' || c == '.' || c == ';')
        .unwrap_or(trimmed.len());
    if word_len == 0 {
        return None;
    }
    Some(cut + skip + word_len)
}

fn compact_last_token(s: &str) -> &str {
    let s = s.trim_end_matches(|c: char| {
        c.is_whitespace() || matches!(c, '.' | ';' | ',' | ':' | ')' | '(' | '—' | '-')
    });
    s.rsplit(|c: char| c.is_whitespace() || c == '—')
        .next()
        .unwrap_or("")
}

pub fn compact_ends_dangling(s: &str) -> bool {
    if has_unclosed_paren(s) {
        let prefix = strip_unclosed_paren_prefix(s);
        if prefix.len() < COMPACT_MIN_UNCLOSED_PAREN_PREFIX {
            return true;
        }
        let tok = compact_last_token(prefix);
        return COMPACT_DANGLING_LAST_TOKENS
            .iter()
            .any(|d| d.eq_ignore_ascii_case(tok));
    }
    let tok = compact_last_token(s);
    COMPACT_DANGLING_LAST_TOKENS
        .iter()
        .any(|d| d.eq_ignore_ascii_case(tok))
}

fn drop_trailing_dangling(s: &str) -> String {
    let tok = compact_last_token(s);
    if tok.is_empty() {
        return s.trim().to_string();
    }
    let Some(idx) = s.rmatch_indices(tok).next() else {
        return s.trim().to_string();
    };
    s[..idx.0].trim_end().to_string()
}

/// Round-4 — process-level escape hatch from the C4 trim used by
/// [`tool_definitions_for_profile`]. Reads `AI_MEMORY_TOOLS_VERBOSE`
/// once and accepts `1` or `true` (case-insensitive) as the truthy
/// values; anything else (including absent) is false. Cached behind a
/// `OnceLock` so the hot tools/list path doesn't re-stat the env on
/// every call.
fn tools_verbose_env_enabled() -> bool {
    static CACHED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CACHED.get_or_init(|| {
        std::env::var("AI_MEMORY_TOOLS_VERBOSE")
            .ok()
            .is_some_and(|v| crate::security_profile::is_truthy(&v))
    })
}

/// v0.7 C4 — full-SCHEMA-SHAPE (verbose) variant of
/// [`tool_definitions_for_profile`]. Returns every optional param and
/// every default (`type`, `enum`, `default`, `minimum`, `maximum`,
/// `required`, `items`) — but NOT the natural-language prose: the
/// body calls [`strip_docs_from_tools`], so the top-level `docs`
/// field AND every per-property `description` string under
/// `inputSchema.properties.*` are stripped here too (#1648 doc
/// truth-fix; the pre-#1648 claim of "every per-property description"
/// was false). Used by the `memory_capabilities { verbose=true }`
/// opt-in path so power users / NHI agents can still set the
/// long-tail knobs (`confidence`, `priority`, `tier`, `metadata`,
/// `agent_id`, …) without restarting the MCP server with a different
/// profile.
///
/// v0.7 C2 — the verbose flag controls only whether
/// `inputSchema.properties` is trimmed (C4); the C2 strip
/// ([`strip_docs_from_tools`]: top-level `docs` + nested per-property
/// `description`s) runs on the verbose path as well. To recover the
/// full prose surface, call [`tool_definitions`] directly.
pub fn tool_definitions_for_profile_verbose(profile: &crate::profile::Profile) -> Value {
    let mut defs = tool_definitions();
    if let Some(arr) = defs.get_mut("tools").and_then(|t| t.as_array_mut()) {
        arr.retain(|tool| {
            tool.get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| profile.loads(name))
        });
        strip_docs_from_tools(arr);
    }
    defs
}

/// v0.7 C2 — strip every long-form natural-language string from a
/// `tools[]` array so the bare `tools/list` payload stays inside the
/// C5 token budget (≤ 11000 cl100k tokens for the full profile (post-D1.6)).
///
/// Removed:
/// - The top-level `docs` field (the long-form prose mirror of
///   `description`).
/// - Every `description` string nested under
///   `inputSchema.properties.*` — agents that need parameter prose
///   should re-fetch with `memory_capabilities { family=<f>,
///   include_schema: true, verbose: true }`, which calls
///   [`tool_definitions`] directly without stripping.
///
/// Preserved on the bare path:
/// - The top-level short `description` (≤ 50 cl100k tokens).
/// - The full `inputSchema` shape (`type`, `enum`, `default`,
///   `minimum`, `maximum`, `required`, `items`) so callers can still
///   construct valid argument objects without a verbose drilldown.
pub fn strip_docs_from_tools(tools: &mut [Value]) {
    for tool in tools.iter_mut() {
        let Some(obj) = tool.as_object_mut() else {
            continue;
        };
        obj.remove("docs");
        if let Some(input_schema) = obj.get_mut("inputSchema").and_then(Value::as_object_mut) {
            // **v0.7.0 #987/#988 update.** D1.6 schemars-derived schemas
            // emit additional metadata the legacy hand-coded macro didn't:
            // - top-level `description` on the request struct itself
            // - `$schema` reference
            // - `title` field
            // - `definitions` map for `$ref`-resolved untagged enums
            //   (e.g. `RecallKindsFilter::Many(Vec<String>) | One(String)`)
            //
            // The wire form is a discovery surface for NHI agents; the
            // verbose drilldown (`memory_capabilities { verbose=true }`)
            // is the prose surface. Strip the schemars-only metadata
            // from the wire to keep the post-D1.6 trimmed-payload
            // ceiling honest.
            input_schema.remove("description");
            input_schema.remove("$schema");
            input_schema.remove("title");
            if let Some(defs) = input_schema
                .get_mut("definitions")
                .and_then(Value::as_object_mut)
            {
                for (_name, def_value) in defs.iter_mut() {
                    strip_description_recursively(def_value);
                }
            }
            if let Some(props) = input_schema
                .get_mut("properties")
                .and_then(Value::as_object_mut)
            {
                for (_param_name, prop_value) in props.iter_mut() {
                    strip_description_recursively(prop_value);
                }
            }
        }
    }
}

/// #859 helper — walk a property value and drop every `description`
/// key encountered, including inside nested `properties` maps and
/// `oneOf` / `anyOf` / `allOf` branch arrays. Idempotent.
///
/// v0.7.0 #1058 (Agent-4 F4) — also drops every `default: null` key.
/// Every `Option<T>` field on a schemars-derived request struct emits
/// `default: null` on the wire (≈170 entries in `tools_list_full.json`,
/// cumulative ~700-1000 cl100k tokens of pure noise — the pre-D1.6
/// hand-coded `tool_definitions` macro never emitted these). Stripping
/// keeps wire payloads honest about which defaults are load-bearing
/// (numeric / boolean / short-enum defaults that callers need to
/// construct valid arguments) while dropping the schemars-only
/// `null` noise.
fn strip_description_recursively(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.remove("description");
            // Strip schemars doc-comment `title` prose on schema nodes (never
            // inside a `properties` map where `"title"` may be a param name).
            if map.contains_key("type")
                || map.contains_key("anyOf")
                || map.contains_key("oneOf")
                || map.contains_key("$ref")
            {
                map.remove("title");
            }
            // v0.7.0 #1058 — drop `default: null` (schemars-only noise).
            if let Some(Value::Null) = map.get("default") {
                map.remove("default");
            }
            // Drop long string defaults (>32 chars of prose) — short
            // numeric / boolean / enum defaults are load-bearing for
            // client-side argument construction so stay.
            if let Some(default) = map.get("default")
                && default.as_str().is_some_and(|s| s.len() > 32)
            {
                map.remove("default");
            }
            for (_, child) in map.iter_mut() {
                strip_description_recursively(child);
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                strip_description_recursively(item);
            }
        }
        _ => {}
    }
}

/// v0.7 C2 — canonical tool catalog. Each tool entry carries a short
/// one-sentence `description` (≤ 50 cl100k_base tokens) and a
/// long-form `docs` field with the full prose + examples. The
/// always-on `tools/list` payload strips `docs` via
/// [`tool_definitions_for_profile`]; callers wanting the verbose form
/// invoke `memory_capabilities { family=<f>, verbose: true }` which
/// preserves `docs` so an NHI can drill in without reloading the
/// full-fat catalog into context.
pub fn tool_definitions() -> Value {
    // v0.7.0 #1077 — cache the deterministic catalog Value in a
    // `OnceLock<Value>`. `registered_tools()` is build-time static,
    // so the full catalog is invariant across the daemon lifetime.
    // Pre-#1077 every MCP `tools/list` request paid the full
    // schemars expansion across every registered tool; post-#1077 every call
    // after boot is a single `Value::clone()` of the cached payload.
    static CACHE: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| {
            let tools: Vec<Value> = registered_tools()
                .iter()
                .map(RegisteredTool::to_value)
                .collect();
            json!({
                "toolsVersion": TOOLS_VERSION,
                "tools": tools,
            })
        })
        .clone()
}

/// Round-2 F13 — overlay per-tool `inputSchema` and/or `docstring`
/// onto the top-level `tools[]` array of a v2/v3 capabilities
/// response. Called on the no-family path when `include_schema=true`
/// and/or `verbose=true` is set on the top-level
/// `memory_capabilities` invocation. Without an overlay, those
/// flags were inert at the top level (only the family drilldown
/// honoured them).
///
/// `include_schema=true` — inject the canonical
/// `tool_definitions()[name].inputSchema` for every tool entry.
/// `verbose=true` — inject `docstring` (sourced from the long-form
/// `docs` field on `tool_definitions()`).
///
/// Tools that aren't currently loaded under the active profile (i.e.
/// `loaded=false` in the v3 `tools[]`) get the same overlay so a
/// caller can decide whether to drill in via
/// `memory_load_family`/`memory_smart_load`.
pub fn overlay_tool_payloads(
    obj: &mut serde_json::Map<String, Value>,
    _profile: &crate::profile::Profile,
    include_schema: bool,
    verbose: bool,
) {
    if !include_schema && !verbose {
        return;
    }

    // Build a name → (docs, inputSchema) lookup from the canonical
    // tool catalog. Done once per call; cheap (~50 entries).
    //
    // v0.7.0 #1059 (Agent-4 F5) — when `verbose=false` the caller is
    // asking for the trimmed wire shape. Pre-#1059 this function
    // injected the FULL unstripped schemars `inputSchema` regardless
    // of the verbose flag — including schemars-only metadata
    // (top-level `description`, `$schema`, `title`, nested
    // `definitions.*.description`, per-property `description`,
    // `default: null`) that the bare `tools/list` payload strips via
    // `strip_docs_from_tools`. The asymmetric gate meant a caller
    // sending `include_schema=true, verbose=false` got a noisier
    // payload than the bare `tools/list` they would have received
    // with no overlay.
    //
    // Post-#1059 the lookup runs through `strip_docs_from_tools`
    // when `verbose=false` so the overlay matches the bare wire
    // contract. When `verbose=true` the caller is explicitly asking
    // for the prose surface — preserve the un-stripped schemas.
    let defs = if verbose {
        tool_definitions()
    } else {
        let mut defs = tool_definitions();
        if let Some(arr) = defs.get_mut("tools").and_then(Value::as_array_mut) {
            strip_docs_from_tools(arr);
        }
        defs
    };
    let lookup: std::collections::HashMap<String, (Option<Value>, Option<Value>)> = defs
        .get("tools")
        .and_then(Value::as_array)
        .map(|tools| {
            tools
                .iter()
                .filter_map(|t| {
                    let name = t
                        .get(crate::param_names::NAME)
                        .and_then(Value::as_str)?
                        .to_string();
                    let docs = t.get("docs").cloned();
                    let schema = t.get("inputSchema").cloned();
                    Some((name, (docs, schema)))
                })
                .collect()
        })
        .unwrap_or_default();

    // The v3 response carries a top-level `tools` array of
    // `ToolEntry` objects; the v2 response does not. For v2 callers
    // passing include_schema/verbose, synthesize a parallel
    // `tool_payloads` array so the overlay is still discoverable
    // without disturbing the v2 wire shape.
    if let Some(tools) = obj.get_mut("tools").and_then(Value::as_array_mut) {
        for tool in tools.iter_mut() {
            let Some(tool_obj) = tool.as_object_mut() else {
                continue;
            };
            let Some(name) = tool_obj
                .get(crate::param_names::NAME)
                .and_then(Value::as_str)
            else {
                continue;
            };
            let Some((docs, schema)) = lookup.get(name) else {
                continue;
            };
            if include_schema && let Some(s) = schema {
                tool_obj.insert("inputSchema".to_string(), s.clone());
            }
            if verbose && let Some(d) = docs {
                tool_obj.insert("docstring".to_string(), d.clone());
            }
        }
    } else {
        // v2 path — no `tools` field exists. Synthesize a flat
        // `tool_payloads` array so the overlay is still on the wire.
        let payloads: Vec<Value> = lookup
            .iter()
            .map(|(name, (docs, schema))| {
                let mut entry = serde_json::Map::new();
                entry.insert("name".to_string(), Value::String(name.clone()));
                if include_schema && let Some(s) = schema {
                    entry.insert("inputSchema".to_string(), s.clone());
                }
                if verbose && let Some(d) = docs {
                    entry.insert("docstring".to_string(), d.clone());
                }
                Value::Object(entry)
            })
            .collect();
        obj.insert("tool_payloads".to_string(), Value::Array(payloads));
    }
}

#[cfg(test)]
mod qual_b3_compact_description_tests {
    use super::*;
    use crate::profile::Profile;

    #[test]
    fn every_registered_tool_compact_description_is_clean_and_balanced_qual_b3() {
        let defs = tool_definitions_for_profile(&Profile::full());
        let tools = defs
            .get("tools")
            .and_then(Value::as_array)
            .expect("tools array");
        assert!(!tools.is_empty(), "tool catalog must not be empty");

        let mut violations: Vec<String> = Vec::new();
        for tool in tools {
            let name = tool
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("<unnamed>");
            let desc = tool
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("");
            if desc.is_empty() || desc.len() < COMPACT_MIN_UNCLOSED_PAREN_PREFIX {
                violations.push(format!("{name}: too short ({:?})", desc));
            }
            if desc.len() > COMPACT_DESCRIPTION_EXTEND_MAX {
                violations.push(format!(
                    "{name}: exceeds extend cap {} ({} bytes: {:?})",
                    COMPACT_DESCRIPTION_EXTEND_MAX,
                    desc.len(),
                    desc
                ));
            }
            let opens = desc.bytes().filter(|&b| b == b'(').count();
            let closes = desc.bytes().filter(|&b| b == b')').count();
            if opens != closes {
                violations.push(format!("{name}: unbalanced parentheses ({:?})", desc));
            }
            if desc.ends_with(',')
                || desc.ends_with(':')
                || desc.ends_with("...")
                || desc.ends_with('\u{2026}')
            {
                violations.push(format!(
                    "{name}: trailing punctuation/ellipsis ({:?})",
                    desc
                ));
            }
            if compact_ends_dangling(desc) {
                violations.push(format!("{name}: ends dangling ({:?})", desc));
            }
        }
        assert!(
            violations.is_empty(),
            "QUAL-B3 compact description violations:\n{}",
            violations.join("\n")
        );

        let desc_of = |target: &str| -> String {
            tools
                .iter()
                .find(|t| t.get("name").and_then(Value::as_str) == Some(target))
                .and_then(|t| t.get("description").and_then(Value::as_str))
                .unwrap_or_else(|| panic!("missing tool {target}"))
                .to_string()
        };

        assert_eq!(
            desc_of("memory_check_agent_action"),
            "Check action vs governance_rules (#691)"
        );
        assert_eq!(desc_of("memory_entity_register"), "Register an entity");
        assert_eq!(desc_of("memory_promote"), "Promote a memory to long");
        assert_eq!(desc_of("memory_archive_stats"), "Show archive statistics");
        assert_eq!(
            desc_of("memory_skill_retire"),
            "Retire (hide + block re-register) or unretire a skill lineage"
        );
    }
}
