// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! TOON (Token-Oriented Object Notation) serializer for ai-memory.
//!
//! TOON is a token-efficient alternative to JSON designed for LLM communication.
//! Arrays of objects declare field names once as a header, then list values row
//! by row using pipe delimiters — eliminating 40-60% of repeated field-name tokens.
//!
//! Reference: <https://www.tensorlake.ai/blog-posts/toon-vs-json>

use crate::models::field_names;
use serde_json::Value;
use std::fmt::Write;

/// #1558 batch 5 wave 3 — canonical wire name of the compact TOON
/// output format (`format: "toon_compact"` on `memory_recall` /
/// `memory_list` / `memory_search` / `memory_session_start`, and the
/// MCP dispatch default when the caller omits `format`). The
/// non-compact variant keeps its short `"toon"` literal at the
/// dispatch sites.
pub const FORMAT_TOON_COMPACT: &str = "toon_compact";

/// #1579 B4 — canonical wire name of the JSON format (the HTTP
/// default; MCP keeps its own `toon_compact` default at the dispatch
/// layer in `src/mcp/mod.rs`).
pub const FORMAT_JSON: &str = "json";

/// #1579 B4 — canonical wire name of the non-compact TOON format.
pub const FORMAT_TOON: &str = "toon";

/// #1579 B4 — negotiated response format for the HTTP recall/search
/// surfaces (`?format=` query param / `format` body field). The MCP
/// surface has shipped TOON since v0.6.x with a `toon_compact`
/// default (~79% smaller than JSON); this enum exposes the SAME
/// encoder over HTTP with a backwards-compatible `json` default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WireFormat {
    /// `application/json` envelope — the HTTP default (v0.6.x
    /// backwards compat).
    #[default]
    Json,
    /// Non-compact TOON (`text/plain`): full column set.
    Toon,
    /// Compact TOON (`text/plain`): trimmed column set, ~79% smaller
    /// than the JSON envelope on memory rows.
    ToonCompact,
}

/// #1579 B4 — SSOT rejection message for an unrecognised `format`
/// value. Composed from the canonical format-name consts so the wire
/// message can never drift from the accepted set.
#[must_use]
pub fn invalid_format_msg(got: &str) -> String {
    format!(
        "invalid format '{got}': expected one of {FORMAT_JSON}, {FORMAT_TOON}, {FORMAT_TOON_COMPACT}"
    )
}

impl WireFormat {
    /// Parse the HTTP `format` parameter. `None` (param omitted)
    /// resolves to the [`Self::Json`] default; an unrecognised value
    /// is an `Err` carrying the SSOT message from
    /// [`invalid_format_msg`] (the handlers map it to `400`).
    ///
    /// # Errors
    ///
    /// Returns `Err(message)` when `raw` is `Some` of anything other
    /// than [`FORMAT_JSON`] / [`FORMAT_TOON`] / [`FORMAT_TOON_COMPACT`].
    pub fn parse_http(raw: Option<&str>) -> Result<Self, String> {
        match raw {
            None => Ok(Self::Json),
            Some(s) => Self::parse_named(s),
        }
    }

    /// #3803 — parse the MCP `format` tool argument for the four
    /// TOON-rendering tools (`memory_recall` / `memory_list` /
    /// `memory_search` / `memory_session_start`). `None` (argument
    /// omitted) resolves to the [`Self::ToonCompact`] MCP default; an
    /// unrecognised value is the SAME `Err` [`parse_http`](Self::parse_http)
    /// returns, so the two surfaces refuse the same vocabulary with the
    /// same sentence. Before #3803 the dispatch matched four exact
    /// literals and let everything else fall through to pretty JSON —
    /// `format:"TOON_COMPACT"` cost 10.7x the tokens of the default on
    /// every call and the caller was never told.
    ///
    /// # Errors
    ///
    /// Returns `Err(message)` when `raw` is `Some` of anything other
    /// than [`FORMAT_JSON`] / [`FORMAT_TOON`] / [`FORMAT_TOON_COMPACT`].
    pub fn parse_mcp(raw: Option<&str>) -> Result<Self, String> {
        match raw {
            None => Ok(Self::ToonCompact),
            Some(s) => Self::parse_named(s),
        }
    }

    /// The ONE vocabulary both surfaces share — exact, case-sensitive.
    fn parse_named(s: &str) -> Result<Self, String> {
        if s == FORMAT_JSON {
            Ok(Self::Json)
        } else if s == FORMAT_TOON {
            Ok(Self::Toon)
        } else if s == FORMAT_TOON_COMPACT {
            Ok(Self::ToonCompact)
        } else {
            Err(invalid_format_msg(s))
        }
    }
}

/// Standard memory fields in TOON column order.
const MEMORY_FIELDS: &[&str] = &[
    "id",
    "title",
    "tier",
    "namespace",
    "priority",
    field_names::CONFIDENCE,
    "score",
    field_names::ACCESS_COUNT,
    "tags",
    "source",
    field_names::CREATED_AT,
    field_names::UPDATED_AT,
    "metadata",
    CONTENT_PRINCIPAL_COLUMN,
];

/// #8443: the effective content principal of a row, surfaced as a top-level
/// column like `agent_id`, so a reader of any TOON format can tell whose
/// content a row is. The cell is exactly what the formation fold
/// ([`crate::role_grounding::effective_principals_with`]) assigns the row for
/// the reader: a stored or share/import marker, else the author when the
/// author is not the reader, else `unknown` when the provenance is unknowable.
/// Empty means the reader's own unmarked content; with no reader there is no
/// owner (sec M2), so no row renders empty.
const CONTENT_PRINCIPAL_COLUMN: &str = crate::models::sentinels::META_CONTENT_PRINCIPAL;

/// Compact memory fields — omits timestamps for tighter output.
/// Includes `agent_id` (pulled out of `metadata.agent_id`) so AI clients using
/// the default compact format can see provenance without switching to
/// non-compact TOON or JSON. See issue #199.
const MEMORY_FIELDS_COMPACT: &[&str] = &[
    "id",
    "title",
    "tier",
    "namespace",
    "priority",
    "score",
    "tags",
    "agent_id",
    CONTENT_PRINCIPAL_COLUMN,
];

/// Serialize a recall/list/search response to TOON format.
///
/// Input: a JSON object with `"memories"` (array of objects) and optional metadata fields.
/// Output: TOON string with header + pipe-delimited rows.
///
/// Example output:
/// ```text
/// count:3|mode:hybrid
/// memories[id|title|tier|namespace|priority|confidence|score|access_count|tags|source|created_at|updated_at]:
/// abc123|PostgreSQL 16|long|infra|9|1.0|0.763|2|postgres,database|claude|2026-04-03T15:00:00+00:00|2026-04-03T15:00:00+00:00
/// def456|Redis cache|long|infra|8|1.0|0.541|0|redis,cache|claude|2026-04-03T15:01:00+00:00|2026-04-03T15:01:00+00:00
/// ```
pub fn memories_to_toon(response: &Value, compact: bool) -> String {
    memories_to_toon_for(response, compact, None)
}

/// [`memories_to_toon`] rendered for a known reading caller (issue #8443, code
/// L7). The `content_principal` cell is the effective principal the formation
/// fold assigns the row with `reader` as the owner (see
/// `CONTENT_PRINCIPAL_COLUMN`). A marker that names the reader (compared
/// without regard to letter case) renders as `unknown`: content that claims
/// the reader as its principal is not the reader's own content. `None` (a
/// local operator, no bound owner) renders a stored marker as stored and an
/// unmarked row under its author.
pub fn memories_to_toon_for(response: &Value, compact: bool, reader: Option<&str>) -> String {
    let fields = if compact {
        MEMORY_FIELDS_COMPACT
    } else {
        MEMORY_FIELDS
    };
    let mut out = String::with_capacity(1024);

    // Metadata line — key:value pairs for non-array fields
    let mut meta = Vec::new();
    if let Some(count) = response.get("count") {
        meta.push(format!("count:{count}"));
    }
    if let Some(mode) = response.get("mode").and_then(|v| v.as_str()) {
        meta.push(format!("mode:{mode}"));
    }
    // Task 1.11: surface token budget info in the meta line when present.
    if let Some(used) = response.get(field_names::TOKENS_USED) {
        meta.push(format!("tokens_used:{used}"));
    }
    if let Some(budget) = response.get(field_names::BUDGET_TOKENS) {
        meta.push(format!("budget_tokens:{budget}"));
    }
    // #3802: a budget-truncated recall must be distinguishable from a
    // small result on the DEFAULT wire format. The recall handler files
    // the truncation verdict under the nested `meta` object
    // (`memories_dropped` / `budget_overflow` / `budget_tokens_remaining`,
    // `src/mcp/tools/recall.rs::decorate_budget`); before this fix the
    // TOON renderer discarded that object and only the JSON twin of the
    // same call could show four of five memories were withheld.
    if let Some(budget_meta) = response.get("meta").and_then(Value::as_object) {
        for key in [
            field_names::MEMORIES_DROPPED,
            field_names::BUDGET_OVERFLOW,
            field_names::BUDGET_TOKENS_REMAINING,
        ] {
            if let Some(value) = budget_meta.get(key) {
                meta.push(format!("{key}:{value}"));
            }
        }
    }
    if !meta.is_empty() {
        out.push_str(&meta.join("|"));
        out.push('\n');
    }

    // Namespace standards — separate section if present
    let mut std_list: Vec<&Value> = Vec::new();
    if let Some(standard) = response.get("standard") {
        std_list.push(standard);
    }
    if let Some(standards) = response.get("standards").and_then(|v| v.as_array()) {
        std_list.extend(standards.iter());
    }
    if !std_list.is_empty() {
        out.push_str("standards[id|title|content]:\n");
        for standard in &std_list {
            let id = format_value(standard.get("id"));
            let title = format_value(standard.get("title"));
            let content = format_value(standard.get("content"));
            let _ = writeln!(out, "{id}|{title}|{content}");
        }
    }

    // Header line — field names declared once
    out.push_str("memories[");
    out.push_str(&fields.join("|"));
    out.push_str("]:\n");

    // Data rows — one per memory
    if let Some(memories) = response.get("memories").and_then(|v| v.as_array()) {
        for mem in memories {
            let row: Vec<String> = fields
                .iter()
                .map(|&field| {
                    // #199: `agent_id` is nested inside metadata in the Memory struct.
                    // Surface it as a top-level TOON column by digging into metadata.
                    if field == CONTENT_PRINCIPAL_COLUMN {
                        principal_cell(mem.get("metadata"), reader)
                    } else if field == "agent_id" {
                        format_value(mem.get("metadata").and_then(|m| m.get(field)))
                    } else {
                        format_value(mem.get(field))
                    }
                })
                .collect();
            out.push_str(&row.join("|"));
            out.push('\n');
        }
    }

    out
}

/// The `content_principal` cell of one row: the EFFECTIVE principal relative
/// to the reader (#8443 sec I1), computed by the formation fold. Metadata that
/// is absent, null or not an object carries no author and no marker, so it is
/// read as an empty object: unknowable provenance renders `unknown`, never the
/// empty owner cell (sec S4).
fn principal_cell(metadata: Option<&Value>, reader: Option<&str>) -> String {
    let empty = Value::Object(serde_json::Map::new());
    let meta = metadata.filter(|m| m.is_object()).unwrap_or(&empty);
    let (_, principals) =
        crate::models::role_grounding_core::effective_principals_with(&[meta], reader, None);
    principals
        .into_iter()
        .next()
        .flatten()
        .map_or_else(String::new, |p| escape_toon(p.as_str()))
}

/// Serialize a search response (which uses "results" key) to TOON.
pub fn search_to_toon(response: &Value, compact: bool) -> String {
    search_to_toon_for(response, compact, None)
}

/// [`search_to_toon`] rendered for a known reading caller (see
/// [`memories_to_toon_for`]).
pub fn search_to_toon_for(response: &Value, compact: bool, reader: Option<&str>) -> String {
    // Search uses "results" instead of "memories" — normalize
    if response.get("results").is_some() && response.get("memories").is_none() {
        let mut normalized = response.clone();
        if let Some(results) = response.get("results") {
            normalized["memories"] = results.clone();
        }
        return memories_to_toon_for(&normalized, compact, reader);
    }
    memories_to_toon_for(response, compact, reader)
}

/// Format a single JSON value for TOON output.
fn format_value(val: Option<&Value>) -> String {
    match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => escape_toon(s),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => {
            if *b {
                "1".to_string()
            } else {
                "0".to_string()
            }
        }
        Some(Value::Array(arr)) => {
            // Tags: join with comma
            let items: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect();
            escape_toon(&items.join(","))
        }
        Some(obj @ Value::Object(m)) => {
            if m.is_empty() {
                String::new()
            } else {
                escape_toon(&serde_json::to_string(obj).unwrap_or_default())
            }
        }
    }
}

/// Escape special characters in TOON values.
fn escape_toon(s: &str) -> String {
    if s.contains('|')
        || s.contains('\n')
        || s.contains('\r')
        || s.contains('\\')
        || s.contains(':')
    {
        s.replace('\\', "\\\\")
            .replace('|', "\\|")
            .replace(':', "\\:")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
    } else {
        s.to_string()
    }
}

#[cfg(test)]
#[path = "toon_principal_cell_8684_tests.rs"]
mod principal_cell_8684_tests;

#[cfg(test)]
mod tests;
