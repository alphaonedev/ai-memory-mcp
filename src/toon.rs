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
    let (_, principals) = crate::role_grounding::effective_principals_with(&[meta], reader, None);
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
mod tests {
    use super::*;
    use crate::models::Tier;
    use serde_json::json;

    // -----------------------------------------------------------------
    // #1579 B4 — HTTP `format` param negotiation
    // -----------------------------------------------------------------

    #[test]
    fn issue_1579_b4_wire_format_parse_http() {
        assert_eq!(WireFormat::parse_http(None), Ok(WireFormat::Json));
        assert_eq!(
            WireFormat::parse_http(Some(FORMAT_JSON)),
            Ok(WireFormat::Json)
        );
        assert_eq!(
            WireFormat::parse_http(Some(FORMAT_TOON)),
            Ok(WireFormat::Toon)
        );
        assert_eq!(
            WireFormat::parse_http(Some(FORMAT_TOON_COMPACT)),
            Ok(WireFormat::ToonCompact)
        );
    }

    #[test]
    fn issue_1579_b4_wire_format_rejects_unknown_with_ssot_message() {
        let err = WireFormat::parse_http(Some("yaml")).unwrap_err();
        assert_eq!(err, invalid_format_msg("yaml"));
        assert!(err.contains("json") && err.contains("toon") && err.contains("toon_compact"));
        // Case-sensitive on purpose, on BOTH surfaces: since #3803 the
        // MCP dispatch parses through `parse_mcp`, which shares this
        // vocabulary and this sentence, so the two surfaces agree by
        // construction (before #3803 that agreement was asserted here
        // but the dispatch silently fell through to JSON).
        assert!(WireFormat::parse_http(Some("TOON")).is_err());
        assert_eq!(
            WireFormat::parse_mcp(Some("TOON_COMPACT")).unwrap_err(),
            invalid_format_msg("TOON_COMPACT")
        );
        assert_eq!(
            WireFormat::parse_mcp(Some("yaml")),
            WireFormat::parse_http(Some("yaml"))
        );
    }

    // #3803 — the MCP half of the vocabulary: omitted defaults to the
    // compact TOON the stdio surface has always shipped, the three named
    // formats parse, nothing else does.
    #[test]
    fn issue_3803_wire_format_parse_mcp() {
        assert_eq!(WireFormat::parse_mcp(None), Ok(WireFormat::ToonCompact));
        assert_eq!(
            WireFormat::parse_mcp(Some(FORMAT_JSON)),
            Ok(WireFormat::Json)
        );
        assert_eq!(
            WireFormat::parse_mcp(Some(FORMAT_TOON)),
            Ok(WireFormat::Toon)
        );
        assert_eq!(
            WireFormat::parse_mcp(Some(FORMAT_TOON_COMPACT)),
            Ok(WireFormat::ToonCompact)
        );
        assert!(WireFormat::parse_mcp(Some("")).is_err());
        assert!(WireFormat::parse_mcp(Some("Toon")).is_err());
    }

    #[test]
    fn empty_memories() {
        let resp = json!({"memories": [], "count": 0, "mode": "keyword"});
        let toon = memories_to_toon(&resp, false);
        assert!(toon.contains("count:0"));
        assert!(toon.contains("mode:keyword"));
        assert!(toon.contains("memories["));
        // No data rows
        let lines: Vec<&str> = toon.lines().collect();
        assert_eq!(lines.len(), 2); // meta + header
    }

    #[test]
    fn single_memory() {
        let resp = json!({
            "memories": [{
                "id": "abc-123",
                "title": "PostgreSQL config",
                "tier": Tier::Long.as_str(),
                "namespace": "infra",
                "priority": 9,
                "confidence": 1.0,
                "score": 0.763,
                "access_count": 2,
                "tags": ["postgres", "database"],
                "source": "claude",
                "created_at": "2026-04-03T15:00:00+00:00",
                "updated_at": "2026-04-03T15:00:00+00:00"
            }],
            "count": 1,
            "mode": "hybrid"
        });
        let toon = memories_to_toon(&resp, false);
        let lines: Vec<&str> = toon.lines().collect();
        assert_eq!(lines.len(), 3); // meta + header + 1 row
        assert!(
            lines[2].starts_with("abc-123|PostgreSQL config|long|infra|9|"),
            "got: {}",
            lines[2]
        );
        assert!(lines[2].contains("postgres,database"));
        assert!(lines[2].contains("claude"));
    }

    #[test]
    fn compact_mode_fewer_fields() {
        let resp = json!({
            "memories": [{"id": "x", "title": "Test", "tier": Tier::Mid.as_str(), "namespace": "test", "priority": 5, "score": 0.5, "tags": []}],
            "count": 1
        });
        let toon = memories_to_toon(&resp, true);
        // #199: agent_id is in the compact header; it's empty when metadata is absent
        // #8443: `content_principal` follows `agent_id` (empty for owner rows).
        assert!(toon.contains(
            "memories[id|title|tier|namespace|priority|score|tags|agent_id|content_principal]:"
        ));
        assert!(!toon.contains("created_at"));
        assert!(!toon.contains("confidence"));
    }

    #[test]
    fn compact_mode_surfaces_agent_id_from_metadata() {
        let resp = json!({
            "memories": [{
                "id": "x",
                "title": "Test",
                "tier": Tier::Mid.as_str(),
                "namespace": "test",
                "priority": 5,
                "score": 0.5,
                "tags": [],
                "metadata": {"agent_id": "alice"}
            }],
            "count": 1
        });
        // #8443 sec M2: with no reader there is no owner, so the lone author
        // is named in the content_principal cell after the agent_id cell.
        let toon = memories_to_toon(&resp, true);
        let row = toon.lines().last().unwrap();
        assert!(
            row.ends_with("|alice|alice"),
            "agent_id precedes the content_principal column; row: {row}"
        );
        // The reader's own unmarked row is owner content: an empty cell.
        let toon = memories_to_toon_for(&resp, true, Some("alice"));
        let row = toon.lines().last().unwrap();
        assert!(
            row.ends_with("|alice|"),
            "the reader's own row has an empty content_principal cell; row: {row}"
        );
    }

    #[test]
    fn pipe_in_title_escaped() {
        let resp = json!({"memories": [{"id": "x", "title": "A|B", "tier": Tier::Mid.as_str()}], "count": 1});
        let toon = memories_to_toon(&resp, true);
        assert!(toon.contains("A\\|B"));
    }

    #[test]
    fn multiple_memories_token_savings() {
        // Demonstrate: 3 memories, field names appear only once
        let resp = json!({
            "memories": [
                {"id": "a", "title": "Memory 1", "tier": Tier::Long.as_str(), "namespace": "test", "priority": 9, "score": 0.9, "tags": ["t1"]},
                {"id": "b", "title": "Memory 2", "tier": Tier::Mid.as_str(), "namespace": "test", "priority": 7, "score": 0.7, "tags": ["t2"]},
                {"id": "c", "title": "Memory 3", "tier": Tier::Short.as_str(), "namespace": "test", "priority": 5, "score": 0.5, "tags": ["t3"]}
            ],
            "count": 3,
            "mode": "hybrid"
        });
        let toon = memories_to_toon(&resp, true);
        let json_str = serde_json::to_string(&resp).unwrap();
        // TOON should be significantly shorter than JSON
        assert!(
            toon.len() < json_str.len(),
            "TOON ({}) should be shorter than JSON ({})",
            toon.len(),
            json_str.len()
        );
    }

    #[test]
    fn search_results_key() {
        let resp = json!({"results": [{"id": "x", "title": "Found", "tier": Tier::Mid.as_str()}], "count": 1});
        let toon = search_to_toon(&resp, true);
        assert!(toon.contains("memories["));
        assert!(toon.contains("Found"));
    }

    // -----------------------------------------------------------------
    // W11/S11b — token-savings size invariant + round-trip-ish check
    // -----------------------------------------------------------------

    /// Build a fixed 5-memory fixture so the size invariant is reproducible.
    fn five_memory_fixture() -> Value {
        json!({
            "memories": [
                {
                    "id": "01",
                    "title": "PostgreSQL config",
                    "tier": Tier::Long.as_str(),
                    "namespace": "infra",
                    "priority": 9,
                    "confidence": 1.0,
                    "score": 0.91,
                    "access_count": 4,
                    "tags": ["postgres", "database"],
                    "source": "claude",
                    "created_at": "2026-04-03T15:00:00+00:00",
                    "updated_at": "2026-04-03T15:00:00+00:00",
                    "metadata": {"agent_id": "alice"}
                },
                {
                    "id": "02",
                    "title": "Redis cache strategy",
                    "tier": Tier::Long.as_str(),
                    "namespace": "infra",
                    "priority": 8,
                    "confidence": 0.95,
                    "score": 0.84,
                    "access_count": 2,
                    "tags": ["redis", "cache"],
                    "source": "claude",
                    "created_at": "2026-04-03T15:01:00+00:00",
                    "updated_at": "2026-04-03T15:01:00+00:00",
                    "metadata": {"agent_id": "alice"}
                },
                {
                    "id": "03",
                    "title": "BIND9 custom build",
                    "tier": Tier::Mid.as_str(),
                    "namespace": "infra/dns",
                    "priority": 7,
                    "confidence": 0.9,
                    "score": 0.71,
                    "access_count": 1,
                    "tags": ["bind", "dns"],
                    "source": "user",
                    "created_at": "2026-04-03T15:02:00+00:00",
                    "updated_at": "2026-04-03T15:02:00+00:00",
                    "metadata": {"agent_id": "bob"}
                },
                {
                    "id": "04",
                    "title": "Kubernetes pod recovery",
                    "tier": Tier::Mid.as_str(),
                    "namespace": "platform/k8s",
                    "priority": 6,
                    "confidence": 0.85,
                    "score": 0.62,
                    "access_count": 0,
                    "tags": ["k8s", "ops"],
                    "source": "hook",
                    "created_at": "2026-04-03T15:03:00+00:00",
                    "updated_at": "2026-04-03T15:03:00+00:00",
                    "metadata": {"agent_id": "carol"}
                },
                {
                    "id": "05",
                    "title": "Vault secrets rotation",
                    "tier": Tier::Short.as_str(),
                    "namespace": "security",
                    "priority": 5,
                    "confidence": 0.8,
                    "score": 0.55,
                    "access_count": 3,
                    "tags": ["vault", "secrets"],
                    "source": "api",
                    "created_at": "2026-04-03T15:04:00+00:00",
                    "updated_at": "2026-04-03T15:04:00+00:00",
                    "metadata": {"agent_id": "dave"}
                }
            ],
            "count": 5,
            "mode": "hybrid"
        })
    }

    #[test]
    fn test_toon_size_invariant_5_memories_under_threshold() {
        // Published claim: TOON shaves ~40-79% off JSON for memory rows.
        // We pin a lenient 65% upper bound (≤ 0.65 * JSON_BYTES) for the
        // compact format on a fixed 5-memory fixture. Catches regressions
        // without being so tight that minor format tweaks break CI.
        let fixture = five_memory_fixture();
        let json_bytes = serde_json::to_string(&fixture).unwrap().len();
        let toon_bytes = memories_to_toon(&fixture, true).len();

        let ratio = (toon_bytes as f64) / (json_bytes as f64);
        assert!(
            ratio < 0.65,
            "TOON size invariant violated: toon={toon_bytes} json={json_bytes} \
             ratio={ratio:.3} (must be < 0.65 for 5-memory compact fixture)"
        );

        // Lower-bound sanity: TOON output must be non-empty and contain
        // at least all 5 ids.
        let toon = memories_to_toon(&fixture, true);
        for id in ["01", "02", "03", "04", "05"] {
            assert!(toon.contains(id), "TOON output missing id `{id}`");
        }
    }

    // -----------------------------------------------------------------
    // W12-H — escape_toon char-by-char + format_value branch coverage
    // -----------------------------------------------------------------

    #[test]
    fn escape_toon_pipe() {
        let s = escape_toon("a|b");
        assert_eq!(s, "a\\|b");
    }

    #[test]
    fn escape_toon_newline() {
        let s = escape_toon("a\nb");
        assert_eq!(s, "a\\nb");
    }

    #[test]
    fn escape_toon_carriage_return() {
        let s = escape_toon("a\rb");
        assert_eq!(s, "a\\rb");
    }

    #[test]
    fn escape_toon_backslash() {
        let s = escape_toon("a\\b");
        // Backslash is doubled first, so `\` → `\\`.
        assert_eq!(s, "a\\\\b");
    }

    #[test]
    fn escape_toon_colon() {
        let s = escape_toon("a:b");
        assert_eq!(s, "a\\:b");
    }

    #[test]
    fn escape_toon_no_special_chars_passthrough() {
        let s = escape_toon("plain text 123");
        assert_eq!(s, "plain text 123");
    }

    #[test]
    fn escape_toon_multiple_specials() {
        let s = escape_toon("a|b:c\nd");
        assert!(s.contains("\\|"));
        assert!(s.contains("\\:"));
        assert!(s.contains("\\n"));
    }

    #[test]
    fn format_value_null_is_empty() {
        let resp = json!({
            "memories": [{"id": null, "title": "t"}],
            "count": 1,
        });
        let toon = memories_to_toon(&resp, true);
        let row = toon.lines().last().unwrap();
        // First field (id) is null → empty string before pipe.
        assert!(row.starts_with("|t|"), "got: {row}");
    }

    #[test]
    fn format_value_bool_serializes_as_zero_one() {
        // Bool → "1" or "0" via format_value. Use a synthetic field.
        let resp = json!({
            "memories": [{"id": "x", "title": true}],
            "count": 1,
        });
        let toon = memories_to_toon(&resp, true);
        let row = toon.lines().last().unwrap();
        assert!(row.contains("|1|"), "true → 1; got: {row}");
    }

    #[test]
    fn format_value_bool_false() {
        let resp = json!({
            "memories": [{"id": "x", "title": false}],
            "count": 1,
        });
        let toon = memories_to_toon(&resp, true);
        let row = toon.lines().last().unwrap();
        assert!(row.contains("|0|"), "false → 0; got: {row}");
    }

    #[test]
    fn format_value_object_empty_is_empty_string() {
        // Empty metadata object → empty string in TOON output.
        let resp = json!({
            "memories": [{
                "id": "x", "title": "t", "tier": Tier::Long.as_str(), "namespace": "n",
                "priority": 1, "confidence": 1.0, "score": 0.5, "access_count": 0,
                "tags": [], "source": "", "created_at": "", "updated_at": "",
                "metadata": {}
            }],
            "count": 1,
        });
        let toon = memories_to_toon(&resp, false);
        // The metadata cell is empty; the trailing content_principal cell is
        // `unknown` because a row with no author is never owner content (#8443 S4).
        let row = toon.lines().last().unwrap();
        assert!(row.ends_with("||unknown"), "got: {row}");
    }

    #[test]
    fn format_value_object_non_empty_serialized_json() {
        let resp = json!({
            "memories": [{
                "id": "x", "title": "t", "tier": Tier::Long.as_str(), "namespace": "n",
                "priority": 1, "confidence": 1.0, "score": 0.5, "access_count": 0,
                "tags": [], "source": "", "created_at": "", "updated_at": "",
                "metadata": {"k": "v"}
            }],
            "count": 1,
        });
        let toon = memories_to_toon(&resp, false);
        // Object becomes JSON-serialized + escaped (`:` → `\:`).
        assert!(toon.contains("k") && toon.contains("v"));
    }

    #[test]
    fn standards_section_emitted_when_present() {
        let resp = json!({
            "memories": [],
            "count": 0,
            "standard": {"id": "s1", "title": "policy", "content": "be nice"}
        });
        let toon = memories_to_toon(&resp, true);
        assert!(toon.contains("standards[id|title|content]:"));
        assert!(toon.contains("s1"));
    }

    #[test]
    fn standards_array_emitted_when_present() {
        let resp = json!({
            "memories": [],
            "count": 0,
            "standards": [
                {"id": "s1", "title": "p1", "content": "c1"},
                {"id": "s2", "title": "p2", "content": "c2"},
            ],
        });
        let toon = memories_to_toon(&resp, true);
        assert!(toon.contains("standards["));
        assert!(toon.contains("s1"));
        assert!(toon.contains("s2"));
    }

    #[test]
    fn meta_line_includes_token_budget() {
        let resp = json!({
            "memories": [],
            "count": 0,
            "tokens_used": 100,
            "budget_tokens": 500,
        });
        let toon = memories_to_toon(&resp, true);
        assert!(toon.contains("tokens_used:100"));
        assert!(toon.contains("budget_tokens:500"));
    }

    // #3802 — the nested recall `meta` budget block reaches the TOON meta
    // line for both projections, and its absence leaves the line unchanged.
    #[test]
    fn issue_3802_meta_line_carries_budget_truncation_verdict() {
        let truncated = json!({
            "memories": [{"id": "a", "title": "t1"}],
            "count": 1,
            "mode": "hybrid",
            "tokens_used": 34,
            "budget_tokens": 60,
            "meta": {
                "budget_tokens_used": 34,
                "budget_tokens_remaining": 26,
                "memories_dropped": 4,
                "budget_overflow": false,
            },
        });
        for compact in [true, false] {
            let toon = memories_to_toon(&truncated, compact);
            let meta_line = toon.lines().next().unwrap_or_default();
            assert_eq!(
                meta_line,
                "count:1|mode:hybrid|tokens_used:34|budget_tokens:60\
                 |memories_dropped:4|budget_overflow:false|budget_tokens_remaining:26",
                "compact={compact}: {toon}"
            );
        }

        let untruncated = json!({
            "memories": [{"id": "a", "title": "t1"}],
            "count": 1,
            "mode": "hybrid",
            "tokens_used": 34,
            "budget_tokens": 600,
            "meta": {
                "budget_tokens_used": 34,
                "budget_tokens_remaining": 566,
                "memories_dropped": 0,
                "budget_overflow": false,
            },
        });
        let toon = memories_to_toon(&untruncated, true);
        assert!(
            toon.starts_with(
                "count:1|mode:hybrid|tokens_used:34|budget_tokens:600|memories_dropped:0|"
            ),
            "{toon}"
        );

        // No budget supplied: the recall handler emits no budget block and
        // the meta line stays exactly as before #3802.
        let no_budget = json!({
            "memories": [{"id": "a", "title": "t1"}],
            "count": 1,
            "mode": "hybrid",
            "tokens_used": 34,
            "meta": {"reranker": "lexical"},
        });
        let toon = memories_to_toon(&no_budget, true);
        assert_eq!(
            toon.lines().next(),
            Some("count:1|mode:hybrid|tokens_used:34"),
            "{toon}"
        );
    }

    #[test]
    fn search_to_toon_passes_through_when_memories_present() {
        // When both `results` and `memories` exist, `memories_to_toon` is
        // called directly without normalizing.
        let resp = json!({
            "memories": [{"id": "a", "title": "t1"}],
            "results": [{"id": "b", "title": "t2"}],
            "count": 1,
        });
        let toon = search_to_toon(&resp, true);
        // Should use `memories` path, not `results`.
        assert!(toon.contains("a"));
        assert!(toon.contains("t1"));
    }

    #[test]
    fn test_toon_round_trip_preserves_visible_fields() {
        // No bidirectional parser exists in-tree (TOON is one-way for
        // LLM output). Instead we assert "round-trip-ish": every input
        // field that maps to a TOON column appears verbatim in the output
        // for the non-compact format on a single memory.
        let resp = json!({
            "memories": [{
                "id": "abc-xyz",
                "title": "Round-trip test",
                "tier": Tier::Long.as_str(),
                "namespace": "test",
                "priority": 9,
                "confidence": 1.0,
                "score": 0.5,
                "access_count": 7,
                "tags": ["alpha", "beta"],
                "source": "claude",
                "created_at": "2026-04-03T15:00:00+00:00",
                "updated_at": "2026-04-03T15:00:30+00:00",
                "metadata": {"agent_id": "alice"}
            }],
            "count": 1
        });
        let toon = memories_to_toon(&resp, false);
        // Header lists every non-compact column.
        for col in [
            "id",
            "title",
            "tier",
            "namespace",
            "priority",
            "confidence",
            "score",
            "access_count",
            "tags",
            "source",
            "created_at",
            "updated_at",
            "metadata",
        ] {
            assert!(
                toon.contains(col),
                "TOON header must list column `{col}`; got:\n{toon}"
            );
        }
        // Data row preserves visible string values.
        assert!(toon.contains("abc-xyz"));
        assert!(toon.contains("Round-trip test"));
        assert!(toon.contains("alpha,beta")); // tag array joined w/ comma
        // Timestamps contain `:` which TOON escapes as `\:`. Both forms ship
        // the same logical value; check the escaped variant emitted by
        // `escape_toon` when ':' triggers the escape branch.
        assert!(
            toon.contains(r"2026-04-03T15\:00\:00+00\:00"),
            "TOON should contain timestamp (with escaped ':'): {toon}"
        );
    }
}
