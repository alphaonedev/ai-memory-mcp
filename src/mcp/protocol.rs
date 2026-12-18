// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP JSON-RPC 2.0 request/response framing, wire-format resolution, and prompt catalog.

use crate::models::field_names;
use crate::toon::WireFormat;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{jsonrpc, param_names};

// --- JSON-RPC types ---

#[derive(Deserialize)]
pub(super) struct RpcRequest {
    pub(super) jsonrpc: String,
    pub(super) id: Option<Value>,
    pub(super) method: String,
    #[serde(default)]
    pub(super) params: Value,
}

#[derive(Debug, Serialize)]
pub(super) struct RpcResponse {
    pub(super) jsonrpc: String,
    pub(super) id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) error: Option<RpcError>,
}

#[derive(Debug, Serialize)]
pub(super) struct RpcError {
    pub(super) code: i64,
    pub(super) message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) data: Option<Value>,
}

pub(super) fn ok_response(id: Value, result: Value) -> RpcResponse {
    RpcResponse {
        jsonrpc: jsonrpc::VERSION.into(),
        id,
        result: Some(result),
        error: None,
    }
}

pub(super) fn err_response(id: Value, code: i64, message: String) -> RpcResponse {
    RpcResponse {
        jsonrpc: jsonrpc::VERSION.into(),
        id,
        result: None,
        error: Some(RpcError {
            code,
            message,
            data: None,
        }),
    }
}

/// #3803 — resolve the rendering format for a `tools/call`.
///
/// `Ok(Some(_))` for the four TOON-rendering tools (`format` omitted
/// resolves to the compact TOON default the stdio surface has always
/// shipped); `Ok(None)` for every other tool, whose `format` argument —
/// if it has one, e.g. `memory_export_reflection`'s `md|json|yaml` —
/// belongs to that handler and is never read here. `Err` carries the
/// SSOT [`crate::toon::invalid_format_msg`] sentence for an unrecognised
/// or non-string value.
pub(super) fn mcp_wire_format(
    tool_name: &str,
    arguments: &Value,
) -> Result<Option<WireFormat>, String> {
    use super::tool_schema::tool_names as tn;
    if !matches!(
        tool_name,
        tn::MEMORY_RECALL | tn::MEMORY_LIST | tn::MEMORY_SEARCH | tn::MEMORY_SESSION_START
    ) {
        return Ok(None);
    }
    match arguments.get(param_names::FORMAT) {
        None | Some(Value::Null) => WireFormat::parse_mcp(None).map(Some),
        Some(Value::String(raw)) => WireFormat::parse_mcp(Some(raw)).map(Some),
        Some(other) => Err(crate::toon::invalid_format_msg(&other.to_string())),
    }
}

// --- MCP Prompts ---

/// Return the list of available prompts.
pub fn prompt_definitions() -> Value {
    json!({
        "prompts": [
            {
                "name": "recall-first",
                (field_names::DESCRIPTION): "System prompt for AI clients: proactive memory recall, TOON format, tier strategy.",
                "arguments": [
                    {
                        "name": "namespace",
                        (field_names::DESCRIPTION): "Optional namespace to scope recall.",
                        "required": false
                    }
                ]
            },
            {
                "name": "memory-workflow",
                (field_names::DESCRIPTION): "Quick reference card for memory tool usage patterns."
            }
        ]
    })
}

/// Return the content of a specific prompt.
pub(super) fn prompt_content(name: &str, params: &Value) -> Result<Value, String> {
    match name {
        "recall-first" => {
            let ns_hint = params
                .get("arguments")
                .and_then(|a| a.get("namespace"))
                .and_then(|v| v.as_str())
                .map(|ns| format!(" Scope recall to namespace \"{ns}\" when relevant."))
                .unwrap_or_default();

            Ok(json!({
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": format!(
            "You have access to a persistent memory system (ai-memory). Follow these rules:\n\
            1. RECALL FIRST: At conversation start, call memory_recall with the user's apparent topic. Before answering any question about prior work, recall first.\n\
            2. STORE LEARNINGS: When the user corrects you or teaches something, call memory_store with tier:long, priority:9.\n\
            3. TOON FORMAT: All recall/list/search responses default to TOON compact (79% smaller than JSON). Pass format:\"json\" only if you need structured parsing.\n\
            4. TIERS: short=6h ephemeral, mid=7d working knowledge, long=permanent. Mid auto-promotes to long at 5 accesses.\n\
            5. DEDUP: Storing with an existing title+namespace updates the existing memory, not a duplicate.\n\
            6. NAMESPACES: Organize by project/topic. Always pass namespace when storing and recalling.\n\
            7. CAPABILITIES: Call memory_capabilities once per session to discover available features (tier-dependent).\n\
            8. TAGS: Use tags for cross-cutting concerns. memory_auto_tag can generate them if available.{ns_hint}")
                    }
                }]
            }))
        }
        "memory-workflow" => Ok(json!({
            "messages": [{
                "role": "user",
                "content": {
                    "type": "text",
                    "text": "\
        STORE: memory_store(title, content, tier, namespace, tags, priority) — dedup by title+ns\n\
        RECALL: memory_recall(context, namespace) → ranked results (TOON compact default)\n\
        SEARCH: memory_search(query, namespace) → exact AND match (TOON compact default)\n\
        LIST: memory_list(namespace, tier) → browse with filters (TOON compact default)\n\
        GET: memory_get(id) → single memory with links\n\
        PROMOTE: memory_promote(id) — mid→long, clears expiry\n\
        CONSOLIDATE: memory_consolidate(ids, title) — merge N→1, LLM summary if available\n\
        LINK: memory_link(source_id, target_id, relation) — related_to|supersedes|contradicts|derived_from|reflects_on|derives_from|decomposes_into|depends_on|advances\n\
        TAG: memory_auto_tag(id) — LLM generates tags (smart+ tier)\n\
        EXPAND: memory_expand_query(query) — LLM broadens search terms (smart+ tier)\n\
        CONTRADICT: memory_detect_contradiction(id_a, id_b) — LLM checks conflict (smart+ tier)"
                }
            }]
        })),
        _ => Err(format!("unknown prompt: {name}")),
    }
}
