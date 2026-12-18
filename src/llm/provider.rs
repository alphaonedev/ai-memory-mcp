// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Provider wire-shape types, tool-call structs, and URL helper.

use serde_json::{Value, json};

/// Canonical Ollama model-listing endpoint (`<base>/api/tags`) for a
/// given base URL. One definition for the wire path shared by the
/// health probe, the model-pull listings, and the `ai-memory doctor`
/// reachability probes (#1598 literal-dedup).
pub(crate) fn ollama_tags_url(base_url: &str) -> String {
    format!("{base_url}/api/tags")
}

/// LLM-provider wire-shape selector. Owned by [`super::OllamaClient`] (the
/// historical name preserved post-#1066 for call-site backward
/// compatibility — a future rename to `LlmClient` is non-breaking and
/// tracked separately).
///
/// #1258 — `api_key` carries a vendor Bearer token; the manual `Drop`
/// impl below zeroizes the in-memory bytes when an `LlmProvider` falls
/// out of scope so the secret does not linger on the heap. #1262 —
/// the manual `Debug` impl redacts the `api_key` to `<redacted>` so a
/// stray `{:?}` print never leaks the secret.
#[derive(Clone)]
pub enum LlmProvider {
    /// Ollama native API: `POST /api/chat`, `POST /api/embed`. No
    /// auth header. This is the historical pre-#1066 behavior and
    /// remains the v0.7.0 default.
    Ollama,
    /// OpenAI-compatible API: `POST /v1/chat/completions`, `POST
    /// /v1/embeddings`. `Authorization: Bearer <api_key>` header.
    /// Covers xAI Grok, OpenAI, Anthropic (via OpenAI shim), Google
    /// Gemini, Mistral, Groq, Together, Cerebras,
    /// OpenRouter, Fireworks, LMStudio, vLLM, llama.cpp server, and any
    /// other vendor following the spec.
    OpenAiCompatible { api_key: String },
}

impl std::fmt::Debug for LlmProvider {
    /// #1262 — redact `api_key` so accidental `{:?}` prints never leak
    /// the vendor Bearer token. The variant name stays for operator
    /// diagnostics.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LlmProvider::Ollama => f.debug_struct("Ollama").finish(),
            LlmProvider::OpenAiCompatible { .. } => f
                .debug_struct("OpenAiCompatible")
                .field("api_key", &"<redacted>")
                .finish(),
        }
    }
}

impl LlmProvider {
    /// #1258 — zeroize the `api_key` buffer in place. Idempotent. The
    /// `Drop` impl below delegates here so the helper is the single
    /// source of truth for the zero-on-secret-loss contract. Tests
    /// probe the buffer via this entry point so they observe the
    /// post-zeroize state of a still-live allocation (probing after
    /// the owning value is dropped is UB — the allocator's free-list
    /// bookkeeping stamps the first 8-16 bytes of the just-freed slot
    /// and that's not a `zeroize` defect; see #1321).
    pub fn zeroize_secrets(&mut self) {
        if let LlmProvider::OpenAiCompatible { api_key } = self {
            use zeroize::Zeroize;
            api_key.zeroize();
        }
    }
}

impl Drop for LlmProvider {
    /// #1258 — zeroize the `api_key` buffer on scope exit so the vendor
    /// Bearer token does not linger on the heap after the
    /// `LlmProvider` is dropped. `Ollama` carries no secret and is a
    /// no-op. Delegates to [`LlmProvider::zeroize_secrets`].
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// #3648: only bounded, application-owned diagnostics may cross the provider
/// boundary. Never retain response bodies or arbitrary downstream error sources.
#[derive(Debug)]
pub(crate) struct ProviderError {
    pub(super) provider: &'static str,
    pub(super) failure: ProviderFailure,
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "provider {}: {}", self.provider, self.failure)
    }
}

impl std::error::Error for ProviderError {}

#[derive(Debug)]
pub(super) enum ProviderFailure {
    Http(u16),
    InvalidResponse,
    InvalidJson,
    Read,
    Timeout,
    Connection,
    Request,
}

impl std::fmt::Display for ProviderFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Http(status) => write!(f, "http_status={status}"),
            Self::InvalidResponse => f.write_str("invalid_response"),
            Self::InvalidJson => f.write_str("invalid_json"),
            Self::Read => f.write_str("response_read_failed"),
            Self::Timeout => f.write_str("request_timeout"),
            Self::Connection => f.write_str("connection_failed"),
            Self::Request => f.write_str("request_failed"),
        }
    }
}

impl std::error::Error for ProviderFailure {}

/// #1866 (§11.5 B7-FC-1) — a function/tool definition offered to the LLM
/// on a tool-calling request.
///
/// `parameters` is a JSON-Schema object describing the tool's arguments;
/// the model is asked to answer with a structured call conforming to it.
/// Both the Ollama and OpenAI-compatible wire shapes wrap this in
/// `{"type":"function","function":{…}}` (see `ToolDef::to_wire`).
//
// rust-skills api-common-traits / M-PUBLIC-DEBUG: derive the standard
// trait set. `Value` is not `Eq` (floats), so `PartialEq` only.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolDef {
    /// Tool/function name the model addresses in its `tool_calls`.
    pub name: String,
    /// One-line natural-language description of what the tool does.
    pub description: String,
    /// JSON-Schema object describing the tool's parameters.
    pub parameters: Value,
}

impl ToolDef {
    /// Construct a tool definition from its parts.
    ///
    /// rust-skills `api-impl-into`: accept `impl Into<String>` so callers
    /// can pass `&str` or owned `String` without an explicit conversion.
    #[must_use]
    pub fn new(name: impl Into<String>, description: impl Into<String>, parameters: Value) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            parameters,
        }
    }

    /// Render the provider-agnostic tool-definition wire element:
    /// `{"type":"function","function":{name,description,parameters}}`.
    /// Ollama adopted the OpenAI tool schema, so a single shape serves
    /// both providers.
    pub(super) fn to_wire(&self) -> Value {
        json!({
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            }
        })
    }
}

/// #1866 (§11.5 B7-FC-1) — a structured tool/function call the model
/// requested in its response.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCall {
    /// Name of the tool the model chose to call.
    pub name: String,
    /// Arguments object the model supplied. Already JSON-decoded — the
    /// OpenAI-compatible string form is re-parsed to a [`Value`] on
    /// ingest so callers see one uniform shape.
    pub arguments: Value,
}

/// #1866 (§11.5 B7-FC-1) — outcome of a tool-enabled chat turn.
///
/// [`Self::ToolCalls`] when the model emitted one or more structured
/// calls; [`Self::Text`] when it replied with prose — the
/// graceful-degradation path for backends/models that ignore `tools`.
///
/// rust-skills `api-must-use`: dropping the outcome silently would lose
/// the model's answer, so the type is `#[must_use]`.
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub enum ChatOutcome {
    /// Free-form assistant text (no structured tool call).
    Text(String),
    /// One or more structured tool calls, in the order the model emitted
    /// them.
    ToolCalls(Vec<ToolCall>),
}

/// #1866 — parse an assistant `message` object's `tool_calls` array into
/// typed [`ToolCall`]s.
///
/// Returns `None` when the message carries no non-empty, well-formed
/// `tool_calls` array (the model ignored the tools), which signals the
/// caller to fall back to the prose/text path. Tolerates both the Ollama
/// shape (`function.arguments` is a JSON object) and the
/// OpenAI-compatible shape (`function.arguments` is a JSON string that is
/// re-parsed). Individual malformed entries (missing `function`/`name`)
/// are skipped rather than failing the whole batch.
pub(super) fn parse_tool_calls(message: &Value) -> Option<Vec<ToolCall>> {
    let arr = message.get("tool_calls")?.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for call in arr {
        let Some(func) = call.get("function") else {
            continue;
        };
        let Some(name) = func.get("name").and_then(Value::as_str) else {
            continue;
        };
        let arguments = match func.get("arguments") {
            // OpenAI-compatible: arguments is a JSON string — re-parse.
            Some(Value::String(s)) => serde_json::from_str(s).unwrap_or(Value::Null),
            // Ollama: arguments is already a JSON object.
            Some(v) => v.clone(),
            None => Value::Null,
        };
        out.push(ToolCall {
            name: name.to_string(),
            arguments,
        });
    }
    if out.is_empty() { None } else { Some(out) }
}
