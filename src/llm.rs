// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! LLM client — provider-agnostic chat + embedding surface.
//!
//! # Providers (#1066)
//!
//! The historical client was Ollama-only. Post-#1066 the same struct
//! supports two wire shapes and any vendor that speaks either:
//!
//! | Variant                    | Wire shape                                        | Auth                              | Vendors                                                                                                                                                                                                                       |
//! |----------------------------|---------------------------------------------------|-----------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
//! | [`LlmProvider::Ollama`]    | `POST /api/chat`, `POST /api/embed`               | none                              | Ollama (native)                                                                                                                                                                                                                |
//! | [`LlmProvider::OpenAiCompatible`] | `POST /v1/chat/completions`, `POST /v1/embeddings` | `Authorization: Bearer <key>`  | OpenAI, xAI Grok, Anthropic (via OpenAI shim), Google Gemini (`/v1beta/openai`), Mistral, Groq, Together AI, Cerebras, OpenRouter, Fireworks, LMStudio, vLLM, llama.cpp server, …  |
//!
//! ## Operator configuration
//!
//! - `AI_MEMORY_LLM_BACKEND` — selector. Accepted values:
//!     - `ollama` (default; backward compat)
//!     - `openai-compatible` — generic; requires `AI_MEMORY_LLM_BASE_URL` set explicitly
//!     - alias values that pre-fill `AI_MEMORY_LLM_BASE_URL` for known vendors:
//!       `xai`, `openai`, `anthropic`, `gemini`,
//!       `mistral`, `groq`, `together`, `cerebras`, `openrouter`,
//!       `fireworks`, `lmstudio`, `vllm`
//!     - any other value is REFUSED (#3627) — no silent fallback
//! - `AI_MEMORY_LLM_BASE_URL` — overrides the default per-backend URL.
//! - `AI_MEMORY_LLM_API_KEY` — Bearer auth secret for OpenAI-compatible
//!   backends. Some aliases also accept per-vendor env vars as a
//!   convenience (e.g. `XAI_API_KEY` if backend=`xai`, `OPENAI_API_KEY`
//!   if backend=`openai`, `ANTHROPIC_API_KEY` if backend=`anthropic`,
//!   `GEMINI_API_KEY` if backend=`gemini`, etc.).
//! - `AI_MEMORY_LLM_MODEL` — model name passed through verbatim. The
//!   selection is vendor-specific (e.g. `grok-4` for xAI).
//! - Legacy `OLLAMA_BASE_URL` is still honored when backend=ollama.
//!
//! # Function / tool calling (#1866, §11.5 B7-FC)
//!
//! [`OllamaClient::generate_with_tools`] (and the async twin) extend the
//! `/api/chat` (Ollama) / `/chat/completions` (OpenAI-compatible) body
//! with a JSON-Schema `tools` array and parse a structured assistant
//! `tool_calls` reply into [`ChatOutcome::ToolCalls`]. The addition is
//! purely additive: an empty `tools` slice, or a backend/model that
//! ignores tools and replies with prose, yields [`ChatOutcome::Text`] —
//! the graceful-degradation path that preserves today's JSON-in-text
//! behaviour for `classify_kind` / `auto_tag` / the curator `decompose`
//! pass. Both providers use the OpenAI tool-definition wire shape
//! (`{"type":"function","function":{name,description,parameters}}`);
//! Ollama returns `function.arguments` as an object, OpenAI-compatible
//! backends as a JSON string that is re-parsed on ingest.

use crate::config::unrecognized_llm_backend_error;
use anyhow::{Context, Result, anyhow};
use serde_json::Value;
use std::sync::Mutex;
use std::time::Duration;

pub(crate) const DEFAULT_OLLAMA_URL: &str = "http://localhost:11434";

mod bridge;
mod client_builders;
mod client_embed;
mod client_generate;
mod client_ops;
/// #4193 — the one posture-aware reqwest builder every inference client
/// starts from (proxies refused + redirects disabled outside `allow`).
mod egress_policy;
mod parsing;
mod provider;
/// #8945 / #8963 — reply completion status and the contradiction verdict
/// parser live in `src/llm/reply_integrity.rs`.
mod reply_integrity;

pub use crate::role_grounding::{SUMMARIZE_PROMPT, render_summarize_prompt};
pub(crate) use bridge::block_on_local_bounded;
#[cfg(test)]
use bridge::{BRIDGE_ALARM_GRACE, spawn_wallclock_alarm};
use bridge::{
    BRIDGE_GENERATE_BUDGET, BRIDGE_HEALTH_BUDGET, BRIDGE_PULL_BUDGET, CONNECT_TIMEOUT,
    GENERATE_TIMEOUT, HEALTH_TIMEOUT, PULL_TIMEOUT, bridge_embed_batch_budget,
};
pub(crate) use parsing::parse_classified_kind;
use parsing::{
    BreakerState, CIRCUIT_BREAKER_COOLDOWN, EMBED_BATCH_MAX_BYTES, EMBED_BATCH_MAX_INPUTS,
    ERR_PARSE_CHAT, ERR_SEND_CHAT, OLLAMA_CHAT_PATH, OPENAI_CHAT_PATH, classify_kind_prompt,
    embedding_floats, parse_openai_embeddings_batch, read_capped_json, shares_subject_token,
};
#[cfg(test)]
use parsing::{CIRCUIT_BREAKER_THRESHOLD, read_capped_bytes_inner};
pub use provider::{ChatOutcome, LlmProvider, ToolCall, ToolDef};
pub(crate) use provider::{ProviderError, ollama_tags_url};
use provider::{ProviderFailure, parse_tool_calls};
pub use reply_integrity::{
    DEGRADED_HOOK_AUTO_TAG, DEGRADED_HOOK_DETECT_CONTRADICTION, DEGRADED_HOOK_SESSION_SUMMARY,
    DEGRADED_REASON_LLM_ERROR, DEGRADED_WARN_MESSAGE, REPLY_FAILURE_REASONS, degraded_hook_entry,
    record_degraded_hook,
};
pub use reply_integrity::{
    ERR_CONTRADICTION_UNCLASSIFIABLE, ERR_OLLAMA_NO_CONTENT, ERR_OPENAI_NO_CONTENT,
    ERR_REPLY_EMPTY, ERR_REPLY_FILTERED, ERR_REPLY_NO_STOP_REASON, ERR_REPLY_NOT_DONE,
    ERR_REPLY_TOOL_STOP, ERR_REPLY_TRUNCATED, ERR_REPLY_UNRECOGNISED_STOP, ReplyCompletion,
    parse_contradiction_verdict, reply_failure_reason,
};
#[cfg(test)]
use serde_json::json;

/// v0.7.x (#1174 PR4-remainder) — canonical name of the Ollama-native
/// backend selector.
///
/// Used in `AI_MEMORY_LLM_BACKEND`, the `[llm].backend` config field,
/// and the `ResolvedLlm::backend` runtime view. Every substrate site
/// that needs to ask "is this the native-Ollama wire shape?" must
/// either reference this const (for string compares against the wire
/// value) or call [`crate::config::ResolvedLlm::is_ollama_native`]
/// (the typed accessor that wraps the comparison).
///
/// Centralising the literal here keeps the heterogeneous-NHI substrate
/// (#1067) from re-naming a single vendor across `cli/`, `mcp/`,
/// `handlers/`, etc. Per PR #1175 + this PR, vendor names belong in
/// `llm.rs` aliases / `config.rs` alias tables, not scattered across
/// the codebase.
pub const BACKEND_OLLAMA: &str = "ollama";

/// Canonicalize a free-form model or vendor/model string into its
/// coarse model-family identifier for cross-family corroboration
/// diversity checks (#10646 G-03b).
///
/// Centralised in `src/llm.rs` alongside the other canonical vendor alias
/// tables (`#1067` / pm-v3.1 heterogeneous-NHI vendor-literal discipline).
#[must_use]
pub fn canonical_model_family(trimmed: &str) -> String {
    let lower = trimmed.to_ascii_lowercase();
    let model = lower.rsplit('/').next().unwrap_or(lower.as_str());
    let base = model
        .split(['-', ':', '_', '.'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(model);

    if base.starts_with("claude") || lower.starts_with("anthropic/") {
        return "claude".to_string();
    }
    if base.starts_with("gpt") || matches!(base, "o1" | "o3" | "o4") || lower.starts_with("openai/")
    {
        return "gpt".to_string();
    }
    if base.starts_with("gemini") {
        return "gemini".to_string();
    }
    if base.starts_with("grok") || lower.starts_with("xai/") {
        return "grok".to_string();
    }
    if base.starts_with("llama") || lower.starts_with("meta-llama/") {
        return "llama".to_string();
    }
    if base.starts_with("mistral") || base.starts_with("mixtral") || base.starts_with("codestral") {
        return "mistral".to_string();
    }
    if base.starts_with("gemma") {
        return "gemma".to_string();
    }
    if base.starts_with("command") || lower.starts_with("cohere/") {
        return "cohere".to_string();
    }
    base.to_string()
}

/// Generic OpenAI-compatible escape hatch (`AI_MEMORY_LLM_BACKEND` /
/// `[llm].backend`). Requires an explicit base URL; no vendor default.
/// Centralised for the same heterogeneous-NHI vendor-literal discipline
/// as [`BACKEND_OLLAMA`] (#1067 / pm-v3.1 / #3627).
pub const BACKEND_OPENAI_COMPATIBLE: &str = "openai-compatible";

/// v0.8.0 #1709 §11.4.C — canonical wire value for the dedicated vLLM
/// backend alias. vLLM serves an OpenAI-compatible API (`POST
/// /v1/chat/completions`, `POST /v1/embeddings`) on its default
/// `--port 8000` mount, so a `vllm` alias is sugar over
/// `openai-compatible` that pre-fills the base URL to
/// `http://localhost:8000/v1` (mirroring how `lmstudio` pre-fills
/// `http://localhost:1234/v1`). Keyless by default like `lmstudio` — a
/// Bearer token can still be supplied via `AI_MEMORY_LLM_API_KEY` for a
/// secured deployment. Centralised here for the same heterogeneous-NHI
/// vendor-literal discipline as [`BACKEND_OLLAMA`] (#1067 / pm-v3.1);
/// every site references this const, never the bare `"vllm"` literal.
pub const BACKEND_VLLM: &str = "vllm";

/// Placeholder model identifier for single-model OpenAI-compatible
/// servers (LMStudio, vLLM) that serve whatever single model the
/// process was launched with and ignore the request's `model` field.
/// Centralised so the `lmstudio` + `vllm` default-model arms — in both
/// [`OllamaClient::from_env`] (here) and
/// `crate::config::default_model_for_alias` — share one definition
/// (pm-v3.1 no-scattered-literal discipline / hardcoded-literal gate).
pub const LOCAL_SERVER_MODEL_PLACEHOLDER: &str = "local-model";

/// #1598 — OpenAI-compatible embeddings endpoint path suffix, appended
/// to the resolved base URL (e.g. `https://openrouter.ai/api/v1`).
/// Single source for the embed wire path across the client's two embed
/// call sites and the doctor reachability probe.
pub const OPENAI_COMPAT_EMBEDDINGS_PATH: &str = "/embeddings";

/// Per-vendor default base URLs for the OpenAI-compatible alias
/// backends. Operator-provided `AI_MEMORY_LLM_BASE_URL` overrides
/// these. Verified against vendor documentation as of 2026-Q2.
///
/// `pub(crate)` since #1598: the embeddings resolver
/// (`AppConfig::resolve_embeddings`) reuses the same alias → default
/// base-URL table for API-wired embedding backends, so the vendor
/// URLs stay declared once, in `llm.rs`.
pub(crate) fn default_base_url_for_alias(alias: &str) -> Option<&'static str> {
    match alias {
        "openai" => Some("https://api.openai.com/v1"),
        "xai" => Some("https://api.x.ai/v1"),
        "anthropic" => Some("https://api.anthropic.com/v1"),
        "gemini" => Some("https://generativelanguage.googleapis.com/v1beta/openai"),
        "mistral" => Some("https://api.mistral.ai/v1"),
        "groq" => Some("https://api.groq.com/openai/v1"),
        "together" => Some("https://api.together.xyz/v1"),
        "cerebras" => Some("https://api.cerebras.ai/v1"),
        "openrouter" => Some("https://openrouter.ai/api/v1"),
        "fireworks" => Some("https://api.fireworks.ai/inference/v1"),
        "lmstudio" => Some("http://localhost:1234/v1"),
        // v0.8.0 #1709 §11.4.C — vLLM's OpenAI-compatible server
        // defaults to `--port 8000` with the `/v1` OpenAI route mount.
        BACKEND_VLLM => Some("http://localhost:8000/v1"),
        _ => None,
    }
}

/// Per-alias environment-variable fallback for the API key. Lets
/// operators set `XAI_API_KEY`, `OPENAI_API_KEY`, etc. (the vendor's
/// canonical env var name) without having to alias to
/// `AI_MEMORY_LLM_API_KEY`. Tried in the order returned.
fn alias_api_key_env_vars(alias: &str) -> &'static [&'static str] {
    match alias {
        "openai" => &["OPENAI_API_KEY"],
        "xai" => &["XAI_API_KEY"],
        "anthropic" => &["ANTHROPIC_API_KEY"],
        "gemini" => &["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        "mistral" => &["MISTRAL_API_KEY"],
        "groq" => &["GROQ_API_KEY"],
        "together" => &["TOGETHER_API_KEY"],
        "cerebras" => &["CEREBRAS_API_KEY"],
        "openrouter" => &["OPENROUTER_API_KEY"],
        "fireworks" => &["FIREWORKS_API_KEY"],
        // v0.8.0 #1709 §11.4.C — vLLM is keyless by default (same as
        // `lmstudio`, which also resolves via the `_ => &[]` fallthrough);
        // a token can still be supplied via `AI_MEMORY_LLM_API_KEY` for a
        // secured deployment. The explicit arm pins the contract so the
        // `alias_api_key_env_vars_per_alias_pins_1067` test asserts it.
        BACKEND_VLLM => &[],
        _ => &[],
    }
}

/// #1393 — system prompt for [`OllamaClient::classify_kind`]. Constrains the
/// model to a single lowercase kind word drawn from the Form-6
/// [`crate::models::MemoryKind`] vocabulary, defaulting to `observation` when
/// unsure so the classifier never invents a kind.
const CLASSIFY_KIND_SYSTEM: &str = "You classify a memory into exactly ONE kind. \
Reply with ONLY the single lowercase kind word and nothing else. Valid kinds: \
observation, decision, claim, event, concept, entity, relation, conversation. \
Use 'decision' for a choice / plan / commitment the author made; 'claim' for a \
factual assertion; 'event' for a time-bounded happening; 'observation' for a \
neutral note or a question. When unsure, reply 'observation'.";

const QUERY_EXPANSION_PROMPT: &str = r"You are a search query expander. Given a search query, generate 5-8 additional search terms that are semantically related. Return ONLY the terms, one per line, no numbering or explanation.

Query: {query}";

const AUTO_TAG_PROMPT: &str = r"Generate 3-5 short tags for categorizing this memory. Return ONLY the tags, one per line, lowercase, no symbols.

Title: {title}
Content: {content}";

// F-L1 (contradiction-detector hardening) — the bare pre-hardening prompt
// ("Do these two statements contradict each other? yes/no") gave a strong
// model (grok-4.5) correct verdicts, but a WEAK local model on the bare form
// would cry wolf on two benign shapes: a temporal supersession ("X was down"
// vs. "X is up") and a pair about different subjects. Both spurious
// `contradicts` edges degrade an AI-NHI's reasoning. The two discriminator
// clauses below instruct the model to answer "no" for exactly those shapes;
// the deterministic `shares_subject_token` pre-check (below) is the primary,
// model-strength-independent guard that gates this call.
const CONTRADICTION_PROMPT: &str = r#"Do these two statements contradict each other? Answer ONLY "yes" or "no".

A contradiction requires that both statements refer to the SAME subject AND cannot both be true at the same point in time.

Answer "no" if EITHER of these holds:
- Temporal update: the statements describe the SAME subject at DIFFERENT points in time and one simply supersedes the other (e.g. "the server was down" then "the server is up" — a status that changed over time is an update, NOT a contradiction).
- Different subjects: the statements are about DIFFERENT subjects and can both be true independently.

Statement A: {a}
Statement B: {b}"#;

pub struct OllamaClient {
    /// #1066 (2026-05-21) — LLM provider wire shape. `Ollama` for the
    /// historical native API path; `OpenAiCompatible` for xAI, OpenAI,
    /// Anthropic (OpenAI shim), Google Gemini, Mistral,
    /// Groq, Together, Cerebras, OpenRouter, Fireworks, LMStudio, vLLM,
    /// llama.cpp server, and any other vendor that follows the OpenAI
    /// chat-completions spec. The legacy struct
    /// name is preserved for call-site backward compatibility; a
    /// future rename to `LlmClient` is non-breaking.
    provider: LlmProvider,
    base_url: String,
    model: String,
    /// PERF-9 (v0.7.0 FX-C1, 2026-05-26) — async `reqwest::Client`.
    /// Pre-PERF-9 this was `reqwest::blocking::Client`, which pinned
    /// the MCP stdio loop's single thread on every slow LLM call.
    /// The async client multiplexes through the tokio runtime so a
    /// slow LLM no longer blocks the whole dispatch loop. The sync
    /// methods on this struct (`generate`, `embed_text`, …) remain
    /// available as thin wrappers that `block_on` the async impl —
    /// every callsite that already lived on tokio (handlers, daemon)
    /// can call `*_async` directly to skip the block_on overhead.
    client: reqwest::Client,
    /// v0.7.0 F6 — guards `generate` / `embed_text` from re-issuing
    /// requests against an unreachable endpoint. Reset on the first
    /// success after a cooldown.
    breaker: Mutex<BreakerState>,
    /// #1598 (fleet follow-up) — requested embedding output
    /// dimensionality. When `Some`, the OpenAI-compatible embed
    /// payload carries the wire `dimensions` param so
    /// Matryoshka-capable models (gemini-embedding-2,
    /// text-embedding-3-*) return truncated vectors at the declared
    /// dim. Ignored by the Ollama-native wire shape. Set via
    /// [`Self::with_embed_dimensions`]; `None` = model-native dim.
    embed_dimensions: Option<u32>,
}

impl OllamaClient {
    /// v0.9.0 §25.3 S1 (D3-012, #1870) — the resolved backend/provider
    /// wire-shape selector, for model-family attestation
    /// (`model_attestations.provider`).
    #[must_use]
    pub fn provider_label(&self) -> &'static str {
        match &self.provider {
            LlmProvider::Ollama => "ollama",
            LlmProvider::OpenAiCompatible { .. } => BACKEND_OPENAI_COMPATIBLE,
        }
    }

    /// #1066 — Construct from environment variables. Returns `Ok(Some(client))`
    /// when the env declares an LLM backend; `Ok(None)` when no backend is
    /// configured (keyword-only deployments); `Err` on misconfiguration
    /// (e.g. backend declared but required key missing).
    ///
    /// Reads:
    /// - `AI_MEMORY_LLM_BACKEND` — `ollama` (default) | `openai-compatible`
    ///   | one of the per-vendor aliases (`xai`, `openai`, `anthropic`,
    ///   `gemini`, `mistral`, `groq`, `together`,
    ///   `cerebras`, `openrouter`, `fireworks`, `lmstudio`, `vllm`).
    /// - `AI_MEMORY_LLM_BASE_URL` — overrides the default per-alias URL.
    /// - `AI_MEMORY_LLM_API_KEY` — Bearer auth secret for the
    ///   OpenAI-compatible path. Per-alias fallback env vars are also
    ///   consulted (`XAI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`,
    ///   `GEMINI_API_KEY`, `MISTRAL_API_KEY`,
    ///   etc.).
    /// - `AI_MEMORY_LLM_MODEL` — model name (`grok-4`, `gpt-5`,
    ///   `claude-opus-4.7`, `gemini-2.0-flash`, etc.).
    /// - Legacy `OLLAMA_BASE_URL` is still honored when backend is
    ///   `ollama` (or unset).
    ///
    /// # Errors
    ///
    /// - `AI_MEMORY_LLM_BACKEND` is set to an unknown alias.
    /// - Backend is OpenAI-compatible (or an alias) but no API key is
    ///   resolvable from `AI_MEMORY_LLM_API_KEY` or any per-alias
    ///   fallback env var.
    /// - Backend is the generic `openai-compatible` and
    ///   `AI_MEMORY_LLM_BASE_URL` is unset.
    /// - The HTTP client itself fails to build.
    #[allow(clippy::too_many_lines)]
    pub fn from_env() -> Result<Option<Self>> {
        let backend = std::env::var("AI_MEMORY_LLM_BACKEND")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_else(|| BACKEND_OLLAMA.to_string());

        let model = std::env::var("AI_MEMORY_LLM_MODEL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| match backend.as_str() {
                "xai" => "grok-4.3".to_string(),
                "openai" => "gpt-5".to_string(),
                "anthropic" => "claude-opus-4.7".to_string(),
                "gemini" => "gemini-2.0-flash".to_string(),
                "mistral" => "mistral-large-latest".to_string(),
                "groq" => "llama-3.3-70b-versatile".to_string(),
                "together" => "meta-llama/Llama-3.3-70B-Instruct-Turbo".to_string(),
                "cerebras" => "llama-3.3-70b".to_string(),
                "openrouter" => "openai/gpt-5".to_string(),
                "fireworks" => "accounts/fireworks/models/llama-v3p3-70b-instruct".to_string(),
                // v0.8.0 #1709 §11.4.C — vLLM, like LMStudio, serves
                // whatever single model the server was launched with, so
                // the shared placeholder is the sane default when the
                // operator does not set `AI_MEMORY_LLM_MODEL`.
                "lmstudio" | BACKEND_VLLM => LOCAL_SERVER_MODEL_PLACEHOLDER.to_string(),
                _ => "gemma3:4b".to_string(),
            });

        match backend.as_str() {
            BACKEND_OLLAMA => {
                let base_url = std::env::var("AI_MEMORY_LLM_BASE_URL")
                    .ok()
                    .or_else(|| std::env::var("OLLAMA_BASE_URL").ok())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| DEFAULT_OLLAMA_URL.to_string());
                Self::new_with_url(&base_url, &model).map(Some)
            }
            BACKEND_OPENAI_COMPATIBLE => {
                let base_url = std::env::var("AI_MEMORY_LLM_BASE_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        anyhow!(
                            "AI_MEMORY_LLM_BACKEND=openai-compatible requires \
                             AI_MEMORY_LLM_BASE_URL to be set (no default URL \
                             — operator must supply the vendor's endpoint)"
                        )
                    })?;
                let api_key = std::env::var("AI_MEMORY_LLM_API_KEY")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        anyhow!(
                            "AI_MEMORY_LLM_BACKEND=openai-compatible requires \
                             AI_MEMORY_LLM_API_KEY to be set"
                        )
                    })?;
                Self::new_openai_compatible(&base_url, &model, &api_key).map(Some)
            }
            alias => {
                let Some(default_url) = default_base_url_for_alias(alias) else {
                    return Err(unrecognized_llm_backend_error(alias));
                };
                let base_url = std::env::var("AI_MEMORY_LLM_BASE_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| default_url.to_string());
                let api_key = std::env::var("AI_MEMORY_LLM_API_KEY")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| {
                        alias_api_key_env_vars(alias).iter().find_map(|name| {
                            std::env::var(name).ok().filter(|s| !s.trim().is_empty())
                        })
                    })
                    .ok_or_else(|| {
                        anyhow!(
                            "AI_MEMORY_LLM_BACKEND={alias} requires an API key \
                             — set AI_MEMORY_LLM_API_KEY or one of the \
                             per-vendor env vars: {:?}",
                            alias_api_key_env_vars(alias)
                        )
                    })?;
                Self::new_openai_compatible(&base_url, &model, &api_key).map(Some)
            }
        }
    }

    /// PERF-9 (v0.7.0 FX-C1) — async constructor variant. Builds the
    /// async `reqwest::Client` and probes `/api/tags` (Ollama health)
    /// without blocking the calling thread. Callers inside a tokio
    /// runtime (HTTP handler, daemon path, MCP stdio loop once it
    /// adopts a tokio bridge) should call this directly.
    pub async fn new_with_url_async(base_url: &str, model: &str) -> Result<Self> {
        let instance = Self::new_with_url_no_health_check(base_url, model)?;

        if !instance.is_available_async().await {
            return Err(anyhow!(
                "Ollama is not running or not reachable at {}. \
                 Start it with: ollama serve",
                crate::url_display::url_origin(&instance.base_url)
            ));
        }

        Ok(instance)
    }

    /// #3822 (A2/A3) — apply the internal-only pin to a reqwest builder.
    fn apply_internal_egress_pin(
        builder: reqwest::ClientBuilder,
        host: &str,
        addrs: &[std::net::SocketAddr],
    ) -> reqwest::ClientBuilder {
        builder
            .resolve_to_addrs(host, addrs)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
    }

    /// #3822 — pinned async Ollama constructor (mirrors
    /// [`Self::new_with_url_async`]: pinned client + `/api/tags` health probe).
    ///
    /// # Errors
    /// Client build failure, or Ollama not reachable at the pinned target.
    pub async fn new_with_url_async_pinned(
        base_url: &str,
        model: &str,
        host: &str,
        addrs: &[std::net::SocketAddr],
    ) -> Result<Self> {
        let instance = Self::new_with_url_no_health_check_pinned(base_url, model, host, addrs)?;
        if !instance.is_available_async().await {
            return Err(anyhow!(
                "Ollama is not running or not reachable at the pinned internal target {}. Start it with: ollama serve",
                crate::url_display::url_origin(&instance.base_url)
            ));
        }
        Ok(instance)
    }

    /// v1.0.0 #3523 — TEST-ONLY probe-free constructor (#3509 load-flake
    /// class): `new_with_url`'s `GET /api/tags` probe crosses the sync->async
    /// bridge under a 10 s budget and times out under concurrent build load,
    /// failing tests that assert nothing about it.
    ///
    /// STRUCTURAL, never a runtime flag: `cfg(any(test, feature =
    /// "test-support"))` means a release build compiles neither this fn nor
    /// any call to it. DELEGATES to [`Self::new_with_url_no_health_check`] so
    /// the construction path cannot drift — that fn keeps PRODUCTION callers
    /// (e.g. [`Self::new_with_url_async`]) and is deliberately NOT gated.
    /// The no-production-caller invariant is pinned by
    /// `tests/agent_id_seam_structural_3523.rs`.
    ///
    /// # Errors
    /// Propagates a `reqwest` client build failure.
    #[cfg(any(test, feature = "test-support"))]
    pub fn new_for_tests_without_probe(base_url: &str, model: &str) -> Result<Self> {
        Self::new_with_url_no_health_check(base_url, model)
    }

    /// PERF-9 (v0.7.0 FX-C1) — async legacy `/api/generate` helper.
    /// Retained for the wire-check sole-path pin test. Production
    /// callers use [`Self::generate_async`] /
    /// [`Self::generate_with_model_override_async`].
    ///
    /// # Errors
    ///
    /// Same shape as [`Self::generate_async`].
    #[allow(dead_code)]
    async fn generate_with_body_async(&self, body: &Value) -> Result<String> {
        if self.breaker_is_open() {
            return Err(anyhow!(
                "Failed to send generate request: circuit breaker open \
                 (last failure within {}s); ollama at {} is not responding",
                CIRCUIT_BREAKER_COOLDOWN.as_secs(),
                self.provider.safe_name(),
            ));
        }
        self.check_outbound()?;
        let url = format!("{}/api/generate", self.base_url);
        let resp = match self
            .client
            .post(&url)
            .timeout(GENERATE_TIMEOUT)
            .json(body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                self.note_failure();
                return Err(self
                    .provider
                    .transport_error(&e)
                    .context("Failed to send generate request"));
            }
        };

        if !resp.status().is_success() {
            let status = resp.status();
            if status.is_server_error() {
                self.note_failure();
            }
            return Err(self.provider.http_error(status));
        }

        let parsed: Value = match read_capped_json(resp).await {
            Ok(v) => v,
            Err(e) => {
                self.note_failure();
                return Err(self
                    .provider
                    .parse_error(e, "Failed to parse generate response"));
            }
        };

        // #8963 — `/api/generate` carries the same `done` / `done_reason`
        // stop fields as `/api/chat` (this path is Ollama-only).
        self.accept_complete_reply(
            &parsed,
            parsed["response"].as_str(),
            "Missing 'response' field in generate output",
        )
    }

    /// v0.7.0 L15 — issue a `/api/generate` call with a fully-formed JSON
    /// body. Used by [`OllamaClient::auto_tag`] so the caller can stamp the
    /// model name + an `options.num_predict` ceiling per-call without going
    /// through the broader [`OllamaClient::generate`] chat-surface plumbing.
    ///
    /// The same circuit-breaker guard the rest of the client uses applies
    /// here — a series of failures fast-fails subsequent calls until the
    /// cooldown elapses, so a dead Ollama can't peg the auto_tag path on
    /// the per-call 30s timeout.
    /// v0.7.0 (issue #691 fold-1) — consult the governance wire-point
    /// hook before issuing an outbound HTTP request to the Ollama
    /// endpoint. Returns `Err` (with a typed anyhow context) when a
    /// `refuse` rule matches the Ollama host.
    ///
    /// Deliberately uses [`crate::governance::wire_check::check`] (the
    /// CLI-exempt entry point) rather than the fail-closed
    /// `check_governed`: this sink is reachable from CLI one-shots
    /// (`ai-memory curator`, `atomise`, `expand`), which by documented
    /// design do NOT install `GOVERNANCE_PRE_ACTION` — the operator's own
    /// hands-on ops stay unimpeded. The daemon/MCP-only sinks
    /// (skill-export filesystem writes, federation egress, hook
    /// process-spawns) use `check_governed` instead. The caller surfaces the
    /// error verbatim — the LLM-absent fallback path (auto_tag, etc.)
    /// already handles `Err` gracefully so a governance refusal
    /// degrades to "no LLM tags this call" rather than crashing the
    /// store handler.
    fn check_outbound(&self) -> Result<()> {
        let url = reqwest::Url::parse(&self.base_url).ok();
        let host = url
            .as_ref()
            .and_then(crate::governance::host::egress_host)
            .unwrap_or_else(|| crate::url_display::url_origin(&self.base_url));
        let scheme = url
            .as_ref()
            .map(|u| u.scheme().to_string())
            .unwrap_or_default();
        let action = crate::governance::agent_action::AgentAction::NetworkRequest {
            host: host.clone(),
            scheme,
        };
        crate::governance::wire_check::check_anyhow(&action)
            .with_context(|| format!("governance refused outbound to ollama at {host}"))
    }

    /// v1.0.0 #2577 — [`Self::embed_text`] under an explicit wall-clock
    /// budget, for the RECALL (read) path.
    ///
    /// `None` is byte-identical to [`Self::embed_text`]. `Some(budget)`
    /// bounds the whole call — DNS, connect, TLS, request, response — at
    /// `budget`, which is what the client-level `GENERATE_TIMEOUT` (30 s,
    /// a *generation* budget) does not do for a read.
    ///
    /// # Errors
    ///
    /// Propagates any [`Self::embed_text_async`] error, or a budget-expiry
    /// error naming the elapsed budget.
    pub fn embed_text_with_budget(
        &self,
        text: &str,
        embed_model: &str,
        budget: Option<Duration>,
    ) -> Result<Vec<f32>> {
        match budget {
            None => self.embed_text(text, embed_model),
            Some(b) => block_on_local_bounded(BRIDGE_GENERATE_BUDGET, || {
                self.embed_text_async_with_budget(text, embed_model, b)
            })?,
        }
    }

    /// v1.0.0 #2577 — async twin of [`Self::embed_text_with_budget`].
    ///
    /// Dropping the inner future on expiry ABORTS the in-flight request
    /// (reqwest cancels on drop), so the budget releases the caller AND the
    /// socket — it does not merely stop waiting while the work continues.
    ///
    /// A budget expiry is reported to the circuit breaker via
    /// `Self::note_failure`. Without that, a persistently slow provider
    /// would make EVERY recall pay the full budget forever; with it, the
    /// existing breaker (`CIRCUIT_BREAKER_THRESHOLD` consecutive failures,
    /// `CIRCUIT_BREAKER_COOLDOWN` cooldown) opens and subsequent recalls
    /// fast-fail to keyword instead. A slow provider is, for a read, a
    /// failing provider.
    ///
    /// # Errors
    ///
    /// Propagates any [`Self::embed_text_async`] error, or a budget-expiry
    /// error naming the elapsed budget.
    pub async fn embed_text_async_with_budget(
        &self,
        text: &str,
        embed_model: &str,
        budget: Duration,
    ) -> Result<Vec<f32>> {
        match tokio::time::timeout(budget, self.embed_text_async(text, embed_model)).await {
            Ok(inner) => inner,
            Err(_elapsed) => {
                self.note_failure();
                Err(anyhow!(
                    "embed request exceeded the recall budget of {} ms ({}); \
                     recall degrades to keyword — raise or disable the budget with {}",
                    budget.as_millis(),
                    self.base_url,
                    crate::embeddings::ENV_RECALL_EMBED_BUDGET_MS,
                ))
            }
        }
    }
}

#[cfg(test)]
mod env_tests {
    use super::OllamaClient;
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn mount_tags_ok(server: &MockServer, models: serde_json::Value) {
        Mock::given(method("GET"))
            .and(path("/api/tags"))
            .respond_with(ResponseTemplate::new(200).set_body_json(models))
            .mount(server)
            .await;
    }

    // ==================================================================
    // #1143 — env-aware client construction regression tests.
    //
    // Pin the invariant that every synchronous LLM-init site (MCP
    // stdio LLM, MCP embed fallback, CLI `atomise`, CLI `curator`)
    // routes through `OllamaClient::build_for_init` and honors
    // `AI_MEMORY_LLM_BACKEND`. Pre-#1143 only the MCP LLM init was
    // env-aware; #1142 fixed that one surface; #1143 closes the
    // remaining 4 (atomise, curator, MCP embed-fallback wire-shape,
    // daemon curator primitive entrypoint). The env-mutation tests
    // serialise on a module-local mutex (matches the discipline in
    // `src/federation/peer_attestation.rs::tests`).
    // ==================================================================

    pub(super) static ENV_GUARD_1143: std::sync::Mutex<()> = std::sync::Mutex::new(());

    pub(super) fn lock_env_1143() -> std::sync::MutexGuard<'static, ()> {
        ENV_GUARD_1143
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// SAFETY: env-var mutation is unsynchronised across threads at the
    /// OS level. `lock_env_1143` serialises mutation across this test
    /// module so the unsafe is sound for the duration of each test.
    pub(super) fn clear_llm_env_1143() {
        for k in [
            "AI_MEMORY_LLM_BACKEND",
            "AI_MEMORY_LLM_MODEL",
            "AI_MEMORY_LLM_BASE_URL",
            "AI_MEMORY_LLM_API_KEY",
            "OLLAMA_BASE_URL",
            "XAI_API_KEY",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
        ] {
            unsafe { std::env::remove_var(k) };
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn build_for_init_env_arm_routes_to_from_env_1143() {
        let _g = lock_env_1143();
        clear_llm_env_1143();

        // Set AI_MEMORY_LLM_BACKEND=xai with a fake key. from_env()
        // constructs the OpenAI-compatible client (xAI default URL),
        // which has no /api/tags probe — it returns Ok immediately.
        unsafe { std::env::set_var("AI_MEMORY_LLM_BACKEND", "xai") };
        unsafe { std::env::set_var("AI_MEMORY_LLM_API_KEY", "fake-xai-key") };
        unsafe { std::env::set_var("AI_MEMORY_LLM_MODEL", "grok-4.3") };

        // Legacy URL/model SHOULD be ignored when env arm is active.
        // Use a deliberately-unreachable URL so the env arm taking
        // priority is the only way the test can pass.
        let result = tokio::task::spawn_blocking(|| {
            OllamaClient::build_for_init("http://127.0.0.1:1", "ignored-legacy-model")
        })
        .await
        .unwrap();

        clear_llm_env_1143();

        let client = match result {
            Ok(Some(c)) => c,
            Ok(None) => panic!(
                "#1143: env arm with AI_MEMORY_LLM_BACKEND=xai must yield \
                 Ok(Some(client)); got Ok(None)"
            ),
            Err(e) => panic!(
                "#1143: env arm with AI_MEMORY_LLM_BACKEND=xai must yield \
                 Ok(Some(client)); got Err({e})"
            ),
        };
        assert!(
            !client.is_ollama_native(),
            "#1143: xai backend yields an OpenAI-compatible (non-Ollama) client"
        );
        assert_eq!(
            client.model, "grok-4.3",
            "#1143: AI_MEMORY_LLM_MODEL must override the legacy model arg"
        );
        assert_eq!(
            client.base_url, "https://api.x.ai/v1",
            "#1143: xai default base URL must override the legacy URL arg"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn build_for_init_env_arm_unknown_alias_errors_1143() {
        let _g = lock_env_1143();
        clear_llm_env_1143();
        unsafe { std::env::set_var("AI_MEMORY_LLM_BACKEND", "totally-bogus-vendor") };

        let result = tokio::task::spawn_blocking(|| {
            OllamaClient::build_for_init("http://127.0.0.1:1", "ignored")
        })
        .await
        .unwrap();

        clear_llm_env_1143();
        assert!(
            result.is_err(),
            "#1143: unknown backend alias must surface the error \
             instead of silently falling through to the legacy arm"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn build_for_init_env_arm_empty_string_falls_back_to_legacy_1143() {
        let _g = lock_env_1143();
        clear_llm_env_1143();
        // Operator sets the env var to an empty / whitespace value —
        // must be treated as "unset" (legacy arm), not as "unknown
        // backend ''" (error). Matches the `.filter(|s|
        // !s.is_empty())` guard in `build_for_init`.
        unsafe { std::env::set_var("AI_MEMORY_LLM_BACKEND", "   ") };

        let server = MockServer::start().await;
        mount_tags_ok(&server, json!({"models": []})).await;
        let uri = server.uri();

        let result =
            tokio::task::spawn_blocking(move || OllamaClient::build_for_init(&uri, "gemma4:e2b"))
                .await
                .unwrap();

        clear_llm_env_1143();
        let client = result
            .expect("legacy arm should not error on whitespace env")
            .expect("legacy arm yields Some(client)");
        assert!(client.is_ollama_native());
        assert_eq!(client.model, "gemma4:e2b");
    }

    // ============ env-aware constructor error branches ============

    #[tokio::test(flavor = "multi_thread")]
    async fn from_env_openai_compatible_requires_base_url() {
        let _g = lock_env_1143();
        clear_llm_env_1143();
        unsafe { std::env::set_var("AI_MEMORY_LLM_BACKEND", "openai-compatible") };
        unsafe { std::env::set_var("AI_MEMORY_LLM_API_KEY", "k") };
        let res = OllamaClient::from_env();
        clear_llm_env_1143();
        let err = match res {
            Ok(_) => panic!("openai-compatible without base_url must error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("AI_MEMORY_LLM_BASE_URL"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn from_env_openai_compatible_requires_api_key() {
        let _g = lock_env_1143();
        clear_llm_env_1143();
        unsafe { std::env::set_var("AI_MEMORY_LLM_BACKEND", "openai-compatible") };
        unsafe { std::env::set_var("AI_MEMORY_LLM_BASE_URL", "https://example.test/v1") };
        let res = OllamaClient::from_env();
        clear_llm_env_1143();
        let err = match res {
            Ok(_) => panic!("openai-compatible without key must error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("AI_MEMORY_LLM_API_KEY"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn from_env_alias_requires_api_key_when_none_resolvable() {
        let _g = lock_env_1143();
        clear_llm_env_1143();
        unsafe { std::env::set_var("AI_MEMORY_LLM_BACKEND", "xai") };
        let res = OllamaClient::from_env();
        clear_llm_env_1143();
        let err = match res {
            Ok(_) => panic!("xai without key must error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("API key"));
    }
}

#[cfg(test)]
mod c5_breaker_tests;
#[cfg(test)]
mod mock_tests;
#[cfg(test)]
mod perf9_async_embed_tests;
#[cfg(test)]
mod perf9_async_tests;
#[cfg(test)]
pub mod test_support;
#[cfg(test)]
mod unit_tests;
#[cfg(test)]
mod wiremock_tests;
// ---------------------------------------------------------------------------
// v1.0.0 #3140 — sync↔async bridge budget enforcement.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod bridge_budget_tests_3140;

#[cfg(test)]
mod embed_envelope_4341_tests;

#[cfg(test)]
mod classify_kind_parse_tests;

#[cfg(test)]
mod issue_4047_regression_tests;

#[cfg(test)]
mod issue_4046_http_regression_tests;
