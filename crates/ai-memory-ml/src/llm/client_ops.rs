// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Circuit breaker, health probes, model pull, tool calling, and high-level prompts.

use super::{
    AUTO_TAG_PROMPT, BRIDGE_GENERATE_BUDGET, BRIDGE_HEALTH_BUDGET, BRIDGE_PULL_BUDGET,
    CIRCUIT_BREAKER_COOLDOWN, CLASSIFY_KIND_SYSTEM, ChatOutcome, ERR_OLLAMA_NO_CONTENT,
    ERR_OPENAI_NO_CONTENT, ERR_PARSE_CHAT, ERR_REPLY_EMPTY, ERR_SEND_CHAT, GENERATE_TIMEOUT,
    HEALTH_TIMEOUT, LlmProvider, OLLAMA_CHAT_PATH, OPENAI_CHAT_PATH, OllamaClient, PULL_TIMEOUT,
    QUERY_EXPANSION_PROMPT, ReplyCompletion, ToolDef, block_on_local_bounded, classify_kind_prompt,
    ollama_tags_url, parse_classified_kind, parse_tool_calls, read_capped_json,
    render_summarize_prompt,
};
use anyhow::{Context, Result, anyhow};
use serde_json::{Value, json};
use std::time::Duration;

impl OllamaClient {
    /// v0.7.0 F6 — observe the breaker's state without acquiring it for
    /// long; if poisoned, treat as closed (fail open) so a poisoned mutex
    /// can never wedge the LLM path entirely.
    pub(super) fn breaker_is_open(&self) -> bool {
        self.breaker.lock().map(|b| b.is_open()).unwrap_or(false)
    }

    pub(super) fn note_failure(&self) {
        if let Ok(mut b) = self.breaker.lock() {
            b.record_failure();
        }
    }

    pub(super) fn note_success(&self) {
        if let Ok(mut b) = self.breaker.lock() {
            b.record_success();
        }
    }

    /// #8963 — accept a chat reply only when its stop reason proves it is
    /// complete, then return its text, refusing an empty one.
    ///
    /// `tool_stop_ok` is true only on the tool-calling path after a
    /// structured tool call was parsed. The endpoint answered well-formed
    /// JSON, so the breaker records a success either way: the breaker
    /// measures endpoint liveness, and a length-capped reply proves it.
    ///
    /// # Errors
    ///
    /// An `invalid_response` error naming the incomplete form (one of the
    /// `ERR_REPLY_*` constants) for a truncated, filtered, unfinished,
    /// stop-reason-less, unrecognised or empty reply, and the
    /// `missing_content` description when the content field is absent.
    pub(super) fn accept_complete_reply(
        &self,
        body: &Value,
        content: Option<&str>,
        missing_content: &'static str,
    ) -> Result<String> {
        let Some(text) = content else {
            self.note_failure();
            return Err(self.provider.invalid_response(missing_content));
        };
        self.note_success();
        self.require_complete(body, false)?;
        if text.trim().is_empty() {
            return Err(self.provider.invalid_response(ERR_REPLY_EMPTY));
        }
        Ok(text.to_string())
    }

    /// #8963 — map the body's [`ReplyCompletion`] to `Ok(())` only for a
    /// normal stop (or a tool-call stop when `tool_stop_ok`).
    fn require_complete(&self, body: &Value, tool_stop_ok: bool) -> Result<()> {
        match ReplyCompletion::of(&self.provider, body) {
            ReplyCompletion::Complete => Ok(()),
            ReplyCompletion::ToolCalls if tool_stop_ok => Ok(()),
            other => Err(self.provider.invalid_response(other.error_text())),
        }
    }

    /// Inspect the breaker state for tests and observability.
    #[doc(hidden)]
    pub fn circuit_breaker_open(&self) -> bool {
        self.breaker_is_open()
    }

    /// Quick health check — returns true if the backend responds 2xx.
    ///
    /// - Ollama: `GET /api/tags` (lists pulled models)
    /// - OpenAI-compatible: `GET /v1/models` with Bearer auth (most
    ///   vendors support this endpoint)
    ///
    /// Strict semantics: 4xx and 5xx return false. A vendor that
    /// returns 401 on bad auth is treated as "not available" because
    /// we cannot use it. The circuit-breaker in [`Self::generate`]
    /// handles transient 5xx burst behavior separately. Matches the
    /// pre-#1067 contract pinned by
    /// `wiremock_tests::test_is_available_returns_false_on_500_response`.
    ///
    /// **PERF-9 (v0.7.0 FX-C1)** — sync wrapper around
    /// [`Self::is_available_async`]. The async variant should be
    /// preferred by every callsite already on a tokio runtime.
    pub fn is_available(&self) -> bool {
        // #3140 — a health probe that outlives its bridge budget IS
        // "not available"; degrade to false rather than park the caller.
        block_on_local_bounded(BRIDGE_HEALTH_BUDGET, || self.is_available_async()).unwrap_or_else(
            |e| {
                tracing::warn!(
                    error = %e,
                    "LLM health probe failed at the sync↔async bridge; treating as unavailable"
                );
                false
            },
        )
    }

    /// PERF-9 (v0.7.0 FX-C1) — async variant of [`Self::is_available`].
    /// Same semantics; no thread blocked.
    pub async fn is_available_async(&self) -> bool {
        let (url, bearer) = match &self.provider {
            LlmProvider::Ollama => (ollama_tags_url(&self.base_url), None),
            LlmProvider::OpenAiCompatible { api_key } => {
                (format!("{}/models", self.base_url), Some(api_key.as_str()))
            }
        };
        let mut req = self.client.get(&url).timeout(HEALTH_TIMEOUT);
        if let Some(key) = bearer {
            req = req.bearer_auth(key);
        }
        match req.send().await {
            Ok(r) => r.status().is_success(),
            Err(_) => false,
        }
    }

    /// Ensure the configured model is available.
    ///
    /// - Ollama: lists `/api/tags`, pulls via `/api/pull` if missing.
    /// - OpenAI-compatible: **no-op** — model availability is the
    ///   vendor's concern (operator is responsible for confirming the
    ///   model exists on the chosen vendor's plan).
    ///
    /// **PERF-9 (v0.7.0 FX-C1)** — sync wrapper around
    /// [`Self::ensure_model_async`].
    pub fn ensure_model(&self) -> Result<()> {
        block_on_local_bounded(BRIDGE_PULL_BUDGET, || self.ensure_model_async())?
    }

    /// PERF-9 (v0.7.0 FX-C1) — async variant of [`Self::ensure_model`].
    ///
    /// # Errors
    ///
    /// Returns an error if the `/api/tags` listing fails, the response
    /// JSON cannot be parsed, the pull-client cannot be built, or the
    /// pull request fails.
    pub async fn ensure_model_async(&self) -> Result<()> {
        if matches!(self.provider, LlmProvider::OpenAiCompatible { .. }) {
            return Ok(());
        }
        let url = ollama_tags_url(&self.base_url);
        let resp = self
            .client
            .get(&url)
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .map_err(|e| {
                self.provider
                    .transport_error(&e)
                    .context("Failed to list Ollama models")
            })?;

        let body: Value = read_capped_json(resp)
            .await
            .context("Failed to parse /api/tags response")?;

        let model_exists = body["models"].as_array().is_some_and(|models| {
            models.iter().any(|m| {
                let name = m["name"].as_str().unwrap_or("");
                let our_base = self.model.split(':').next().unwrap_or(&self.model);
                name == self.model
                    || name.starts_with(&format!("{}:", self.model))
                    || self.model == name.split(':').next().unwrap_or("")
                    || name == our_base
            })
        });

        if model_exists {
            return Ok(());
        }

        tracing::info!(
            "Pulling Ollama model '{}' (this may take a while)...",
            self.model
        );

        let pull_url = format!("{}/api/pull", self.base_url);
        // #4193 / #3822 — the pull reuses this client (posture policy and,
        // when pinned, the internal-only address pin); a fresh builder would
        // honour env proxies, follow redirects and resolve the host again.
        // The per-request timeout overrides the client's GENERATE_TIMEOUT.
        let resp = self
            .client
            .post(&pull_url)
            .timeout(PULL_TIMEOUT)
            .json(&json!({ "name": self.model }))
            .send()
            .await
            .map_err(|e| {
                self.provider
                    .transport_error(&e)
                    .context("Failed to pull model from Ollama")
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            return Err(self.provider.http_error(status));
        }

        tracing::info!("Model '{}' pulled successfully", self.model);
        Ok(())
    }

    /// #1866 (§11.5 B7-FC-1) — tool/function-calling variant of
    /// [`Self::generate`]. Synchronous wrapper over
    /// [`Self::generate_with_tools_async`].
    ///
    /// # Errors
    /// Same as [`Self::generate_with_tools_async`].
    pub fn generate_with_tools(
        &self,
        prompt: &str,
        system: Option<&str>,
        tools: &[ToolDef],
    ) -> Result<ChatOutcome> {
        block_on_local_bounded(BRIDGE_GENERATE_BUDGET, || {
            self.generate_with_tools_async(prompt, system, tools)
        })?
    }

    /// #1866 (§11.5 B7-FC-1) — tool/function-calling variant of
    /// [`Self::generate_async`].
    ///
    /// When `tools` is non-empty the request carries a JSON-Schema
    /// `tools` array; the response is parsed for a structured assistant
    /// `tool_calls` array. Returns [`ChatOutcome::ToolCalls`] when the
    /// model emitted a structured call, or [`ChatOutcome::Text`] when it
    /// replied with prose — the graceful-degradation path for local
    /// models / Ollama versions that ignore `tools`. Passing an empty
    /// `tools` slice is equivalent to [`Self::generate_async`] wrapped in
    /// [`ChatOutcome::Text`].
    ///
    /// The circuit-breaker, governance `NetworkRequest` gate, and wire
    /// shape are identical to [`Self::generate_async`]; the only additive
    /// surface is the outbound `tools` array and the inbound `tool_calls`
    /// parse. This method never mutates the plain-text path, so the three
    /// existing JSON-in-text consumers (`classify_kind`, `auto_tag`, the
    /// curator `decompose` pass) are unaffected when tools are not in
    /// play.
    ///
    /// # Errors
    /// Same as [`Self::generate_async`]: circuit-breaker open, governance
    /// refusal, transport failure, non-2xx status, malformed body, or a
    /// missing content field when the model emitted neither `tool_calls`
    /// nor `message.content`.
    #[allow(clippy::too_many_lines)]
    pub async fn generate_with_tools_async(
        &self,
        prompt: &str,
        system: Option<&str>,
        tools: &[ToolDef],
    ) -> Result<ChatOutcome> {
        if self.breaker_is_open() {
            return Err(anyhow!(
                "Failed to send chat request: circuit breaker open \
                 (last failure within {}s); LLM at {} is not responding",
                CIRCUIT_BREAKER_COOLDOWN.as_secs(),
                self.provider.safe_name(),
            ));
        }
        self.check_outbound()?;

        let (url, payload, bearer): (String, Value, Option<&str>) = match &self.provider {
            LlmProvider::Ollama => {
                let mut messages = Vec::new();
                if let Some(sys) = system {
                    messages.push(json!({"role": "system", "content": sys}));
                }
                messages.push(json!({"role": "user", "content": prompt}));
                let mut body = json!({
                    "model": self.model,
                    "messages": messages,
                    "stream": false,
                });
                if !tools.is_empty() {
                    body["tools"] = Value::Array(tools.iter().map(ToolDef::to_wire).collect());
                }
                (self.base_url.clone() + OLLAMA_CHAT_PATH, body, None)
            }
            LlmProvider::OpenAiCompatible { api_key } => {
                let mut messages = Vec::new();
                if let Some(sys) = system {
                    messages.push(json!({"role": "system", "content": sys}));
                }
                messages.push(json!({"role": "user", "content": prompt}));
                let mut body = json!({
                    "model": self.model,
                    "messages": messages,
                    "stream": false,
                });
                if !tools.is_empty() {
                    body["tools"] = Value::Array(tools.iter().map(ToolDef::to_wire).collect());
                }
                (
                    self.base_url.clone() + OPENAI_CHAT_PATH,
                    body,
                    Some(api_key.as_str()),
                )
            }
        };

        let mut req = self
            .client
            .post(&url)
            .timeout(GENERATE_TIMEOUT)
            .json(&payload);
        if let Some(key) = bearer {
            req = req.bearer_auth(key);
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                self.note_failure();
                return Err(self.provider.transport_error(&e).context(ERR_SEND_CHAT));
            }
        };

        if !resp.status().is_success() {
            let status = resp.status();
            if status.is_server_error() {
                self.note_failure();
            }
            return Err(self.provider.http_error(status));
        }

        let body: Value = match read_capped_json(resp).await {
            Ok(b) => b,
            Err(e) => {
                self.note_failure();
                return Err(self.provider.parse_error(e, ERR_PARSE_CHAT));
            }
        };

        let message = match &self.provider {
            LlmProvider::Ollama => &body["message"],
            LlmProvider::OpenAiCompatible { .. } => &body["choices"][0]["message"],
        };

        // Structured tool call present → dispatch it. Absent (the model
        // ignored the tools) → fall back to the prose text path.
        if let Some(calls) = parse_tool_calls(message) {
            self.note_success();
            // #8963 — a tool call cut at the token limit carries truncated
            // arguments: only a normal or tool-call stop is dispatched.
            self.require_complete(&body, true)?;
            return Ok(ChatOutcome::ToolCalls(calls));
        }

        let missing_content = match &self.provider {
            LlmProvider::Ollama => ERR_OLLAMA_NO_CONTENT,
            LlmProvider::OpenAiCompatible { .. } => ERR_OPENAI_NO_CONTENT,
        };
        self.accept_complete_reply(&body, message["content"].as_str(), missing_content)
            .map(ChatOutcome::Text)
    }

    /// Uses the LLM to expand a search query into additional search terms.
    pub fn expand_query(&self, query: &str) -> Result<Vec<String>> {
        block_on_local_bounded(BRIDGE_GENERATE_BUDGET, || self.expand_query_async(query))?
    }

    /// PERF-9 (v0.7.0 FX-C1) — async variant of [`Self::expand_query`].
    ///
    /// # Errors
    ///
    /// Propagates any error from the underlying [`Self::generate_async`]
    /// call (circuit-breaker open, governance refusal, HTTP failure,
    /// malformed response, etc.).
    pub async fn expand_query_async(&self, query: &str) -> Result<Vec<String>> {
        let prompt = QUERY_EXPANSION_PROMPT.replace("{query}", query);
        let response = self.generate_async(&prompt, None).await?;

        let terms: Vec<String> = response
            .lines()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect();

        Ok(terms)
    }

    /// Takes (title, content) pairs and returns a consolidated summary.
    pub fn summarize_memories(&self, memories: &[(String, String)]) -> Result<String> {
        block_on_local_bounded(BRIDGE_GENERATE_BUDGET, || {
            self.summarize_memories_async(memories)
        })?
    }

    /// PERF-9 (v0.7.0 FX-C1) — async variant of [`Self::summarize_memories`].
    ///
    /// # Errors
    ///
    /// Propagates any error from the underlying [`Self::generate_async`]
    /// call.
    pub async fn summarize_memories_async(&self, memories: &[(String, String)]) -> Result<String> {
        self.summarize_memories_grounded_async(None, memories).await
    }

    /// #8443 — summarise with the role-grounding block rendered for `owner`
    /// (the principal the memory store belongs to, taken from the caller or
    /// the store, never from content). `None` renders the unidentified-owner
    /// form, so every preference is recorded as unknown.
    ///
    /// # Errors
    ///
    /// Propagates any error from the underlying LLM call or content validation.
    pub fn summarize_memories_grounded(
        &self,
        owner: Option<&str>,
        memories: &[(String, String)],
    ) -> Result<String> {
        block_on_local_bounded(BRIDGE_GENERATE_BUDGET, || {
            self.summarize_memories_grounded_async(owner, memories)
        })?
    }

    /// Async twin of [`Self::summarize_memories_grounded`].
    ///
    /// # Errors
    ///
    /// Propagates any error from the underlying [`Self::generate_async`] call.
    pub async fn summarize_memories_grounded_async(
        &self,
        owner: Option<&str>,
        memories: &[(String, String)],
    ) -> Result<String> {
        let prompt = render_summarize_prompt(owner, memories)?;
        let response = self.generate_async(&prompt, None).await?;

        crate::validate::validate_content(&response)?;
        Ok(response.trim().to_string())
    }

    /// Generate up to 8 lowercase semantic tags for a memory.
    ///
    /// `model_override` (L15): when `Some`, uses that model instead of `self.model`.
    /// Auto_tag is a short structured-output task; using gemma3:4b (12 tokens
    /// avg) is dramatically faster than Gemma 4 with its 400+ token thinking
    /// output. See bench data in docs/plan-c-cert.md.
    ///
    /// `num_predict` is hard-capped at 64 tokens regardless of model — defense
    /// in depth against unbounded chain-of-thought emissions on any model.
    /// #1393 — classify a recovered transcript turn into a refined
    /// [`crate::models::MemoryKind`] (the "decision-detector"). Returns `None`
    /// to ABSTAIN — an unparseable / unrecognized completion leaves the
    /// caller's existing kind untouched. Uses the generic [`Self::generate`]
    /// completion with a constrained single-word classification prompt.
    ///
    /// # Errors
    /// Propagates the underlying [`Self::generate`] error (circuit-breaker
    /// open, governance refusal, transport / non-2xx / malformed response).
    pub fn classify_kind(
        &self,
        title: &str,
        content: &str,
    ) -> Result<Option<crate::models::MemoryKind>> {
        let out = self.generate(
            &classify_kind_prompt(title, content),
            Some(CLASSIFY_KIND_SYSTEM),
        )?;
        Ok(parse_classified_kind(&out))
    }

    pub fn auto_tag(
        &self,
        title: &str,
        content: &str,
        model_override: Option<&str>,
    ) -> Result<Vec<String>> {
        block_on_local_bounded(BRIDGE_GENERATE_BUDGET, || {
            self.auto_tag_async(title, content, model_override)
        })?
    }

    /// PERF-9 (v0.7.0 FX-C1) — async variant of [`Self::auto_tag`].
    ///
    /// # Errors
    ///
    /// Propagates any error from the underlying
    /// [`Self::generate_with_model_override_async`] call.
    pub async fn auto_tag_async(
        &self,
        title: &str,
        content: &str,
        model_override: Option<&str>,
    ) -> Result<Vec<String>> {
        let prompt = AUTO_TAG_PROMPT
            .replace("{title}", title)
            .replace("{content}", content);
        let response = self
            .generate_with_model_override_async(&prompt, None, model_override)
            .await?;
        let tags: Vec<String> = response
            .lines()
            .map(|line| line.trim().to_lowercase())
            .filter(|line| !line.is_empty() && line.len() <= 64)
            .take(8)
            .collect();
        Ok(tags)
    }
}
