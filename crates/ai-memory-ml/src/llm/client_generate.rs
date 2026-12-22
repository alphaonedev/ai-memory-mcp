// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Provider error classification and core chat generation with governance gate.

use super::{
    BACKEND_OLLAMA, BRIDGE_GENERATE_BUDGET, CIRCUIT_BREAKER_COOLDOWN, ERR_OLLAMA_NO_CONTENT,
    ERR_OPENAI_NO_CONTENT, ERR_PARSE_CHAT, ERR_SEND_CHAT, GENERATE_TIMEOUT, LlmProvider,
    OLLAMA_CHAT_PATH, OPENAI_CHAT_PATH, OllamaClient, ProviderError, ProviderFailure,
    block_on_local_bounded, read_capped_json,
};
use anyhow::{Result, anyhow};
use serde_json::{Value, json};

impl LlmProvider {
    pub(super) const fn safe_name(&self) -> &'static str {
        match self {
            Self::Ollama => BACKEND_OLLAMA,
            Self::OpenAiCompatible { .. } => "openai_compatible",
        }
    }

    pub(super) fn failure(&self, failure: ProviderFailure) -> ProviderError {
        ProviderError {
            provider: self.safe_name(),
            failure,
        }
    }

    pub(super) fn transport_error(&self, error: &reqwest::Error) -> anyhow::Error {
        // #3648: preserve classification, never the URL or arbitrary source text.
        let failure = if error.is_timeout() {
            ProviderFailure::Timeout
        } else if error.is_connect() {
            ProviderFailure::Connection
        } else {
            ProviderFailure::Request
        };
        self.failure(failure).into()
    }

    pub(super) fn http_error(&self, status: reqwest::StatusCode) -> anyhow::Error {
        self.failure(ProviderFailure::Http(status.as_u16())).into()
    }

    // The cause comes only from the sanitized response reader below.
    pub(super) fn parse_error(
        &self,
        cause: anyhow::Error,
        description: &'static str,
    ) -> anyhow::Error {
        cause
            .context(self.failure(ProviderFailure::InvalidResponse))
            .context(description)
    }

    pub(super) fn invalid_response(&self, description: &'static str) -> anyhow::Error {
        anyhow::Error::new(self.failure(ProviderFailure::InvalidResponse)).context(description)
    }
}

impl OllamaClient {
    /// Generates a completion using the /api/chat endpoint (Ollama chat format).
    /// This is compatible with both Ollama and vMLX/OpenAI-compatible servers.
    /// Returns the response text.
    ///
    /// v0.7.0 F6 — the call is guarded by a circuit breaker. After
    /// `CIRCUIT_BREAKER_THRESHOLD` consecutive provider failures (transport,
    /// HTTP 5xx, or unusable response envelopes) the call fast-fails for `CIRCUIT_BREAKER_COOLDOWN` instead of waiting
    /// the full HTTP timeout each time. This is the key defence
    /// against the Round-2 F6 deadlock where a dead ollama caused
    /// every chat-backed MCP tool to hang the daemon for 30s+.
    ///
    /// **PERF-9 (v0.7.0 FX-C1, 2026-05-26)** — sync wrapper around
    /// [`Self::generate_async`]. Callers already inside a tokio
    /// runtime (HTTP handlers, the daemon path) should prefer the
    /// async variant directly to skip the bridge overhead.
    pub fn generate(&self, prompt: &str, system: Option<&str>) -> Result<String> {
        block_on_local_bounded(BRIDGE_GENERATE_BUDGET, || {
            self.generate_async(prompt, system)
        })?
    }

    /// PERF-9 (v0.7.0 FX-C1) — async variant of [`Self::generate`].
    /// Same circuit-breaker semantics; same wire shape; same error
    /// branches. Use this from any caller already inside a tokio
    /// runtime to avoid the `block_on_local_bounded` bridge.
    ///
    /// # Errors
    ///
    /// Returns an error when the circuit breaker is open, the
    /// governance NetworkRequest gate refuses the outbound, the HTTP
    /// send fails, the response is non-2xx, the response body is not
    /// valid JSON, or the JSON is missing the expected
    /// `message.content` (Ollama) / `choices[0].message.content`
    /// (OpenAI-compatible) field.
    pub async fn generate_async(&self, prompt: &str, system: Option<&str>) -> Result<String> {
        if self.breaker_is_open() {
            return Err(anyhow!(
                "Failed to send chat request: circuit breaker open \
                 (last failure within {}s); LLM at {} is not responding",
                CIRCUIT_BREAKER_COOLDOWN.as_secs(),
                self.provider.safe_name(),
            ));
        }
        // v0.7.0 (issue #1237, #691 fold-1) — governance NetworkRequest gate.
        self.check_outbound()?;

        let (url, payload, bearer): (String, Value, Option<&str>) = match &self.provider {
            LlmProvider::Ollama => {
                let mut messages = Vec::new();
                if let Some(sys) = system {
                    messages.push(json!({"role": "system", "content": sys}));
                }
                messages.push(json!({"role": "user", "content": prompt}));
                (
                    self.base_url.clone() + OLLAMA_CHAT_PATH,
                    json!({
                        "model": self.model,
                        "messages": messages,
                        "stream": false,
                    }),
                    None,
                )
            }
            LlmProvider::OpenAiCompatible { api_key } => {
                let mut messages = Vec::new();
                if let Some(sys) = system {
                    messages.push(json!({"role": "system", "content": sys}));
                }
                messages.push(json!({"role": "user", "content": prompt}));
                (
                    self.base_url.clone() + OPENAI_CHAT_PATH,
                    json!({
                        "model": self.model,
                        "messages": messages,
                        "stream": false,
                    }),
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

        // #8963 — a reply is used only when its stop reason is a normal stop.
        match &self.provider {
            LlmProvider::Ollama => self.accept_complete_reply(
                &body,
                body["message"]["content"].as_str(),
                ERR_OLLAMA_NO_CONTENT,
            ),
            LlmProvider::OpenAiCompatible { .. } => self.accept_complete_reply(
                &body,
                body["choices"][0]["message"]["content"].as_str(),
                ERR_OPENAI_NO_CONTENT,
            ),
        }
    }

    /// #1067 — provider-aware variant of [`Self::generate`] that lets
    /// the caller override the model per-call (e.g., for
    /// [`Self::auto_tag`] which uses a cheaper / faster model than
    /// the primary `self.model`). Same branching as `generate`:
    /// Ollama hits `/api/chat`, OpenAI-compatible hits
    /// `/v1/chat/completions` with Bearer auth.
    ///
    /// PERF-9 (v0.7.0 FX-C1) — sync wrapper; underlying call is async.
    #[allow(dead_code)]
    fn generate_with_model_override(
        &self,
        prompt: &str,
        system: Option<&str>,
        model_override: Option<&str>,
    ) -> Result<String> {
        block_on_local_bounded(BRIDGE_GENERATE_BUDGET, || {
            self.generate_with_model_override_async(prompt, system, model_override)
        })?
    }

    /// PERF-9 (v0.7.0 FX-C1) — async variant of
    /// `Self::generate_with_model_override`. Same wire shape, same
    /// breaker semantics; no thread blocked.
    ///
    /// # Errors
    ///
    /// Same as [`Self::generate_async`].
    #[allow(clippy::too_many_lines)]
    pub async fn generate_with_model_override_async(
        &self,
        prompt: &str,
        system: Option<&str>,
        model_override: Option<&str>,
    ) -> Result<String> {
        if self.breaker_is_open() {
            return Err(anyhow!(
                "Failed to send chat request: circuit breaker open \
                 (last failure within {}s); LLM at {} is not responding",
                CIRCUIT_BREAKER_COOLDOWN.as_secs(),
                self.provider.safe_name(),
            ));
        }
        self.check_outbound()?;
        let model = model_override.unwrap_or(&self.model);

        let (url, payload, bearer): (String, Value, Option<&str>) = match &self.provider {
            LlmProvider::Ollama => {
                let mut messages = Vec::new();
                if let Some(sys) = system {
                    messages.push(json!({"role": "system", "content": sys}));
                }
                messages.push(json!({"role": "user", "content": prompt}));
                (
                    self.base_url.clone() + OLLAMA_CHAT_PATH,
                    json!({"model": model, "messages": messages, "stream": false}),
                    None,
                )
            }
            LlmProvider::OpenAiCompatible { api_key } => {
                let mut messages = Vec::new();
                if let Some(sys) = system {
                    messages.push(json!({"role": "system", "content": sys}));
                }
                messages.push(json!({"role": "user", "content": prompt}));
                (
                    self.base_url.clone() + OPENAI_CHAT_PATH,
                    json!({"model": model, "messages": messages, "stream": false}),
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

        // #8963 — same completeness contract as `generate_async`.
        match &self.provider {
            LlmProvider::Ollama => self.accept_complete_reply(
                &body,
                body["message"]["content"].as_str(),
                ERR_OLLAMA_NO_CONTENT,
            ),
            LlmProvider::OpenAiCompatible { .. } => self.accept_complete_reply(
                &body,
                body["choices"][0]["message"]["content"].as_str(),
                ERR_OPENAI_NO_CONTENT,
            ),
        }
    }

    /// Legacy Ollama-only `/api/generate` (text-completion) helper.
    /// **Deprecated by #1067** — every internal caller now routes
    /// through [`Self::generate`] or [`Self::generate_with_model_override`]
    /// (the chat-shape `/v1/chat/completions`-compatible path) which
    /// works across Ollama AND every OpenAI-compatible vendor (xAI
    /// Grok, OpenAI, etc.).
    ///
    /// Retained as a private helper for tests that exercise the
    /// legacy code path (wire_check_sole_path_pin verifies the
    /// `check_outbound()` gate fires before the `reqwest::post`, and
    /// that invariant only matters on the legacy `/api/generate`
    /// shape). Any new caller should use the provider-aware path.
    #[allow(dead_code)]
    fn generate_with_body(&self, body: &Value) -> Result<String> {
        block_on_local_bounded(BRIDGE_GENERATE_BUDGET, || {
            self.generate_with_body_async(body)
        })?
    }
}
