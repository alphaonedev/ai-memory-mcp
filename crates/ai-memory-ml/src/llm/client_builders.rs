// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Constructors and configuration builders for [`OllamaClient`].

use super::{
    BACKEND_OLLAMA, BRIDGE_HEALTH_BUDGET, BreakerState, DEFAULT_OLLAMA_URL, LlmProvider,
    OllamaClient, block_on_local_bounded, egress_policy,
};
use crate::config::{is_recognized_llm_backend, unrecognized_llm_backend_error};
use anyhow::{Context, Result, anyhow};
use std::sync::Mutex;

impl OllamaClient {
    /// v0.7.0 (issue #1244) — accessor for the resolved model name.
    ///
    /// Returns the model identifier the client was constructed with
    /// (e.g. `gemma3:4b` on Ollama, `grok-4.3` on xAI, `claude-opus-4.7`
    /// on Anthropic). Substrate sites that bind LLM provenance into
    /// signed audit events (e.g. the atomisation_complete
    /// `curator_model` payload field) read this verbatim — never a
    /// hardcoded string — so the signed event reflects the model that
    /// actually ran on a given deployment, not a v0.6.x-era default.
    #[must_use]
    pub fn model_name(&self) -> &str {
        &self.model
    }

    /// Cheap retarget: share this handle's HTTP pool (`reqwest::Client` is
    /// an Arc bump — OWNERSHIP-21) and provider, with a different model
    /// name. Circuit breaker is reset. Used by the #2469 hot-swap stress
    /// so 2000 swaps do not re-run rustls `CryptoProvider` / TLS client
    /// construction on the hosted runner.
    #[must_use]
    pub fn with_model(&self, model: impl Into<String>) -> Self {
        Self {
            provider: self.provider.clone(),
            backend_name: self.backend_name.clone(),
            base_url: self.base_url.clone(),
            model: model.into(),
            client: self.client.clone(),
            breaker: Mutex::new(BreakerState::new()),
            embed_dimensions: self.embed_dimensions,
        }
    }

    /// Creates a new `OllamaClient` with the default Ollama URL (<http://localhost:11434>).
    /// Checks that Ollama is reachable before returning.
    #[allow(dead_code)]
    pub fn new(model: &str) -> Result<Self> {
        Self::new_with_url(DEFAULT_OLLAMA_URL, model)
    }

    /// Test-only constructor that skips the Ollama reachability check.
    /// Use this in unit tests that only need a `Some(&OllamaClient)` value
    /// to exercise non-LLM code paths (e.g. the `autonomy_hook_skipped`
    /// skip-reason waterfall short-circuits before any RPC fires when the
    /// reason is `content_too_short` or `internal_namespace`).
    #[cfg(any(test, feature = "test-support"))]
    pub fn new_for_testing(model: &str) -> Self {
        Self {
            provider: LlmProvider::Ollama,
            backend_name: BACKEND_OLLAMA.to_string(),
            base_url: DEFAULT_OLLAMA_URL.trim_end_matches('/').to_string(),
            model: model.to_string(),
            client: egress_policy::inference_client_builder()
                .build()
                .expect("test reqwest client builds"),
            breaker: Mutex::new(BreakerState::new()),
            embed_dimensions: None,
        }
    }

    /// #1143 — Sync env-aware client construction with a tier-default
    /// legacy fallback. Centralises the pattern that #1142 ported into
    /// `src/mcp/mod.rs` so every synchronous LLM-init site (CLI
    /// `atomise`, CLI `curator`, MCP stdio LLM init, embed-client
    /// fallback selection) routes through one place. The daemon's
    /// async path (`daemon_runtime::build_llm_client`) wraps the same
    /// resolution order in `tokio::task::spawn_blocking`; behavioural
    /// parity with that wrapper is pinned by tests below.
    ///
    /// Resolution order:
    ///   1. `AI_MEMORY_LLM_BACKEND` set + non-empty → `from_env()`.
    ///   2. Else → `new_with_url(legacy_url, legacy_model)` so a v0.6.x
    ///      operator who never set the env vars keeps the historical
    ///      tier-default Ollama path.
    ///
    /// Returns `Ok(None)` from the env-aware arm only when the env var
    /// chain resolves to a no-op (currently impossible for any
    /// recognised backend alias; defensively threaded so future "alias
    /// disabled" branches don't break callers).
    ///
    /// # Errors
    ///
    /// Mirrors [`Self::from_env`] when the env arm is taken, and
    /// [`Self::new_with_url`] when the legacy arm is taken.
    pub fn build_for_init(legacy_url: &str, legacy_model: &str) -> Result<Option<Self>> {
        let backend_env = std::env::var("AI_MEMORY_LLM_BACKEND")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if backend_env.is_some() {
            return Self::from_env();
        }
        Self::new_with_url(legacy_url, legacy_model).map(Some)
    }

    /// v0.7.x (#1146) — Construct an `OllamaClient` from a fully-resolved
    /// LLM configuration produced by [`crate::config::AppConfig::resolve_llm`].
    /// This is the enterprise-class single-entry-point that replaces
    /// every call to [`Self::build_for_init`] /
    /// [`Self::new_with_url`] / [`Self::from_env`] /
    /// [`Self::new_openai_compatible`] in the surface plumbing.
    ///
    /// The resolver has already done all precedence + provenance work
    /// (CLI flag > env > `[llm]` config section > legacy fields >
    /// compiled default) and produced a [`crate::config::ResolvedLlm`] carrying the
    /// authoritative `(backend, model, base_url, api_key)` quad. This
    /// constructor just maps it onto the appropriate wire-shape
    /// client.
    ///
    /// Returns `Ok(None)` when the resolved `api_key_source` is
    /// `KeySource::Error(_)` and the backend is non-Ollama (so we
    /// can't even attempt to construct an OpenAI-compatible client).
    /// The error surfaces through the `ai-memory doctor` LLM
    /// reachability probe rather than panicking at construct time.
    ///
    /// # Errors
    ///
    /// Returns an error if the backend selector is not a recognized
    /// alias (#3627), if the HTTP client itself fails to build, or if
    /// the Ollama-backend reachability check fails the same way
    /// [`Self::new_with_url`] already fails.
    pub fn build_from_resolved(resolved: &crate::config::ResolvedLlm) -> Result<Option<Self>> {
        // Surface the resolved provenance for operator-facing debugging
        // (RUST_LOG=ai_memory=debug ai-memory <cmd>).
        tracing::debug!(
            "LLM client construction via #1146 resolver — backend={}, model={}, base_url={}, key_source={}, source={}",
            resolved.backend,
            resolved.model,
            crate::url_display::url_origin(&resolved.base_url),
            resolved.api_key_source.as_str(),
            resolved.source.as_str(),
        );

        // #3627 — fail closed before any wire shape is built.
        if !is_recognized_llm_backend(&resolved.backend) {
            return Err(unrecognized_llm_backend_error(&resolved.backend));
        }

        if resolved.backend == BACKEND_OLLAMA {
            return Self::new_with_url(&resolved.base_url, &resolved.model).map(Some);
        }

        // Non-Ollama backends require an API key. If the resolver
        // could not produce one, surface the error via a returned
        // `Err` (consistent with the pre-#1143 `from_env` posture).
        let Some(api_key) = resolved.api_key() else {
            return Err(anyhow!(
                "LLM backend `{}` requires an API key but the resolver \
                 produced none. KeySource = {}. Configure either \
                 AI_MEMORY_LLM_API_KEY, a per-vendor env var (e.g. \
                 XAI_API_KEY), [llm].api_key_env, or [llm].api_key_file \
                 in config.toml. See \
                 https://github.com/alphaonedev/ai-memory-mcp/issues/1146",
                resolved.backend,
                resolved.api_key_source.as_str(),
            ));
        };

        Self::new_openai_compatible(&resolved.base_url, &resolved.model, api_key)
            .map(|c| c.with_backend_name(resolved.backend.clone()))
            .map(Some)
    }

    /// FX-D1 (v0.7.0, 2026-05-27) — async sibling of
    /// [`Self::build_from_resolved`]. Surgical fix for the
    /// `daemon_runtime::build_llm_client` callsite that hit the
    /// FX-C1 sync↔async-bridge current-thread panic: the daemon
    /// wrapped this sync constructor in `tokio::task::spawn_blocking`,
    /// and the blocking pool thread inherited the outer (current-
    /// thread, in `#[tokio::test]`) runtime handle, which drove
    /// the bridge into its (since-removed) panic arm.
    ///
    /// Callers already on a tokio runtime — the daemon's
    /// `build_llm_client`, `mcp/mod.rs::run_mcp_server` once it
    /// migrates, and CLI atomise/curator builders — should call this
    /// directly to bypass the sync→async bridge entirely. The Ollama
    /// arm now goes through [`Self::new_with_url_async`] (no
    /// `block_on_local_bounded`); the non-Ollama arm uses
    /// [`Self::new_openai_compatible`] which is already pure-sync
    /// (no I/O — just a `reqwest::Client::builder`).
    ///
    /// # Errors
    ///
    /// Same conditions as [`Self::build_from_resolved`]: unrecognized
    /// selector (#3627), Ollama reachability, missing API key, or
    /// client build failure.
    pub async fn build_from_resolved_async(
        resolved: &crate::config::ResolvedLlm,
    ) -> Result<Option<Self>> {
        tracing::debug!(
            "LLM client construction via #1146 resolver (async, FX-D1) — backend={}, model={}, base_url={}, key_source={}, source={}",
            resolved.backend,
            resolved.model,
            crate::url_display::url_origin(&resolved.base_url),
            resolved.api_key_source.as_str(),
            resolved.source.as_str(),
        );

        // #3627 — same gate as the sync twin (daemon/MCP boot path).
        if !is_recognized_llm_backend(&resolved.backend) {
            return Err(unrecognized_llm_backend_error(&resolved.backend));
        }

        if resolved.backend == BACKEND_OLLAMA {
            return Self::new_with_url_async(&resolved.base_url, &resolved.model)
                .await
                .map(Some);
        }

        let Some(api_key) = resolved.api_key() else {
            return Err(anyhow!(
                "LLM backend `{}` requires an API key but the resolver \
                 produced none. KeySource = {}. Configure either \
                 AI_MEMORY_LLM_API_KEY, a per-vendor env var (e.g. \
                 XAI_API_KEY), [llm].api_key_env, or [llm].api_key_file \
                 in config.toml. See \
                 https://github.com/alphaonedev/ai-memory-mcp/issues/1146",
                resolved.backend,
                resolved.api_key_source.as_str(),
            ));
        };

        Self::new_openai_compatible(&resolved.base_url, &resolved.model, api_key)
            .map(|c| c.with_backend_name(resolved.backend.clone()))
            .map(Some)
    }

    /// #1143 — Wire-shape introspection for embed-client fallback.
    /// Embed endpoints differ from chat endpoints across vendors: only
    /// Ollama (and a couple of OpenAI-compatible vendors) expose a
    /// usable embedding wire-shape, and the substrate's local embedder
    /// integration only speaks the Ollama `/api/embed` shape. Callers
    /// that consider re-using the LLM client for embeddings use this
    /// to bail out when the client is an OpenAI-compatible vendor.
    #[must_use]
    pub fn is_ollama_native(&self) -> bool {
        matches!(self.provider, LlmProvider::Ollama)
    }

    /// #1066 — Construct an OpenAI-compatible client for any vendor whose
    /// `/v1/chat/completions` endpoint follows the OpenAI spec (xAI Grok,
    /// OpenAI, Anthropic via OpenAI shim, Google Gemini,
    /// Mistral, Groq, Together, Cerebras, OpenRouter, Fireworks,
    /// LMStudio, vLLM, llama.cpp server, …).
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP client fails to build.
    pub fn new_openai_compatible(base_url: &str, model: &str, api_key: &str) -> Result<Self> {
        // #4193 — one posture-aware builder: proxies refused and redirects
        // disabled outside `allow` (byte-identical legacy under `allow`).
        let client = egress_policy::inference_client_builder()
            .build()
            .context("Failed to build HTTP client")?;
        Ok(Self {
            provider: LlmProvider::OpenAiCompatible {
                api_key: api_key.to_string(),
            },
            backend_name: super::BACKEND_OPENAI_COMPATIBLE.to_string(),
            base_url: base_url.trim_end_matches('/').to_string(),
            model: model.to_string(),
            client,
            breaker: Mutex::new(BreakerState::new()),
            embed_dimensions: None,
        })
    }

    /// #1598 (fleet follow-up) — builder for the requested embedding
    /// output dimensionality (see the `embed_dimensions` field doc).
    /// `None` clears the request (model-native dim).
    #[must_use]
    pub fn with_embed_dimensions(mut self, dims: Option<u32>) -> Self {
        self.embed_dimensions = dims;
        self
    }

    /// Creates a new `OllamaClient` with a custom base URL.
    /// Checks that Ollama is reachable before returning.
    ///
    /// v0.7.0 F6: the underlying `reqwest` client now carries an explicit
    /// `connect_timeout` so a dead endpoint fails in `CONNECT_TIMEOUT`
    /// instead of hanging on the kernel SYN retry budget. The per-request
    /// `timeout` is preserved at `GENERATE_TIMEOUT`.
    ///
    /// **PERF-9 (v0.7.0 FX-C1, 2026-05-26).** Sync wrapper around
    /// [`Self::new_with_url_async`] via the `block_on_local_bounded` helper.
    /// Callers already on a tokio runtime should prefer the async
    /// constructor directly.
    ///
    /// **PERF-12 (FX-C4-batch2, 2026-05-26).** This constructor still
    /// performs the `/api/tags` Ollama health probe at construction
    /// time, preserving the v0.6.x fail-fast posture for callers that
    /// depend on construction-time validation (e.g. CLI commands).
    /// Boot-fast daemon paths that want to defer reachability
    /// verification to first-use should use
    /// [`Self::new_with_url_no_health_check`] instead.
    pub fn new_with_url(base_url: &str, model: &str) -> Result<Self> {
        block_on_local_bounded(BRIDGE_HEALTH_BUDGET, || {
            Self::new_with_url_async(base_url, model)
        })?
    }

    /// PERF-12 (FX-C4-batch2, 2026-05-26) — construct an
    /// `OllamaClient` WITHOUT the synchronous `/api/tags` health
    /// check.
    ///
    /// Boot-fast variant for daemon paths that want to defer
    /// reachability verification to first-use (or to the
    /// `ai-memory doctor` reachability sweep). Saves the 50-200 ms
    /// round-trip to a remote LLM endpoint on every `serve` boot
    /// and on every `ai-memory mcp` dispatch. The circuit-breaker
    /// at [`Self::generate`] still handles transient failures the
    /// usual way, so a degraded LLM endpoint is contained at first
    /// use rather than at construction.
    ///
    /// Use [`Self::new_with_url`] when caller-side construction-
    /// time validation is required (e.g. CLI commands that fail
    /// fast on bring-up).
    pub fn new_with_url_no_health_check(base_url: &str, model: &str) -> Result<Self> {
        // #4193 — one posture-aware builder: proxies refused and redirects
        // disabled outside `allow` (byte-identical legacy under `allow`).
        let client = egress_policy::inference_client_builder()
            .build()
            .context("Failed to build HTTP client")?;

        Ok(Self {
            provider: LlmProvider::Ollama,
            backend_name: BACKEND_OLLAMA.to_string(),
            base_url: base_url.trim_end_matches('/').to_string(),
            model: model.to_string(),
            client,
            breaker: Mutex::new(BreakerState::new()),
            embed_dimensions: None,
        })
    }

    // ===================================================================
    // #3822 (5-agent vote 4d3ea1c5, option A) — `internal-only` egress
    // pinned client constructors. Under `AI_MEMORY_INFERENCE_EGRESS=internal-only`
    // the boot chokepoint resolves the target (`crate::egress::admit_inference_target`)
    // and pins the boot-resolved internal addresses into the reqwest client:
    // `resolve_to_addrs` (close the DNS-rebind window), `redirect(Policy::none())`
    // (a redirect could reach an un-pinned address), and `.no_proxy()` (A3 — a
    // pinned address a proxy never connects to would defeat the pin; a proxied
    // internal endpoint is v1.x). A DNS change after boot requires a swap (A6,
    // `crate::reload::resolve_and_build_mcp_llm` re-runs admit + re-pins).
    // ===================================================================

    /// #3822 — pinned variant of [`Self::new_openai_compatible`].
    ///
    /// # Errors
    /// Returns an error if the HTTP client fails to build.
    pub fn new_openai_compatible_pinned(
        base_url: &str,
        model: &str,
        api_key: &str,
        host: &str,
        addrs: &[std::net::SocketAddr],
    ) -> Result<Self> {
        let client =
            Self::apply_internal_egress_pin(egress_policy::inference_client_builder(), host, addrs)
                .build()
                .context("Failed to build pinned HTTP client (internal-only egress)")?;
        Ok(Self {
            provider: LlmProvider::OpenAiCompatible {
                api_key: api_key.to_string(),
            },
            backend_name: super::BACKEND_OPENAI_COMPATIBLE.to_string(),
            base_url: base_url.trim_end_matches('/').to_string(),
            model: model.to_string(),
            client,
            breaker: Mutex::new(BreakerState::new()),
            embed_dimensions: None,
        })
    }

    /// #3822 — pinned variant of [`Self::new_with_url_no_health_check`].
    ///
    /// # Errors
    /// Returns an error if the HTTP client fails to build.
    pub fn new_with_url_no_health_check_pinned(
        base_url: &str,
        model: &str,
        host: &str,
        addrs: &[std::net::SocketAddr],
    ) -> Result<Self> {
        let client =
            Self::apply_internal_egress_pin(egress_policy::inference_client_builder(), host, addrs)
                .build()
                .context("Failed to build pinned HTTP client (internal-only egress)")?;
        Ok(Self {
            provider: LlmProvider::Ollama,
            backend_name: BACKEND_OLLAMA.to_string(),
            base_url: base_url.trim_end_matches('/').to_string(),
            model: model.to_string(),
            client,
            breaker: Mutex::new(BreakerState::new()),
            embed_dimensions: None,
        })
    }

    /// #3822 — pinned sync Ollama constructor (mirrors [`Self::new_with_url`]:
    /// bridges to the async pinned constructor with the health probe).
    ///
    /// # Errors
    /// Client build failure, or Ollama not reachable.
    pub fn new_with_url_pinned(
        base_url: &str,
        model: &str,
        host: &str,
        addrs: &[std::net::SocketAddr],
    ) -> Result<Self> {
        block_on_local_bounded(BRIDGE_HEALTH_BUDGET, || {
            Self::new_with_url_async_pinned(base_url, model, host, addrs)
        })?
    }

    /// #3822 — pinned sibling of [`Self::build_from_resolved`]. `pin = Some`
    /// (internal-only) builds a pinned client; `None` delegates to the
    /// byte-identical-legacy [`Self::build_from_resolved`].
    ///
    /// # Errors
    /// Same conditions as [`Self::build_from_resolved`].
    pub fn build_from_resolved_pinned(
        resolved: &crate::config::ResolvedLlm,
        pin: Option<&crate::egress::PinnedTarget>,
    ) -> Result<Option<Self>> {
        let Some(pin) = pin else {
            return Self::build_from_resolved(resolved);
        };
        if !is_recognized_llm_backend(&resolved.backend) {
            return Err(unrecognized_llm_backend_error(&resolved.backend));
        }
        if resolved.backend == BACKEND_OLLAMA {
            return Self::new_with_url_pinned(
                &resolved.base_url,
                &resolved.model,
                &pin.host,
                &pin.addrs,
            )
            .map(Some);
        }
        let Some(api_key) = resolved.api_key() else {
            return Err(anyhow!(
                "LLM backend `{}` requires an API key but the resolver produced none (KeySource = {}).",
                resolved.backend,
                resolved.api_key_source.as_str(),
            ));
        };
        Self::new_openai_compatible_pinned(
            &resolved.base_url,
            &resolved.model,
            api_key,
            &pin.host,
            &pin.addrs,
        )
        .map(|c| c.with_backend_name(resolved.backend.clone()))
        .map(Some)
    }

    /// #3822 — pinned async sibling of [`Self::build_from_resolved_async`].
    ///
    /// # Errors
    /// Same conditions as [`Self::build_from_resolved_async`].
    pub async fn build_from_resolved_async_pinned(
        resolved: &crate::config::ResolvedLlm,
        pin: Option<&crate::egress::PinnedTarget>,
    ) -> Result<Option<Self>> {
        let Some(pin) = pin else {
            return Self::build_from_resolved_async(resolved).await;
        };
        if !is_recognized_llm_backend(&resolved.backend) {
            return Err(unrecognized_llm_backend_error(&resolved.backend));
        }
        if resolved.backend == BACKEND_OLLAMA {
            return Self::new_with_url_async_pinned(
                &resolved.base_url,
                &resolved.model,
                &pin.host,
                &pin.addrs,
            )
            .await
            .map(Some);
        }
        let Some(api_key) = resolved.api_key() else {
            return Err(anyhow!(
                "LLM backend `{}` requires an API key but the resolver produced none (KeySource = {}).",
                resolved.backend,
                resolved.api_key_source.as_str(),
            ));
        };
        Self::new_openai_compatible_pinned(
            &resolved.base_url,
            &resolved.model,
            api_key,
            &pin.host,
            &pin.addrs,
        )
        .map(|c| c.with_backend_name(resolved.backend.clone()))
        .map(Some)
    }
}
