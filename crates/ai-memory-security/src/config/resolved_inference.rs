// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::env_consts::{
    ConfigSource, DEFAULT_ACCESS_FOLD_INTERVAL_SECS, DEFAULT_EMBED_BACKFILL_BATCH,
    ENV_ACCESS_FOLD_INTERVAL_SECS, ENV_EMBED_DIM, KeySource,
};

/// Canonical resolved-LLM configuration. Produced by
/// [`crate::config::AppConfig::resolve_llm`]. Every LLM-init surface (MCP stdio,
/// HTTP daemon, `ai-memory atomise`, `ai-memory curator`,
/// embed-client fallback, boot banner) consumes this struct rather
/// than reading raw config / env / tier presets.
///
/// **Secret handling.** The `api_key` field is private; access via
/// `api_key()`. The `Debug` impl redacts the value (`<redacted>`).
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedLlm {
    /// Backend alias / wire-shape selector (e.g. `"ollama"`, `"xai"`,
    /// `"openai-compatible"`).
    pub backend: String,
    /// Model identifier passed verbatim to the chat endpoint.
    pub model: String,
    /// Base URL of the chat endpoint (vendor-default or operator
    /// override).
    pub base_url: String,
    /// Resolved API key. `None` for `backend = "ollama"` and for
    /// misconfigured backends; `Some` otherwise. Private — access via
    /// [`Self::api_key`] to keep accidental `{:?}` prints from
    /// leaking the value.
    pub(super) api_key: Option<String>,
    /// Provenance of the resolved API key for boot-banner /
    /// doctor-probe display.
    pub api_key_source: KeySource,
    /// Provenance of the resolved configuration (CLI / env / config /
    /// legacy / compiled-default).
    pub source: ConfigSource,
}

impl ResolvedLlm {
    /// Access the resolved API key. Use this only when constructing
    /// the LLM client; do NOT log or `{:?}` the result.
    #[must_use]
    pub fn api_key(&self) -> Option<&str> {
        self.api_key.as_deref()
    }

    /// True when the resolved backend uses the Ollama-native wire
    /// shape (`/api/chat`, `/api/embed`, no auth). False for any
    /// OpenAI-compatible vendor.
    ///
    /// Compares `self.backend` against the canonical
    /// [`crate::llm::BACKEND_OLLAMA`] selector (#1174 PR4 substrate
    /// cleanup) so the literal lives in `llm.rs` alongside the rest
    /// of the vendor-alias tables instead of being re-named at each
    /// substrate site.
    #[must_use]
    pub fn is_ollama_native(&self) -> bool {
        self.backend == super::backend_models::BACKEND_OLLAMA
    }

    /// Display string for the boot banner: `<backend>:<model>`.
    #[must_use]
    pub fn display_label(&self) -> String {
        format!("{}:{}", self.backend, self.model)
    }
}

impl std::fmt::Debug for ResolvedLlm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedLlm")
            .field("backend", &self.backend)
            .field("model", &self.model)
            .field("base_url", &self.base_url)
            .field(
                "api_key",
                &self.api_key.as_ref().map(|_| crate::REDACTED_PLACEHOLDER),
            )
            .field("api_key_source", &self.api_key_source)
            .field("source", &self.source)
            .finish()
    }
}

/// Canonical resolved-embedder configuration. Produced by
/// [`crate::config::AppConfig::resolve_embeddings`].
///
/// **Secret handling (#1598).** The `api_key` field is private;
/// access via [`Self::api_key`]. The manual `Debug` impl redacts the
/// value (`<redacted>`), mirroring [`ResolvedLlm`].
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedEmbeddings {
    /// Embedding backend selector. `"ollama"` (local `/api/embed`
    /// wire shape) or, since #1598, any #1067 OpenAI-compatible alias
    /// / the generic `openai-compatible` escape hatch. Classify via
    /// [`crate::config::is_api_embed_backend`].
    pub backend: String,
    /// Embedding endpoint base URL. The `[embeddings].base_url` /
    /// `[embeddings].url` synonym merge happens in the resolver
    /// (`base_url` wins); the field keeps the historical `url` name
    /// to limit call-site churn (#1598).
    pub url: String,
    /// Embedding model identifier (canonicalised — legacy aliases
    /// `nomic_embed_v15` / `mini_lm_l6_v2` are mapped to the
    /// `EmbeddingModel` enum's canonical HF id at resolve time).
    pub model: String,
    /// Backfill batch size. Bounded `1..=10000`; out-of-range values
    /// fall back to 100 with a WARN.
    pub backfill_batch: u32,
    /// v0.7.x (issue #1169) — vector dim of the resolved model, when
    /// known. #1598: the explicit `[embeddings].dim` override wins
    /// over the [`crate::config::canonical_embedding_dim`] table lookup. `None` when
    /// the operator chose a model id that isn't in the table and set
    /// no override — in that case [`crate::config::build_capability_models`] falls
    /// back to the tier preset's dim (preserving pre-#1169 behaviour
    /// for unrecognised ids and avoiding the silent-wrong-dim trap
    /// for the recognised ones).
    pub embedding_dim: Option<u32>,
    /// #1598 (fleet follow-up) — the EXPLICIT `[embeddings].dim`
    /// override only (never table-derived). For OpenAI-compatible
    /// backends this is also sent as the wire `dimensions` request
    /// param, so Matryoshka-capable API models (gemini-embedding-2,
    /// text-embedding-3-*) return truncated vectors at the operator's
    /// declared dim — the mechanism that keeps pgvector `vector(768)`
    /// fleet schemas + ANN indexes (≤2000-dim limit) usable with
    /// high-dim API models. `None` = model-native dim.
    pub requested_dim: Option<u32>,
    /// #1598 — resolved embedding API key. `None` for
    /// `backend = "ollama"` (no auth) and for keyless self-hosted
    /// OpenAI-compatible endpoints. Private — access via
    /// [`Self::api_key`].
    pub(super) api_key: Option<String>,
    /// #1598 — provenance of the resolved API key for boot-banner /
    /// doctor-probe display.
    pub key_source: KeySource,
    /// v1.0.0 #2626 — provenance of [`Self::embedding_dim`]. Rendered in the
    /// boot banner so two nodes configured through different paths can be
    /// compared on ONE line, instead of the divergence only surfacing later
    /// as a stored blob length or a postgres re-type.
    pub dim_source: EmbedDimSource,
    /// Provenance of the resolved configuration.
    pub source: ConfigSource,
}

impl ResolvedEmbeddings {
    /// Access the resolved embedding API key. Use this only when
    /// constructing the embed client; do NOT log or `{:?}` the result.
    #[must_use]
    pub fn api_key(&self) -> Option<&str> {
        self.api_key.as_deref()
    }

    /// #1598 — construct from explicit parts. Prefer
    /// [`crate::config::AppConfig::resolve_embeddings`]; this exists for tests and
    /// sibling surfaces (e.g. the reembed CLI) that synthesise a
    /// resolved view without an `AppConfig`.
    #[must_use]
    pub fn from_parts(
        backend: String,
        url: String,
        model: String,
        embedding_dim: Option<u32>,
        api_key: Option<String>,
    ) -> Self {
        Self {
            backend,
            url,
            model,
            backfill_batch: DEFAULT_EMBED_BACKFILL_BATCH,
            embedding_dim,
            requested_dim: None,
            api_key,
            key_source: KeySource::None,
            // #2626 — a synthesised view carries no operator pin provenance.
            dim_source: EmbedDimSource::Unknown,
            source: ConfigSource::CompiledDefault,
        }
    }

    /// #1598 (fleet follow-up) — builder for the explicit requested
    /// output dimensionality (see [`Self::requested_dim`]).
    #[must_use]
    pub fn with_requested_dim(mut self, dim: Option<u32>) -> Self {
        self.requested_dim = dim;
        self
    }
}

impl std::fmt::Debug for ResolvedEmbeddings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedEmbeddings")
            .field("backend", &self.backend)
            .field("url", &self.url)
            .field("model", &self.model)
            .field("backfill_batch", &self.backfill_batch)
            .field(
                crate::models::field_names::EMBEDDING_DIM,
                &self.embedding_dim,
            )
            .field("requested_dim", &self.requested_dim)
            .field("dim_source", &self.dim_source)
            .field(
                "api_key",
                &self.api_key.as_ref().map(|_| crate::REDACTED_PLACEHOLDER),
            )
            .field("key_source", &self.key_source)
            .field("source", &self.source)
            .finish()
    }
}

/// Canonical resolved-reranker configuration. Produced by
/// [`crate::config::AppConfig::resolve_reranker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedReranker {
    /// Whether the cross-encoder rerank stage runs.
    pub enabled: bool,
    /// Cross-encoder model identifier.
    pub model: String,
    /// #1604 — tokenized length cap for rerank inputs, resolved via
    /// `AI_MEMORY_RERANK_MAX_SEQ` env > `[reranker].max_seq_tokens` >
    /// `crate::reranker::RERANK_MAX_SEQ_DEFAULT`. Seeded into
    /// `crate::reranker::set_rerank_max_seq` at boot.
    pub max_seq_tokens: usize,
    /// Provenance of the resolved configuration.
    pub source: ConfigSource,
}

/// v1.0.0 #2626 — provenance of the resolved embedding vector dim, so a boot
/// banner can say WHERE the width came from and an operator comparing two
/// nodes sees the divergence in one line instead of inferring it from a
/// blob length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum EmbedDimSource {
    /// [`ENV_EMBED_DIM`] — the operator pinned it on the env path.
    Env,
    /// `[embeddings].dim` — the operator pinned it in the config file.
    ConfigFile,
    /// The compiled [`crate::config::KNOWN_EMBEDDING_DIMS`] table: the model's NATIVE
    /// width, which is NOT necessarily the fleet's.
    CompiledTable,
    /// No pin and no table entry — the dim is unknown, or
    /// [`ENV_EMBED_DIM`] was set to something unusable and the resolver
    /// fenced it off (fail closed) rather than guessing.
    #[default]
    Unknown,
}

impl EmbedDimSource {
    /// Stable operator-facing label for the boot banner / diagnostics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Env => ENV_EMBED_DIM,
            Self::ConfigFile => "[embeddings].dim",
            Self::CompiledTable => "compiled model table",
            Self::Unknown => "unknown",
        }
    }
}

/// v1.0.0 #2626 — resolve the operator-expressed dim PIN: env
/// ([`ENV_EMBED_DIM`]) beats the config file (`[embeddings].dim`), and
/// neither is `Some` when no pin was given.
///
/// Pure (the raw env string is passed in) so the precedence and the
/// fail-closed rule are unit-testable without touching process env — the
/// #2115 env-lock hazard.
///
/// Returns `(pin, source)`. `source` is [`EmbedDimSource::Unknown`] both when
/// there is no pin AND when the env value was unusable. The caller MUST
/// distinguish those by whether the env var was present: a present-but-
/// unusable env must not fall through to the config file or the compiled
/// table (#2626). An unusable env value is logged at ERROR here so it can
/// never be silent.
#[must_use]
pub fn resolve_embed_dim_pin(
    env_raw: Option<&str>,
    cfg_dim: Option<u32>,
) -> (Option<u32>, EmbedDimSource) {
    if let Some(raw) = env_raw.map(str::trim).filter(|s| !s.is_empty()) {
        return match raw.parse::<u32>() {
            Ok(d) if d > 0 => (Some(d), EmbedDimSource::Env),
            _ => {
                // FAIL CLOSED. Falling through to `[embeddings].dim` or the
                // compiled table would silently resolve a DIFFERENT vector
                // space than the operator asked for, and a wrong width is
                // exactly what makes a fleet discard its vectors (#2567).
                tracing::error!(
                    env = ENV_EMBED_DIM,
                    value = %raw,
                    "{ENV_EMBED_DIM} is not a positive integer; refusing to guess a \
                     vector dimension. The embedding dim resolves as UNKNOWN, which \
                     fails closed (an API embedder does not load and recall degrades \
                     to keyword) rather than embedding at the wrong width (#2626)"
                );
                (None, EmbedDimSource::Unknown)
            }
        };
    }
    match cfg_dim.filter(|d| *d > 0) {
        Some(d) => (Some(d), EmbedDimSource::ConfigFile),
        None => (None, EmbedDimSource::Unknown),
    }
}

/// Resolve the fold-loop cadence from [`ENV_ACCESS_FOLD_INTERVAL_SECS`].
/// `0` is a VALID value meaning "no dedicated loop; fold rides the gc
/// tick". Unset / unparseable values fall back to
/// [`DEFAULT_ACCESS_FOLD_INTERVAL_SECS`].
#[must_use]
pub fn access_fold_interval_secs() -> u64 {
    std::env::var(ENV_ACCESS_FOLD_INTERVAL_SECS)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_ACCESS_FOLD_INTERVAL_SECS)
}

/// v0.7.x (issue #1168) — bundle the three model-resolver outputs into
/// a single triple consumed by the capabilities surface. Lets callers
/// thread ONE struct through `handle_capabilities_with_conn` /
/// `handle_capabilities_with_conn_v3` / `build_capabilities_overlay`
/// instead of three independent borrows, and makes the contract loud:
/// `memory_capabilities.models.*` reflects the operator-resolved
/// configuration, NEVER the compiled tier preset.
///
/// **Production constructor:** [`crate::config::AppConfig::resolve_models`].
/// **Test / back-compat constructor:** [`ResolvedModels::from_tier_preset`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedModels {
    /// Resolved LLM configuration (`AppConfig::resolve_llm`).
    pub llm: ResolvedLlm,
    /// Resolved embedder configuration (`AppConfig::resolve_embeddings`).
    pub embeddings: ResolvedEmbeddings,
    /// Resolved reranker configuration (`AppConfig::resolve_reranker`).
    pub reranker: ResolvedReranker,
}

/// Compiled-default `ResolvedModels` triple. Equivalent to running
/// the resolvers against an [`crate::config::AppConfig::default`] — Ollama backend,
/// no operator overrides, no API key, reranker disabled. Convenient
/// for test scaffolds that need a `ResolvedModels` value but don't
/// care about its contents.
impl Default for ResolvedModels {
    fn default() -> Self {
        Self {
            llm: ResolvedLlm {
                backend: "ollama".to_string(),
                model: String::new(),
                base_url: "http://localhost:11434".to_string(),
                api_key: None,
                api_key_source: KeySource::None,
                source: ConfigSource::CompiledDefault,
            },
            embeddings: ResolvedEmbeddings {
                backend: "ollama".to_string(),
                url: "http://localhost:11434".to_string(),
                model: String::new(),
                backfill_batch: DEFAULT_EMBED_BACKFILL_BATCH,
                embedding_dim: None,
                requested_dim: None,
                api_key: None,
                key_source: KeySource::None,
                dim_source: EmbedDimSource::Unknown,
                source: ConfigSource::CompiledDefault,
            },
            reranker: ResolvedReranker {
                enabled: false,
                model: "ms-marco-MiniLM-L-6-v2".to_string(),
                max_seq_tokens: crate::models::config_defaults::RERANK_MAX_SEQ_DEFAULT,
                source: ConfigSource::CompiledDefault,
            },
        }
    }
}
