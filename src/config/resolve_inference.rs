// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::backend_models::*;
use super::env_consts::{
    ConfigSource, DEFAULT_EMBED_BACKFILL_BATCH, DEFAULT_EMBED_MODEL,
    ENV_COMPACTION_COSINE_THRESHOLD, ENV_COMPACTION_ENABLED, ENV_EMBED_BACKEND,
    ENV_EMBED_BACKFILL_BATCH, ENV_EMBED_BACKFILL_ON_BOOT, ENV_EMBED_BASE_URL, ENV_EMBED_DIM,
    ENV_EMBED_MODEL, ENV_RERANK_MAX_SEQ, ENV_RERANK_SCORE_FLOOR, ENV_TRANSCRIPT_CLASSIFY_ENABLED,
};
use super::resolved_inference::{
    EmbedDimSource, ResolvedEmbeddings, ResolvedLlm, ResolvedReranker, resolve_embed_dim_pin,
};
use super::sections::{
    BackfillOnBoot, CuratorSection, EmbeddingsSection, LlmSection, RerankerSection,
};

/// v0.7.x (#1146) — resolve the canonical LLM configuration.
///
/// `cli_backend` / `cli_model` / `cli_base_url` carry CLI-flag
/// overrides (pass `None` for `ai-memory mcp` / `ai-memory serve`
/// which currently expose no CLI override; the CLI plumbing lands
/// in a follow-up commit).
///
/// DOC-6: this resolver intentionally reads the legacy flat
/// fields as the lowest-precedence fallback layer (per the
/// sectioned/v2 contract), so the `#[allow(deprecated)]`
/// attribute is necessary here. External callers should pass
/// CLI / env / `[llm]` section values and let this resolver
/// reach for the legacy fields only when those are unset.
#[must_use]
#[allow(deprecated)]
pub(super) fn resolve_llm_inner(
    llm: Option<&LlmSection>,
    llm_model: Option<&str>,
    ollama_url: Option<&str>,
    cli_backend: Option<&str>,
    cli_model: Option<&str>,
    cli_base_url: Option<&str>,
) -> ResolvedLlm {
    // ------- 1. backend selection ----------------------------------
    let env_backend = std::env::var("AI_MEMORY_LLM_BACKEND")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let cfg_backend = llm
        .and_then(|l| l.backend.as_ref())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let (backend, source) = if let Some(b) = cli_backend.map(str::to_ascii_lowercase) {
        (b, ConfigSource::Cli)
    } else if let Some(b) = env_backend.clone() {
        (b, ConfigSource::Env)
    } else if let Some(b) = cfg_backend {
        (b, ConfigSource::Config)
    } else if llm_model.is_some() || ollama_url.is_some() {
        // Legacy flat fields imply Ollama.
        ("ollama".to_string(), ConfigSource::Legacy)
    } else {
        // Compiled default = tier preset (Ollama-native).
        ("ollama".to_string(), ConfigSource::CompiledDefault)
    };

    // ------- 2. model selection ------------------------------------
    let model = cli_model
        .map(str::to_string)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("AI_MEMORY_LLM_MODEL")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            llm.as_ref()
                .and_then(|l| l.model.clone())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            llm_model
                .map(str::to_string)
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| backend_default_model(&backend).to_string());

    // ------- 3. base_url selection ---------------------------------
    let base_url = cli_base_url
        .map(str::to_string)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("AI_MEMORY_LLM_BASE_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            llm.as_ref()
                .and_then(|l| l.base_url.clone())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            if backend == "ollama" {
                ollama_url.map(str::to_string)
            } else {
                None
            }
        })
        .unwrap_or_else(|| backend_default_base_url(&backend).to_string());

    // ------- 4. api_key selection ----------------------------------
    let (api_key, api_key_source) = resolve_api_key(&backend, llm);

    ResolvedLlm {
        backend,
        model,
        base_url,
        api_key,
        api_key_source,
        source,
    }
}

/// v0.7.x (#1146) — resolve the `[llm.auto_tag]` fast-structured-
/// output sibling. Fields fall back to [`Self::resolve_llm`] field-
/// by-field; commonly only `model` is overridden (defaults to
/// `gemma3:4b` per the L15 fast-structured-output policy).
///
/// DOC-6: reads the legacy `auto_tag_model` field as the
/// lowest-precedence fallback layer (`#[allow(deprecated)]`).
#[must_use]
#[allow(deprecated)]
pub(super) fn resolve_llm_auto_tag_inner(
    llm: Option<&LlmSection>,
    llm_model: Option<&str>,
    ollama_url: Option<&str>,
    auto_tag_model: Option<&str>,
) -> ResolvedLlm {
    let parent = resolve_llm_inner(llm, llm_model, ollama_url, None, None, None);
    let sub = llm.and_then(|l| l.auto_tag.as_ref());

    let backend = sub
        .and_then(|s| s.backend.clone())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| parent.backend.clone());

    let model = sub
        .and_then(|s| s.model.clone())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            auto_tag_model
                .map(str::to_string)
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| {
            // L15 default: gemma3:4b for fast structured output,
            // regardless of parent backend.
            if backend == "ollama" {
                "gemma3:4b".to_string()
            } else {
                // For non-Ollama backends, use the parent model
                // (no sane way to pick a "fast" model across vendors).
                parent.model.clone()
            }
        });

    let base_url = sub
        .and_then(|s| s.base_url.clone())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            if backend == parent.backend {
                parent.base_url.clone()
            } else {
                backend_default_base_url(&backend).to_string()
            }
        });

    // api_key: inherit from parent if backend matches, else fresh resolve.
    let (api_key, api_key_source) = if backend == parent.backend {
        (parent.api_key.clone(), parent.api_key_source.clone())
    } else {
        // Synthesise a transient LlmSection-like view from the sub-table
        // for fresh API-key resolution.
        let synthetic = sub.map(|s| LlmSection {
            backend: Some(backend.clone()),
            model: None,
            base_url: None,
            api_key_env: s.api_key_env.clone(),
            api_key_file: s.api_key_file.clone(),
            api_key: None,
            auto_tag: None,
        });
        resolve_api_key(&backend, synthetic.as_ref())
    };

    ResolvedLlm {
        backend,
        model,
        base_url,
        api_key,
        api_key_source,
        source: parent.source,
    }
}

/// v0.7.x (#1146) — resolve the canonical embedder configuration.
///
/// #1598 — extended per-field precedence ladder:
///
/// - `backend`: `AI_MEMORY_EMBED_BACKEND` env > `[embeddings].backend`
///   > compiled default (`ollama`).
/// - `url`: `AI_MEMORY_EMBED_BASE_URL` env > `[embeddings].base_url`
///   > `[embeddings].url` > legacy `embed_url` > legacy `ollama_url`
///   > the backend alias's default base URL (API backends) > the
///   localhost Ollama default.
/// - `model`: `AI_MEMORY_EMBED_MODEL` env > `[embeddings].model`
///   > legacy `embedding_model` > compiled default
///   (`nomic-embed-text-v1.5`); legacy aliases canonicalised.
/// - `api_key`: [`resolve_embed_api_key`] ladder
///   (`AI_MEMORY_EMBED_API_KEY` > per-vendor alias env >
///   `[embeddings].api_key_env` > `[embeddings].api_key_file`).
/// - `embedding_dim`: `[embeddings].dim` override >
///   [`canonical_embedding_dim`] table > `None`.
///
/// DOC-6: reads the legacy `embed_url`/`embedding_model`/
/// `ollama_url` fields as the lowest-precedence fallback layer.
/// #3329 — resolve the boot embedding-backfill posture with the canonical
/// env > config > compiled-default precedence.
///
/// - env: [`ENV_EMBED_BACKFILL_ON_BOOT`]
/// - config: `[embeddings].backfill_on_boot`
/// - default: [`BackfillOnBoot::Background`]
///
/// A present-but-unrecognised value at either layer WARNs once and falls
/// back to the default — fail SAFE, because a typo must never silently
/// re-introduce the #3329 handshake block (nor silently disable the sweep).
#[must_use]
pub(super) fn resolve_embed_backfill_on_boot_inner(
    embeddings: Option<&EmbeddingsSection>,
) -> BackfillOnBoot {
    if let Some(raw) = std::env::var(ENV_EMBED_BACKFILL_ON_BOOT)
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        return BackfillOnBoot::parse(&raw).unwrap_or_else(|| {
            tracing::warn!(
                "{ENV_EMBED_BACKFILL_ON_BOOT}={raw} unrecognised \
                 (expected background|blocking|off) — using default {}",
                BackfillOnBoot::Background.as_str()
            );
            BackfillOnBoot::Background
        });
    }
    if let Some(raw) = embeddings
        .and_then(|e| e.backfill_on_boot.as_ref())
        .filter(|s| !s.trim().is_empty())
    {
        return BackfillOnBoot::parse(raw).unwrap_or_else(|| {
            tracing::warn!(
                "[embeddings].backfill_on_boot={raw} unrecognised \
                 (expected background|blocking|off) — using default {}",
                BackfillOnBoot::Background.as_str()
            );
            BackfillOnBoot::Background
        });
    }
    BackfillOnBoot::Background
}

#[must_use]
#[allow(deprecated)]
pub(super) fn resolve_embeddings_inner(
    embeddings: Option<&EmbeddingsSection>,
    embed_url: Option<&str>,
    embedding_model: Option<&str>,
    ollama_url: Option<&str>,
) -> ResolvedEmbeddings {
    let cfg = embeddings;

    let env_backend = std::env::var(ENV_EMBED_BACKEND)
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let backend = env_backend
        .clone()
        .or_else(|| {
            cfg.and_then(|e| e.backend.as_ref())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| crate::llm::BACKEND_OLLAMA.to_string());

    let url = std::env::var(ENV_EMBED_BASE_URL)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            cfg.and_then(|e| e.base_url.clone())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            cfg.and_then(|e| e.url.clone())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            embed_url
                .map(str::to_string)
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            ollama_url
                .map(str::to_string)
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            // #1598 — API backends default to the vendor's base URL
            // (declared once in llm.rs); `openai-compatible` has no
            // sane default and falls through.
            if is_api_embed_backend(&backend) {
                crate::llm::default_base_url_for_alias(&backend).map(str::to_string)
            } else {
                None
            }
        })
        .unwrap_or_else(|| crate::llm::DEFAULT_OLLAMA_URL.to_string());

    let model = std::env::var(ENV_EMBED_MODEL)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            cfg.and_then(|e| e.model.clone())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            embedding_model
                .map(str::to_string)
                .filter(|s| !s.trim().is_empty())
        })
        .map(canonicalise_embedding_model)
        .unwrap_or_else(|| DEFAULT_EMBED_MODEL.to_string());

    let backfill_batch_env = std::env::var(ENV_EMBED_BACKFILL_BATCH)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());
    let backfill_batch_cfg = cfg.and_then(|e| e.backfill_batch);
    let backfill_batch_raw = backfill_batch_env.or(backfill_batch_cfg);
    let backfill_batch = match backfill_batch_raw {
        Some(n) if (1..=10000).contains(&n) => n,
        // #1649 — out-of-range values were silently swallowed while
        // the env-var table promised a warn-log (the sibling knob
        // AI_MEMORY_WEBHOOK_DISPATCH_CONCURRENCY already warns).
        Some(n) => {
            tracing::warn!(
                "{ENV_EMBED_BACKFILL_BATCH}={n} outside 1..=10000 — falling back to default {DEFAULT_EMBED_BACKFILL_BATCH}"
            );
            DEFAULT_EMBED_BACKFILL_BATCH
        }
        None => DEFAULT_EMBED_BACKFILL_BATCH,
    };

    let source = if env_backend.is_some() {
        ConfigSource::Env
    } else if cfg.is_some() {
        ConfigSource::Config
    } else if embed_url.is_some() || embedding_model.is_some() || ollama_url.is_some() {
        ConfigSource::Legacy
    } else {
        ConfigSource::CompiledDefault
    };

    // v0.7.x (#1169) — derive the dim from the resolved model id
    // via the canonical lookup table. #1598 — the explicit
    // `[embeddings].dim` override wins (escape hatch for models
    // not in [`KNOWN_EMBEDDING_DIMS`]); non-positive overrides are
    // ignored. None when neither layer knows the dim; callers
    // (capabilities surface) fall back to the tier preset's
    // compiled dim.
    // v1.0.0 #2626 — the operator PIN, env before config file. Pre-fix
    // only the config file could express it, so an env-configured node
    // could not reproduce a file-configured fleet's vector space even
    // when the operator knew the value.
    let env_dim_raw = std::env::var(ENV_EMBED_DIM).ok();
    // Present even when the value is whitespace-only: `Some(" ")` is
    // operator intent to pin, not "env unset". Grammar SSOT stays
    // [`resolve_embed_dim_pin`]; this flag is the presence bit that
    // function cannot encode because `Unknown` covers both cases.
    let env_dim_set = env_dim_raw.is_some();
    let (pin, pin_source) = resolve_embed_dim_pin(env_dim_raw.as_deref(), cfg.and_then(|e| e.dim));
    // #2626 — `pin_source == Unknown` is used for BOTH "env unset" AND
    // "env set but unusable", so the table lookup would silently
    // resolve a DIFFERENT width than the operator asked for (the
    // `AI_MEMORY_EMBED_DIM=0` → compiled 3072 fall-through). When the
    // env var was present and did not yield an Env pin, fail CLOSED:
    // no config-file pin, no compiled table.
    let (embedding_dim, dim_source) = if env_dim_set && pin_source != EmbedDimSource::Env {
        (None, EmbedDimSource::Unknown)
    } else {
        match pin {
            Some(d) => (Some(d), pin_source),
            None => match canonical_embedding_dim(&model) {
                Some(d) => (Some(d), EmbedDimSource::CompiledTable),
                None => (None, EmbedDimSource::Unknown),
            },
        }
    };

    // #1598 (fleet follow-up) — the EXPLICIT override alone also
    // becomes the wire `dimensions` request for OpenAI-compatible
    // backends (Matryoshka truncation; see
    // [`ResolvedEmbeddings::requested_dim`]). Deliberately NOT
    // populated from the table lookup — a table dim describes the
    // model's native output and must not be re-requested. A
    // present-but-unusable env also yields None even if the pin
    // function fell through to a config value (whitespace-only env).
    let requested_dim =
        pin.filter(|_| matches!(dim_source, EmbedDimSource::Env | EmbedDimSource::ConfigFile));

    // #1598 — embedding API key (None for ollama / keyless
    // self-hosted endpoints).
    let (api_key, key_source) = resolve_embed_api_key(&backend, cfg);

    ResolvedEmbeddings {
        backend,
        url,
        model,
        backfill_batch,
        embedding_dim,
        requested_dim,
        api_key,
        key_source,
        dim_source,
        source,
    }
}

/// v0.7.x (#1146) — resolve the canonical reranker configuration.
/// Folds the legacy `cross_encoder: Option<bool>` flag into the
/// `enabled` field; `model` defaults to `ms-marco-MiniLM-L-6-v2`.
///
/// DOC-6: reads the legacy `cross_encoder` field as the
/// lowest-precedence fallback layer.
#[must_use]
#[allow(deprecated)]
pub(super) fn resolve_reranker_inner(
    reranker: Option<&RerankerSection>,
    cross_encoder: Option<bool>,
) -> ResolvedReranker {
    let cfg = reranker;

    let enabled = cfg
        .and_then(|r| r.enabled)
        .or(cross_encoder)
        // Default reranker-on for the autonomous tier; off otherwise.
        // Boot wires the actual tier-default at the resolver call
        // site (it's already keyed off `tier_config.cross_encoder`).
        .unwrap_or(false);

    let model = cfg
        .and_then(|r| r.model.clone())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "ms-marco-MiniLM-L-6-v2".to_string());

    // #1604 — rerank input sequence cap, uniform ladder:
    // env > [reranker] section > compiled default. Zero,
    // unparseable, or above-model-ceiling values fall through.
    let admissible = |n: &usize| *n > 0 && *n <= crate::reranker::CROSS_ENCODER_MAX_SEQ;
    let max_seq_tokens = std::env::var(ENV_RERANK_MAX_SEQ)
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(admissible)
        .or_else(|| cfg.and_then(|r| r.max_seq_tokens).filter(admissible))
        .unwrap_or(crate::reranker::RERANK_MAX_SEQ_DEFAULT);

    let source = if cfg.is_some() {
        ConfigSource::Config
    } else if cross_encoder.is_some() {
        ConfigSource::Legacy
    } else {
        ConfigSource::CompiledDefault
    };

    ResolvedReranker {
        enabled,
        model,
        max_seq_tokens,
        source,
    }
}

/// v0.8.0 #1749 — resolve whether the curator runs Pillar-2.5 consolidation
/// (the SAL `ConsolidationPass`) as the live consolidator. Uniform ladder:
/// `AI_MEMORY_COMPACTION_ENABLED` env > `[curator.compaction].enabled`
/// config > compiled default `false`. An explicit truthy/falsy env value
/// wins; any other env string falls through to the config field, then to the
/// safe `false` default. Default-false is the opt-in posture — enabling this
/// activates a hard-DELETE merge of near-duplicate memories (reversible via
/// `curator --rollback` on sqlite; postgres reversal is #1748).
#[must_use]
pub(super) fn resolve_compaction_enabled_inner(curator: Option<&CuratorSection>) -> bool {
    if let Ok(v) = std::env::var(ENV_COMPACTION_ENABLED) {
        let t = v.trim();
        if crate::security_profile::is_truthy(t) {
            return true;
        }
        if crate::security_profile::is_falsy(t) {
            return false;
        }
        // Any other value: fall through to config / default.
    }
    curator
        .as_ref()
        .and_then(|c| c.compaction.as_ref())
        .and_then(|c| c.enabled)
        .unwrap_or(false)
}

/// #1393 sub-unit 2 — resolve the transcript-classify pass activation.
/// Uniform ladder: `AI_MEMORY_TRANSCRIPT_CLASSIFY_ENABLED` env >
/// `[curator].transcript_classify_enabled` config > compiled `false`
/// (opt-in). Mirrors [`Self::resolve_compaction_enabled`]: an explicit
/// truthy/falsy env wins; any other env string falls through to the
/// config field then the default.
#[must_use]
pub(super) fn resolve_transcript_classify_enabled_inner(curator: Option<&CuratorSection>) -> bool {
    if let Ok(v) = std::env::var(ENV_TRANSCRIPT_CLASSIFY_ENABLED) {
        let t = v.trim();
        if crate::security_profile::is_truthy(t) {
            return true;
        }
        if crate::security_profile::is_falsy(t) {
            return false;
        }
        // Any other value: fall through to config / default.
    }
    curator
        .as_ref()
        .and_then(|c| c.transcript_classify_enabled)
        .unwrap_or(false)
}

/// v0.8.0 #1750 — resolve the consolidation cosine gate threshold. Uniform
/// ladder: `AI_MEMORY_COMPACTION_COSINE_THRESHOLD` env >
/// `[curator.compaction].cosine_threshold` config > compiled default
/// (`0.75`, [`crate::curator::cluster::DEFAULT_COSINE_THRESHOLD`]). A value
/// is accepted only when it parses as `f32` and lies in `(0.0, 1.0]`
/// (cosine similarity range; `0.0` would merge everything, so it is
/// rejected); out-of-range / unparseable values at any layer fall through
/// to the next. Threaded into the live clusterer via
/// `ConsolidationPass::with_cosine_threshold`.
#[must_use]
pub(super) fn resolve_compaction_cosine_threshold_inner(curator: Option<&CuratorSection>) -> f32 {
    fn valid(t: f32) -> bool {
        t > 0.0 && t <= 1.0
    }
    if let Ok(v) = std::env::var(ENV_COMPACTION_COSINE_THRESHOLD) {
        if let Ok(t) = v.trim().parse::<f32>() {
            if valid(t) {
                return t;
            }
        }
        // Unparseable / out-of-range: fall through to config / default.
    }
    curator
        .as_ref()
        .and_then(|c| c.compaction.as_ref())
        .and_then(|c| c.cosine_threshold)
        .filter(|t| valid(*t))
        .unwrap_or(crate::curator::cluster::DEFAULT_COSINE_THRESHOLD)
}

/// #1691/n14 — resolve the recall-reranker score floor. Uniform
/// ladder: `AI_MEMORY_RERANK_SCORE_FLOOR` env > `[reranker].score_floor`
/// config > compiled default ([`crate::reranker::RerankerScoreFloor::Off`]).
/// Unparseable values at any layer fall through to the next.
///
/// Kept as a dedicated resolver (rather than a field on
/// [`ResolvedReranker`]) because [`crate::reranker::RerankerScoreFloor`]
/// carries an `f64` and is therefore `PartialEq`-only, while
/// `ResolvedReranker` / `ResolvedModels` derive `Eq`. Fed to
/// [`crate::reranker::BatchedReranker::with_score_floor`] at the
/// `serve` and `mcp` reranker build sites so the score-floor
/// capability is finally operator-reachable (it was dead config
/// before #1691/n14).
#[must_use]
pub(super) fn resolve_reranker_score_floor_inner(
    reranker: Option<&RerankerSection>,
) -> crate::reranker::RerankerScoreFloor {
    std::env::var(ENV_RERANK_SCORE_FLOOR)
        .ok()
        .as_deref()
        .and_then(crate::reranker::RerankerScoreFloor::parse)
        .or_else(|| {
            reranker
                .as_ref()
                .and_then(|r| r.score_floor.as_deref())
                .and_then(crate::reranker::RerankerScoreFloor::parse)
        })
        .unwrap_or(crate::reranker::RerankerScoreFloor::Off)
}

/// #1671 — whether `curator --reflect --all-namespaces` should
/// reflect `namespace`. True ONLY when
/// `[curator.reflection_namespaces."<ns>"]` exists with
/// `enabled = true`. The conservative default is `false` (no config
/// → no fan-out), matching the pre-#1671 inert-but-safe posture where
/// `--all-namespaces` reflected nothing. A single `--namespace <ns>`
/// invocation bypasses this gate at the call site.
#[must_use]
pub(super) fn reflection_namespace_enabled_inner(
    curator: Option<&CuratorSection>,
    namespace: &str,
) -> bool {
    curator
        .as_ref()
        .and_then(|c| c.reflection_namespaces.as_ref())
        .and_then(|m| m.get(namespace))
        .is_some_and(|cfg| cfg.enabled)
}

/// n15 — resolve the confidence-decay half-life (days) for
/// `namespace`: `[curator.confidence_decay_half_life_days."<ns>"]`
/// when present, finite, and `> 0`, else the compiled
/// [`crate::confidence::DEFAULT_HALF_LIFE_DAYS`].
#[must_use]
pub(super) fn confidence_decay_half_life_for_inner(
    curator: Option<&CuratorSection>,
    namespace: &str,
) -> f64 {
    curator
        .as_ref()
        .and_then(|c| c.confidence_decay_half_life_days.as_ref())
        .and_then(|m| m.get(namespace))
        .copied()
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(crate::confidence::DEFAULT_HALF_LIFE_DAYS)
}

/// n15 — snapshot the per-namespace confidence-decay half-life
/// overrides for boot-time seeding into the process-global resolver
/// ([`crate::confidence::decay::set_namespace_half_life_overrides`]),
/// keeping only finite, positive values. Empty when no `[curator]`
/// overrides are configured.
#[must_use]
pub(super) fn confidence_decay_half_life_overrides_inner(
    curator: Option<&CuratorSection>,
) -> std::collections::HashMap<String, f64> {
    curator
        .as_ref()
        .and_then(|c| c.confidence_decay_half_life_days.as_ref())
        .map(|m| {
            m.iter()
                .filter(|(_, v)| v.is_finite() && **v > 0.0)
                .map(|(k, v)| (k.clone(), *v))
                .collect()
        })
        .unwrap_or_default()
}
