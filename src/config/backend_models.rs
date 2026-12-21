// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

use super::embedding_model::EmbeddingModel;
use super::env_consts::{ENV_EMBED_API_KEY, ENV_LLM_API_KEY, KeySource, read_env_var};
use super::sections::{EmbeddingsSection, LlmSection};

// ---------------------------------------------------------------------------
// LLM backend selectors & vendor alias URL SSOT (moved from `src/llm.rs`
// to break `config -> llm` upward edges; `#10749` Phase 3A).
// ---------------------------------------------------------------------------

/// Default local Ollama server URL.
pub(crate) const DEFAULT_OLLAMA_URL: &str = "http://localhost:11434";

/// Canonical name of the Ollama-native backend selector (#1174 PR4-remainder).
pub const BACKEND_OLLAMA: &str = "ollama";

/// Generic OpenAI-compatible escape hatch (`AI_MEMORY_LLM_BACKEND` /
/// `[llm].backend`). Requires an explicit base URL; no vendor default.
pub const BACKEND_OPENAI_COMPATIBLE: &str = "openai-compatible";

/// v0.8.0 #1709 §11.4.C — canonical wire value for the dedicated vLLM
/// backend alias.
pub const BACKEND_VLLM: &str = "vllm";

/// Placeholder model identifier for single-model OpenAI-compatible servers
/// (LMStudio, vLLM) that ignore the request's `model` field.
pub const LOCAL_SERVER_MODEL_PLACEHOLDER: &str = "local-model";

/// Per-vendor default base URLs for the OpenAI-compatible alias backends.
/// Operator-provided `AI_MEMORY_LLM_BASE_URL` overrides these.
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

// ---------------------------------------------------------------------------
// LLM model defaults
// ---------------------------------------------------------------------------

/// Provider-agnostic default backend LLM model tag for the LLM-capable
/// feature tiers (smart / autonomous).
///
/// The NAME is vendor-agnostic by design (#1067 / #1146 / #1490): ai-memory
/// speaks to ANY backend — local Ollama, OpenAI, Anthropic, xAI, Gemini,
/// Groq, OpenRouter, or any OpenAI-compatible endpoint — selected via the
/// `[llm]` config section or `AI_MEMORY_LLM_*` env vars. The VALUE returned
/// here is only the compiled fallback used when no model is configured at any
/// precedence layer; it is identical to `backend_default_model`'s catch-all
/// arm (the single source of truth for the local-Ollama default tag) and is
/// overridden at every layer in the resolver ladder
/// (CLI > env > `[llm]` > legacy flat field > this compiled default).
///
/// No vendor/model name is baked into any tier-config identifier — the tier
/// presets carry this resolved default string, not a model-named enum.
#[must_use]
pub fn default_tier_llm_model() -> &'static str {
    backend_default_model(BACKEND_OLLAMA)
}

// ---------------------------------------------------------------------------
// Resolver helpers (#1146)
// ---------------------------------------------------------------------------

/// Backend-specific default model identifier. Used by
/// [`AppConfig::resolve_llm`] when no model is configured at any
/// precedence layer.
pub(super) fn backend_default_model(backend: &str) -> &'static str {
    match backend {
        "xai" => "grok-4.3",
        "openai" => "gpt-5",
        "anthropic" => "claude-opus-4.7",
        "gemini" => "gemini-2.0-flash",
        "mistral" => "mistral-large-latest",
        "groq" => "llama-3.3-70b-versatile",
        "together" => "meta-llama/Llama-3.3-70B-Instruct-Turbo",
        "cerebras" => "llama-3.3-70b",
        "openrouter" => "openai/gpt-5",
        "fireworks" => "accounts/fireworks/models/llama-v3p3-70b-instruct",
        // v0.8.0 #1709 §11.4.C — vLLM shares LMStudio's single-model
        // placeholder default (centralised in llm.rs).
        "lmstudio" => LOCAL_SERVER_MODEL_PLACEHOLDER,
        s if s == BACKEND_VLLM => LOCAL_SERVER_MODEL_PLACEHOLDER,
        // ollama / openai-compatible / any unknown alias → legacy default.
        _ => "gemma3:4b",
    }
}

/// Backend-specific default base URL, shared by the parent and auto-tag
/// resolvers. Alias URLs come only from the LLM SSOT (#3811/#3860).
/// Only Ollama defaults to the Ollama endpoint. Generic/unknown selectors
/// have no default; construction and doctor report invalid configuration.
pub(super) fn backend_default_base_url(backend: &str) -> &'static str {
    if backend == BACKEND_OLLAMA {
        DEFAULT_OLLAMA_URL
    } else {
        default_base_url_for_alias(backend).unwrap_or_default()
    }
}

/// #3627 (2026-09-18) — the CLOSED set of accepted
/// `AI_MEMORY_LLM_BACKEND` / `[llm].backend` / `[embeddings].backend`
/// selectors, rendered for the refusal message. ONE source for the
/// list, so the env funnel (`crate::llm::OllamaClient::from_env`), the
/// two resolver funnels (`build_from_resolved` / `_async`) and the
/// embed funnel (`crate::embeddings::Embedder::from_resolved`) cannot
/// advertise different vocabularies. Retiring an alias means deleting
/// its arm in `crate::llm::default_base_url_for_alias` — which stays
/// the alias SSOT — AND its name here.
pub(crate) const RECOGNIZED_LLM_BACKENDS: &str = "ollama, openai-compatible, openai, xai, \
     anthropic, gemini, mistral, groq, together, cerebras, openrouter, fireworks, lmstudio, vllm";

/// #3627 — true when `backend` names a selector the substrate can
/// actually build a wire shape for.
///
/// Lives here, beside the resolver's mirror tables
/// (`backend_default_model` / `backend_default_base_url` /
/// `alias_api_key_env_vars_for_resolver`), because those are what it
/// guards: their catch-all arms hand an UNRECOGNISED selector a
/// plausible-looking default instead of refusing. The alias SSOT it
/// consults remains `crate::llm::default_base_url_for_alias`, so a
/// retired alias drops out of this predicate the moment its arm is
/// deleted there.
#[must_use]
pub(crate) fn is_recognized_llm_backend(backend: &str) -> bool {
    backend == BACKEND_OLLAMA
        // The generic escape hatch has no alias-table row (the operator
        // supplies the base URL), so it is admitted explicitly.
        || backend == BACKEND_OPENAI_COMPATIBLE
        || default_base_url_for_alias(backend).is_some()
}

/// #3627 — the ONE refusal for a selector no alias table recognises.
/// Fail closed (ERRORS-01 / ERRORS-08): an unknown or RETIRED selector
/// is an operator misconfiguration, never a licence to fall through to
/// some other endpoint. The message names the accepted values and
/// deliberately does NOT echo a retired token back as advice.
pub(crate) fn unrecognized_llm_backend_error(backend: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "LLM backend `{backend}` is not a recognized backend alias. \
         Valid values: {RECOGNIZED_LLM_BACKENDS}"
    )
}

/// Per-alias environment variable fallback chain for the API key.
/// Mirrors `crate::llm::alias_api_key_env_vars` (kept duplicated to
/// avoid a circular dependency between the resolver and the LLM
/// client; both lists must stay in sync — pinned by a test in
/// commit 12/13).
fn alias_api_key_env_vars_for_resolver(alias: &str) -> &'static [&'static str] {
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
        _ => &[],
    }
}

/// Canonicalise legacy embedding-model aliases to the HF-id form. Lets
/// existing config.toml files with `embedding_model = "nomic_embed_v15"`
/// continue to work while the resolver returns the canonical id used
/// throughout the substrate.
pub(super) fn canonicalise_embedding_model(raw: String) -> String {
    match raw.trim() {
        "nomic_embed_v15" => "nomic-embed-text-v1.5".to_string(),
        "mini_lm_l6_v2" => "sentence-transformers/all-MiniLM-L6-v2".to_string(),
        _ => raw,
    }
}

/// v0.7.x (issue #1169) — known canonical embedding-model id → vector
/// dim mappings.
///
/// Used by [`canonical_embedding_dim`] (resolver-side) and
/// [`crate::config::build_capability_models`] (capabilities-surface side) so the
/// reported `embedding_dim` reflects the live model the embedder
/// produces vectors of, NOT the compiled tier preset's hardcoded dim.
/// Pre-#1169 the dim was sourced only from the 2-family
/// [`EmbeddingModel`] enum — picking any other model id (e.g. Ollama
/// `bge-large-en`) silently fell back to the tier preset's wrong dim.
///
/// New entries land here when an operator adopts a model not yet
/// covered. Unknown models resolve to `None`
/// ([`canonical_embedding_dim`] return), which causes
/// [`crate::config::build_capability_models`] to fall back to the tier preset's dim
/// — preserving the pre-#1169 behaviour for unrecognised ids and
/// avoiding the silent-wrong-dim trap for recognised ones.
///
/// Match keys are case-insensitive (lookup uses
/// `eq_ignore_ascii_case`) and span the canonical HF id, the
/// unprefixed shortname, and the common Ollama tag where they
/// diverge. Matches whatever the operator actually wrote in
/// `[embeddings].model` post-`canonicalise_embedding_model`.
pub const KNOWN_EMBEDDING_DIMS: &[(&str, u32)] = &[
    // nomic-ai (default for the v0.7.0 autonomous tier)
    ("nomic-embed-text-v1.5", 768),
    ("nomic-embed-text", 768),
    ("nomic-ai/nomic-embed-text-v1.5", 768),
    // sentence-transformers / MiniLM family
    ("sentence-transformers/all-MiniLM-L6-v2", 384),
    ("all-MiniLM-L6-v2", 384),
    ("all-minilm", 384),
    ("all-minilm:l6-v2", 384),
    // BAAI BGE family (common Ollama-side operator picks — the #1169
    // repro example was bge-large-en)
    ("bge-large-en", 1024),
    ("bge-large-en-v1.5", 1024),
    ("baai/bge-large-en-v1.5", 1024),
    ("bge-base-en", 768),
    ("bge-base-en-v1.5", 768),
    ("baai/bge-base-en-v1.5", 768),
    ("bge-small-en", 384),
    ("bge-small-en-v1.5", 384),
    ("baai/bge-small-en-v1.5", 384),
    ("bge-m3", 1024),
    ("baai/bge-m3", 1024),
    // Mixed Bread AI
    ("mxbai-embed-large", 1024),
    ("mxbai-embed-large-v1", 1024),
    ("mixedbread-ai/mxbai-embed-large-v1", 1024),
    // OpenAI text-embedding family
    ("text-embedding-3-small", 1536),
    ("text-embedding-3-large", 3072),
    ("text-embedding-ada-002", 1536),
    // Google embedding
    ("embedding-001", 768),
    ("text-embedding-004", 768),
    ("google/gemini-embedding-2", 3072),
    ("gemini-embedding-2", 3072),
    // IBM Granite (#1598 — common self-hosted TEI/vLLM pick)
    ("ibm-granite/granite-embedding-125m-english", 768),
    ("granite-embedding", 768),
    // Snowflake Arctic
    ("snowflake-arctic-embed", 1024),
    ("snowflake-arctic-embed:l", 1024),
    ("snowflake-arctic-embed-l", 1024),
    ("snowflake-arctic-embed:m", 768),
    ("snowflake-arctic-embed:s", 384),
];

/// v0.7.x (issue #1169) — look up the vector dim for a canonical
/// embedding model id. Returns `None` when the model is not in the
/// [`KNOWN_EMBEDDING_DIMS`] table; callers fall back to the tier
/// preset (preserving pre-#1169 behaviour for unrecognised ids).
///
/// The lookup is case-insensitive and ignores leading/trailing
/// whitespace. Matches the canonicalised form
/// (`canonicalise_embedding_model` runs first), so the table
/// keys are the HF-id / Ollama tag forms operators actually set in
/// `[embeddings].model` after legacy-alias canonicalisation.
#[must_use]
pub fn canonical_embedding_dim(model: &str) -> Option<u32> {
    let needle = model.trim();
    if needle.is_empty() {
        return None;
    }
    KNOWN_EMBEDDING_DIMS
        .iter()
        .find(|(id, _)| id.eq_ignore_ascii_case(needle))
        .map(|(_, dim)| *dim)
}

/// Resolve the API key + provenance tag for the configured backend.
///
/// Precedence:
///   1. `AI_MEMORY_LLM_API_KEY` process env → `KeySource::ProcessEnv`
///   2. Per-vendor process env-var fallback (e.g. `XAI_API_KEY`)
///      → `KeySource::AliasFallback(name)`
///   3. `[llm].api_key_env` → `KeySource::ConfigEnvVar(name)`
///   4. `[llm].api_key_file` → `KeySource::ConfigFile(path)`
///   5. None resolved → `KeySource::None` (correct for `backend =
///      "ollama"`; a misconfiguration for OpenAI-compatible vendors —
///      surfaced by the reachability probe).
///
/// #1598 — thin delegate over [`resolve_api_key_ladder`] (the same
/// ladder serves the `[embeddings]` section via
/// [`resolve_embed_api_key`]).
pub(super) fn resolve_api_key(
    backend: &str,
    llm: Option<&LlmSection>,
) -> (Option<String>, KeySource) {
    resolve_api_key_ladder(
        ENV_LLM_API_KEY,
        backend,
        llm.and_then(|l| l.api_key_env.as_deref()),
        llm.and_then(|l| l.api_key_file.as_deref()),
        "llm",
    )
}

/// #1598 — resolve the EMBEDDING API key + provenance tag for the
/// configured embedding backend. Mirrors [`resolve_api_key`] with the
/// `[embeddings]`-section sources:
///
///   1. `AI_MEMORY_EMBED_API_KEY` process env → `KeySource::ProcessEnv`
///   2. Per-vendor process env-var fallback (e.g. `OPENROUTER_API_KEY`)
///      → `KeySource::AliasFallback(name)`
///   3. `[embeddings].api_key_env` → `KeySource::ConfigEnvVar(name)`
///   4. `[embeddings].api_key_file` (0400 enforced)
///      → `KeySource::ConfigFile(path)`
///   5. None resolved → `KeySource::None` (correct for `backend =
///      "ollama"` and for keyless self-hosted OpenAI-compatible
///      endpoints such as HF TEI / vLLM).
pub(super) fn resolve_embed_api_key(
    backend: &str,
    embeddings: Option<&EmbeddingsSection>,
) -> (Option<String>, KeySource) {
    resolve_api_key_ladder(
        ENV_EMBED_API_KEY,
        backend,
        embeddings.and_then(|e| e.api_key_env.as_deref()),
        embeddings.and_then(|e| e.api_key_file.as_deref()),
        "embeddings",
    )
}

/// #1598 — true when the embedding backend speaks an API wire shape
/// (OpenAI-compatible `/embeddings` + Bearer auth) rather than the
/// local Ollama-native `/api/embed` shape. `"ollama"` is the ONLY
/// non-API backend; every #1067 alias and the generic
/// `openai-compatible` escape hatch classify as API backends. Sits
/// next to `alias_api_key_env_vars_for_resolver` /
/// `backend_default_base_url` — the alias machinery it complements.
#[must_use]
pub fn is_api_embed_backend(backend: &str) -> bool {
    !backend.trim().eq_ignore_ascii_case(BACKEND_OLLAMA)
}

/// #3933 — does the embed lane for `(backend, tier_model)` open a network
/// socket? The inference-egress gate (#1963/#3822) must fire on TRANSPORT,
/// not on the backend NAME: the ollama backend paired with
/// [`EmbeddingModel::NomicEmbedV15`] builds an [`crate::llm::OllamaClient`] to
/// the resolved URL and EGRESSES, while [`EmbeddingModel::MiniLmL6V2`] runs the
/// local in-process candle embedder and never leaves the host. So the lane
/// egresses iff it is an API-embed backend (every non-ollama backend) OR it is
/// the ollama+Nomic lane. `None` (no model resolved) can build no egressing
/// embedder. [`is_api_embed_backend`] stays the gate for wire-shape / dim
/// resolution; this is the gate for whether the socket opens.
#[must_use]
#[allow(clippy::match_like_matches_macro)] // #3933 — exhaustive on purpose (below)
pub fn embed_lane_egresses(backend: &str, tier_model: Option<EmbeddingModel>) -> bool {
    // #3933 — the model half is an EXHAUSTIVE match (deliberately NOT `matches!`)
    // so a THIRD `EmbeddingModel` variant is a COMPILE ERROR here rather than
    // silently defaulting to no-egress (a silent escape past this gate).
    is_api_embed_backend(backend)
        || match tier_model {
            Some(EmbeddingModel::NomicEmbedV15) => true,
            Some(EmbeddingModel::MiniLmL6V2) | None => false,
        }
}

/// Shared API-key resolution ladder for the `[llm]` and `[embeddings]`
/// sections (#1146 / #1598). `primary_env` is the section's dedicated
/// `AI_MEMORY_*_API_KEY` env var; `section` is the bare section name
/// (`"llm"` / `"embeddings"`) used in provenance / error strings.
///
/// File reads enforce mode 0400 (via [`enforce_api_key_file_perms`])
/// and surface failures as `KeySource::Error(reason)` so the daemon
/// can boot and report the problem through `ai-memory doctor` rather
/// than failing at config load.
fn resolve_api_key_ladder(
    primary_env: &str,
    backend: &str,
    api_key_env: Option<&str>,
    api_key_file: Option<&str>,
    section: &str,
) -> (Option<String>, KeySource) {
    // 1. Process env (highest).
    if let Some(k) = read_env_var(primary_env)
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        return (Some(k), KeySource::ProcessEnv);
    }

    // 2. Per-vendor alias fallback.
    for name in alias_api_key_env_vars_for_resolver(backend) {
        if let Some(k) = read_env_var(name).ok().filter(|s| !s.trim().is_empty()) {
            return (Some(k), KeySource::AliasFallback((*name).to_string()));
        }
    }

    // 3. config-pointed env var.
    if let Some(name) = api_key_env.filter(|s| !s.trim().is_empty()) {
        return match read_env_var(name) {
            Ok(v) if !v.trim().is_empty() => (Some(v), KeySource::ConfigEnvVar(name.to_string())),
            Ok(_) => (
                None,
                KeySource::Error(format!(
                    "[{section}].api_key_env = {name:?} resolves to an empty env var"
                )),
            ),
            Err(_) => (
                None,
                KeySource::Error(format!(
                    "[{section}].api_key_env = {name:?} is not set in the process env"
                )),
            ),
        };
    }

    // 4. config-pointed file.
    if let Some(raw_path) = api_key_file.filter(|s| !s.trim().is_empty()) {
        let field = format!("[{section}].api_key_file");
        let path = expand_tilde(raw_path);
        let path_display = path.display().to_string();

        // #1790 finding 2 — open the file ONCE and run the 0400 gate on THAT
        // handle, then read the key from the SAME handle. The pre-fix form did
        // `fs::metadata(path)` then `fs::read_to_string(path)`: two path
        // lookups, so a local attacker able to write the directory could
        // satisfy the gate with a decoy and have a different file (holding the
        // vendor API key) read in its place.
        let mut file = match std::fs::File::open(&path) {
            Ok(f) => f,
            Err(e) => {
                return (
                    None,
                    KeySource::Error(format!("{field} = {path_display:?} could not be read: {e}")),
                );
            }
        };
        // Mode 0400 enforcement (#1055-style escape hatch).
        if let Err(reason) = enforce_api_key_file_perms(&file, &path, &field) {
            return (None, KeySource::Error(reason.to_string()));
        }

        let mut contents = String::new();
        return match std::io::Read::read_to_string(&mut file, &mut contents) {
            Ok(_) => {
                let key = contents.lines().next().unwrap_or("").trim().to_string();
                if key.is_empty() {
                    (
                        None,
                        KeySource::Error(format!("{field} = {path_display:?} is empty")),
                    )
                } else {
                    (Some(key), KeySource::ConfigFile(path_display))
                }
            }
            Err(e) => (
                None,
                KeySource::Error(format!("{field} = {path_display:?} could not be read: {e}")),
            ),
        };
    }

    (None, KeySource::None)
}

/// v0.7.x (#1146) — enforce mode 0400 (or stricter) on the file
/// referenced by `[llm].api_key_file` / `[embeddings].api_key_file`
/// (#1598; `field` names the rejecting config field in error text).
/// The check mirrors the existing `AI_MEMORY_DB_PASSPHRASE_FILE`
/// enforcement (issue #1055): any bits set in `mode & 0o077` (group /
/// world readable / executable) cause the daemon to refuse the file,
/// unless the operator opts out via
/// `AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS=1`.
///
/// On non-Unix platforms (the `staticlib` mobile target, future
/// Windows builds) the check is a no-op — the perm bits are not
/// expressible on those platforms.
///
/// Takes the ALREADY-OPEN handle (not the path) so the gate is an `fstat` on
/// the same descriptor the key bytes are read from — #1790 finding 2, no
/// stat-then-reopen window. `path` is used for error text only.
fn enforce_api_key_file_perms(
    file: &std::fs::File,
    path: &Path,
    field: &str,
) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = file.metadata().map_err(|e| {
            anyhow::anyhow!(
                "{field} = {:?} could not be stat'd for perms check: {e}",
                path.display(),
            )
        })?;
        let mode = metadata.permissions().mode();
        if mode & 0o077 != 0 {
            // Allow lax perms only when the operator explicitly opts in
            // (mirroring #1055 for AI_MEMORY_DB_PASSPHRASE_FILE).
            let opt_in = std::env::var("AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS")
                .ok()
                .is_some_and(|s| {
                    let t = s.trim().to_ascii_lowercase();
                    matches!(t.as_str(), "1" | "true" | "yes" | "on")
                });
            if !opt_in {
                anyhow::bail!(
                    "{field} = {:?} has lax permissions \
                     (mode = {:o}; expected 0400 or stricter). Run \
                     `chmod 0400 {}` to fix, or set \
                     `AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS=1` to \
                     bypass (NOT recommended for production).",
                    path.display(),
                    mode & 0o777,
                    path.display()
                );
            }
            tracing::warn!(
                "{field} = {:?} has lax permissions (mode = {:o}); \
                 accepted because AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS=1",
                path.display(),
                mode & 0o777
            );
        }
    }
    #[cfg(not(unix))]
    {
        // Permission bits do not apply on non-Unix platforms.
        let _ = (file, path, field);
    }
    Ok(())
}

pub(super) fn expand_tilde(s: &str) -> PathBuf {
    if s == "~" {
        return std::env::var("HOME").map_or_else(|_| PathBuf::from(s), PathBuf::from);
    }
    if let Some(rest) = s.strip_prefix("~/") {
        return std::env::var("HOME")
            .map_or_else(|_| PathBuf::from(s), |h| PathBuf::from(h).join(rest));
    }
    PathBuf::from(s)
}
