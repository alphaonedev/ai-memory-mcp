// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result};
use candle_core::{Device, Tensor};
use candle_nn::VarBuilder;
use candle_transformers::models::bert::{BertModel, Config};
use hf_hub::{Repo, RepoType, api::sync::Api};
use std::sync::Arc;
use tokenizers::Tokenizer;

use crate::config::EmbeddingModel;

/// The de-facto-standard HuggingFace offline knob, honoured alongside
/// `AI_MEMORY_EMBED_OFFLINE` (one name for the reader and its test).
const HF_HUB_OFFLINE_ENV: &str = "HF_HUB_OFFLINE";

mod cache;
mod codec;
mod embedder_ops;
mod similarity_and_fetch;

pub use cache::{recall_query_embedding, recall_query_embedding_shared};
pub use codec::{
    CosineComparison, EMBED_FAILED_REASON, EMBED_MAX_BYTES, EMBED_TASK_INCOMPLETE_REASON,
    EMBEDDING_DIM, EMBEDDING_HEADER_BE_F32, EMBEDDING_HEADER_LE_F32, EMPTY_CONTENT_REASON,
    EMPTY_VECTOR_REASON, Embed, EmbedRole, EmbedStatus, EmbeddingFormatError, NO_EMBEDDER_REASON,
    attach_embed_status, decode_embedding_blob, decoded_dim, embed_document_with_status,
    embedder_capability_mismatch, embedding_document, embedding_space_fingerprint,
    encode_embedding_blob, no_embedder_status, override_embedding_identity, oversize_embed_reason,
    reconcile_capability_models,
};
pub(crate) use codec::{
    HF_CONFIG_FILE, HF_TOKENIZER_FILE, HF_WEIGHTS_FILE, MINILM_MODEL_ID, NOMIC_OLLAMA_MODEL,
};
use codec::{HF_DOWNLOAD_TIMEOUT, MAX_SEQ_LEN, MINILM_DIM, NOMIC_DIM, NOMIC_MODEL_FAMILY_NEEDLE};
#[cfg(test)]
use codec::{
    NOMIC_PREFIX_DOCUMENT, NOMIC_PREFIX_QUERY, PREFIX_SCHEME_NOMIC_TASK_V1, PREFIX_SCHEME_NONE,
};

// ---------------------------------------------------------------------------
// v1.0.0 #2577 — recall-path query-embedding budget + bounded cache
// ---------------------------------------------------------------------------

/// #2577 — wall-clock budget for the query-embedding call on the RECALL
/// (read) path, in milliseconds.
///
/// **Why a read needs its own budget.** The remote embed client is built
/// with `GENERATE_TIMEOUT` (30 s) — a *generation* budget sized for chat
/// completions — and `CONNECT_TIMEOUT` (5 s). Applying a 30 s generation
/// budget to a READ means a slow provider converts `memory_recall` into a
/// 30 s hang. That is an AVAILABILITY defect, not merely a latency one:
///
/// * On **MCP stdio** the loop is single-threaded by JSON-RPC protocol
///   design (one request in, one response out — the #965 audit), so the
///   stall blocks EVERY subsequent tool call, including `memory_store`.
///   A stall longer than the host's request timeout presents as the MCP
///   server dropping its connection.
/// * On the **HTTP daemon** each stalled recall holds an admission permit
///   for its whole duration (`AI_MEMORY_MAX_INFLIGHT_REQUESTS`, default-on
///   since #2032 M3), so sustained provider latency saturates the in-flight
///   cap and sheds HEALTHY traffic — including durable-truth writes — with
///   503s.
///
/// On expiry the recall **degrades to keyword** and reports `mode:keyword`
/// honestly, which is the #1593 posture applied to SLOWNESS rather than
/// only to embedder-CONSTRUCTION failure. That is a DEGRADE (fewer, less
/// refined results), never a wrong result: the durable memory text is
/// untouched, recall is pure (#1869/#1953), and the response tells the
/// caller which ranking it got.
///
/// Tri-state, mirroring `AI_MEMORY_MAX_INFLIGHT_REQUESTS` (#2032 M3):
/// unset ⇒ [`RECALL_EMBED_BUDGET_MS_DEFAULT`]; an explicit `0` ⇒ DISABLED
/// (restores the pre-#2577 unbounded-until-30 s behaviour); unparseable ⇒
/// the default (an unrecognised token must never silently WIDEN the
/// failure window — the #131/FBL-14 rule).
pub const ENV_RECALL_EMBED_BUDGET_MS: &str = "AI_MEMORY_RECALL_EMBED_BUDGET_MS";

/// #2577 — compiled default for [`ENV_RECALL_EMBED_BUDGET_MS`].
///
/// 2000 ms is ~4x the p99 (492 ms) and ~13x the p50 (156 ms) measured for
/// a healthy `openrouter` round trip on the #2576/#2577 reference corpus,
/// so under the measured distribution it fires on approximately nothing —
/// it is a TAIL cutter aimed at the sampled 39.3 s stall, not a throughput
/// governor. It is also the substrate's own declared read-class ceiling
/// (`crate::hooks::timeouts::READ_CLASS_DEADLINE_MS`), so the codebase does
/// not now hold two different answers to "how long may a read spend on an
/// out-of-process side quest".
pub const RECALL_EMBED_BUDGET_MS_DEFAULT: u64 = 2_000;

/// #2577 — capacity (entries) of the process-wide query-embedding cache.
/// `0` disables caching entirely.
pub const ENV_QUERY_EMBED_CACHE_ENTRIES: &str = "AI_MEMORY_QUERY_EMBED_CACHE_ENTRIES";

/// #2577 — compiled default for [`ENV_QUERY_EMBED_CACHE_ENTRIES`].
///
/// 512 entries bounds the cache at ~1.5 MB for a 768-dim model and ~6 MB
/// for a 3072-dim model — a fixed ceiling that does not grow with corpus,
/// namespace, or tenant count.
pub const QUERY_EMBED_CACHE_ENTRIES_DEFAULT: usize = 512;

/// #2577 — how long a cached query vector may be reused, in seconds.
///
/// A query embedding is a pure function of `(text, model, prefix scheme)`,
/// and the cache key carries the model + prefix scheme via the
/// [`embedding_space_fingerprint`], so a LOCAL model swap can never serve a
/// foreign-space vector — it is a key change, hence a miss. The TTL exists
/// for the one hazard the key cannot express: a REMOTE provider silently
/// re-training or re-pointing a model behind a stable id, which would leave
/// cached query vectors in the old space while newly-written ROW vectors
/// land in the new one. A bounded TTL caps that divergence window.
const QUERY_EMBED_CACHE_TTL_SECS: u64 = 900;

/// Cached resolution of [`ENV_RECALL_EMBED_BUDGET_MS`]. Read on every
/// recall, so resolved once and cached — the `strict_dim_enabled` /
/// `strict_embed_model_match_enabled` direct-read pattern (`src/hnsw.rs`).
///
/// Deliberately NOT a boot-seeded `OnceLock`: a seed-based knob is inert in
/// any process that does not cross the seeding funnel, which is the #2233
/// "defaults lie" class. A direct cached read is correct in every process,
/// including CLI one-shots and library embedders.
///
/// `u64::MAX` is the uninitialised sentinel (an unreachable budget value).
static RECALL_EMBED_BUDGET_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(u64::MAX);

/// The effective recall-path query-embed budget for this process.
/// `None` when the operator explicitly disabled it with `0`.
#[must_use]
pub fn recall_embed_budget() -> Option<std::time::Duration> {
    let cached = RECALL_EMBED_BUDGET_MS.load(std::sync::atomic::Ordering::Relaxed);
    let ms = if cached == u64::MAX {
        let resolved = match std::env::var(ENV_RECALL_EMBED_BUDGET_MS) {
            Err(_) => RECALL_EMBED_BUDGET_MS_DEFAULT,
            Ok(raw) => match raw.trim().parse::<u64>() {
                // Explicit 0 = disabled (tri-state, #2032 M3 precedent).
                Ok(v) => v,
                Err(_) => {
                    tracing::warn!(
                        target: "recall.embed.budget",
                        value = %raw,
                        default_ms = RECALL_EMBED_BUDGET_MS_DEFAULT,
                        "unparseable {ENV_RECALL_EMBED_BUDGET_MS}; falling back to the \
                         compiled default (an unrecognised token must never widen the \
                         failure window)"
                    );
                    RECALL_EMBED_BUDGET_MS_DEFAULT
                }
            },
        };
        RECALL_EMBED_BUDGET_MS.store(resolved, std::sync::atomic::Ordering::Relaxed);
        resolved
    } else {
        cached
    };
    if ms == 0 {
        None
    } else {
        Some(std::time::Duration::from_millis(ms))
    }
}

/// Test-only override for the #2577 budget cache (the
/// `set_strict_dim_for_test` twin — avoids the #2115/#2146 env-lock
/// hazard). `None` re-reads the env on the next call. Process-global:
/// restore `None` before returning.
#[doc(hidden)]
pub fn set_recall_embed_budget_for_test(forced: Option<u64>) {
    RECALL_EMBED_BUDGET_MS.store(
        forced.unwrap_or(u64::MAX),
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// Cached resolution of [`ENV_QUERY_EMBED_CACHE_ENTRIES`]. `usize::MAX` is
/// the uninitialised sentinel.
static QUERY_EMBED_CACHE_ENTRIES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(usize::MAX);

/// The effective query-embedding cache capacity for this process.
#[must_use]
pub fn query_embed_cache_capacity() -> usize {
    let cached = QUERY_EMBED_CACHE_ENTRIES.load(std::sync::atomic::Ordering::Relaxed);
    if cached != usize::MAX {
        return cached;
    }
    let resolved = std::env::var(ENV_QUERY_EMBED_CACHE_ENTRIES)
        .ok()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .unwrap_or(QUERY_EMBED_CACHE_ENTRIES_DEFAULT);
    QUERY_EMBED_CACHE_ENTRIES.store(resolved, std::sync::atomic::Ordering::Relaxed);
    resolved
}

/// Test-only override for the #2577 cache-capacity cache.
#[doc(hidden)]
pub fn set_query_embed_cache_capacity_for_test(forced: Option<usize>) {
    QUERY_EMBED_CACHE_ENTRIES.store(
        forced.unwrap_or(usize::MAX),
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// #2577 — cache key for a query embedding.
///
/// The query text is stored as a SHA-256 digest, never in cleartext: the
/// cache is a long-lived process-global, and recall context is caller-
/// supplied free text that may carry sensitive material. Hashing keeps raw
/// query strings out of a heap dump / core file without changing the
/// lookup semantics.
///
/// The digest is over the EXACT bytes handed to the embedder — no case
/// folding, no whitespace collapsing, no unicode normalisation. A lossy
/// fold would let two DIFFERENT queries collide onto one vector, which is
/// the only way this cache could produce a wrong result.
///
/// `space` is the [`embedding_space_fingerprint`] of the embedder, read at
/// LOOKUP time. It carries the canonical model id and the prefix scheme, so
/// (a) a model swap changes the key rather than requiring an invalidation
/// event that some funnel could forget to fire, and (b) an asymmetric
/// (nomic) query vector can never be served where a document vector is
/// expected, or vice versa.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct QueryEmbedKey {
    digest: [u8; 32],
    space: String,
}

struct QueryEmbedCacheEntry {
    vector: Arc<[f32]>,
    inserted: std::time::Instant,
    last_used: u64,
}

#[derive(Default)]
struct QueryEmbedCache {
    entries: std::collections::HashMap<QueryEmbedKey, QueryEmbedCacheEntry>,
    tick: u64,
    hits: u64,
    misses: u64,
}

static QUERY_EMBED_CACHE: std::sync::OnceLock<std::sync::Mutex<QueryEmbedCache>> =
    std::sync::OnceLock::new();

fn query_embed_cache() -> &'static std::sync::Mutex<QueryEmbedCache> {
    QUERY_EMBED_CACHE.get_or_init(|| std::sync::Mutex::new(QueryEmbedCache::default()))
}

fn query_embed_key(text: &str, space: &str) -> QueryEmbedKey {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    QueryEmbedKey {
        digest,
        space: space.to_string(),
    }
}

/// #2577 — observed cache statistics `(hits, misses, live entries)`.
/// Exposed for tests and for the operator-facing counters; carries NO
/// cache CONTENT, so it can never surface a query string.
#[must_use]
#[doc(hidden)]
pub fn query_embed_cache_stats() -> (u64, u64, usize) {
    query_embed_cache()
        .lock()
        .map_or((0, 0, 0), |c| (c.hits, c.misses, c.entries.len()))
}

/// #2577 — drop every cached query vector. Test-only; the cache is a
/// disposable derived artifact, so clearing it can never lose data.
#[doc(hidden)]
pub fn clear_query_embed_cache() {
    if let Ok(mut c) = query_embed_cache().lock() {
        c.entries.clear();
        c.tick = 0;
        c.hits = 0;
        c.misses = 0;
    }
}

/// v1.0.0 #2167 (S8 restore/migrate heal) — the process-wide ACTIVE
/// embedding-space fingerprint, seeded once at every embedder-construction
/// boot site (serve / mcp) from the resolved model, alongside the §5
/// adoption + §6 census. Read by the archive-RESTORE heal
/// ([`crate::storage::restore_archived`] /
/// [`crate::storage::restore_archived_for_caller`] /
/// `PostgresStore::archive_restore`) to classify a restored row's carried
/// `embedding_space`:
/// - space == active → the vector restores INTACT (no perf regression /
///   no needless re-embed on a homogeneous corpus);
/// - space != active OR (vector present but space NULL) → the whole
///   embedding trio (`embedding`/`embedding_dim`/`embedding_space`) is
///   NULLed so the existing `list_unembedded` backfill re-embeds the row
///   from the durable text under the LIVE space = SELF-HEAL.
///
/// `None` (unseeded: a keyword-only process, or a CLI verb that resolved no
/// embedder) makes the heal carry any STAMPED vector verbatim, but STILL
/// NULLs a vector with NO provenance (`embedding_space IS NULL`) — an
/// unverifiable vector is never re-introduced as valid. Degrade, never
/// corrupt (North Star).
static ACTIVE_EMBEDDING_SPACE: std::sync::RwLock<Option<String>> = std::sync::RwLock::new(None);

/// Seed (or clear, with `None`) the process-wide active embedding-space
/// fingerprint. Idempotent; the last writer wins. Called at every boot
/// site that resolves an embedder, and by tests. A poisoned lock is
/// tolerated (the seed is best-effort — a failed seed degrades the restore
/// heal to its `None` posture, which is still safe).
pub fn set_active_embedding_space(space: Option<String>) {
    if let Ok(mut guard) = ACTIVE_EMBEDDING_SPACE.write() {
        *guard = space;
    }
}

/// Read the process-wide active embedding-space fingerprint (`None` when
/// unseeded). See [`set_active_embedding_space`].
#[must_use]
pub fn active_embedding_space() -> Option<String> {
    ACTIVE_EMBEDDING_SPACE.read().ok().and_then(|g| g.clone())
}

/// Semantic embedding engine supporting multiple backends.
///
/// - **Local** (candle): all-MiniLM-L6-v2, 384-dim. Used at the semantic tier.
/// - **Ollama**: nomic-embed-text-v1.5, 768-dim. Used at smart/autonomous tiers.
#[derive(Clone)]
pub enum Embedder {
    /// Candle-based local embedding (MiniLM-L6-v2, 384-dim).
    ///
    /// v0.7.0 #1084 — `model` is `Arc<BertModel>` (no mutex). The
    /// pre-#1084 design held an `Arc<Mutex<BertModel>>` and locked
    /// the model across the full forward pass; on a multi-tenant
    /// HTTP daemon that serialised every embed call on a single
    /// global mutex. Candle's `BertModel::forward(&self, ...)` is
    /// inference-only (weights are read-only mmap'd safetensors)
    /// so the mutex was unnecessary; parallel embed calls now run
    /// concurrently against the same weights.
    Local {
        model: Arc<BertModel>,
        tokenizer: Arc<Tokenizer>,
        device: Device,
    },
    /// Remote embed client — Ollama-native OR OpenAI-compatible wire
    /// shape (#1598). The historical variant name is preserved to
    /// avoid call-site churn; the carried [`crate::llm::OllamaClient`]
    /// routes `/api/embed` (Ollama) or `/embeddings` + Bearer
    /// (OpenAI-compatible) per its provider. `dim` is the model's
    /// vector dimensionality (768 for the historical nomic default);
    /// `degraded` latches the outcome of the most recent embed call so
    /// the capabilities surface can report a dead remote endpoint
    /// truthfully (#1594).
    Ollama {
        client: Arc<crate::llm::OllamaClient>,
        model_name: String,
        dim: usize,
        degraded: Arc<std::sync::atomic::AtomicBool>,
    },
}

impl Embedder {
    /// Build the candle `MiniLM` embedder from resolved model files.
    fn build_local(
        (config_path, tokenizer_path, weights_path): (
            std::path::PathBuf,
            std::path::PathBuf,
            std::path::PathBuf,
        ),
    ) -> Result<Self> {
        let device = Device::Cpu;
        let config_data =
            std::fs::read_to_string(&config_path).context("failed to read config.json")?;
        let config: Config =
            serde_json::from_str(&config_data).context("failed to parse config.json")?;

        let mut tokenizer = Tokenizer::from_file(&tokenizer_path)
            .map_err(|e| anyhow::anyhow!("failed to load tokenizer: {e}"))?;

        let truncation = tokenizers::TruncationParams {
            max_length: MAX_SEQ_LEN,
            ..Default::default()
        };
        tokenizer
            .with_truncation(Some(truncation))
            .map_err(|e| anyhow::anyhow!("failed to set truncation: {e}"))?;
        tokenizer.with_padding(None);

        let vb = unsafe {
            VarBuilder::from_mmaped_safetensors(&[weights_path], candle_core::DType::F32, &device)
                .context("failed to load model weights")?
        };
        let model = BertModel::load(vb, &config).context("failed to build BertModel")?;

        Ok(Self::Local {
            model: Arc::new(model),
            tokenizer: Arc::new(tokenizer),
            device,
        })
    }

    /// #1598 — single shared boot entry for both wiring sites (MCP
    /// stdio init + `daemon_runtime::build_embedder`). Consumes the
    /// canonical [`crate::config::AppConfig::resolve_embeddings`]
    /// output and the tier's embedding-model gate:
    ///
    /// - `tier_model = None` (keyword tier) → `Ok(None)`.
    /// - API backend ([`crate::config::is_api_embed_backend`]) →
    ///   OpenAI-compatible remote client against `resolved.url` with
    ///   the resolved Bearer key. Keyless self-hosted endpoints
    ///   (HF TEI / vLLM) are legitimate: a missing key sends an empty
    ///   Bearer value, which such servers ignore. Requires a known
    ///   dim (`[embeddings].dim` override or the known-dims table) —
    ///   bails otherwise so mismatched vectors never land silently.
    /// - Ollama backend → the historical [`Self::for_model`] path
    ///   (MiniLM = local candle regardless; nomic = Ollama client at
    ///   `resolved.url`). Client construction failure returns `Err` —
    ///   callers fail closed to keyword recall (#1593), NEVER to the
    ///   chat LLM client.
    ///
    /// # Errors
    ///
    /// Remote-client construction failure, an unknown vector dim for
    /// an API-backend model, or local model-load failure.
    pub fn from_resolved(
        resolved: &crate::config::ResolvedEmbeddings,
        tier_model: Option<crate::config::EmbeddingModel>,
    ) -> Result<Option<Self>> {
        let Some(tier_model) = tier_model else {
            // Keyword tier — embeddings disabled by the tier preset.
            return Ok(None);
        };
        // #3627 — fail closed on a RETIRED or unknown embed selector.
        // `is_api_embed_backend` classifies EVERYTHING that is not
        // `ollama` as an API backend, and the URL ladder in
        // `resolve_embeddings` ends at the loopback Ollama default, so an
        // unrecognised selector would otherwise build an
        // OpenAI-compatible embedder pointed at the wrong endpoint and
        // return vectors from a model the operator never chose. Wrong
        // vectors are wrong RANKING, i.e. wrong results — refuse instead
        // (the #1593 degrade-loudly posture applied at construction).
        // The accepted vocabulary is the documented one (`ollama`, the
        // #1067 vendor aliases, or `openai-compatible` for self-hosted
        // TEI / vLLM / llama.cpp), rendered once by
        // `crate::config::RECOGNIZED_LLM_BACKENDS`.
        if !crate::config::is_recognized_llm_backend(&resolved.backend) {
            return Err(
                crate::config::unrecognized_llm_backend_error(&resolved.backend)
                    .context("refusing to build an embedder for an unrecognized backend (#3627)"),
            );
        }

        if crate::config::is_api_embed_backend(&resolved.backend) {
            let Some(dim) = resolved.embedding_dim else {
                // v1.0.0 #2626 — this is also where an UNUSABLE
                // `AI_MEMORY_EMBED_DIM` lands: the resolver fences a
                // non-positive / unparseable pin off to UNKNOWN rather than
                // falling through to the compiled table (which would resolve
                // the exact width the operator was overriding), and the
                // refusal therefore has to name the dim knobs too — a message
                // that names only the MODEL knob leaves an env-configured
                // operator with nowhere to go, which is the #2626 class.
                anyhow::bail!(
                    "embedding model {:?} (backend {:?}) has no known vector dim — \
                     pick a model from the known-dims table (override with the \
                     {} env var) or pin the width explicitly with {} (env) or the \
                     `[embeddings].dim` escape hatch in config.toml. NOTE: a {} \
                     that is not a POSITIVE integer resolves the dim as UNKNOWN \
                     and reaches here deliberately, rather than silently \
                     embedding at another width (#1598, #2626)",
                    resolved.model,
                    resolved.backend,
                    crate::config::ENV_EMBED_MODEL,
                    crate::config::ENV_EMBED_DIM,
                    crate::config::ENV_EMBED_DIM,
                );
            };
            // Keyless on-prem endpoints get an empty Bearer value (the
            // server ignores the header); keyed vendors get the
            // resolved secret.
            let api_key = resolved.api_key().unwrap_or_default();
            let client = crate::llm::OllamaClient::new_openai_compatible(
                &resolved.url,
                &resolved.model,
                api_key,
            )
            .context("failed to build OpenAI-compatible embed client (#1598)")?
            // #1598 (fleet follow-up) — explicit `[embeddings].dim`
            // doubles as the requested Matryoshka output dim on the
            // OpenAI-compatible wire (see ResolvedEmbeddings::requested_dim).
            .with_embed_dimensions(resolved.requested_dim);
            return Ok(Some(Self::new_remote(
                Arc::new(client),
                resolved.model.clone(),
                dim as usize,
            )));
        }
        match tier_model {
            crate::config::EmbeddingModel::MiniLmL6V2 => {
                Self::for_model(tier_model, None).map(Some)
            }
            crate::config::EmbeddingModel::NomicEmbedV15 => {
                let client =
                    crate::llm::OllamaClient::new_with_url(&resolved.url, NOMIC_OLLAMA_MODEL)
                        .context("failed to build Ollama embed client")?;
                Self::for_model(tier_model, Some(Arc::new(client))).map(Some)
            }
        }
    }

    /// Whether the local MiniLM embedder must avoid the network and use only
    /// a pre-staged cache. Honors the de-facto-standard `HF_HUB_OFFLINE` plus
    /// the dedicated `AI_MEMORY_EMBED_OFFLINE` knob. Used by hermetic CI (the
    /// integration suite sets it to dodge the #1501 cold-download race) and by
    /// air-gapped operators who pre-stage the weights in the standard HuggingFace
    /// cache (`HF_HOME`/hub, else `$HOME/.cache/huggingface/hub`; see
    /// [`Self::staged_model_snapshot_dir`]).
    ///
    /// `pub(crate)` (#2086) — the reranker's cross-encoder loader
    /// (`crate::reranker::CrossEncoder::resolve_cross_encoder_files`) shares
    /// this same offline knob so `AI_MEMORY_EMBED_OFFLINE`/`HF_HUB_OFFLINE`
    /// gates network fetches for BOTH the embedder and the reranker
    /// consistently, one substrate-wide offline posture rather than two.
    pub(crate) fn remote_fetch_disabled() -> bool {
        let truthy = |name: &str| {
            std::env::var(name)
                .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "on"))
                .unwrap_or(false)
        };
        truthy("AI_MEMORY_EMBED_OFFLINE") || truthy(HF_HUB_OFFLINE_ENV)
    }

    /// #9509 - the hf-hub cache root both model loaders read: `$HF_HOME/hub`
    /// when `HF_HOME` is set and not blank (the job-private home of the CI
    /// legs, vote D2-1), else `$HOME/.cache/huggingface/hub`. One resolver
    /// for the embedder and the cross-encoder, so neither can read `HOME`
    /// while the other honours `HF_HOME` (vote D2-3).
    pub(crate) fn hf_hub_root() -> std::path::PathBuf {
        match std::env::var("HF_HOME") {
            Ok(hf_home) if !hf_home.trim().is_empty() => {
                std::path::PathBuf::from(hf_home).join("hub")
            }
            _ => {
                let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
                std::path::PathBuf::from(home)
                    .join(".cache")
                    .join(crate::config::HF_CACHE_DIR_NAME)
                    .join("hub")
            }
        }
    }

    /// The hf-hub repo directory of `model_id` under `hub`
    /// (`models--<org>--<name>`).
    pub(crate) fn hf_repo_dir(hub: &std::path::Path, model_id: &str) -> std::path::PathBuf {
        hub.join(format!("models--{}", model_id.replace('/', "--")))
    }

    /// #9509 - the commit `repo/refs/main` names, when it is one path
    /// component of ASCII alphanumerics after trimming. A blank ref would
    /// resolve to `snapshots/` itself and a ref holding `/` or `..` would
    /// leave the repo directory, so both read as no ref at all.
    pub(crate) fn ref_main_commit(repo: &std::path::Path) -> Option<String> {
        let raw = std::fs::read_to_string(repo.join("refs").join("main")).ok()?;
        let commit = raw.trim();
        (!commit.is_empty() && commit.bytes().all(|b| b.is_ascii_alphanumeric()))
            .then(|| commit.to_string())
    }
}

/// One-shot WARN when the loaded embedder differs from the resolved config
/// (the #3063 embedding-guard-gap). `Once`-gated so a busy daemon does not
/// spam the log on every capabilities call.
fn warn_on_embedder_capability_mismatch(
    resolved: &crate::config::ResolvedModels,
    loaded_model: &str,
    loaded_dim: usize,
) {
    if !embedder_capability_mismatch(&resolved.embeddings, loaded_model, loaded_dim) {
        return;
    }
    static WARN_ONCE: std::sync::Once = std::sync::Once::new();
    WARN_ONCE.call_once(|| {
        tracing::warn!(
            target: "embeddings.capability_drift",
            configured_model = %resolved.embeddings.model,
            configured_dim = resolved.embeddings.embedding_dim.unwrap_or(0),
            loaded_model = %loaded_model,
            loaded_dim,
            "capabilities: LOADED embedder differs from resolved config \
             (embedding-guard-gap #3063) — /capabilities now reports the \
             CONSTRUCTED embedder (model+dim); recall quality is the LOADED \
             model, NOT the configured default"
        );
    });
}

/// #4089 — test-only stand-in for a CPU-bound model forward pass; see the
/// module docs.
#[cfg(any(test, feature = "test-support"))]
pub mod test_hold_hook;

/// #9509 - the staged-cache-after-a-changed-HOME class cell.
#[cfg(test)]
mod offline_home_9509_tests;

/// #9509 - the `HOME` leaker the class cell runs before its probe (the module
/// name sorts before `offline_home_9509_tests`). Its write goes through
/// `test_support::apply_env`, the one env writer of this file.
#[cfg(test)]
mod offline_home_9509_leaker {
    use super::offline_home_9509_tests::CHILD_ROLE_ENV;
    use super::test_support::apply_env;

    /// Changes `HOME` to a deleted directory and checks that the pinned
    /// `HOME` / `HF_HOME` does not follow. Restores `HOME` except in the
    /// cell's child, where the changed `HOME` is the condition the probe
    /// runs under.
    #[test]
    fn home_leaker_9509() {
        let _lock = crate::config::test_env_lock();
        let pinned = crate::test_support::pristine_home_env().clone();
        let before = std::env::var_os("HOME");
        let gone = {
            let dir = tempfile::tempdir().expect("leaked home");
            dir.path().to_path_buf()
        };
        apply_env(&[("HOME", Some(gone.clone().into_os_string()))]);
        let after = crate::test_support::pristine_home_env().clone();
        if std::env::var_os(CHILD_ROLE_ENV).is_none() {
            apply_env(&[("HOME", before)]);
        }
        assert!(
            !gone.exists(),
            "the leaked HOME must be a deleted directory"
        );
        assert_eq!(
            after, pinned,
            "the pinned HOME/HF_HOME must not follow a changed HOME"
        );
    }
}

#[cfg(test)]
mod test_support_tests;

#[cfg(test)]
pub mod test_support {
    pub use super::test_support_tests::*;
    use super::*;

    pub(super) type EnvSetting = (&'static str, Option<std::ffi::OsString>);

    /// Apply `settings` (`None` removes the variable). One writer for the
    /// set-up and the restore of [`with_offline_env`], and the `HOME` write
    /// of the #9509 leaker. The caller holds `crate::config::test_env_lock()`.
    pub(super) fn apply_env(settings: &[EnvSetting]) {
        for (k, v) in settings {
            // SAFETY: serialized via the crate env LOCK held by the caller.
            unsafe {
                match v {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    /// Restores the variables [`with_offline_env`] owns, also on a panic.
    struct OfflineEnvGuard(Vec<EnvSetting>);

    impl Drop for OfflineEnvGuard {
        fn drop(&mut self) {
            apply_env(&self.0);
        }
    }

    /// The `HOME` and `HF_HOME` values a helper sets (`None` removes one).
    type HomeEnv = (Option<std::ffi::OsString>, Option<std::ffi::OsString>);

    /// Run `f` with the offline knob set (`AI_MEMORY_EMBED_OFFLINE=1`, so
    /// `new_local` takes the staged-cache path and can never reach the
    /// network, #9515) and `HF_HUB_OFFLINE` removed so only the knob under
    /// test produces the posture. `home` is the new `HOME` and `HF_HOME` is
    /// `home/hf-home` when `Some`; `None` pins the process-start `HOME` and
    /// `HF_HOME` (the staged cache, whatever an earlier test did to `HOME`,
    /// #9509).
    pub(super) fn with_offline_env<R>(home: Option<&std::path::Path>, f: impl FnOnce() -> R) -> R {
        let values = match home {
            Some(home) => (
                Some(home.as_os_str().to_owned()),
                Some(home.join("hf-home").into_os_string()),
            ),
            None => crate::test_support::pristine_home_env().clone(),
        };
        with_offline_env_values(values, f)
    }

    /// Run `f` offline with `HOME = home` and `HF_HOME = home/hf-home`: the
    /// job-private hub of the CI legs (#9509 vote D2-1).
    pub fn with_offline_home<R>(home: &std::path::Path, f: impl FnOnce() -> R) -> R {
        with_offline_env(Some(home), f)
    }

    /// Run `f` offline with `HF_HOME = hf_home` and `HOME` at its
    /// process-start value: a loader must resolve the model cache from
    /// `HF_HOME` alone (#9509 vote D2-3).
    pub fn with_offline_hf_home<R>(hf_home: &std::path::Path, f: impl FnOnce() -> R) -> R {
        let (home, _) = crate::test_support::pristine_home_env().clone();
        with_offline_env_values((home, Some(hf_home.as_os_str().to_owned())), f)
    }

    /// The one env writer behind every offline helper: sets `HOME` and
    /// `HF_HOME` to `values`, the knob on, `HF_HUB_OFFLINE` off, and restores
    /// all four after `f`, also on a panic.
    pub(super) fn with_offline_env_values<R>(
        (home_value, hf_home_value): HomeEnv,
        f: impl FnOnce() -> R,
    ) -> R {
        let _lock = crate::config::test_env_lock();
        let keys = [
            "HOME",
            "HF_HOME",
            "AI_MEMORY_EMBED_OFFLINE",
            HF_HUB_OFFLINE_ENV,
        ];
        let _restore = OfflineEnvGuard(keys.iter().map(|k| (*k, std::env::var_os(k))).collect());
        apply_env(&[
            ("HOME", home_value),
            ("HF_HOME", hf_home_value),
            ("AI_MEMORY_EMBED_OFFLINE", Some("1".into())),
            (HF_HUB_OFFLINE_ENV, None),
        ]);
        assert!(
            Embedder::remote_fetch_disabled(),
            "offline knob must be honored"
        );
        f()
    }

    /// Build with the offline knob set and an EMPTY staged cache; return the
    /// error text. Hermetic: no network and no model needed (#9509/#9515).
    pub fn offline_empty_cache_error<T>(build: impl FnOnce() -> Result<T>) -> String {
        let tmp = std::env::temp_dir().join(format!(
            "ai-memory-9509-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp).expect("mk empty home");
        let result = with_offline_env(Some(&tmp), build);
        let _ = std::fs::remove_dir_all(&tmp);
        match result {
            Ok(_) => panic!("empty cache + offline must error (degrades to keyword)"),
            Err(e) => e.to_string(),
        }
    }

    /// The prerequisite verdict of [`with_offline_staged_embedder`] without
    /// building a model: the cache at the pinned process-start `HOME` /
    /// `HF_HOME`, whatever an earlier test did to `HOME` (#9509).
    pub fn offline_staged_cache_check() -> std::result::Result<std::path::PathBuf, String> {
        with_offline_env(None, staged_cache_verdict)
    }

    /// Run `f` with a REAL local embedder built offline from the staged
    /// cache. A missing cache keeps its named failure (never a skip, never a
    /// fetch): CI stages it with `scripts/ci/stage_hf_cache.py` (#9509).
    pub fn with_offline_staged_embedder<R>(f: impl FnOnce(&Embedder) -> R) -> R {
        with_offline_env(None, || {
            if let Err(e) = staged_cache_verdict() {
                panic!(
                    "{OFFLINE_CACHE_PREREQUISITE} ({e}). Stage it with \
                     scripts/ci/stage_hf_cache.py (#9509); this is NOT a failure of the \
                     test body"
                );
            }
            let embedder =
                Embedder::new_local_staged().expect("staged cache must build the embedder");
            f(&embedder)
        })
    }
}

#[cfg(test)]
static CACHE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod c5_ollama_variant_tests;
#[cfg(test)]
mod core_tests;
#[cfg(test)]
mod mock_tests;
#[cfg(test)]
mod query_embed_cache_shared_tests;
#[cfg(test)]
mod space_fingerprint_2168_tests;
#[cfg(test)]
mod w12h_extra_tests;

#[cfg(test)]
mod from_resolved_tests {
    use super::*;

    #[test]
    fn from_resolved_keyword_tier_yields_none_1598() {
        let resolved = crate::config::ResolvedEmbeddings::from_parts(
            "openrouter".to_string(),
            "https://openrouter.ai/api/v1".to_string(),
            "google/gemini-embedding-2".to_string(),
            Some(3072),
            None,
        );
        let built = Embedder::from_resolved(&resolved, None).expect("keyword tier is Ok(None)");
        assert!(built.is_none());
    }

    #[test]
    fn from_resolved_api_backend_unknown_dim_bails_with_escape_hatch_1598() {
        let resolved = crate::config::ResolvedEmbeddings::from_parts(
            "openrouter".to_string(),
            "https://openrouter.ai/api/v1".to_string(),
            "some/unknown-embed-model".to_string(),
            None,
            None,
        );
        let result = Embedder::from_resolved(
            &resolved,
            Some(crate::config::EmbeddingModel::NomicEmbedV15),
        );
        let Err(err) = result else {
            panic!("unknown dim on an API backend must fail closed");
        };
        let msg = format!("{err:#}");
        assert!(msg.contains("dim"), "error must name the dim gap: {msg}");
        assert!(
            msg.contains("[embeddings].dim"),
            "error must name the config escape hatch: {msg}"
        );
        assert!(
            msg.contains(crate::config::ENV_EMBED_MODEL),
            "error must name the model env var: {msg}"
        );
    }

    #[test]
    fn from_resolved_api_backend_builds_remote_embedder_1598() {
        // `new_openai_compatible` performs no construction-time network
        // probe, so this is hermetic. Keyless (None) exercises the
        // empty-Bearer on-prem contract (HF TEI / vLLM).
        let resolved = crate::config::ResolvedEmbeddings::from_parts(
            "openrouter".to_string(),
            "https://openrouter.ai/api/v1".to_string(),
            "google/gemini-embedding-2".to_string(),
            Some(3072),
            None,
        );
        let built = Embedder::from_resolved(
            &resolved,
            Some(crate::config::EmbeddingModel::NomicEmbedV15),
        )
        .expect("API-backend construction succeeds")
        .expect("tier gates embeddings on");
        assert!(matches!(built, Embedder::Ollama { .. }));
        assert_eq!(built.dim(), 3072);
        assert_eq!(
            built.model_description(),
            "google/gemini-embedding-2 (3072-dim, remote)"
        );
    }
}
