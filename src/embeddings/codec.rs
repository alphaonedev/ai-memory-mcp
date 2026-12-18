// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// #1558 batch 5 wave 2 — the canonical embedding/rerank document
/// template: `"{title} {content}"`.
///
/// LOAD-BEARING: every surface that embeds a memory (store / update /
/// dedup-check / reflect / federation refresh / backfill) and the
/// cross-encoder reranker must build the document text with this exact
/// template — a drifted spelling at any one site would silently skew
/// similarity scores between write-time vectors and query-time
/// comparisons. One definition; byte-identical to the prior inline
/// `format!` at every routed site.
#[must_use]
pub fn embedding_document(
    title: impl std::fmt::Display,
    content: impl std::fmt::Display,
) -> String {
    format!("{title} {content}")
}

pub(crate) const MINILM_MODEL_ID: &str = "sentence-transformers/all-MiniLM-L6-v2";
#[allow(dead_code)]
pub(super) const MINILM_DIM: usize = 384;
pub(super) const MAX_SEQ_LEN: usize = 256;

/// Wall-clock budget for the one-time MiniLM weight download from the
/// HuggingFace Hub (#1487). hf-hub 0.5's sync `ureq` client has no
/// request timeout, so a stalled HF connection mid-`model.safetensors`
/// would block the calling thread forever — which on the CLI recall path
/// (where `effective_tier` defaults to `semantic`) hung a one-shot
/// `ai-memory recall` indefinitely and pinned a CI runner for 2h+ (no
/// `Command::output()` EOF). When the bounded download exceeds this
/// budget we abandon it and fall back to the offline/keyword path
/// (`load_from_fallback`), matching the existing degraded-load contract.
pub(super) const HF_DOWNLOAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);
/// Nomic model ID and Ollama tag
pub(crate) const NOMIC_OLLAMA_MODEL: &str = "nomic-embed-text";
/// #1598 — case-insensitive substring identifying the nomic-embed
/// model family across its id spellings (`nomic-embed-text`,
/// `nomic-embed-text:v1.5`, `nomic-ai/nomic-embed-text-v1.5`). Drives
/// [`Embedder::model_requires_nomic_prefix`].
pub(super) const NOMIC_MODEL_FAMILY_NEEDLE: &str = "nomic-embed";
/// HF model-artifact file names — shared with the reranker loader
/// (#1558 batch 6).
pub(crate) const HF_CONFIG_FILE: &str = "config.json";
/// HF tokenizer artifact file name.
pub(crate) const HF_TOKENIZER_FILE: &str = "tokenizer.json";
/// HF safetensors weights artifact file name.
pub(crate) const HF_WEIGHTS_FILE: &str = "model.safetensors";
#[allow(dead_code)]
pub(super) const NOMIC_DIM: usize = 768;

/// nomic-embed-text-v1.5 is an ASYMMETRIC retrieval model (#1520):
/// corpus documents and search queries must each be embedded under a
/// distinct task-instruction prefix, or the cosine similarity between a
/// query and the document that answers it collapses. These are the
/// canonical v1.5 prefixes (trailing space is part of the prefix).
pub(super) const NOMIC_PREFIX_DOCUMENT: &str = "search_document: ";
pub(super) const NOMIC_PREFIX_QUERY: &str = "search_query: ";

/// #2168 — embedding-space fingerprint prefix-scheme tokens. The scheme
/// axis records HOW a model prepends retrieval task instructions, so two
/// peers on the SAME model id but different prefix behaviour (the #1520
/// nomic asymmetric `search_document:` / `search_query:` scheme vs a
/// symmetric model) are distinguished at the federation receive gate
/// (M-DOCUMENTED-MAGIC).
pub(super) const PREFIX_SCHEME_NONE: &str = "none";
pub(super) const PREFIX_SCHEME_NOMIC_TASK_V1: &str = "nomic-task-v1";

/// #2168 (SEC, data-integrity) — canonical embedding-space fingerprint
/// used by the federation receive gate (`sync_push`, both backends) to
/// reject a same-dimension vector produced by a DIFFERENT embedding model
/// / prefix scheme. A same-dim vector from model A lives in a different
/// coordinate space than one from model B: stored verbatim it silently
/// poisons this node's cosine recall (no error, a numerically-valid but
/// semantically-meaningless score). This generalises the existing
/// dim-equality gate into a vector-space IDENTITY check.
///
/// The fingerprint is `<canonical_model_id>#<prefix_scheme>`; the vector
/// DIMENSION is DELIBERATELY excluded — it stays on the separate dim gate
/// (`receiver_dim == se.dim`) so there is one SSOT per axis
/// (M-DOCUMENTED-MAGIC).
///
/// `model` accepts the display prose carried by
/// [`crate::federation::ShippedEmbedding::model`] /
/// [`Embedder::model_description`] (`"<id> (<dim>-dim, <origin>)"`) OR a
/// bare model id: the id is the token before the ` (` suffix, lowercased.
/// The prefix scheme is derived from that id EXACTLY as the local embed
/// path derives it ([`Embedder::model_requires_nomic_prefix`], the #1520
/// predicate), so a receiver and a well-behaved peer on the same model
/// mint the SAME fingerprint WITHOUT any wire change. Distinct model ids
/// NEVER collide, so the gate can produce a false MISMATCH (→ a safe
/// local re-embed) but NEVER a false MATCH (→ corruption): degrade, never
/// corrupt (#2168 CORE INVARIANT). M-STRONG-TYPES-GUARD.
///
/// **[#2177] The `#<prefix_scheme>` axis is MODEL-IMPLIED, not an
/// independently transmitted wire value.** Both sides (the receiver's own
/// fingerprint AND its canonicalisation of the shipped `model` string) call
/// the SAME [`Embedder::model_requires_nomic_prefix`] predicate against the
/// (folded) model id — the scheme is a pure function of the id, computed
/// locally, never read off the wire. This is intentional and is what keeps
/// the gate wire-back-compat with zero wire changes across DIFFERENT model
/// ids. The residual: it CANNOT discriminate two peers on the SAME model id
/// whose binaries apply DIFFERENT prefix behaviour (e.g. a future release
/// that starts sending `task_type` for a role-asymmetric model this
/// predicate doesn't yet know about, or any future edit to the
/// `model_requires_nomic_prefix` table) — such a divergence would silently
/// mint the SAME fingerprint on both sides today. Promoting an explicit
/// `prefix_scheme` field onto the wire (`ShippedEmbedding`, additive +
/// `#[serde(default)]`) so a sender can assert its scheme independently of
/// the receiver's local derivation is DEFERRED to v1.x (tracked by #2177);
/// until then, this function is the SSOT for the implication and
/// `space_fingerprint_2168_tests::prefix_scheme_is_derived_from_model_id_2177`
/// pins it so a future change to the predicate can't silently drift this
/// axis without the test catching it.
//
// #2167 GENERALISATION (shared SSOT for federation-gate + per-row write-stamp +
// recall-gate + adoption): the body below keeps #2168's prose-strip AND adds
// the #2167 daemon-native family-fold + `:latest`-strip so every spelling of
// the two native families collapses to one id (snake wire form `nomic_embed_v15`,
// shortname `all-minilm`, Ollama tag, HF id). The prefix is derived from the
// FOLDED (canonical) id so `nomic_embed_v15` (underscore — misses the
// hyphenated `nomic-embed` needle) still yields `nomic-task-v1` via its fold.
#[must_use]
pub fn embedding_space_fingerprint(model: &str) -> String {
    // 1. Strip #2168's model_description() prose suffix (`"id (prose)"` → id).
    let bare = model
        .split_once(" (")
        .map_or(model, |(head, _)| head)
        .trim();
    // 2. Fold the two daemon-native families to their canonical HF id; else
    //    lowercase + strip ONE trailing `:latest` (Ollama's implicit default;
    //    any other tag e.g. `:v1.5` is version-meaningful and kept).
    let id = if let Some(known) = crate::config::EmbeddingModel::from_canonical_id(bare) {
        known.hf_model_id().to_ascii_lowercase()
    } else {
        let lowered = bare.to_ascii_lowercase();
        lowered
            .strip_suffix(":latest")
            .unwrap_or(&lowered)
            .to_string()
    };
    // 3. Prefix from the CANONICAL (post-fold) id via the live embed predicate.
    let scheme = if Embedder::model_requires_nomic_prefix(&id) {
        PREFIX_SCHEME_NOMIC_TASK_V1
    } else {
        PREFIX_SCHEME_NONE
    };
    format!("{id}#{scheme}")
}

/// Retrieval role of a text handed to the embedder. Drives the
/// asymmetric task-instruction prefix for backends that require one
/// (Ollama nomic-embed-text-v1.5); symmetric backends (the in-process
/// candle MiniLM-L6-v2) ignore it. See #1520.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmbedRole {
    /// Text stored / indexed as a corpus document. This is the default
    /// role for every write/index path and for symmetric comparisons
    /// (dedup probes, family-descriptor matching).
    Document,
    /// Text used as a search query against the corpus (recall paths).
    Query,
}

impl EmbedRole {
    /// The nomic-embed-text-v1.5 task-instruction prefix for this role.
    #[must_use]
    pub fn nomic_prefix(self) -> &'static str {
        match self {
            Self::Document => NOMIC_PREFIX_DOCUMENT,
            Self::Query => NOMIC_PREFIX_QUERY,
        }
    }
}

// ---------------------------------------------------------------------------
// v0.7.0 F6 — EmbedStatus surface
// ---------------------------------------------------------------------------
//
// The store path commits the row at HTTP 201 even when the embedder
// silently skips/fails (e.g. >64KB content per F10, or ollama dead per
// F6). Prior to F6 this only emitted a WARN log — the caller had no
// way to learn that the row was indexed-without-embedding. F6 introduces
// `EmbedStatus` and `Embedder::embed_with_status` so the caller can
// surface the outcome on the response. The HTTP wiring lives in F10
// (Fix-Agent β); this module exposes the producer side only.
//
// `Skipped` and `Failed` carry a reason string so operators see the
// actual condition (e.g. "content >65536 bytes", "ollama timeout").

/// v0.7.0 F6 — outcome of a single embedding call. Returned by
/// [`Embedder::embed_with_status`] alongside the (possibly absent)
/// embedding vector.
///
/// * `Indexed` — vector produced and ready to persist.
/// * `Skipped(reason)` — caller-policy skip (e.g. content too long for
///   the configured embedder). The row should still be stored without
///   an embedding; recall will fall back to keyword for that row.
/// * `Failed(reason)` — embedder errored at runtime (ollama down, model
///   load failure, …). Same downstream behaviour as `Skipped` —
///   keyword-only recall — but operationally distinguishable. Callers
///   that care about freshness can re-issue the embed later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmbedStatus {
    Indexed,
    Skipped(String),
    Failed(String),
}

impl EmbedStatus {
    /// Static label used in API surfaces and logs.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Indexed => "indexed",
            Self::Skipped(_) => "skipped",
            Self::Failed(_) => "failed",
        }
    }

    /// True when the row has no usable embedding — caller should fall
    /// back to keyword recall for that row.
    #[must_use]
    pub fn is_degraded(&self) -> bool {
        !matches!(self, Self::Indexed)
    }

    /// Human-readable reason. Empty string for `Indexed`.
    #[must_use]
    pub fn reason(&self) -> &str {
        match self {
            Self::Indexed => "",
            Self::Skipped(r) | Self::Failed(r) => r.as_str(),
        }
    }
}

impl std::fmt::Display for EmbedStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Indexed => write!(f, "indexed"),
            Self::Skipped(r) => write!(f, "skipped: {r}"),
            Self::Failed(r) => write!(f, "failed: {r}"),
        }
    }
}

/// v0.7.0 F6 — soft cap on the input size handed to the embedder.
/// 64 KiB matches the F10 store-path threshold so a single content
/// blob that the embedder can't realistically process is reported as
/// `Skipped("content > 65536 bytes")` rather than blowing up the
/// chat/embed RPC. Operators who want larger embeddings can grow this
/// constant alongside the F10 HTTP threshold.
pub const EMBED_MAX_BYTES: usize = 64 * 1024;

/// #1595 — single source of the [`EMBED_MAX_BYTES`] oversize check +
/// its human-readable skip reason. `Some(reason)` when `byte_len`
/// exceeds the cap, `None` otherwise. Shared by
/// [`Embedder::embed_with_status`] (store path) and the backfill /
/// reembed sweeps so the client-side guard and its WARN text can never
/// drift between the write-time and batch paths.
#[must_use]
pub fn oversize_embed_reason(byte_len: usize) -> Option<String> {
    (byte_len > EMBED_MAX_BYTES)
        .then(|| format!("content {byte_len} bytes exceeds embed cap {EMBED_MAX_BYTES} bytes"))
}

/// #8907 — the caller-safe `embed_status_reason` of an embedder runtime
/// error that is not a bounded provider diagnostic (#3648).
pub const EMBED_FAILED_REASON: &str = "embedding_failed";

/// #8907 X-5 — the `embed_status_reason` of an embed whose input is empty.
pub const EMPTY_CONTENT_REASON: &str = "empty content";

/// #8907 X-5 — the `embed_status_reason` of an embedder that answered with
/// an empty vector (stored as no vector: NULL, I-3).
pub const EMPTY_VECTOR_REASON: &str = "embedder returned empty vector";

/// #8907 X-5 — the `embed_status_reason` of an embed whose blocking task did
/// not complete (panicked or was cancelled), on every write surface.
pub const EMBED_TASK_INCOMPLETE_REASON: &str = "embed task did not complete";

/// #8907 — the `embed_status_reason` of a content-changing write on a
/// surface with no embedder: the store cleared the stale vector and there
/// is nothing to compute the new one with.
pub const NO_EMBEDDER_REASON: &str = "no embedder configured";

/// #8907 — the status a content-changing write reports when the surface
/// has no embedder (the stale vector is cleared, none replaces it).
#[must_use]
pub fn no_embedder_status() -> EmbedStatus {
    EmbedStatus::Skipped(NO_EMBEDDER_REASON.to_string())
}

/// #8907 / #8948 — the ONE embed decision every write funnels through, over
/// any [`Embed`] implementor (the production [`Embedder`], the MCP `dyn
/// Embed` handle, a test seam). [`Embedder::embed_with_status`] delegates
/// here, so the store path and every content-changing update path share one
/// classification:
///
/// * Empty input → `(None, Skipped("empty content"))`
/// * Input larger than [`EMBED_MAX_BYTES`] → `(None, Skipped(reason))`
/// * Embedder errors or returns an empty vector → `(None, Failed(reason))`
/// * Otherwise → `(Some(vec), Indexed)`
///
/// A caller that gets `None` back must leave the row WITHOUT a vector (the
/// store layer already cleared it on a content change) and report the
/// outcome with [`attach_embed_status`]; it never keeps the old vector.
pub fn embed_document_with_status(
    embedder: &dyn Embed,
    text: &str,
) -> (Option<Vec<f32>>, EmbedStatus) {
    if text.is_empty() {
        return (None, EmbedStatus::Skipped(EMPTY_CONTENT_REASON.to_string()));
    }
    if let Some(reason) = oversize_embed_reason(text.len()) {
        return (None, EmbedStatus::Skipped(reason));
    }
    match embedder.embed(text) {
        Ok(v) if v.is_empty() => (None, EmbedStatus::Failed(EMPTY_VECTOR_REASON.to_string())),
        Ok(v) => (Some(v), EmbedStatus::Indexed),
        Err(e) => {
            // #3648: arbitrary local/remote error chains are not caller-safe.
            // Downcast only the bounded provider diagnostic; discard all contexts.
            let reason = e
                .downcast_ref::<crate::llm::ProviderError>()
                .map_or_else(|| EMBED_FAILED_REASON.to_string(), ToString::to_string);
            // Provider errors are sanitized upstream; preserve local causes for operators.
            tracing::warn!(target: "embeddings.degrade", reason = %format_args!("{e:#}"), "embed_with_status: embedder failed");
            (None, EmbedStatus::Failed(reason))
        }
    }
}

/// #8907 — stamp the degraded-embedding marker on a write response: the
/// `embed_status` / `embed_status_reason` keys the HTTP create path has
/// always emitted (`handlers/create.rs`), now shared by every update path.
/// A no-op for [`EmbedStatus::Indexed`] and for a non-object response.
pub fn attach_embed_status(response: &mut serde_json::Value, status: &EmbedStatus) {
    if !status.is_degraded() {
        return;
    }
    if let Some(obj) = response.as_object_mut() {
        obj.insert(
            "embed_status".to_string(),
            serde_json::Value::from(status.as_str()),
        );
        let reason = status.reason();
        if !reason.is_empty() {
            obj.insert(
                "embed_status_reason".to_string(),
                serde_json::Value::from(reason),
            );
        }
    }
}

/// v0.7.0 L0.7 — minimal dyn-compatible trait that abstracts "produces
/// embedding vectors" away from the concrete [`Embedder`] enum.
///
/// Introduced to unblock Tier B coverage closure on the MCP tool
/// handlers (`reflect`, `check_duplicate`, `store`, `recall`, etc.):
/// before this trait existed, those handlers took `Option<&Embedder>`,
/// which forced every test exercising the `Some(...)` arm to construct
/// a real candle/Ollama embedder — banned by the test playbook §4
/// "real LLM never in cargo test". With `dyn Embed` the production
/// [`Embedder`] AND the test-only `MockEmbedder` (in
/// [`test_support`]) both satisfy the same handler signature, so unit
/// tests can substitute the mock and cover the embedder-bearing
/// branches without a network or model load.
///
/// Implementations are required to be `Send + Sync` so the trait
/// object is safe to hand across `tokio::task::spawn_blocking`
/// boundaries (as the daemon's B3 family-embedding precompute does).
///
/// Bug memory: `_v070_grand_slam/layer_0_7/bugs_surfaced/8f3443c5`.
pub trait Embed: Send + Sync {
    /// Produce a single embedding vector for `text`.
    ///
    /// # Errors
    ///
    /// Implementor-specific. The production [`Embedder`] returns
    /// [`anyhow::Error`] from `candle` / `tokenizers` / `OllamaClient`
    /// for I/O, tokenisation, or model-forward failures. The
    /// `MockEmbedder` never errors.
    fn embed(&self, text: &str) -> Result<Vec<f32>>;

    /// Produce a single embedding vector for `text` used as a search
    /// query. Default implementation delegates to [`Embed::embed`],
    /// which is correct for symmetric embedders (and the test
    /// `MockEmbedder`); the production [`Embedder`] overrides it so the
    /// asymmetric Ollama nomic backend applies the `search_query:` task
    /// prefix (#1520).
    ///
    /// # Errors
    ///
    /// Same as [`Embed::embed`].
    fn embed_query(&self, text: &str) -> Result<Vec<f32>> {
        self.embed(text)
    }

    /// v1.0.0 #2577 — [`Embed::embed_query`] under a wall-clock budget.
    ///
    /// The default implementation IGNORES `budget` and delegates, which is
    /// correct for every implementor that cannot stall on a network: the
    /// local candle MiniLM backend is CPU-bound and bounded by its own
    /// sequence cap, and the test `MockEmbedder` is immediate. Only the
    /// REMOTE arm of the production [`Embedder`] can hang on a third party,
    /// and only it overrides this.
    ///
    /// This asymmetry is deliberate rather than an omission. A budget can
    /// only be honoured where the work is CANCELLABLE — an in-flight
    /// `reqwest` future is (dropping it aborts the request); a synchronous
    /// candle forward pass is not, and "bounding" it would mean abandoning
    /// a thread that keeps burning CPU, which is worse than waiting.
    ///
    /// # Errors
    ///
    /// Same as [`Embed::embed_query`], plus a budget-expiry error from
    /// implementors that honour `budget`.
    fn embed_query_bounded(
        &self,
        text: &str,
        budget: Option<std::time::Duration>,
    ) -> Result<Vec<f32>> {
        let _ = budget;
        self.embed_query(text)
    }

    /// Produce embedding vectors for a batch of texts. Default
    /// implementation calls [`Embed::embed`] in a loop; implementors
    /// may override to do native batching.
    ///
    /// # Errors
    ///
    /// Propagates the first per-text error from [`Embed::embed`].
    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        texts.iter().map(|t| self.embed(t)).collect()
    }

    /// #1598 / #1594 — true when the embedder's most recent remote
    /// call failed (live-degraded posture). Default `false` (correct
    /// for local / mock embedders); the production [`Embedder`]
    /// overrides it for the remote variant so the capabilities surface
    /// reports a dead endpoint truthfully.
    fn is_degraded(&self) -> bool {
        false
    }

    /// #3063 — canonical model id of the CONSTRUCTED embedder for the
    /// capabilities surface, or `None` when the impl carries none (test
    /// doubles / abstract impls). Exposed on `dyn Embed` because the
    /// `memory_capabilities` dispatch holds the embedder as `&dyn Embed`. The
    /// production [`Embedder`] overrides this (and [`Embed::embedding_dim`])
    /// with its real values so `/capabilities` reports what actually loaded,
    /// not the resolved-config default. Default `None` → capabilities leaves
    /// the config-resolved value unchanged.
    fn embedding_model_id(&self) -> Option<String> {
        None
    }

    /// #3063 — vector dimensionality of the CONSTRUCTED embedder, or `None`
    /// for impls that report none. See [`Embed::embedding_model_id`].
    fn embedding_dim(&self) -> Option<usize> {
        None
    }

    /// #2167 — the [`embedding_space_fingerprint`] of the vectors this embedder
    /// produces, exposed on the `dyn Embed` interface so the trait-generic
    /// backfill sweep ([`crate::store::run_embedding_backfill_on_store`],
    /// [`crate::mcp::run_embedding_backfill_with_batch_size`]) can stamp the
    /// live space without a concrete `Embedder`. The production [`Embedder`]
    /// overrides it (delegating to its inherent #2168 `space_fingerprint`); the
    /// default here is a stable sentinel (a mock embedder's vectors are never
    /// scored against a live query in production).
    fn space_fingerprint(&self) -> String {
        embedding_space_fingerprint("mock-embedder")
    }

    /// v1.0.0 #2577 — the key under which this embedder's query vectors may
    /// be cached process-wide, or `None` to opt OUT of caching entirely.
    ///
    /// **Defaults to `None`, and that default is load-bearing.** The cache
    /// is shared by the whole process and keyed on the embedding SPACE, so
    /// caching is only sound when the reported space is a faithful
    /// identifier of the vectors produced — i.e. when two embedders that
    /// report the same space really do produce the same vector for the same
    /// text. [`Embed::space_fingerprint`]'s own default returns a single
    /// CONSTANT sentinel for every implementor that does not override it,
    /// so that value CANNOT serve as a cache key: two unrelated embedders
    /// would collide, and one could be served the other's vectors.
    ///
    /// That is not a hypothetical. It was caught by CI on the first run of
    /// this feature: with the cache keyed on `space_fingerprint`, a
    /// deliberately-FAILING embedder was served a previous test's cached
    /// vector, never called at all, and the recall reported `mode:hybrid`
    /// when it should have degraded to `mode:keyword`. A cache that can
    /// mask an embedder failure and then claim a semantic ranking it never
    /// performed is a WRONG RESULT on the wire, not a slow one.
    ///
    /// So the opt-in is explicit and the fail-safe direction is "do not
    /// cache": an implementor that has not reasoned about this gets correct
    /// behaviour at the cost of a remote round trip. Only the production
    /// [`Embedder`] overrides it, because only its fingerprint is derived
    /// from the resolved model id + prefix scheme.
    fn query_cache_space(&self) -> Option<String> {
        None
    }
}

/// v0.7.0 H7 — dimension-aware outcome of a recall-time cosine comparison
/// between a live query embedding and a stored embedding whose producing
/// model may have changed since the row was written.
///
/// [`Embedder::cosine_similarity`] collapses a dimension mismatch to `0.0`,
/// which is numerically indistinguishable from a genuinely orthogonal pair.
/// That makes an embedder-model switch *silent*: every legacy-dimension row
/// scores `0.0` on the semantic axis and quietly drops out of the ranking
/// with no operator-visible signal. This enum preserves the same `0.0`
/// numerical fallback at the call site but lets recall *count and surface*
/// the mismatch instead of swallowing it.
///
/// v1.0.0 #2167 — the space-identity axis extends this: a stored vector
/// may share the query's DIMENSION yet live in a DIFFERENT vector space
/// (a same-dim model swap), which the dim gate alone cannot catch. The
/// two new variants let [`Embedder::cosine_similarity_space_checked`]
/// exclude foreign / unverified rows from semantic scoring while recall
/// counts and surfaces them (degraded, never wrong). `Copy` is dropped
/// because [`CosineComparison::SpaceMismatch`] carries an owned space
/// token (M-ERRORS-CANONICAL-STRUCTS — the `DimensionMismatch`
/// precedent shape is preserved).
#[derive(Debug, Clone, PartialEq)]
pub enum CosineComparison {
    /// Both vectors share dimensionality; carries the cosine score.
    Comparable(f32),
    /// Stored embedding dimensionality differs from the query's — almost
    /// always the result of a different embedder model. Carries both
    /// dimensions so callers can report which model produced what.
    DimensionMismatch {
        /// Dimensionality of the live query embedding (active model).
        query_dim: usize,
        /// Dimensionality of the stored embedding (legacy model).
        stored_dim: usize,
    },
    /// v1.0.0 #2167 — the stored vector is VERIFIED in a DIFFERENT
    /// embedding space than the live query embedder's (its
    /// `embedding_space` token != the active fingerprint). NEVER scored;
    /// remains keyword/FTS-recallable. Carries the stored space token so
    /// telemetry / the heal WARN can name the offending fingerprint.
    SpaceMismatch {
        /// The stored row's `embedding_space` token (`<id>#<scheme>`).
        stored_space: String,
    },
    /// v1.0.0 #2167 — the stored vector has NO provenance token
    /// (`embedding_space IS NULL` after §5 adoption). NEVER scored;
    /// remains keyword/FTS-recallable.
    UnverifiedSpace,
}

/// #3063 — true when the LOADED embedder's `(model, dim)` disagrees with the
/// config-resolved embedding identity. Pure (no side effects); drives the
/// one-shot capabilities WARN in [`reconcile_capability_models`].
///
/// The dimension is the load-bearing, unambiguous signal (768 vs 384 → a
/// different vector space); the model id is compared canonically so a matching
/// deployment (resolved `nomic-embed-text-v1.5`, loaded remote `nomic-embed-
/// text-v1.5`, equal dims) does not spuriously warn.
#[must_use]
pub fn embedder_capability_mismatch(
    resolved: &crate::config::ResolvedEmbeddings,
    loaded_model: &str,
    loaded_dim: usize,
) -> bool {
    let dim_mismatch = resolved
        .embedding_dim
        .and_then(|d| usize::try_from(d).ok())
        .is_some_and(|d| d != loaded_dim);
    let model_mismatch = !embedding_model_ids_equivalent(&resolved.model, loaded_model);
    dim_mismatch || model_mismatch
}

/// Canonical equivalence of two embedding-model id strings. When BOTH resolve
/// to a known [`crate::config::EmbeddingModel`] they must be the same variant;
/// otherwise fall back to a trimmed case-insensitive string compare (so an
/// operator-picked API model id matches itself).
pub(super) fn embedding_model_ids_equivalent(a: &str, b: &str) -> bool {
    use crate::config::EmbeddingModel;
    match (
        EmbeddingModel::from_canonical_id(a),
        EmbeddingModel::from_canonical_id(b),
    ) {
        (Some(x), Some(y)) => x == y,
        _ => a.trim().eq_ignore_ascii_case(b.trim()),
    }
}

/// #3063 — return the [`crate::config::ResolvedModels`] the capabilities
/// surface should report, with `embeddings.{model, embedding_dim}` overridden
/// to the embedder the process ACTUALLY constructed. When no embedder is loaded
/// (keyword tier / load failure) the config-resolved value stands unchanged.
///
/// When the loaded embedder disagrees with what config resolved, a one-shot
/// (`Once`-gated) WARN is emitted so an operator is not silently misled about
/// recall quality. Both runtime emit sites — the MCP `memory_capabilities`
/// dispatch and the HTTP `GET /api/v1/capabilities` handler — thread their live
/// `Option<&dyn Embed>` through here.
#[must_use]
pub fn reconcile_capability_models(
    resolved: &crate::config::ResolvedModels,
    embedder: Option<&dyn Embed>,
) -> crate::config::ResolvedModels {
    // Held as `&dyn Embed` because the MCP `memory_capabilities` dispatch
    // carries the live embedder that way. `embedding_model_id` /
    // `embedding_dim` default to `None` on impls that don't carry a real
    // model (test doubles); the production `Embedder` overrides both.
    let (Some(loaded_model), Some(loaded_dim)) = (
        embedder.and_then(Embed::embedding_model_id),
        embedder.and_then(Embed::embedding_dim),
    ) else {
        return resolved.clone();
    };
    warn_on_embedder_capability_mismatch(resolved, &loaded_model, loaded_dim);
    override_embedding_identity(resolved, &loaded_model, loaded_dim)
}

/// #3063 — clone `resolved` with the embedding model id + dim overwritten to
/// the constructed embedder's real values. Split out from
/// [`reconcile_capability_models`] so the override is unit-testable via
/// primitives without constructing a live [`Embedder`].
#[must_use]
pub fn override_embedding_identity(
    resolved: &crate::config::ResolvedModels,
    loaded_model: &str,
    loaded_dim: usize,
) -> crate::config::ResolvedModels {
    let mut out = resolved.clone();
    out.embeddings.model = loaded_model.to_string();
    out.embeddings.embedding_dim = u32::try_from(loaded_dim).ok();
    out
}

/// Constant for backward compatibility — dimension of the default (`MiniLM`) embedding.
#[allow(dead_code)]
pub const EMBEDDING_DIM: usize = MINILM_DIM;

// ---------------------------------------------------------------------------
// v0.6.3.1 Phase P2 — embedding BLOB magic-byte header (G13)
// ---------------------------------------------------------------------------
//
// Storage hardening: every embedding written from v0.6.3.1 onward is prefixed
// with a single byte declaring the on-disk float layout. Pre-v17 rows have no
// header — readers tolerate "no-header" as little-endian f32 (the historical
// format) and reject any unknown header byte with a typed error rather than
// silently producing a wrong cosine score after federation across mixed-arch
// clusters.
//
// Endianness conversion (BE → LE) is intentionally NOT done here. The v0.7
// federation work will add it once the cross-arch path has explicit test
// coverage. Until then, any 0x02 BLOB returns `EmbeddingFormatError` so the
// operator sees the corruption immediately instead of degrading recall.
/// Magic byte declaring "little-endian f32" payload follows.
pub const EMBEDDING_HEADER_LE_F32: u8 = 0x01;

/// Magic byte declaring "big-endian f32" payload follows. Reserved — the
/// reader rejects this until v0.7 adds endianness conversion.
pub const EMBEDDING_HEADER_BE_F32: u8 = 0x02;

/// Errors produced by the embedding BLOB codec. Distinguishes the three
/// failure modes operators want to triage independently:
///
/// * `UnknownHeader` — first byte is neither 0x01 nor "looks like raw LE f32".
///   Most likely cause: a 0.7+ federation peer pushed a payload this binary
///   cannot decode, or the BLOB was corrupted on-disk.
/// * `BigEndianUnsupported` — header is 0x02. Documented as an explicit error
///   so the doctor command can surface "you have BE-f32 rows; upgrade to v0.7
///   to read them". Until v0.7 ships, BE writes do not happen so this is a
///   hard-error path.
/// * `MalformedLength` — payload length is not a multiple of 4. Indicates a
///   truncated BLOB; the row should be re-embedded.
#[derive(Debug)]
pub enum EmbeddingFormatError {
    UnknownHeader(u8),
    BigEndianUnsupported,
    MalformedLength(usize),
}

impl std::fmt::Display for EmbeddingFormatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownHeader(b) => write!(f, "unknown embedding header byte: 0x{b:02x}"),
            Self::BigEndianUnsupported => write!(
                f,
                "big-endian f32 embeddings (header 0x02) are not supported until v0.7"
            ),
            Self::MalformedLength(n) => {
                write!(f, "embedding payload length {n} is not a multiple of 4")
            }
        }
    }
}

impl std::error::Error for EmbeddingFormatError {}

/// Encode a `[f32]` slice as a length-prefixed BLOB suitable for the
/// `memories.embedding` column.
///
/// Layout: `[0x01][LE f32 #0 (4 bytes)][LE f32 #1]...`. Empty input still
/// emits the header so the round-trip preserves "I am an empty vector"
/// versus "I am a legacy unheaded blob"; downstream code should treat
/// empty embeddings as "no embedding" before reaching this codec.
#[must_use]
pub fn encode_embedding_blob(embedding: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + embedding.len() * 4);
    out.push(EMBEDDING_HEADER_LE_F32);
    for f in embedding {
        out.extend_from_slice(&f.to_le_bytes());
    }
    out
}

/// Decode an `embedding` BLOB back into `Vec<f32>`.
///
/// Tolerates legacy (pre-v17) rows that have no header byte — the historical
/// format was raw LE f32, so a payload whose length is a multiple of 4 with
/// no leading 0x01 is treated as legacy and decoded directly. This match is
/// intentionally tight: any other first byte (including 0x02 for BE) becomes
/// a typed error so the doctor command can flag corrupt rows.
///
/// # Errors
///
/// Returns [`EmbeddingFormatError`] on:
/// * Unknown header byte (anything other than 0x01 in a row whose length is
///   `1 + 4n`).
/// * Big-endian header (0x02) — reserved for v0.7.
/// * Length neither `4n` (legacy) nor `1 + 4n` (v17).
pub fn decode_embedding_blob(bytes: &[u8]) -> Result<Vec<f32>, EmbeddingFormatError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }

    // Headed case: leading byte is the magic and the rest is `4n` bytes.
    if bytes.len() % 4 == 1 {
        let header = bytes[0];
        return match header {
            EMBEDDING_HEADER_LE_F32 => {
                let payload = &bytes[1..];
                Ok(payload
                    .chunks_exact(4)
                    .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                    .collect())
            }
            EMBEDDING_HEADER_BE_F32 => Err(EmbeddingFormatError::BigEndianUnsupported),
            other => Err(EmbeddingFormatError::UnknownHeader(other)),
        };
    }

    // Legacy unheaded case: raw LE f32, length must be a multiple of 4.
    if bytes.len() % 4 == 0 {
        return Ok(bytes
            .chunks_exact(4)
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect());
    }

    Err(EmbeddingFormatError::MalformedLength(bytes.len()))
}

/// Number of f32 elements encoded in `bytes`, regardless of header presence.
/// Used by the `dim_violations` stats path to compute per-row dim without
/// allocating a `Vec<f32>`.
#[must_use]
pub fn decoded_dim(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    if bytes.len() % 4 == 1 {
        return (bytes.len() - 1) / 4;
    }
    bytes.len() / 4
}
