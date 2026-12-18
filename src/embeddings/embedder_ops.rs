// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl Embedder {
    /// Create a new local (candle) embedder for MiniLM-L6-v2.
    /// Downloads the model if it is not already cached.
    #[allow(dead_code)]
    pub fn new() -> Result<Self> {
        Self::new_local()
    }

    /// Create a local candle embedder (MiniLM-L6-v2, 384-dim).
    pub fn new_local() -> Result<Self> {
        let paths = if Self::remote_fetch_disabled() {
            // Offline mode (#1501): skip the network HF-Hub fetch entirely and
            // rely solely on a pre-staged cache. This eliminates the cold-cache
            // concurrent-download race — many parallel `ai-memory recall`
            // subprocesses (the integration suite spawns one per test, all
            // first-touch-downloading the same MiniLM weights) serialise on the
            // hf-hub cache lock at up to HF_DOWNLOAD_TIMEOUT each, stacking to a
            // multi-minute stall. When the cache is absent this `?` errors fast
            // and the caller degrades to the keyword path (same contract as a
            // timed-out download), but without any network wait.
            Self::load_from_fallback()?
        } else {
            match Self::download_within(HF_DOWNLOAD_TIMEOUT, Self::download_via_hf_hub) {
                Ok(paths) => paths,
                Err(e) => {
                    // #4284 — `tracing`, never `eprintln!`: this loader runs on a
                    // worker thread while CLI verbs (`recall`) hold the
                    // process-wide stderr lock for their whole run, so a stderr
                    // write here blocks forever and the verb hangs instead of
                    // degrading to keyword recall.
                    tracing::warn!(error = %e, "hf-hub download failed, trying fallback dir");
                    Self::load_from_fallback()?
                }
            }
        };
        Self::build_local(paths)
    }

    /// #9509/#9515 - build the local embedder from the staged offline cache
    /// ONLY. This constructor has no network branch at all, whatever the
    /// environment holds, so a test that needs the real model can never
    /// fetch it: a missing cache is the named [`Self::load_from_fallback`]
    /// error. Hidden from the docs: it exists for the test suites.
    ///
    /// # Errors
    /// The cache-miss error of [`Self::load_from_fallback`], or a model
    /// build error.
    #[doc(hidden)]
    pub fn new_local_staged() -> Result<Self> {
        Self::build_local(Self::load_from_fallback()?)
    }

    /// Create an Ollama-based embedder for nomic-embed-text-v1.5 (768-dim).
    ///
    /// Requires the Ollama client to already be connected and the model pulled.
    pub fn new_ollama(client: Arc<crate::llm::OllamaClient>) -> Self {
        Self::new_remote(client, NOMIC_OLLAMA_MODEL.to_string(), NOMIC_DIM)
    }

    /// #1598 — create a remote embedder for an arbitrary model + dim.
    /// `client` may speak either wire shape: Ollama-native
    /// (`OllamaClient::new_with_url`) or OpenAI-compatible
    /// (`OllamaClient::new_openai_compatible` — OpenRouter, HF TEI,
    /// vLLM, …). The `degraded` flag starts `false` and tracks the
    /// most recent embed outcome.
    #[must_use]
    pub fn new_remote(
        client: Arc<crate::llm::OllamaClient>,
        model_name: String,
        dim: usize,
    ) -> Self {
        Self::Ollama {
            client,
            model_name,
            dim,
            degraded: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// #3822 (5-agent vote 4d3ea1c5, option A) — pinned sibling of
    /// [`Self::from_resolved`] for the `internal-only` egress posture. The pin
    /// applies to EGRESSING embed lanes ([`crate::config::embed_lane_egresses`]):
    /// the API-embed lane via `new_openai_compatible_pinned`, and the
    /// ollama+Nomic lane via `new_with_url_pinned` (#3933). `None` and the local
    /// in-process candle embedder never egress and delegate to the
    /// byte-identical-legacy [`Self::from_resolved`].
    ///
    /// # Errors
    /// Same conditions as [`Self::from_resolved`], plus a pinned-client build
    /// failure.
    pub fn from_resolved_pinned(
        resolved: &crate::config::ResolvedEmbeddings,
        tier_model: Option<crate::config::EmbeddingModel>,
        pin: Option<&crate::egress::PinnedTarget>,
    ) -> Result<Option<Self>> {
        let Some(pin) = pin else {
            return Self::from_resolved(resolved, tier_model);
        };
        if !crate::config::embed_lane_egresses(&resolved.backend, tier_model) {
            // #3933 — only an EGRESSING embed lane is gated/pinned; the local
            // in-process candle embedder (MiniLmL6V2) never opens a socket, so
            // it delegates unpinned to the byte-identical-legacy path.
            return Self::from_resolved(resolved, tier_model);
        }
        if !crate::config::is_api_embed_backend(&resolved.backend) {
            // #3933 — the ollama backend + Nomic model builds an OllamaClient to
            // the resolved URL and EGRESSES, so it must be pinned to the
            // boot-resolved addrs exactly as the API lane is, not left unpinned.
            // `embed_lane_egresses` admits a NON-API lane here ONLY for
            // `Some(NomicEmbedV15)`, so `tier_model` is Some — the else arm is
            // UNREACHABLE, and failing loud beats silently disabling the embedder.
            let Some(tier_model) = tier_model else {
                unreachable!(
                    "embed_lane_egresses admits a non-API embed lane only for Some(NomicEmbedV15) (#3933)"
                )
            };
            let client = crate::llm::OllamaClient::new_with_url_pinned(
                &resolved.url,
                NOMIC_OLLAMA_MODEL,
                &pin.host,
                &pin.addrs,
            )
            .context("failed to build pinned Ollama embed client (#3933)")?;
            return Self::for_model(tier_model, Some(Arc::new(client))).map(Some);
        }
        if tier_model.is_none() {
            return Ok(None);
        }
        if !crate::config::is_recognized_llm_backend(&resolved.backend) {
            return Err(
                crate::config::unrecognized_llm_backend_error(&resolved.backend)
                    .context("refusing to build an embedder for an unrecognized backend (#3627)"),
            );
        }
        let Some(dim) = resolved.embedding_dim else {
            anyhow::bail!(
                "embedding model {:?} (backend {:?}) has no known vector dim — pin the width with {} (env) or `[embeddings].dim` (#1598, #2626)",
                resolved.model,
                resolved.backend,
                crate::config::ENV_EMBED_DIM,
            );
        };
        let api_key = resolved.api_key().unwrap_or_default();
        let client = crate::llm::OllamaClient::new_openai_compatible_pinned(
            &resolved.url,
            &resolved.model,
            api_key,
            &pin.host,
            &pin.addrs,
        )
        .context("failed to build pinned OpenAI-compatible embed client (#3822)")?
        .with_embed_dimensions(resolved.requested_dim);
        Ok(Some(Self::new_remote(
            Arc::new(client),
            resolved.model.clone(),
            dim as usize,
        )))
    }

    /// Create an embedder for the specified model.
    ///
    /// - `MiniLmL6V2` → local candle embedder
    /// - `NomicEmbedV15` → Ollama-based (requires `ollama_client`)
    pub fn for_model(
        model: EmbeddingModel,
        ollama_client: Option<Arc<crate::llm::OllamaClient>>,
    ) -> Result<Self> {
        match model {
            EmbeddingModel::MiniLmL6V2 => Self::new_local(),
            EmbeddingModel::NomicEmbedV15 => {
                let client = ollama_client.ok_or_else(|| {
                    anyhow::anyhow!("nomic-embed-text-v1.5 requires Ollama (smart tier or above)")
                })?;
                // Ensure the embedding model is pulled
                if let Err(e) = client.ensure_embed_model(NOMIC_OLLAMA_MODEL) {
                    // #4284 — `tracing`, not `eprintln!` (see `new_local`): a CLI
                    // verb holding the stderr lock would deadlock on this write.
                    tracing::warn!(error = %e, "failed to pull nomic embed model");
                }
                Ok(Self::new_ollama(client))
            }
        }
    }

    /// Embedding vector dimensionality for this embedder.
    #[allow(dead_code)]
    pub fn dim(&self) -> usize {
        match self {
            Self::Local { .. } => MINILM_DIM,
            Self::Ollama { dim, .. } => *dim,
        }
    }

    /// Human-readable description of the active embedding model.
    /// #1598 — returns `String` (the remote variant reports its live
    /// model + dim, which may be any operator-picked API model id,
    /// not just the historical nomic default).
    #[must_use]
    pub fn model_description(&self) -> String {
        match self {
            Self::Local { .. } => "all-MiniLM-L6-v2 (384-dim, local)".to_string(),
            Self::Ollama {
                model_name, dim, ..
            } => format!("{model_name} ({dim}-dim, remote)"),
        }
    }

    /// #3063 — canonical model identifier for the capabilities surface.
    ///
    /// Reports the model the process ACTUALLY constructed, NOT the
    /// resolved-config default. The two diverge under the operator-
    /// documented "embedding-guard-gap" fallback: config resolves the
    /// nomic-768 tier preset while boot falls back to the local
    /// MiniLM-384 embedder (e.g. `AI_MEMORY_NO_CONFIG=1`, or a configured
    /// model the daemon cannot construct — see
    /// [`crate::daemon_runtime::resolve_boot_embedder_model`]). The local
    /// variant is ALWAYS `MiniLM` (the sole in-process model), so it
    /// reports the [`crate::config::EmbeddingModel::MiniLmL6V2`] HF id;
    /// the remote variant reports its operator-picked model id verbatim.
    #[must_use]
    pub fn capability_model_id(&self) -> String {
        match self {
            Self::Local { .. } => crate::config::EmbeddingModel::MiniLmL6V2
                .hf_model_id()
                .to_string(),
            Self::Ollama { model_name, .. } => model_name.clone(),
        }
    }

    /// #2168 (SEC, data-integrity) — this embedder's canonical
    /// vector-space fingerprint. Thin wrapper over
    /// [`embedding_space_fingerprint`] applied to
    /// [`Embedder::model_description`], so the receiver and a well-behaved
    /// peer on the SAME model mint the SAME fingerprint. Consumed by the
    /// federation receive gate (`sync_push` on both backends) to reject a
    /// same-dimension vector produced by a DIFFERENT embedding model /
    /// prefix scheme before it is stored verbatim into the local space.
    #[must_use]
    pub fn space_fingerprint(&self) -> String {
        embedding_space_fingerprint(&self.model_description())
    }

    /// #1598 / #1594 — true when the most recent remote embed call
    /// failed (dead endpoint, auth rejection, …). The local candle
    /// embedder never degrades at runtime (weights are mmap'd at
    /// construction). Consumed by the capabilities surface so
    /// `features.embedder_loaded` / `recall_mode_active` report the
    /// LIVE posture rather than the boot-time one.
    #[must_use]
    pub fn is_degraded(&self) -> bool {
        match self {
            Self::Local { .. } => false,
            Self::Ollama { degraded, .. } => degraded.load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    /// Generate an embedding for a single text input indexed as a
    /// corpus document. Thin alias for [`Embedder::embed_with_role`]
    /// with [`EmbedRole::Document`] — the safe default for every
    /// write/index path and for symmetric comparisons.
    pub fn embed(&self, text: &str) -> Result<Vec<f32>> {
        self.embed_with_role(text, EmbedRole::Document)
    }

    /// Generate an embedding for a text used as a search query. Thin
    /// alias for [`Embedder::embed_with_role`] with [`EmbedRole::Query`].
    /// For the asymmetric Ollama nomic backend this applies the
    /// `search_query:` task prefix so query↔document cosine is
    /// meaningful (#1520); the symmetric local MiniLM backend ignores
    /// the role.
    pub fn embed_query(&self, text: &str) -> Result<Vec<f32>> {
        self.embed_with_role(text, EmbedRole::Query)
    }

    /// v1.0.0 #2577 — [`Self::embed_query`] under a wall-clock budget.
    ///
    /// The `Local` arm ignores the budget: a candle forward is CPU-bound,
    /// bounded by [`MAX_SEQ_LEN`], and has no cancellation point. The
    /// `Ollama` (remote) arm threads the budget into the HTTP call, where
    /// dropping the in-flight future genuinely aborts the request.
    ///
    /// A budget expiry is latched as a degrade on the `degraded` flag —
    /// identical to any other embed failure — so the capabilities surface
    /// reports the remote endpoint's real posture (#1594), and it is
    /// reported to the circuit breaker so repeated stalls fast-fail
    /// instead of each paying the full budget.
    ///
    /// # Errors
    ///
    /// Propagates the embed failure, or a budget-expiry error.
    pub fn embed_query_bounded(
        &self,
        text: &str,
        budget: Option<std::time::Duration>,
    ) -> Result<Vec<f32>> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(out) = self.test_hold_intercept_one(text) {
            return out;
        }
        match self {
            Self::Local { .. } => self.embed_with_role(text, EmbedRole::Query),
            Self::Ollama {
                client,
                model_name,
                degraded,
                ..
            } => {
                let owned;
                let payload = if Self::model_requires_nomic_prefix(model_name) {
                    owned = format!("{}{}", EmbedRole::Query.nomic_prefix(), text);
                    owned.as_str()
                } else {
                    text
                };
                let result = client.embed_text_with_budget(payload, model_name, budget);
                degraded.store(result.is_err(), std::sync::atomic::Ordering::Relaxed);
                result
            }
        }
    }

    /// Generate an embedding for `text` under an explicit retrieval
    /// [`EmbedRole`]. The local candle MiniLM backend is symmetric and
    /// ignores the role; the Ollama nomic backend prepends the
    /// role-specific task-instruction prefix required by
    /// nomic-embed-text-v1.5 (#1520).
    pub fn embed_with_role(&self, text: &str, role: EmbedRole) -> Result<Vec<f32>> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(out) = self.test_hold_intercept_one(text) {
            return out;
        }
        match self {
            Self::Local {
                model,
                tokenizer,
                device,
            } => {
                // v0.7.0 #1084 — no mutex acquisition: `Arc<BertModel>`
                // is shared across threads; `BertModel::forward(&self, ...)`
                // is inference-only and safe to call concurrently
                // against the same weights. MiniLM is symmetric, so the
                // role carries no prefix here.
                Self::embed_local(model, tokenizer, device, text)
            }
            Self::Ollama {
                client,
                model_name,
                degraded,
                ..
            } => {
                let result = if Self::model_requires_nomic_prefix(model_name) {
                    let prefixed = format!("{}{}", role.nomic_prefix(), text);
                    client.embed_text(&prefixed, model_name)
                } else {
                    client.embed_text(text, model_name)
                };
                // #1598 — latch the live remote-endpoint posture for
                // the capabilities surface (#1594): a failed embed
                // marks the embedder degraded; the next success clears
                // the flag.
                degraded.store(result.is_err(), std::sync::atomic::Ordering::Relaxed);
                result
            }
        }
    }

    /// #4089 — route an embed through [`test_hold_hook`] when this is an
    /// armed test embedder; `None` for every other embedder.
    #[cfg(any(test, feature = "test-support"))]
    fn test_hold_intercept(&self, texts: &[&str]) -> Option<Result<Vec<Vec<f32>>>> {
        match self {
            Self::Ollama {
                model_name, dim, ..
            } => test_hold_hook::intercept(model_name, *dim, texts),
            Self::Local { .. } => None,
        }
    }

    /// Single-input form of [`Self::test_hold_intercept`].
    #[cfg(any(test, feature = "test-support"))]
    fn test_hold_intercept_one(&self, text: &str) -> Option<Result<Vec<f32>>> {
        self.test_hold_intercept(&[text]).map(|out| {
            out.and_then(|v| {
                v.into_iter()
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("test hold hook returned no vector"))
            })
        })
    }

    /// Whether the configured remote embed model uses nomic-style
    /// asymmetric task prefixes. Gated on the model id so a different
    /// (symmetric) embed model is never corrupted by an injected
    /// `search_document:` / `search_query:` prefix (#1520). #1598 —
    /// case-insensitive CONTAINS match on
    /// [`NOMIC_MODEL_FAMILY_NEEDLE`] so the HF-id spelling
    /// (`nomic-ai/nomic-embed-text-v1.5`) used by API backends gates
    /// the same as the Ollama tag forms.
    pub(super) fn model_requires_nomic_prefix(model_name: &str) -> bool {
        model_name
            .to_ascii_lowercase()
            .contains(NOMIC_MODEL_FAMILY_NEEDLE)
    }

    /// v0.7.0 F6 — generate an embedding and report the outcome.
    ///
    /// Combines the existing [`Embedder::embed`] call with an
    /// [`EmbedStatus`] tag so the caller (HTTP store path, MCP store
    /// path, sync ingestion, …) can surface a structured signal on the
    /// response when the embedder skipped or errored. Behaviour:
    ///
    /// * Empty input → `(None, Skipped("empty content"))`
    /// * Input larger than [`EMBED_MAX_BYTES`] → `(None, Skipped(reason))`
    /// * Embedder errors → `(None, Failed(reason))`
    /// * Otherwise → `(Some(vec), Indexed)`
    ///
    /// Callers that don't care about the status keep using
    /// [`Embedder::embed`]; this is the new opt-in API.
    pub fn embed_with_status(&self, text: &str) -> (Option<Vec<f32>>, EmbedStatus) {
        embed_document_with_status(self, text)
    }

    fn embed_local(
        model: &BertModel,
        tokenizer: &Tokenizer,
        device: &Device,
        text: &str,
    ) -> Result<Vec<f32>> {
        let encoding = tokenizer
            .encode(text, true)
            .map_err(|e| anyhow::anyhow!("tokenisation failed: {e}"))?;

        let input_ids = encoding.get_ids();
        let attention_mask = encoding.get_attention_mask();
        let token_type_ids = encoding.get_type_ids();
        let seq_len = input_ids.len();

        let input_ids = Tensor::new(input_ids, device)?.reshape((1, seq_len))?;
        let attention_mask_tensor = Tensor::new(attention_mask, device)?.reshape((1, seq_len))?;
        let token_type_ids = Tensor::new(token_type_ids, device)?.reshape((1, seq_len))?;

        let hidden = model
            .forward(&input_ids, &token_type_ids, Some(&attention_mask_tensor))
            .context("model forward pass failed")?;

        let mask = attention_mask_tensor
            .unsqueeze(2)?
            .to_dtype(candle_core::DType::F32)?
            .broadcast_as(hidden.shape())?;
        let masked = hidden.mul(&mask)?;
        let summed = masked.sum(1)?;
        let count = mask.sum(1)?.clamp(1e-9, f64::MAX)?;
        let pooled = summed.div(&count)?;

        let norm = pooled
            .sqr()?
            .sum_keepdim(1)?
            .sqrt()?
            .clamp(1e-12, f64::MAX)?;
        let normalised = pooled.broadcast_div(&norm)?;

        let embedding: Vec<f32> = normalised.squeeze(0)?.to_vec1()?;
        Ok(embedding)
    }

    /// Generate embeddings for multiple texts in one call.
    ///
    /// PERF-5 (FX-C4-batch2, 2026-05-26): true batched forward
    /// instead of the prior `texts.iter().map(|t| self.embed(t))`
    /// fan-out. The Local arm tokenises every input, pads to the
    /// batch's max sequence length, stacks to a (B, L) tensor, and
    /// runs `BertModel::forward` ONCE per batch — Candle's
    /// per-call overhead dominates B=1 calls, so a true batch of 32
    /// inputs is ~10-20× faster than 32 sequential calls. The
    /// Ollama arm continues to dispatch one POST per text (the
    /// vendor wire shape for batched `/api/embed` differs across
    /// Ollama versions and a wire-version probe would add the same
    /// per-call latency we are saving; keep the per-text loop here
    /// while a `LlmClient`-side batched-embed API is staged).
    ///
    /// Callers: `multistep_ingest`, `atomisation`, the periodic
    /// embedding-backfill sweep (`AI_MEMORY_EMBED_BACKFILL_BATCH`).
    #[allow(dead_code)]
    pub fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        #[cfg(any(test, feature = "test-support"))]
        if let Some(out) = self.test_hold_intercept(texts) {
            return out;
        }
        match self {
            Self::Local {
                model,
                tokenizer,
                device,
            } => Self::embed_local_batch(model, tokenizer, device, texts),
            // Remote arm (#1603): delegate to the client's batched
            // embed — OpenAI-compatible providers get ONE `/embeddings`
            // POST per sub-batch (`input: [...]` wire shape) instead of
            // the pre-#1603 per-text loop that drained an API-backed
            // backfill at ~20 rows/min; Ollama-native keeps its
            // per-text loop inside `embed_texts` until its batched wire
            // contract is pinned. Documents get the nomic task prefix
            // exactly as the single-text path applies it (#1520), gated
            // on the model id.
            Self::Ollama {
                client,
                model_name,
                degraded,
                ..
            } => {
                let result = if Self::model_requires_nomic_prefix(model_name) {
                    let prefixed: Vec<String> = texts
                        .iter()
                        .map(|t| format!("{}{}", EmbedRole::Document.nomic_prefix(), t))
                        .collect();
                    let refs: Vec<&str> = prefixed.iter().map(String::as_str).collect();
                    client.embed_texts(&refs, model_name)
                } else {
                    client.embed_texts(texts, model_name)
                };
                // #1598/#1594 — latch the live remote-endpoint posture,
                // same as the single-text path.
                degraded.store(result.is_err(), std::sync::atomic::Ordering::Relaxed);
                result
            }
        }
    }

    /// PERF-5 — batched local forward. Tokenise → pad to max-seq →
    /// stack → single forward → slice per-row output.
    fn embed_local_batch(
        model: &BertModel,
        tokenizer: &Tokenizer,
        device: &Device,
        texts: &[&str],
    ) -> Result<Vec<Vec<f32>>> {
        // Tokenise every input. `encode_batch` exists on the
        // tokenizers crate, but the project may pin a version that
        // requires `Vec<&str>` shape — build the vector explicitly.
        let inputs: Vec<&str> = texts.to_vec();
        let encodings = tokenizer
            .encode_batch(inputs, true)
            .map_err(|e| anyhow::anyhow!("tokenisation batch failed: {e}"))?;

        // Find max seq len across the batch.
        let max_len = encodings
            .iter()
            .map(tokenizers::Encoding::len)
            .max()
            .unwrap_or(0);
        if max_len == 0 {
            // Every input was empty after tokenisation; return one
            // empty embedding per slot.
            return Ok(texts.iter().map(|_| Vec::new()).collect());
        }

        let batch_size = encodings.len();

        // Pad each sequence to max_len with 0 (PAD token id is
        // typically 0 for BERT family; the attention mask zeros
        // out padded positions so the value is irrelevant for the
        // mean-pool).
        let mut input_ids_flat = Vec::with_capacity(batch_size * max_len);
        let mut attention_mask_flat = Vec::with_capacity(batch_size * max_len);
        let mut token_type_ids_flat = Vec::with_capacity(batch_size * max_len);
        for enc in &encodings {
            let ids = enc.get_ids();
            let mask = enc.get_attention_mask();
            let tt = enc.get_type_ids();
            let len = ids.len();
            input_ids_flat.extend_from_slice(ids);
            attention_mask_flat.extend_from_slice(mask);
            token_type_ids_flat.extend_from_slice(tt);
            // Pad up.
            for _ in len..max_len {
                input_ids_flat.push(0);
                attention_mask_flat.push(0);
                token_type_ids_flat.push(0);
            }
        }

        let input_ids =
            Tensor::new(input_ids_flat.as_slice(), device)?.reshape((batch_size, max_len))?;
        let attention_mask_tensor =
            Tensor::new(attention_mask_flat.as_slice(), device)?.reshape((batch_size, max_len))?;
        let token_type_ids =
            Tensor::new(token_type_ids_flat.as_slice(), device)?.reshape((batch_size, max_len))?;

        let hidden = model
            .forward(&input_ids, &token_type_ids, Some(&attention_mask_tensor))
            .context("model forward pass (batched) failed")?;

        // Mean-pool along seq dim with attention mask.
        let mask = attention_mask_tensor
            .unsqueeze(2)?
            .to_dtype(candle_core::DType::F32)?
            .broadcast_as(hidden.shape())?;
        let masked = hidden.mul(&mask)?;
        let summed = masked.sum(1)?;
        let count = mask.sum(1)?.clamp(1e-9, f64::MAX)?;
        let pooled = summed.div(&count)?;

        let norm = pooled
            .sqr()?
            .sum_keepdim(1)?
            .sqrt()?
            .clamp(1e-12, f64::MAX)?;
        let normalised = pooled.broadcast_div(&norm)?;

        // Slice out per-row embeddings.
        let mut out: Vec<Vec<f32>> = Vec::with_capacity(batch_size);
        for i in 0..batch_size {
            let row: Vec<f32> = normalised.get(i)?.to_vec1()?;
            out.push(row);
        }
        Ok(out)
    }
}
