// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Single/batched embedding calls, embed-model pull, and contradiction detection.

use super::{
    BRIDGE_GENERATE_BUDGET, BRIDGE_PULL_BUDGET, CIRCUIT_BREAKER_COOLDOWN, CONTRADICTION_PROMPT,
    EMBED_BATCH_MAX_BYTES, EMBED_BATCH_MAX_INPUTS, ERR_CONTRADICTION_UNCLASSIFIABLE,
    GENERATE_TIMEOUT, LlmProvider, OPENAI_COMPAT_EMBEDDINGS_PATH, OllamaClient, PULL_TIMEOUT,
    ProviderFailure, block_on_local_bounded, bridge_embed_batch_budget, embedding_floats,
    ollama_tags_url, parse_contradiction_verdict, parse_openai_embeddings_batch, read_capped_json,
    shares_subject_token,
};
use anyhow::{Context, Result, anyhow};
use serde_json::{Value, json};

impl OllamaClient {
    /// Generate an embedding vector via Ollama's /api/embed endpoint.
    ///
    /// Used for nomic-embed-text-v1.5 on smart/autonomous tiers.
    ///
    /// v0.7.0 F6 — like [`OllamaClient::generate`], this call is guarded
    /// by the same circuit breaker so a dead ollama endpoint doesn't
    /// block every store/recall path on a per-call timeout.
    pub fn embed_text(&self, text: &str, embed_model: &str) -> Result<Vec<f32>> {
        block_on_local_bounded(BRIDGE_GENERATE_BUDGET, || {
            self.embed_text_async(text, embed_model)
        })?
    }

    /// PERF-9 (v0.7.0 FX-C1) — async variant of [`Self::embed_text`].
    /// Production callers (HTTP handlers, daemon) should prefer this
    /// over the sync wrapper.
    ///
    /// # Errors
    ///
    /// Returns an error when the circuit breaker is open, the
    /// governance gate refuses the outbound, the HTTP send fails, the
    /// response is non-2xx, the body is not valid JSON, the
    /// expected `embeddings[0]` (Ollama) /
    /// `data[0].embedding` (OpenAI-compatible) field is missing, the
    /// vector holds a non-numeric element or a number that does not fit
    /// a finite `f32` (#4341; the whole vector is refused), or the parsed
    /// embedding vector is empty. Every malformed-envelope refusal counts
    /// once toward the circuit breaker.
    pub async fn embed_text_async(&self, text: &str, embed_model: &str) -> Result<Vec<f32>> {
        if self.breaker_is_open() {
            return Err(anyhow!(
                "Failed to send embed request: circuit breaker open \
                 (last failure within {}s); LLM at {} is not responding",
                CIRCUIT_BREAKER_COOLDOWN.as_secs(),
                self.provider.safe_name(),
            ));
        }
        self.check_outbound()?;

        let (url, payload, bearer): (String, Value, Option<&str>) = match &self.provider {
            // #1595 — `"truncate": true` makes Ollama clip an
            // over-context-length input to the model's window instead
            // of failing the call with `{"error":"the input length
            // exceeds the context length"}` (a 4xx that poisoned whole
            // backfill chunks pre-fix). A truncated-tail embedding of a
            // long document is strictly better than no embedding at
            // all; the client-side `EMBED_MAX_BYTES` guard still caps
            // pathological inputs before they are sent.
            LlmProvider::Ollama => (
                format!("{}/api/embed", self.base_url),
                json!({"model": embed_model, "input": text, "truncate": true}),
                None,
            ),
            // #1598 (fleet follow-up) — when the operator declared an
            // explicit `[embeddings].dim`, request it on the wire:
            // Matryoshka-capable models (gemini-embedding-2,
            // text-embedding-3-*) truncate server-side, which keeps
            // pgvector `vector(768)` fleet schemas + ANN indexes
            // (<=2000-dim limit) usable with high-dim API models.
            LlmProvider::OpenAiCompatible { api_key } => (
                format!("{}{}", self.base_url, OPENAI_COMPAT_EMBEDDINGS_PATH),
                match self.embed_dimensions {
                    Some(dims) => {
                        json!({"model": embed_model, "input": text, "dimensions": dims})
                    }
                    None => json!({"model": embed_model, "input": text}),
                },
                Some(api_key.as_str()),
            ),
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
                return Err(self
                    .provider
                    .transport_error(&e)
                    .context("Failed to send embed request"));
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
                return Err(self
                    .provider
                    .parse_error(e, "Failed to parse embed response"));
            }
        };

        let embedding_array = match &self.provider {
            LlmProvider::Ollama => body["embeddings"]
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(|v| v.as_array())
                .ok_or_else(|| {
                    self.note_failure();
                    self.provider
                        .invalid_response("Missing 'embeddings[0]' in Ollama embed response")
                })?,
            LlmProvider::OpenAiCompatible { .. } => {
                body["data"][0]["embedding"].as_array().ok_or_else(|| {
                    self.note_failure();
                    self.provider.invalid_response(
                        "Missing 'data[0].embedding' in OpenAI-compatible embed response",
                    )
                })?
            }
        };

        // #4341 — a malformed vector is an invalid envelope: error and count
        // it toward the breaker, never return a short / non-finite success.
        let Some(floats) = embedding_floats(embedding_array) else {
            self.note_failure();
            return Err(self
                .provider
                .invalid_response("Non-numeric or non-finite element in embed response"));
        };
        if floats.is_empty() {
            self.note_failure();
            return Err(anyhow!("Empty embedding returned from LLM"));
        }

        self.note_success();
        Ok(floats)
    }

    /// #1603 — generate embeddings for MANY texts, batching the wire
    /// where the provider supports it. Sync wrapper over
    /// [`Self::embed_texts_async`] (same `block_on_local_bounded` discipline as
    /// [`Self::embed_text`]).
    ///
    /// # Errors
    ///
    /// Propagates the first per-request error (see
    /// [`Self::embed_texts_async`]).
    pub fn embed_texts(&self, texts: &[&str], embed_model: &str) -> Result<Vec<Vec<f32>>> {
        block_on_local_bounded(bridge_embed_batch_budget(texts.len()), || {
            self.embed_texts_async(texts, embed_model)
        })?
    }

    /// #1603 — async batched embed. Provider behaviour:
    ///
    /// * **OpenAI-compatible** — the `/embeddings` wire shape natively
    ///   accepts `"input": [array of strings]`, so the inputs are sent
    ///   in sub-batches of at most `EMBED_BATCH_MAX_INPUTS` texts /
    ///   `EMBED_BATCH_MAX_BYTES` total bytes per request (one POST
    ///   per sub-batch instead of one POST per text — the pre-#1603
    ///   per-row loop drained an API-backed backfill at ~20 rows/min).
    ///   On a batch-level error the sub-batch falls back to per-text
    ///   requests so one rejected input (e.g. an over-context row the
    ///   vendor 4xxes) cannot poison its whole sub-batch — the same
    ///   isolation posture as the #1595 backfill fallback.
    /// * **Ollama (native)** — per-text loop preserved verbatim: the
    ///   batched `/api/embed` wire shape differs across the pinned
    ///   Ollama versions (the PERF-5 deferral), so batching is staged
    ///   behind the OpenAI-compatible arm only.
    ///
    /// Output order matches input order. The OpenAI-compatible parse
    /// honours the response `data[*].index` field when present
    /// (providers may reorder) and falls back to positional order.
    ///
    /// # Errors
    ///
    /// Returns an error when the circuit breaker is open, the
    /// governance gate refuses the outbound, a request fails after the
    /// per-text fallback, the response shape is missing
    /// `data[*].embedding`, or the vector count does not match the
    /// input count.
    pub async fn embed_texts_async(
        &self,
        texts: &[&str],
        embed_model: &str,
    ) -> Result<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        if matches!(self.provider, LlmProvider::Ollama) {
            let mut out = Vec::with_capacity(texts.len());
            for t in texts {
                out.push(self.embed_text_async(t, embed_model).await?);
            }
            return Ok(out);
        }

        let mut out: Vec<Vec<f32>> = Vec::with_capacity(texts.len());
        let mut start = 0usize;
        while start < texts.len() {
            // Greedy sub-batch: cap by input count AND total bytes so a
            // batch of EMBED_MAX_BYTES-sized rows cannot compose a
            // multi-megabyte request the vendor rejects outright.
            let mut end = start;
            let mut bytes = 0usize;
            while end < texts.len()
                && (end - start) < EMBED_BATCH_MAX_INPUTS
                && (end == start || bytes + texts[end].len() <= EMBED_BATCH_MAX_BYTES)
            {
                bytes += texts[end].len();
                end += 1;
            }
            let chunk = &texts[start..end];
            match self.embed_texts_one_request(chunk, embed_model).await {
                Ok(vecs) => out.extend(vecs),
                Err(batch_err) => {
                    // Per-text fallback isolates a poison input; if a
                    // text still fails individually, propagate THAT
                    // error (more precise than the batch-level one).
                    tracing::warn!(
                        "batched embed of {} text(s) failed ({batch_err:#}); \
                         falling back to per-text requests",
                        chunk.len()
                    );
                    for t in chunk {
                        out.push(self.embed_text_async(t, embed_model).await?);
                    }
                }
            }
            start = end;
        }
        Ok(out)
    }

    /// One OpenAI-compatible `/embeddings` POST carrying every text in
    /// `chunk` as the `input` array. Internal helper for
    /// [`Self::embed_texts_async`] — callers must have provider
    /// `OpenAiCompatible`.
    pub(super) async fn embed_texts_one_request(
        &self,
        chunk: &[&str],
        embed_model: &str,
    ) -> Result<Vec<Vec<f32>>> {
        if self.breaker_is_open() {
            return Err(anyhow!(
                "Failed to send embed request: circuit breaker open \
                 (last failure within {}s); LLM at {} is not responding",
                CIRCUIT_BREAKER_COOLDOWN.as_secs(),
                self.provider.safe_name(),
            ));
        }
        self.check_outbound()?;

        let LlmProvider::OpenAiCompatible { api_key } = &self.provider else {
            return Err(anyhow!(
                "embed_texts_one_request requires an OpenAI-compatible provider"
            ));
        };

        // Same Matryoshka `dimensions` pass-through as the single-text
        // path (#1598): an explicit `[embeddings].dim` rides every
        // batched request too, keeping vector(768) fleet schemas valid.
        let payload = match self.embed_dimensions {
            Some(dims) => {
                json!({"model": embed_model, "input": chunk, "dimensions": dims})
            }
            None => json!({"model": embed_model, "input": chunk}),
        };

        let resp = match self
            .client
            .post(format!(
                "{}{}",
                self.base_url, OPENAI_COMPAT_EMBEDDINGS_PATH
            ))
            .timeout(GENERATE_TIMEOUT)
            .json(&payload)
            .bearer_auth(api_key)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                self.note_failure();
                return Err(self
                    .provider
                    .transport_error(&e)
                    .context("Failed to send embed request"));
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
                return Err(self
                    .provider
                    .parse_error(e, "Failed to parse embed response"));
            }
        };

        // #4341 — a malformed batch envelope counts toward the breaker
        // exactly once, and keeps the parser's structural cause (which
        // element / index failed; never provider body text) under the
        // sanitized `invalid_response` classification (ERRORS-15).
        let parsed = parse_openai_embeddings_batch(&body, chunk.len()).map_err(|cause| {
            self.note_failure();
            cause.context(self.provider.failure(ProviderFailure::InvalidResponse))
        })?;
        self.note_success();
        Ok(parsed)
    }

    /// Ensure an embedding model is available.
    ///
    /// - Ollama: lists `/api/tags`, pulls via `/api/pull` if missing.
    /// - OpenAI-compatible: **no-op** — vendor-side concern (operator
    ///   confirms model availability on their plan).
    pub fn ensure_embed_model(&self, model: &str) -> Result<()> {
        block_on_local_bounded(BRIDGE_PULL_BUDGET, || self.ensure_embed_model_async(model))?
    }

    /// PERF-9 (v0.7.0 FX-C1) — async variant of [`Self::ensure_embed_model`].
    ///
    /// # Errors
    ///
    /// Returns an error if the `/api/tags` listing fails, the JSON
    /// parse fails, the pull client cannot be built, or the
    /// `/api/pull` request fails (network or non-2xx response).
    pub async fn ensure_embed_model_async(&self, model: &str) -> Result<()> {
        if matches!(self.provider, LlmProvider::OpenAiCompatible { .. }) {
            return Ok(());
        }
        let url = ollama_tags_url(&self.base_url);
        let resp = self
            .client
            .get(&url)
            .timeout(std::time::Duration::from_secs(10))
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
                name == model
                    || name.starts_with(&format!("{model}:"))
                    || model == name.split(':').next().unwrap_or("")
            })
        });

        if model_exists {
            return Ok(());
        }

        tracing::info!("Pulling Ollama embedding model '{}'...", model);
        let pull_url = format!("{}/api/pull", self.base_url);
        // #4193 / #3822 — reuse this client (posture policy + pin), see
        // `ensure_model_async`; the per-request timeout overrides the client's.
        let resp = self
            .client
            .post(&pull_url)
            .timeout(PULL_TIMEOUT)
            .json(&json!({ "name": model }))
            .send()
            .await
            .map_err(|e| {
                self.provider
                    .transport_error(&e)
                    .context("Failed to pull embedding model from Ollama")
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            return Err(self.provider.http_error(status));
        }

        tracing::info!("Embedding model '{}' pulled successfully", model);
        Ok(())
    }

    /// Returns true if two memory contents contradict each other.
    pub fn detect_contradiction(&self, mem_a: &str, mem_b: &str) -> Result<bool> {
        block_on_local_bounded(BRIDGE_GENERATE_BUDGET, || {
            self.detect_contradiction_async(mem_a, mem_b)
        })?
    }

    /// PERF-9 (v0.7.0 FX-C1) — async variant of
    /// [`Self::detect_contradiction`].
    ///
    /// # Errors
    ///
    /// Propagates any error from the underlying [`Self::generate_async`]
    /// call.
    pub async fn detect_contradiction_async(&self, mem_a: &str, mem_b: &str) -> Result<bool> {
        // F-L1 — deterministic subject-overlap pre-check GATES the LLM call.
        // If the two statements share no meaningful subject token they cannot
        // contradict each other, so short-circuit to `false` WITHOUT paying
        // (or trusting) an LLM round-trip. This is the load-bearing,
        // model-strength-independent guard against a weak local model
        // fabricating a `contradicts` edge on a different-subject pair.
        if !shares_subject_token(mem_a, mem_b) {
            return Ok(false);
        }

        let prompt = CONTRADICTION_PROMPT
            .replace("{a}", mem_a)
            .replace("{b}", mem_b);

        let response = self.generate_async(&prompt, None).await?;
        // #8945 — only an unambiguous yes or no is a verdict; anything else
        // is an error, never a silent `false` ("no contradiction").
        parse_contradiction_verdict(&response).ok_or_else(|| {
            self.provider
                .invalid_response(ERR_CONTRADICTION_UNCLASSIFIABLE)
        })
    }
}
