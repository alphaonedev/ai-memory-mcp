// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl CrossEncoder {
    /// Create a new lexical cross-encoder (no model download required).
    ///
    /// This is the "originally lexical" path — the operator either
    /// chose keyword-/semantic-tier (no cross-encoder reranking) or
    /// explicitly opted into the lexical variant. Use
    /// [`Self::new_neural`] to attempt the neural path with
    /// fall-back-to-lexical semantics.
    pub fn new() -> Self {
        Self::Lexical { degraded: false }
    }

    /// Create a neural cross-encoder by downloading ms-marco-MiniLM-L-6-v2.
    ///
    /// Falls back to lexical if download or loading fails. The
    /// fallback is marked `degraded: true` so the recall response
    /// surfaces `reranker_used = "degraded_lexical"` per R3-S2 — an
    /// in-band signal that v0.7.0 promises but pre-R3 only emitted
    /// as a `tracing::warn!` (a tracing-event-only fallback is not
    /// the same as a per-response field operators can branch on).
    ///
    /// v0.6.3.1 (P3, G8): when the neural path fails (e.g. HF Hub
    /// unreachable, model checksum mismatch), emit a structured tracing
    /// event `reranker.fallback` so operators see the silent
    /// neural→lexical degrade. The eprintln remains for backward-compat
    /// startup logs.
    pub fn new_neural() -> Self {
        Self::degrade_on_err(Self::load_neural())
    }

    /// #9509/#9515 - the neural encoder built from the staged offline cache
    /// ONLY (the `$HF_HOME/hub` resolver of
    /// [`Self::load_cross_encoder_from_fallback`]). No network branch exists
    /// here, whatever the environment holds, so a test that needs the real
    /// model can never fetch it; a missing cache is the named offline error,
    /// never a silent lexical fallback. Hidden from the docs: it exists for
    /// the test suites.
    ///
    /// # Errors
    /// The offline cache-miss error, or a model build error.
    #[doc(hidden)]
    pub fn new_neural_staged() -> Result<Self> {
        Self::load_neural_from(Self::load_cross_encoder_from_fallback()?)
    }

    /// #9509/#9515 - [`Self::new_neural`] against the hf-hub cache rooted at
    /// `hub` only: never the network and never the environment, so a test
    /// over an empty `hub` has exactly one outcome (the degraded lexical
    /// encoder, through the same degrade path as `new_neural`). Hidden from
    /// the docs: it exists for the test suites.
    #[doc(hidden)]
    #[must_use]
    pub fn new_neural_in(hub: &std::path::Path) -> Self {
        let repo_dir = crate::embeddings::Embedder::hf_repo_dir(hub, CROSS_ENCODER_MODEL_ID);
        let files = Self::first_complete_snapshot(&repo_dir).ok_or_else(|| {
            anyhow::anyhow!(
                "cross-encoder model files not found in pre-stage dir: {}",
                repo_dir.display()
            )
        });
        Self::degrade_on_err(files.and_then(Self::load_neural_from))
    }

    /// The one neural-to-lexical degrade of every neural constructor: a
    /// load error becomes `Lexical { degraded: true }`, logged as the
    /// structured `reranker.fallback` event.
    pub(super) fn degrade_on_err(loaded: Result<Self>) -> Self {
        match loaded {
            Ok(ce) => ce,
            Err(e) => {
                tracing::warn!(
                    target: "reranker.fallback",
                    from = "neural",
                    to = "lexical",
                    reason = %e,
                    "cross-encoder fell back to lexical: neural init failed"
                );
                eprintln!("ai-memory: neural cross-encoder failed ({e}), using lexical fallback");
                Self::Lexical { degraded: true }
            }
        }
    }

    /// v1.0.0 #2576 — pay the cross-encoder's first-forward cost HERE
    /// instead of on the first user recall.
    ///
    /// The encoder is constructed at boot ("neural cross-encoder ready"),
    /// but construction only mmaps the safetensors; the FIRST forward pass
    /// is what faults the weight pages in and selects the gemm kernels for
    /// the batch shape. Measured on the #2576 corpus that made the first
    /// autonomous recall ~6.1 s against a ~1.3 s warm p50 — a 4-5x cold
    /// cliff paid by whichever caller happened to arrive first.
    ///
    /// Runs one tiny synthetic `[1, L]` forward over throwaway text. It
    /// also populates the `batch_tokenizer` `OnceLock`, so the first real
    /// recall pays neither the tokenizer build nor the cold forward.
    ///
    /// **Never call this on a request thread, and never let it gate a
    /// readiness signal** — on MCP stdio a multi-second inline warm-up
    /// before `initialize` answers would be strictly worse than one slow
    /// recall (a host that times out leaves the operator with no substrate
    /// at all). Both production call sites dispatch it onto a detached
    /// background thread.
    ///
    /// A no-op on the lexical variant. Failures are logged at debug and
    /// swallowed: warm-up is an optimisation, and a warm-up that could
    /// break recall would be a worse defect than the latency it removes.
    pub fn warm_up(&self) {
        let Self::Neural { .. } = self else {
            return;
        };
        let started = std::time::Instant::now();
        // One representative pair. Content length is irrelevant to the
        // kernels selected (BatchLongest pads to the batch, not to
        // max_seq), so a short synthetic pair is sufficient to fault in
        // the weights and warm the gemm path.
        let scores = self.pair_scores(
            "warm up query",
            &[(
                Memory {
                    title: "warm up".to_string(),
                    content: "cross encoder warm up document".to_string(),
                    ..Memory::default()
                },
                0.0,
            )],
        );
        tracing::debug!(
            target: "reranker.warmup",
            elapsed_ms = started.elapsed().as_millis() as u64,
            scored = scores.len(),
            "cross-encoder warm-up forward complete"
        );
    }

    /// #2086 (unlock condition (i) named by #1867/#1969) — resolve the
    /// cross-encoder's config/tokenizer/weights, honoring the substrate-wide
    /// offline guard ([`crate::embeddings::Embedder::remote_fetch_disabled`],
    /// `AI_MEMORY_EMBED_OFFLINE`/`HF_HUB_OFFLINE`).
    ///
    /// **Offline mode:** resolve from the hf-hub repo cache dir via a plain
    /// filesystem existence check — no hf-hub API, no network — mirroring
    /// [`crate::embeddings::Embedder::load_from_fallback`]'s pattern. #2114:
    /// the resolver scans EVERY `snapshots/*` leaf under the repo dir (not just
    /// the hand-staged `snapshots/main`), so a cache populated by an earlier
    /// online run — which hf-hub writes under `snapshots/<commit-hash>/` — is
    /// resolved as well as the air-gap hand-stage. No complete leaf found bails
    /// LOUD with an actionable message naming the repo dir + model id (no
    /// silent network attempt); `new_neural` then surfaces
    /// `reranker_used = "degraded_lexical"`.
    ///
    /// **Online mode:** unconditional hf-hub network fetch, byte-identical
    /// to the pre-#2086 behavior.
    pub(super) fn resolve_cross_encoder_files()
    -> Result<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)> {
        if crate::embeddings::Embedder::remote_fetch_disabled() {
            return Self::load_cross_encoder_from_fallback();
        }
        let api = Api::new().context("failed to init HuggingFace Hub API")?;
        let repo = api.repo(Repo::new(
            CROSS_ENCODER_MODEL_ID.to_string(),
            RepoType::Model,
        ));
        Ok((
            repo.get(crate::embeddings::HF_CONFIG_FILE)
                .context("failed to download config.json")?,
            repo.get(crate::embeddings::HF_TOKENIZER_FILE)
                .context("failed to download tokenizer.json")?,
            repo.get(crate::embeddings::HF_WEIGHTS_FILE)
                .context("failed to download model.safetensors")?,
        ))
    }

    /// #2086 — pure offline (cache-dir-only) assembly of the three
    /// cross-encoder file paths under the hf-hub repo cache dir. Bails LOUD
    /// naming the repo dir + the model id when no complete snapshot leaf is
    /// found — never a silent network attempt, never a silent lexical fallback
    /// (the caller, [`Self::resolve_cross_encoder_files`], only reaches this
    /// function when the offline knob is already set).
    ///
    /// #2114: resolves BOTH the hand-staged air-gap layout (`snapshots/main`)
    /// AND a cache populated by an earlier online `hf-hub` fetch
    /// (`snapshots/<commit-hash>`) by scanning every `snapshots/*` leaf under
    /// the repo dir, so the documented "ran online once, now offline" path no
    /// longer silently degrades to lexical.
    ///
    /// #9509: the repo dir is `models--cross-encoder--ms-marco-MiniLM-L-6-v2`
    /// under [`crate::embeddings::Embedder::hf_hub_root`], the resolver the
    /// embedder uses: `$HF_HOME/hub` when `HF_HOME` is set (the job-private
    /// home of the CI legs, vote D2-1/D2-3), else
    /// `$HOME/.cache/huggingface/hub`. A loader that read `HOME` alone would
    /// miss the staged cache or load the runner user's own one.
    ///
    /// **Pre-stage recipe for air-gapped operators / image builds** (with
    /// `HF_HOME` unset; under `HF_HOME` the hub is `$HF_HOME/hub`):
    ///
    /// ```text
    /// mkdir -p "$HOME/.cache/huggingface/hub/models--cross-encoder--ms-marco-MiniLM-L-6-v2/snapshots/main"
    /// cd "$HOME/.cache/huggingface/hub/models--cross-encoder--ms-marco-MiniLM-L-6-v2/snapshots/main"
    /// # From a networked host (or the vendor artifact mirror), download the
    /// # three cross-encoder/ms-marco-MiniLM-L-6-v2 files by name into this
    /// # directory: config.json, tokenizer.json, model.safetensors.
    /// ```
    pub(super) fn load_cross_encoder_from_fallback()
    -> Result<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)> {
        let repo_dir = crate::embeddings::Embedder::hf_repo_dir(
            &crate::embeddings::Embedder::hf_hub_root(),
            CROSS_ENCODER_MODEL_ID,
        );
        if let Some(files) = Self::first_complete_snapshot(&repo_dir) {
            return Ok(files);
        }
        anyhow::bail!(
            "offline (AI_MEMORY_EMBED_OFFLINE/HF_HUB_OFFLINE): cross-encoder model \
             files not found in pre-stage dir: {}. Pre-stage {CROSS_ENCODER_MODEL_ID}'s \
             config.json/tokenizer.json/model.safetensors under a snapshots/ leaf there \
             for air-gapped neural reranking, or unset the offline knob to allow a network \
             fetch (falls back to lexical reranking in the meantime).",
            repo_dir.display()
        )
    }

    /// #2114 — scan `<repo>/snapshots/*` for the first leaf carrying all three
    /// cross-encoder artifacts. Preference order (a cache may legitimately hold
    /// several snapshot leaves): the `refs/main`-pointed commit leaf (what an
    /// online `hf-hub` fetch resolves), then the hand-staged `snapshots/main`
    /// leaf, then any other complete leaf (sorted for determinism). Returns
    /// `None` when no leaf holds the full artifact set.
    pub(super) fn first_complete_snapshot(
        repo_dir: &std::path::Path,
    ) -> Option<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)> {
        let snapshots = repo_dir.join("snapshots");
        let mut candidates: Vec<std::path::PathBuf> = Vec::new();
        // 1. The ref-pointed commit leaf (online hf-hub layout): `refs/main`
        //    holds the commit hash naming the `snapshots/<hash>/` leaf.
        //    #9509: only a one-component alphanumeric commit counts, so a
        //    blank or traversing ref never names a dir outside `snapshots/`.
        if let Some(commit) = crate::embeddings::Embedder::ref_main_commit(repo_dir) {
            candidates.push(snapshots.join(commit));
        }
        // 2. The hand-staged air-gap leaf.
        candidates.push(snapshots.join("main"));
        // 3. Every other snapshot leaf, sorted for a deterministic pick.
        if let Ok(entries) = std::fs::read_dir(&snapshots) {
            let mut rest: Vec<std::path::PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect();
            rest.sort();
            candidates.extend(rest);
        }
        candidates.into_iter().find_map(|dir| {
            let config = dir.join(crate::embeddings::HF_CONFIG_FILE);
            let tokenizer = dir.join(crate::embeddings::HF_TOKENIZER_FILE);
            let weights = dir.join(crate::embeddings::HF_WEIGHTS_FILE);
            (config.exists() && tokenizer.exists() && weights.exists())
                .then_some((config, tokenizer, weights))
        })
    }

    fn load_neural() -> Result<Self> {
        Self::load_neural_from(Self::resolve_cross_encoder_files()?)
    }

    /// Score a single (query, document) pair.
    ///
    /// Returns a relevance score in `0.0..=1.0`.
    pub fn score(&self, query: &str, title: &str, content: &str) -> f32 {
        match self {
            Self::Lexical { .. } => lexical_score(query, title, content),
            Self::Neural {
                model,
                tokenizer,
                classifier_weight,
                classifier_bias,
                device,
                ..
            } => {
                // v0.7.0 #1084 — no mutex acquisition: `Arc<BertModel>`
                // shared across threads; `BertModel::forward(&self, ...)`
                // is inference-only and safe to call concurrently.
                match Self::neural_score(
                    model,
                    tokenizer,
                    classifier_weight,
                    classifier_bias,
                    device,
                    query,
                    title,
                    content,
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(
                            "neural cross-encoder score failed: {e}, using lexical fallback"
                        );
                        lexical_score(query, title, content)
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn neural_score(
        model: &BertModel,
        tokenizer: &Tokenizer,
        classifier_weight: &Tensor,
        classifier_bias: &Tensor,
        device: &Device,
        query: &str,
        title: &str,
        content: &str,
    ) -> Result<f32> {
        // Cross-encoder input: "[CLS] query [SEP] title content [SEP]"
        let document = crate::embeddings::embedding_document(title, content);

        let encoding = tokenizer
            .encode((query, document.as_str()), true)
            .map_err(|e| anyhow::anyhow!("cross-encoder tokenization failed: {e}"))?;

        let input_ids = encoding.get_ids();
        let attention_mask = encoding.get_attention_mask();
        let token_type_ids = encoding.get_type_ids();
        let seq_len = input_ids.len();

        let input_ids = Tensor::new(input_ids, device)?.reshape((1, seq_len))?;
        let attention_mask = Tensor::new(attention_mask, device)?.reshape((1, seq_len))?;
        let token_type_ids = Tensor::new(token_type_ids, device)?.reshape((1, seq_len))?;

        // Forward pass through BERT → [1, seq_len, 384]
        let hidden = model.forward(&input_ids, &token_type_ids, Some(&attention_mask))?;

        // Take [CLS] token (first token) → [1, 384]
        let cls = hidden.narrow(1, 0, 1)?.squeeze(1)?;

        // Classification head: logit = cls @ weight^T + bias → [1, 1]
        let logit = cls
            .matmul(&classifier_weight.t()?)?
            .broadcast_add(classifier_bias)?;

        // Extract scalar logit and apply sigmoid to get [0, 1] score
        let logit_val: f32 = logit.squeeze(0)?.squeeze(0)?.to_scalar()?;
        let score = 1.0 / (1.0 + (-logit_val).exp());

        Ok(score)
    }

    /// Whether this is a neural cross-encoder.
    pub fn is_neural(&self) -> bool {
        matches!(self, Self::Neural { .. })
    }

    /// v0.7.0 R3-S2 — whether this cross-encoder is a *degraded*
    /// lexical fallback (i.e., a neural variant was attempted at
    /// startup or mid-flight and the runtime fell back). `false` for
    /// `Neural` and for the originally-configured `Lexical` (operator
    /// opted into keyword-/semantic-tier without cross-encoder
    /// reranking). The recall response surfaces this distinction as
    /// `meta.reranker_used = "degraded_lexical"` so clients can
    /// detect the silent downgrade in-band — closing the G8 closure
    /// claim that tracing-event-only signalling had overstated.
    #[must_use]
    pub fn is_degraded_lexical(&self) -> bool {
        matches!(self, Self::Lexical { degraded: true })
    }

    /// Rerank a set of candidates by blending their original scores with
    /// cross-encoder scores.
    ///
    /// **Blend formula:** `final = 0.6 * original + 0.4 * cross_encoder`
    ///
    /// **#1597 pool cap:** only the strongest [`RERANK_POOL_MAX`]
    /// candidates by incoming blended score are cross-encoded; the
    /// remainder keep their blended scores and rank below the reranked
    /// head (head sorted by `final_score` descending, tail sorted by
    /// blended score descending — no candidate is dropped). A pool at
    /// or under the cap is fully reranked and returned sorted by
    /// `final_score` descending, as before.
    ///
    /// **v0.7.0 L2-8 contract:** the bare `rerank` is the *pre-L2-8*
    /// behavior — no reflection boost is applied. Daemons that want
    /// the reflection-aware boost must call
    /// [`Self::rerank_with_reflection_boost`] (which is what
    /// [`BatchedReranker`] does by default with
    /// [`ReflectionBoostConfig::default`]). Keeping the bare method
    /// boost-free is a deliberate regression-pin discipline: the L2-8
    /// recall test for `boost = 1.0` uses
    /// `rerank_with_reflection_boost(.., &ReflectionBoostConfig::disabled())`
    /// and asserts byte-identical output to `rerank(..)`.
    pub fn rerank(&self, query: &str, candidates: Vec<(Memory, f64)>) -> Vec<(Memory, f64)> {
        // #1597 — delegate so the pool cap + batched forward pass live in
        // exactly one place. `ReflectionBoostConfig::disabled()` yields a
        // multiplier of exactly 1.0 for every candidate, so the output is
        // byte-identical to the historical boost-free blend (the L2-8
        // regression pin below asserts this equivalence directly).
        self.rerank_with_reflection_boost(query, candidates, &ReflectionBoostConfig::disabled())
    }

    /// v0.7.0 L2-8 — rerank with a post-step reflection-aware boost.
    ///
    /// 1. Same blend as [`Self::rerank`] (`0.6 * original + 0.4 * ce`).
    /// 2. **After** the blend, multiply each candidate's `final_score`
    ///    by [`ReflectionBoostConfig::factor_for`]. Observations get a
    ///    multiplier of `1.0` (unchanged); reflections get
    ///    `boost * (1.0 + per_depth_increment * clamp(depth, 0..=cap))`.
    /// 3. Sort descending after the boost so the output ordering
    ///    reflects the post-boost ranking.
    ///
    /// Operationally this means: a reflection that the cross-encoder
    /// scored at parity with its source observations *moves up*; the
    /// movement is bounded (capped per-depth multiplier, single global
    /// `boost` factor) so a mediocre reflection cannot leapfrog a
    /// well-matched observation — the boost is a thumb-on-the-scale,
    /// not a free pass.
    /// **#1597 pool cap + batched forward pass.** Only the strongest
    /// [`RERANK_POOL_MAX`] candidates by incoming blended score receive a
    /// cross-encoder score (in one batched forward pass on the Neural
    /// variant); the remainder keep their blended scores, internally
    /// sorted descending, appended after the reranked head. No candidate
    /// is ever dropped. A pool at or under the cap degenerates to the
    /// historical full rerank.
    pub fn rerank_with_reflection_boost(
        &self,
        query: &str,
        candidates: Vec<(Memory, f64)>,
        boost_config: &ReflectionBoostConfig,
    ) -> Vec<(Memory, f64)> {
        // #2608 — the blend lives in ONE place ([`rerank_pairs_core`]),
        // parameterised over the [`PairScorer`] seam so a test double can
        // exercise it without a BERT model. Byte-identical to the pre-#2608
        // inline body (the L2-8 boost-free equivalence pin still holds). The
        // pre-flight budget gate is applied by [`BatchedReranker`], not here,
        // so this stays a pure blend shared by the direct + coalesced paths.
        rerank_pairs_core(self, query, candidates, boost_config)
    }

    /// #1597 — cross-encoder scores for an (already capped) candidate
    /// slice, one score per candidate in input order.
    ///
    /// Neural variant: ONE batched tokenize + forward pass via
    /// [`Self::neural_score_pairs`] (the same machinery the G9
    /// [`Self::rerank_batch`] path uses) instead of a sequential
    /// per-pair forward — the second half of the #1597 fix. Falls back
    /// to per-pair lexical scoring if the batched forward fails.
    pub(super) fn pair_scores(&self, query: &str, candidates: &[(Memory, f64)]) -> Vec<f32> {
        let lexical_fallback = |candidates: &[(Memory, f64)]| -> Vec<f32> {
            candidates
                .iter()
                .map(|(mem, _)| lexical_score(query, &mem.title, &mem.content))
                .collect()
        };
        match self {
            Self::Lexical { .. } => lexical_fallback(candidates),
            Self::Neural {
                model,
                tokenizer,
                batch_tokenizer,
                classifier_weight,
                classifier_bias,
                device,
            } => {
                let pairs: Vec<(&str, String)> = candidates
                    .iter()
                    .map(|(mem, _)| {
                        (
                            query,
                            crate::embeddings::embedding_document(&mem.title, &mem.content),
                        )
                    })
                    .collect();
                match Self::neural_score_pairs(
                    model,
                    tokenizer,
                    batch_tokenizer,
                    classifier_weight,
                    classifier_bias,
                    device,
                    pairs,
                ) {
                    Ok(scores) => scores,
                    Err(e) => {
                        tracing::warn!(
                            "neural cross-encoder batch score failed: {e}, using lexical fallback"
                        );
                        lexical_fallback(candidates)
                    }
                }
            }
        }
    }

    /// v0.7 G9 — batched rerank for concurrent recall.
    ///
    /// Process all `(query, candidates)` jobs in a single tokenize + single
    /// forward pass on the Neural variant, holding the BERT mutex once for
    /// the whole batch instead of once per (query, candidate) pair.
    ///
    /// **Throughput target**: ~3× for parallel recall vs. per-query
    /// `rerank()` calls.
    ///
    /// Output ordering: `result[i]` corresponds to `queries[i]`. Each
    /// inner vector is sorted by descending blended score, identical to
    /// `rerank()`. Lexical variant delegates per-query (no batching win
    /// since lexical scoring is already CPU-trivial).
    pub fn rerank_batch(
        &self,
        queries: Vec<(String, Vec<(Memory, f64)>)>,
    ) -> Vec<Vec<(Memory, f64)>> {
        // Boost-free legacy entry point — preserves the pre-L2-8 wire
        // shape for callers that haven't migrated to the boost-aware
        // variant.  See `rerank_batch_with_reflection_boost` for the
        // L2-8 path; here we delegate to it with the `disabled()`
        // config so the implementation lives in one place.
        self.rerank_batch_with_reflection_boost(queries, &ReflectionBoostConfig::disabled())
    }

    /// v0.7.0 L2-8 — batched rerank with a post-step reflection-aware
    /// boost applied per candidate. Same boost arithmetic as
    /// [`Self::rerank_with_reflection_boost`], factored so the boost
    /// shape lives in a single helper.
    pub fn rerank_batch_with_reflection_boost(
        &self,
        queries: Vec<(String, Vec<(Memory, f64)>)>,
        boost_config: &ReflectionBoostConfig,
    ) -> Vec<Vec<(Memory, f64)>> {
        // Single-query short-circuit: avoid any batching overhead.
        if queries.len() == 1 {
            let mut iter = queries.into_iter();
            let (q, cands) = iter.next().expect("len == 1");
            return vec![self.rerank_with_reflection_boost(&q, cands, boost_config)];
        }

        match self {
            Self::Lexical { .. } => queries
                .into_iter()
                .map(|(q, cands)| self.rerank_with_reflection_boost(&q, cands, boost_config))
                .collect(),
            Self::Neural {
                model,
                tokenizer,
                batch_tokenizer,
                classifier_weight,
                classifier_bias,
                device,
            } => {
                // #1597 — apply the per-query pool cap BEFORE the batched
                // forward pass so a coalesced flush pays for at most
                // `RERANK_POOL_MAX` forwards per job; each tail is
                // reattached below its reranked head afterwards.
                let mut tails: Vec<Vec<(Memory, f64)>> = Vec::with_capacity(queries.len());
                let queries: Vec<(String, Vec<(Memory, f64)>)> = queries
                    .into_iter()
                    .map(|(q, cands)| {
                        let (head, tail) = split_rerank_pool(cands);
                        tails.push(tail);
                        (q, head)
                    })
                    .collect();
                // v0.7.0 #1084 — no mutex acquisition: `Arc<BertModel>`
                // shared across threads; `BertModel::forward(&self, ...)`
                // is inference-only and safe to call concurrently. The
                // pre-#1084 poisoned-lock fallback is now unreachable
                // (no lock to poison); a runtime error in
                // `neural_rerank_batch` still falls through to the
                // lexical degrade via the `Err(_)` arm below.
                match Self::neural_rerank_batch(
                    model,
                    tokenizer,
                    batch_tokenizer,
                    classifier_weight,
                    classifier_bias,
                    device,
                    &queries,
                ) {
                    Ok(scores) => {
                        // scores is a flat Vec<f32>, one per (query_idx,
                        // candidate_idx) in row-major order matching
                        // queries.iter().flat_map(|(_, cs)| cs).
                        let mut out = Vec::with_capacity(queries.len());
                        let mut cursor = 0usize;
                        for ((_query, cands), tail) in queries.into_iter().zip(tails) {
                            let n = cands.len();
                            let mut scored: Vec<(Memory, f64)> = cands
                                .into_iter()
                                .enumerate()
                                .map(|(i, (mem, original))| {
                                    let ce = f64::from(scores[cursor + i]);
                                    let blended =
                                        ORIGINAL_WEIGHT * original + CROSS_ENCODER_WEIGHT * ce;
                                    let factor = boost_config.factor_for(&mem);
                                    (mem, finite_or_floor(blended * factor))
                                })
                                .collect();
                            cursor += n;
                            scored.sort_by(|a, b| {
                                b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal)
                            });
                            // #1597 — uncapped remainder ranks below the
                            // cross-encoded head, blended scores untouched.
                            scored.extend(tail);
                            out.push(scored);
                        }
                        out
                    }
                    Err(e) => {
                        tracing::warn!(
                            "neural rerank_batch failed: {e}, falling back to lexical per-query"
                        );
                        queries
                            .into_iter()
                            .zip(tails)
                            .map(|((q, cands), tail)| {
                                // Runtime degrade (forward-pass failure) —
                                // mark the variant degraded so the recall
                                // response can surface `degraded_lexical`.
                                let lex = Self::Lexical { degraded: true };
                                let mut scored =
                                    lex.rerank_with_reflection_boost(&q, cands, boost_config);
                                scored.extend(tail);
                                scored
                            })
                            .collect()
                    }
                }
            }
        }
    }

    /// One tokenize + one forward pass over a flat batch of (query, doc)
    /// pairs. Returns a flat `Vec<f32>` of sigmoided logits in the same
    /// row-major order the candidates appear in `queries`.
    fn neural_rerank_batch(
        model: &BertModel,
        tokenizer: &Tokenizer,
        batch_tokenizer: &std::sync::OnceLock<Tokenizer>,
        classifier_weight: &Tensor,
        classifier_bias: &Tensor,
        device: &Device,
        queries: &[(String, Vec<(Memory, f64)>)],
    ) -> Result<Vec<f32>> {
        // Build the flat (query, document) pair list.
        let mut pairs: Vec<(&str, String)> = Vec::new();
        for (q, cands) in queries {
            for (mem, _) in cands {
                let document = crate::embeddings::embedding_document(&mem.title, &mem.content);
                pairs.push((q.as_str(), document));
            }
        }
        Self::neural_score_pairs(
            model,
            tokenizer,
            batch_tokenizer,
            classifier_weight,
            classifier_bias,
            device,
            pairs,
        )
    }

    /// One tokenize + one forward pass over a flat list of
    /// (query, document) pairs — the shared batched-inference chokepoint
    /// (#1597) used by BOTH the G9 multi-query [`Self::neural_rerank_batch`]
    /// path and the per-call [`Self::pair_scores`] path. Returns one
    /// sigmoided logit per pair, in input order.
    fn neural_score_pairs(
        model: &BertModel,
        tokenizer: &Tokenizer,
        batch_tokenizer: &std::sync::OnceLock<Tokenizer>,
        classifier_weight: &Tensor,
        classifier_bias: &Tensor,
        device: &Device,
        pairs: Vec<(&str, String)>,
    ) -> Result<Vec<f32>> {
        if pairs.is_empty() {
            return Ok(Vec::new());
        }

        // v1.0.0 #2576 — build the padding+truncation-configured tokenizer
        // at most ONCE per encoder instead of deep-cloning the 30k-entry
        // WordPiece vocabulary on every rerank call. `rerank_max_seq()` is
        // read HERE, on first use, exactly as it was pre-#2576, so a boot
        // seed that lands after encoder construction is still honoured.
        let batch_tokenizer = match batch_tokenizer.get() {
            Some(t) => t,
            None => {
                let built = build_batch_tokenizer(tokenizer, rerank_max_seq())?;
                // Racing initialisers produce byte-identical tokenizers
                // (same source tokenizer, same process-wide max_seq), so
                // first-writer-wins is safe and the loser's value is
                // simply dropped.
                let _ = batch_tokenizer.set(built);
                batch_tokenizer
                    .get()
                    .expect("batch tokenizer initialised above")
            }
        };

        let encodings = batch_tokenizer
            .encode_batch(
                pairs
                    .into_iter()
                    .map(|(q, d)| tokenizers::EncodeInput::Dual(q.into(), d.into()))
                    .collect::<Vec<_>>(),
                true,
            )
            .map_err(|e| anyhow::anyhow!("cross-encoder batch tokenization failed: {e}"))?;

        let batch_size = encodings.len();
        let seq_len = encodings.first().map(|e| e.get_ids().len()).unwrap_or(0);

        let mut input_ids: Vec<u32> = Vec::with_capacity(batch_size * seq_len);
        let mut attn_mask: Vec<u32> = Vec::with_capacity(batch_size * seq_len);
        let mut token_types: Vec<u32> = Vec::with_capacity(batch_size * seq_len);
        for enc in &encodings {
            input_ids.extend_from_slice(enc.get_ids());
            attn_mask.extend_from_slice(enc.get_attention_mask());
            token_types.extend_from_slice(enc.get_type_ids());
        }

        let input_ids = Tensor::from_vec(input_ids, (batch_size, seq_len), device)?;
        let attention_mask = Tensor::from_vec(attn_mask, (batch_size, seq_len), device)?;
        let token_type_ids = Tensor::from_vec(token_types, (batch_size, seq_len), device)?;

        // Forward pass → [batch, seq, 384]
        let hidden = model.forward(&input_ids, &token_type_ids, Some(&attention_mask))?;

        // [CLS] token per row → [batch, 384]
        let cls = hidden.narrow(1, 0, 1)?.squeeze(1)?;

        // Classification head per row → [batch, 1]
        let logits = cls
            .matmul(&classifier_weight.t()?)?
            .broadcast_add(classifier_bias)?;

        let logits_vec: Vec<f32> = logits.squeeze(1)?.to_vec1()?;
        Ok(logits_vec
            .into_iter()
            .map(|l| 1.0 / (1.0 + (-l).exp()))
            .collect())
    }
}

impl Default for CrossEncoder {
    fn default() -> Self {
        Self::new()
    }
}
