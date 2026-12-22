// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl Embedder {
    /// Compute cosine similarity between two embedding vectors.
    pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
        // Handle dimension mismatch gracefully (e.g. mixed 384/768 embeddings)
        if a.len() != b.len() {
            return 0.0;
        }

        // PERF-4 (med/low review batch) — fuse three passes into one so
        // LLVM auto-vectorises the leaf loop. The pre-fix shape walked the
        // slices 3× (dot, |a|², |b|²); with embedding dims of 384-1024 and
        // up to ~250 candidates per recall this was the per-recall hot
        // path most likely to leave SIMD performance on the table. The
        // numerical result is byte-equal (same multiplications and sums
        // in the same order, just interleaved).
        let mut dot: f32 = 0.0;
        let mut sq_a: f32 = 0.0;
        let mut sq_b: f32 = 0.0;
        for (&x, &y) in a.iter().zip(b.iter()) {
            dot += x * y;
            sq_a += x * x;
            sq_b += y * y;
        }
        let denom = sq_a.sqrt() * sq_b.sqrt();
        if denom < 1e-12 {
            return 0.0;
        }
        let score = dot / denom;
        // #1584 (SEC) — defense-in-depth: a stored embedding carrying a
        // NaN/±Inf component (e.g. a future code path that skips the
        // `federation::sanitize_shipped_vector` ingest guard) would make
        // `score` non-finite, and NaN is UNORDERED under `partial_cmp`
        // — a single poisoned row silently corrupts the ranking of an
        // entire candidate set. Collapse any non-finite score to 0.0 so
        // a malformed vector ranks LAST instead of perturbing ordering.
        if score.is_finite() { score } else { 0.0 }
    }

    /// v0.7.0 H7 — dimension-aware companion to [`Embedder::cosine_similarity`].
    ///
    /// Returns [`CosineComparison::DimensionMismatch`] instead of silently
    /// yielding `0.0` when the two vectors have different lengths, so the
    /// recall pipeline can report cross-model (embedder-switch) embeddings
    /// rather than dropping their semantic signal unseen. When the
    /// dimensions agree the result wraps the same value
    /// [`Embedder::cosine_similarity`] would return.
    #[must_use]
    pub fn cosine_similarity_checked(query: &[f32], stored: &[f32]) -> CosineComparison {
        if query.len() != stored.len() {
            return CosineComparison::DimensionMismatch {
                query_dim: query.len(),
                stored_dim: stored.len(),
            };
        }
        CosineComparison::Comparable(Self::cosine_similarity(query, stored))
    }

    /// v1.0.0 #2167 ★ — fingerprint-gated recall comparison. The load-
    /// bearing correctness primitive: a stored row is scored **only
    /// when** its `embedding_space` token equals the live embedder's
    /// `active` fingerprint EXACTLY. Foreign AND NULL (unverified) rows
    /// are excluded from semantic scoring — but callers keep them
    /// keyword/FTS-recallable (degraded, never wrong, never invisible).
    ///
    /// The check ORDER is load-bearing (M-DOCUMENTED-MAGIC):
    /// 1. **space identity** — a Verified-but-foreign row is
    ///    [`CosineComparison::SpaceMismatch`]; a NULL row is
    ///    [`CosineComparison::UnverifiedSpace`]. Neither is scored.
    /// 2. **dim** (defense-in-depth) — a Verified-active row whose
    ///    vector length nonetheless disagrees is corrupt →
    ///    [`CosineComparison::DimensionMismatch`].
    /// 3. **score** — [`CosineComparison::Comparable`].
    ///
    /// `stored_space` is the raw column value (`None` = SQL NULL). This
    /// never substring-matches: the fingerprint is compared as a whole
    /// value (api-newtype-safety intent, over the shared-String SSOT).
    #[must_use]
    pub fn cosine_similarity_space_checked(
        query: &[f32],
        stored: &[f32],
        active: &str,
        stored_space: Option<&str>,
    ) -> CosineComparison {
        // (1) space identity — the fail-closed gate.
        match stored_space {
            None => return CosineComparison::UnverifiedSpace,
            Some(s) if s != active => {
                return CosineComparison::SpaceMismatch {
                    stored_space: s.to_string(),
                };
            }
            Some(_) => {}
        }
        // (2) dim — defense-in-depth; a same-space vector whose length
        // disagrees is corrupt, not merely foreign.
        if query.len() != stored.len() {
            return CosineComparison::DimensionMismatch {
                query_dim: query.len(),
                stored_dim: stored.len(),
            };
        }
        // (3) score.
        CosineComparison::Comparable(Self::cosine_similarity(query, stored))
    }

    /// Fuse a primary query embedding with a secondary context embedding via
    /// weighted linear combination (v0.6.0.0 contextual recall).
    ///
    /// `primary_weight` clamped to `[0.0, 1.0]`. The result is returned
    /// un-normalized — `cosine_similarity` divides out magnitudes, so the
    /// downstream signal is direction-only. Returns `primary.to_vec()` when
    /// dimensions differ (graceful fallback, same policy as
    /// `cosine_similarity`).
    #[must_use]
    pub fn fuse(primary: &[f32], secondary: &[f32], primary_weight: f32) -> Vec<f32> {
        if primary.len() != secondary.len() {
            return primary.to_vec();
        }
        let w = primary_weight.clamp(0.0, 1.0);
        let one_minus_w = 1.0 - w;
        primary
            .iter()
            .zip(secondary.iter())
            .map(|(p, s)| w * p + one_minus_w * s)
            .collect()
    }

    /// Run a blocking model-download closure on a detached watchdog
    /// thread, returning its result or erroring after `budget` (#1487).
    ///
    /// hf-hub 0.5's sync client exposes no request timeout, so a stalled
    /// HuggingFace connection blocks the download thread indefinitely.
    /// We hand the work to a `std::thread::spawn` (a *daemon* thread — it
    /// is never joined) and wait on an mpsc channel with `recv_timeout`.
    /// On timeout we abandon the still-running download and surface an
    /// `Err`; the caller then falls back to the offline/keyword path. The
    /// abandoned thread cannot keep the process alive — when `main`
    /// returns the process exits and the daemon thread dies with it, so a
    /// one-shot CLI invocation no longer hangs on a stuck download.
    pub(super) fn download_within<F>(
        budget: std::time::Duration,
        f: F,
    ) -> Result<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)>
    where
        F: FnOnce() -> Result<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)>
            + Send
            + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            // The receiver may already be gone (timeout fired first); a
            // failed send is expected and intentionally ignored.
            let _ = tx.send(f());
        });
        match rx.recv_timeout(budget) {
            Ok(result) => result,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => anyhow::bail!(
                "hf-hub model download exceeded {}s budget",
                budget.as_secs()
            ),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                anyhow::bail!("hf-hub model download thread terminated without a result")
            }
        }
    }

    pub(super) fn download_via_hf_hub()
    -> Result<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)> {
        let api = Api::new().context("failed to initialise HuggingFace Hub API")?;
        let repo = api.repo(Repo::new(MINILM_MODEL_ID.to_string(), RepoType::Model));
        let config_path = repo
            .get(HF_CONFIG_FILE)
            .context("failed to download config.json")?;
        let tokenizer_path = repo
            .get(HF_TOKENIZER_FILE)
            .context("failed to download tokenizer.json")?;
        let weights_path = repo
            .get(HF_WEIGHTS_FILE)
            .context("failed to download model.safetensors")?;
        Ok((config_path, tokenizer_path, weights_path))
    }

    /// Resolve the pre-staged MiniLM model files from the offline HuggingFace
    /// cache (see [`Self::staged_model_snapshot_dir`]). Public so the hermetic
    /// `tests/hf_cache_staged_3788.rs` own-binary test can drive the #3788
    /// resolver order without mutating `$HOME`/`HF_HOME` in the shared lib
    /// test binary (check-test-env-lock arm (d)).
    ///
    /// # Errors
    /// Returns an error when the model files are not present under the
    /// resolved snapshot directory (the offline fallback miss).
    pub fn load_from_fallback()
    -> Result<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)> {
        let snapshot_dir = Self::staged_model_snapshot_dir();
        let config = snapshot_dir.join(HF_CONFIG_FILE);
        let tokenizer = snapshot_dir.join(HF_TOKENIZER_FILE);
        let weights = snapshot_dir.join(HF_WEIGHTS_FILE);
        if config.exists() && tokenizer.exists() && weights.exists() {
            Ok((config, tokenizer, weights))
        } else {
            anyhow::bail!(
                "model files not found in the pre-staged HuggingFace cache: {} \
                 (resolved refs/main -> snapshots/<commit>, else snapshots/main). Download them \
                 from https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2",
                snapshot_dir.display()
            )
        }
    }

    /// #3788 — resolve the pre-staged MiniLM model directory the way
    /// `hf-hub 0.5.0`'s `Cache` does, so the OFFLINE loader honours a forwarded
    /// `HF_HOME` (the #2019 coverage cache) rather than only `$HOME`. hf-hub 0.5.0
    /// reads ONLY `HF_HOME` (never `HF_HUB_CACHE`), so no new knob is introduced;
    /// when `HF_HOME` is unset the hub root is `$HOME/.cache/huggingface/hub` — the
    /// SAME base as before, so behaviour is unchanged for an HF_HOME-less operator.
    /// The snapshot dir is read from `refs/main` -> the commit dir under `snapshots/`
    /// (the hf-hub cache-first layout), falling back to the pre-#3788 `snapshots/main`
    /// layout so a legacy air-gapped stage is byte-for-byte unchanged.
    fn staged_model_snapshot_dir() -> std::path::PathBuf {
        let repo = Self::hf_repo_dir(&Self::hf_hub_root(), MINILM_MODEL_ID);
        // hf-hub: `refs/main` -> commit hash -> `snapshots/<commit>`.
        let commit_snapshot = Self::ref_main_commit(&repo)
            .map(|commit| repo.join("snapshots").join(commit))
            .filter(|p| p.is_dir());
        // Legacy pre-#3788 layout (also the HF_HOME-unset no-behaviour-change path).
        commit_snapshot.unwrap_or_else(|| repo.join("snapshots").join("main"))
    }
}

impl Embed for Embedder {
    fn embed(&self, text: &str) -> Result<Vec<f32>> {
        Self::embed(self, text)
    }

    fn embed_query(&self, text: &str) -> Result<Vec<f32>> {
        Self::embed_query(self, text)
    }

    fn embed_query_bounded(
        &self,
        text: &str,
        budget: Option<std::time::Duration>,
    ) -> Result<Vec<f32>> {
        Self::embed_query_bounded(self, text, budget)
    }

    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        Self::embed_batch(self, texts)
    }

    fn is_degraded(&self) -> bool {
        Self::is_degraded(self)
    }

    fn embedding_model_id(&self) -> Option<String> {
        // #3063 — the constructed embedder's real model id.
        Some(Self::capability_model_id(self))
    }

    fn embedding_dim(&self) -> Option<usize> {
        // #3063 — the constructed embedder's real vector dim.
        Some(Self::dim(self))
    }

    fn space_fingerprint(&self) -> String {
        // Delegate to the inherent #2168 method (returns the SSOT fingerprint).
        Embedder::space_fingerprint(self)
    }

    fn query_cache_space(&self) -> Option<String> {
        // The production embedder derives its fingerprint from the RESOLVED
        // model id + prefix scheme, so two instances sharing it genuinely
        // produce the same vectors. Safe to cache across instances.
        Some(Embedder::space_fingerprint(self))
    }
}

// ---------------------------------------------------------------------------
// #3063 — capabilities must report the CONSTRUCTED embedder, not the config
// default. The `memory_capabilities` / `GET /api/v1/capabilities` `models.*`
// block is built from the resolver-derived `ResolvedModels`, but under the
// embedding-guard-gap the embedder the process actually loaded can differ
// (config resolves nomic-768; boot falls back to MiniLM-384). Left unfixed,
// an operator reading `/capabilities` believes recall is nomic-768 quality
// when it is MiniLM-384 — a truthfulness defect, not a data-integrity one,
// but the capabilities surface is the operator's window into the live wiring.
// ---------------------------------------------------------------------------
