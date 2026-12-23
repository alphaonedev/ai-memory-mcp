// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(any(test, feature = "test-support"))]
#![allow(
    clippy::unused_self,
    clippy::unnecessary_wraps,
    clippy::needless_pass_by_value,
    clippy::wildcard_imports
)]

use super::*;

/// #9509/#9515 - the named prerequisite text, shared with
/// `tests/coverage_uplift_3885.rs` so a missing offline embedder cache
/// reads the same wherever a test needs it.
pub const OFFLINE_CACHE_PREREQUISITE: &str = "prerequisite missing: offline embedder cache";
/// Start of the error `load_from_fallback` returns on a cache miss.
pub const OFFLINE_CACHE_MISS_PREFIX: &str =
    "model files not found in the pre-staged HuggingFace cache";

/// The offline prerequisite verdict, read under the env of
/// `test_support::with_offline_env`: the staged `config.json`, or the
/// cache-miss text. One function for the prerequisite of
/// `test_support::with_offline_staged_embedder` and for
/// `test_support::offline_staged_cache_check`, so both give the same verdict.
pub(super) fn staged_cache_verdict() -> std::result::Result<std::path::PathBuf, String> {
    Embedder::load_from_fallback()
        .map(|(config, _, _)| config)
        .map_err(|e| e.to_string())
}

/// Mock embedder for testing model-loading paths without HuggingFace Hub
/// or candle dependencies. Returns deterministic fake embeddings.
pub enum MockEmbedder {
    /// Mock local embedder — always returns 384-dim vectors (MiniLM).
    Local,
    /// Mock Ollama embedder — always returns 768-dim vectors (nomic).
    Ollama,
}

impl MockEmbedder {
    /// Create a mock local embedder (MiniLM path).
    pub fn new_local() -> Result<Self> {
        Ok(Self::Local)
    }

    /// Create a mock Ollama embedder (nomic path).
    pub fn new_ollama() -> Self {
        Self::Ollama
    }

    /// Generate a deterministic mock embedding based on text hash.
    pub fn embed(&self, text: &str) -> Result<Vec<f32>> {
        let dim = match self {
            Self::Local => MINILM_DIM,
            Self::Ollama => NOMIC_DIM,
        };
        let hash = text.bytes().fold(0u32, |acc, b| {
            acc.wrapping_mul(31).wrapping_add(u32::from(b))
        });
        let base = ((hash % 1000) as f32) / 1000.0;
        let embedding: Vec<f32> = (0..dim)
            .map(|i| base + ((i as f32) * 0.0001).sin().abs())
            .collect();
        Ok(embedding)
    }

    /// Batch embed with mock embeddings.
    pub fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        texts.iter().map(|t| self.embed(t)).collect()
    }

    /// Return the dimensionality.
    pub fn dim(&self) -> usize {
        match self {
            Self::Local => MINILM_DIM,
            Self::Ollama => NOMIC_DIM,
        }
    }

    /// Return a model description.
    pub fn model_description(&self) -> &str {
        match self {
            Self::Local => "mock-all-MiniLM-L6-v2 (384-dim, local)",
            Self::Ollama => "mock-nomic-embed-text-v1.5 (768-dim, Ollama)",
        }
    }
}

/// v0.7.0 L0.7 — [`Embed`] trait impl so unit tests can substitute
/// the mock for the real [`Embedder`] at handler call sites that
/// accept `Option<&dyn Embed>`. Delegates to the inherent
/// implementation. Bug `8f3443c5`.
impl Embed for MockEmbedder {
    fn embed(&self, text: &str) -> Result<Vec<f32>> {
        Self::embed(self, text)
    }

    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        Self::embed_batch(self, texts)
    }
}

/// v0.7.0 polish (issue #767) — embedder that always returns
/// `Err`. Unblocks tests for the `emb.embed(...)` failure-warn arms
/// in `mcp::tools::store` (and similar callers) that would otherwise
/// be structurally unreachable: the production [`Embedder`] only
/// errors on tokeniser / model-forward faults that don't happen
/// against an in-memory fixture, and [`MockEmbedder`] is documented
/// to never error. This trait-only fake makes the warn branch
/// reachable without contorting the production code path.
pub struct FailingEmbedder;

impl Embed for FailingEmbedder {
    fn embed(&self, _text: &str) -> Result<Vec<f32>> {
        Err(anyhow::anyhow!("test: synthetic embed failure"))
    }

    fn embed_batch(&self, _texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        Err(anyhow::anyhow!("test: synthetic embed_batch failure"))
    }
}
