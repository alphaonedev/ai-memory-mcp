// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Embedding models
// ---------------------------------------------------------------------------

/// Supported embedding models for semantic search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmbeddingModel {
    /// sentence-transformers/all-MiniLM-L6-v2 — 384-dim, ~90 MB
    MiniLmL6V2,
    /// nomic-ai/nomic-embed-text-v1.5 — 768-dim, ~270 MB
    NomicEmbedV15,
}

impl std::str::FromStr for EmbeddingModel {
    type Err = String;

    /// Parse the snake_case wire form used by `AppConfig.embedding_model`
    /// (the documented top-level override). Accepts case-insensitive input
    /// with surrounding whitespace trimmed. Keep this in sync with the
    /// `#[serde(rename_all = "snake_case")]` variants above.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mini_lm_l6_v2" => Ok(Self::MiniLmL6V2),
            "nomic_embed_v15" => Ok(Self::NomicEmbedV15),
            other => Err(format!(
                "unknown embedding_model {other:?}: expected one of \
                 \"mini_lm_l6_v2\", \"nomic_embed_v15\""
            )),
        }
    }
}

impl EmbeddingModel {
    /// Embedding vector dimensionality.
    pub fn dim(self) -> usize {
        match self {
            Self::MiniLmL6V2 => 384,
            Self::NomicEmbedV15 => 768,
        }
    }

    /// `HuggingFace` model identifier.
    pub fn hf_model_id(&self) -> &str {
        match self {
            Self::MiniLmL6V2 => "sentence-transformers/all-MiniLM-L6-v2",
            Self::NomicEmbedV15 => "nomic-ai/nomic-embed-text-v1.5",
        }
    }

    /// Canonical-id aliases recognised by [`Self::from_canonical_id`]:
    /// the snake wire form ([`std::str::FromStr`]), the HF id (also the
    /// `canonicalise_embedding_model` output), the unprefixed
    /// shortname, and the Ollama tag. Centralising the alias strings
    /// here keeps the model-id literals in one place (#1521).
    fn canonical_aliases(self) -> &'static [&'static str] {
        match self {
            Self::MiniLmL6V2 => MINILM_CANONICAL_ALIASES,
            Self::NomicEmbedV15 => NOMIC_CANONICAL_ALIASES,
        }
    }

    /// Parse any recognised canonical id form — the snake wire form, the
    /// HF id, the unprefixed shortname, or the Ollama tag — into a
    /// daemon-constructible model. Returns `None` for ids the 2-model
    /// daemon embedder cannot build (e.g. `bge-large-en`); callers fall
    /// back to the tier preset. Case-insensitive; surrounding whitespace
    /// is trimmed (#1521).
    ///
    /// Unlike [`std::str::FromStr`] (which only accepts the snake wire form), this
    /// also accepts whatever an operator wrote in `[embeddings].model`
    /// after `canonicalise_embedding_model`, so the sectioned config
    /// block drives the daemon embedder.
    #[must_use]
    pub fn from_canonical_id(s: &str) -> Option<Self> {
        let needle = s.trim();
        if needle.is_empty() {
            return None;
        }
        [Self::MiniLmL6V2, Self::NomicEmbedV15]
            .into_iter()
            .find(|model| {
                model
                    .canonical_aliases()
                    .iter()
                    .any(|alias| alias.eq_ignore_ascii_case(needle))
            })
    }
}

/// Canonical-id aliases for [`EmbeddingModel::MiniLmL6V2`] — snake wire
/// form, HF id (`canonicalise_embedding_model` output), unprefixed
/// shortname, Ollama tag. See [`EmbeddingModel::from_canonical_id`].
const MINILM_CANONICAL_ALIASES: &[&str] = &[
    "mini_lm_l6_v2",
    "sentence-transformers/all-MiniLM-L6-v2",
    "all-MiniLM-L6-v2",
    "all-minilm",
];

/// Canonical-id aliases for [`EmbeddingModel::NomicEmbedV15`] — snake
/// wire form, HF id (`canonicalise_embedding_model` output), Ollama
/// tag, prefixed HF id. See [`EmbeddingModel::from_canonical_id`].
const NOMIC_CANONICAL_ALIASES: &[&str] = &[
    "nomic_embed_v15",
    "nomic-embed-text-v1.5",
    "nomic-embed-text",
    "nomic-ai/nomic-embed-text-v1.5",
];
