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

/// Mock neural cross-encoder for testing. Returns deterministic scores
/// based on (query, title, content) without loading BERT.
pub struct MockCrossEncoder {
    pub use_neural: bool,
}

impl MockCrossEncoder {
    /// Create a mock lexical encoder (like CrossEncoder::new()).
    pub fn new() -> Self {
        Self { use_neural: false }
    }

    /// Create a mock neural encoder (like CrossEncoder::new_neural()).
    pub fn new_neural() -> Self {
        Self { use_neural: true }
    }

    /// Mock score: deterministic hash-based score in [0, 1].
    /// Neural path uses a different formula than lexical for testing.
    pub fn score(&self, query: &str, title: &str, content: &str) -> f32 {
        if self.use_neural {
            // Neural mock: combine query+title hash
            let combined = format!("{}{}", query, title);
            let hash = combined.bytes().fold(0u32, |acc, b| {
                acc.wrapping_mul(31).wrapping_add(u32::from(b))
            });
            let base = ((hash % 1000) as f32) / 1000.0;
            // Boost for exact title matches
            if title.contains(query) {
                (base * 0.5 + 0.5).min(1.0)
            } else {
                base
            }
        } else {
            // Lexical path uses the real lexical_score
            lexical_score(query, title, content)
        }
    }

    /// Whether this is a neural mock.
    pub fn is_neural(&self) -> bool {
        self.use_neural
    }

    /// Rerank candidates (same blending formula as real CrossEncoder).
    pub fn rerank(&self, query: &str, mut candidates: Vec<(Memory, f64)>) -> Vec<(Memory, f64)> {
        let mut scored: Vec<(Memory, f64)> = candidates
            .drain(..)
            .map(|(mem, original_score)| {
                let ce_score = f64::from(self.score(query, &mem.title, &mem.content));
                let final_score =
                    ORIGINAL_WEIGHT * original_score + CROSS_ENCODER_WEIGHT * ce_score;
                (mem, final_score)
            })
            .collect();

        scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        scored
    }
}

impl Default for MockCrossEncoder {
    fn default() -> Self {
        Self::new()
    }
}
