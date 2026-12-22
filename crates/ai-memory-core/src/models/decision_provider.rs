// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L0 calibrated `[decision]` task, outcome, provider trait, and
//! deterministic contradiction winner/loser selector (lifted from
//! `src/decision/mod.rs` so `store` (L3) depends downward).

use anyhow::Result;
use serde::{Deserialize, Serialize};

/// Default fail-closed abstention threshold (`0.65`).
pub const DEFAULT_ABSTAIN_THRESHOLD: f64 = 0.65;
/// Verdict label for a detected contradiction.
pub const VERDICT_CONTRADICTS: &str = "contradicts";
/// Verdict label when two claims are consistent.
pub const VERDICT_CONSISTENT: &str = "consistent";
/// Verdict label when the provider fails closed (below threshold or ambiguous).
pub const VERDICT_ABSTAIN: &str = "abstain";

/// Typed task submitted to a [`DecisionProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionTask {
    /// Select the best option from a finite candidate list.
    Choice {
        /// Prompt describing the selection criteria.
        prompt: String,
        /// Non-empty candidate options.
        options: Vec<String>,
    },
    /// Score how strongly `text` satisfies `prompt`.
    Score {
        /// Scoring rubric or query.
        prompt: String,
        /// Candidate text to score.
        text: String,
    },
    /// Judge whether `claim_a` and `claim_b` contradict each other.
    Judge {
        /// First memory/claim body.
        claim_a: String,
        /// Second memory/claim body.
        claim_b: String,
    },
}

/// Calibrated outcome returned by every [`DecisionProvider`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DecisionOutcome {
    /// Canonical verdict (`"contradicts"`, `"consistent"`, `"abstain"`,
    /// selected option, or `"scored"`).
    pub verdict: String,
    /// Calibrated confidence in `[0.0, 1.0]`.
    pub confidence: f64,
    /// `true` when the provider failed closed (below `abstain_threshold`,
    /// ambiguous input, or uncalibrated/malformed upstream response).
    pub abstained: bool,
    /// Short human-readable explanation of the signals or abstention cause.
    pub rationale: String,
    /// Provider that produced this outcome (`"heuristic"`, `"ollama"`, `"http"`).
    pub provider: String,
}

impl DecisionOutcome {
    /// `true` iff this outcome is a non-abstained contradiction verdict.
    #[must_use]
    pub fn is_contradiction(&self) -> bool {
        !self.abstained && self.verdict == VERDICT_CONTRADICTS
    }

    /// Construct a fail-closed abstained outcome.
    #[must_use]
    pub fn abstain(confidence: f64, rationale: impl Into<String>, provider: &str) -> Self {
        let clamped = if confidence.is_finite() {
            confidence.clamp(0.0, 1.0)
        } else {
            0.0
        };
        Self {
            verdict: VERDICT_ABSTAIN.to_string(),
            confidence: clamped,
            abstained: true,
            rationale: rationale.into(),
            provider: provider.to_string(),
        }
    }

    /// Apply the fail-closed `abstain_threshold` gate to a raw verdict.
    #[must_use]
    pub fn calibrated(
        verdict: impl Into<String>,
        confidence: f64,
        abstain_threshold: f64,
        rationale: impl Into<String>,
        provider: &str,
    ) -> Self {
        let conf = if confidence.is_finite() {
            confidence.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let threshold = if abstain_threshold.is_finite() {
            abstain_threshold.clamp(0.0, 1.0)
        } else {
            DEFAULT_ABSTAIN_THRESHOLD
        };
        let verdict = verdict.into();
        let rationale = rationale.into();
        if verdict == VERDICT_ABSTAIN || conf < threshold {
            Self {
                verdict: VERDICT_ABSTAIN.to_string(),
                confidence: conf,
                abstained: true,
                rationale: format!(
                    "abstained (confidence {conf:.2} < threshold {threshold:.2}): {rationale}"
                ),
                provider: provider.to_string(),
            }
        } else {
            Self {
                verdict,
                confidence: conf,
                abstained: false,
                rationale,
                provider: provider.to_string(),
            }
        }
    }
}

/// Calibrated decision provider trait (#3806).
pub trait DecisionProvider: Send + Sync {
    /// Canonical provider name (`"heuristic"`, `"ollama"`, `"http"`).
    fn name(&self) -> &'static str;

    /// Execute a [`DecisionTask`] under `abstain_threshold`.
    ///
    /// # Errors
    ///
    /// Returns an error on transport/configuration failures for networked
    /// providers; malformed model outputs fail closed as `Ok(DecisionOutcome { abstained: true, .. })`.
    fn decide(&self, task: &DecisionTask, abstain_threshold: f64) -> Result<DecisionOutcome>;

    /// Convenience wrapper for `DecisionTask::Judge`.
    ///
    /// # Errors
    ///
    /// Propagates [`Self::decide`] errors.
    fn judge_contradiction(
        &self,
        claim_a: &str,
        claim_b: &str,
        abstain_threshold: f64,
    ) -> Result<DecisionOutcome> {
        self.decide(
            &DecisionTask::Judge {
                claim_a: claim_a.to_string(),
                claim_b: claim_b.to_string(),
            },
            abstain_threshold,
        )
    }
}

/// Metadata key recording the calibrated contradiction confidence score (#10646 G-07).
pub const CONTRADICTION_SCORE_KEY: &str = "contradiction_score";

/// Deterministic winner/loser selection for contradiction conservation across
/// SQLite and PostgreSQL: higher `confidence` wins; ties break by newer
/// `created_at` (RFC3339 lexicographic order), then by `id`.
#[must_use]
pub fn pick_contradiction_winner_loser<'a>(
    a: &'a crate::models::Memory,
    b: &'a crate::models::Memory,
) -> (&'a crate::models::Memory, &'a crate::models::Memory) {
    let a_beats_b = match a.confidence.total_cmp(&b.confidence) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => match a.created_at.cmp(&b.created_at) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal => a.id >= b.id,
        },
    };
    if a_beats_b { (a, b) } else { (b, a) }
}
