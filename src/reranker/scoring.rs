// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;

use super::*;

/// #2608 — the single-query rerank blend, parameterised over a
/// [`PairScorer`] so a test double can drive it without a BERT model.
///
/// Byte-identical to the pre-#2608 body of
/// [`CrossEncoder::rerank_with_reflection_boost`] (which now delegates
/// here) — the L2-8 boost-free equivalence pin
/// (`rerank == rerank_with_reflection_boost(.., disabled())`) still holds.
/// The pre-flight budget gate lives in [`BatchedReranker::rerank_unfloored`]
/// (the production dispatch chokepoint), NOT here, so this core stays a pure
/// blend usable by both the direct path and the coalesced worker.
pub(super) fn rerank_pairs_core(
    scorer: &dyn PairScorer,
    query: &str,
    candidates: Vec<(Memory, f64)>,
    boost_config: &ReflectionBoostConfig,
) -> Vec<(Memory, f64)> {
    let (head, tail) = split_rerank_pool(candidates);
    let ce_scores = scorer.score_pairs(query, &head);
    let mut scored: Vec<(Memory, f64)> = head
        .into_iter()
        .zip(ce_scores)
        .map(|((mem, original_score), ce_score)| {
            let blended =
                ORIGINAL_WEIGHT * original_score + CROSS_ENCODER_WEIGHT * f64::from(ce_score);
            let factor = boost_config.factor_for(&mem);
            (mem, finite_or_floor(blended * factor))
        })
        .collect();
    scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    scored.extend(tail);
    scored
}

/// #2608 — the pre-flight budget DEGRADE result: the pre-rerank hybrid
/// ordering (candidates sorted by their incoming hybrid score descending),
/// with NO neural forward. The caller ([`BatchedReranker::rerank`]) applies
/// the operator's [`RerankerScoreFloor`] to this, so the degrade honours
/// `AI_MEMORY_RERANK_SCORE_FLOOR` exactly as the cross-encoded path does.
///
/// Note the floor was calibrated against the BLENDED post-rerank score
/// (`0.6·original + 0.4·ce`); on the hybrid degrade scale it compares
/// against the raw incoming score. [`RerankerScoreFloor::RelativeToTop`] is
/// scale-invariant (safe); [`RerankerScoreFloor::Absolute`] is
/// scale-sensitive — documented so an operator can reason about the degrade.
pub(super) fn degrade_to_hybrid_ordering(mut candidates: Vec<(Memory, f64)>) -> Vec<(Memory, f64)> {
    candidates.sort_by(|a, b| b.1.total_cmp(&a.1));
    candidates
}

/// v1.0.0 #2576 — should this process construct the neural cross-encoder?
///
/// The rerank stage only runs when recall reached `mode == "hybrid"`, and
/// recall only reaches hybrid when a query embedding was produced. So with
/// no embedder the cross-encoder is UNREACHABLE — every recall returns
/// `mode:keyword` — yet pre-#2576 both boot sites decided on
/// `tier_config.cross_encoder` ALONE, so a deployment whose embedder failed
/// (#1593) or whose API embedder was refused by
/// `AI_MEMORY_INFERENCE_EGRESS` (env #131) still paid the ms-marco model
/// load and its resident memory for a stage that could never fire. On MCP
/// stdio it also paid that load before it could answer `initialize`.
///
/// Gate on the RESOLVED embedder, never on the tier: the tier still reads
/// "autonomous" when the embedder failed, which is precisely the bug.
///
/// Extracted as a pure predicate so the decision is assertable in CI
/// without model weights: whether `new_neural()` yields the neural or the
/// degraded lexical variant depends on the cache the host has staged
/// (#9509), so a test that asserted the resulting VARIANT would test the
/// host, not this decision.
#[must_use]
pub fn should_build_cross_encoder(
    tier_enables_cross_encoder: bool,
    embedder_present: bool,
) -> bool {
    tier_enables_cross_encoder && embedder_present
}

/// v1.0.0 #2576 — build the padding + truncation configured tokenizer the
/// batched cross-encoder forward consumes.
///
/// Extracted as a pure function of `(source tokenizer, max_seq)` so the
/// configuration is assertable in CI without model weights: the neural
/// forward itself is unreachable on a CI host (no HF cache, no egress), but
/// the tokenizer configuration that governs its input shape is not.
///
/// **Padding is [`tokenizers::PaddingStrategy::BatchLongest`], NOT a fixed
/// pad to `max_seq`.** This distinction is load-bearing and was mis-stated
/// in the #1604 rationale: the batch is padded to the longest sequence
/// *present in that batch*, so a corpus of short memories never pays for
/// the cap. `max_seq` is a TRUNCATION bound — it only binds when a pair
/// actually tokenizes longer than the cap, and when it binds it DISCARDS
/// document tokens the cross-encoder would otherwise have scored.
///
/// # Errors
///
/// Propagates a tokenizer error from `with_truncation`.
pub(super) fn build_batch_tokenizer(source: &Tokenizer, max_seq: usize) -> Result<Tokenizer> {
    let mut configured = source.clone();
    let padding = tokenizers::PaddingParams {
        strategy: tokenizers::PaddingStrategy::BatchLongest,
        direction: tokenizers::PaddingDirection::Right,
        pad_id: 0,
        pad_type_id: 0,
        pad_token: "[PAD]".to_string(),
        ..Default::default()
    };
    configured.with_padding(Some(padding));
    let truncation = tokenizers::TruncationParams {
        max_length: max_seq,
        ..Default::default()
    };
    configured
        .with_truncation(Some(truncation))
        .map_err(|e| anyhow::anyhow!("failed to set rerank truncation: {e}"))?;
    Ok(configured)
}

/// v0.7.0 L2-8 — default multiplicative boost applied to `Reflection`-kind
/// memories AFTER cross-encoder reranking. Reflections summarise multiple
/// observations, so abstraction-shaped queries ("what patterns...",
/// "what are recurring themes...") should preferentially surface them.
/// Default value `1.2` sits in the band where a reflection with a base
/// score equal to its source observations consistently lifts into the
/// top-5 without dragging mediocre reflections above well-matched
/// observations. Re-exported from `crate::models::config_defaults`.
pub use crate::models::config_defaults::DEFAULT_REFLECTION_BOOST;

/// v0.7.0 L2-8 — default per-depth additional multiplier increment.
/// `per_depth_factor = 1.0 + per_depth_increment * reflection_depth`.
/// Deeper reflections (reflections-on-reflections) compress more
/// observations, so a small per-depth bump is justified. Re-exported from
/// `crate::models::config_defaults`.
pub use crate::models::config_defaults::DEFAULT_REFLECTION_PER_DEPTH_INCREMENT;

// v0.7.0 L2-8 — default depth cap. Past this depth the per-depth
// multiplier stops growing; reflections deeper than the cap still receive
// the cap-evaluated boost (operator policy may refuse the write entirely,
// but the reranker side never produces an unbounded multiplier). #1680 —
// re-exported from the crate root so this reranker cap and the governance
// default (`GovernancePolicy::effective_max_reflection_depth`) share ONE
// definition and can never drift.
pub use crate::DEFAULT_REFLECTION_MAX_DEPTH_CAP;

/// v0.7.0 L2-8 — configuration for the reflection-aware reranker boost.
///
/// The boost is applied AFTER the cross-encoder blend (i.e. it does NOT
/// participate in the `0.6 * original + 0.4 * cross_encoder` scoring
/// formula). Boost shape:
///
/// ```text
/// per_depth_factor = 1.0 + per_depth_increment * min(reflection_depth, max_depth_cap)
/// final_score      = base_score * (kind == Reflection ? boost * per_depth_factor : 1.0)
/// ```
///
/// Default factor = `1.2` (see [`DEFAULT_REFLECTION_BOOST`]). Setting
/// `boost = 1.0` makes the reranker reproduce its pre-L2-8 behavior
/// exactly — a deliberate kill-switch for the recall regression suite.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReflectionBoostConfig {
    /// Multiplicative boost applied to `Reflection`-kind memories.
    /// Default `1.2`. `1.0` disables the boost.
    pub boost: f32,
    /// Per-depth additional multiplier increment. Default `0.05`.
    pub per_depth_increment: f32,
    /// Depth cap for the per-depth multiplier. Default `3` (mirrors
    /// the compiled-in default of
    /// `GovernancePolicy::effective_max_reflection_depth`). Larger
    /// `reflection_depth` values are clamped to this cap so the
    /// reranker never produces an unbounded multiplier.
    pub max_depth_cap: u32,
}

impl Default for ReflectionBoostConfig {
    fn default() -> Self {
        Self {
            boost: DEFAULT_REFLECTION_BOOST,
            per_depth_increment: DEFAULT_REFLECTION_PER_DEPTH_INCREMENT,
            max_depth_cap: DEFAULT_REFLECTION_MAX_DEPTH_CAP,
        }
    }
}

impl ReflectionBoostConfig {
    /// Pin to pre-L2-8 behavior: `boost = 1.0` ⇒ multiplier is always
    /// `1.0` regardless of memory kind or depth. Used by the regression
    /// test that proves the new pathway is a *pure addition* over the RC
    /// behavior.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            boost: 1.0,
            per_depth_increment: 0.0,
            max_depth_cap: 0,
        }
    }

    /// Compute the multiplicative factor for a given memory. Returns
    /// `1.0` for non-reflections; `boost * per_depth_factor` for
    /// reflections (with `reflection_depth` clamped to `max_depth_cap`).
    ///
    /// Pulled out so the same arithmetic is shared by both the per-query
    /// `rerank` and the G9 batched `rerank_batch` codepaths — there is
    /// exactly one place to audit the multiplier shape.
    #[must_use]
    pub fn factor_for(&self, mem: &Memory) -> f64 {
        if !matches!(mem.memory_kind, crate::models::MemoryKind::Reflection) {
            return 1.0;
        }
        // `reflection_depth` is stored as i32 (SQL signed) but the
        // governance accessor returns u32; the column DEFAULT is 0 and
        // negative values would already have been rejected by the
        // `memory_reflect` write path. Clamp to non-negative defensively
        // so a bad write upstream can't produce a negative multiplier.
        let depth = u32::try_from(mem.reflection_depth.max(0)).unwrap_or(0);
        let depth_clamped = depth.min(self.max_depth_cap);
        let per_depth_factor =
            f64::from(self.per_depth_increment).mul_add(f64::from(depth_clamped), 1.0);
        f64::from(self.boost) * per_depth_factor
    }
}

// ---------------------------------------------------------------------------
// Lexical cross-encoder (original implementation)
// ---------------------------------------------------------------------------

pub(super) fn lexical_score(query: &str, title: &str, content: &str) -> f32 {
    let query_terms = tokenize(query);
    if query_terms.is_empty() {
        return 0.0;
    }

    let title_terms = tokenize(title);
    let content_terms = tokenize(content);

    let doc_terms: HashSet<&str> = title_terms
        .iter()
        .chain(content_terms.iter())
        .copied()
        .collect();
    let query_set: HashSet<&str> = query_terms.iter().copied().collect();

    // 1. Jaccard term overlap
    #[allow(clippy::cast_precision_loss)]
    let intersection = query_set.intersection(&doc_terms).count() as f32;
    #[allow(clippy::cast_precision_loss)]
    let union = query_set.union(&doc_terms).count() as f32;
    let jaccard = if union > 0.0 {
        intersection / union
    } else {
        0.0
    };

    // 2. TF-IDF-like term weighting
    let doc_all: Vec<&str> = title_terms
        .iter()
        .chain(content_terms.iter())
        .copied()
        .collect();
    let tf_idf = tfidf_score(&query_terms, &doc_all);

    // 3. Bigram overlap bonus
    let query_bigrams = bigrams(&query_terms);
    let doc_bigrams = bigrams(&doc_all);
    let bigram_overlap = if query_bigrams.is_empty() {
        0.0
    } else {
        let doc_bigram_set: HashSet<(&str, &str)> = doc_bigrams.into_iter().collect();
        #[allow(clippy::cast_precision_loss)]
        let hits = query_bigrams
            .iter()
            .filter(|b| doc_bigram_set.contains(b))
            .count() as f32;
        #[allow(clippy::cast_precision_loss)]
        let query_bigrams_len = query_bigrams.len() as f32;
        hits / query_bigrams_len
    };

    // 4. Title match bonus
    let title_set: HashSet<&str> = title_terms.iter().copied().collect();
    #[allow(clippy::cast_precision_loss)]
    let title_hits = query_set.intersection(&title_set).count() as f32;
    #[allow(clippy::cast_precision_loss)]
    let title_bonus = if query_set.is_empty() {
        0.0
    } else {
        title_hits / query_set.len() as f32
    };

    let raw = 0.30 * jaccard + 0.30 * tf_idf + 0.20 * bigram_overlap + 0.20 * title_bonus;
    raw.clamp(0.0, 1.0)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

pub(super) fn tokenize(text: &str) -> Vec<&str> {
    text.split(|c: char| !c.is_alphanumeric() && c != '\'')
        .filter(|w| !w.is_empty())
        .collect()
}

pub(super) fn tfidf_score(query_terms: &[&str], doc_tokens: &[&str]) -> f32 {
    if doc_tokens.is_empty() || query_terms.is_empty() {
        return 0.0;
    }

    let mut tf_map: HashMap<&str, usize> = HashMap::new();
    for &tok in doc_tokens {
        *tf_map.entry(tok).or_insert(0) += 1;
    }

    #[allow(clippy::cast_precision_loss)]
    let total = doc_tokens.len() as f32;
    #[allow(clippy::cast_precision_loss)]
    let unique = tf_map.len() as f32;

    let mut score_sum: f32 = 0.0;
    let query_lower: Vec<String> = query_terms.iter().map(|t| t.to_lowercase()).collect();

    for qt in &query_lower {
        #[allow(clippy::cast_precision_loss)]
        let tf = tf_map
            .iter()
            .filter(|(k, _)| k.to_lowercase() == *qt)
            .map(|(_, &v)| v)
            .sum::<usize>() as f32;

        if tf == 0.0 {
            continue;
        }

        let tf_norm = tf / total;
        #[allow(clippy::cast_precision_loss)]
        let doc_freq = tf_map.keys().filter(|k| k.to_lowercase() == *qt).count() as f32;
        let idf = (unique / (1.0 + doc_freq)).ln() + 1.0;

        score_sum += tf_norm * idf;
    }

    #[allow(clippy::cast_precision_loss)]
    let max_possible = query_lower.len() as f32;
    (score_sum / max_possible).clamp(0.0, 1.0)
}

pub(super) fn bigrams<'a>(tokens: &'a [&str]) -> Vec<(&'a str, &'a str)> {
    tokens.windows(2).map(|w| (w[0], w[1])).collect()
}
