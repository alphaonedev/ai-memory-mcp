// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

/// #1604 — process-wide rerank sequence-cap seeding: the first
/// [`set_rerank_max_seq`] writer wins and later writes are no-ops.
///
/// Order-independent by construction: other tests in this binary
/// may legitimately seed the process-wide `OnceLock` first (any
/// test that walks the `daemon_runtime` boot ladder does), so this
/// test asserts only the post-seed immutability contract — it
/// seeds (or observes the earlier seed), then proves a second
/// write cannot change the value. The unseeded-default fallback
/// is pinned by `resolve_reranker_1604_max_seq_ladder` (resolver
/// layer, no OnceLock) instead. The pre-fix form asserted the
/// unseeded default first and was order-dependent — green locally,
/// red under CI's impact-aware test ordering.
#[test]
fn rerank_max_seq_1604_seed_once_semantics() {
    set_rerank_max_seq(192);
    let settled = rerank_max_seq();
    assert!(
        settled > 0,
        "settled value must be a real cap (ours or an earlier boot seed), got {settled}"
    );
    set_rerank_max_seq(64);
    assert_eq!(
        rerank_max_seq(),
        settled,
        "first writer must win — a later set_rerank_max_seq call must be a no-op"
    );
}

/// #1531 M13 — a NaN original score must not nondeterministically
/// hold the top rank. Pre-fix, the blended NaN compared `Equal` to
/// every finite score under `partial_cmp(..).unwrap_or(Equal)`, so
/// the stable sort left the poisoned candidate in its input
/// position (here: first). Post-fix non-finite scores clamp to
/// `f64::MIN` and sink to the bottom.
#[test]
fn nan_scored_candidate_sinks_to_bottom_m13() {
    let ce = CrossEncoder::Lexical { degraded: false };
    let poisoned = make_memory("poisoned", "irrelevant body");
    let good = make_memory("network configuration", "network configuration body");
    let out = ce.rerank(
        "network configuration",
        vec![(poisoned, f64::NAN), (good, 0.9)],
    );
    assert_eq!(
        out[0].0.title, "network configuration",
        "finite-scored candidate must outrank the NaN-poisoned one"
    );
    assert_eq!(out[1].0.title, "poisoned");
    assert_eq!(
        out[1].1,
        f64::MIN,
        "non-finite blended score must clamp to the ranking floor"
    );

    // Boost-aware path takes the same clamp.
    let poisoned = make_memory("poisoned", "irrelevant body");
    let good = make_memory("network configuration", "network configuration body");
    let out = ce.rerank_with_reflection_boost(
        "network configuration",
        vec![(poisoned, f64::NAN), (good, 0.9)],
        &ReflectionBoostConfig::disabled(),
    );
    assert_eq!(out[0].0.title, "network configuration");
    assert_eq!(out[1].1, f64::MIN);
}

#[test]
fn lexical_score_returns_zero_for_empty_query() {
    assert_eq!(lexical_score("", "some title", "some content"), 0.0);
}

#[test]
fn lexical_score_returns_zero_for_no_overlap() {
    let s = lexical_score("quantum physics", "grocery list", "milk eggs bread butter");
    assert!(s < 0.05, "expected near-zero, got {s}");
}

#[test]
fn lexical_score_rewards_title_match() {
    let content = "This document discusses network configuration for LAN setups.";
    let s_title_match = lexical_score(
        "network configuration",
        "Network Configuration Guide",
        content,
    );
    let s_no_title = lexical_score("network configuration", "Unrelated Title", content);
    assert!(
        s_title_match > s_no_title,
        "title match ({s_title_match}) should beat no title match ({s_no_title})"
    );
}

#[test]
fn lexical_score_is_bounded_zero_one() {
    let s = lexical_score(
        "the quick brown fox jumps over the lazy dog",
        "the quick brown fox",
        "the quick brown fox jumps over the lazy dog and more words",
    );
    assert!((0.0..=1.0).contains(&s), "score {s} out of bounds");
}

#[test]
fn rerank_reorders_candidates() {
    let ce = CrossEncoder::new();
    let a = make_memory("Rust cross-encoder", "cross-encoder reranking for search");
    let b = make_memory("Grocery list", "milk eggs bread butter cheese");
    let candidates = vec![(b.clone(), 0.55), (a.clone(), 0.45)];
    let reranked = ce.rerank("cross-encoder reranking", candidates);
    assert_eq!(reranked[0].0.title, "Rust cross-encoder");
}

#[test]
fn rerank_preserves_candidate_count() {
    let ce = CrossEncoder::new();
    let candidates = vec![
        (make_memory("A", "alpha"), 0.5),
        (make_memory("B", "beta"), 0.6),
        (make_memory("C", "gamma"), 0.7),
    ];
    let reranked = ce.rerank("alpha", candidates);
    assert_eq!(reranked.len(), 3);
}

#[test]
fn bigram_overlap_boosts_phrase_match() {
    let s_phrase = lexical_score(
        "network adapter",
        "title",
        "the network adapter is connected to the LAN",
    );
    let s_scattered = lexical_score(
        "network adapter",
        "title",
        "the adapter handles the network traffic independently",
    );
    assert!(
        s_phrase > s_scattered,
        "phrase match ({s_phrase}) should beat scattered ({s_scattered})"
    );
}

// -----------------------------------------------------------------
// W11/S11b — input-count invariants for the rerank() API
// -----------------------------------------------------------------

#[test]
fn test_rerank_preserves_input_count_heuristic() {
    let ce = CrossEncoder::new();
    // Build 5 distinct candidates with varied original scores.
    let candidates: Vec<(Memory, f64)> = (0..5)
        .map(|i| {
            (
                make_memory(
                    &format!("title {i}"),
                    &format!("content body number {i} with some words"),
                ),
                f64::from(i) * 0.1,
            )
        })
        .collect();
    let query = "title content body";
    let reranked = ce.rerank(query, candidates);
    assert_eq!(
        reranked.len(),
        5,
        "heuristic rerank must preserve candidate count, got {} = {:?}",
        reranked.len(),
        reranked
            .iter()
            .map(|(m, s)| (&m.title, *s))
            .collect::<Vec<_>>()
    );
    // Sorted descending by final score (rerank contract).
    for w in reranked.windows(2) {
        assert!(
            w[0].1 >= w[1].1,
            "rerank output must be descending by score: {} < {}",
            w[0].1,
            w[1].1
        );
    }
}

#[test]
fn test_rerank_zero_candidates_returns_empty_heuristic() {
    let ce = CrossEncoder::new();
    let reranked = ce.rerank("query", Vec::new());
    assert!(reranked.is_empty());
}

// Neural variant: gated to avoid pulling 80MB BERT weights at test time.
// Run with `--features test-with-models` once the cross-encoder feature
// exists upstream.
#[cfg(feature = "test-with-models")]
#[test]
fn test_rerank_preserves_input_count_neural_if_available() {
    let ce = CrossEncoder::new_neural_staged().expect("staged cross-encoder");
    let candidates: Vec<(Memory, f64)> = (0..5)
        .map(|i| (make_memory(&format!("t{i}"), &format!("body {i}")), 0.5))
        .collect();
    let reranked = ce.rerank("body", candidates);
    assert_eq!(reranked.len(), 5);
}

// -----------------------------------------------------------------
// W12-E — heuristic-path branch coverage for reranker.rs
//
// Targets the Lexical variant only. The Neural variant requires
// downloading 80+ MB of BERT weights from HuggingFace Hub and is
// gated behind `feature = "test-with-models"`.
// -----------------------------------------------------------------

#[test]
fn w12e_default_is_lexical() {
    let ce = CrossEncoder::default();
    assert!(!ce.is_neural(), "Default::default() must return Lexical");
}

#[test]
fn w12e_new_returns_lexical() {
    let ce = CrossEncoder::new();
    assert!(!ce.is_neural());
}

#[test]
fn w12e_score_dispatch_lexical_matches_helper() {
    // The CrossEncoder::score() dispatcher must delegate to lexical_score()
    // for the Lexical variant. Compute both and assert exact equality.
    let ce = CrossEncoder::new();
    let q = "rust async runtime";
    let title = "Tokio: Rust async runtime";
    let content = "Tokio is an async runtime for the Rust programming language.";
    let via_dispatcher = ce.score(q, title, content);
    let direct = lexical_score(q, title, content);
    assert!((via_dispatcher - direct).abs() < f32::EPSILON);
}

#[test]
fn w12e_score_empty_inputs_safe() {
    let ce = CrossEncoder::new();
    // Empty query → 0.0 by short-circuit in lexical_score
    assert_eq!(ce.score("", "title", "content"), 0.0);
    // Empty title and content with non-empty query — must not panic
    let s = ce.score("query", "", "");
    assert!((0.0..=1.0).contains(&s));
    // Whitespace-only query treated as empty after tokenization
    let s_ws = ce.score("   \t\n", "title", "content");
    assert_eq!(s_ws, 0.0);
    // Punctuation-only query also yields no tokens
    let s_punct = ce.score("!?.,;:", "title", "content");
    assert_eq!(s_punct, 0.0);
}

#[test]
fn w12e_lexical_score_is_bounded_for_unicode_and_long() {
    // Mixed Unicode tokens with apostrophes, accents, emoji boundaries.
    let s_unicode = lexical_score(
        "café résumé d'oeuvre",
        "Le Café d'Oeuvre",
        "résumé du café avec d'oeuvre noté",
    );
    assert!(
        (0.0..=1.0).contains(&s_unicode),
        "unicode score {s_unicode} out of bounds"
    );

    // Very long content stresses the length-normalization branches.
    let huge = "alpha beta gamma delta ".repeat(2_500);
    let s_long = lexical_score("alpha gamma", "headline", &huge);
    assert!(
        (0.0..=1.0).contains(&s_long),
        "long score {s_long} out of bounds"
    );
}

#[test]
fn w12e_lexical_score_perfect_overlap_high() {
    // 100% query overlap with title and content should produce a high
    // (but bounded) score.
    let s = lexical_score(
        "alpha beta gamma",
        "alpha beta gamma",
        "alpha beta gamma alpha beta gamma",
    );
    assert!(s > 0.5, "expected high score for perfect overlap, got {s}");
    assert!(s <= 1.0);
}

#[test]
fn w12e_tfidf_score_empty_doc_returns_zero() {
    // Branch: doc_tokens.is_empty() → 0.0 short-circuit.
    let q = vec!["alpha", "beta"];
    let doc: Vec<&str> = Vec::new();
    assert_eq!(tfidf_score(&q, &doc), 0.0);
}

#[test]
fn w12e_tfidf_score_empty_query_returns_zero() {
    // Branch: query_terms.is_empty() → 0.0 short-circuit.
    let q: Vec<&str> = Vec::new();
    let doc = vec!["alpha", "beta", "gamma"];
    assert_eq!(tfidf_score(&q, &doc), 0.0);
}

#[test]
fn w12e_tfidf_score_no_matching_terms() {
    // Query terms entirely absent from doc → tf == 0 continue branch.
    let q = vec!["xenon", "kryptonite"];
    let doc = vec!["alpha", "beta", "gamma"];
    let s = tfidf_score(&q, &doc);
    assert_eq!(s, 0.0);
}

#[test]
fn w12e_tfidf_score_partial_match_bounded() {
    // Mixed presence/absence; clamp branch reachable.
    let q = vec!["alpha", "missing"];
    let doc = vec!["alpha", "alpha", "beta", "gamma"];
    let s = tfidf_score(&q, &doc);
    assert!((0.0..=1.0).contains(&s));
    assert!(s > 0.0);
}

#[test]
fn w12e_bigrams_empty_and_single_and_multi() {
    // Empty input → empty bigram list.
    let empty: Vec<&str> = Vec::new();
    assert!(bigrams(&empty).is_empty());

    // Single token → no bigrams (windows(2) yields nothing).
    let one = vec!["solo"];
    assert!(bigrams(&one).is_empty());

    // Multi-token → N-1 bigrams.
    let three = vec!["a", "b", "c"];
    let bg = bigrams(&three);
    assert_eq!(bg, vec![("a", "b"), ("b", "c")]);
}

#[test]
fn w12e_tokenize_handles_apostrophe_and_unicode() {
    // Apostrophes are preserved (e.g., "don't"), other punctuation splits.
    let toks = tokenize("don't stop, I won't!");
    assert!(toks.contains(&"don't"));
    assert!(toks.contains(&"won't"));
    assert!(toks.contains(&"stop"));
    assert!(toks.contains(&"I"));

    // Pure-punctuation yields no tokens.
    let none = tokenize("!!!,,,;;;");
    assert!(none.is_empty());

    // Empty string yields no tokens.
    let empty = tokenize("");
    assert!(empty.is_empty());

    // Unicode alphanumerics survive (café = 4 alphanumeric chars).
    let unicode = tokenize("café résumé");
    assert_eq!(unicode.len(), 2);
}

#[test]
fn w12e_rerank_single_candidate_keeps_it() {
    let ce = CrossEncoder::new();
    let only = make_memory("solo title", "solo content body");
    let out = ce.rerank("solo", vec![(only.clone(), 0.42)]);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0.title, "solo title");
    // Final score is a blend of original and CE score, both nonneg.
    assert!(out[0].1 >= 0.0);
}

#[test]
fn w12e_rerank_identical_originals_stable_under_score() {
    // When original scores are identical, ordering is determined by the
    // CE score. The candidate whose title/content overlaps the query
    // should rank first.
    let ce = CrossEncoder::new();
    let on_topic = make_memory("rust async runtime", "rust async runtime tokio");
    let off_topic = make_memory("grocery", "milk eggs bread");
    let out = ce.rerank(
        "rust async",
        vec![(off_topic.clone(), 0.5), (on_topic.clone(), 0.5)],
    );
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].0.title, "rust async runtime");
}

#[test]
fn w12e_rerank_descending_invariant_holds_across_shapes() {
    // Property-style: irrespective of input shape, output is sorted desc.
    let ce = CrossEncoder::new();
    let cands: Vec<(Memory, f64)> = vec![
        (make_memory("a", "alpha words"), 0.10),
        (make_memory("b", "beta words"), 0.95),
        (make_memory("c", "gamma alpha"), 0.55),
        (make_memory("d", ""), 0.0),
        (make_memory("", "empty title doc"), 0.30),
    ];
    let out = ce.rerank("alpha", cands);
    assert_eq!(out.len(), 5);
    for w in out.windows(2) {
        assert!(
            w[0].1 >= w[1].1,
            "non-descending pair: {} then {}",
            w[0].1,
            w[1].1
        );
    }
}

#[test]
fn w12e_lexical_score_no_title_branch_via_empty_title() {
    // Empty title means title_set is empty; title_bonus == 0.0.
    // query_set non-empty so the else branch (title_hits / |Q|) runs.
    let s_empty_title = lexical_score("alpha beta", "", "alpha beta gamma");
    let s_with_title = lexical_score("alpha beta", "alpha beta", "alpha beta gamma");
    assert!(s_with_title >= s_empty_title);
    assert!((0.0..=1.0).contains(&s_empty_title));
}

#[test]
fn w12e_lexical_score_query_terms_only_in_title() {
    // Title contains all query terms; content has none.
    let s = lexical_score("rust crate", "Rust Crate Index", "unrelated body text");
    assert!(s > 0.0);
    assert!(s <= 1.0);
}

// PR-9i — buffer coverage uplift.

#[test]
fn pr9i_new_neural_dual_outcome() {
    // #9509/#9515: one exact outcome. The neural constructor over an
    // EMPTY hub (never the network, never the host cache) takes the
    // documented degrade path: the lexical encoder marked degraded,
    // scoring within [0.0, 1.0].
    let hub = tempfile::tempdir().expect("empty hub");
    let ce = CrossEncoder::new_neural_in(hub.path());
    assert!(
        !ce.is_neural(),
        "an empty hub must not build the neural encoder"
    );
    assert!(
        ce.is_degraded_lexical(),
        "an empty hub must degrade to the lexical encoder"
    );
    let s = ce.score("query", "title", "content");
    assert!((0.0..=1.0).contains(&s), "score {s} out of bounds");
}
