// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn adversarial_probe_carries_both_tokens_control_carries_one() {
    let adv = probe_query(Scenario::AdversarialBoth, 5);
    assert!(adv.contains("l10signal005"));
    assert!(adv.contains("l10topic005"));
    let ctrl = probe_query(Scenario::FrecencyPositiveControl, 5);
    assert!(ctrl.contains("l10topic005"));
    assert!(!ctrl.contains("l10signal005"));
}

#[test]
fn lever_split_holds_relevant_baseline_and_varies_only_distractor() {
    // Relevant baseline is COLD and identical across the adversarial trio.
    for s in [
        Scenario::AdversarialBoth,
        Scenario::AdversarialPriorityOnly,
        Scenario::AdversarialAccessOnly,
    ] {
        assert_eq!(s.relevant_frecency(), (COLD_PRIORITY, COLD_ACCESS_COUNT));
    }
    // Each lever isolates exactly one term.
    assert_eq!(
        Scenario::AdversarialPriorityOnly.distractor_frecency(),
        (HOT_PRIORITY, COLD_ACCESS_COUNT)
    );
    assert_eq!(
        Scenario::AdversarialAccessOnly.distractor_frecency(),
        (COLD_PRIORITY, HOT_ACCESS_COUNT)
    );
    assert_eq!(
        Scenario::AdversarialBoth.distractor_frecency(),
        (HOT_PRIORITY, HOT_ACCESS_COUNT)
    );
    // Control inverts the alignment: relevant hot, decoy cold.
    assert_eq!(
        Scenario::FrecencyPositiveControl.relevant_frecency(),
        (HOT_PRIORITY, HOT_ACCESS_COUNT)
    );
    assert_eq!(
        Scenario::FrecencyPositiveControl.distractor_frecency(),
        (COLD_PRIORITY, COLD_ACCESS_COUNT)
    );
}

#[test]
fn control_relevant_and_decoy_share_identical_text_modulo_index() {
    // Same template + tokens → FTS ranks them equally, frecency decides.
    let rel = relevant_content(Scenario::FrecencyPositiveControl, 3, 7);
    let dec = distractor_content(Scenario::FrecencyPositiveControl, 3, 7);
    assert_eq!(rel, dec);
    assert!(rel.contains("l10topic003"));
    assert!(!rel.contains("l10signal003"));
}

#[test]
fn distractor_scales_with_corpus_and_leaves_room_for_signal() {
    assert!(distractor_row_count(10_000) > distractor_row_count(1_000));
    for &scale in &[1_000usize, 10_000, 100_000] {
        assert!(signal_row_count() + distractor_row_count(scale) <= effective_corpus_rows(scale));
    }
}

#[test]
fn evaluate_probe_perfect_ranking_scores_one() {
    let mut truth = ClusterTruth {
        query: probe_query(Scenario::AdversarialBoth, 0),
        relevant: HashSet::new(),
        distractor: HashSet::new(),
    };
    for n in 0..12 {
        truth.relevant.insert(format!("rel-{n}"));
    }
    truth.distractor.insert("dis-0".to_string());
    let ranked: Vec<String> = (0..10).map(|n| format!("rel-{n}")).collect();
    let m = evaluate_probe(&ranked, &truth, 10);
    assert!((m.precision - 1.0).abs() < 1e-9);
    assert!((m.ndcg - 1.0).abs() < 1e-9);
    assert!(m.contamination.abs() < 1e-9);
    assert_eq!(m.returned, 10);
}

#[test]
fn evaluate_probe_counts_distractor_contamination() {
    let mut truth = ClusterTruth {
        query: probe_query(Scenario::AdversarialBoth, 0),
        relevant: HashSet::new(),
        distractor: HashSet::new(),
    };
    truth.relevant.insert("rel-0".to_string());
    for n in 0..9 {
        truth.distractor.insert(format!("dis-{n}"));
    }
    let mut ranked = vec!["rel-0".to_string()];
    for n in 0..9 {
        ranked.push(format!("dis-{n}"));
    }
    let m = evaluate_probe(&ranked, &truth, 10);
    assert!((m.precision - 0.1).abs() < 1e-9);
    assert!((m.contamination - 0.9).abs() < 1e-9);
}

/// Small end-to-end run: every scenario executes and produces in-range
/// metrics, and the control's frecency-positive alignment yields
/// HIGHER precision than the both-levers adversarial scenario under the
/// current (frecency-using) scorer.
#[test]
fn run_scale_small_all_scenarios_in_range_and_control_beats_adversarial() {
    let rows = run_scale(1_000, DEFAULT_RELEVANCE_K).unwrap();
    assert_eq!(rows.len(), Scenario::ALL.len());
    for r in &rows {
        assert_eq!(r.k, DEFAULT_RELEVANCE_K);
        assert_eq!(r.probes, NUM_PROBE_CLUSTERS);
        assert!(r.effective_rows >= 1_000);
        assert!((0.0..=1.0).contains(&r.mean_precision_at_k));
        assert!((0.0..=1.0).contains(&r.mean_ndcg_at_k));
        assert!((0.0..=1.0).contains(&r.mean_distractor_contamination_at_k));
    }
    let adversarial = rows
        .iter()
        .find(|r| r.scenario == Scenario::AdversarialBoth.label())
        .unwrap();
    let control = rows
        .iter()
        .find(|r| r.scenario == Scenario::FrecencyPositiveControl.label())
        .unwrap();
    // The healthy scorer uses frecency, so the control (where hot ==
    // relevant) must score at least as high as the adversarial corpus
    // (where hot == noise). A frecency-gutting scorer would collapse
    // this gap — the falsification the control exists to provide.
    assert!(control.mean_precision_at_k >= adversarial.mean_precision_at_k);
}
