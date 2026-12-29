// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::test_support::*;
use super::{
    BatchedReranker, CrossEncoder, Ordering, RERANK_POOL_MAX, reranker_pool_size_from,
    resolve_reranker_pool_size,
};
use crate::models::{Memory, Tier};
use std::time::Duration;

fn make_memory(title: &str, content: &str) -> Memory {
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: "test-id".to_string(),
        tier: Tier::Mid,
        namespace: "test".to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

#[test]
fn mock_lexical_new() {
    let ce = MockCrossEncoder::new();
    assert!(!ce.is_neural());
}

#[test]
fn mock_neural_new() {
    let ce = MockCrossEncoder::new_neural();
    assert!(ce.is_neural());
}

#[test]
fn mock_neural_score_deterministic() {
    let ce = MockCrossEncoder::new_neural();
    let s1 = ce.score("query", "title", "content");
    let s2 = ce.score("query", "title", "content");
    assert_eq!(s1, s2);
}

#[test]
fn mock_neural_score_title_match_boost() {
    let ce = MockCrossEncoder::new_neural();
    let s_title_contains = ce.score("apple", "apple pie recipe", "delicious dessert");
    let s_no_match = ce.score("apple", "unrelated", "delicious dessert");
    assert!(
        s_title_contains > s_no_match,
        "title match ({s_title_contains}) should beat no match ({s_no_match})"
    );
}

#[test]
fn mock_neural_score_bounded() {
    let ce = MockCrossEncoder::new_neural();
    for query in &["test", "neural", "reranker", "machine learning"] {
        for title in &["a", "b", "the quick brown"] {
            let s = ce.score(query, title, "content");
            assert!((0.0..=1.0).contains(&s), "score {s} out of bounds");
        }
    }
}

#[test]
fn mock_neural_rerank_reorders() {
    let ce = MockCrossEncoder::new_neural();
    let a = make_memory("neural network", "deep learning with transformers");
    let b = make_memory("grocery list", "milk eggs bread butter");
    let candidates = vec![(b.clone(), 0.3), (a.clone(), 0.2)];
    let reranked = ce.rerank("neural network", candidates);
    // Neural encoder should boost the neural-network-titled memory
    assert_eq!(reranked[0].0.title, "neural network");
}

#[test]
fn mock_neural_rerank_preserves_count() {
    let ce = MockCrossEncoder::new_neural();
    let candidates = vec![
        (make_memory("A", "content a"), 0.5),
        (make_memory("B", "content b"), 0.4),
        (make_memory("C", "content c"), 0.6),
    ];
    let reranked = ce.rerank("test", candidates);
    assert_eq!(reranked.len(), 3);
}

#[test]
fn mock_lexical_path_via_mock() {
    let ce = MockCrossEncoder::new();
    let s = ce.score(
        "network adapter",
        "Network Configuration",
        "the network adapter is connected",
    );
    assert!((0.0..=1.0).contains(&s));
}

#[test]
fn mock_neural_different_from_lexical() {
    let lexical = MockCrossEncoder::new();
    let neural = MockCrossEncoder::new_neural();
    let s_lex = lexical.score("machine learning", "ML title", "neural networks");
    let s_neu = neural.score("machine learning", "ML title", "neural networks");
    // They should use different scoring formulas
    assert_ne!(s_lex, s_neu);
}

// -----------------------------------------------------------------
// H2 (v0.7.0 round-2) + #1867 B7-RR-2 — worker-pool shutdown
// discipline.
//
// Contract: spawning a `BatchedReranker` and dropping it immediately
// must terminate EVERY worker in the pool within a bounded
// wall-clock window. The shared `stop` flag + work-channel
// disconnect close the worst-case (e.g. a stashed `Sender` clone)
// and bound the shutdown latency by the worker's SHUTDOWN_POLL
// cadence, regardless of pool size.
// -----------------------------------------------------------------
#[test]
fn h2_drop_terminates_worker_within_500ms() {
    use std::time::Instant;
    let reranker = BatchedReranker::new(CrossEncoder::new());
    // Exfiltrate the worker handles + the shutdown primitives BEFORE
    // drop so we can observe pool termination from the outside. We
    // re-implement the Drop body inline for the assertion: raise the
    // stop flag, drop the sender, join every worker within a
    // wall-clock budget.
    let mut r = reranker;
    let pool_size = r.pool_size();
    assert!(pool_size >= 1, "pool must have at least one worker");
    let stop = std::sync::Arc::clone(&r.stop);
    let workers = std::mem::take(&mut r.workers);
    // Drop the work-channel sender first to mimic the same
    // disconnect semantics the production Drop sequence produces.
    r.sender.take();
    let start = Instant::now();
    stop.store(true, Ordering::Release);
    // Spawn the joins on a side thread so we can apply a hard
    // wall-clock budget. `JoinHandle::join` does not take a timeout,
    // so the side-thread + deadline form is the idiomatic pattern.
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        for w in workers {
            let _ = w.join();
        }
        let _ = done_tx.send(());
    });
    let observed = done_rx
        .recv_timeout(Duration::from_millis(500))
        .map(|()| Instant::now().duration_since(start));
    assert!(
        observed.is_ok(),
        "BatchedReranker pool ({pool_size} workers) did not terminate \
         within 500ms after shutdown — observed: {observed:?}"
    );
}

// -----------------------------------------------------------------
// #1867 B7-RR-2 (G7-step2) — pool-sizing resolver.
// -----------------------------------------------------------------

#[test]
fn pool_size_from_env_override_wins_and_clamps() {
    // A positive override is honoured verbatim (within the cap).
    assert_eq!(reranker_pool_size_from(Some("3"), Some(16)), 3);
    assert_eq!(reranker_pool_size_from(Some("  7 "), Some(1)), 7);
    // Above the cap → clamped to RERANK_POOL_MAX.
    assert_eq!(
        reranker_pool_size_from(Some("9999"), Some(2)),
        RERANK_POOL_MAX
    );
    // Exactly the cap survives.
    assert_eq!(
        reranker_pool_size_from(Some(&RERANK_POOL_MAX.to_string()), Some(2)),
        RERANK_POOL_MAX
    );
}

#[test]
fn pool_size_from_invalid_env_falls_through_to_detected() {
    // Zero / negative / unparseable all fall through to `detected`.
    assert_eq!(reranker_pool_size_from(Some("0"), Some(4)), 4);
    assert_eq!(reranker_pool_size_from(Some("-2"), Some(4)), 4);
    assert_eq!(reranker_pool_size_from(Some("abc"), Some(4)), 4);
    assert_eq!(reranker_pool_size_from(Some(""), Some(4)), 4);
    // Detected is itself clamped into 1..=cap.
    assert_eq!(reranker_pool_size_from(None, Some(9999)), RERANK_POOL_MAX);
}

#[test]
fn pool_size_defaults_to_one_when_detection_fails() {
    // No override + failed platform query → single worker (the
    // pre-#1867 behaviour), never zero.
    assert_eq!(reranker_pool_size_from(None, None), 1);
    assert_eq!(reranker_pool_size_from(Some("bad"), None), 1);
}

#[test]
fn resolve_pool_size_is_within_bounds() {
    // The live resolver (reads env + host cores) always lands in
    // 1..=RERANK_POOL_MAX.
    let n = resolve_reranker_pool_size();
    assert!(
        (1..=RERANK_POOL_MAX).contains(&n),
        "resolved pool size {n} out of bounds"
    );
}

#[test]
fn constructed_reranker_spawns_a_bounded_pool() {
    // The constructor spawns `resolve_reranker_pool_size()` workers,
    // and reranking still returns correct, descending-sorted output
    // regardless of pool size.
    let r = BatchedReranker::new(CrossEncoder::new());
    let n = r.pool_size();
    assert_eq!(n, resolve_reranker_pool_size());
    assert!((1..=RERANK_POOL_MAX).contains(&n));

    let cands: Vec<(Memory, f64)> = (0..6)
        .map(|i| {
            (
                make_memory(&format!("p{i}"), &format!("alpha gamma body {i}")),
                f64::from(i) * 0.1,
            )
        })
        .collect();
    let out = r.rerank("alpha gamma", cands);
    assert_eq!(out.len(), 6, "no candidate dropped");
    for w in out.windows(2) {
        assert!(w[0].1 >= w[1].1, "results must sort descending");
    }
}

#[test]
fn pool_concurrent_rerank_all_succeed_and_terminate() {
    use std::sync::Arc;
    // Overlapping rerank calls across many threads exercise the
    // multi-worker accept/coalesce/forward path; every call must
    // return correct output and the pool must drain + terminate on
    // drop without hanging.
    let batched = Arc::new(BatchedReranker::new(CrossEncoder::new()));
    assert!(batched.pool_size() >= 1);
    let mut handles = Vec::new();
    for i in 0..16 {
        let b = Arc::clone(&batched);
        handles.push(std::thread::spawn(move || {
            let cands: Vec<(Memory, f64)> = (0..5)
                .map(|j| {
                    (
                        make_memory(
                            &format!("pool-{i}-{j}"),
                            &format!("body {j} alpha gamma rust"),
                        ),
                        0.5,
                    )
                })
                .collect();
            let out = b.rerank_coalesced(&format!("alpha {i}"), cands);
            assert_eq!(out.len(), 5);
            for w in out.windows(2) {
                assert!(w[0].1 >= w[1].1);
            }
        }));
    }
    for h in handles {
        h.join().expect("rerank worker thread panicked");
    }
}
