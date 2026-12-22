// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

//! #1597 — rerank pool cap + batched cross-encoder forward pass.
//!
//! The counting-mock route is unavailable: `MockCrossEncoder` is a
//! standalone test struct, not a pluggable `CrossEncoder` variant,
//! so call counts cannot be observed through the production enum.
//! Instead the cap is pinned via score mutation: with a query that
//! shares zero tokens with every candidate, the lexical
//! cross-encoder scores every scored pair `0.0`, so a cross-encoded
//! candidate's final score becomes EXACTLY `ORIGINAL_WEIGHT * orig`
//! while an uncapped candidate keeps `orig` bit-for-bit — making
//! "exactly RERANK_POOL_MAX candidates were cross-encoded"
//! observable from the output alone.

use super::*;
use crate::models::Memory;

/// Query with zero token overlap against [`pool_memory`] docs —
/// lexical cross-encoder score is exactly 0.0 for every pair.
const NO_OVERLAP_QUERY: &str = "zzz qqq www";

fn pool_memory(i: i32) -> Memory {
    Memory {
        id: format!("cand-{i}"),
        title: format!("alpha {i}"),
        content: format!("beta gamma {i}"),
        ..Memory::default()
    }
}

/// `n` candidates with distinct ascending original scores
/// `0.01 * (i + 1)`, supplied in ASCENDING order so the cap's
/// pre-sort is load-bearing (not a pass-through of input order).
fn pool(n: i32) -> Vec<(Memory, f64)> {
    (0..n)
        .map(|i| (pool_memory(i), f64::from(i + 1) * 0.01))
        .collect()
}

fn orig_score(i: i32) -> f64 {
    f64::from(i + 1) * 0.01
}

/// Pool of 50 → exactly [`RERANK_POOL_MAX`] candidates get
/// cross-encoder scores (their final scores move to
/// `ORIGINAL_WEIGHT * orig`); the other 30 keep their blended
/// scores bit-for-bit and sort below the reranked head. No
/// candidate is lost.
#[test]
fn rerank_pool_cap_honored_1597() {
    let ce = CrossEncoder::Lexical { degraded: false };
    let n = 50;
    let out = ce.rerank(NO_OVERLAP_QUERY, pool(n));

    assert_eq!(out.len(), 50, "no candidate may be lost");
    let ids: std::collections::HashSet<&str> = out.iter().map(|(m, _)| m.id.as_str()).collect();
    assert_eq!(ids.len(), 50, "no duplicate / dropped ids");

    // Head: the top RERANK_POOL_MAX by original score (i = 30..49,
    // descending), each cross-encoded → ORIGINAL_WEIGHT * orig.
    for (rank, (mem, score)) in out.iter().take(RERANK_POOL_MAX).enumerate() {
        let i = 49 - i32::try_from(rank).expect("rank fits i32");
        assert_eq!(mem.id, format!("cand-{i}"), "head rank {rank}");
        assert!(
            (score - ORIGINAL_WEIGHT * orig_score(i)).abs() < f64::EPSILON,
            "head rank {rank} must carry the cross-encoded blend"
        );
    }

    // Tail: the remaining 30 (i = 29..0, descending), blended
    // scores untouched (bit-for-bit the input score).
    for (off, (mem, score)) in out.iter().skip(RERANK_POOL_MAX).enumerate() {
        let i = 29 - i32::try_from(off).expect("offset fits i32");
        assert_eq!(mem.id, format!("cand-{i}"), "tail offset {off}");
        assert_eq!(
            *score,
            orig_score(i),
            "tail offset {off} must keep its blended score untouched"
        );
    }
}

/// Order correctness: reranked head internally sorted descending,
/// tail internally sorted descending, tail strictly after the head.
#[test]
fn rerank_pool_cap_order_correctness_1597() {
    let ce = CrossEncoder::Lexical { degraded: false };
    let out = ce.rerank(NO_OVERLAP_QUERY, pool(50));
    let head = &out[..RERANK_POOL_MAX];
    let tail = &out[RERANK_POOL_MAX..];
    assert!(
        head.windows(2).all(|w| w[0].1 >= w[1].1),
        "reranked head must be sorted descending"
    );
    assert!(
        tail.windows(2).all(|w| w[0].1 >= w[1].1),
        "uncapped tail must be sorted descending"
    );
    // Every tail member's ORIGINAL score is below every head
    // member's original score (the cap kept the strongest pool).
    let min_head_orig = orig_score(30);
    assert!(
        tail.iter().all(|(_, s)| *s < min_head_orig),
        "tail must hold only candidates the cap excluded"
    );
}

/// Pool exactly at the cap → full rerank (tail empty): every
/// candidate is cross-encoded.
#[test]
fn rerank_pool_at_cap_fully_cross_encoded_1597() {
    let ce = CrossEncoder::Lexical { degraded: false };
    let n = i32::try_from(RERANK_POOL_MAX).expect("cap fits i32");
    let out = ce.rerank(NO_OVERLAP_QUERY, pool(n));
    assert_eq!(out.len(), RERANK_POOL_MAX);
    for (rank, (_, score)) in out.iter().enumerate() {
        let i = n - 1 - i32::try_from(rank).expect("rank fits i32");
        assert!(
            (score - ORIGINAL_WEIGHT * orig_score(i)).abs() < f64::EPSILON,
            "at-cap pool: rank {rank} must be cross-encoded"
        );
    }
}

/// Cap > pool size degenerates to the historical full rerank.
#[test]
fn rerank_cap_gt_pool_degenerates_to_full_rerank_1597() {
    let ce = CrossEncoder::Lexical { degraded: false };
    let out = ce.rerank(NO_OVERLAP_QUERY, pool(5));
    assert_eq!(out.len(), 5);
    for (rank, (_, score)) in out.iter().enumerate() {
        let i = 4 - i32::try_from(rank).expect("rank fits i32");
        assert!(
            (score - ORIGINAL_WEIGHT * orig_score(i)).abs() < f64::EPSILON,
            "small pool: rank {rank} must be cross-encoded (no tail)"
        );
    }
}

/// The G9 multi-query batch path applies the cap per query job.
#[test]
fn rerank_batch_applies_pool_cap_per_query_1597() {
    let ce = CrossEncoder::Lexical { degraded: false };
    let jobs = vec![
        (NO_OVERLAP_QUERY.to_string(), pool(50)),
        (NO_OVERLAP_QUERY.to_string(), pool(50)),
    ];
    let outs = ce.rerank_batch(jobs);
    assert_eq!(outs.len(), 2);
    for out in &outs {
        assert_eq!(out.len(), 50, "per-job candidate count preserved");
        for (off, (_, score)) in out.iter().skip(RERANK_POOL_MAX).enumerate() {
            let i = 29 - i32::try_from(off).expect("offset fits i32");
            assert_eq!(
                *score,
                orig_score(i),
                "per-job tail must keep blended scores untouched"
            );
        }
    }
}

/// The `BatchedReranker` production wrapper inherits the cap via
/// the direct encoder path (lexical traffic never reaches the
/// coalescing worker per #1579 B10).
#[test]
fn batched_reranker_inherits_pool_cap_1597() {
    let br = BatchedReranker::with_reflection_boost(
        CrossEncoder::Lexical { degraded: false },
        ReflectionBoostConfig::disabled(),
    );
    let out = br.rerank(NO_OVERLAP_QUERY, pool(50));
    assert_eq!(out.len(), 50);
    for (off, (_, score)) in out.iter().skip(RERANK_POOL_MAX).enumerate() {
        let i = 29 - i32::try_from(off).expect("offset fits i32");
        assert_eq!(*score, orig_score(i), "wrapper tail untouched");
    }
}

/// #1597 bench evidence — manual run against the REAL neural
/// cross-encoder, resolved from the staged offline cache only (never a
/// download, #9509; stage it with `scripts/ci/stage_hf_cache.py`):
///
/// ```bash
/// AI_MEMORY_NO_CONFIG=1 cargo test --release --lib \
///     issue_1597_neural_rerank_timing_evidence -- --ignored --nocapture
/// ```
///
/// Prints BEFORE (sequential per-pair forward over the full
/// 50-candidate pool — the pre-#1597 `rerank` shape) vs AFTER
/// (capped pool + one batched forward — the shipped path).
#[test]
#[ignore = "#1597 manual bench evidence: loads the real neural cross-encoder"]
fn issue_1597_neural_rerank_timing_evidence() {
    let ce = CrossEncoder::new_neural_staged().expect("staged cross-encoder");
    assert!(
        ce.is_neural(),
        "neural encoder failed to load; timing evidence invalid"
    );
    let bench_pool: Vec<(Memory, f64)> = (0..50)
        .map(|i| {
            let m = Memory {
                id: format!("bench-{i}"),
                title: format!("benchmark candidate number {i} recall pipeline"),
                content: format!(
                    "long-form benchmark document body number {i} with enough \
                     material to exercise the cross-encoder, covering recall \
                     pipeline reranking, cross encoder scoring, candidate \
                     blending and ordering semantics for run {i}"
                ),
                ..Memory::default()
            };
            (m, f64::from(i) * 0.01)
        })
        .collect();
    let query = "how does the recall pipeline rerank candidates";

    // Warm-up (first forward pays one-time allocation cost).
    let _ = ce.score(query, "warmup", "warmup body");

    // BEFORE shape: one full forward per (query, candidate) pair,
    // sequentially, over the entire 50-candidate pool.
    let t0 = Instant::now();
    for (m, _) in &bench_pool {
        let _ = ce.score(query, &m.title, &m.content);
    }
    let before = t0.elapsed();

    // AFTER: shipped path — cap at RERANK_POOL_MAX + single
    // batched forward.
    let t1 = Instant::now();
    let out = ce.rerank(query, bench_pool.clone());
    let after = t1.elapsed();

    assert_eq!(out.len(), 50, "no candidate lost on the neural path");
    eprintln!(
        "#1597 timing (50-candidate pool, CPU): BEFORE sequential-full = {before:?}; \
         AFTER capped+batched = {after:?}"
    );
}
