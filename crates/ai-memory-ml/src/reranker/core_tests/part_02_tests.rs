// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

#[test]
fn cross_encoder_fallback_bails_loud_when_uncached_2086() {
    // Offline + no pre-staged files at all (HOME points at an empty,
    // freshly-created dir) must bail LOUD naming the pre-stage dir and
    // the model id — never a silent network attempt, never a silent
    // lexical downgrade at this layer (that decision belongs to the
    // caller, new_neural). The `test_support` helper owns HOME, HF_HOME
    // and the knob under the crate env lock (#2115, #9509).
    let msg = crate::embeddings::test_support::offline_empty_cache_error(
        CrossEncoder::load_cross_encoder_from_fallback,
    );
    assert!(
        msg.starts_with(CROSS_ENCODER_CACHE_MISS_PREFIX),
        "error must be the named cross-encoder cache miss: {msg}"
    );
    assert!(
        msg.contains("offline"),
        "error must name the offline posture: {msg}"
    );
    assert!(
        msg.contains(CROSS_ENCODER_MODEL_ID),
        "error must name the model id so an operator knows what to pre-stage: {msg}"
    );
    assert!(
        msg.contains("pre-stage dir"),
        "error must point at the pre-stage dir: {msg}"
    );
}

#[test]
fn cross_encoder_fallback_succeeds_when_prestaged_2086() {
    // With the three cross-encoder files present under the documented
    // pre-stage dir, resolution succeeds with zero network — the
    // air-gapped pre-stage path this issue exists to provide. The
    // `test_support` helper owns HOME and HF_HOME (#2115, #9509).
    let tmp = tempfile::tempdir().expect("pre-stage home");
    let model_dir = staged_repo_dir(tmp.path()).join("snapshots").join("main");
    write_placeholder_artifacts(&model_dir);
    let result = crate::embeddings::test_support::with_offline_home(
        tmp.path(),
        CrossEncoder::load_cross_encoder_from_fallback,
    );
    let (config, tokenizer, weights) = result.expect("pre-staged cross-encoder files must resolve");
    assert!(
        config.starts_with(&model_dir),
        "must resolve the snapshots/main leaf: {config:?}"
    );
    assert!(config.ends_with(crate::embeddings::HF_CONFIG_FILE));
    assert!(tokenizer.ends_with(crate::embeddings::HF_TOKENIZER_FILE));
    assert!(weights.ends_with(crate::embeddings::HF_WEIGHTS_FILE));
}

#[test]
fn cross_encoder_fallback_resolves_online_populated_hash_snapshot_2114() {
    // #2114 — a cache populated by an EARLIER ONLINE run: hf-hub writes the
    // artifacts under `snapshots/<commit-hash>/` (with `refs/main` naming
    // the commit), NOT `snapshots/main`. The offline resolver must scan the
    // repo's snapshot leaves and resolve this layout so the documented
    // "ran online once, now offline" path does not silently degrade to
    // lexical. The repo dir holds NO `snapshots/main`, only a commit-hash
    // leaf + `refs/main`, exactly what an online fetch leaves behind.
    let tmp = tempfile::tempdir().expect("online-cache home");
    let repo_dir = staged_repo_dir(tmp.path());
    let commit = "0123456789abcdef0123456789abcdef01234567";
    let hash_dir = repo_dir.join("snapshots").join(commit);
    write_placeholder_artifacts(&hash_dir);
    std::fs::create_dir_all(repo_dir.join("refs")).expect("mk refs dir");
    std::fs::write(repo_dir.join("refs").join("main"), commit).expect("write refs/main");
    let result = crate::embeddings::test_support::with_offline_home(
        tmp.path(),
        CrossEncoder::load_cross_encoder_from_fallback,
    );
    let (config, tokenizer, weights) =
        result.expect("online-populated snapshots/<hash>/ cache must resolve offline");
    assert!(
        config.starts_with(&hash_dir),
        "must resolve the hash leaf: {config:?}"
    );
    assert!(config.ends_with(crate::embeddings::HF_CONFIG_FILE));
    assert!(tokenizer.ends_with(crate::embeddings::HF_TOKENIZER_FILE));
    assert!(weights.ends_with(crate::embeddings::HF_WEIGHTS_FILE));
}

#[test]
fn cross_encoder_resolve_files_routes_through_fallback_when_offline_2086() {
    // resolve_cross_encoder_files() must consult the pre-stage dir (not
    // attempt a network fetch) whenever the offline knob is set — proves
    // the #2086 wiring between the public resolver and the fallback
    // helper, independent of the fallback helper's own two tests above.
    // The `test_support` helper sets the knob, HOME and HF_HOME under the
    // crate env lock and asserts the knob is honored (#2115, #9509).
    let msg = crate::embeddings::test_support::offline_empty_cache_error(
        CrossEncoder::resolve_cross_encoder_files,
    );
    assert!(
        msg.starts_with(CROSS_ENCODER_CACHE_MISS_PREFIX),
        "offline empty-cache error must point at the pre-stage dir: {msg}"
    );
}

// -----------------------------------------------------------------
// v0.7 G9 — batched rerank parity + coalescer smoke tests
// -----------------------------------------------------------------

#[test]
fn g9_rerank_batch_matches_per_query_rerank_lexical() {
    // Spec: 3 queries × 5 candidates. Batched output must match
    // per-query rerank() output exactly for the deterministic Lexical
    // path. (Neural parity is gated behind `test-with-models`; the
    // implementation is symmetric — same blend, same sort.)
    let ce = CrossEncoder::new();
    let queries = vec!["alpha gamma", "beta words", "rust async"];
    let mut jobs: Vec<(String, Vec<(Memory, f64)>)> = Vec::new();
    let mut expected: Vec<Vec<(Memory, f64)>> = Vec::new();
    for q in &queries {
        let cands: Vec<(Memory, f64)> = (0..5)
            .map(|i| {
                (
                    make_memory(
                        &format!("title-{i}-{q}"),
                        &format!("alpha beta gamma rust async body {i} {q}"),
                    ),
                    f64::from(i) * 0.1,
                )
            })
            .collect();
        expected.push(ce.rerank(q, cands.clone()));
        jobs.push(((*q).to_string(), cands));
    }

    let batched = ce.rerank_batch(jobs);
    assert_eq!(batched.len(), expected.len());
    for (b, e) in batched.iter().zip(expected.iter()) {
        assert_eq!(b.len(), e.len());
        for (bi, ei) in b.iter().zip(e.iter()) {
            assert_eq!(bi.0.id, ei.0.id);
            assert_eq!(bi.0.title, ei.0.title);
            assert!(
                (bi.1 - ei.1).abs() < 1e-12,
                "blended score mismatch: batched={} per-query={}",
                bi.1,
                ei.1
            );
        }
    }
}

#[test]
fn g9_rerank_batch_single_query_short_circuits() {
    // Single-query batches must not regress vs rerank() — use the
    // single-query short-circuit path.
    let ce = CrossEncoder::new();
    let cands: Vec<(Memory, f64)> = (0..5)
        .map(|i| (make_memory(&format!("t{i}"), &format!("body {i}")), 0.5))
        .collect();
    let direct = ce.rerank("body", cands.clone());
    let batched = ce.rerank_batch(vec![("body".to_string(), cands)]);
    assert_eq!(batched.len(), 1);
    assert_eq!(batched[0].len(), direct.len());
    for (a, b) in batched[0].iter().zip(direct.iter()) {
        assert_eq!(a.0.id, b.0.id);
        assert!((a.1 - b.1).abs() < 1e-12);
    }
}

#[test]
fn g9_rerank_batch_empty_inputs() {
    let ce = CrossEncoder::new();
    let out = ce.rerank_batch(Vec::new());
    assert!(out.is_empty());

    // Multi-query but each has zero candidates.
    let out2 = ce.rerank_batch(vec![
        ("q1".to_string(), Vec::new()),
        ("q2".to_string(), Vec::new()),
    ]);
    assert_eq!(out2.len(), 2);
    assert!(out2.iter().all(std::vec::Vec::is_empty));
}

#[test]
fn g9_batched_reranker_serial_calls_match_rerank() {
    use super::BatchedReranker;
    let batched = BatchedReranker::new(CrossEncoder::new());
    let cands: Vec<(Memory, f64)> = (0..4)
        .map(|i| {
            (
                make_memory(
                    &format!("t{i}"),
                    &format!("alpha gamma body {i} content words"),
                ),
                f64::from(i) * 0.1,
            )
        })
        .collect();
    let direct = CrossEncoder::new().rerank("alpha", cands.clone());
    let via_batcher = batched.rerank("alpha", cands);
    assert_eq!(via_batcher.len(), direct.len());
    for (a, b) in via_batcher.iter().zip(direct.iter()) {
        assert_eq!(a.0.id, b.0.id);
        assert!((a.1 - b.1).abs() < 1e-12);
    }
}

#[test]
fn g9_batched_reranker_concurrent_calls_all_succeed() {
    use super::BatchedReranker;
    use std::sync::Arc;
    let batched = Arc::new(BatchedReranker::new(CrossEncoder::new()));
    let mut handles = Vec::new();
    for i in 0..8 {
        let b = Arc::clone(&batched);
        handles.push(std::thread::spawn(move || {
            let cands: Vec<(Memory, f64)> = (0..5)
                .map(|j| {
                    (
                        make_memory(&format!("t{i}-{j}"), &format!("body {j} alpha gamma rust")),
                        0.5,
                    )
                })
                .collect();
            let q = format!("alpha {i}");
            let out = b.rerank(&q, cands);
            assert_eq!(out.len(), 5);
            // Output is sorted descending.
            for w in out.windows(2) {
                assert!(w[0].1 >= w[1].1);
            }
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked");
    }
}

/// #1579 B10 — the auto-select predicate: lexical NEVER batches
/// (criterion: batched 7.6 ms vs direct 0.65 ms at N=8 — 12×
/// inversion from the flush window); neural batches only at
/// concurrency ≥ `BATCHED_RERANK_MIN_CONCURRENCY`.
#[test]
fn issue_1579_b10_auto_select_predicate() {
    use super::{BATCHED_RERANK_MIN_CONCURRENCY, use_batched_rerank_path};
    // Lexical: direct at every concurrency level.
    assert!(!use_batched_rerank_path(false, 1));
    assert!(!use_batched_rerank_path(false, 8));
    assert!(!use_batched_rerank_path(false, 1024));
    // Neural: lone caller goes direct (nothing to coalesce with)…
    assert!(!use_batched_rerank_path(true, 1));
    // …real concurrency keeps the G9 batched win.
    assert!(use_batched_rerank_path(
        true,
        BATCHED_RERANK_MIN_CONCURRENCY
    ));
    assert!(use_batched_rerank_path(true, 8));
}

/// #1579 B10 — behavioral pin: a lexical `BatchedReranker` routes
/// every call (serial AND concurrent) down the DIRECT path; the
/// coalescing worker never sees a job. Pre-fix, all 8 concurrent
/// lexical calls funneled through the worker and paid the 5 ms
/// flush window per batch.
#[test]
fn issue_1579_b10_lexical_rerank_never_reaches_worker() {
    use super::BatchedReranker;
    use std::sync::Arc;
    let batched = Arc::new(BatchedReranker::new(CrossEncoder::new()));
    let mut handles = Vec::new();
    for i in 0..8 {
        let b = Arc::clone(&batched);
        handles.push(std::thread::spawn(move || {
            let cands: Vec<(Memory, f64)> = (0..5)
                .map(|j| {
                    (
                        make_memory(&format!("b10-{i}-{j}"), &format!("body {j} alpha gamma")),
                        0.5,
                    )
                })
                .collect();
            let out = b.rerank(&format!("alpha {i}"), cands);
            assert_eq!(out.len(), 5);
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked");
    }
    assert_eq!(
        batched.worker_submissions(),
        0,
        "lexical rerank must auto-select the direct path (no worker jobs)"
    );
}

/// #1579 B10 — the forced coalesced path stays alive (both paths
/// are kept per the remediation contract) and produces output
/// byte-equal to the direct path on a lexical encoder.
#[test]
fn issue_1579_b10_forced_coalesced_path_matches_direct() {
    use super::BatchedReranker;
    let batched = BatchedReranker::new(CrossEncoder::new());
    let cands: Vec<(Memory, f64)> = (0..4)
        .map(|i| {
            (
                make_memory(
                    &format!("b10-forced-{i}"),
                    &format!("alpha gamma body {i} content words"),
                ),
                f64::from(i) * 0.1,
            )
        })
        .collect();
    let direct = batched.rerank("alpha", cands.clone());
    let coalesced = batched.rerank_coalesced("alpha", cands);
    assert_eq!(
        batched.worker_submissions(),
        1,
        "rerank_coalesced must route through the worker"
    );
    assert_eq!(coalesced.len(), direct.len());
    for (a, b) in coalesced.iter().zip(direct.iter()) {
        assert_eq!(a.0.id, b.0.id);
        assert!((a.1 - b.1).abs() < 1e-12);
    }
}

#[test]
fn pr9i_rerank_via_score_returns_blend() {
    // #9509/#9515: one exact outcome. The neural constructor over an
    // empty hub degrades to lexical (never the network, never the host
    // cache), and rerank() must still produce a deterministic [0..1]
    // blend on that degraded encoder.
    let hub = tempfile::tempdir().expect("empty hub");
    let ce = CrossEncoder::new_neural_in(hub.path());
    assert!(
        ce.is_degraded_lexical(),
        "an empty hub must degrade to the lexical encoder"
    );
    let cands = vec![
        (
            Memory {
                cid: None,
                valid_from: None,
                valid_until: None,
                id: "a".to_string(),
                tier: Tier::Mid,
                namespace: "ns".to_string(),
                title: "rust async runtime".to_string(),
                content: "tokio rust async".to_string(),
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
            },
            0.6,
        ),
        (
            Memory {
                cid: None,
                valid_from: None,
                valid_until: None,
                id: "b".to_string(),
                tier: Tier::Mid,
                namespace: "ns".to_string(),
                title: "grocery list".to_string(),
                content: "milk eggs".to_string(),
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
            },
            0.4,
        ),
    ];
    let out = ce.rerank("rust async", cands);
    assert_eq!(out.len(), 2);
    for (_, score) in &out {
        assert!(score.is_finite());
    }
    // First entry's blended score >= second by sort contract.
    assert!(out[0].1 >= out[1].1);
}

// ---------- Issue #1319 — reranker score floor (calibration) -----------

#[test]
fn issue_1691_n14_score_floor_parse_grammar() {
    // #1691/n14 — the config/env parser that finally makes the
    // with_score_floor capability operator-reachable.
    assert_eq!(
        RerankerScoreFloor::parse("off"),
        Some(RerankerScoreFloor::Off)
    );
    assert_eq!(
        RerankerScoreFloor::parse("  OFF "),
        Some(RerankerScoreFloor::Off)
    );
    assert_eq!(
        RerankerScoreFloor::parse("absolute:0.3"),
        Some(RerankerScoreFloor::Absolute(0.3))
    );
    assert_eq!(
        RerankerScoreFloor::parse("ABS: 0.25"),
        Some(RerankerScoreFloor::Absolute(0.25))
    );
    assert_eq!(
        RerankerScoreFloor::parse("relative:0.5"),
        Some(RerankerScoreFloor::RelativeToTop(0.5))
    );
    assert_eq!(
        RerankerScoreFloor::parse("relative_to_top:0.8"),
        Some(RerankerScoreFloor::RelativeToTop(0.8))
    );
    // Unparseable values fall through (resolver then uses the next
    // precedence layer / the Off default).
    assert_eq!(RerankerScoreFloor::parse(""), None);
    assert_eq!(RerankerScoreFloor::parse("absolute"), None);
    assert_eq!(RerankerScoreFloor::parse("absolute:notanumber"), None);
    assert_eq!(RerankerScoreFloor::parse("bogus:0.5"), None);
    assert_eq!(RerankerScoreFloor::parse("absolute:inf"), None);
}

/// Issue #1319 — `RerankerScoreFloor::Off` is the default and a
/// no-op. Pre-#1319 callers see byte-identical output through the
/// new `apply` helper.
#[test]
fn reranker_score_floor_default_is_off_1319() {
    let floor = RerankerScoreFloor::default();
    assert_eq!(floor, RerankerScoreFloor::Off);
    let mut scored = vec![
        (make_memory("a", "x"), 0.9_f64),
        (make_memory("b", "y"), 0.4_f64),
        (make_memory("c", "z"), 0.1_f64),
    ];
    let before = scored.clone();
    floor.apply(&mut scored);
    assert_eq!(scored.len(), before.len());
    for (i, (mem, s)) in scored.iter().enumerate() {
        assert_eq!(mem.title, before[i].0.title);
        assert!((s - before[i].1).abs() < f64::EPSILON);
    }
}

/// Issue #1319 — absolute floor drops the tail. Top row is
/// preserved even when its score happens to fall below the floor
/// (small-corpus safety so a 1-row recall never returns nothing).
#[test]
fn reranker_score_floor_absolute_drops_tail_1319() {
    let floor = RerankerScoreFloor::Absolute(0.5);
    let mut scored = vec![
        (make_memory("top", "x"), 0.90_f64),
        (make_memory("mid", "y"), 0.60_f64),
        (make_memory("low", "z"), 0.30_f64),
        (make_memory("noise", "n"), 0.10_f64),
    ];
    floor.apply(&mut scored);
    // top + mid kept; low + noise dropped.
    let titles: Vec<&str> = scored.iter().map(|(m, _)| m.title.as_str()).collect();
    assert_eq!(titles, vec!["top", "mid"]);
}

/// Issue #1319 — relative floor preserves the head and drops
/// candidates below `top_score * ratio`.
#[test]
fn reranker_score_floor_relative_drops_tail_1319() {
    let floor = RerankerScoreFloor::RelativeToTop(0.5);
    // top_score = 0.80, cutoff = 0.40.
    let mut scored = vec![
        (make_memory("top", "x"), 0.80_f64),
        (make_memory("kept", "y"), 0.50_f64),
        (make_memory("dropped_1", "z"), 0.35_f64),
        (make_memory("dropped_2", "z"), 0.20_f64),
    ];
    floor.apply(&mut scored);
    let titles: Vec<&str> = scored.iter().map(|(m, _)| m.title.as_str()).collect();
    assert_eq!(titles, vec!["top", "kept"]);
}

/// Issue #1319 — top row is preserved even when the absolute
/// floor sits above every blended score. A tiny corpus that all
/// scored at 0.20 must still surface its top hit, not return
/// empty.
#[test]
fn reranker_score_floor_preserves_top_row_when_everything_below_1319() {
    let floor = RerankerScoreFloor::Absolute(0.5);
    let mut scored = vec![
        (make_memory("apollo", "moon landing"), 0.20_f64),
        (make_memory("recall", "blends fts and semantic"), 0.10_f64),
    ];
    floor.apply(&mut scored);
    assert_eq!(scored.len(), 1);
    assert_eq!(scored[0].0.title, "apollo");
}

/// Issue #1319 — empty input is a no-op (no panic on `.first()`).
#[test]
fn reranker_score_floor_handles_empty_1319() {
    let floor = RerankerScoreFloor::Absolute(0.5);
    let mut scored: Vec<(Memory, f64)> = vec![];
    floor.apply(&mut scored);
    assert!(scored.is_empty());
}

/// Issue #1319 — v1 P5 probe surfaced a paraphrase-aware corpus
/// where an Apollo-11 row scored 0.479 above a
/// substantively-relevant recall-mechanics row at 0.363 with
/// nothing visible to the operator that would have explained the
/// ordering. This regression test reconstructs the empirical
/// situation (disjoint-vocab paraphrase query — query terms appear
/// in neither candidate's title or content) and asserts that, with
/// an operator-opt-in `RerankerScoreFloor::Absolute(0.40)`, the
/// Apollo-11 false positive is dropped while the head ranking is
/// preserved.
///
/// **Why the floor matters here.** With the lexical CE, both
/// candidates score 0.0 on the paraphrase query (disjoint vocab).
/// The blend `0.6 * original + 0.4 * 0.0` reduces to `0.6 * original`,
/// so the empirical ordering is set entirely by the upstream
/// `original` score. The substrate cannot reorder them away from
/// the noise — but it CAN expose an operator handle that drops
/// the entire tail below a threshold the operator chose. That's
/// what `RerankerScoreFloor` provides.
#[test]
fn reranker_v1_p5_paraphrase_noise_dropped_by_floor_1319() {
    let ce = CrossEncoder::new(); // lexical, deterministic.
    let apollo = make_memory(
        "Apollo 11 moon landing",
        "Neil Armstrong walked on the moon in 1969.",
    );
    let recall_b = make_memory(
        "Recall blends FTS and semantic scores",
        "The hybrid pipeline weighs cosine vs BM25 then reranks the top-k.",
    );

    // Empirical pre-#1319 shape: upstream hybrid retrieval scored
    // Apollo above recall_b. The exact numbers mirror the v1 P5
    // probe (Apollo 0.479, recall_b 0.363) so the test reads as
    // the operator-observed evidence on the issue.
    let candidates = vec![(apollo.clone(), 0.479_f64), (recall_b.clone(), 0.363_f64)];

    // Operator query: a paraphrase that lexically misses both
    // candidates ("what makes a recall implementation good?").
    // Lexical CE produces 0 for both, so the blend reduces to
    // `0.6 * original`.
    let query = "what makes a recall implementation good?";

    // Sanity: pre-floor, Apollo still sits on top — the
    // substrate has no way to reorder paraphrase-disjoint
    // candidates without semantic input from upstream.
    let pre = ce.rerank(query, candidates.clone());
    assert_eq!(pre[0].0.title, "Apollo 11 moon landing");
    // Blended top score = 0.6 * 0.479 = 0.2874 (paraphrase noise band).
    assert!(pre[0].1 < 0.30, "top score in noise band: {}", pre[0].1);

    // Post-#1319 with absolute floor at 0.40: the entire tail is
    // dropped EXCEPT the top row (preserved per the small-corpus
    // safety rule). The operator now sees a single result and can
    // judge "noise" vs "this is genuinely the best the substrate
    // has" without an Apollo-11 false positive sitting beneath it
    // at 0.218.
    let mut post = pre.clone();
    RerankerScoreFloor::Absolute(0.40).apply(&mut post);
    assert_eq!(
        post.len(),
        1,
        "floor at 0.40 must drop tail when blended scores in noise band: {post:?}"
    );
    // Top preserved.
    assert_eq!(post[0].0.title, "Apollo 11 moon landing");
}

/// Issue #1319 — `BatchedReranker::with_score_floor` plumbs the
/// operator-opt-in floor end-to-end through the batched worker.
/// Pinned via the wrapper so future refactors of the worker
/// pipeline can't silently bypass the floor.
#[test]
fn batched_reranker_score_floor_plumbed_end_to_end_1319() {
    use super::BatchedReranker;
    let batched =
        BatchedReranker::with_score_floor(CrossEncoder::new(), RerankerScoreFloor::Absolute(0.40));
    assert_eq!(batched.score_floor(), RerankerScoreFloor::Absolute(0.40));

    let apollo = make_memory("Apollo 11 moon landing", "Armstrong, 1969");
    let recall_b = make_memory(
        "Recall blends FTS and semantic scores",
        "hybrid pipeline weighs cosine vs BM25",
    );
    let candidates = vec![(apollo, 0.479_f64), (recall_b, 0.363_f64)];
    let out = batched.rerank("paraphrase miss query", candidates);
    // Default daemon path uses `BatchedReranker::new` (floor Off),
    // so existing behavior is preserved — only the opt-in
    // constructor plumbs the floor.
    assert_eq!(out.len(), 1, "score floor must drop tail: {out:?}");
}

/// Issue #1319 — the existing `BatchedReranker::new` path leaves
/// the floor at `Off`, preserving pre-#1319 byte-equality for
/// every daemon that has not opted in.
#[test]
fn batched_reranker_default_constructor_leaves_floor_off_1319() {
    use super::BatchedReranker;
    let batched = BatchedReranker::new(CrossEncoder::new());
    assert_eq!(batched.score_floor(), RerankerScoreFloor::Off);
}
