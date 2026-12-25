// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

//! #2608 — CI coverage of the pluggable [`PairScorer`] seam + the
//! pre-flight wall-clock rerank budget. These run WITHOUT a BERT model:
//! whether `CrossEncoder::new_neural()` loads depends on the cache the
//! host has staged (#9509), so the seam is the only host-independent way
//! to exercise the neural-rerank decision path (`neural_score_pairs` and
//! its blend) and the budget-degrade branch.
use super::{
    BUDGET_LOCK, BatchedReranker, PairScorer, RERANK_FORWARD_NANOS_PER_PAIR_TOKEN, RERANK_POOL_MAX,
    RerankerScoreFloor, degrade_to_hybrid_ordering, est_token_len, estimate_rerank_forward_ms,
    rerank_budget, resolve_rerank_budget_ms, set_rerank_budget_for_test,
};
use crate::models::Memory;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

// The budget lives in a process-global atomic (`set_rerank_budget_for_test`);
// serialise every test that mutates it so parallel runners never race.

fn mem(title: &str, content: &str) -> Memory {
    Memory {
        title: title.to_string(),
        content: content.to_string(),
        ..Memory::default()
    }
}

/// Deterministic stand-in for the neural cross-encoder. Records call
/// count so a test can assert the budget-degrade path SKIPPED scoring.
struct StubScorer {
    neural: bool,
    calls: AtomicUsize,
    /// Fixed score returned per candidate, in input order.
    scores: Vec<f32>,
}

impl PairScorer for StubScorer {
    fn score_pairs(&self, _query: &str, candidates: &[(Memory, f64)]) -> Vec<f32> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        candidates
            .iter()
            .enumerate()
            .map(|(i, _)| self.scores.get(i).copied().unwrap_or(0.0))
            .collect()
    }
    fn scorer_is_neural(&self) -> bool {
        self.neural
    }
}

// ---- tri-state budget grammar (mirrors #2577) -------------------------

#[test]
fn rerank_budget_tri_state_resolution() {
    // unset ⇒ compiled default.
    assert_eq!(
        resolve_rerank_budget_ms(None),
        super::RERANK_BUDGET_MS_DEFAULT
    );
    // explicit 0 ⇒ disabled sentinel (0), distinct from unset.
    assert_eq!(resolve_rerank_budget_ms(Some("0")), 0);
    // a parseable value wins, whitespace-trimmed.
    assert_eq!(resolve_rerank_budget_ms(Some("1500")), 1500);
    assert_eq!(resolve_rerank_budget_ms(Some("  3000 ")), 3000);
    // unparseable (and a negative, which u64 rejects) ⇒ default + WARN,
    // never a silently-widened (0/disabled) window.
    assert_eq!(
        resolve_rerank_budget_ms(Some("nonsense")),
        super::RERANK_BUDGET_MS_DEFAULT
    );
    assert_eq!(
        resolve_rerank_budget_ms(Some("-5")),
        super::RERANK_BUDGET_MS_DEFAULT
    );
}

#[test]
fn rerank_budget_explicit_zero_disables() {
    let _guard = BUDGET_LOCK.lock().unwrap();
    set_rerank_budget_for_test(Some(0));
    assert!(rerank_budget().is_none(), "explicit 0 disables the budget");
    set_rerank_budget_for_test(Some(2_000));
    assert_eq!(rerank_budget().map(|d| d.as_millis()), Some(2_000));
    set_rerank_budget_for_test(None);
}

// ---- estimate ---------------------------------------------------------

#[test]
fn rerank_estimate_is_zero_for_empty_and_grows_with_work() {
    assert_eq!(estimate_rerank_forward_ms("q", &[]), 0);
    // WordPiece byte→token proxy: 4 bytes ≈ 1 token, rounded up.
    assert_eq!(est_token_len(""), 0);
    assert_eq!(est_token_len("abcd"), 1);
    assert_eq!(est_token_len("abcde"), 2);

    // A small, short batch estimates well under the 2000 ms default.
    let small: Vec<(Memory, f64)> = (0..5)
        .map(|i| (mem(&format!("t{i}"), "short body"), 0.5))
        .collect();
    assert!(
        estimate_rerank_forward_ms("query", &small) < 2_000,
        "a small short-content batch must not trip the default budget"
    );

    // A full pool of long content estimates far higher (the tail-cutter
    // target): 20 pairs × a document that truncates at max_seq.
    let long_doc = "x".repeat(4_000);
    let big: Vec<(Memory, f64)> = (0..RERANK_POOL_MAX + 10)
        .map(|i| (mem(&format!("t{i}"), &long_doc), 0.5))
        .collect();
    let est = estimate_rerank_forward_ms("query", &big);
    assert!(
        est > estimate_rerank_forward_ms("query", &small),
        "more/longer candidates estimate a higher forward cost"
    );
    assert!(est > 0);
    // Coefficient is a real, non-zero named const (calibratable knob).
    const {
        assert!(RERANK_FORWARD_NANOS_PER_PAIR_TOKEN > 0);
    }
}

#[test]
fn rerank_degrade_orders_by_hybrid_score_descending() {
    let out = degrade_to_hybrid_ordering(vec![
        (mem("a", "aa"), 0.1),
        (mem("b", "bb"), 0.9),
        (mem("c", "cc"), 0.5),
    ]);
    let scores: Vec<f64> = out.iter().map(|(_, s)| *s).collect();
    assert_eq!(scores, vec![0.9, 0.5, 0.1], "pre-rerank hybrid order desc");
}

// ---- end-to-end via the seam -----------------------------------------

#[test]
fn rerank_neural_stub_over_budget_degrades_to_hybrid_and_skips_forward() {
    let _guard = BUDGET_LOCK.lock().unwrap();
    let stub = Arc::new(StubScorer {
        neural: true,
        calls: AtomicUsize::new(0),
        // ce scores that WOULD reorder if applied (a beats b).
        scores: vec![1.0, 0.0],
    });
    let br =
        BatchedReranker::with_scorer(stub.clone() as Arc<dyn PairScorer>, RerankerScoreFloor::Off);

    let before = crate::metrics::registry()
        .rerank_budget_degraded_total
        .get();
    set_rerank_budget_for_test(Some(1)); // 1 ms ⇒ any real batch is over budget
    let out = br.rerank(
        "query",
        vec![(mem("a", "aaaa"), 0.1), (mem("b", "bbbb"), 0.9)],
    );
    set_rerank_budget_for_test(None);

    // DEGRADE: pre-rerank hybrid ordering by ORIGINAL score, no ce blend.
    assert_eq!(out.len(), 2);
    assert_eq!(
        out[0].0.title, "b",
        "highest original score leads on degrade"
    );
    assert!(
        (out[0].1 - 0.9).abs() < 1e-9,
        "original score preserved, not blended"
    );
    assert!((out[1].1 - 0.1).abs() < 1e-9);
    assert_eq!(
        stub.calls.load(Ordering::Relaxed),
        0,
        "the neural forward MUST NOT run when pre-flight admission degrades"
    );
    assert!(
        crate::metrics::registry()
            .rerank_budget_degraded_total
            .get()
            > before,
        "a degrade increments the observability counter"
    );
}

#[test]
fn rerank_neural_stub_within_budget_applies_forward_blend() {
    let _guard = BUDGET_LOCK.lock().unwrap();
    let stub = Arc::new(StubScorer {
        neural: true,
        calls: AtomicUsize::new(0),
        scores: vec![1.0, 0.0],
    });
    let br =
        BatchedReranker::with_scorer(stub.clone() as Arc<dyn PairScorer>, RerankerScoreFloor::Off);

    set_rerank_budget_for_test(Some(10_000_000)); // huge ⇒ always admitted
    let out = br.rerank(
        "query",
        vec![(mem("a", "aaaa"), 0.1), (mem("b", "bbbb"), 0.9)],
    );
    set_rerank_budget_for_test(None);

    assert_eq!(stub.calls.load(Ordering::Relaxed), 1, "neural forward ran");
    // Blend applied: a = 0.6*0.1 + 0.4*1.0 = 0.46; b = 0.6*0.9 + 0.4*0.0 = 0.54.
    // Output is the blended score, not the original — proving the ce path ran.
    let by_title = |t: &str| {
        out.iter()
            .find(|(m, _)| m.title == t)
            .map(|(_, s)| *s)
            .unwrap()
    };
    assert!(
        (by_title("a") - 0.46).abs() < 1e-9,
        "a carries the blended ce score"
    );
    assert!(
        (by_title("b") - 0.54).abs() < 1e-9,
        "b carries the blended ce score"
    );
}

#[test]
fn rerank_lexical_scorer_is_never_budget_gated() {
    let _guard = BUDGET_LOCK.lock().unwrap();
    let stub = Arc::new(StubScorer {
        neural: false, // lexical — CPU-trivial, never gated
        calls: AtomicUsize::new(0),
        scores: vec![0.0, 0.0],
    });
    let br =
        BatchedReranker::with_scorer(stub.clone() as Arc<dyn PairScorer>, RerankerScoreFloor::Off);

    set_rerank_budget_for_test(Some(1)); // would degrade a neural scorer
    let out = br.rerank(
        "query",
        vec![(mem("a", "aaaa"), 0.1), (mem("b", "bbbb"), 0.9)],
    );
    set_rerank_budget_for_test(None);

    assert_eq!(out.len(), 2);
    assert_eq!(
        stub.calls.load(Ordering::Relaxed),
        1,
        "a non-neural scorer is never gated, so scoring still runs under a 1 ms budget"
    );
}

#[test]
fn rerank_budget_degrade_still_applies_score_floor() {
    // Data-integrity invariant (#2608): a degrade must NOT silently return
    // rows the operator configured AI_MEMORY_RERANK_SCORE_FLOOR to drop.
    let _guard = BUDGET_LOCK.lock().unwrap();
    let stub = Arc::new(StubScorer {
        neural: true,
        calls: AtomicUsize::new(0),
        scores: vec![0.0, 0.0, 0.0],
    });
    // Absolute floor at 0.4: on the pre-rerank hybrid scale the two
    // sub-0.4 rows are dropped (the top row is always preserved).
    let br = BatchedReranker::with_scorer(
        stub.clone() as Arc<dyn PairScorer>,
        RerankerScoreFloor::Absolute(0.4),
    );

    set_rerank_budget_for_test(Some(1));
    let out = br.rerank(
        "query",
        vec![
            (mem("top", "aaaa"), 0.9),
            (mem("mid", "bbbb"), 0.3),
            (mem("low", "cccc"), 0.1),
        ],
    );
    set_rerank_budget_for_test(None);

    assert_eq!(
        stub.calls.load(Ordering::Relaxed),
        0,
        "forward skipped on degrade"
    );
    // The floor still fired on the degraded (pre-rerank) scores: the two
    // rows below 0.4 are dropped, the top row survives.
    assert_eq!(out.len(), 1, "score floor applies on the degrade path");
    assert_eq!(out[0].0.title, "top");
}

#[test]
fn perf_p0_3_coalesced_disconnected_channel_preserves_candidates() {
    // PERF-P0-3 (#10830) — if the coalesced worker channel disconnects (or is
    // backpressured), `rerank_coalesced` MUST preserve all input candidates
    // instead of passing `Vec::new()` and returning empty results.
    let mut br = BatchedReranker::new(super::CrossEncoder::new());
    br.stop.store(true, Ordering::Release);
    for w in br.workers.drain(..) {
        let _ = w.join();
    }
    let out = br.rerank_coalesced(
        "query",
        vec![(mem("low", "aaaa"), 0.2), (mem("high", "bbbb"), 0.9)],
    );
    assert_eq!(
        out.len(),
        2,
        "disconnected coalesced reranker must preserve candidates instead of dropping them to empty"
    );
}

#[test]
fn perf_p0_3_bounded_channel_backpressure_degrades_to_hybrid_preserving_candidates() {
    use std::sync::mpsc::sync_channel;

    // Construct a BatchedReranker whose bounded sync_channel has capacity 1
    // and NO active draining consumer (simulating saturated workers).
    let (tx, _rx_held) = sync_channel::<super::batched::RerankJob>(1);
    let mut br = BatchedReranker::with_queue_cap_for_test(super::CrossEncoder::new(), 4, 5, 1);
    // Stop real workers so `_rx_held` is the sole receiver and stays full.
    br.stop.store(true, Ordering::Release);
    br.sender.take();
    for w in br.workers.drain(..) {
        let _ = w.join();
    }
    // Fill the single slot of our bounded channel.
    let (dummy_reply_tx, _dummy_reply_rx) = sync_channel(1);
    tx.try_send(super::batched::RerankJob::new_for_test(
        "blocker".to_string(),
        Vec::new(),
        dummy_reply_tx,
    ))
    .expect("first slot fills bounded channel");
    br.sender = Some(tx);

    let before = crate::metrics::registry()
        .rerank_budget_degraded_total
        .get();
    let out = br.rerank_coalesced(
        "query",
        vec![(mem("low", "aaaa"), 0.15), (mem("high", "bbbb"), 0.85)],
    );
    assert_eq!(out.len(), 2, "full bounded queue must preserve candidates");
    assert_eq!(out[0].0.title, "high", "degrade must sort hybrid desc");
    assert!(
        crate::metrics::registry()
            .rerank_budget_degraded_total
            .get()
            > before,
        "queue-full backpressure must increment rerank_budget_degraded_total"
    );
}

#[test]
fn perf_p0_3_worker_reply_timeout_degrades_to_hybrid_preserving_candidates() {
    use std::sync::mpsc::sync_channel;
    use std::time::{Duration, Instant};

    let _guard = BUDGET_LOCK.lock().unwrap();
    // Bounded channel with room to accept 1 job, but receiver never replies
    // (simulating a stalled BERT forward).
    let (tx, _rx_stalled) = sync_channel::<super::batched::RerankJob>(2);
    let mut br = BatchedReranker::with_queue_cap_for_test(super::CrossEncoder::new(), 4, 5, 2);
    br.stop.store(true, Ordering::Release);
    br.sender.take();
    for w in br.workers.drain(..) {
        let _ = w.join();
    }
    br.sender = Some(tx);

    let before = crate::metrics::registry()
        .rerank_budget_degraded_total
        .get();
    set_rerank_budget_for_test(Some(25)); // 25 ms budget
    let start = Instant::now();
    let out = br.rerank_coalesced(
        "query",
        vec![(mem("low", "aaaa"), 0.2), (mem("high", "bbbb"), 0.9)],
    );
    let elapsed = start.elapsed();
    set_rerank_budget_for_test(None);

    assert!(
        elapsed < Duration::from_secs(1),
        "stalled worker reply must time out near budget, took {elapsed:?}"
    );
    assert_eq!(out.len(), 2, "timeout degrade must preserve all candidates");
    assert_eq!(
        out[0].0.title, "high",
        "timeout degrade preserves hybrid order"
    );
    assert!(
        crate::metrics::registry()
            .rerank_budget_degraded_total
            .get()
            > before,
        "reply timeout must increment rerank_budget_degraded_total"
    );
}

#[test]
fn perf_p0_3_cancelled_and_expired_jobs_are_skipped_without_scoring() {
    use std::sync::mpsc::{TryRecvError, sync_channel};
    use std::time::{Duration, Instant};

    let encoder = super::CrossEncoder::new();
    let boost = super::ReflectionBoostConfig::disabled();

    let (cancel_tx, cancel_rx) = sync_channel(1);
    let cancelled_job = super::batched::RerankJob::new_abandoned_for_test(
        "cancelled".to_string(),
        vec![(mem("c", "cccc"), 0.5)],
        cancel_tx,
        true,
        None,
    );

    let (expired_tx, expired_rx) = sync_channel(1);
    let past_deadline = Instant::now().checked_sub(Duration::from_secs(1));
    let expired_job = super::batched::RerankJob::new_abandoned_for_test(
        "expired".to_string(),
        vec![(mem("e", "eeee"), 0.5)],
        expired_tx,
        false,
        past_deadline,
    );

    let (live_tx, live_rx) = sync_channel(1);
    let live_job = super::batched::RerankJob::new_abandoned_for_test(
        "live query".to_string(),
        vec![(mem("live", "live query body"), 0.7)],
        live_tx,
        false,
        Instant::now().checked_add(Duration::from_secs(30)),
    );

    super::batched::process_batch(&encoder, vec![cancelled_job, expired_job, live_job], &boost);

    // Cancelled and expired jobs were skipped (reply senders dropped unsent).
    assert!(
        matches!(cancel_rx.try_recv(), Err(TryRecvError::Disconnected)),
        "cancelled job must be skipped without sending a scored reply"
    );
    assert!(
        matches!(expired_rx.try_recv(), Err(TryRecvError::Disconnected)),
        "expired job must be skipped without sending a scored reply"
    );
    // Live job in the same batch was still scored and replied.
    let live_out = live_rx.try_recv().expect("live job must receive reply");
    assert_eq!(live_out.len(), 1);
    assert_eq!(live_out[0].0.title, "live");

    // Also verify the worker loop skips cancelled/expired jobs and still serves
    // a subsequent live job.
    let br = BatchedReranker::with_queue_cap_for_test(super::CrossEncoder::new(), 4, 5, 4);
    let (w_cancel_tx, w_cancel_rx) = sync_channel(1);
    br.sender
        .as_ref()
        .expect("sender")
        .try_send(super::batched::RerankJob::new_abandoned_for_test(
            "worker-cancelled".to_string(),
            vec![(mem("wc", "wc"), 0.4)],
            w_cancel_tx,
            true,
            None,
        ))
        .expect("enqueue cancelled job");
    let worker_live = br.rerank_coalesced("live", vec![(mem("ok", "live body"), 0.8)]);
    assert_eq!(worker_live.len(), 1);
    assert!(
        w_cancel_rx.recv().is_err(),
        "worker loop must drop cancelled job without scoring"
    );
}
