// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

fn make_embedding(values: &[f32]) -> Vec<f32> {
    // L2-normalize
    let norm: f32 = values.iter().map(|v| v * v).sum::<f32>().sqrt();
    values.iter().map(|v| v / norm).collect()
}

#[test]
fn empty_index_returns_empty() {
    let idx = VectorIndex::empty();
    let results = idx.search(&[1.0, 0.0, 0.0], 10);
    assert!(results.is_empty());
}

#[test]
fn issue_1684_nan_vector_does_not_panic_and_ranks_last() {
    // Pre-#1684: a NaN distance made `partial_cmp` return `None` and
    // `.unwrap()` panicked inside `sort_by`, aborting the single-threaded
    // MCP process. Post-fix the poison vector ranks last and search returns.
    let idx = VectorIndex::empty();
    idx.insert("good".into(), make_embedding(&[1.0, 0.0, 0.0]));
    idx.insert("poison".into(), vec![f32::NAN, 0.0, 0.0]);
    let hits = idx.search(&make_embedding(&[1.0, 0.0, 0.0]), 5);
    let good = hits.iter().position(|h| h.id == "good");
    assert!(good.is_some(), "good vector must be returned");
    if let Some(poison) = hits.iter().position(|h| h.id == "poison") {
        assert!(
            good.unwrap() < poison,
            "non-finite-distance poison vector must rank after the good vector"
        );
    }
}

#[test]
fn issue_1684_cosine_distance_non_finite_collapses_to_max() {
    assert_eq!(cosine_distance(&[f32::NAN, 1.0], &[1.0, 1.0]), f32::MAX);
    assert_eq!(
        cosine_distance(&[f32::INFINITY, 0.0], &[1.0, 0.0]),
        f32::MAX
    );
    assert!(cosine_distance(&[1.0, 0.0], &[1.0, 0.0]).is_finite());
}

#[test]
fn perf_7_valid_ids_cache_is_arc_str_typed() {
    // PERF-7 (FX-C4-batch2, 2026-05-26) — the valid_ids cache
    // must be HashSet<Arc<str>>, not HashSet<String>. The
    // discriminator is the cache field's type, which we exercise
    // by populating the index, searching once to materialise the
    // cache, then reaching into the locked state to verify the
    // cache element shape via downcast on a sample entry.
    let entries = vec![
        ("id1".to_string(), make_embedding(&[1.0, 0.0, 0.0])),
        ("id2".to_string(), make_embedding(&[0.0, 1.0, 0.0])),
    ];
    let idx = VectorIndex::build(entries);
    // Trigger one search so the cache populates.
    let _ = idx.search(&[1.0, 0.0, 0.0], 2);
    let state = idx.inner.read().expect("lock state");
    let cache = state
        .valid_ids_cache
        .as_ref()
        .expect("valid_ids_cache populated after search");
    assert!(
        cache.contains("id1") && cache.contains("id2"),
        "PERF-7: Arc<str> cache failed to admit &str lookup",
    );
    // Type system pins the field type — if a future refactor
    // changes the type back to HashSet<String>, this `Arc::clone`
    // line fails to compile.
    let sample: Option<&std::sync::Arc<str>> = cache.iter().next();
    assert!(sample.is_some(), "PERF-7: cache must hold Arc<str> entries");
}

#[test]
fn basic_search() {
    let entries = vec![
        ("a".into(), make_embedding(&[1.0, 0.0, 0.0])),
        ("b".into(), make_embedding(&[0.0, 1.0, 0.0])),
        ("c".into(), make_embedding(&[0.0, 0.0, 1.0])),
    ];
    let idx = VectorIndex::build(entries);
    let results = idx.search(&make_embedding(&[1.0, 0.1, 0.0]), 2);
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].id, "a"); // Closest to [1, 0.1, 0]
}

#[test]
fn insert_and_search_overflow() {
    let entries = vec![("a".into(), make_embedding(&[1.0, 0.0, 0.0]))];
    let idx = VectorIndex::build(entries);
    idx.insert("b".into(), make_embedding(&[0.9, 0.1, 0.0]));
    let results = idx.search(&make_embedding(&[1.0, 0.0, 0.0]), 2);
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].id, "a");
    assert_eq!(results[1].id, "b");
}

#[test]
fn remove_excludes_from_results() {
    let entries = vec![
        ("a".into(), make_embedding(&[1.0, 0.0, 0.0])),
        ("b".into(), make_embedding(&[0.9, 0.1, 0.0])),
    ];
    let idx = VectorIndex::build(entries);
    idx.remove("a");
    let results = idx.search(&make_embedding(&[1.0, 0.0, 0.0]), 5);
    assert!(results.iter().all(|h| h.id != "a"));
}

// -----------------------------------------------------------------
// W11/S11b — rebuild + batched-insert hardening
// -----------------------------------------------------------------

#[test]
fn test_rebuild_preserves_all_entries() {
    // Build a small but non-trivial set of orthonormal-ish vectors,
    // rebuild the index, and confirm every id is still findable via
    // search with a top-k that covers them all.
    let raw: Vec<(String, Vec<f32>)> = (0..12)
        .map(|i| {
            let mut v = vec![0.0_f32; 16];
            #[allow(clippy::cast_precision_loss)]
            let f = i as f32;
            v[i % 16] = 1.0 + f * 0.01; // bias to make L2 norm non-trivial
            (format!("id-{i}"), make_embedding(&v))
        })
        .collect();

    let idx = VectorIndex::build(raw.clone());
    idx.rebuild();
    assert_eq!(idx.len(), raw.len());

    // Every id should appear when we ask for top-N where N >= count.
    let query = make_embedding(&[1.0; 16]);
    let hits = idx.search(&query, raw.len() * 2);
    let found: std::collections::HashSet<String> = hits.into_iter().map(|h| h.id).collect();
    for (id, _) in &raw {
        assert!(
            found.contains(id),
            "rebuild must preserve id {id}, found: {:?}",
            found
        );
    }
}

#[test]
fn test_remove_then_search_excludes_id() {
    let entries = vec![
        ("alpha".into(), make_embedding(&[1.0, 0.0, 0.0, 0.0])),
        ("beta".into(), make_embedding(&[0.9, 0.1, 0.0, 0.0])),
        ("gamma".into(), make_embedding(&[0.8, 0.2, 0.0, 0.0])),
    ];
    let idx = VectorIndex::build(entries);
    // Pre-remove: alpha should be the closest to (1,0,0,0).
    let pre = idx.search(&make_embedding(&[1.0, 0.0, 0.0, 0.0]), 5);
    assert!(pre.iter().any(|h| h.id == "alpha"));

    idx.remove("alpha");
    // Post-remove: alpha must not appear regardless of k.
    for k in 1..=10 {
        let hits = idx.search(&make_embedding(&[1.0, 0.0, 0.0, 0.0]), k);
        assert!(
            hits.iter().all(|h| h.id != "alpha"),
            "removed id `alpha` resurfaced with k={k}: {:?}",
            hits.iter().map(|h| &h.id).collect::<Vec<_>>()
        );
    }

    // Other entries still findable.
    let hits = idx.search(&make_embedding(&[1.0, 0.0, 0.0, 0.0]), 5);
    let ids: Vec<&str> = hits.iter().map(|h| h.id.as_str()).collect();
    assert!(ids.contains(&"beta"));
    assert!(ids.contains(&"gamma"));
}

// -----------------------------------------------------------------
// W12-H — small edge cases
// -----------------------------------------------------------------

#[test]
fn empty_index_len_is_zero() {
    let idx = VectorIndex::empty();
    assert_eq!(idx.len(), 0);
}

#[test]
fn build_with_empty_entries_search_empty() {
    let idx = VectorIndex::build(Vec::new());
    assert_eq!(idx.len(), 0);
    let results = idx.search(&[1.0, 0.0, 0.0], 5);
    assert!(results.is_empty());
}

#[test]
fn search_with_k_zero_returns_empty() {
    let entries = vec![("a".into(), make_embedding(&[1.0, 0.0, 0.0]))];
    let idx = VectorIndex::build(entries);
    let results = idx.search(&make_embedding(&[1.0, 0.0, 0.0]), 0);
    assert!(results.is_empty());
}

#[test]
fn rebuild_on_empty_does_not_crash() {
    let idx = VectorIndex::empty();
    idx.rebuild();
    assert_eq!(idx.len(), 0);
}

#[test]
fn insert_increases_len() {
    let idx = VectorIndex::empty();
    idx.insert("a".into(), make_embedding(&[1.0, 0.0, 0.0]));
    idx.insert("b".into(), make_embedding(&[0.0, 1.0, 0.0]));
    assert_eq!(idx.len(), 2);
}

#[test]
fn embedding_point_distance_orthogonal() {
    let a = EmbeddingPoint(vec![1.0, 0.0, 0.0]);
    let b = EmbeddingPoint(vec![0.0, 1.0, 0.0]);
    // 1 - dot = 1 - 0 = 1
    assert!((a.distance(&b) - 1.0).abs() < 1e-6);
}

#[test]
fn embedding_point_distance_identical_is_zero() {
    let a = EmbeddingPoint(make_embedding(&[1.0, 1.0, 1.0]));
    // 1 - 1 = 0 (L2-normalised)
    assert!(a.distance(&a).abs() < 1e-6);
}

#[test]
fn remove_on_empty_index_is_noop() {
    let idx = VectorIndex::empty();
    idx.remove("nonexistent");
    assert_eq!(idx.len(), 0);
}

#[test]
fn insert_triggers_auto_rebuild_at_threshold() {
    // REBUILD_THRESHOLD = 200. Inserting that many into a fresh index
    // exercises the auto-rebuild branch in `insert`.
    let idx = VectorIndex::empty();
    for i in 0..205_usize {
        let mut v = vec![0.0_f32; 8];
        #[allow(clippy::cast_precision_loss)]
        let f = i as f32;
        v[i % 8] = 1.0 + f * 0.001;
        idx.insert(format!("id-{i}"), make_embedding(&v));
    }
    assert_eq!(idx.len(), 205);
    // After auto-rebuild, search still works — top-k returns hits.
    let q = make_embedding(&[1.0_f32; 8]);
    let hits = idx.search(&q, 5);
    assert_eq!(hits.len(), 5);
}

#[test]
fn test_rebuild_after_batch_insert_settles() {
    // Start empty, batch-insert N entries, force a rebuild, then assert
    // that top-K search returns exactly K results (deterministic count
    // for a fully-populated index with K <= len).
    let idx = VectorIndex::empty();
    let n = 25_usize;
    for i in 0..n {
        let mut v = vec![0.0_f32; 8];
        #[allow(clippy::cast_precision_loss)]
        let f = i as f32;
        v[i % 8] = 1.0 + f * 0.001;
        idx.insert(format!("id-{i}"), make_embedding(&v));
    }
    // Force a rebuild — overflow may not have hit REBUILD_THRESHOLD.
    idx.rebuild();
    assert_eq!(idx.len(), n);

    let query = make_embedding(&[1.0; 8]);
    let k = 5;
    let hits = idx.search(&query, k);
    assert_eq!(
        hits.len(),
        k,
        "post-rebuild search top-{k} must return exactly {k} hits, got {:?}",
        hits.iter().map(|h| &h.id).collect::<Vec<_>>()
    );

    // Distances should be sorted ascending (closest first).
    for w in hits.windows(2) {
        assert!(
            w[0].distance <= w[1].distance,
            "search results must be ascending by distance: {} > {}",
            w[0].distance,
            w[1].distance
        );
    }

    // No duplicate ids in the result.
    let mut seen = std::collections::HashSet::new();
    for h in &hits {
        assert!(
            seen.insert(h.id.clone()),
            "duplicate id in search: {}",
            h.id
        );
    }
}

// -----------------------------------------------------------------
// v0.7.0 R3-S1 — eviction sink wires the on_index_eviction hook
// -----------------------------------------------------------------

/// `test_hnsw_eviction_fires_hook` — when a sink is wired via
/// [`VectorIndex::set_eviction_sink`] and the index inserts past
/// its eviction cap, the eviction-edge code path pushes one
/// [`EvictionEvent`] per evicted id onto the channel. This closes
/// the G2/G8 "fire site exists but not wired" gap. We construct
/// the index via [`VectorIndex::with_max_entries_for_test`] so a
/// 6-entry insert sequence trips the eviction path in
/// milliseconds without touching the production 100k cap.
#[test]
fn test_hnsw_eviction_fires_hook() {
    let _ev_guard = EVICTION_COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (tx, rx) = std::sync::mpsc::channel::<EvictionEvent>();
    let idx = VectorIndex::with_max_entries_for_test(4);
    idx.set_eviction_sink(tx);

    // Reset the process-local counters so concurrent tests
    // sharing the static don't bleed assertions into ours.
    reset_eviction_counters_for_test();

    // Insert cap+2 entries — eviction drops the 2 oldest.
    let n = 6_usize;
    for i in 0..n {
        let mut v = vec![0.0_f32; 4];
        #[allow(clippy::cast_precision_loss)]
        let f = i as f32;
        v[i % 4] = 1.0 + f * 0.01;
        idx.insert(format!("evict-{i}"), make_embedding(&v));
    }

    // Drain the channel. Expect TWO events (n=6, cap=4) — one
    // per evicted id. The unbounded sender does not block; the
    // events should already be enqueued by the time `insert`
    // returns, but we give the channel a small grace window for
    // thread-scheduling jitter on slow CI runners.
    let mut received: Vec<EvictionEvent> = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
    while std::time::Instant::now() < deadline && received.len() < 2 {
        while let Ok(ev) = rx.try_recv() {
            received.push(ev);
        }
        if received.len() < 2 {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    assert_eq!(
        received.len(),
        2,
        "expected one EvictionEvent per evicted id (2 evictions for n=6, cap=4), got {}: {:?}",
        received.len(),
        received.iter().map(|e| &e.memory_id).collect::<Vec<_>>(),
    );

    let ids: Vec<&str> = received.iter().map(|e| e.memory_id.as_str()).collect();
    assert!(
        ids.contains(&"evict-0"),
        "expected evict-0 in evicted ids; got {ids:?}"
    );
    assert!(
        ids.contains(&"evict-1"),
        "expected evict-1 in evicted ids; got {ids:?}"
    );

    for ev in &received {
        assert_eq!(
            ev.reason, "max_entries_reached",
            "evicted reason should match the canonical tag, got {:?}",
            ev.reason
        );
        // namespace is intentionally empty at the hnsw layer
        // (the index does not carry namespace context); G9+ may
        // plumb it through. The wire field MUST be present even
        // when empty.
        assert_eq!(ev.namespace, "");
        assert!(
            !ev.evicted_at.is_empty(),
            "evicted_at must be set (rfc3339), got empty"
        );
    }
}

/// Sanity: insertion without a sink wired is a no-op for the
/// hook path. The eviction-edge code path must remain functional
/// (oldest drained, cap enforced) even when no sink is set, so
/// the CLI / test build's zero-cost posture is preserved.
///
/// The proof of eviction is the PER-INDEX `len()` — after 6
/// inserts into a max-4 index, exactly 4 entries survive, which
/// is only possible if the eviction-edge path drained the 2
/// oldest. We deliberately do NOT read the process-global
/// `index_evictions_total()` counter here: a sibling test
/// (`test_hnsw_eviction_fires_hook`) calls
/// `reset_eviction_counters_for_test()`, which zeroes that
/// shared static, so a concurrent multi-threaded test run could
/// collapse a global-delta assertion to a flake. `idx.len()` is
/// isolated to this index instance and deterministic.
#[test]
fn test_hnsw_eviction_without_sink_is_noop_for_hook() {
    let _ev_guard = EVICTION_COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let idx = VectorIndex::with_max_entries_for_test(4);
    // No `set_eviction_sink` call here — the index runs as in
    // CLI / pre-R3-S1 builds without a hooks pipeline.

    for i in 0..6_usize {
        let mut v = vec![0.0_f32; 4];
        #[allow(clippy::cast_precision_loss)]
        let f = i as f32;
        v[i % 4] = 1.0 + f * 0.01;
        idx.insert(format!("noopsink-{i}"), make_embedding(&v));
    }

    assert_eq!(
        idx.len(),
        4,
        "eviction-edge path must still enforce the max-4 cap even \
         without a sink wired (6 inserts → 4 survivors means 2 \
         evictions occurred); got len={}",
        idx.len()
    );
}

#[test]
fn record_eviction_and_count_recent_bounds_ring_and_prunes_stale() {
    // Use a synthetic future epoch base far from wall-clock time so concurrent
    // tests pushing real timestamps cannot disturb this assertion (stale prune
    // drops entries older than 1 hour relative to `base`).
    const ONE_HOUR: u64 = crate::SECS_PER_HOUR as u64 * 1_000_000_000;
    const BASE: u64 = u64::MAX / 2;

    // Push past EVICTION_RATE_RING_CAP at `BASE` so the O(1) pop_front branch
    // bounds the ring length.
    let mut last_count = 0;
    for i in 0..=EVICTION_RATE_RING_CAP + 2 {
        last_count = record_eviction_and_count_recent(BASE + i as u64);
    }
    assert_eq!(last_count, EVICTION_RATE_RING_CAP);

    // Advance by >1 hour so every prior entry is pruned by `ring.retain`.
    let after_window = record_eviction_and_count_recent(BASE + ONE_HOUR + 10_000);
    assert_eq!(after_window, 1);

    // Clean out synthetic future timestamps so real wall-clock tests keep a
    // clean rolling ring (only drop stamps >= BASE).
    if let Ok(mut ring) = EVICTION_RATE_RING.lock() {
        ring.retain(|t| *t < BASE);
    }
}

#[test]
fn eviction_rate_ceiling_and_recent_window_accessors() {
    let _ev_guard = EVICTION_COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let idx = VectorIndex::with_max_entries_for_test(1);
    let total_inserts = EVICTION_RATE_CEILING_PER_HOUR + 4;
    for i in 0..total_inserts {
        let mut v = vec![0.0_f32; 4];
        #[allow(clippy::cast_precision_loss)]
        let f = i as f32;
        v[i % 4] = 1.0 + f * 0.01;
        idx.insert(format!("burst-{i}"), make_embedding(&v));
    }
    assert_eq!(idx.len(), 1);
    // Window of 0 seconds is always false (elapsed is never < 0).
    assert!(!evicted_recently(0));
    // Verify the cumulative accessor is readable without racing other tests'
    // reset_eviction_counters_for_test().
    let _ = index_evictions_total();
}

#[test]
fn evicted_recently_reports_false_after_reset_and_true_after_eviction() {
    let _ev_guard = EVICTION_COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    reset_eviction_counters_for_test();
    assert!(!evicted_recently(60));
    let idx = VectorIndex::with_max_entries_for_test(1);
    idx.insert("first".into(), make_embedding(&[1.0, 0.0, 0.0]));
    idx.insert("second".into(), make_embedding(&[0.0, 1.0, 0.0]));
    assert!(evicted_recently(60));
}

#[test]
fn search_filtered_allowlist_skips_removed_ids() {
    let idx = VectorIndex::build(vec![
        ("a".into(), make_embedding(&[1.0, 0.0, 0.0])),
        ("b".into(), make_embedding(&[0.9, 0.1, 0.0])),
        ("c".into(), make_embedding(&[0.0, 1.0, 0.0])),
    ]);
    idx.remove("a");
    let allow = vec!["a".to_string(), "b".to_string()];
    let hits = idx.search_filtered(&make_embedding(&[1.0, 0.0, 0.0]), 5, Some(&allow));
    let ids: Vec<&str> = hits.iter().map(|h| h.id.as_str()).collect();
    assert_eq!(ids, vec!["b"]);
}

#[test]
fn rebuild_waits_for_in_flight_background_build() {
    let idx = Arc::new(VectorIndex::build(vec![
        ("x".into(), make_embedding(&[1.0, 0.0, 0.0])),
        ("y".into(), make_embedding(&[0.0, 1.0, 0.0])),
    ]));
    idx.insert("z".into(), make_embedding(&[0.0, 0.0, 1.0]));
    idx.rebuild_in_flight.store(true, Ordering::SeqCst);
    let flag = Arc::clone(&idx.rebuild_in_flight);
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(35));
        flag.store(false, Ordering::SeqCst);
    });
    let start = std::time::Instant::now();
    idx.rebuild();
    assert!(
        start.elapsed() >= std::time::Duration::from_millis(25),
        "rebuild() must spin-wait while rebuild_in_flight is true"
    );
    releaser.join().expect("releaser thread");
    assert_eq!(idx.len(), 3);
}

#[test]
fn hard_fail_at_cap_rejects_insert_and_eviction_sink_receives_payload() {
    let _ev_guard = EVICTION_COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let idx = VectorIndex::with_max_entries_for_test(2);
    idx.inner.write().unwrap().hard_fail_at_cap = true;
    idx.insert("a".into(), make_embedding(&[1.0, 0.0, 0.0]));
    idx.insert("b".into(), make_embedding(&[0.0, 1.0, 0.0]));
    idx.insert("c".into(), make_embedding(&[0.0, 0.0, 1.0]));
    assert_eq!(idx.len(), 2, "hard-fail-at-cap must reject inserts at cap");

    let (tx, rx) = std::sync::mpsc::channel();
    let evicting = VectorIndex::with_max_entries_for_test(1);
    evicting.set_eviction_sink(tx);
    evicting.insert("first".into(), make_embedding(&[1.0, 0.0, 0.0]));
    evicting.insert("second".into(), make_embedding(&[0.0, 1.0, 0.0]));
    let ev = rx.try_recv().expect("eviction sink must receive payload");
    assert_eq!(ev.memory_id, "first");
    assert_eq!(ev.reason, EVICTION_REASON_MAX_ENTRIES);
    evicting.rebuild();
    assert_eq!(evicting.len(), 1);
}

#[test]
fn overflow_reaching_rebuild_threshold_captures_rebuild_snapshot() {
    let idx = VectorIndex::empty();
    for i in 0..REBUILD_THRESHOLD {
        #[allow(clippy::cast_precision_loss)]
        let angle = i as f32 * 0.01;
        idx.insert(
            format!("v-{i}"),
            make_embedding(&[angle.cos(), angle.sin(), 0.0]),
        );
    }
    idx.rebuild();
    assert_eq!(idx.len(), REBUILD_THRESHOLD);
}

#[test]
fn hnsw_tracing_paths_cover_hard_fail_eviction_and_rate_ceiling() {
    if crate::test_support::run_env_isolated_child_or_spawn(
        "hnsw::core_tests::hnsw_tracing_paths_cover_hard_fail_eviction_and_rate_ceiling",
    ) {
        return;
    }

    #[derive(Clone, Default)]
    struct CapSink(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for CapSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapSink {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    let sink = CapSink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        let hf = VectorIndex::with_max_entries_for_test(1);
        hf.inner.write().unwrap().hard_fail_at_cap = true;
        hf.insert("hf-0".into(), make_embedding(&[1.0, 0.0, 0.0]));
        hf.insert("hf-1".into(), make_embedding(&[0.0, 1.0, 0.0]));
        assert_eq!(hf.len(), 1);

        let ev = VectorIndex::with_max_entries_for_test(1);
        for i in 0..=(EVICTION_RATE_CEILING_PER_HOUR + 2) {
            #[allow(clippy::cast_precision_loss)]
            let angle = i as f32 * 0.07;
            ev.insert(
                format!("tr-ev-{i}"),
                make_embedding(&[angle.cos(), angle.sin(), 0.0]),
            );
        }
        assert_eq!(ev.len(), 1);
    });
    let text =
        String::from_utf8_lossy(&sink.0.lock().unwrap_or_else(|e| e.into_inner())).into_owned();
    assert!(
        text.contains("hard-fail-at-cap"),
        "expected hard-fail-at-cap trace, got: {text}"
    );
    assert!(
        text.contains("HNSW eviction"),
        "expected eviction trace, got: {text}"
    );
}

#[test]
fn hnsw_poisoned_inner_mutex_recovers_on_insert_remove_and_search() {
    let idx = Arc::new(VectorIndex::empty());
    let idx_panic = Arc::clone(&idx);
    let _ = std::thread::spawn(move || {
        let _guard = idx_panic.inner.write().unwrap();
        panic!("intentional poison for recovery test");
    })
    .join();
    idx.insert("after-poison".into(), make_embedding(&[1.0, 0.0, 0.0]));
    let hits = idx.search_filtered(&make_embedding(&[1.0, 0.0, 0.0]), 3, None);
    assert_eq!(hits.first().map(|h| h.id.as_str()), Some("after-poison"));
    idx.remove("after-poison");
    assert!(idx.is_empty());
}

#[test]
fn perf_p1_4_vector_index_inner_rwlock_permits_parallel_reads() {
    let idx = Arc::new(VectorIndex::build(vec![
        ("a".into(), make_embedding(&[1.0, 0.0, 0.0])),
        ("b".into(), make_embedding(&[0.0, 1.0, 0.0])),
    ]));
    // Prime valid_ids_cache once.
    let warm = idx.search(&make_embedding(&[1.0, 0.0, 0.0]), 2);
    assert_eq!(warm.first().map(|h| h.id.as_str()), Some("a"));

    // Hold a shared read guard on the main thread while a worker thread runs
    // `search()` concurrently. With the old `Mutex<IndexState>` this would
    // deadlock; with `RwLock<IndexState>` + atomic `warming_ready` fast-path
    // the concurrent reader completes immediately.
    let _held_read = idx.inner.read().expect("read guard");
    let idx_bg = Arc::clone(&idx);
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let hits = idx_bg.search(&make_embedding(&[0.0, 1.0, 0.0]), 1);
        tx.send(hits.first().map(|h| h.id.clone())).expect("send");
    });
    let hit = rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("PERF-P1-4: concurrent search must not block on held read guard");
    assert_eq!(hit.as_deref(), Some("b"));
    drop(_held_read);
    handle.join().expect("join");
}

#[test]
fn perf_p1_4_concurrent_search_and_duplicate_id_eviction_never_panics() {
    use std::sync::Barrier;
    // Small cap (< 20 so eviction fires immediately at cap + 1) with duplicate
    // IDs so `insert()` repeatedly clears `valid_ids_cache = None` while
    // concurrent `search_filtered()` readers hammer the index.
    let idx = Arc::new(VectorIndex::with_max_entries_for_test(8));
    for i in 0..8 {
        idx.insert(format!("dup-{}", i % 4), make_embedding(&[1.0, 0.0, 0.0]));
    }
    let stop = Arc::new(AtomicBool::new(false));
    let start = Arc::new(Barrier::new(5));

    let mut readers = Vec::new();
    for _ in 0..4 {
        let idx_r = Arc::clone(&idx);
        let stop_r = Arc::clone(&stop);
        let start_r = Arc::clone(&start);
        readers.push(std::thread::spawn(move || {
            start_r.wait();
            let q = make_embedding(&[1.0, 0.0, 0.0]);
            let mut iters = 0_usize;
            while !stop_r.load(Ordering::Acquire) || iters < 200 {
                let hits = idx_r.search_filtered(&q, 4, None);
                assert!(!hits.is_empty(), "live entries must stay searchable");
                iters += 1;
            }
        }));
    }

    let idx_w = Arc::clone(&idx);
    let stop_w = Arc::clone(&stop);
    let start_w = Arc::clone(&start);
    let writer = std::thread::spawn(move || {
        start_w.wait();
        for round in 0..400_usize {
            let id = format!("dup-{}", round % 4);
            idx_w.insert(id, make_embedding(&[1.0, 0.0, 0.0]));
        }
        stop_w.store(true, Ordering::Release);
    });

    writer.join().expect("writer must not panic");
    for r in readers {
        r.join()
            .expect("concurrent reader must not panic on valid_ids_cache TOCTOU");
    }
}

#[test]
fn eviction_rate_ring_poison_recovers_without_over_escalating() {
    if crate::test_support::run_env_isolated_child_or_spawn(
        "hnsw::core_tests::eviction_rate_ring_poison_recovers_without_over_escalating",
    ) {
        return;
    }
    let _ = std::thread::spawn(|| {
        let _guard = EVICTION_RATE_RING.lock().unwrap();
        panic!("intentional poison for EVICTION_RATE_RING recovery test");
    })
    .join();
    assert!(EVICTION_RATE_RING.is_poisoned());
    assert_eq!(record_eviction_and_count_recent(1_000_000_000), 0);
    reset_eviction_counters_for_test();
}
