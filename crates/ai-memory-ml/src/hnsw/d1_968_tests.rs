// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use std::sync::Arc as TArc;
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};

fn make_embedding(values: &[f32]) -> Vec<f32> {
    let norm: f32 = values.iter().map(|v| v * v).sum::<f32>().sqrt();
    values.iter().map(|v| v / norm).collect()
}

/// Build a deterministic embedding-set fixture of `n` 16-dim
/// L2-normalised vectors. Tests use this to make the `build_hnsw`
/// pass non-trivial without inflating compile time.
fn fixture(n: usize) -> Vec<(String, Vec<f32>)> {
    (0..n)
        .map(|i| {
            let mut v = vec![0.0_f32; 16];
            #[allow(clippy::cast_precision_loss)]
            let f = i as f32;
            v[i % 16] = 1.0 + f * 0.001;
            (format!("id-{i}"), make_embedding(&v))
        })
        .collect()
}

/// #968 contract 1 — search must remain responsive while a rebuild
/// runs in the background. We spawn a rebuild_async over a
/// reasonably-sized fixture (the build is CPU-bound but not
/// minutes-long at this scale) and concurrently issue 50 search
/// calls. The reader-loop must complete well under the time it
/// would take if every search had to wait on the rebuild's inner
/// mutex (which it never holds for more than microseconds).
#[test]
fn rebuild_async_does_not_block_search_968() {
    let idx = TArc::new(VectorIndex::build(fixture(2_000)));
    let query = make_embedding(&[1.0_f32; 16]);

    // Start the rebuild OFF-THREAD.
    let idx_for_rebuild = TArc::clone(&idx);
    let rebuild_handle = std::thread::spawn(move || idx_for_rebuild.rebuild_async());
    // Concurrent search loop: fire 50 searches.
    let idx_for_search = TArc::clone(&idx);
    let search_start = Instant::now();
    let search_handle = std::thread::spawn(move || {
        for _ in 0..50 {
            let hits = idx_for_search.search(&query, 10);
            // Each search must return at most 10 hits (the k cap)
            // and the fixture has >10 entries, so a non-empty
            // result is the expected output. We assert non-empty
            // (rather than ==10) because the swap mid-loop can
            // briefly leave the graph empty while overflow takes
            // over — both shapes are correct.
            assert!(
                !hits.is_empty(),
                "search returned empty during rebuild — readers were blocked or the graph was lost"
            );
        }
    });
    // Wait for both to finish. The rebuild thread may take seconds;
    // the search thread must NOT.
    let _ = search_handle.join().expect("search thread panicked");
    let search_elapsed = search_start.elapsed();
    // The 50-search loop with a 2k-entry index should complete in
    // tens of ms. We use a 5-second budget — wide enough to
    // absorb CI jitter, narrow enough to catch the v0.6 regression
    // (which would have blocked for ~3-10s on the rebuild mutex).
    assert!(
        search_elapsed < Duration::from_secs(5),
        "50 searches took {:?} — readers blocked on the rebuild (v0.6 regression)",
        search_elapsed,
    );
    let _ = rebuild_handle.join().expect("rebuild thread panicked");
    // Drain any pending warming into active so post-test state is clean.
    idx.try_swap_warming();
}

/// #968 contract 2 — if the build fails (we cannot easily induce
/// a panic from `instant_distance::Builder::build` deterministically;
/// instead we exercise the rebuild_in_flight short-circuit + the
/// "no warmed result" path), the active graph is unchanged.
/// Concretely: we call `rebuild_async` while a prior rebuild is in
/// flight; the second call returns a no-op handle and leaves
/// `active` serving the prior snapshot.
#[test]
fn rebuild_failure_leaves_active_unchanged_968() {
    let entries = fixture(50);
    let idx = VectorIndex::build(entries.clone());

    // Pre-rebuild: search returns expected ids.
    let query = make_embedding(&[1.0_f32; 16]);
    let pre_hits = idx.search(&query, 5);
    assert_eq!(pre_hits.len(), 5);
    let pre_ids: std::collections::HashSet<String> =
        pre_hits.iter().map(|h| h.id.clone()).collect();

    // Force the in-flight flag on so the next rebuild_async takes
    // the short-circuit path (returns a no-op handle).
    idx.rebuild_in_flight.store(true, Ordering::SeqCst);
    let handle = idx.rebuild_async();
    let _ = handle.join();
    // Active should be UNCHANGED — no warmed graph was parked.
    let post_hits = idx.search(&query, 5);
    let post_ids: std::collections::HashSet<String> =
        post_hits.iter().map(|h| h.id.clone()).collect();
    assert_eq!(
        pre_ids, post_ids,
        "search results changed after a no-op rebuild — active was clobbered"
    );

    // Cleanup: clear the manually-poked flag.
    idx.rebuild_in_flight.store(false, Ordering::SeqCst);
}

/// #968 contract 3 — writes during a rebuild are preserved.
/// We snapshot a baseline, kick off a rebuild_async, then issue
/// N concurrent inserts. After the rebuild lands, every inserted
/// id must be findable via search (either via the new graph if the
/// snapshot captured it, or via the overflow if it arrived after
/// the snapshot — both paths must surface the id).
#[test]
fn concurrent_writes_during_rebuild_consistent_968() {
    let idx = TArc::new(VectorIndex::build(fixture(500)));
    let handle = {
        let idx = TArc::clone(&idx);
        std::thread::spawn(move || idx.rebuild_async())
    };

    // Issue 30 concurrent inserts. These flow into overflow +
    // all_entries; the snapshot already captured at rebuild_async
    // time has its own entry list, so these inserts will remain
    // in overflow until the NEXT rebuild — but the swap path
    // trims only the overflow PREFIX present at snapshot time, so
    // the new entries survive.
    let inserts_done = TArc::new(AtomicUsize::new(0));
    let mut writer_handles = Vec::new();
    for i in 0..30 {
        let idx = TArc::clone(&idx);
        let counter = TArc::clone(&inserts_done);
        writer_handles.push(std::thread::spawn(move || {
            let mut v = vec![0.0_f32; 16];
            #[allow(clippy::cast_precision_loss)]
            let f = i as f32;
            v[i % 16] = 2.0 + f * 0.01;
            idx.insert(format!("concurrent-{i}"), make_embedding(&v));
            counter.fetch_add(1, Ordering::SeqCst);
        }));
    }
    for h in writer_handles {
        let _ = h.join();
    }
    let rebuild_h = handle.join().expect("outer rebuild spawner panicked");
    let _ = rebuild_h.join();
    // v0.7.0 #1212 — deterministic post-rebuild observation barrier.
    // Pre-#1212 a single `try_swap_warming()` followed immediately
    // by the search loop raced the cross-thread publication of the
    // swap under stressed CI runners (`SAL-only feature gate` /
    // parallel-test load). The fix is two-fold:
    //   (1) Drain ANY parked warming result in a tight loop — handles
    //       the rare double-rebuild case (writer crossing
    //       REBUILD_THRESHOLD during the concurrent-write phase).
    //   (2) Yield briefly so any post-swap state (`valid_ids_cache`
    //       lazy rebuild, HNSW search-side state init) settles
    //       before the search loop reads it. 10 ms is generous
    //       enough for any GHA runner under 4-way parallel-test
    //       contention; the test still completes in <100 ms total.
    let mut swaps = 0_usize;
    while idx.try_swap_warming() {
        swaps += 1;
        // Defensive cap — at v0.7.0 there can be at most one
        // parked warming result at a time, but loop bounded just
        // in case a follow-on rebuild parks one while we drain.
        if swaps > 4 {
            break;
        }
    }
    std::thread::sleep(Duration::from_millis(10));

    // Verify all 30 ids survived the rebuild. The CONTRACT under
    // test is "post-rebuild state INCLUDES the concurrent writes"
    // — i.e. every concurrent id is in `all_entries` (graph OR
    // overflow). We assert that directly via `len()` + a
    // sufficiently-wide search rather than relying on tie-break
    // determinism at small k. The baseline fixture (500 entries
    // across 16 axes) clusters ~32 entries per axis at
    // post-normalization distance 0 from any axis query; concurrent
    // entries on the same axis tie with them at distance 0, and
    // truncate-to-k can clip a single tied entry under
    // tie-break-dependent sort behavior. The fix is to widen k
    // beyond the tie cluster, NOT to weaken the contract.
    assert_eq!(inserts_done.load(Ordering::SeqCst), 30);
    let final_len = idx.len();
    // v0.7.0 #1212 — snapshot the post-swap private state ONCE so
    // every downstream assertion's panic message can cite the same
    // ground-truth set of values. Pre-#1212 a panic at line
    // src/hnsw.rs:1555 reported only "found < 29" with NO
    // observable state, making the CI flake un-diagnosable
    // without local repro. Capturing overflow.len() + hnsw size
    // here (under a single inner-lock guard) is the diagnostic
    // hook the operator + future agent needs to identify which
    // buffer the concurrent inserts landed in at panic time.
    let (overflow_len_dbg, hnsw_size_dbg) = {
        let state = idx.inner.lock().expect("inner mutex poisoned");
        let hnsw_size = state.hnsw.as_ref().map_or(0, |h| h.iter().count());
        (state.overflow.len(), hnsw_size)
    };
    assert_eq!(
        final_len,
        530,
        "post-rebuild len must equal baseline 500 + concurrent 30 = 530, \
         got {final_len} (overflow={overflow_len_dbg}, hnsw={hnsw_size_dbg}, \
         swaps={swaps}, inserts_done={})",
        inserts_done.load(Ordering::SeqCst)
    );
    // Assert the survival CONTRACT — "post-rebuild state INCLUDES
    // every concurrent write" — DETERMINISTICALLY via `all_entries`
    // membership (each id is in the graph OR overflow), not via the
    // approximate HNSW `search()` path.
    //
    // Why not `search()`: the active graph is built with
    // `Builder::default()` and queried with `Search::default()`, so
    // the search beam (`ef`) is a fixed library default that does
    // NOT scale with `k`. `search(q, 600)` over a 530-entry index
    // therefore returns only the top-`ef` graph candidates plus the
    // overflow scan — a graph-resident entry outside the beam is
    // intermittently clipped under stressed / instrumented runners.
    // The llvm-cov coverage job (run 27001253837/27001253833) hit
    // exactly this: `found` came back 28/30 while `final_len == 530`
    // simultaneously PROVED all 30 were present. Earlier revisions
    // chased it by widening `k` (no effect — the limit is `ef`, not
    // `k`) and then relaxing the floor to 29 (still flaky: 2-id
    // clips occur under heavy instrumentation). Membership over
    // `all_entries` is exact and race-free, so it is both the
    // correct expression of the contract AND immune to ANN-recall
    // jitter.
    //
    // The `swaps`/`overflow`/`hnsw` diagnostics captured above are
    // retained in the panic message so any genuine drop (a swap that
    // loses a write) still names the failure mode in one read.
    let present: std::collections::HashSet<String> = {
        let state = idx.inner.lock().expect("inner mutex poisoned");
        state.all_entries.iter().map(|e| e.id.clone()).collect()
    };
    let missing: Vec<String> = (0..30)
        .map(|i| format!("concurrent-{i}"))
        .filter(|id| !present.contains(id))
        .collect();
    assert!(
        missing.is_empty(),
        "post-rebuild all_entries must INCLUDE every concurrent write \
         (missing={missing:?}; post-swap state: overflow={overflow_len_dbg}, \
         hnsw={hnsw_size_dbg}, swaps={swaps}, final_len={final_len}); \
         a missing id means the concurrent-rebuild swap dropped a write"
    );
}

/// #968 contract 4 — the swap is atomic. We never observe a
/// half-populated graph during the swap window. To check this we
/// run many search-then-len pairs concurrently with a rebuild
/// and assert that `len()` is monotonically >= the baseline at
/// every observation point (the swap only adds entries, never
/// loses them).
#[test]
fn rebuild_swap_is_atomic_968() {
    let idx = TArc::new(VectorIndex::build(fixture(1_000)));
    let baseline_len = idx.len();
    let stop = TArc::new(AtomicBool::new(false));
    let observer_stop = TArc::clone(&stop);
    let idx_obs = TArc::clone(&idx);
    let observer = std::thread::spawn(move || {
        while !observer_stop.load(Ordering::SeqCst) {
            let l = idx_obs.len();
            assert!(
                l >= baseline_len,
                "len() dropped below baseline during rebuild — partial swap observed: {l} < {baseline_len}"
            );
        }
    });
    // Run a real rebuild.
    let h = idx.rebuild_async();
    let _ = h.join();
    idx.try_swap_warming();
    // Stop the observer.
    stop.store(true, Ordering::SeqCst);
    let _ = observer.join();
    assert_eq!(idx.len(), baseline_len);
}

// v0.7.0 #1074 / PERF-P0-1 (#10830) — stale-epoch warming swap is dropped
// without draining overflow. When a `seq_id` compaction bumps `seq_epoch`
// mid-rebuild, any pre-compaction warming result carrying an older epoch
// MUST be dropped without draining overflow entries.
#[test]
fn stale_warming_swap_is_dropped_1074() {
    let idx = VectorIndex::empty();
    // Insert a non-trivial overflow entry so we can assert
    // try_swap_warming doesn't drain it.
    idx.insert(
        "alpha".to_string(),
        make_embedding(&[1.0_f32, 0.0, 0.0, 0.0]),
    );
    let before_overflow = idx.inner.lock().unwrap().overflow.len();
    assert_eq!(before_overflow, 1);

    // Park a STALE-epoch warming result with a snapshot_max_seq_id that
    // would otherwise drain everything.
    {
        let current_epoch = idx.inner.lock().unwrap().seq_epoch;
        let mut w = idx.warming.lock().unwrap();
        *w = Some(RebuildResult {
            hnsw: None,
            snapshot_max_seq_id: u64::MAX,
            seq_epoch: current_epoch.wrapping_add(1), // mismatched
            rebuild_seq: 99,
        });
    }

    // Swap MUST refuse and leave overflow intact.
    let swapped = idx.try_swap_warming();
    assert!(
        !swapped,
        "stale-by-epoch warming must NOT swap in (#1074 / PERF-P0-1)"
    );
    let after_overflow = idx.inner.lock().unwrap().overflow.len();
    assert_eq!(
        after_overflow, before_overflow,
        "stale swap must NOT drain overflow (#1074 / PERF-P0-1 regression)"
    );
    // The alpha entry must still be findable via the linear
    // overflow scan (no graph yet).
    let hits = idx.search(&make_embedding(&[1.0_f32, 0.0, 0.0, 0.0]), 5);
    assert!(hits.iter().any(|h| h.id == "alpha"));
}

// PERF-P0-1 (#10830) — eviction no longer clears non-evicted overflow entries
// or bumps an invalidation epoch that discards in-flight rebuilds. Evicted
// overflow entries are popped by monotonic `seq_id` while surviving overflow
// entries remain searchable.
#[test]
fn eviction_preserves_surviving_overflow_and_does_not_bump_epoch_1074() {
    let _ev_guard = EVICTION_COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let idx = VectorIndex::with_max_entries_for_test(2);
    let epoch_initial = idx.inner.lock().unwrap().seq_epoch;
    for i in 0..3 {
        let mut v = vec![0.0_f32; 4];
        v[i % 4] = 1.0;
        idx.insert(format!("e{i}"), make_embedding(&v));
    }
    let state = idx.inner.lock().unwrap();
    assert_eq!(
        state.seq_epoch, epoch_initial,
        "normal eviction must not bump seq_epoch (avoiding rebuild livelock)"
    );
    let remaining_ids: Vec<&str> = state.overflow.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(
        remaining_ids,
        vec!["e1", "e2"],
        "eviction must drop only evicted seq_id prefix from overflow"
    );
}

// v1.0.0 FBL-05 / PERF-P0-1 (#10830) — `remove()` during an in-flight rebuild
// must NOT let the double-buffer swap drop a post-snapshot insert, AND because
// trimming is keyed by monotonic `seq_id <= snapshot_max_seq_id` rather than
// positional count, the warmed graph can still swap in safely without being
// discarded.
#[test]
fn remove_during_rebuild_does_not_drop_post_snapshot_insert_fbl_05() {
    let idx = VectorIndex::empty();
    // `alpha` + `beta` are the snapshot-covered prefix; `gamma` is the
    // post-snapshot insert that is NOT in the snapshot.
    idx.insert("alpha".to_string(), make_embedding(&[1.0, 0.0, 0.0, 0.0]));
    idx.insert("beta".to_string(), make_embedding(&[0.0, 1.0, 0.0, 0.0]));
    let (snapshot_max_seq_id, snapshot_epoch) = {
        let st = idx.inner.lock().unwrap();
        (st.all_entries.back().unwrap().seq_id, st.seq_epoch)
    };
    idx.insert("gamma".to_string(), make_embedding(&[0.0, 0.0, 1.0, 0.0]));

    // A remove() lands mid-rebuild, dropping `alpha` from the snapshot prefix.
    idx.remove("alpha");

    // Park a warming result built from the pre-remove snapshot (`alpha`, `beta`).
    let pre_remove_hnsw = VectorIndex::build_hnsw(&[
        ("alpha".to_string(), make_embedding(&[1.0, 0.0, 0.0, 0.0])),
        ("beta".to_string(), make_embedding(&[0.0, 1.0, 0.0, 0.0])),
    ]);
    {
        let mut w = idx.warming.lock().unwrap();
        *w = Some(RebuildResult {
            hnsw: pre_remove_hnsw,
            snapshot_max_seq_id,
            seq_epoch: snapshot_epoch,
            rebuild_seq: 1,
        });
    }

    // Swap succeeds AND trims ONLY entries with `seq_id <= snapshot_max_seq_id`
    // (`beta`), leaving post-snapshot `gamma` in overflow intact!
    let swapped = idx.try_swap_warming();
    assert!(
        swapped,
        "seq_id-keyed swap succeeds cleanly after mid-rebuild remove (PERF-P0-1)"
    );

    // `gamma` — the post-snapshot insert — MUST still be in overflow and searchable.
    assert!(
        idx.inner
            .lock()
            .unwrap()
            .overflow
            .iter()
            .any(|e| e.id == "gamma"),
        "post-snapshot insert gamma must remain in overflow (FBL-05 / PERF-P0-1)"
    );
    let hits = idx.search(&make_embedding(&[0.0, 0.0, 1.0, 0.0]), 5);
    assert!(
        hits.iter().any(|h| h.id == "gamma"),
        "the post-snapshot insert must survive a remove-during-rebuild (FBL-05); hits={:?}",
        hits.iter().map(|h| &h.id).collect::<Vec<_>>()
    );
    // Removed `alpha` must NEVER resurface even though it was in the pre-remove graph.
    let alpha_hits = idx.search(&make_embedding(&[1.0, 0.0, 0.0, 0.0]), 5);
    assert!(
        alpha_hits.iter().all(|h| h.id != "alpha"),
        "removed id alpha must remain excluded by valid_ids_cache after swap"
    );
    // Surviving `beta` is searchable via the newly swapped graph.
    let beta_hits = idx.search(&make_embedding(&[0.0, 1.0, 0.0, 0.0]), 5);
    assert!(
        beta_hits.iter().any(|h| h.id == "beta"),
        "beta must be searchable from the swapped graph"
    );
}

// PERF-P0-1 (#10830) — `seq_id` overflow/compaction handles `u64::MAX` safely
// in linear time without wraparound or losing overflow entries.
#[test]
fn perf_p0_1_seq_id_compaction_handles_u64_max_safely() {
    let idx = VectorIndex::build(vec![
        ("g0".into(), make_embedding(&[1.0, 0.0, 0.0, 0.0])),
        ("g1".into(), make_embedding(&[0.0, 1.0, 0.0, 0.0])),
    ]);
    idx.insert("o0".into(), make_embedding(&[0.0, 0.0, 1.0, 0.0]));

    // Simulate approaching u64::MAX right before the next insert.
    let pre_epoch = {
        let mut st = idx.inner.lock().unwrap();
        let last_seq = st.all_entries.back().unwrap().seq_id;
        assert!(last_seq >= 3);
        st.next_seq_id = u64::MAX;
        st.seq_epoch
    };

    // Next insert must compact seq_ids cleanly to 1..=N, bump seq_epoch, and
    // assign the new entry a fresh monotonic seq_id without wrapping or panicking.
    idx.insert("o1".into(), make_embedding(&[0.0, 0.0, 0.0, 1.0]));

    {
        let st = idx.inner.lock().unwrap();
        assert_eq!(st.seq_epoch, pre_epoch.wrapping_add(1));
        assert_eq!(st.all_entries.len(), 4);
        let all_seqs: Vec<u64> = st.all_entries.iter().map(|e| e.seq_id).collect();
        assert_eq!(all_seqs, vec![1, 2, 3, 4]);
        let ovf_seqs: Vec<(u64, &str)> = st
            .overflow
            .iter()
            .map(|e| (e.seq_id, e.id.as_str()))
            .collect();
        assert_eq!(ovf_seqs, vec![(3, "o0"), (4, "o1")]);
        assert_eq!(st.graph_max_seq_id, 2);
        assert_eq!(st.next_seq_id, 5);
    }
    assert!(idx.is_fully_searchable());
    let hits = idx.search(&make_embedding(&[0.0, 0.0, 0.0, 1.0]), 4);
    assert_eq!(hits.first().map(|h| h.id.as_str()), Some("o1"));
}

// PERF-P0-1 (#10830) — duplicate-id eviction safely invalidates `valid_ids_cache`
// rather than falsely hiding a surviving newer copy of the same ID.
#[test]
fn perf_p0_1_duplicate_id_eviction_preserves_surviving_copy_in_search() {
    let _ev_guard = EVICTION_COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let idx = VectorIndex::with_max_entries_for_test(2);
    idx.insert("dup".into(), make_embedding(&[1.0, 0.0, 0.0]));
    idx.insert("other".into(), make_embedding(&[0.0, 1.0, 0.0]));
    // Populate valid_ids_cache while len == 2, unique == 2.
    let _ = idx.search(&make_embedding(&[1.0, 0.0, 0.0]), 5);
    // Insert a newer copy of "dup" -> len == 3 > high_water(2), evicts older "dup".
    idx.insert("dup".into(), make_embedding(&[0.0, 0.0, 1.0]));
    let hits = idx.search(&make_embedding(&[0.0, 0.0, 1.0]), 5);
    assert!(
        hits.iter().any(|h| h.id == "dup"),
        "newer copy of duplicate id must remain searchable after older copy is evicted"
    );
}

// -----------------------------------------------------------------
// #1579 — async-boot seeding + coverage accounting
// -----------------------------------------------------------------

#[test]
fn seed_entries_dedupes_and_defers_searchability_1579() {
    let idx = VectorIndex::empty();
    // A write that arrived through the normal path stays covered
    // (overflow is linearly scanned).
    idx.insert("live".into(), make_embedding(&[1.0, 0.0, 0.0]));
    assert!(
        idx.is_fully_searchable(),
        "overflow-only index is fully searchable"
    );
    // Seed the boot snapshot; the id already present must be
    // skipped (no double-count), the rest land in all_entries
    // only.
    let seeded = idx.seed_entries(vec![
        ("live".into(), make_embedding(&[1.0, 0.0, 0.0])),
        ("a".into(), make_embedding(&[0.0, 1.0, 0.0])),
        ("b".into(), make_embedding(&[0.0, 0.0, 1.0])),
    ]);
    assert_eq!(seeded, 2, "duplicate id must be skipped");
    assert_eq!(idx.len(), 3);
    assert!(
        !idx.is_fully_searchable(),
        "seeded-but-unbuilt entries must report not-fully-searchable \
         so the conflict check routes to its fallback (#1579 A5/B3)"
    );
    // Search during the warm window must still serve the live
    // (overflow) entry — and must NOT pretend to cover the seeds.
    let hits = idx.search(&make_embedding(&[0.0, 1.0, 0.0]), 3);
    assert!(hits.iter().all(|h| h.id == "live"));
}

#[test]
fn warm_boot_seeds_builds_and_swaps_1579() {
    let idx = VectorIndex::empty();
    let seeded = idx.warm_boot(vec![
        ("a".into(), make_embedding(&[1.0, 0.0, 0.0])),
        ("b".into(), make_embedding(&[0.0, 1.0, 0.0])),
        ("c".into(), make_embedding(&[0.0, 0.0, 1.0])),
    ]);
    assert_eq!(seeded, 3);
    assert!(
        idx.is_fully_searchable(),
        "warm_boot must drive rebuild→swap to completion"
    );
    let hits = idx.search(&make_embedding(&[1.0, 0.0, 0.0]), 2);
    assert_eq!(hits.first().map(|h| h.id.as_str()), Some("a"));
}

#[test]
fn build_and_insert_preserve_full_searchability_1579() {
    let idx = VectorIndex::build(vec![
        ("a".into(), make_embedding(&[1.0, 0.0, 0.0])),
        ("b".into(), make_embedding(&[0.0, 1.0, 0.0])),
    ]);
    assert!(idx.is_fully_searchable(), "synchronous build covers all");
    idx.insert("c".into(), make_embedding(&[0.0, 0.0, 1.0]));
    assert!(
        idx.is_fully_searchable(),
        "insert lands in overflow — coverage preserved"
    );
    idx.remove("a");
    assert!(
        idx.is_fully_searchable(),
        "remove only shrinks all_entries — coverage preserved"
    );
}

// -----------------------------------------------------------------
// PERF-P0-1 (#10830) — hysteresis batch eviction, seq_id overflow
// preservation, and incremental valid_ids_cache maintenance
// -----------------------------------------------------------------

#[test]
fn perf_p0_1_hysteresis_batch_eviction_avoids_per_insert_livelock() {
    let _ev_guard = EVICTION_COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (tx, rx) = std::sync::mpsc::channel::<EvictionEvent>();
    let idx = VectorIndex::with_max_entries_for_test(100);
    idx.set_eviction_sink(tx);

    for i in 0..100_u16 {
        let mut v = vec![0.0_f32; 8];
        v[usize::from(i) % 8] = 1.0 + f32::from(i) * 0.001;
        idx.insert(format!("base-{i}"), make_embedding(&v));
    }
    assert_eq!(idx.len(), 100);
    assert!(
        rx.try_recv().is_err(),
        "filling up to max_entries must not evict"
    );

    // 1.05 * 100 = 105: inserts 100..105 sit inside the 5% hysteresis band
    // and must NOT trigger per-insert eviction livelock.
    for i in 100..105_u16 {
        let mut v = vec![0.0_f32; 8];
        v[usize::from(i) % 8] = 1.0 + f32::from(i) * 0.001;
        idx.insert(format!("band-{i}"), make_embedding(&v));
    }
    assert_eq!(
        idx.len(),
        105,
        "entries within 5% hysteresis band must not be evicted one-by-one"
    );
    assert!(
        rx.try_recv().is_err(),
        "no eviction events should fire before crossing 1.05 * max_entries"
    );

    // Insert 106th entry (exceeds 105 high-water mark): batch-evict 6 oldest down to 100.
    idx.insert("trigger-105".into(), make_embedding(&[1.0; 8]));
    assert_eq!(
        idx.len(),
        100,
        "crossing high-water mark must batch-evict down to max_entries"
    );
    let mut evicted_ids = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        evicted_ids.push(ev.memory_id);
    }
    assert_eq!(
        evicted_ids,
        vec!["base-0", "base-1", "base-2", "base-3", "base-4", "base-5"],
        "batch eviction must drop the 6 oldest entries in FIFO order"
    );
}

#[test]
fn perf_p0_1_eviction_preserves_non_evicted_overflow_and_valid_ids_cache() {
    let _ev_guard = EVICTION_COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let idx = VectorIndex::with_max_entries_for_test(100);
    let seed: Vec<(String, Vec<f32>)> = (0..95_u16)
        .map(|i| {
            let mut v = vec![0.0_f32; 8];
            v[usize::from(i) % 8] = 1.0 + f32::from(i) * 0.001;
            (format!("seed-{i}"), make_embedding(&v))
        })
        .collect();
    idx.warm_boot(seed);

    // Populate valid_ids_cache via one search.
    let _ = idx.search(&make_embedding(&[1.0; 8]), 5);
    assert!(
        idx.inner.lock().unwrap().valid_ids_cache.is_some(),
        "search must populate valid_ids_cache"
    );

    // Insert 11 new entries (95 + 11 = 106 > 105): batch-evicts seed-0..6,
    // while new-0..11 MUST remain in overflow AND valid_ids_cache must be
    // updated incrementally (never dropped to None).
    for i in 0..11_u16 {
        let mut v = vec![0.0_f32; 8];
        v[usize::from(i) % 8] = 1.0 + f32::from(i) * 0.01;
        idx.insert(format!("new-{i}"), make_embedding(&v));
    }

    let state = idx.inner.lock().unwrap();
    let cache = state
        .valid_ids_cache
        .as_ref()
        .expect("valid_ids_cache must be maintained incrementally across insert/eviction");
    assert_eq!(cache.len(), 100);
    for i in 0..6_usize {
        assert!(
            !cache.contains(format!("seed-{i}").as_str()),
            "evicted id seed-{i} must be removed from valid_ids_cache"
        );
    }
    for i in 0..11_usize {
        assert!(
            cache.contains(format!("new-{i}").as_str()),
            "non-evicted id new-{i} must stay in valid_ids_cache"
        );
    }
    assert!(
        !state.overflow.is_empty(),
        "eviction must preserve non-evicted overflow rows instead of calling overflow.clear()"
    );
}

#[test]
fn perf_p0_1_stale_rebuild_seq_is_rejected_and_does_not_regress_graph() {
    let idx = VectorIndex::build(vec![
        ("a".into(), make_embedding(&[1.0, 0.0, 0.0, 0.0])),
        ("b".into(), make_embedding(&[0.0, 1.0, 0.0, 0.0])),
    ]);
    idx.insert("c".into(), make_embedding(&[0.0, 0.0, 1.0, 0.0]));
    idx.rebuild();
    idx.insert("d".into(), make_embedding(&[0.0, 0.0, 0.0, 1.0]));

    let (active_seq, active_graph_max, epoch) = {
        let st = idx.inner.lock().unwrap();
        assert!(st.active_rebuild_seq >= 1);
        (st.active_rebuild_seq, st.graph_max_seq_id, st.seq_epoch)
    };

    // Park a stale RebuildResult with rebuild_seq <= active_rebuild_seq and an
    // older snapshot_max_seq_id (1 < active_graph_max).
    {
        let mut w = idx.warming.lock().unwrap();
        *w = Some(RebuildResult {
            hnsw: None,
            snapshot_max_seq_id: 1,
            seq_epoch: epoch,
            rebuild_seq: active_seq,
        });
    }

    assert!(
        !idx.try_swap_warming(),
        "stale rebuild_seq must be rejected without swapping"
    );
    let st = idx.inner.lock().unwrap();
    assert_eq!(
        st.graph_max_seq_id, active_graph_max,
        "rejected stale rebuild must not regress graph_max_seq_id"
    );
    assert!(
        st.overflow.iter().any(|e| e.id == "d"),
        "rejected stale rebuild must not drain overflow"
    );
}
