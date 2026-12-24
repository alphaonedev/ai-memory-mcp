// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::{
    CACHE_TEST_LOCK, Embed, clear_query_embed_cache, query_embed_cache_stats,
    recall_query_embedding, recall_query_embedding_shared, set_query_embed_cache_capacity_for_test,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, MutexGuard};
use std::thread;

struct CacheResetGuard {
    _lock: MutexGuard<'static, ()>,
}

impl CacheResetGuard {
    fn acquire(capacity: Option<usize>) -> Self {
        let lock = CACHE_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_query_embed_cache();
        set_query_embed_cache_capacity_for_test(capacity);
        Self { _lock: lock }
    }
}

impl Drop for CacheResetGuard {
    fn drop(&mut self) {
        set_query_embed_cache_capacity_for_test(None);
        clear_query_embed_cache();
    }
}

struct StubCacheEmbedder {
    calls: Arc<AtomicUsize>,
    space: String,
}

impl Embed for StubCacheEmbedder {
    fn embed(&self, text: &str) -> anyhow::Result<Vec<f32>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        #[allow(clippy::cast_precision_loss)]
        let seed = text.bytes().map(usize::from).sum::<usize>() as f32;
        Ok(vec![seed, seed + 1.0, seed + 2.0, seed + 3.0])
    }

    fn space_fingerprint(&self) -> String {
        self.space.clone()
    }

    fn query_cache_space(&self) -> Option<String> {
        Some(self.space.clone())
    }
}

#[test]
fn query_embed_cache_hit_returns_same_arc_pointer_zero_copy() {
    let _guard = CacheResetGuard::acquire(None);
    let calls = Arc::new(AtomicUsize::new(0));
    let emb = StubCacheEmbedder {
        calls: Arc::clone(&calls),
        space: "zero-copy-space#none".to_string(),
    };

    let first =
        recall_query_embedding_shared(&emb, "zero copy query").expect("initial miss must embed");
    let second = recall_query_embedding_shared(&emb, "zero copy query")
        .expect("second lookup must hit cache");

    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "repeat query must be served from QueryEmbedCache"
    );
    assert!(
        Arc::ptr_eq(&first, &second),
        "cache hit must return Arc::clone pointing to the exact same Arc<[f32]> allocation"
    );
    assert!(
        std::ptr::eq(first.as_ptr(), second.as_ptr()),
        "cache hit slice pointer must be identical (zero copy / zero reallocation)"
    );
    assert!(
        Arc::strong_count(&first) >= 3,
        "cache entry + first + second must share one Arc allocation"
    );
    assert_eq!(first.as_ref(), second.as_ref());

    // SemVer-preserving Vec<f32> wrapper shares the same cache entry.
    let owned = recall_query_embedding(&emb, "zero copy query").expect("compat hit");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(owned.as_slice(), first.as_ref());
}

#[test]
fn query_embed_cache_shared_lru_eviction_and_zero_capacity() {
    let _guard = CacheResetGuard::acquire(Some(2));
    let calls = Arc::new(AtomicUsize::new(0));
    let emb = StubCacheEmbedder {
        calls: Arc::clone(&calls),
        space: "lru-space#none".to_string(),
    };

    let q1 = recall_query_embedding_shared(&emb, "q1").expect("q1");
    let _q2 = recall_query_embedding_shared(&emb, "q2").expect("q2");
    // Touch q1 so q2 becomes the LRU victim.
    let q1_hit = recall_query_embedding_shared(&emb, "q1").expect("q1 hit");
    assert!(Arc::ptr_eq(&q1, &q1_hit));

    // Insert q3 -> evicts q2, preserves q1.
    let _q3 = recall_query_embedding_shared(&emb, "q3").expect("q3");
    let (_, _, live) = query_embed_cache_stats();
    assert_eq!(live, 2);

    let q1_after = recall_query_embedding_shared(&emb, "q1").expect("q1 still cached");
    assert!(
        Arc::ptr_eq(&q1, &q1_after),
        "q1 must remain cached with identical Arc allocation after q2 eviction"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    // Zero capacity disables caching: every call re-embeds a distinct allocation.
    set_query_embed_cache_capacity_for_test(Some(0));
    let a = recall_query_embedding_shared(&emb, "uncached").expect("uncached 1");
    let b = recall_query_embedding_shared(&emb, "uncached").expect("uncached 2");
    assert_eq!(calls.load(Ordering::SeqCst), 5);
    assert!(
        !Arc::ptr_eq(&a, &b),
        "capacity=0 must bypass the cache and allocate fresh vectors"
    );
}

#[test]
fn query_embed_cache_shared_concurrent_hits_share_single_allocation() {
    let _guard = CacheResetGuard::acquire(None);
    let calls = Arc::new(AtomicUsize::new(0));
    let emb = Arc::new(StubCacheEmbedder {
        calls: Arc::clone(&calls),
        space: "concurrent-space#none".to_string(),
    });

    let baseline = recall_query_embedding_shared(emb.as_ref(), "shared hot query").expect("warm");
    let mut handles = Vec::new();
    for _ in 0..8 {
        let e = Arc::clone(&emb);
        let base = Arc::clone(&baseline);
        handles.push(thread::spawn(move || {
            for _ in 0..64 {
                let hit = recall_query_embedding_shared(e.as_ref(), "shared hot query")
                    .expect("concurrent cache hit");
                assert!(
                    Arc::ptr_eq(&base, &hit),
                    "all concurrent hits must share the exact cached Arc<[f32]>"
                );
            }
        }));
    }
    for handle in handles {
        assert!(handle.join().is_ok(), "worker thread must not panic");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn perf_p0_3_try_cached_query_embedding_shared_probes_without_double_miss() {
    let _guard = CacheResetGuard::acquire(None);
    let calls = Arc::new(AtomicUsize::new(0));
    let emb = StubCacheEmbedder {
        calls: Arc::clone(&calls),
        space: "probe-space#none".to_string(),
    };

    // Cold probe returns None and does NOT invoke the embedder or inflate misses.
    assert!(super::try_cached_query_embedding_shared(&emb, "cold-query").is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(query_embed_cache_stats(), (0, 0, 0));

    // Populate via normal funnel (1 miss, 1 embedder call).
    let populated = recall_query_embedding_shared(&emb, "cold-query").expect("embed");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(query_embed_cache_stats(), (0, 1, 1));

    // Warm probe returns the exact shared Arc<[f32]> and increments hits only.
    let hit = super::try_cached_query_embedding_shared(&emb, "cold-query").expect("warm hit");
    assert!(Arc::ptr_eq(&populated, &hit));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(query_embed_cache_stats(), (1, 1, 1));

    // Capacity 0 disables cache probing cleanly.
    set_query_embed_cache_capacity_for_test(Some(0));
    assert!(super::try_cached_query_embedding_shared(&emb, "cold-query").is_none());
}
