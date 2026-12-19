// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// #2577 / #10749 — zero-copy variant of [`recall_query_embedding`] returning
/// a shared `Arc<[f32]>` directly from [`QueryEmbedCache`].
///
/// Cache hits perform a single O(1) atomic refcount increment (`Arc::clone`)
/// with zero heap allocation or slice copy. Cache misses wrap the freshly
/// embedded vector once into `Arc<[f32]>` and store a refcount clone in the
/// cache, eliminating double indirection (`Arc<Vec<f32>>`) and per-hit deep
/// clones.
///
/// Applies, in order: the bounded cache ([`ENV_QUERY_EMBED_CACHE_ENTRIES`])
/// and the wall-clock budget ([`ENV_RECALL_EMBED_BUDGET_MS`]). Returns
/// `None` when no vector could be produced within budget — the caller then
/// runs keyword-only and reports `mode:keyword`, which is the #1593 degrade
/// posture applied to slowness.
///
/// Callers MUST route through this (or [`recall_query_embedding`]) rather than
/// calling [`Embed::embed_query`] directly on a read path; the funnel is
/// pinned by `tests/embed_budget_funnel_ceiling_2577.rs`.
#[must_use]
pub fn recall_query_embedding_shared(embedder: &dyn Embed, text: &str) -> Option<Arc<[f32]>> {
    let capacity = query_embed_cache_capacity();
    // #2577 — cache ONLY when the embedder declares a space that is a
    // faithful identifier of its vectors. `None` (the trait default) opts
    // out: see [`Embed::query_cache_space`] for why keying on
    // `space_fingerprint` alone is unsound and how it produced a
    // `mode:hybrid` response from an embedder that never ran.
    let key = embedder
        .query_cache_space()
        .filter(|_| capacity > 0)
        .map(|space| query_embed_key(text, &space));

    if let Some(k) = key.as_ref()
        && let Ok(mut cache) = query_embed_cache().lock()
    {
        cache.tick = cache.tick.wrapping_add(1);
        let tick = cache.tick;
        let ttl = std::time::Duration::from_secs(QUERY_EMBED_CACHE_TTL_SECS);
        let fresh = cache
            .entries
            .get(k)
            .is_some_and(|e| e.inserted.elapsed() < ttl);
        if fresh {
            if let Some(e) = cache.entries.get_mut(k) {
                e.last_used = tick;
                let hit = Arc::clone(&e.vector);
                cache.hits = cache.hits.saturating_add(1);
                drop(cache);
                crate::metrics::inc_query_embed_cache_hit();
                return Some(hit);
            }
        } else {
            // Expired entries are evicted on observation so a stale vector
            // can never be served after the TTL window.
            cache.entries.remove(k);
        }
        cache.misses = cache.misses.saturating_add(1);
    }

    let budget = recall_embed_budget();
    let started = std::time::Instant::now();
    let vector = match embedder.embed_query_bounded(text, budget) {
        Ok(v) => v,
        Err(e) => {
            // DEGRADE, never fail the read: the caller falls back to
            // keyword/FTS and says so on the wire.
            tracing::warn!(
                target: "recall.embed.degraded",
                elapsed_ms = started.elapsed().as_millis() as u64,
                budget_ms = budget.map_or(0, |b| b.as_millis() as u64),
                error = %e,
                "query embedding unavailable within budget; recall degrades to keyword \
                 (#2577). Results will be FEWER and FTS-ranked, never wrong — the \
                 response reports mode:keyword."
            );
            crate::metrics::inc_recall_embed_degraded();
            return None;
        }
    };

    let shared: Arc<[f32]> = Arc::from(vector);
    if let Some(k) = key
        && let Ok(mut cache) = query_embed_cache().lock()
    {
        cache.tick = cache.tick.wrapping_add(1);
        let tick = cache.tick;
        while cache.entries.len() >= capacity && !cache.entries.contains_key(&k) {
            let Some(victim) = cache
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            cache.entries.remove(&victim);
        }
        cache.entries.insert(
            k,
            QueryEmbedCacheEntry {
                vector: Arc::clone(&shared),
                inserted: std::time::Instant::now(),
                last_used: tick,
            },
        );
    }
    Some(shared)
}

/// #2577 — the ONE funnel every recall surface crosses to turn a query
/// string into a query vector.
///
/// SemVer-preserving owned-`Vec<f32>` wrapper around
/// [`recall_query_embedding_shared`]. Internal hot-path callers should prefer
/// [`recall_query_embedding_shared`] to avoid cloning the cached slice on hits.
#[must_use]
pub fn recall_query_embedding(embedder: &dyn Embed, text: &str) -> Option<Vec<f32>> {
    recall_query_embedding_shared(embedder, text).map(|v| v.to_vec())
}
