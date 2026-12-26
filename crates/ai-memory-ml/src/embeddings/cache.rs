// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

// ---------------------------------------------------------------------------
// v1.0.0 #2577 — recall-path query-embedding budget + bounded cache
// ---------------------------------------------------------------------------

/// #2577 — wall-clock budget for the query-embedding call on the RECALL
/// (read) path, in milliseconds.
///
/// **Why a read needs its own budget.** The remote embed client is built
/// with `GENERATE_TIMEOUT` (30 s) — a *generation* budget sized for chat
/// completions — and `CONNECT_TIMEOUT` (5 s). Applying a 30 s generation
/// budget to a READ means a slow provider converts `memory_recall` into a
/// 30 s hang. That is an AVAILABILITY defect, not merely a latency one:
///
/// * On **MCP stdio** the loop is single-threaded by JSON-RPC protocol
///   design (one request in, one response out — the #965 audit), so the
///   stall blocks EVERY subsequent tool call, including `memory_store`.
///   A stall longer than the host's request timeout presents as the MCP
///   server dropping its connection.
/// * On the **HTTP daemon** each stalled recall holds an admission permit
///   for its whole duration (`AI_MEMORY_MAX_INFLIGHT_REQUESTS`, default-on
///   since #2032 M3), so sustained provider latency saturates the in-flight
///   cap and sheds HEALTHY traffic — including durable-truth writes — with
///   503s.
///
/// On expiry the recall **degrades to keyword** and reports `mode:keyword`
/// honestly, which is the #1593 posture applied to SLOWNESS rather than
/// only to embedder-CONSTRUCTION failure. That is a DEGRADE (fewer, less
/// refined results), never a wrong result: the durable memory text is
/// untouched, recall is pure (#1869/#1953), and the response tells the
/// caller which ranking it got.
///
/// Tri-state, mirroring `AI_MEMORY_MAX_INFLIGHT_REQUESTS` (#2032 M3):
/// unset ⇒ [`RECALL_EMBED_BUDGET_MS_DEFAULT`]; an explicit `0` ⇒ DISABLED
/// (restores the pre-#2577 unbounded-until-30 s behaviour); unparseable ⇒
/// the default (an unrecognised token must never silently WIDEN the
/// failure window — the #131/FBL-14 rule).
pub const ENV_RECALL_EMBED_BUDGET_MS: &str = "AI_MEMORY_RECALL_EMBED_BUDGET_MS";

/// #2577 — compiled default for [`ENV_RECALL_EMBED_BUDGET_MS`].
///
/// 2000 ms is ~4x the p99 (492 ms) and ~13x the p50 (156 ms) measured for
/// a healthy `openrouter` round trip on the #2576/#2577 reference corpus,
/// so under the measured distribution it fires on approximately nothing —
/// it is a TAIL cutter aimed at the sampled 39.3 s stall, not a throughput
/// governor. It is also the substrate's own declared read-class ceiling
/// (`crate::hooks::timeouts::READ_CLASS_DEADLINE_MS`), so the codebase does
/// not now hold two different answers to "how long may a read spend on an
/// out-of-process side quest".
pub const RECALL_EMBED_BUDGET_MS_DEFAULT: u64 = 2_000;

/// #2577 — capacity (entries) of the process-wide query-embedding cache.
/// `0` disables caching entirely.
pub const ENV_QUERY_EMBED_CACHE_ENTRIES: &str = "AI_MEMORY_QUERY_EMBED_CACHE_ENTRIES";

/// #2577 — compiled default for [`ENV_QUERY_EMBED_CACHE_ENTRIES`].
///
/// 512 entries bounds the cache at ~1.5 MB for a 768-dim model and ~6 MB
/// for a 3072-dim model — a fixed ceiling that does not grow with corpus,
/// namespace, or tenant count.
pub const QUERY_EMBED_CACHE_ENTRIES_DEFAULT: usize = 512;

/// #2577 — how long a cached query vector may be reused, in seconds.
///
/// A query embedding is a pure function of `(text, model, prefix scheme)`,
/// and the cache key carries the model + prefix scheme via the
/// [`embedding_space_fingerprint`], so a LOCAL model swap can never serve a
/// foreign-space vector — it is a key change, hence a miss. The TTL exists
/// for the one hazard the key cannot express: a REMOTE provider silently
/// re-training or re-pointing a model behind a stable id, which would leave
/// cached query vectors in the old space while newly-written ROW vectors
/// land in the new one. A bounded TTL caps that divergence window.
const QUERY_EMBED_CACHE_TTL_SECS: u64 = 900;

/// The effective recall-path query-embed budget for this process.
/// `None` when the operator explicitly disabled it with `0`.
#[must_use]
pub fn recall_embed_budget() -> Option<std::time::Duration> {
    let cached = RECALL_EMBED_BUDGET_MS.load(std::sync::atomic::Ordering::Relaxed);
    let ms = if cached == u64::MAX {
        let resolved = match std::env::var(ENV_RECALL_EMBED_BUDGET_MS) {
            Err(_) => RECALL_EMBED_BUDGET_MS_DEFAULT,
            Ok(raw) => match raw.trim().parse::<u64>() {
                // Explicit 0 = disabled (tri-state, #2032 M3 precedent).
                Ok(v) => v,
                Err(_) => {
                    tracing::warn!(
                        target: "recall.embed.budget",
                        value = %raw,
                        default_ms = RECALL_EMBED_BUDGET_MS_DEFAULT,
                        "unparseable {ENV_RECALL_EMBED_BUDGET_MS}; falling back to the \
                         compiled default (an unrecognised token must never widen the \
                         failure window)"
                    );
                    RECALL_EMBED_BUDGET_MS_DEFAULT
                }
            },
        };
        RECALL_EMBED_BUDGET_MS.store(resolved, std::sync::atomic::Ordering::Relaxed);
        resolved
    } else {
        cached
    };
    if ms == 0 {
        None
    } else {
        Some(std::time::Duration::from_millis(ms))
    }
}

/// Test-only override for the #2577 budget cache (the
/// `set_strict_dim_for_test` twin — avoids the #2115/#2146 env-lock
/// hazard). `None` re-reads the env on the next call. Process-global:
/// restore `None` before returning.
#[doc(hidden)]
pub fn set_recall_embed_budget_for_test(forced: Option<u64>) {
    RECALL_EMBED_BUDGET_MS.store(
        forced.unwrap_or(u64::MAX),
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// The effective query-embedding cache capacity for this process.
#[must_use]
pub fn query_embed_cache_capacity() -> usize {
    let cached = QUERY_EMBED_CACHE_ENTRIES.load(std::sync::atomic::Ordering::Relaxed);
    if cached != usize::MAX {
        return cached;
    }
    let resolved = std::env::var(ENV_QUERY_EMBED_CACHE_ENTRIES)
        .ok()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .unwrap_or(QUERY_EMBED_CACHE_ENTRIES_DEFAULT);
    QUERY_EMBED_CACHE_ENTRIES.store(resolved, std::sync::atomic::Ordering::Relaxed);
    resolved
}

/// Test-only override for the #2577 cache-capacity cache.
#[doc(hidden)]
pub fn set_query_embed_cache_capacity_for_test(forced: Option<usize>) {
    QUERY_EMBED_CACHE_ENTRIES.store(
        forced.unwrap_or(usize::MAX),
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// #2577 — cache key for a query embedding.
///
/// The query text is stored as a SHA-256 digest, never in cleartext: the
/// cache is a long-lived process-global, and recall context is caller-
/// supplied free text that may carry sensitive material. Hashing keeps raw
/// query strings out of a heap dump / core file without changing the
/// lookup semantics.
///
/// The digest is over the EXACT bytes handed to the embedder — no case
/// folding, no whitespace collapsing, no unicode normalisation. A lossy
/// fold would let two DIFFERENT queries collide onto one vector, which is
/// the only way this cache could produce a wrong result.
///
/// `space` is the [`embedding_space_fingerprint`] of the embedder, read at
/// LOOKUP time. It carries the canonical model id and the prefix scheme, so
/// (a) a model swap changes the key rather than requiring an invalidation
/// event that some funnel could forget to fire, and (b) an asymmetric
/// (nomic) query vector can never be served where a document vector is
/// expected, or vice versa.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct QueryEmbedKey {
    digest: [u8; 32],
    space: String,
}

struct QueryEmbedCacheEntry {
    vector: Arc<[f32]>,
    inserted: std::time::Instant,
    last_used: u64,
}

#[derive(Default)]
pub(super) struct QueryEmbedCache {
    entries: std::collections::HashMap<QueryEmbedKey, QueryEmbedCacheEntry>,
    tick: u64,
    hits: u64,
    misses: u64,
}

fn query_embed_key(text: &str, space: &str) -> QueryEmbedKey {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    QueryEmbedKey {
        digest,
        space: space.to_string(),
    }
}

/// #2577 — observed cache statistics `(hits, misses, live entries)`.
/// Exposed for tests and for the operator-facing counters; carries NO
/// cache CONTENT, so it can never surface a query string.
#[must_use]
#[doc(hidden)]
pub fn query_embed_cache_stats() -> (u64, u64, usize) {
    query_embed_cache()
        .lock()
        .map_or((0, 0, 0), |c| (c.hits, c.misses, c.entries.len()))
}

/// #2577 — drop every cached query vector. Test-only; the cache is a
/// disposable derived artifact, so clearing it can never lose data.
#[doc(hidden)]
pub fn clear_query_embed_cache() {
    if let Ok(mut c) = query_embed_cache().lock() {
        c.entries.clear();
        c.tick = 0;
        c.hits = 0;
        c.misses = 0;
    }
}

/// PERF-P0-3 (#10830) — fast, non-blocking probe of [`QueryEmbedCache`] meant
/// to run BEFORE acquiring a blocking-pool semaphore permit or hopping onto
/// `tokio::task::spawn_blocking`.
///
/// Returns `Some(Arc<[f32]>)` on a fresh cache hit (updating LRU recency and
/// hit metrics) and `None` on a miss, expired entry, disabled cache, or
/// non-cacheable embedder. Does NOT increment `cache.misses` on miss because
/// the caller immediately follows up with [`recall_query_embedding_shared`] on
/// the blocking pool, which records either a single-flight hit or a single
/// miss.
#[must_use]
pub fn try_cached_query_embedding_shared(embedder: &dyn Embed, text: &str) -> Option<Arc<[f32]>> {
    let capacity = query_embed_cache_capacity();
    let key = embedder
        .query_cache_space()
        .filter(|_| capacity > 0)
        .map(|space| query_embed_key(text, &space))?;

    let mut cache = query_embed_cache().lock().ok()?;
    let ttl = std::time::Duration::from_secs(QUERY_EMBED_CACHE_TTL_SECS);
    let fresh = cache
        .entries
        .get(&key)
        .is_some_and(|e| e.inserted.elapsed() < ttl);
    if fresh {
        cache.tick = cache.tick.wrapping_add(1);
        let tick = cache.tick;
        if let Some(e) = cache.entries.get_mut(&key) {
            e.last_used = tick;
            let hit = Arc::clone(&e.vector);
            cache.hits = cache.hits.saturating_add(1);
            drop(cache);
            crate::metrics::inc_query_embed_cache_hit();
            return Some(hit);
        }
    } else {
        cache.entries.remove(&key);
    }
    None
}

/// `#10830` (`PERF/DIST-P2-2`) — singleflight state for one in-flight query
/// embedding miss so N concurrent callers for the same `(text, space)` execute
/// ONE `embed_query_bounded` call and share the resulting `Arc<[f32]>`.
struct InFlightEmbed {
    state: std::sync::Mutex<Option<Option<Arc<[f32]>>>>,
    ready: std::sync::Condvar,
}

impl InFlightEmbed {
    fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(None),
            ready: std::sync::Condvar::new(),
        }
    }

    fn complete(&self, value: Option<Arc<[f32]>>) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(value);
        self.ready.notify_all();
    }

    fn wait(&self) -> Option<Arc<[f32]>> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(result) = guard.as_ref() {
                return result.clone();
            }
            guard = self
                .ready
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

static INFLIGHT_QUERY_EMBEDS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<QueryEmbedKey, Arc<InFlightEmbed>>>,
> = std::sync::OnceLock::new();

fn inflight_query_embeds()
-> &'static std::sync::Mutex<std::collections::HashMap<QueryEmbedKey, Arc<InFlightEmbed>>> {
    INFLIGHT_QUERY_EMBEDS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// RAII cleanup guard for the leader of a singleflight query embed
/// (OWNERSHIP-24 / CONCURRENCY-18): guarantees waiters wake and the in-flight
/// entry is removed even if `embed_query_bounded` unwinds.
struct SingleflightLeaderGuard {
    cache_key: QueryEmbedKey,
    slot: Arc<InFlightEmbed>,
    completed: bool,
}

impl SingleflightLeaderGuard {
    fn finish(mut self, value: Option<Arc<[f32]>>) {
        self.completed = true;
        let mut map = inflight_query_embeds()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.remove(&self.cache_key);
        drop(map);
        self.slot.complete(value);
    }
}

impl Drop for SingleflightLeaderGuard {
    fn drop(&mut self) {
        if !self.completed {
            let mut map = inflight_query_embeds()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.remove(&self.cache_key);
            drop(map);
            self.slot.complete(None);
        }
    }
}

/// #2577 / #10749 / #10830 (`PERF/DIST-P2-2`) — zero-copy, singleflight variant
/// of [`recall_query_embedding`] returning a shared `Arc<[f32]>` directly from
/// [`QueryEmbedCache`].
#[must_use]
pub fn recall_query_embedding_shared(embedder: &dyn Embed, text: &str) -> Option<Arc<[f32]>> {
    let capacity = query_embed_cache_capacity();
    let key = embedder
        .query_cache_space()
        .filter(|_| capacity > 0)
        .map(|space| query_embed_key(text, &space));

    let mut leader_guard: Option<SingleflightLeaderGuard> = None;
    if let Some(k) = key.as_ref() {
        // Probe cache first; if missed, claim or join the singleflight slot
        // atomically while checking the cache once more so a follower never
        // misses a leader that just finished.
        let waiter: Option<Arc<InFlightEmbed>> = {
            let mut inflight = inflight_query_embeds()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Ok(mut cache) = query_embed_cache().lock() {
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
                        drop(inflight);
                        crate::metrics::inc_query_embed_cache_hit();
                        return Some(hit);
                    }
                } else {
                    cache.entries.remove(k);
                }
                if let Some(existing) = inflight.get(k) {
                    Some(Arc::clone(existing))
                } else {
                    cache.misses = cache.misses.saturating_add(1);
                    let slot = Arc::new(InFlightEmbed::new());
                    inflight.insert(k.clone(), Arc::clone(&slot));
                    leader_guard = Some(SingleflightLeaderGuard {
                        cache_key: k.clone(),
                        slot,
                        completed: false,
                    });
                    None
                }
            } else {
                None
            }
        };
        if let Some(slot) = waiter {
            let shared = slot.wait();
            if shared.is_some() {
                if let Ok(mut cache) = query_embed_cache().lock() {
                    cache.hits = cache.hits.saturating_add(1);
                }
                crate::metrics::inc_query_embed_cache_hit();
            }
            return shared;
        }
    }

    let budget = recall_embed_budget();
    let started = std::time::Instant::now();
    let vector = match embedder.embed_query_bounded(text, budget) {
        Ok(v) => v,
        Err(e) => {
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
            if let Some(g) = leader_guard {
                g.finish(None);
            }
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
    if let Some(g) = leader_guard {
        g.finish(Some(Arc::clone(&shared)));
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
