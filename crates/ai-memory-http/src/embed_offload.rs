// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #4089 — every CPU-bound embed or rerank an HTTP handler needs runs on
//! tokio's blocking pool through this module, never inline on a runtime
//! worker (rust-1.98 CONCURRENCY-22).
//!
//! A candle forward pass (local embedder, cross-encoder) holds whichever
//! thread runs it for 10–200 ms per row, and far longer for a bulk batch or
//! the smart_load family vote. Run inline, it takes a tokio worker out of
//! service for that whole time; since tokio 1.52.2 reverted LIFO-slot
//! stealing (tokio#8100), a task parked behind that worker (`/health`, the
//! postgres pool acquire, graceful shutdown) stays stranded until the
//! forward returns. #3988 fixed the boot backfill; this module is the
//! request-path twin.
//!
//! **Failure posture.** A blocking task that does not complete (the closure
//! panicked, or the runtime is shutting down) surfaces as `None` from
//! [`on_blocking_pool`], after one `embed.task.failed` WARN naming the
//! surface and one `ai_memory_embed_task_failed_total{surface}` increment.
//! Each caller maps `None` onto the SAME degrade its embed-failure arm
//! already takes (vectorless write, keyword recall, pre-rerank ordering,
//! keyword family routing) or onto its fail-closed refusal
//! (`check_duplicate` 503). Never a panic, never `unwrap()` on a join
//! handle (ERRORS-06), never a wrong result.

use std::sync::{Arc, OnceLock};

use tokio::sync::Semaphore;

use crate::embeddings::{Embed, Embedder};

/// Tracing target of the WARN every failed blocking embed/rerank task emits.
pub const EMBED_TASK_FAILED_TARGET: &str = "embed.task.failed";

/// PERF-P0-3 (#10830) — operator override for maximum concurrent blocking
/// Candle/embedding/rerank tasks allowed on tokio's blocking pool.
pub const ENV_EMBED_CONCURRENCY: &str = "AI_MEMORY_EMBED_CONCURRENCY";

/// Lower bound on the auto-resolved concurrency default (`max(2, cpus / 2)`).
pub const MIN_DEFAULT_EMBED_CONCURRENCY: usize = 2;

/// Upper bound on the auto-resolved concurrency default (`min(max(2, cpus/2), 8)`).
pub const MAX_DEFAULT_EMBED_CONCURRENCY: usize = 8;

/// Hard ceiling on explicit `AI_MEMORY_EMBED_CONCURRENCY` overrides so a huge
/// env value cannot re-open the unbounded blocking-thread fan-out hazard.
pub const MAX_EMBED_CONCURRENCY_CEILING: usize = 64;

/// Pure concurrency-limit resolver behind [`resolve_embed_concurrency`].
///
/// Ladder:
/// 1. Positive parseable `AI_MEMORY_EMBED_CONCURRENCY`, clamped to
///    `1..=MAX_EMBED_CONCURRENCY_CEILING`.
/// 2. Default `(detected_cores / 2).clamp(MIN_DEFAULT_EMBED_CONCURRENCY, MAX_DEFAULT_EMBED_CONCURRENCY)`.
/// Zero or unparseable env values log a WARN and fall back to the bounded
/// default (never widening to unbounded).
#[must_use]
pub fn resolve_embed_concurrency_from(
    env_override: Option<&str>,
    detected_cores: Option<usize>,
) -> usize {
    let default_limit = (detected_cores.unwrap_or(MIN_DEFAULT_EMBED_CONCURRENCY) / 2)
        .clamp(MIN_DEFAULT_EMBED_CONCURRENCY, MAX_DEFAULT_EMBED_CONCURRENCY);
    let Some(raw) = env_override else {
        return default_limit;
    };
    match raw.trim().parse::<usize>() {
        Ok(n) if n >= 1 => n.clamp(1, MAX_EMBED_CONCURRENCY_CEILING),
        _ => {
            const T: &str = EMBED_TASK_FAILED_TARGET;
            const M_BAD_CONC: &str =
                "invalid AI_MEMORY_EMBED_CONCURRENCY; falling back to bounded default";
            tracing::warn!(target: T, value = %raw, default_limit, "{M_BAD_CONC}");
            default_limit
        }
    }
}

/// Resolve the process-wide blocking embed/rerank concurrency limit.
#[must_use]
pub fn resolve_embed_concurrency() -> usize {
    let detected = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .ok();
    resolve_embed_concurrency_from(
        std::env::var(ENV_EMBED_CONCURRENCY).ok().as_deref(),
        detected,
    )
}

static EMBED_CONCURRENCY_SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn embed_concurrency_semaphore() -> &'static Arc<Semaphore> {
    EMBED_CONCURRENCY_SEMAPHORE
        .get_or_init(|| Arc::new(Semaphore::new(resolve_embed_concurrency())))
}

/// Run `work` on the blocking pool gated by `semaphore` so concurrent
/// Candle/embedding/rerank entrypoints on tokio's blocking pool stay bounded
/// by [`ENV_EMBED_CONCURRENCY`] (default `max(2, cpus/2)`, capped at 8) rather
/// than fanning out across all 512 blocking threads and compounding Rayon
/// thread oversubscription (PERF-P0-3, #10830). Operators who also want to
/// cap Rayon's internal worker-pool width should set `RAYON_NUM_THREADS`
/// externally before process startup.
///
/// The acquired [`tokio::sync::OwnedSemaphorePermit`] is moved into the
/// blocking closure so even if the awaiting HTTP future is cancelled, the
/// permit is held until the CPU-bound work actually returns.
pub async fn on_blocking_pool_with_semaphore<T, F>(
    semaphore: &Arc<Semaphore>,
    surface: &'static str,
    work: F,
) -> Option<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let Ok(permit) = Arc::clone(semaphore).acquire_owned().await else {
        const T: &str = EMBED_TASK_FAILED_TARGET;
        const M_SEM_CLOSED: &str =
            "embed/rerank concurrency semaphore closed; degrading request (PERF-P0-3)";
        tracing::warn!(target: T, surface, "{M_SEM_CLOSED}");
        crate::metrics::inc_embed_task_failed(surface);
        return None;
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    {
        Ok(out) => Some(out),
        Err(e) => {
            tracing::warn!(
                target: EMBED_TASK_FAILED_TARGET,
                surface,
                error = %e,
                "embed/rerank task on the blocking pool did not complete; the request \
                 degrades exactly as on an embed failure (#4089)"
            );
            crate::metrics::inc_embed_task_failed(surface);
            None
        }
    }
}

/// Run `work` on the blocking pool bounded by the process-wide concurrency
/// semaphore ([`ENV_EMBED_CONCURRENCY`]) and await it without holding this
/// runtime worker.
///
/// Returns `None` (after the WARN + counter above) when the task did not
/// complete. `surface` is one of [`crate::metrics::EMBED_TASK_SURFACES`].
pub async fn on_blocking_pool<T, F>(surface: &'static str, work: F) -> Option<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    on_blocking_pool_with_semaphore(embed_concurrency_semaphore(), surface, work).await
}

/// Embed one document-role `text` with a clone of `emb` (all-`Arc` inside,
/// so the clone shares the model) on the blocking pool.
///
/// `None` = the task did not complete; `Some(Err)` = the embedder failed.
pub async fn embed_document(
    surface: &'static str,
    emb: &Embedder,
    text: String,
) -> Option<anyhow::Result<Vec<f32>>> {
    let emb = emb.clone();
    on_blocking_pool(surface, move || emb.embed(&text)).await
}

/// #8907 / #8948 — re-embed a CHANGED document through the one embed
/// decision ([`crate::embeddings::embed_document_with_status`]) on the
/// blocking pool. No embedder is `Skipped(no embedder configured)`; a task
/// that did not complete is `Failed`, the same degrade as an embed error.
#[cfg(feature = "sal")]
pub async fn reembed_changed_document(
    surface: &'static str,
    emb: Option<&Embedder>,
    text: String,
) -> (Option<Vec<f32>>, crate::embeddings::EmbedStatus) {
    let Some(emb) = emb.cloned() else {
        return (None, crate::embeddings::no_embedder_status());
    };
    on_blocking_pool(surface, move || {
        crate::embeddings::embed_document_with_status(&emb, &text)
    })
    .await
    .unwrap_or_else(|| {
        (
            None,
            crate::embeddings::EmbedStatus::Failed(
                crate::embeddings::EMBED_TASK_INCOMPLETE_REASON.to_string(),
            ),
        )
    })
}

/// Zero-copy recall query embedding through the bounded #2577 funnel
/// ([`crate::embeddings::recall_query_embedding_shared`]: cache, budget,
/// degrade) on the blocking pool.
///
/// PERF-P0-3 (#10830): checks [`crate::embeddings::try_cached_query_embedding_shared`]
/// BEFORE cloning `text`, acquiring a blocking-pool semaphore permit, or
/// hopping onto `tokio::task::spawn_blocking`. Cache hits return a shared
/// `Arc<[f32]>` via `Arc::clone` inline on the async worker with zero blocking
/// thread dispatch. `None` means keyword-only recall, exactly as when the
/// funnel itself degrades; a task that did not complete also counts as a
/// recall-embed degrade (`ai_memory_recall_embed_degraded_total`).
pub async fn recall_query_embedding_shared(
    emb: Option<&Embedder>,
    text: &str,
) -> Option<std::sync::Arc<[f32]>> {
    recall_query_embedding_shared_with_semaphore(embed_concurrency_semaphore(), emb, text).await
}

/// Internal semaphore-parameterized entry for [`recall_query_embedding_shared`],
/// allowing tests to saturate/close the semaphore and deterministically prove
/// that cache hits bypass both the semaphore and `spawn_blocking`.
pub(crate) async fn recall_query_embedding_shared_with_semaphore(
    semaphore: &Arc<Semaphore>,
    emb: Option<&Embedder>,
    text: &str,
) -> Option<std::sync::Arc<[f32]>> {
    let emb = emb?;
    // PERF-P0-3 (#10830) — check `QueryEmbedCache` BEFORE acquiring the
    // blocking-pool semaphore or spawning a blocking task.
    if let Some(hit) = crate::embeddings::try_cached_query_embedding_shared(emb, text) {
        return Some(hit);
    }
    let emb = emb.clone();
    let text = text.to_string();
    match on_blocking_pool_with_semaphore(
        semaphore,
        crate::metrics::EMBED_SURFACE_RECALL,
        move || crate::embeddings::recall_query_embedding_shared(&emb, &text),
    )
    .await
    {
        Some(vector) => vector,
        None => {
            crate::metrics::inc_recall_embed_degraded();
            None
        }
    }
}

/// The recall query embedding through the bounded #2577 funnel
/// ([`crate::embeddings::recall_query_embedding`]: cache, budget, degrade)
/// on the blocking pool. `None` means keyword-only recall, exactly as when
/// the funnel itself degrades; a task that did not complete also counts as
/// a recall-embed degrade (`ai_memory_recall_embed_degraded_total`).
pub async fn recall_query_embedding(emb: Option<&Embedder>, text: &str) -> Option<Vec<f32>> {
    recall_query_embedding_shared(emb, text)
        .await
        .map(|v| v.to_vec())
}

/// The `memory_smart_load` family pick
/// ([`crate::mcp::pick_family_for_intent`]). With an embedder the pick
/// embeds the intent AND every family descriptor, so it runs on the blocking
/// pool; a task that did not complete falls back to the keyword-only pick,
/// the same routing the pick itself uses when the embedder fails. Without
/// an embedder the pick is pure keyword scoring and stays inline.
pub async fn pick_family_for_intent(
    emb: Option<&Embedder>,
    intent: &str,
) -> (crate::profile::Family, f32, &'static str) {
    let Some(emb) = emb else {
        return crate::mcp::pick_family_for_intent(intent, None);
    };
    let emb = emb.clone();
    let owned = intent.to_string();
    match on_blocking_pool(crate::metrics::EMBED_SURFACE_SMART_LOAD, move || {
        crate::mcp::pick_family_for_intent(&owned, Some(&emb as &dyn Embed))
    })
    .await
    {
        Some(pick) => pick,
        None => crate::mcp::pick_family_for_intent(intent, None),
    }
}

#[cfg(test)]
mod tests {
    use super::on_blocking_pool;
    use std::time::Duration;

    /// A task that panics on the blocking pool is `None` (never a panic on
    /// the caller, never an `unwrap()`), counted under its surface.
    #[tokio::test]
    async fn a_panicked_task_is_none_and_counted_4089() {
        let surface = crate::metrics::EMBED_SURFACE_REFLECT;
        let before = crate::metrics::embed_task_failed_count(surface);
        let out: Option<u8> = on_blocking_pool(surface, || panic!("forward pass blew up")).await;
        assert_eq!(out, None, "a panicked task must degrade to None");
        assert!(
            crate::metrics::embed_task_failed_count(surface) > before,
            "the failure must be counted under its surface"
        );
    }

    /// The offload keeps the ONE runtime worker free while the closure blocks:
    /// a freshly spawned task is polled at once, not after the block (the
    /// #3988 one-worker shape). Inline, the probe would wait out `BLOCK`.
    #[test]
    fn the_worker_stays_free_while_the_closure_blocks_4089() {
        const BLOCK: Duration = Duration::from_secs(2);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("one-worker runtime");
        let (tx, rx) = std::sync::mpsc::channel();
        let probe_wait = rt.block_on(async move {
            let blocked = tokio::spawn(on_blocking_pool(
                crate::metrics::EMBED_SURFACE_RECALL,
                move || {
                    let _ = tx.send(());
                    std::thread::sleep(BLOCK);
                    7_u8
                },
            ));
            rx.recv_timeout(Duration::from_secs(10))
                .expect("closure started");
            let started = std::time::Instant::now();
            tokio::spawn(async {}).await.expect("probe joined");
            let wait = started.elapsed();
            assert_eq!(blocked.await.expect("offload joined"), Some(7));
            wait
        });
        assert!(
            probe_wait < Duration::from_secs(1),
            "probe waited {probe_wait:?} behind a blocked worker (block was {BLOCK:?})"
        );
    }

    /// PERF-P0-3 (#10830) — `on_blocking_pool` must bound concurrent blocking
    /// inference tasks via an explicit semaphore (default <= 8) so a burst of
    /// concurrent HTTP requests cannot fan out across all 512 tokio blocking
    /// threads simultaneously.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn perf_p0_3_blocking_pool_concurrency_is_bounded_by_semaphore() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let active = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::with_capacity(24);
        for _ in 0..24 {
            let active = Arc::clone(&active);
            let max_seen = Arc::clone(&max_seen);
            handles.push(tokio::spawn(on_blocking_pool(
                crate::metrics::EMBED_SURFACE_RECALL,
                move || {
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_seen.fetch_max(cur, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(40));
                    active.fetch_sub(1, Ordering::SeqCst);
                    cur
                },
            )));
        }
        for h in handles {
            assert!(h.await.expect("task join").is_some());
        }
        let observed = max_seen.load(Ordering::SeqCst);
        assert!(
            observed <= 8,
            "on_blocking_pool allowed {observed} concurrent blocking tasks (expected bounded <= 8)"
        );
    }

    #[test]
    fn perf_p0_3_resolve_embed_concurrency_ladder_and_bounds() {
        use super::{
            MAX_DEFAULT_EMBED_CONCURRENCY, MAX_EMBED_CONCURRENCY_CEILING,
            MIN_DEFAULT_EMBED_CONCURRENCY, resolve_embed_concurrency_from,
        };
        // Unset env: max(2, cpus/2) capped at 8.
        assert_eq!(
            resolve_embed_concurrency_from(None, None),
            MIN_DEFAULT_EMBED_CONCURRENCY
        );
        assert_eq!(resolve_embed_concurrency_from(None, Some(1)), 2);
        assert_eq!(resolve_embed_concurrency_from(None, Some(4)), 2);
        assert_eq!(resolve_embed_concurrency_from(None, Some(8)), 4);
        assert_eq!(resolve_embed_concurrency_from(None, Some(16)), 8);
        assert_eq!(
            resolve_embed_concurrency_from(None, Some(64)),
            MAX_DEFAULT_EMBED_CONCURRENCY
        );
        // Valid explicit env override honored and clamped to ceiling.
        assert_eq!(resolve_embed_concurrency_from(Some("1"), Some(16)), 1);
        assert_eq!(resolve_embed_concurrency_from(Some(" 6 "), Some(16)), 6);
        assert_eq!(
            resolve_embed_concurrency_from(Some("999"), Some(16)),
            MAX_EMBED_CONCURRENCY_CEILING
        );
        // Zero / negative / unparseable falls back to bounded default.
        assert_eq!(resolve_embed_concurrency_from(Some("0"), Some(12)), 6);
        assert_eq!(resolve_embed_concurrency_from(Some("-4"), Some(12)), 6);
        assert_eq!(resolve_embed_concurrency_from(Some("bogus"), Some(12)), 6);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn perf_p0_3_semaphore_caps_exact_concurrency_and_handles_closed() {
        use super::on_blocking_pool_with_semaphore;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Semaphore;

        let sem = Arc::new(Semaphore::new(2));
        let active = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let sem = Arc::clone(&sem);
            let active = Arc::clone(&active);
            let max_seen = Arc::clone(&max_seen);
            handles.push(tokio::spawn(async move {
                on_blocking_pool_with_semaphore(
                    &sem,
                    crate::metrics::EMBED_SURFACE_RECALL,
                    move || {
                        let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                        max_seen.fetch_max(cur, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(25));
                        active.fetch_sub(1, Ordering::SeqCst);
                        cur
                    },
                )
                .await
            }));
        }
        for h in handles {
            assert!(h.await.expect("join").is_some());
        }
        assert!(
            max_seen.load(Ordering::SeqCst) <= 2,
            "2-permit semaphore must cap concurrency <= 2, observed {}",
            max_seen.load(Ordering::SeqCst)
        );

        // Closed semaphore degrades cleanly to None and increments failure counter.
        let closed = Arc::new(Semaphore::new(1));
        closed.close();
        let before = crate::metrics::embed_task_failed_count(crate::metrics::EMBED_SURFACE_RECALL);
        let out: Option<u8> =
            on_blocking_pool_with_semaphore(&closed, crate::metrics::EMBED_SURFACE_RECALL, || 1_u8)
                .await;
        assert_eq!(out, None);
        assert!(
            crate::metrics::embed_task_failed_count(crate::metrics::EMBED_SURFACE_RECALL) > before
        );
    }

    #[tokio::test]
    async fn perf_p0_3_query_embed_cache_hit_bypasses_semaphore_and_spawn_blocking() {
        use super::recall_query_embedding_shared_with_semaphore;
        use std::sync::Arc;
        use tokio::sync::Semaphore;

        struct DisarmGuard(String);
        impl Drop for DisarmGuard {
            fn drop(&mut self) {
                crate::embeddings::test_hold_hook::disarm(&self.0);
            }
        }

        // Build a remote-shaped Embedder armed via `test_hold_hook` so no
        // network call or local BERT weights are needed.
        let model = format!("perf-p0-3-cache-bypass-{}", uuid::Uuid::new_v4());
        let _rx = crate::embeddings::test_hold_hook::arm(&model, "never-hold", Duration::ZERO);
        let _disarm = DisarmGuard(model.clone());
        let emb = crate::embeddings::test_hold_hook::embedder(&model, 4)
            .expect("build test-hold embedder");

        // Warm QueryEmbedCache via a normal 1-permit call.
        let warm_sem = Arc::new(Semaphore::new(1));
        let query = format!("hot-query-{}", uuid::Uuid::new_v4());
        let warmed = recall_query_embedding_shared_with_semaphore(&warm_sem, Some(&emb), &query)
            .await
            .expect("initial miss must embed via test hook");
        assert_eq!(warmed.len(), 4);

        // Now use a 0-permit (completely saturated) semaphore: if the cache
        // probe ran AFTER semaphore acquisition / spawn_blocking, this call
        // would hang forever and hit the 200 ms timeout.
        let saturated_sem = Arc::new(Semaphore::new(0));
        let hit = tokio::time::timeout(
            Duration::from_millis(200),
            recall_query_embedding_shared_with_semaphore(&saturated_sem, Some(&emb), &query),
        )
        .await
        .expect("cache hit must return immediately without waiting on semaphore or spawn_blocking")
        .expect("cache hit must return vector");
        assert!(
            Arc::ptr_eq(&warmed, &hit),
            "cache hit must return the exact shared Arc<[f32]> from QueryEmbedCache"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn perf_p0_3_cancelled_future_retains_permit_until_exit_and_panic_releases_permit() {
        use super::on_blocking_pool_with_semaphore;
        use std::sync::{Arc, mpsc};
        use tokio::sync::Semaphore;

        // (a) Dropping/aborting the awaiting future while the blocking closure
        // is parked MUST keep `available_permits() == 0` until the blocking
        // closure actually exits, then restore `available_permits() == 1`.
        let sem = Arc::new(Semaphore::new(1));
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let sem_clone = Arc::clone(&sem);
        let handle = tokio::spawn(async move {
            on_blocking_pool_with_semaphore(
                &sem_clone,
                crate::metrics::EMBED_SURFACE_RECALL,
                move || {
                    let _ = started_tx.send(());
                    let _ = release_rx.recv();
                    42_u8
                },
            )
            .await
        });

        started_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("blocking closure started");
        assert_eq!(
            sem.available_permits(),
            0,
            "permit must be held while blocking closure is running"
        );

        // Cancel the awaiting future while the closure is still parked.
        handle.abort();
        let _ = handle.await;
        assert_eq!(
            sem.available_permits(),
            0,
            "cancelling the awaiting future must NOT release the permit prematurely"
        );

        // Unblock the closure and confirm the permit is returned on exit.
        release_tx.send(()).expect("release blocking closure");
        let reacquired = tokio::time::timeout(Duration::from_secs(5), sem.acquire())
            .await
            .expect("permit must be released once blocking closure exits")
            .expect("semaphore open");
        drop(reacquired);
        assert_eq!(sem.available_permits(), 1);

        // (b) Panicking inside the blocking closure degrades to None AND
        // releases the owned permit cleanly via RAII Drop on unwind.
        let panic_out: Option<u8> =
            on_blocking_pool_with_semaphore(&sem, crate::metrics::EMBED_SURFACE_REFLECT, || {
                panic!("intentional panic for permit release check")
            })
            .await;
        assert_eq!(panic_out, None);
        assert_eq!(
            sem.available_permits(),
            1,
            "panicked blocking closure must still release its semaphore permit"
        );
    }
}
