// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0
//
// G8 / R3-S1 — observer-channel plumbing for `on_index_eviction` and
// post-event background hook observers.
//
// `OnIndexEviction` is the only event whose canonical fire site
// (`src/hnsw.rs:insert` — the `MAX_ENTRIES`-triggered drain) sits
// below the hooks layer in the dependency graph. `VectorIndex`
// owns no `ExecutorRegistry` handle and threading one through
// the inner Mutex would touch every caller in the storage layer
// and serialize hook execution behind the hot-path lock.
//
// v0.7.0 R3-S1 closes the prior G8 "fire helper exists but not
// wired" gap with approach (b) from the original TODO: a
// channel-sink between `VectorIndex` and the hooks layer.
// `VectorIndex::set_eviction_sink` takes the send-half of an
// unbounded mpsc channel; the eviction path inside
// `VectorIndex::insert` pushes one [`EvictionEvent`] per evicted
// id (`Sender::send` is non-blocking on an unbounded channel).
// A background observer task owns the recv-half and fires
// `fire_on_index_eviction` off the hot path. The `Sender` push
// itself is a no-op when no sink is wired (CLI / test builds
// without a hooks pipeline) so eviction throughput is unaffected
// in those configurations.
//
// The observer task is `mode = "daemon"` semantics by construction:
// the eviction-trigger thread never blocks on hook execution, the
// recv-half is drained on a dedicated tokio task off the hot path,
// and slow hooks back-pressure only on themselves (the channel is
// unbounded).

use std::sync::{Arc, Mutex, mpsc};

use crate::hooks::events::{EvictionEvent, HookEvent};

pub(super) type EvictionRx = Arc<Mutex<mpsc::Receiver<EvictionEvent>>>;

/// Create the unbounded sync-producer / async-consumer channel pair for
/// eviction events.
pub(super) fn spawn_eviction_rx() -> (mpsc::Sender<EvictionEvent>, EvictionRx) {
    let (tx, rx) = mpsc::channel::<EvictionEvent>();
    (tx, Arc::new(Mutex::new(rx)))
}

/// Receive the next [`EvictionEvent`] on a blocking worker thread so the
/// async observer task never blocks a tokio runtime worker.
///
/// Returns `None` when the sender side drops or the blocking task panics,
/// terminating the observer loop.
pub(super) async fn recv_next_eviction(rx: &EvictionRx) -> Option<EvictionEvent> {
    let rx_clone = Arc::clone(rx);
    let next = tokio::task::spawn_blocking(move || {
        let guard = rx_clone.lock().expect("eviction observer rx mutex");
        guard.recv()
    })
    .await;
    match next {
        Ok(Ok(payload)) => Some(payload),
        // Either the JoinHandle errored (panic) or the
        // sender side dropped — both terminate the observer.
        Ok(Err(_)) | Err(_) => None,
    }
}

/// Build the self-contained current-thread tokio runtime owned by a
/// post-event observer thread, logging a warning and returning `None` if
/// runtime construction fails.
pub(super) fn build_post_event_runtime(event: HookEvent) -> Option<tokio::runtime::Runtime> {
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => Some(rt),
        Err(e) => {
            tracing::warn!(
                event = ?event,
                error = %e,
                "hooks: post-event observer could not build its runtime; \
                 events for this chain will be dropped"
            );
            None
        }
    }
}
