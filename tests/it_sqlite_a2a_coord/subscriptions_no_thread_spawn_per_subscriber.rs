// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! PERF-3 (fix campaign 2026-05-26, FX-10) — regression test pinning
//! the bounded-concurrency invariant on webhook dispatch.
//!
//! Pre-fix posture at `crates/ai-memory-engine/src/subscriptions.rs:717`: every matching
//! subscriber span on every store event minted a fresh
//! `std::thread::spawn` worker that opened its own `SQLite` handle. At
//! 1000 subscribers this peaked at 1000 OS threads (~1 MB stack each)
//! plus 1000 `SQLite` handles per write event, bypassing the existing
//! Tokio runtime entirely.
//!
//! Post-fix posture: each delivery is enqueued on a shared
//! `tokio::sync::Semaphore` (default 32 permits, operator-tunable via
//! `AI_MEMORY_WEBHOOK_DISPATCH_CONCURRENCY`) and dispatched via
//! `tokio::task::spawn_blocking`. This test sets the bound to 8 BEFORE
//! the first dispatch runs, fires 50 simultaneous deliveries at a
//! slow `wiremock` receiver, and asserts that at every sampled point
//! during the fan-out the in-flight delivery count (which equals
//! `bound - available_permits`) NEVER exceeds the configured bound.
//!
//! The bound is exposed for the test via the module-private
//! `override_dispatch_concurrency_for_tests` plus the diagnostic
//! `dispatch_semaphore_available_permits` accessor.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ai_memory::config::set_allow_loopback_webhooks;
use ai_memory::subscriptions::{
    self, NewSubscription, dispatch_semaphore_available_permits,
    override_dispatch_concurrency_for_tests,
};
use common::tls_receiver::{TlsReceiver, ack_echo_slow};
use rusqlite::Connection;

#[allow(unused_imports)]
use crate::common;
use common::fresh_db_tempfile_path as fresh_db;

const BOUND: usize = 8;
const SUBSCRIBERS: usize = 50;

/// #1475 — upper bound on how long the post-dispatch semaphore drain
/// may take. Generous so a slow CI host under full-suite HTTP
/// contention still drains within it; a genuine permit leak never
/// drains and trips this deadline (the assert then FAILs correctly).
const DRAIN_DEADLINE: Duration = Duration::from_secs(30);

/// #6794 — a drain that has not finished by the deadline still passes when
/// the receiver served at least one request in this final window. It exceeds
/// the longest idle gap of a healthy retry ladder (5 s last backoff plus one
/// 5 s `ACK_TIMEOUT` is the worst case before the next request lands).
const STALL_WINDOW: Duration = Duration::from_secs(11);

/// #1475 — poll cadence while waiting for the semaphore to drain.
const DRAIN_POLL_INTERVAL: Duration = Duration::from_millis(50);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dispatch_to_50_subscribers_caps_inflight_at_semaphore_bound() {
    // Pin the bound BEFORE any dispatch fires. The override is a
    // `OnceLock::set`, so if a prior test in this binary already
    // initialised it the call is a no-op (returns Err) — that's fine
    // because the bound assertion below is robust regardless of which
    // value we ended up with (we read it back via the accessor).
    let _ = override_dispatch_concurrency_for_tests(BOUND);

    // The receiver binds on 127.0.0.1; the SSRF guard rejects loopback
    // by default. Opt in for the duration of the test (the project
    // already documents this opt-in at `crates/ai-memory-engine/src/subscriptions.rs:1638`).
    set_allow_loopback_webhooks(true);

    // Spin up the receiver — TLS (#3705: every `http://` target is refused,
    // loopback included), one shared receiver for all 50 subs, ACKing with
    // the dispatched correlation id after ~150 ms so every worker holds its
    // semaphore permit long enough for the sampler (10 ms cadence) to catch
    // the in-flight peak.
    let tls = common::tls_receiver::dispatch_tls(&std::env::temp_dir());
    let server = TlsReceiver::start_with(tls, ack_echo_slow(Duration::from_millis(150))).await;

    let (_keep, db_path) = fresh_db();
    let receiver_url = format!("{}/hook", server.uri());

    // Register SUBSCRIBERS subscriptions all pointing at the same
    // receiver. Wildcard event so every dispatch fires.
    {
        let conn = Connection::open(&db_path).unwrap();
        for _ in 0..SUBSCRIBERS {
            subscriptions::insert(
                &conn,
                &NewSubscription {
                    url: &receiver_url,
                    events: "*",
                    secret: Some("test-secret"),
                    namespace_filter: None,
                    agent_filter: None,
                    created_by: None,
                    event_types: None,
                },
            )
            .expect("insert");
        }
    }

    // Sampler: parallel task that polls `available_permits` every
    // 10 ms and tracks the minimum observed permit count + max
    // observed in-flight. We assert the in-flight count never
    // exceeds the bound.
    let max_inflight = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicUsize::new(0));
    let sampler_max = Arc::clone(&max_inflight);
    let sampler_stop = Arc::clone(&stop);
    let sampler = tokio::spawn(async move {
        while sampler_stop.load(Ordering::SeqCst) == 0 {
            let avail = dispatch_semaphore_available_permits();
            // In-flight count = bound - available. The semaphore may
            // start with a higher bound if a previous test in this
            // binary set it first; pull the effective bound from the
            // semaphore's starting state at boot. We approximate by
            // saturating-sub against BOUND; if the actual bound is
            // higher, `avail` will be larger and `inflight` zero.
            let inflight = BOUND.saturating_sub(avail);
            let prev = sampler_max.load(Ordering::SeqCst);
            if inflight > prev {
                sampler_max.store(inflight, Ordering::SeqCst);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });

    // Fire ONE dispatch_event against the SUBSCRIBERS pool. Each
    // matching subscriber becomes one delivery — so a single
    // dispatch fans out to SUBSCRIBERS in-flight workers, each held
    // ~150 ms by the slow receiver. If the bound failed, max_inflight
    // would climb to SUBSCRIBERS (50). With the bound engaged it
    // must stay <= BOUND.
    let path_for_dispatch = db_path.clone();
    tokio::task::spawn_blocking(move || {
        let conn = Connection::open(&path_for_dispatch).unwrap();
        subscriptions::dispatch_event(
            &conn,
            "memory_store",
            "perf3-mem",
            "perf3-ns",
            None,
            &path_for_dispatch,
        );
    })
    .await
    .unwrap();

    // Drain: with BOUND=8 and SUBSCRIBERS=50 each taking ~150 ms,
    // total drain is ~50/8 * 150 ms ≈ 1 s. Allow generous slack to
    // tolerate slow test hosts.
    tokio::time::sleep(Duration::from_secs(5)).await;
    stop.store(1, Ordering::SeqCst);
    let _ = sampler.await;

    let peak = max_inflight.load(Ordering::SeqCst);
    assert!(
        peak <= BOUND,
        "PERF-3 invariant violated: peak in-flight deliveries = {peak}, \
         exceeds bound = {BOUND}. The dispatch fan-out is minting \
         workers without honouring the semaphore."
    );
    assert!(
        peak >= 1,
        "PERF-3 sampling did not observe ANY in-flight work — the test \
         is not actually exercising the dispatch path (peak={peak})"
    );
    // #6794 — the semaphore must drain, or at least keep making progress.
    // A delivery that hits a per-attempt failure on a saturated host holds
    // its permit through the whole retry ladder (`ACK_TIMEOUT` x 4 plus the
    // backoffs, ~26 s by design, see `SHUTDOWN_DRAIN_TIMEOUT`), so with 50
    // deliveries over 8 permits a fixed deadline cannot tell "slow" from
    // "leaked" (#1475 widened the deadline, #6794 hit it again: 0 of 8 permits
    // free after 35 s at host load ~85). The permit snapshot cannot show
    // progress either, because a freed permit is re-taken by the next queued
    // delivery at once. The receiver's served-request count is monotone and
    // moves on every attempt, so: poll until drained; if the deadline is hit
    // with permits still held, fail ONLY when the receiver served nothing
    // during the final `STALL_WINDOW` (a true leak holds permits with no
    // worker left to send), and print the timeline either way.
    let started = std::time::Instant::now();
    let mut timeline: Vec<(u128, usize, usize)> = Vec::new();
    let mut idle_avail = dispatch_semaphore_available_permits();
    let drain_deadline = started + DRAIN_DEADLINE;
    while idle_avail != BOUND && std::time::Instant::now() < drain_deadline {
        tokio::time::sleep(DRAIN_POLL_INTERVAL).await;
        idle_avail = dispatch_semaphore_available_permits();
        timeline.push((
            started.elapsed().as_millis(),
            idle_avail,
            server.received_count().await,
        ));
    }
    let timeline_text = describe_timeline(&timeline);
    if idle_avail != BOUND {
        let latest = timeline.last().map_or(0, |&(_, _, served)| served);
        let elapsed_ms = started.elapsed().as_millis();
        assert!(
            !drain_stalled(&timeline, elapsed_ms, STALL_WINDOW.as_millis()),
            "PERF-3 invariant violated: semaphore did not drain and the \
             receiver served no request in the last {STALL_WINDOW:?} \
             (available={idle_avail}, bound={BOUND}, served={latest}). \
             A permit leak would block subsequent dispatches. \
             Timeline (ms, available, served): {timeline_text}"
        );
        eprintln!(
            "PERF-3: drain still in progress at the deadline (available={idle_avail}, \
             bound={BOUND}, served={latest}); progress observed, not a leak. \
             Timeline (ms, available, served): {timeline_text}"
        );
    }
}

/// #6794 — true when the receiver's served count did not grow during the
/// last `window_ms` of the drain. `timeline` is `(elapsed_ms, available,
/// served)` in time order.
fn drain_stalled(timeline: &[(u128, usize, usize)], elapsed_ms: u128, window_ms: u128) -> bool {
    let latest = timeline.last().map_or(0, |&(_, _, served)| served);
    let before = timeline
        .iter()
        .rev()
        .find(|&&(at_ms, _, _)| at_ms.saturating_add(window_ms) <= elapsed_ms)
        .map_or(0, |&(_, _, served)| served);
    latest <= before
}

#[test]
fn drain_stall_detector_separates_slow_from_leaked_6794() {
    // Slow host: permits stay at 0 but the receiver keeps serving requests.
    let slow: Vec<(u128, usize, usize)> = (0..40u128)
        .map(|i| (i * 1_000, 0, 10 + usize::try_from(i).unwrap_or(0)))
        .collect();
    assert!(
        !drain_stalled(&slow, 40_000, 11_000),
        "progressing drain flagged as a leak"
    );
    // Leak: all 50 requests served long ago, permits still held.
    let leaked: Vec<(u128, usize, usize)> = (0..40u128).map(|i| (i * 1_000, 0, 50)).collect();
    assert!(
        drain_stalled(&leaked, 40_000, 11_000),
        "stalled drain not flagged"
    );
    // No samples at all is a stall, not a pass.
    assert!(drain_stalled(&[], 40_000, 11_000));
}

/// #6794 — compress the drain timeline to at most ~24 evenly spaced points
/// plus the last one, so the assertion message stays readable.
fn describe_timeline(timeline: &[(u128, usize, usize)]) -> String {
    let step = (timeline.len() / 24).max(1);
    let mut points: Vec<String> = timeline
        .iter()
        .step_by(step)
        .map(|&(at_ms, avail, served)| format!("({at_ms},{avail},{served})"))
        .collect();
    if let Some(&(at_ms, avail, served)) = timeline.last() {
        points.push(format!("({at_ms},{avail},{served})"));
    }
    points.join(" ")
}
