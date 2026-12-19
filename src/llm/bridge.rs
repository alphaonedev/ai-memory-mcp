// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Sync-to-async bridge with wall-clock budget and shared HTTP timeouts.

use anyhow::{Context, Result, anyhow};
use std::time::{Duration, Instant};

pub(super) const GENERATE_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const PULL_TIMEOUT: Duration = Duration::from_secs(120);
/// v0.7.0 F6 — explicit TCP connect timeout. Prevents the daemon's MCP
/// loop from hanging when ollama is dead and the kernel returns nothing
/// (no connection refused, no SYN-ACK). 5s is generous for localhost.
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// v0.7.0 F6 — health-probe timeout. Quick check at /api/tags.
pub(super) const HEALTH_TIMEOUT: Duration = Duration::from_secs(5);

/// v1.0.0 #3140 — multiplier applied to the largest *inner* reqwest
/// timeout of a call to derive that call's **bridge budget**, the outer
/// wall-clock ceiling enforced by [`block_on_local_bounded`].
///
/// The outer budget must strictly EXCEED the inner per-request timeout so
/// the bridge never truncates a request the HTTP client would still have
/// completed. It fires only when the inner timeout failed to release the
/// caller at all — the wedge shape #3140 hit, where the future was parked
/// on a runtime driver that never ran.
const BRIDGE_BUDGET_FACTOR: u64 = 2;

/// v1.0.0 #3140 — bridge budget for a single chat/embed generation
/// round-trip (inner ceiling [`GENERATE_TIMEOUT`]).
pub(super) const BRIDGE_GENERATE_BUDGET: Duration =
    Duration::from_secs(GENERATE_TIMEOUT.as_secs() * BRIDGE_BUDGET_FACTOR);

/// v1.0.0 #3140 — bridge budget for a health probe (inner ceiling
/// [`HEALTH_TIMEOUT`]).
pub(super) const BRIDGE_HEALTH_BUDGET: Duration =
    Duration::from_secs(HEALTH_TIMEOUT.as_secs() * BRIDGE_BUDGET_FACTOR);

/// v1.0.0 #3140 — bridge budget for a `/api/tags` listing followed by a
/// model `/api/pull` (inner ceiling [`PULL_TIMEOUT`], which already
/// dominates [`GENERATE_TIMEOUT`]).
pub(super) const BRIDGE_PULL_BUDGET: Duration =
    Duration::from_secs(PULL_TIMEOUT.as_secs() * BRIDGE_BUDGET_FACTOR);

/// v1.0.0 #3140 — bridge budget for a BATCHED embed.
///
/// A batch fans out to an input-dependent number of round-trips (one per
/// sub-batch, degrading to one per text when a sub-batch is rejected), so a
/// fixed constant would either truncate a legitimate large backfill or be so
/// large as to be meaningless. Scaling with the input keeps the budget an
/// honest ceiling: the true worst case is one [`GENERATE_TIMEOUT`]-bounded
/// request per text, and this is twice that.
pub(super) fn bridge_embed_batch_budget(n_texts: usize) -> Duration {
    let factor = u32::try_from(n_texts.max(1)).unwrap_or(u32::MAX);
    BRIDGE_GENERATE_BUDGET.saturating_mul(factor)
}

/// v1.0.0 #3140 — single source for the ephemeral-runtime build-failure
/// message shared by both sync↔async bridge helpers (the
/// no-hardcoded-literals gate requires a literal on 3+ production sites to
/// be a named `const`).
pub(super) const EPHEMERAL_RUNTIME_BUILD_MSG: &str = "ephemeral runtime builds";

/// The sync↔async bridge: drive an async future to completion from a
/// synchronous caller, under a hard wall-clock `budget`.
///
/// # The three runtime flavors it must handle
///
/// PERF-9 (v0.7.0 FX-C1, 2026-05-26) introduced this bridge so the sync
/// client API could keep its signatures while the HTTP I/O underneath moved
/// to an async `reqwest::Client`. Three ambient-runtime shapes reach it:
///
/// 1. **Inside a multi-thread runtime** (the `#[tokio::main]` daemon, every
///    HTTP handler, every `#[tokio::test(flavor = "multi_thread")]`) —
///    `tokio::task::block_in_place` + `Handle::block_on`, which hands the
///    worker thread back to the scheduler while the call is in flight.
/// 2. **Inside a current-thread runtime** — `block_in_place` panics there and
///    re-entering the runtime with a fresh `block_on` deadlocks. FX-D1
///    (2026-05-27) fixed a production panic on this arm, reached via
///    `daemon_runtime::build_llm_client` → `spawn_blocking`, whose pool
///    thread INHERITS the runtime handle: the future moves to a freshly
///    scoped OS thread that owns a one-shot current-thread runtime, so the
///    outer runtime is never re-entered. Scoped (not detached) because the
///    future borrows the caller's `&self`.
/// 3. **No runtime at all** (a plain `#[test]`, the legacy synchronous CLI) —
///    build a one-shot current-thread runtime in line.
///
/// Production hot paths (HTTP handlers, daemon dispatch) should prefer the
/// `*_async` variants and skip the bridge entirely.
///
/// # Why the budget exists (v1.0.0 #3140)
///
/// Every `reqwest` call under this bridge is already bounded (a client
/// `timeout` + `connect_timeout`, plus per-send overrides). What was NOT
/// bounded was the **bridge itself**: `block_in_place(|| handle.block_on(..))`
/// parks a blocking-pool thread on the ambient runtime's driver, so if that
/// driver never advances the future — a wedged mock server, a timer driver
/// that is not being polled, a runtime whose only worker is the thread we
/// just parked — the inner reqwest timeout never gets a chance to fire and
/// the caller waits forever. #3140 burned a full 80-minute macOS CI job on
/// exactly that shape.
///
/// `tokio::time::timeout(budget, ..)` is applied on **all three** arms, so
/// expiry is enforced by whichever runtime is actually driving the future
/// rather than by a caller who may never be scheduled again.
///
/// The multi-thread arm carries a second, independent bound. There the bridge
/// blocks on a runtime it does not itself drive, so a starved time driver
/// would defeat a tokio timer too; [`spawn_wallclock_alarm`] adds an ordinary
/// OS-thread alarm that signals through a `oneshot` waker — nothing the
/// wedged runtime can starve. Arms 2 and 3 each OWN the runtime driving their
/// future, so their timer cannot be starved and they need no alarm.
///
/// # Choosing `budget`
///
/// The budget must strictly EXCEED the largest inner reqwest timeout on the
/// wrapped call ([`BRIDGE_GENERATE_BUDGET`] / [`BRIDGE_HEALTH_BUDGET`] /
/// [`BRIDGE_PULL_BUDGET`] / [`bridge_embed_batch_budget`] are the derived
/// values). A budget tighter than the inner timeout would truncate requests
/// the HTTP client would still have completed — degrading a working
/// deployment instead of only catching a wedged one.
///
/// # Fail-closed
///
/// Every failure mode returns `Err`; none panics and none hangs.
///
/// * budget elapsed — the error names the budget;
/// * the ephemeral runtime could not be built (fd/thread/memory exhaustion,
///   a real fleet-density condition) — previously a `panic!` that killed the
///   curator daemon thread or a `spawn_blocking` worker mid-request;
/// * the bridge thread panicked — reported as an error rather than re-raised
///   into an unrelated caller's stack.
///
/// The caller never gets a fabricated or partial value. Dropping the future
/// on expiry also cancels the in-flight request (reqwest aborts on drop), so
/// the socket is released too — the bridge does not merely stop waiting while
/// the work continues.
///
/// # Residual bound on the scoped-thread arm
///
/// Arm 2 must move the future to a scoped OS thread, and
/// `std::thread::scope` cannot return before joining — a scoped thread cannot
/// be abandoned without unsoundness. The timeout is nonetheless *effective*
/// there because the ephemeral runtime that thread builds owns its own timer
/// driver and is driven by that thread alone: it is structurally immune to
/// the parked-on-a-dead-driver wedge above. Only a future that blocks
/// synchronously without ever reaching an await point could outlive the
/// budget on that arm — and every future reaching this bridge is `reqwest`-
/// or hook-chain-shaped, i.e. await-driven.
///
/// # Errors
///
/// Returns an error when `budget` elapses before the future completes, when
/// the ephemeral runtime cannot be built, or when the bridge thread panicked.
/// The future's own `Output` is returned verbatim inside `Ok` — when `T` is
/// itself a `Result`, callers propagate with `?` and keep the inner `Result`
/// as their return value.
///
/// #1752 — `pub(crate)` so the MCP `pre_signal_send` / pre-event enforcement
/// gates (`src/mcp/mod.rs`) can drive `HookChain::fire` synchronously from
/// the sync stdio dispatch through this SAME bridge.
/// v1.0.0 #3140 — extra time the wall-clock alarm allows past the caller's
/// budget before it fires.
///
/// The alarm is a BACKSTOP, not the primary bound: on a healthy runtime the
/// `tokio::time::timeout` inside the bridge expires first and produces the
/// precise, canonical error. The grace makes that ordering deterministic so
/// the alarm's message only ever appears when the tokio timer genuinely could
/// not fire.
pub(super) const BRIDGE_ALARM_GRACE: Duration = Duration::from_secs(5);

/// v1.0.0 #3140 — how often the alarm thread re-checks for early completion.
///
/// Bounds how long a finished call leaves its alarm thread alive: at most one
/// poll interval, so sequential callers never accumulate alarm threads.
const BRIDGE_ALARM_POLL: Duration = Duration::from_millis(50);

/// v1.0.0 #3140 — cancels a [`spawn_wallclock_alarm`] thread on drop.
pub(super) struct WallclockAlarmGuard(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for WallclockAlarmGuard {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}

/// v1.0.0 #3140 — a wall-clock alarm that does NOT depend on any tokio timer.
///
/// # Why a plain OS thread
///
/// On the multi-thread arm the bridge blocks the CURRENT thread on a runtime
/// it does not drive. `tokio::time::timeout` there registers with that
/// runtime's time driver, so if the driver is starved — every worker wedged,
/// nothing parked to advance it — the timeout never fires and the bound is
/// theatre. That is precisely the failure #3140 could not rule out.
///
/// This alarm sleeps on an ordinary OS thread and signals through a
/// `oneshot`, whose `send` wakes the parked `block_on` thread directly via its
/// `Waker`. No timer wheel, no IO driver, no worker: nothing the wedged
/// runtime can starve. Losing the `select!` race also DROPS the request
/// future, so reqwest cancels the in-flight socket rather than leaking it.
///
/// # Cost
///
/// One thread per bridged multi-thread call, terminating within
/// [`BRIDGE_ALARM_POLL`] of the call finishing (the returned guard flips the
/// completion flag on drop). Negligible next to the HTTP round-trip the call
/// is making, and the bridge is a last-resort surface — production hot paths
/// use the `*_async` variants.
///
/// If the thread cannot be spawned (thread exhaustion), the returned future is
/// simply never ready: the caller degrades to the tokio-timer bound rather
/// than being handed a spurious immediate expiry.
pub(super) fn spawn_wallclock_alarm(
    budget: Duration,
) -> (impl std::future::Future<Output = ()>, WallclockAlarmGuard) {
    use std::sync::atomic::{AtomicBool, Ordering};

    let done = std::sync::Arc::new(AtomicBool::new(false));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let flag = std::sync::Arc::clone(&done);
    let spawned = std::thread::Builder::new()
        .name("llm-bridge-alarm".to_string())
        .spawn(move || {
            let deadline = Instant::now() + budget;
            while !flag.load(Ordering::Acquire) {
                if Instant::now() >= deadline {
                    let _ = tx.send(());
                    return;
                }
                std::thread::sleep(BRIDGE_ALARM_POLL);
            }
        })
        .is_ok();

    let fired = async move {
        // A dropped sender (thread exhaustion, or a panic in the alarm thread)
        // must NOT read as "budget exceeded" — degrade to never-ready instead.
        if !spawned || rx.await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    (fired, WallclockAlarmGuard(done))
}

pub(crate) fn block_on_local_bounded<F, Fut, T>(budget: Duration, make_fut: F) -> Result<T>
where
    F: FnOnce() -> Fut + Send,
    Fut: std::future::Future<Output = T>,
    T: Send,
{
    // Built lazily INSIDE whichever arm runs: on the scoped-thread arm the
    // `Fut` must be constructed on the bridge thread (only `F: Send` is
    // required by this helper's contract, never `Fut: Send`).
    async fn bounded<F, Fut, T>(budget: Duration, make_fut: F) -> Result<T>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = T>,
    {
        tokio::time::timeout(budget, make_fut())
            .await
            .map_err(|_| anyhow!("llm bridge budget {budget:?} exceeded"))
    }

    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        match handle.runtime_flavor() {
            tokio::runtime::RuntimeFlavor::MultiThread => {
                // The ONLY arm whose timer belongs to a runtime this thread
                // does not drive, so it is also the only arm that needs the
                // driver-independent alarm (see `spawn_wallclock_alarm`).
                // Arms 2 and 3 each own the runtime driving their future, so
                // their `tokio::time::timeout` cannot be starved.
                let (alarm, _alarm_guard) =
                    spawn_wallclock_alarm(budget.saturating_add(BRIDGE_ALARM_GRACE));
                tokio::task::block_in_place(|| {
                    handle.block_on(async {
                        tokio::select! {
                            out = bounded(budget, make_fut) => out,
                            () = alarm => Err(anyhow!(
                                "llm bridge budget {budget:?} exceeded \
                                 (wall-clock alarm: the ambient runtime never advanced \
                                  the request future)"
                            )),
                        }
                    })
                })
            }
            _ => std::thread::scope(|s| -> Result<T> {
                s.spawn(move || {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .context(EPHEMERAL_RUNTIME_BUILD_MSG)?
                        .block_on(bounded(budget, make_fut))
                })
                .join()
                .map_err(|_| {
                    anyhow!(
                        "block_on_local_bounded current-thread bridge thread panicked; \
                         underlying future panicked"
                    )
                })?
            }),
        }
    } else {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context(EPHEMERAL_RUNTIME_BUILD_MSG)?
            .block_on(bounded(budget, make_fut))
    }
}
