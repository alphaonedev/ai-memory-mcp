// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3140 — sync<->async bridge budget enforcement tests, extracted
//! from `src/llm.rs` for QUAL-10 module size headroom (behaviour-neutral).

use super::block_on_local_bounded;
use std::time::{Duration, Instant};

/// A budget small enough that any real wait blows it, large enough that a
/// loaded runner still schedules the timer.
const TINY_BUDGET: Duration = Duration::from_millis(50);

/// Far longer than [`TINY_BUDGET`]; the test asserts we return WITHOUT
/// waiting for it.
const LONG_SLEEP: Duration = Duration::from_secs(30);

/// Ceiling on how long the bridge itself may take to give up, once its
/// bound has fired.
const RETURN_CEILING: Duration = Duration::from_secs(5);

fn assert_budget_error_within(res: anyhow::Result<()>, elapsed: Duration, ceiling: Duration) {
    let err = res.expect_err("an over-budget bridge call MUST return Err, not hang");
    let msg = err.to_string();
    assert!(
        msg.contains("budget"),
        "the error must name the budget it exceeded: {msg}"
    );
    assert!(
        elapsed < ceiling,
        "the bridge must release the caller at the budget, not wait for the \
         future: {elapsed:?}"
    );
}

fn assert_budget_error(res: anyhow::Result<()>, elapsed: Duration) {
    assert_budget_error_within(res, elapsed, RETURN_CEILING);
}

/// Arm 3 — no ambient runtime (a plain `#[test]`, the shape
/// `curator::tests::run_once_with_llm_dry_run_skips_writes` hung on).
#[test]
fn budget_expiry_is_an_error_with_no_ambient_runtime() {
    let t0 = Instant::now();
    let res = block_on_local_bounded(TINY_BUDGET, || async {
        tokio::time::sleep(LONG_SLEEP).await;
    });
    assert_budget_error(res, t0.elapsed());
}

/// Arm 1 — multi-thread runtime via `block_in_place` (the shape
/// `llm::wiremock_tests::test_generate_returns_error_on_500` hung on).
#[tokio::test(flavor = "multi_thread")]
async fn budget_expiry_is_an_error_under_a_multi_thread_runtime() {
    let res = tokio::task::spawn_blocking(|| {
        let t0 = Instant::now();
        let res = block_on_local_bounded(TINY_BUDGET, || async {
            tokio::time::sleep(LONG_SLEEP).await;
        });
        (res, t0.elapsed())
    })
    .await
    .expect("bridge probe task must not panic");
    assert_budget_error(res.0, res.1);
}

/// Arm 2 — current-thread ambient runtime, which moves the future to a
/// scoped thread owning its own ephemeral runtime.
#[tokio::test(flavor = "current_thread")]
async fn budget_expiry_is_an_error_under_a_current_thread_runtime() {
    let t0 = Instant::now();
    let res = block_on_local_bounded(TINY_BUDGET, || async {
        tokio::time::sleep(LONG_SLEEP).await;
    });
    assert_budget_error(res, t0.elapsed());
}

/// The wall-clock alarm fires on its own budget, with no tokio timer
/// involved beyond awaiting the `oneshot`.
///
/// `t0` MUST be captured before spawn: the alarm thread starts its
/// deadline at `Instant::now()` inside the worker, and
/// `thread::Builder::spawn` plus the first poll of the oneshot future
/// both take wall time. Starting the clock after spawn made CI
/// (ubuntu Check + SAL-only, SHA `8aa7ddd6`) report 97-99 ms against a
/// 100 ms budget — a measurement artefact, not an early fire.
#[tokio::test(flavor = "current_thread")]
async fn wallclock_alarm_fires_after_its_budget() {
    let alarm_budget = Duration::from_millis(100);
    let t0 = Instant::now();
    let (alarm, _guard) = super::spawn_wallclock_alarm(alarm_budget);
    alarm.await;
    let elapsed = t0.elapsed();
    assert!(
        elapsed >= alarm_budget,
        "the alarm must not fire EARLY (that would truncate a healthy call): {elapsed:?}"
    );
    assert!(
        elapsed < RETURN_CEILING,
        "the alarm must fire promptly after its budget: {elapsed:?}"
    );
}

/// The #3140 wedge, reproduced deterministically: a multi-thread runtime
/// whose ONLY worker is occupied by a task that never yields, so the
/// runtime's time driver can never be advanced and the bridge's
/// `tokio::time::timeout` is structurally unable to fire.
///
/// Whichever bound wins the race, the contract this pins is the one that
/// matters: the caller is RELEASED with an error naming the budget instead
/// of parking until the CI job cap.
#[test]
fn starved_time_driver_still_releases_the_caller() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("test runtime builds");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_for_task = Arc::clone(&stop);

    let (res, elapsed) = rt.block_on(async move {
        tokio::spawn(async move {
            while !stop_for_task.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        tokio::task::spawn_blocking(|| {
            let t0 = Instant::now();
            let res = block_on_local_bounded(TINY_BUDGET, || async {
                tokio::time::sleep(LONG_SLEEP).await;
            });
            (res, t0.elapsed())
        })
        .await
        .expect("bridge probe task must not panic")
    });

    stop.store(true, Ordering::Release);
    rt.shutdown_background();

    // The alarm's grace window is added on top: whichever bound wins, the
    // caller is released well inside it.
    assert_budget_error_within(res, elapsed, super::BRIDGE_ALARM_GRACE + RETURN_CEILING);
}

/// The happy path is untouched: a future that finishes inside its budget
/// returns its value verbatim.
#[test]
fn under_budget_call_returns_its_value() {
    let out = block_on_local_bounded(Duration::from_secs(30), || async { 41_u32 + 1 })
        .expect("an under-budget call must succeed");
    assert_eq!(out, 42);
}

// NOT TESTED, deliberately: the `Runtime::build()` failure path (fd /
// thread / memory exhaustion). Tokio exposes no injection point for a
// failing builder, and the only way to force it — exhausting the process
// fd or thread limit — would be a process-wide side effect that corrupts
// every other test in this binary. The fix is nonetheless load-bearing:
// that path now returns `Err` through `?` rather than `panic!`-ing on a
// curator daemon thread or a `spawn_blocking` worker, which is verified by
// the type (the function returns `anyhow::Result<T>` and contains no
// `expect` on the builder).
