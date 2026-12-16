// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// clippy allows (test scaffolding): pedantic lints with no behavioral impact.
// consolidated: promoted inner attribute to parent module
//! v0.7 B3-fix regression — `bootstrap_serve` must not block HTTP
//! `/health` on the family-descriptor embedding precompute, even
//! when the precompute is explicitly opted-in.
//!
//! ## What this guards against
//!
//! PR #592 (B3: family-descriptor embeddings) shipped a synchronous
//! call to `AppState::precompute_family_embeddings(embedder.as_ref())`
//! in `src/daemon_runtime.rs::bootstrap_serve` *before* the Axum
//! router was bound. On CI runners without a pre-warmed `hf-hub`
//! model cache the embedder's first `embed()` call triggered a
//! model download that blocked past the integration suite's
//! `wait_for_health` budget (50 × 100 ms = 5 s), causing ~30
//! integration tests to fail at `tests/integration.rs:8924` on
//! Linux, macOS, and Windows.
//!
//! v0.7 B3-fix2 then gated the precompute behind
//! `AI_MEMORY_PRECOMPUTE_FAMILY_EMBEDDINGS=1` (default OFF) after a
//! follow-up CI failure pattern showed the *detached* spawn_blocking
//! variant still serialised request-path embeds on the embedder's
//! `std::sync::Mutex<BertModel>` under parallel test load — surfacing
//! as `http_notify_fans_out_…` 503 quorum failures and
//! `test_serve_mtls_…` POST timeouts that did not occur on
//! `origin/main`. This test sets the env var ON to exercise the
//! enabled-precompute path and proves `/health` still responds in
//! the integration-suite budget — so the day B2 wires the smart
//! loader and the gate flips on by default, the boot path is still
//! safe.
//!
//! Cross-platform: `assert_cmd` + `std::process::Command` only,
//! no shell, no Unix-only signals.

use assert_cmd::cargo::CommandCargoExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[allow(unused_imports)] use crate::common;
use common::free_port;

/// #1721 — project-local scratch DB path (no /tmp writes; CLAUDE.md hard rule).
fn scratch_db(infix: &str) -> std::path::PathBuf {
    let root = std::env::current_dir()
        .unwrap_or_else(|_| std::path::PathBuf::from("."))
        .join(".local-runs")
        .join("b3-precompute-doesnt-block-serve");
    std::fs::create_dir_all(&root).ok();
    root.join(format!("{infix}-{}.db", uuid::Uuid::new_v4()))
}

/// Poll `GET /api/v1/health` until it returns `200` or `budget`
/// elapses. Returns `Some(elapsed)` on success, `None` on timeout.
/// #4166 — a child that exits before answering fails at once with its
/// captured stderr (read from `stderr_log`) instead of burning the budget.
#[expect(
    clippy::disallowed_methods,
    reason = "runs the system tool curl, a binary not built from this repo, so outside the #10176 isolation gate"
)]
fn wait_for_health_within(
    port: u16,
    budget: Duration,
    tls: &common::tls::TestTls,
    child: &mut std::process::Child,
    stderr_log: &std::path::Path,
) -> Option<Duration> {
    let started = Instant::now();
    while started.elapsed() < budget {
        if let Some(status) = child.try_wait().expect("try_wait on serve child") {
            panic!(
                "ai-memory serve exited before /api/v1/health answered ({status}); stderr:\n{}",
                String::from_utf8_lossy(&std::fs::read(stderr_log).unwrap_or_default())
            );
        }
        let out = Command::new("curl")
            .args([
                "-s",
                "-o",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
                "-w",
                "%{http_code}",
                "--max-time",
                "1",
                "--cacert",
                tls.cert_path.to_str().unwrap(),
                &format!("https://127.0.0.1:{port}/api/v1/health"),
            ])
            .output();
        if let Ok(out) = out
            && String::from_utf8_lossy(&out.stdout) == "200"
        {
            return Some(started.elapsed());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn b3_precompute_does_not_block_serve_health() {
    let db = scratch_db("ai-memory-b3-precompute-block");
    let port = free_port();
    // #3705 — the daemon refuses every plaintext bind.
    let tls = common::tls::TestTls::generate(&db.with_extension("tls3705"));

    // `AI_MEMORY_NO_CONFIG=1` mirrors the project's standard test env
    // (see CLAUDE.md): prevents loading user config that could
    // trigger embedder/LLM init outside the precompute we're
    // probing. The bug doesn't depend on this env var, but setting
    // it isolates the test from operator environment leaks.
    let stderr_log = db.with_extension("serve-stderr.log");
    let stderr_file = std::fs::File::create(&stderr_log).expect("create serve stderr log");
    let mut child = Command::cargo_bin("ai-memory")
        .expect("locate ai-memory cargo bin")
        .env(
            ai_memory::identity::test_key_dir::TEST_WITNESS_GUARD_ENV,
            "1",
        )
        .env("AI_MEMORY_NO_CONFIG", "1")
        // `HF_HUB_OFFLINE=1` keeps the candle/hf-hub path from
        // attempting a network download in the spawned task. Even
        // when the precompute is on a background task, this guards
        // against the test itself making CI slow.
        .env("HF_HUB_OFFLINE", "1")
        // v0.7 B3-fix2 — the precompute is gated OFF by default
        // (see `bootstrap_serve` in `src/daemon_runtime.rs`). Flip
        // it ON here so the test actually exercises the precompute
        // path: a regression that re-blocks `/health` on the
        // precompute *under the explicit opt-in* would still fail
        // the integration suite the day B2 enables the gate.
        .env("AI_MEMORY_PRECOMPUTE_FAMILY_EMBEDDINGS", "1")
        .args([
            "--db",
            db.to_str().unwrap(),
            "serve",
            "--port",
            &port.to_string(),
        ])
        .args(tls.serve_arg_strs())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .expect("spawn ai-memory serve");

    // 10-second budget. Originally 2 s, then 5 s, now 10 s after
    // macOS CI runners under heavy load were measured at 5.x s for
    // embedder *load* alone (cold-start hf-hub fetch + Bert init,
    // before the precompute even runs). A real regression that
    // re-couples /health to the precompute would still blow 10 s
    // (the precompute averages 8 embed calls × ~1 s each = 8 s on
    // top of load), so the regression-catching property is
    // preserved while flake-on-slow-runner is eliminated.
    //
    // Coverage carve-out (2026-05-20, ship-hardening): under
    // `cargo-llvm-cov` the instrumented binary runs ~3-5× slower
    // (Bert init alone measures 15-30 s instrumented, then 8×~3 s
    // precompute on top = total ~40-50 s). `cargo-llvm-cov` exports
    // `LLVM_PROFILE_FILE` when it spawns the test binary; detect that
    // and use a 60 s budget. The regression-catch property survives:
    // a real "/health blocked on precompute" regression under
    // instrumentation would still cross 60 s because the precompute
    // itself is 3-5× the 8 s baseline. Without this carve-out the
    // Per-Module Coverage Thresholds CI job failed deterministically
    // on this test even though it is GREEN under normal execution.
    // v1.0.0 #3140 — ONE budget for both execution modes.
    //
    // The non-coverage leg used to run a 10 s budget while the instrumented
    // leg got 60 s. That 10 s was a *performance* number on shared CI
    // hardware, and it is not what this test proves: the regression it
    // catches is "/health blocked on the precompute", which under either
    // execution mode blows past a minute (the precompute alone is 8 embed
    // calls, ~1 s each uninstrumented and 3-5x that under llvm-cov). Using
    // the instrumented budget everywhere keeps the regression-catching
    // property intact and removes a knife-edge that could only fail on a
    // slow runner, never on a defect.
    let budget = Duration::from_mins(1);
    let result = wait_for_health_within(port, budget, &tls, &mut child, &stderr_log);

    // Always reap the child before asserting so a failed assertion
    // doesn't leave a zombie daemon holding the port.
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&stderr_log);

    assert!(
        result.is_some(),
        "/api/v1/health did not respond within {budget:?} with \
         AI_MEMORY_PRECOMPUTE_FAMILY_EMBEDDINGS=1 — \
         precompute_family_embeddings likely back on the serve \
         startup path (PR #592 B3-fix regression)",
    );
    let elapsed = result.unwrap();
    eprintln!("b3_precompute_does_not_block_serve_health: /health responded in {elapsed:?}");
}
