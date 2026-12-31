// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7 Track E task E2 — post-ship convergence verification dry-run.
//!
//! Originally `scripts/post-ship-converge.sh` was a bash script, so
//! this test was gated `#![cfg(unix)]` to keep Windows CI green. The
//! verifier now lives in `tools/post-ship-converge/` as a standalone
//! Rust crate — the Unix gate is gone and the dry-run envelope guard
//! runs on every platform CI covers.
//!
//! `ai-memory-post-ship-converge` is the runbook binary the release
//! captain runs within 1 hour of an F5 release-tag landing. The real
//! run installs the published `ai-memory` crate via
//! `cargo install ai-memory --version <X.Y.Z>` and replays the 6
//! canonical Discovery Gate questions against it.
//!
//! That real run is **not** what this test exercises — we cannot
//! reach out to crates.io from CI on every PR. Instead, this test
//! drives the binary with `--dry-run --version 0.7.0`, which skips
//! the install + spawn steps and emits the JSON envelope with
//! `dry_run: true`. The point is to keep the envelope **shape**
//! under CI guard so a future refactor of the binary can't silently
//! drop the `verdict` field, the `results[]` array, or the per-question
//! IDs the post-mortem playbook in
//! `docs/v0.7/POST-SHIP-CONVERGENCE.md` references by name.
//!
//! E1's `tools/t0-orchestrate/` binary reuses the same 6 question
//! IDs (Q1..Q6 with the suffixes asserted below). Drift between
//! the two tools is itself a bug — both should converge on whatever
//! calibration cells `tests/calibration_t0.rs` pins.

use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// #1742 — these e2e tests cold-build (`cargo build --release`) and spawn a
/// SEPARATE workspace tool crate (`ai-memory-post-ship-converge`). Under
/// `cargo llvm-cov` that child build inherits the coverage RUSTFLAGS
/// (3-4× slower) and trips the #1492 hung-test watchdog — while adding ZERO
/// `ai-memory` coverage (the spawned binary is a different crate, not the
/// instrumented lib). So skip the build+spawn under coverage; the tests
/// still run on every normal `Check` job (all OSes) for the e2e assurance.
/// cargo-llvm-cov sets `CARGO_LLVM_COV` in the test process environment.
fn skip_under_llvm_cov() -> bool {
    if std::env::var_os("CARGO_LLVM_COV").is_some() {
        eprintln!(
            "#1742: skipping subprocess-tool e2e under llvm-cov (adds no ai-memory \
             coverage; avoids the instrumented cold-build watchdog hang)"
        );
        true
    } else {
        false
    }
}

/// `#2500` — Prebuilt binary env var (mirrors `AI_MEMORY_T0_ORCHESTRATOR_BIN`
/// from `#1853`), allowing CI to prebuild `ai-memory-post-ship-converge` once
/// outside `cargo test` so nested `cargo build` cannot flake under CI pressure.
const PREBUILT_BIN_ENV: &str = "AI_MEMORY_POST_SHIP_CONVERGE_BIN";

fn prebuilt_verifier() -> Option<PathBuf> {
    let raw = std::env::var_os(PREBUILT_BIN_ENV)?;
    if raw.is_empty() {
        return None;
    }
    let bin = PathBuf::from(raw);
    if bin.is_file() {
        eprintln!(
            "E2 (#2500): using prebuilt verifier from {PREBUILT_BIN_ENV}={}",
            bin.display()
        );
        Some(bin)
    } else {
        eprintln!(
            "E2 (#2500): {PREBUILT_BIN_ENV}={} missing; falling back to nested cargo build",
            bin.display()
        );
        None
    }
}

/// Build the verifier binary once per `cargo test` run (or reuse
/// `AI_MEMORY_POST_SHIP_CONVERGE_BIN` when prebuilt, `#2500`) and return
/// the absolute path to it.
fn verifier_bin() -> &'static PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| prebuilt_verifier().unwrap_or_else(build_verifier_once))
}

#[expect(
    clippy::disallowed_methods,
    reason = "runs the system tool cargo, a binary not built from this repo, so outside the #10176 isolation gate"
)]
fn build_verifier_once() -> PathBuf {
    let manifest_path = repo_root().join("tools/post-ship-converge/Cargo.toml");
    assert!(
        manifest_path.exists(),
        "E2: verifier manifest missing at {}",
        manifest_path.display()
    );

    // #1721 — project-local scratch (no /tmp writes; CLAUDE.md hard rule).
    let scratch_root = std::env::current_dir()
        .unwrap_or_else(|_| std::path::PathBuf::from("."))
        .join(".local-runs")
        .join("e2-post-ship-dry-run");
    std::fs::create_dir_all(&scratch_root).ok();
    // #7259 — one stable dir, not one per process: under nextest every test is
    // its own process, so a pid-keyed dir cold-built the verifier once per test.
    // Concurrent builds serialise on cargo's build lock and later ones are no-ops.
    let target_dir = scratch_root.join("ai-memory-post-ship-converge-target");

    let status = Command::new("cargo")
        .args([
            "build",
            "--quiet",
            "--release",
            "--manifest-path",
            manifest_path.to_str().expect("utf-8 manifest path"),
            "--target-dir",
            target_dir.to_str().expect("utf-8 target dir"),
        ])
        .status()
        .expect("invoke cargo build for ai-memory-post-ship-converge");
    assert!(
        status.success(),
        "cargo build for ai-memory-post-ship-converge failed"
    );

    let bin = target_dir.join("release").join(if cfg!(windows) {
        "ai-memory-post-ship-converge.exe"
    } else {
        "ai-memory-post-ship-converge"
    });
    assert!(
        bin.exists(),
        "E2: ai-memory-post-ship-converge binary missing at {}",
        bin.display()
    );
    bin
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "runs the ai-memory-post-ship-converge helper binary built from this repo by this test (child env isolation: #10183)"
)]
fn e2_dry_run_emits_well_formed_envelope() {
    if skip_under_llvm_cov() {
        return;
    }
    let bin = verifier_bin();

    let out = Command::new(bin)
        .arg("--dry-run")
        .arg("--version")
        .arg("0.7.0")
        .output()
        .expect("spawn ai-memory-post-ship-converge");

    assert!(
        out.status.success(),
        "dry-run exit non-zero: status={:?}\nstderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr),
    );

    let stdout = String::from_utf8(out.stdout).expect("stdout is utf-8");

    // Parse as JSON — the envelope is meant to be machine-readable so
    // the release-day automation can grep verdict/pass_count out of it.
    let json: serde_json::Value =
        serde_json::from_str(&stdout).expect("stdout is well-formed JSON envelope");

    // ----- top-level shape -----
    assert_eq!(json["task"], "v0.7-E2", "task tag wrong: {stdout}");
    assert_eq!(json["version"], "0.7.0", "version echo wrong: {stdout}");
    assert_eq!(json["dry_run"], true, "dry_run flag wrong: {stdout}");
    assert_eq!(
        json["verdict"], "DRY_RUN",
        "dry-run verdict wrong: {stdout}"
    );
    assert_eq!(json["question_count"], 6, "question_count wrong: {stdout}");
    assert_eq!(json["pass_count"], 0, "dry-run pass_count must be 0");
    assert_eq!(json["fail_count"], 0, "dry-run fail_count must be 0");
    assert_eq!(
        json["install_method"], "cargo",
        "default install method wrong: {stdout}"
    );

    // ----- per-question results array -----
    let results = json["results"].as_array().expect("results is array");
    assert_eq!(results.len(), 6, "expected 6 questions, got {results:?}");

    // The runbook in docs/v0.7/POST-SHIP-CONVERGENCE.md references
    // these IDs by name. Pin them so a refactor that renames a cell
    // forces a docs update at the same time.
    let expected_ids = [
        "Q1-T0-A2-CORE",
        "Q2-T0-A2-GRAPH",
        "Q3-T0-A2-FULL",
        "Q4-T0-A1-CORE-RECOVERY-PATHS",
        "Q5-T0-NO-JARGON-FULL",
        "Q6-T0-CONTRACT-CORE",
    ];
    for (i, expected_id) in expected_ids.iter().enumerate() {
        assert_eq!(
            results[i]["id"], *expected_id,
            "question {i} id drift: got={}",
            results[i]["id"]
        );
        assert_eq!(
            results[i]["status"], "SKIPPED_DRY_RUN",
            "dry-run status must be SKIPPED_DRY_RUN for {expected_id}"
        );
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "runs the ai-memory-post-ship-converge helper binary built from this repo by this test (child env isolation: #10183)"
)]
fn e2_dry_run_supports_brew_install_method() {
    // The runbook documents three install methods (cargo / brew /
    // binary). Cover the brew path under --dry-run too so the
    // arg parser doesn't regress on the non-default methods. (The
    // real brew install path is exercised manually by the release
    // captain.)
    if skip_under_llvm_cov() {
        return;
    }
    let bin = verifier_bin();
    let out = Command::new(bin)
        .arg("--dry-run")
        .arg("--version")
        .arg("0.8.0")
        .arg("--method")
        .arg("brew")
        .output()
        .expect("spawn ai-memory-post-ship-converge");

    assert!(out.status.success(), "brew dry-run exit non-zero");
    let json: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout JSON envelope");
    assert_eq!(json["install_method"], "brew");
    assert_eq!(json["version"], "0.8.0");
    assert_eq!(json["verdict"], "DRY_RUN");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "runs the ai-memory-post-ship-converge helper binary built from this repo by this test (child env isolation: #10183)"
)]
fn e2_missing_version_flag_is_usage_error() {
    // Forgetting --version must be a hard usage error (exit 3), not a
    // silent default to "latest". The release captain MUST type the
    // version they expect to verify so they cannot accidentally
    // verify the wrong tag.
    if skip_under_llvm_cov() {
        return;
    }
    let bin = verifier_bin();
    let out = Command::new(bin)
        .arg("--dry-run")
        .output()
        .expect("spawn ai-memory-post-ship-converge");

    let code = out.status.code().expect("exited normally");
    assert_eq!(code, 3, "missing --version must exit 3 (usage)");
}
