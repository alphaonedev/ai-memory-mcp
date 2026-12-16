// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #3003 — `ai-memory doctor --posture <name>` MUST exit with the CONTRACTED
//! code 2 on a posture FAIL (Cert §7 disconfirmation clause 2 keys on
//! `run_posture` exit codes), even when the opt-in boot gate
//! `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE=1` is ARMED and the
//! posture is FAILING.
//!
//! Before the fix, the boot gate refused BEFORE dispatch and `main` bailed
//! with a generic `anyhow` error (process exit 1), so:
//!   - the diagnostic exited 1 (a generic CLI error), NOT the contracted 2, and
//!   - the boot-refusal remediation told the operator to re-run the exact
//!     command that just refused.
//!
//! These two legs pin the fix end-to-end against the REAL binary:
//!   1. `doctor --posture enterprise-federation` under an armed+failing gate
//!      exits 2 and renders the FAIL report (the gate is bypassed for it).
//!   2. a NON-diagnostic command (`boot`) under the same armed+failing gate
//!      still refuses (exit 1) and its remediation is actionable — it names
//!      the diagnostic and states the diagnostic works while the gate is armed.

use std::path::PathBuf;
use std::process::Command;

/// A scratch HOME under the repo's gitignored `.local-runs/` (project
/// no-`/tmp` HARD RULE). Each call makes a fresh unique subdir.
fn scratch_home() -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".local-runs")
        .join("doctor-posture-3003");
    std::fs::create_dir_all(&root).expect("create .local-runs scratch root");
    let unique = format!(
        "h-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    );
    let dir = root.join(unique);
    std::fs::create_dir_all(&dir).expect("create scratch home");
    dir
}

/// Build a `Command` for the built binary with a CLEAN environment carrying
/// only the armed enterprise-federation posture gate (nothing that would make
/// the posture PASS), so `evaluate()` reports a FAIL on the default config.
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn armed_failing_cmd(home: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
    cmd.env_clear();
    cmd.env(
        "AI_MEMORY_KEY_DIR",
        ai_memory::identity::test_key_dir::install(),
    );
    // Minimal env the process needs, plus the isolated scratch roots.
    cmd.env("PATH", std::env::var("PATH").unwrap_or_default());
    cmd.env("HOME", home);
    cmd.env("XDG_CONFIG_HOME", home.join(".config"));
    cmd.env("AI_MEMORY_DB", home.join("scratch.db"));
    // Skip loading the developer host config so the posture evaluates against
    // the compiled default (which, with only the require-flag set, FAILS).
    cmd.env("AI_MEMORY_NO_CONFIG", "1");
    // Arm the opt-in enterprise-federation certified-posture boot gate.
    cmd.env("AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE", "1");
    cmd
}

#[test]
fn doctor_posture_exits_two_on_fail_even_when_boot_gate_armed() {
    let home = scratch_home();
    let out = armed_failing_cmd(&home)
        .args(["doctor", "--posture", "enterprise-federation"])
        .output()
        .expect("spawn ai-memory doctor --posture");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let code = out.status.code();

    // The CONTRACTED exit code is 2 on a posture FAIL — never 1 (the generic
    // boot-refusal error the pre-fix path produced).
    assert_eq!(
        code,
        Some(2),
        "doctor --posture must exit 2 on FAIL under an armed gate, got {code:?}\n\
         stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    // The report actually rendered (the gate did NOT swallow it).
    assert!(
        stdout.contains("FAIL"),
        "expected the per-control FAIL report on stdout, got:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn non_diagnostic_command_still_refuses_with_actionable_remediation() {
    let home = scratch_home();
    // `boot` is NOT the posture diagnostic, so the armed+failing gate MUST
    // still refuse it before dispatch.
    let out = armed_failing_cmd(&home)
        .args(["boot"])
        .output()
        .expect("spawn ai-memory boot");

    let stderr = String::from_utf8_lossy(&out.stderr);
    let code = out.status.code();

    // The boot gate refuses via `anyhow::bail!` → process exit 1.
    assert_eq!(
        code,
        Some(1),
        "an armed+failing gate must refuse a non-diagnostic command (exit 1), got {code:?}\n\
         stderr:\n{stderr}"
    );
    assert!(stderr.contains("refuses to boot"), "stderr:\n{stderr}");
    // The remediation is actionable: it names the diagnostic AND states the
    // diagnostic works while the gate is armed (it bypasses the refusal),
    // rather than telling the operator to re-run the command that just refused.
    assert!(
        stderr.contains("doctor --posture enterprise-federation"),
        "remediation must name the diagnostic; stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("bypasses") && stderr.contains("armed"),
        "remediation must state the diagnostic works while the gate is armed; stderr:\n{stderr}"
    );

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn unrecognised_posture_gate_tokens_refuse_boot_and_fail_doctor_8752() {
    for bad in ["enforce", "required", "enabled", ""] {
        let home = scratch_home();
        let mut cmd = armed_failing_cmd(&home);
        cmd.env("AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE", bad);
        let out = cmd.args(["boot"]).output().expect("spawn ai-memory boot");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(1),
            "unrecognised posture gate token {bad:?} must refuse boot (exit 1), got {:?}\n\
             stderr:\n{stderr}",
            out.status.code()
        );
        assert!(
            stderr.contains("AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE"),
            "refusal for {bad:?} must name env var; stderr:\n{stderr}"
        );
        assert!(
            stderr.contains("\"1\"") && stderr.contains("\"0\""),
            "refusal for {bad:?} must name accepted tokens; stderr:\n{stderr}"
        );

        let mut doc_cmd = armed_failing_cmd(&home);
        doc_cmd.env("AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE", bad);
        let doc_out = doc_cmd
            .args(["doctor", "--posture", "enterprise-federation"])
            .output()
            .expect("spawn ai-memory doctor --posture");
        let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
        assert_eq!(
            doc_out.status.code(),
            Some(2),
            "doctor --posture with invalid token {bad:?} must exit 2; stdout:\n{doc_stdout}"
        );
        assert!(
            doc_stdout.contains("invalid"),
            "doctor --posture with invalid token {bad:?} must flag invalid value; stdout:\n{doc_stdout}"
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let home = scratch_home();
        let bad_bytes = std::ffi::OsStr::from_bytes(b"\xff\xfe");
        let mut cmd = armed_failing_cmd(&home);
        cmd.env("AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE", bad_bytes);
        let out = cmd.args(["boot"]).output().expect("spawn ai-memory boot");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(1),
            "non-UTF-8 posture gate token must refuse boot (exit 1); stderr:\n{stderr}"
        );
        assert!(
            stderr.contains("AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE")
                && stderr.contains("not valid UTF-8"),
            "refusal for non-UTF-8 must name env var and UTF-8 reason; stderr:\n{stderr}"
        );

        let mut doc_cmd = armed_failing_cmd(&home);
        doc_cmd.env("AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE", bad_bytes);
        let doc_out = doc_cmd
            .args(["doctor", "--posture", "enterprise-federation"])
            .output()
            .expect("spawn ai-memory doctor --posture");
        let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
        assert_eq!(
            doc_out.status.code(),
            Some(2),
            "doctor --posture with non-UTF-8 token must exit 2; stdout:\n{doc_stdout}"
        );
        assert!(
            doc_stdout.contains("not valid UTF-8"),
            "doctor --posture with non-UTF-8 token must flag UTF-8 reason; stdout:\n{doc_stdout}"
        );
        let _ = std::fs::remove_dir_all(&home);
    }
}

#[test]
fn explicit_falsy_or_unset_posture_gate_disarms_boot_gate_8752() {
    for val in [None, Some("0"), Some("false"), Some("off")] {
        let home = scratch_home();
        let mut cmd = armed_failing_cmd(&home);
        match val {
            Some(v) => {
                cmd.env("AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE", v);
            }
            None => {
                cmd.env_remove("AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE");
            }
        }
        let out = cmd.args(["boot"]).output().expect("spawn ai-memory boot");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("enterprise-federation certified posture")
                && !stderr.contains("unrecognised AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE"),
            "falsy/unset posture gate {val:?} must not trigger posture refusal; stderr:\n{stderr}"
        );
        let _ = std::fs::remove_dir_all(&home);
    }
}
