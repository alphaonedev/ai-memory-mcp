// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::security_profile::tests_enforcement` (#10749 Phase 3c
//! security test-ref reduction): end-to-end tests that verify `asi-hard`
//! `EffectivePolicy` pins at live cross-crate reader sites without mutating
//! process env.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

use ai_memory::config::{AppConfig, PermissionsMode};
use ai_memory::daemon_runtime::governance_fail_open_on_error;
use ai_memory::effective_policy::{EffectivePolicy, EnvSnapshot, with_effective_policy};
use ai_memory::federation::receive_auth::require_policy_current_enabled;
use ai_memory::handlers::federation_signing_check::allow_unenrolled_peers_enabled_for_test;
use ai_memory::security_profile::{
    ENV_SECURITY_PROFILE, SecurityPosture, is_asi_hard, pinned_knobs,
};
use ai_memory::storage::db_synchronous;
use ai_memory::tls::{CertPeerBindingMode, cert_peer_binding_mode};

const ISOLATION_ROLE_ENV: &str = "AI_MEMORY_TEST_ENV_ISOLATION_ROLE";
const CHILD_TIMEOUT: Duration = Duration::from_secs(30);

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn read_lossy(path: &Path) -> String {
    std::fs::read(path)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default()
}

fn wait_child_bounded(
    guard: &mut ChildGuard,
    what: &str,
    stdout_path: &Path,
    stderr_path: &Path,
) -> ExitStatus {
    let deadline = Instant::now() + CHILD_TIMEOUT;
    loop {
        let child = guard.0.as_mut().expect("child still owned");
        match child.try_wait() {
            Ok(Some(status)) => {
                guard.0.take();
                return status;
            }
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                let mut child = guard.0.take().expect("child still owned");
                let _ = child.kill();
                let _ = child.wait();
                let stdout = read_lossy(stdout_path);
                let stderr = read_lossy(stderr_path);
                panic!(
                    "isolated child {what} timed out after {CHILD_TIMEOUT:?} (#3140):\n\
                     stdout:\n{stdout}\nstderr:\n{stderr}"
                );
            }
            Err(err) => {
                let stdout = read_lossy(stdout_path);
                let stderr = read_lossy(stderr_path);
                panic!(
                    "isolated child {what} try_wait failed: {err}\n\
                     stdout:\n{stdout}\nstderr:\n{stderr}"
                );
            }
        }
    }
}

/// Spawn `exact_path` in an env-cleared disk-backed sandbox child process so
/// sibling `Once::call_once` mutations (e.g. `ns_standard_parent_graft_2542`)
/// never pollute the process environment (#10122, #10176, #3140).
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: re-runs this test binary inside an env-cleared disk-backed sandbox (#10176)"
)]
fn run_isolated_child_or_spawn(exact_path: &str) -> bool {
    if std::env::var(ISOLATION_ROLE_ENV).as_deref() == Ok("child") {
        return false;
    }
    let runs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".local-runs");
    let scratch = runs.join("test-tmp");
    crate::key_dir_sandbox::mkdir_0700(&runs);
    crate::key_dir_sandbox::mkdir_0700(&scratch);
    let sandbox = tempfile::Builder::new()
        .prefix("sec-profile-child-")
        .tempdir_in(&scratch)
        .expect("create disk-backed sandbox tempdir");
    let root = sandbox.path();
    let home = root.join("home");
    let xdg_config = home.join(".config");
    let tmp = root.join("tmp");
    let keys = root.join("keys");
    let witness = root.join("witness");
    for p in [&home, &xdg_config, &tmp, &keys, &witness] {
        crate::key_dir_sandbox::mkdir_0700(p);
    }
    let stdout_path = root.join("stdout.log");
    let stderr_path = root.join("stderr.log");
    let stdout_file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&stdout_path)
        .expect("create child stdout log");
    let stderr_file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&stderr_path)
        .expect("create child stderr log");

    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = Command::new(exe);
    cmd.env_clear()
        .args(["--exact", exact_path, "--nocapture", "--test-threads=1"])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("TMPDIR", &tmp)
        .env("AI_MEMORY_KEY_DIR", &keys)
        .env("AI_MEMORY_WITNESS_KEY_DIR", &witness)
        .env(ai_memory::identity::test_key_dir::TEST_KEY_GUARD_ENV, "1")
        .env(ISOLATION_ROLE_ENV, "child")
        .stdout(stdout_file)
        .stderr(stderr_file);
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    let mut guard = ChildGuard(Some(
        cmd.spawn().expect("spawn isolated child test process"),
    ));
    let status = wait_child_bounded(&mut guard, exact_path, &stdout_path, &stderr_path);
    let stdout = read_lossy(&stdout_path);
    let stderr = read_lossy(&stderr_path);
    assert!(
        status.success(),
        "isolated child {exact_path} failed ({status}):\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("1 passed"),
        "isolated child {exact_path} did not report `1 passed`:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    true
}

#[test]
fn asi_hard_pins_every_unset_knob() {
    if run_isolated_child_or_spawn("security_profile_enforcement::asi_hard_pins_every_unset_knob") {
        return;
    }
    let policy = EffectivePolicy::resolve(
        &AppConfig::default(),
        &EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "asi-hard")]),
    )
    .unwrap();
    assert_eq!(policy.posture, SecurityPosture::AsiHard);
    assert_eq!(policy.pin_reports.len(), pinned_knobs().len());
    for (env, hard) in pinned_knobs() {
        assert_eq!(
            policy.effective_env(env),
            Some(hard),
            "{env} must be pinned to {hard} in virtual overlay"
        );
        assert!(
            std::env::var(env).is_err(),
            "{env} must NOT mutate the process environment (#10749)"
        );
    }
    // Durability is pinned to FULL (part C tie-in).
    with_effective_policy(policy, || {
        assert_eq!(
            db_synchronous(),
            "FULL",
            "asi-hard must pin PRAGMA synchronous to FULL"
        );
        assert!(is_asi_hard());
    });
}

/// #3168 END-TO-END. Pinning the env is not the claim; the claim is
/// that after boot enforcement the LIVE readers report the hard
/// posture, so a certified (or plain-asi-hard) deployment really
/// does enforce governance, keep fail-OPEN disarmed, and refuse a
/// DETECTED-stale inbound policy_version.
#[test]
fn asi_hard_actually_enables_governance_floors_3168() {
    let policy = EffectivePolicy::resolve(
        &AppConfig::default(),
        &EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "asi-hard")]),
    )
    .unwrap();
    assert_eq!(policy.posture, SecurityPosture::AsiHard);
    with_effective_policy(policy, || {
        assert_eq!(
            AppConfig::default().effective_permissions_mode(),
            PermissionsMode::Enforce,
            "asi-hard must leave the K3/K9 governance gate ENFORCING at its read site"
        );
        assert!(
            !governance_fail_open_on_error(),
            "asi-hard must leave the governance fail-OPEN hatch DISARMED at its read site"
        );
        assert!(
            require_policy_current_enabled(),
            "asi-hard must leave the stale-policy refusal ON at its read site"
        );
    });
}

/// #3201 END-TO-END. After pinning, the live unenrolled-peer hatch
/// is CLOSED and cert-peer-binding resolves Enforce.
#[test]
fn asi_hard_actually_closes_federation_hatches_3201() {
    let policy = EffectivePolicy::resolve(
        &AppConfig::default(),
        &EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "asi-hard")]),
    )
    .unwrap();
    assert_eq!(policy.posture, SecurityPosture::AsiHard);
    with_effective_policy(policy, || {
        assert!(
            !allow_unenrolled_peers_enabled_for_test(),
            "asi-hard must leave the unenrolled-peer hatch CLOSED at its read site"
        );
        assert_eq!(
            cert_peer_binding_mode(),
            CertPeerBindingMode::Enforce,
            "asi-hard must leave cert↔peer-id binding ENFORCING at its read site"
        );
    });
}
