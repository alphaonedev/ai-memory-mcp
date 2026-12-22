// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Focused coverage tests for `hooks::executor`.

#![cfg(all(test, unix))]

use super::*;
use crate::hooks::config::{FailMode, HookMode};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

fn test_cfg(command: PathBuf, mode: HookMode, timeout_ms: u32) -> HookConfig {
    HookConfig {
        event: HookEvent::PostStore,
        command,
        priority: 0,
        timeout_ms,
        mode,
        enabled: true,
        namespace: "*".into(),
        fail_mode: FailMode::Open,
    }
}

fn write_script(dir: &tempfile::TempDir, name: &str, body: &str) -> PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write hook script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod hook script");
    path
}

/// Exercises `take_pipe` missing-pipe error path (`BrokenPipe` + exact label).
#[test]
fn cov_l_take_pipe_returns_broken_pipe_when_missing() {
    assert_eq!(take_pipe(Some(7u8), "stdin").expect("some pipe"), 7);
    for label in ["stdin", "stdout", "stderr"] {
        let err = take_pipe::<()>(None, label).expect_err("missing pipe must fail");
        match err {
            ExecutorError::Io(io_err) => {
                assert_eq!(io_err.kind(), io::ErrorKind::BrokenPipe);
                assert_eq!(io_err.to_string(), format!("child {label} not piped"));
            }
            other => panic!("expected ExecutorError::Io, got: {other:?}"),
        }
    }
}

/// Invalid UTF-8 on a daemon hook's stdout makes `BufRead::read_line` return
/// `Err(InvalidData)`, logs the buffered stderr tail, drops the connection,
/// and surfaces `ExecutorError::Io`.
#[tokio::test]
async fn cov_l_daemon_stdout_invalid_utf8_returns_io_error() {
    crate::governance::wire_check::ensure_installed_for_test();
    let dir = tempfile::tempdir().expect("tempdir");
    let script = write_script(
        &dir,
        "daemon_bad_utf8.sh",
        "IFS= read -r _; echo 'bad utf8 stderr' >&2; printf '\\377\\376\\n'; sleep 5",
    );
    let daemon = DaemonExecutor::new(test_cfg(script, HookMode::Daemon, 10_000));
    let err = daemon
        .fire(HookEvent::PostStore, json!({}))
        .await
        .expect_err("invalid UTF-8 line must fail with ExecutorError::Io");
    assert!(matches!(err, ExecutorError::Io(_)), "got: {err:?}");
    assert_eq!(daemon.metrics().events_fired, 1);
}

/// Exercises `tracing::warn!` in `DaemonExecutor::connect_with_backoff`
/// inside an isolated child process with a DEBUG-level subscriber (#4090).
#[test]
fn cov_l_retry_and_backoff_logging_with_debug_subscriber() {
    if crate::test_support::run_env_isolated_child_or_spawn(
        "hooks::executor::cov_l_tests::cov_l_retry_and_backoff_logging_with_debug_subscriber",
    ) {
        return;
    }
    crate::governance::wire_check::ensure_installed_for_test();
    let (subscriber, buf) = crate::test_support::error_debug_capture();
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let dir = tempfile::tempdir().expect("tempdir");
            let missing = dir.path().join("missing-daemon-hook");
            let daemon = DaemonExecutor::new(test_cfg(missing, HookMode::Daemon, 10_000));
            let err = daemon
                .fire(HookEvent::PostStore, json!({}))
                .await
                .expect_err("missing daemon binary must fail after backoff");
            assert!(matches!(err, ExecutorError::Spawn { .. }), "got: {err:?}");
        });
    });
    let logged = crate::test_support::captured_text(&buf);
    assert!(
        logged.contains("daemon spawn attempt failed"),
        "missing daemon spawn warn log"
    );
}

/// Exercises `ExecutorError::GovernanceRefused` on both `ExecExecutor` and
/// `DaemonExecutor` in an isolated child process where the one-shot
/// `GOVERNANCE_PRE_ACTION` hook refuses spawns.
#[test]
fn cov_l_governance_refused_exec_and_daemon_in_child() {
    const ROLE: &str = "AI_MEMORY_COV_L_GOV_REFUSE_CHILD";
    if std::env::var_os(ROLE).is_some() {
        let _ = crate::governance::wire_check::install_for_test(Box::new(|_| Err("denied".into())));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let cmd = PathBuf::from("/bin/true");
            let exec = ExecExecutor::new(test_cfg(cmd.clone(), HookMode::Exec, 5_000));
            let err = exec
                .fire(HookEvent::PostStore, json!({}))
                .await
                .expect_err("exec hook must surface GovernanceRefused");
            assert!(
                matches!(err, ExecutorError::GovernanceRefused { .. }),
                "got: {err:?}"
            );

            let daemon = DaemonExecutor::new(test_cfg(cmd, HookMode::Daemon, 10_000));
            let err = daemon
                .fire(HookEvent::PostStore, json!({}))
                .await
                .expect_err("daemon hook must surface GovernanceRefused");
            assert!(
                matches!(err, ExecutorError::GovernanceRefused { .. }),
                "got: {err:?}"
            );
        });
        return;
    }
    let sandbox = crate::test_support::TestSandbox::new();
    let out = crate::test_support::spawn_test_child(
        &sandbox,
        "hooks::executor::cov_l_tests::cov_l_governance_refused_exec_and_daemon_in_child",
        &[(ROLE, "1")],
    );
    assert!(
        out.status.success(),
        "child failed: status={:?} stdout={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
