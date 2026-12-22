// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::hooks::config::HookMode;
// #1937 — production spawns now route through `crate::spawn_audit`, so
// `Command` is no longer referenced in non-test module code; the unit
// tests below that spawn real subprocesses import it directly.

fn cfg(mode: HookMode) -> HookConfig {
    HookConfig {
        event: HookEvent::PostStore,
        command: std::path::PathBuf::from("/bin/true"),
        priority: 0,
        timeout_ms: 1_000,
        mode,
        enabled: true,
        namespace: "*".into(),
        fail_mode: crate::hooks::config::FailMode::Open,
    }
}

// The G3 stub's parse path now lives in `decision.rs`. These
// tests cover the executor-side adapter (`parse_decision_line`)
// which wraps `DecisionParseError` into `ExecutorError::Decode`
// — the failure mode that surfaces on the daemon stdout path.

#[test]
fn parse_decision_line_allow_default_on_empty() {
    assert_eq!(parse_decision_line("").unwrap(), HookDecision::Allow);
    assert_eq!(parse_decision_line("   ").unwrap(), HookDecision::Allow);
    assert_eq!(parse_decision_line("{}").unwrap(), HookDecision::Allow);
}

// P2 (#628 agent-5) — stderr secret-redaction.
#[test]
fn redact_stderr_strips_env_var_assignments() {
    let raw = "AWS_SECRET_ACCESS_KEY=AKIA1234567890ABCDEF\nDATABASE_URL=postgres://u:p@h/db\nGITHUB_TOKEN=ghp_abcdef\nuser-message-fine\n";
    let red = redact_stderr_tail(raw);
    assert!(!red.contains("AKIA1234567890ABCDEF"));
    assert!(!red.contains("ghp_abcdef"));
    assert!(red.contains("AWS_SECRET_ACCESS_KEY=<redacted>"));
    assert!(red.contains("GITHUB_TOKEN=<redacted>"));
    // Unrelated lines pass through.
    assert!(red.contains("user-message-fine"));
}

#[test]
fn redact_stderr_drops_secret_keyword_lines() {
    let raw = "Authorization: Bearer eyJ.fake.jwt\nset-cookie: session=abc\nmsg=normal\n";
    let red = redact_stderr_tail(raw);
    assert!(!red.contains("Bearer eyJ.fake.jwt"));
    assert!(!red.contains("session=abc"));
}

// #1894 — the timeout path now routes its stderr snapshot through
// `warn_stderr_tail`/`redact_stderr_tail` like every other failure
// branch. Guard the exact secret shapes from the issue's failure
// scenario (a hung hook dumping AWS creds + a PEM private-key block
// to stderr) so a regression to raw logging would fail this test.
#[test]
fn redact_stderr_covers_timeout_scenario_secrets() {
    let raw = "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n-----BEGIN PRIVATE KEY-----\nhandler timed out waiting on upstream\n";
    let red = redact_stderr_tail(raw);
    // The AWS credential value is stripped (env-var-shaped line).
    assert!(!red.contains("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"));
    assert!(red.contains("AWS_SECRET_ACCESS_KEY=<redacted>"));
    // The PEM header line matches the "begin private" secret-keyword filter.
    assert!(!red.contains("BEGIN PRIVATE KEY"));
    // Non-secret diagnostic context still survives for the operator.
    assert!(red.contains("handler timed out waiting on upstream"));
}

#[test]
fn child_exit_display_excludes_stderr_content() {
    let err = ExecutorError::ChildExit {
        code: Some(1),
        stderr: "AWS_SECRET_ACCESS_KEY=AKIA-secret-content".to_string(),
    };
    let s = err.to_string();
    // Stderr content must NOT flow into the user-visible Display
    // (which becomes ChainResult::Deny.reason → JSON-RPC caller).
    assert!(!s.contains("AKIA-secret-content"));
    assert!(!s.contains("AWS_SECRET_ACCESS_KEY"));
    // Exit code IS surfaced — operator log carries the full
    // (redacted) stderr separately.
    assert!(s.contains("code 1"));
}

#[test]
fn parse_decision_line_allow_explicit() {
    let d = parse_decision_line(r#"{"action":"allow"}"#).unwrap();
    assert_eq!(d, HookDecision::Allow);
}

#[test]
fn parse_decision_line_deny_with_default_code() {
    let d = parse_decision_line(r#"{"action":"deny","reason":"nope"}"#).unwrap();
    match d {
        HookDecision::Deny { reason, code } => {
            assert_eq!(reason, "nope");
            assert_eq!(code, 403);
        }
        other => panic!("expected Deny, got {other:?}"),
    }
}

#[test]
fn parse_decision_line_deny_with_explicit_code() {
    let d = parse_decision_line(r#"{"action":"deny","reason":"x","code":429}"#).unwrap();
    match d {
        HookDecision::Deny { code, .. } => assert_eq!(code, 429),
        _ => panic!("expected Deny"),
    }
}

#[test]
fn parse_decision_line_unknown_action_wraps_to_decode() {
    // G4 recognises `modify` so the canonical "unknown action"
    // case becomes a deliberately bogus discriminator.
    let err = parse_decision_line(r#"{"action":"explode"}"#).unwrap_err();
    match err {
        ExecutorError::Decode { reason } => {
            assert!(
                reason.contains("unknown action"),
                "decode reason should name the failure: {reason}"
            );
        }
        other => panic!("expected Decode, got {other:?}"),
    }
}

#[test]
fn parse_decision_line_modify_now_recognised() {
    // G3's stub rejected `modify`; G4 lifts it into the wire
    // contract, so the executor must round-trip it cleanly.
    let d = parse_decision_line(r#"{"action":"modify","delta":{"priority":7}}"#).unwrap();
    match d {
        HookDecision::Modify(m) => assert_eq!(m.delta.priority, Some(7)),
        other => panic!("expected Modify, got {other:?}"),
    }
}

#[test]
fn metrics_counters_track_fired_dropped_and_mean() {
    let m = MetricsCounters::default();
    m.record_fire(Duration::from_micros(100));
    m.record_fire(Duration::from_micros(300));
    m.record_drop();
    let snap = m.snapshot();
    assert_eq!(snap.events_fired, 2);
    assert_eq!(snap.events_dropped, 1);
    assert_eq!(snap.mean_latency_us, 200);
}

#[test]
fn metrics_counters_zero_when_no_fires() {
    let snap = MetricsCounters::default().snapshot();
    assert_eq!(snap.events_fired, 0);
    assert_eq!(snap.events_dropped, 0);
    assert_eq!(snap.mean_latency_us, 0);
}

#[test]
fn registry_caches_per_hook_config() {
    let mut reg = ExecutorRegistry::new();
    let a = cfg(HookMode::Exec);
    let b = cfg(HookMode::Exec);
    let e1 = reg.get(&a);
    let e2 = reg.get(&b);
    assert_eq!(reg.len(), 1, "equal HookConfigs must dedupe");
    assert!(Arc::ptr_eq(&e1, &e2), "same Arc on cache hit");
}

#[test]
fn registry_distinct_executors_for_distinct_modes() {
    let mut reg = ExecutorRegistry::new();
    let exec_cfg = cfg(HookMode::Exec);
    let mut daemon_cfg = cfg(HookMode::Daemon);
    // Bump priority so the configs are unequal even though
    // command path is identical.
    daemon_cfg.priority = 99;
    reg.get(&exec_cfg);
    reg.get(&daemon_cfg);
    assert_eq!(reg.len(), 2);
}

#[test]
fn registry_from_hooks_prepopulates() {
    let hooks = vec![cfg(HookMode::Exec), {
        let mut d = cfg(HookMode::Daemon);
        d.priority = 1;
        d
    }];
    let reg = ExecutorRegistry::from_hooks(&hooks);
    assert_eq!(reg.len(), 2);
}

#[test]
fn registry_metrics_starts_at_zero() {
    let mut reg = ExecutorRegistry::new();
    let _ = reg.get(&cfg(HookMode::Exec));
    let metrics = reg.metrics();
    assert_eq!(metrics.len(), 1);
    assert_eq!(metrics[0].1.events_fired, 0);
    assert_eq!(metrics[0].1.events_dropped, 0);
}

#[test]
fn executor_error_display_formats_each_variant() {
    let cases: Vec<ExecutorError> = vec![
        ExecutorError::Spawn {
            command: "/bin/x".into(),
            source: io::Error::new(io::ErrorKind::NotFound, "no"),
        },
        ExecutorError::Io(io::Error::new(io::ErrorKind::Other, "boom")),
        ExecutorError::ChildExit {
            code: Some(42),
            stderr: "stderr msg".into(),
        },
        ExecutorError::Decode {
            reason: "bad json".into(),
        },
        ExecutorError::Timeout { ms: 1234 },
        ExecutorError::DaemonUnavailable { attempts: 5 },
        ExecutorError::GovernanceRefused {
            command: "/usr/bin/cargo".into(),
            reason: "R004: cargo forbidden on low-disk".into(),
        },
    ];
    for e in cases {
        let s = e.to_string();
        assert!(!s.is_empty(), "Display empty for {e:?}");
    }
}

#[test]
fn executor_error_governance_refused_display_names_both_fields() {
    // v0.7.0 (issue #691 fold-1) — pin the user-visible message
    // shape for the PE-1 wire-point refusal so an operator-facing
    // log line carries the command path AND the rule's authored
    // reason (no truncation, no PII rewrite). The chain runner's
    // cascade policy may classify on the prefix "hook spawn refused
    // by governance" — change the wording here in lockstep.
    let err = ExecutorError::GovernanceRefused {
        command: "/opt/homebrew/bin/cargo".into(),
        reason: "R004 cargo forbidden".into(),
    };
    let s = err.to_string();
    assert!(
        s.contains("/opt/homebrew/bin/cargo"),
        "Display must surface the command path: {s}"
    );
    assert!(
        s.contains("R004 cargo forbidden"),
        "Display must surface the rule's reason: {s}"
    );
    assert!(
        s.contains("refused by governance"),
        "Display must carry the governance-refusal marker: {s}"
    );
}

#[test]
fn executor_error_governance_refused_source_is_none() {
    // GovernanceRefused has no underlying io error or cause —
    // `Error::source` must return `None` so the anyhow chain
    // doesn't accidentally show an empty "caused by:" line in
    // operator logs. The Spawn / Io variants are the only ones
    // that carry sources; this pins the negative case so a future
    // refactor that adds a wrapped error here is forced to update
    // the test explicitly.
    let err = ExecutorError::GovernanceRefused {
        command: "/bin/x".into(),
        reason: "denied".into(),
    };
    assert!(std::error::Error::source(&err).is_none());
}

#[test]
fn executor_error_from_io_error_wraps_into_io_variant() {
    let io_err = io::Error::new(io::ErrorKind::PermissionDenied, "nope");
    let err: ExecutorError = io_err.into();
    assert!(matches!(err, ExecutorError::Io(_)));
    let s = err.to_string();
    assert!(s.contains("hook io error"));
    assert!(std::error::Error::source(&err).is_some());
}

#[test]
fn executor_error_spawn_source_chain() {
    let io_err = io::Error::new(io::ErrorKind::NotFound, "no such cmd");
    let err = ExecutorError::Spawn {
        command: "/bin/missing".into(),
        source: io_err,
    };
    assert!(std::error::Error::source(&err).is_some());
    let s = err.to_string();
    assert!(s.contains("/bin/missing"));
    assert!(s.contains("no such cmd"));
}

#[test]
fn executor_error_child_exit_with_signaled_code() {
    let err = ExecutorError::ChildExit {
        code: None,
        stderr: "killed".into(),
    };
    let s = err.to_string();
    assert!(s.contains("<signaled>"));
    // P2 (#628 agent-5) / release/v0.7.0 cbe934c: stderr is REDACTED out
    // of the Display impl to avoid credential-exfiltration via hostile
    // hooks (`printenv >&2; exit 1`). The redacted tail still reaches
    // the operator log via `log_redacted_stderr_at_failure`, but it
    // must NOT appear in the caller-facing reason string.
    assert!(!s.contains("killed"));
    assert!(s.contains("see operator log for redacted stderr"));
}

#[test]
fn executor_error_child_exit_stderr_is_truncated_for_display() {
    let big = "x".repeat(1024);
    let err = ExecutorError::ChildExit {
        code: Some(1),
        stderr: big,
    };
    let s = err.to_string();
    // Display previews at most 256 chars of stderr.
    // The total display is "hook child exited (code 1): " (28) + up to 256 chars.
    assert!(s.len() < 1024);
}

#[test]
fn executor_error_decode_display_carries_reason() {
    let err = ExecutorError::Decode {
        reason: "bad parse".into(),
    };
    let s = err.to_string();
    assert!(s.contains("decode failed"));
    assert!(s.contains("bad parse"));
    assert!(std::error::Error::source(&err).is_none());
}

#[test]
fn executor_error_timeout_display_carries_ms() {
    let err = ExecutorError::Timeout { ms: 5000 };
    let s = err.to_string();
    assert!(s.contains("5000ms"));
    assert!(std::error::Error::source(&err).is_none());
}

#[test]
fn executor_error_daemon_unavailable_carries_attempts() {
    let err = ExecutorError::DaemonUnavailable { attempts: 7 };
    let s = err.to_string();
    assert!(s.contains("7"));
    assert!(s.contains("reconnect attempts"));
    assert!(std::error::Error::source(&err).is_none());
}

#[test]
fn executor_metrics_serialize_to_json() {
    let m = ExecutorMetrics {
        events_fired: 42,
        events_dropped: 1,
        mean_latency_us: 250,
    };
    let json = serde_json::to_string(&m).unwrap();
    assert!(json.contains("\"events_fired\":42"));
    assert!(json.contains("\"events_dropped\":1"));
    assert!(json.contains("\"mean_latency_us\":250"));
}

#[test]
fn metrics_counters_overflow_safe_latency() {
    let m = MetricsCounters::default();
    // Use a huge duration; record_fire clamps to u64::MAX via try_from.
    m.record_fire(Duration::from_micros(u64::MAX));
    m.record_fire(Duration::from_micros(0));
    let snap = m.snapshot();
    assert_eq!(snap.events_fired, 2);
}

#[test]
fn registry_default_is_empty_and_default_eq_new() {
    let reg = ExecutorRegistry::default();
    assert!(reg.is_empty());
    assert_eq!(reg.len(), 0);
}

#[test]
fn parse_decision_line_modify_invalid_delta_wraps_to_decode() {
    let err = parse_decision_line(r#"{"action":"modify","delta":99}"#).unwrap_err();
    assert!(matches!(err, ExecutorError::Decode { .. }));
}

#[test]
fn parse_decision_line_array_payload_wraps_to_decode() {
    let err = parse_decision_line(r#"[1,2,3]"#).unwrap_err();
    match err {
        ExecutorError::Decode { reason } => assert!(reason.contains("object")),
        other => panic!("expected Decode, got {other:?}"),
    }
}

#[cfg(unix)]
fn write_exec_script(dir: &tempfile::TempDir, name: &str, body: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.path().join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[cfg(unix)]
#[test]
fn os_str_lossless_for_wire_check_preserves_invalid_utf8_as_replacement() {
    use std::os::unix::ffi::OsStrExt;
    let raw = std::ffi::OsStr::from_bytes(b"/bin/hook-\xff");
    let s = os_str_lossless_for_wire_check(raw);
    assert!(s.starts_with("/bin/hook-"));
    assert!(s.contains('\u{FFFD}'));
}

#[cfg(unix)]
#[tokio::test]
async fn exec_executor_covers_spawn_error_child_error_and_timeout_metrics() {
    crate::governance::wire_check::ensure_installed_for_test();
    let dir = tempfile::tempdir().unwrap();

    // Missing binary surfaces ExecutorError::Spawn.
    let mut missing_cfg = cfg(HookMode::Exec);
    missing_cfg.command = dir.path().join("does-not-exist");
    missing_cfg.timeout_ms = 10_000;
    let missing_exec = ExecExecutor::new(missing_cfg);
    let err = missing_exec
        .fire(HookEvent::PostStore, serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(matches!(err, ExecutorError::Spawn { .. }), "{err:?}");

    // Non-zero exit records fire latency and returns ChildExit.
    // Drain stdin first so the parent writer never races with an early exit (EPIPE).
    let fail_script = write_exec_script(
        &dir,
        "exec_fail.sh",
        "cat >/dev/null\necho oops >&2\nexit 7",
    );
    let mut fail_cfg = cfg(HookMode::Exec);
    fail_cfg.command = fail_script;
    fail_cfg.timeout_ms = 10_000;
    let fail_exec = ExecExecutor::new(fail_cfg);
    let err = fail_exec
        .fire(HookEvent::PostStore, serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(
        matches!(err, ExecutorError::ChildExit { code: Some(7), .. }),
        "{err:?}"
    );
    assert_eq!(fail_exec.metrics().events_fired, 1);

    // Timeout records drop metric and returns Timeout.
    let slow_script = write_exec_script(&dir, "exec_slow.sh", "sleep 10");
    let mut slow_cfg = cfg(HookMode::Exec);
    slow_cfg.command = slow_script;
    slow_cfg.timeout_ms = 200;
    let slow_exec = ExecExecutor::new(slow_cfg);
    let err = slow_exec
        .fire(HookEvent::PostStore, serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(matches!(err, ExecutorError::Timeout { ms: 200 }), "{err:?}");
    assert_eq!(slow_exec.metrics().events_dropped, 1);
}

#[cfg(unix)]
#[tokio::test]
async fn daemon_executor_covers_allow_eof_stderr_framing_error_timeout_and_drop() {
    crate::governance::wire_check::ensure_installed_for_test();
    let dir = tempfile::tempdir().unwrap();

    // Valid daemon returning allow line; Drop cleans up live child.
    let allow_script = write_exec_script(
        &dir,
        "daemon_allow.sh",
        "while IFS= read -r _; do printf '{\"action\":\"allow\"}\\n'; done",
    );
    let mut allow_cfg = cfg(HookMode::Daemon);
    allow_cfg.command = allow_script;
    allow_cfg.timeout_ms = 10_000;
    let daemon = DaemonExecutor::new(allow_cfg);
    let dec = daemon
        .fire(HookEvent::PostStore, serde_json::json!({}))
        .await
        .unwrap();
    assert!(matches!(dec, HookDecision::Allow));
    assert_eq!(daemon.metrics().events_fired, 1);
    drop(daemon);

    // EOF with buffered stderr tail includes stderr diagnostic.
    let eof_script = write_exec_script(
        &dir,
        "daemon_eof.sh",
        "IFS= read -r _; echo 'fatal boot detail' >&2; exit 0",
    );
    let mut eof_cfg = cfg(HookMode::Daemon);
    eof_cfg.command = eof_script;
    eof_cfg.timeout_ms = 10_000;
    let eof_daemon = DaemonExecutor::new(eof_cfg);
    let err = eof_daemon
        .fire(HookEvent::PostStore, serde_json::json!({}))
        .await
        .unwrap_err();
    match err {
        ExecutorError::ChildExit { code: None, stderr } => {
            assert!(stderr.contains("closed stdout"), "{stderr}");
        }
        other => panic!("expected ChildExit(None), got {other:?}"),
    }

    // Framing error resets connection and surfaces Decode.
    let bad_script = write_exec_script(
        &dir,
        "daemon_bad.sh",
        "IFS= read -r _; echo 'bad json stderr' >&2; printf 'not-json\\n'; sleep 5",
    );
    let mut bad_cfg = cfg(HookMode::Daemon);
    bad_cfg.command = bad_script;
    bad_cfg.timeout_ms = 10_000;
    let bad_daemon = DaemonExecutor::new(bad_cfg);
    let err = bad_daemon
        .fire(HookEvent::PostStore, serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(matches!(err, ExecutorError::Decode { .. }), "{err:?}");

    // Timeout snapshots stderr tail, drops conn, and increments events_dropped.
    let slow_script = write_exec_script(
        &dir,
        "daemon_slow.sh",
        "IFS= read -r _; echo 'hanging handler' >&2; sleep 10",
    );
    let mut slow_cfg = cfg(HookMode::Daemon);
    slow_cfg.command = slow_script;
    slow_cfg.timeout_ms = 200;
    let slow_daemon = DaemonExecutor::new(slow_cfg);
    let err = slow_daemon
        .fire(HookEvent::PostStore, serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(matches!(err, ExecutorError::Timeout { ms: 200 }), "{err:?}");
    assert_eq!(slow_daemon.metrics().events_dropped, 1);

    // Missing binary exhausts connect_with_backoff cleanly.
    let mut miss_cfg = cfg(HookMode::Daemon);
    miss_cfg.command = dir.path().join("no-such-daemon");
    miss_cfg.timeout_ms = 10_000;
    let miss_daemon = DaemonExecutor::new(miss_cfg);
    let err = miss_daemon
        .fire(HookEvent::PostStore, serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(matches!(err, ExecutorError::Spawn { .. }), "{err:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn exec_executor_covers_allow_modify_and_decode_errors() {
    crate::governance::wire_check::ensure_installed_for_test();
    let dir = tempfile::tempdir().unwrap();

    // Valid allow response after draining stdin.
    let allow_script = write_exec_script(
        &dir,
        "exec_allow.sh",
        "cat >/dev/null\nprintf '{\"action\":\"allow\"}\\n'",
    );
    let mut allow_cfg = cfg(HookMode::Exec);
    allow_cfg.command = allow_script;
    allow_cfg.timeout_ms = 10_000;
    let allow_exec = ExecExecutor::new(allow_cfg);
    let dec = allow_exec
        .fire(HookEvent::PostStore, serde_json::json!({"ok": true}))
        .await
        .unwrap();
    assert!(matches!(dec, HookDecision::Allow));
    assert_eq!(allow_exec.metrics().events_fired, 1);

    // Invalid JSON stdout surfaces ExecutorError::Decode.
    let bad_script = write_exec_script(
        &dir,
        "exec_bad_json.sh",
        "cat >/dev/null\nprintf 'not-json\\n'",
    );
    let mut bad_cfg = cfg(HookMode::Exec);
    bad_cfg.command = bad_script;
    bad_cfg.timeout_ms = 10_000;
    let bad_exec = ExecExecutor::new(bad_cfg);
    let err = bad_exec
        .fire(HookEvent::PostStore, serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(matches!(err, ExecutorError::Decode { .. }), "{err:?}");

    // Empty stdout defaults to HookDecision::Allow.
    let empty_script = write_exec_script(&dir, "exec_empty.sh", "cat >/dev/null\nexit 0");
    let mut empty_cfg = cfg(HookMode::Exec);
    empty_cfg.command = empty_script;
    empty_cfg.timeout_ms = 10_000;
    let empty_exec = ExecExecutor::new(empty_cfg);
    let dec = empty_exec
        .fire(HookEvent::PostStore, serde_json::json!({}))
        .await
        .unwrap();
    assert!(matches!(dec, HookDecision::Allow));
}

#[cfg(unix)]
#[tokio::test]
async fn daemon_executor_covers_empty_stderr_eof_and_stdin_write_error() {
    crate::governance::wire_check::ensure_installed_for_test();
    let dir = tempfile::tempdir().unwrap();

    // Child closes stdout with empty stderr -> generic closed stdout message.
    let quiet_eof_script =
        write_exec_script(&dir, "daemon_quiet_eof.sh", "IFS= read -r _;\nexit 0");
    let mut quiet_cfg = cfg(HookMode::Daemon);
    quiet_cfg.command = quiet_eof_script;
    quiet_cfg.timeout_ms = 10_000;
    let quiet_daemon = DaemonExecutor::new(quiet_cfg);
    let err = quiet_daemon
        .fire(HookEvent::PostStore, serde_json::json!({}))
        .await
        .unwrap_err();
    match err {
        ExecutorError::ChildExit { code: None, stderr } => {
            assert_eq!(stderr, "daemon child closed stdout");
        }
        other => panic!("expected ChildExit(None), got {other:?}"),
    }

    // Valid allow response followed by exiting child -> reconnects on next fire.
    let oneshot_daemon_script = write_exec_script(
        &dir,
        "daemon_oneshot.sh",
        "IFS= read -r _\nprintf '{\"action\":\"allow\"}\\n'\nexit 0",
    );
    let mut oneshot_cfg = cfg(HookMode::Daemon);
    oneshot_cfg.command = oneshot_daemon_script;
    oneshot_cfg.timeout_ms = 10_000;
    let oneshot_daemon = DaemonExecutor::new(oneshot_cfg);
    let first = oneshot_daemon
        .fire(HookEvent::PostStore, serde_json::json!({}))
        .await
        .unwrap();
    assert!(matches!(first, HookDecision::Allow));
    // Wait briefly for the child to exit so the second fire hits either stdin
    // write EPIPE or EOF and drops the stale connection cleanly.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let second = oneshot_daemon
        .fire(HookEvent::PostStore, serde_json::json!({}))
        .await;
    assert!(
        matches!(
            second,
            Err(ExecutorError::Io(_) | ExecutorError::ChildExit { code: None, .. })
        ),
        "{second:?}"
    );
    // Third fire reconnects cleanly to a fresh child.
    let third = oneshot_daemon
        .fire(HookEvent::PostStore, serde_json::json!({}))
        .await
        .unwrap();
    assert!(matches!(third, HookDecision::Allow));
}
