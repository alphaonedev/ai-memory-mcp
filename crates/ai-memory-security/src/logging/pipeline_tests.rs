// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for operational logging pipeline, appender, and delivery accounting.

use std::io::{self, Write};

use super::appender::rotation_for;
use super::delivery::{
    DeliveryTracker, SINK_DIAGNOSTIC_INTERVAL_MS, sink_failure_diagnostic, tracked_non_blocking,
};
use super::filter::{classify_unrecognized_sink, level_filter_or_info_fallback};
use super::*;

#[test]
fn operator_numeric_password_with_path_boundary_8205() {
    assert_eq!(
        map_urls_in_message(
            "connect postgres://svc:123/path note@host failed",
            str::to_owned
        ),
        "connect postgres://****@host failed"
    );
}

#[test]
fn operator_numeric_password_with_space_boundary_8205() {
    assert_eq!(
        map_urls_in_message("connect postgres://svc:123 note@host failed", str::to_owned),
        "connect postgres://****@host failed"
    );
}

#[test]
fn operator_url_authority_ruling_boundaries_8205() {
    const PASSWORD_TAIL_8205: &str = "secret";
    const CASES: &[(&str, &str)] = &[
        (
            "postgres://db.example.invalid:5432 failed for agent bot@node later",
            "postgres://****@node later",
        ),
        (
            "postgres://db.example.invalid:5432 connection refused",
            "postgres://****",
        ),
        (
            "postgres://db.example.invalid/path then see https://docs.example/x@y",
            "postgres://db.example.invalid/path then see https://****@y",
        ),
        (
            "postgres://host:5432\nagent bot@node",
            "postgres://****\nagent bot@node",
        ),
        (
            "postgres://db.example.invalid failed for agent bot@node later",
            "postgres://db.example.invalid failed for agent bot@node later",
        ),
        (
            "postgres://host:5432 next https://user:pass@other/x",
            "postgres://****",
        ),
    ];
    let ambiguous = format!("postgres://user:prefix/ss {PASSWORD_TAIL_8205}@db.example.invalid");
    let rendered = map_urls_in_message(&ambiguous, str::to_owned);
    assert_eq!(rendered, "postgres://****@db.example.invalid");
    assert!(
        !rendered.contains(PASSWORD_TAIL_8205),
        "credential tail survived the ruled span"
    );
    // Identity rendering isolates the ruled byte spans from URL-origin formatting.
    for (input, expected) in CASES {
        assert_eq!(
            map_urls_in_message(input, str::to_owned),
            *expected,
            "{input}"
        );
    }
}

#[test]
fn rotation_for_default_is_daily() {
    let cfg = LoggingConfig::default();
    // Rotation enum doesn't impl PartialEq, so format-compare.
    let r = rotation_for(&cfg);
    assert!(format!("{r:?}").to_lowercase().contains("daily"));
}

#[test]
fn rotation_for_hourly() {
    let cfg = LoggingConfig {
        rotation: Some("hourly".to_string()),
        ..Default::default()
    };
    let r = rotation_for(&cfg);
    assert!(format!("{r:?}").to_lowercase().contains("hourly"));
}

#[test]
fn resolve_log_dir_default_under_home() {
    let cfg = LoggingConfig::default();
    let p = resolve_log_dir(&cfg);
    // Default contains the well-known suffix even on bare-min
    // home setups.
    assert!(p.to_string_lossy().contains("ai-memory"));
}

#[test]
fn build_appender_creates_file_under_tmp() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = LoggingConfig {
        enabled: Some(true),
        path: Some(tmp.path().to_string_lossy().into_owned()),
        rotation: Some("never".to_string()),
        ..Default::default()
    };
    let _appender = build_appender(tmp.path(), &cfg).unwrap();
    // The appender lazily creates the log file on first write. Just
    // ensure construction succeeded and the dir is writable.
    assert!(tmp.path().is_dir());
}

#[test]
fn init_file_logging_returns_none_when_disabled() {
    let cfg = LoggingConfig {
        enabled: Some(false),
        ..Default::default()
    };
    let guard = init_file_logging(&cfg).unwrap();
    assert!(guard.is_none());
}

#[cfg(not(feature = "syslog"))]
#[test]
fn syslog_sink_fails_closed_without_feature() {
    // #1765 — selecting the syslog sink in a build WITHOUT `--features
    // syslog` MUST fail closed (not silently fall back to a local file:
    // the operator opted into off-host shipping). Calls the dispatcher
    // directly so it is independent of the AI_MEMORY_LOG_SINK env.
    let cfg = LoggingConfig {
        enabled: Some(true),
        sink: Some("syslog".to_string()),
        syslog_address: Some("logs.example.com:6514".to_string()),
        ..Default::default()
    };
    let err = build_syslog_dispatch(&cfg, &Arc::new(DeliveryStats::default()))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("requires a build with `--features syslog`"),
        "got: {err}"
    );
}

#[cfg(feature = "syslog")]
#[test]
fn syslog_sink_compiled_errors_on_missing_address() {
    // #1765 — with the feature compiled, the syslog branch is wired and
    // fails fast on a misconfigured target (resolve errors BEFORE any
    // global-subscriber install, so the test leaves global state clean).
    let cfg = LoggingConfig {
        enabled: Some(true),
        ..Default::default()
    };
    let err = build_syslog_dispatch(&cfg, &Arc::new(DeliveryStats::default()))
        .unwrap_err()
        .to_string();
    assert!(err.contains("requires a collector address"), "got: {err}");
}

#[test]
fn init_file_logging_returns_guard_when_enabled() {
    // #4090: the pipeline probe is captured through a scoped dispatcher; the
    // process-global callsite-interest cache can starve it in the shared
    // lib binary, so run alone in a child.
    if crate::config::run_env_isolated_child_or_spawn(
        "logging::pipeline_tests::init_file_logging_returns_guard_when_enabled",
    ) {
        return;
    }
    let _env = crate::test_support::env_lock();
    let tmp = tempfile::tempdir().unwrap();
    let cfg = LoggingConfig {
        enabled: Some(true),
        path: Some(tmp.path().to_string_lossy().into_owned()),
        rotation: Some("never".to_string()),
        level: Some("info".to_string()),
        structured: Some(false),
        ..Default::default()
    };
    // #3651 — built, not installed: the pipeline is driven through a
    // scoped dispatcher so no test depends on which one won the global.
    let pipeline = build_log_pipeline(&cfg)
        .unwrap()
        .expect("an enabled file sink builds a pipeline");
    tracing::dispatcher::with_default(pipeline.dispatch(), || {
        tracing::info!(target: "ai_memory", "pipeline-3651-probe");
    });
    let stats = Arc::clone(&pipeline.stats);
    // Dropping the guard flushes the queue and joins the worker.
    pipeline.shutdown();
    assert_eq!(stats.delivered(), 1, "the one event was delivered");
    assert_eq!(stats.write_failures(), 0);
    assert!(stats.last_success_unix_ms().is_some());
    let written: String = std::fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
        .collect();
    assert!(written.contains("pipeline-3651-probe"), "got: {written}");
}

/// #1463 Tier 1 — `sink = "stdout"` selects the stdout non-blocking
/// worker (no log dir created) and still returns a guard. The
/// `is_some()` assertion is independent of any concurrent
/// `AI_MEMORY_LOG_SINK` env value (both sink branches return `Some`),
/// so this is race-free.
#[test]
fn init_file_logging_returns_guard_when_stdout_sink() {
    let _env = crate::test_support::env_lock();
    let cfg = LoggingConfig {
        enabled: Some(true),
        sink: Some("stdout".to_string()),
        structured: Some(true),
        level: Some("info".to_string()),
        ..Default::default()
    };
    let pipeline = build_log_pipeline(&cfg).unwrap();
    assert!(
        pipeline.is_some(),
        "stdout sink must build a pipeline when enabled"
    );
}

#[test]
fn classify_unrecognized_sink_flags_only_bad_values() {
    // Recognized / empty / absent → no warn.
    assert_eq!(classify_unrecognized_sink(Some("file")), None);
    assert_eq!(classify_unrecognized_sink(Some("stdout")), None);
    assert_eq!(classify_unrecognized_sink(Some("  STDOUT ")), None);
    assert_eq!(classify_unrecognized_sink(Some("")), None);
    assert_eq!(classify_unrecognized_sink(Some("   ")), None);
    assert_eq!(classify_unrecognized_sink(None), None);
    // Unrecognized (incl. the not-yet-implemented Tier-2 names) → warn,
    // returning the trimmed offending value.
    assert_eq!(
        classify_unrecognized_sink(Some(" stout ")),
        Some("stout".to_string())
    );
    assert_eq!(
        classify_unrecognized_sink(Some("journald")),
        Some("journald".to_string())
    );
}

#[test]
fn init_file_logging_emits_structured_json_when_configured() {
    // #4090: the pipeline probe is captured through a scoped dispatcher; the
    // process-global callsite-interest cache can starve it in the shared
    // lib binary, so run alone in a child.
    if crate::config::run_env_isolated_child_or_spawn(
        "logging::pipeline_tests::init_file_logging_emits_structured_json_when_configured",
    ) {
        return;
    }
    let _env = crate::test_support::env_lock();
    let tmp = tempfile::tempdir().unwrap();
    let cfg = LoggingConfig {
        enabled: Some(true),
        path: Some(tmp.path().to_string_lossy().into_owned()),
        rotation: Some("never".to_string()),
        level: Some("info".to_string()),
        structured: Some(true),
        ..Default::default()
    };
    let pipeline = build_log_pipeline(&cfg)
        .unwrap()
        .expect("structured branch must build a pipeline");
    tracing::dispatcher::with_default(pipeline.dispatch(), || {
        tracing::info!(target: "ai_memory", "structured-3651-probe");
    });
    pipeline.shutdown();
    let written: String = std::fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
        .collect();
    let line = written.lines().next().expect("one record written");
    let record: serde_json::Value = serde_json::from_str(line).expect("structured = JSON");
    assert_eq!(record["fields"]["message"], "structured-3651-probe");
}

#[test]
fn init_file_logging_accepts_invalid_level_falling_back_to_info() {
    // #1711 — assert the level-parse FALLBACK directly via the pure
    // helper. The garbage directive (`@` is a span-constraint
    // operator with invalid syntax → `try_new` Err) must degrade to
    // the `info` filter. This is decoupled from the process-global
    // subscriber install path: `init_file_logging` always returns
    // `Ok(Some(guard))` whether or not the fallback fires (the
    // `try_init` Err is swallowed), so the old install-based test
    // never actually verified the fallback AND flaked under parallel
    // exec on the incidental dir/install machinery (#1711). This
    // assertion is deterministic and stronger.
    let garbage = level_filter_or_info_fallback("@invalid@directive@");
    let info = level_filter_or_info_fallback("info");
    assert_eq!(
        garbage.to_string(),
        info.to_string(),
        "a malformed directive must fall back to the `info` filter"
    );
    // Not vacuous: a valid, distinct level must NOT collapse to info.
    assert_ne!(
        level_filter_or_info_fallback("debug").to_string(),
        info.to_string(),
        "a valid `debug` level must not equal the info fallback"
    );
}

#[test]
fn init_file_logging_fallback_filter_on_malformed_directive() {
    // #1711 (sibling) — the `<target>=<level>` shape with a garbage
    // level also takes the `EnvFilter::try_new` Err arm and falls
    // back to `info`. Pure-helper assertion (see the sibling test
    // for why this is decoupled from the install path).
    let garbage = level_filter_or_info_fallback("my_target=not_a_level");
    assert_eq!(
        garbage.to_string(),
        level_filter_or_info_fallback("info").to_string(),
        "a malformed `target=level` directive must fall back to info"
    );
}

#[test]
fn rotation_for_minutely() {
    let cfg = LoggingConfig {
        rotation: Some("minutely".to_string()),
        ..Default::default()
    };
    let r = rotation_for(&cfg);
    assert!(format!("{r:?}").to_lowercase().contains("minutely"));
}

#[test]
fn rotation_for_never() {
    let cfg = LoggingConfig {
        rotation: Some("never".to_string()),
        ..Default::default()
    };
    let r = rotation_for(&cfg);
    assert!(format!("{r:?}").to_lowercase().contains("never"));
}

#[test]
fn rotation_for_unknown_falls_back_to_daily() {
    let cfg = LoggingConfig {
        rotation: Some("garbage".to_string()),
        ..Default::default()
    };
    let r = rotation_for(&cfg);
    assert!(format!("{r:?}").to_lowercase().contains("daily"));
}

#[test]
fn build_appender_honours_explicit_filename_prefix() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = LoggingConfig {
        enabled: Some(true),
        path: Some(tmp.path().to_string_lossy().into_owned()),
        rotation: Some("never".to_string()),
        filename_prefix: Some("custom-prefix".to_string()),
        ..Default::default()
    };
    // Constructing succeeds for an alternate prefix.
    let _appender = build_appender(tmp.path(), &cfg).unwrap();
}

#[test]
fn resolve_log_dir_with_override_uses_cli_layer() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = LoggingConfig::default();
    let r = resolve_log_dir_with_override(Some(tmp.path()), &cfg).unwrap();
    assert_eq!(r.path, tmp.path());
    assert_eq!(r.source, log_paths::PathSource::CliFlag);
}

#[cfg(unix)]
#[test]
fn resolve_log_dir_with_override_propagates_world_writable_error() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let bad = tmp.path().join("worldwrite");
    std::fs::create_dir(&bad).unwrap();
    std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o777)).unwrap();
    let cfg = LoggingConfig::default();
    let err = resolve_log_dir_with_override(Some(&bad), &cfg).unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("world-writable"), "got: {msg}");
}

// -----------------------------------------------------------------
// L0.7-2 Tier A — default-cfg pass-through (`enabled = None` ->
// disabled). #3651 retired the "second init returns Some(guard)" pin:
// a duplicate install is now an error, proven in its own process by
// tests/logging_pipeline_3651.rs.
// -----------------------------------------------------------------

#[test]
fn init_file_logging_default_enabled_field_is_off() {
    // LoggingConfig::default() has `enabled: None` -> treated as
    // disabled by unwrap_or(false). Exercises the early-return arm.
    let cfg = LoggingConfig::default();
    let guard = init_file_logging(&cfg).expect("disabled returns Ok(None)");
    assert!(guard.is_none());
}

// -----------------------------------------------------------------
// #3651 — delivery accounting, rate-limited diagnostics, queue loss
// -----------------------------------------------------------------

/// A destination that refuses every write, as a full disk or a closed
/// pipe does.
struct RefusingWriter;

impl Write for RefusingWriter {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::StorageFull, "no space left"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::StorageFull, "no space left"))
    }
}

#[test]
fn failed_writes_are_counted_and_never_reach_the_worker() {
    let stats = Arc::new(DeliveryStats::default());
    let mut tracked = DeliveryTracker {
        inner: RefusingWriter,
        sink: LogSink::File,
        stats: Arc::clone(&stats),
    };
    // `Ok` keeps the worker alive; the loss is in the counters.
    tracked
        .write_all(b"one\n")
        .expect("the worker never sees the error");
    tracked.flush().expect("the worker never sees the error");
    assert_eq!(
        stats.write_failures(),
        2,
        "a failed write and a failed flush"
    );
    assert_eq!(stats.delivered(), 0);
    assert_eq!(stats.last_success_unix_ms(), None);
}

#[test]
fn successful_writes_record_delivery_time() {
    let stats = Arc::new(DeliveryStats::default());
    let mut tracked = DeliveryTracker {
        inner: Vec::new(),
        sink: LogSink::Stdout,
        stats: Arc::clone(&stats),
    };
    tracked.write_all(b"one\n").unwrap();
    tracked.write_all(b"two\n").unwrap();
    assert_eq!(tracked.inner, b"one\ntwo\n");
    assert_eq!(stats.delivered(), 2);
    assert_eq!(stats.write_failures(), 0);
    assert!(stats.last_success_unix_ms().is_some());
}

#[test]
fn failure_diagnostics_are_rate_limited() {
    let stats = DeliveryStats::default();
    let t0 = 1_000_000;
    assert_eq!(
        stats.record_failure(t0),
        Some(0),
        "the first failure reports at once"
    );
    assert_eq!(stats.record_failure(t0 + 1), None);
    assert_eq!(
        stats.record_failure(t0 + SINK_DIAGNOSTIC_INTERVAL_MS - 1),
        None
    );
    assert_eq!(
        stats.record_failure(t0 + SINK_DIAGNOSTIC_INTERVAL_MS),
        Some(2),
        "the next report carries the failures folded since the last one"
    );
    assert_eq!(
        stats.write_failures(),
        4,
        "every failure is counted, reported or not"
    );
}

#[test]
fn failure_diagnostic_names_the_sink_and_the_counter() {
    let err = io::Error::new(io::ErrorKind::ConnectionRefused, "refused");
    let line = sink_failure_diagnostic(LogSink::Syslog, &err, 7);
    assert!(line.contains("syslog log sink"), "got: {line}");
    assert!(line.contains("refused"), "got: {line}");
    assert!(line.contains("7 further failures"), "got: {line}");
    assert!(
        line.contains(crate::metrics::LOG_WRITE_FAILURES_TOTAL),
        "got: {line}"
    );
}

#[test]
fn a_full_queue_is_counted_as_dropped() {
    // A destination that blocks until released stands in for a stalled
    // stdout pipe. With a one-line queue, everything past the line the
    // worker holds and the one queued behind it is dropped.
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    struct Stalled(std::sync::mpsc::Receiver<()>);
    impl Write for Stalled {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            // Ends with an error once the sender is dropped; the
            // DeliveryTracker counts it and the test does not care.
            let _ = self.0.recv();
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let stats = Arc::new(DeliveryStats::default());
    let (mut writer, guard, queue_dropped) =
        tracked_non_blocking(Stalled(release_rx), LogSink::Stdout, stats, 1);
    for _ in 0..10 {
        writer.write_all(b"line\n").unwrap();
    }
    let dropped = queue_dropped.dropped_lines();
    assert!(
        dropped >= 8,
        "expected at least 8 dropped lines, got {dropped}"
    );
    drop(release_tx);
    drop(guard);
}

#[test]
fn status_reports_counters_only_for_an_active_pipeline() {
    let stats = DeliveryStats::default();
    stats.record_success(42);
    let (writer, guard, queue_dropped) = tracked_non_blocking(
        Vec::new(),
        LogSink::File,
        Arc::new(DeliveryStats::default()),
        1,
    );
    let status = LogPipelineStatus::active(LogSink::File, &stats, &queue_dropped);
    assert_eq!(status.state, LogPipelineState::Active);
    assert_eq!(status.sink, Some(LogSink::File));
    assert_eq!(status.records_delivered, Some(1));
    assert_eq!(status.write_failures, Some(0));
    assert_eq!(status.queue_dropped, Some(0));
    assert_eq!(status.last_delivery_unix_ms, Some(42));
    drop(writer);
    drop(guard);
}

#[test]
fn boot_refusal_message_names_the_error_and_the_remedies() {
    let msg = boot_refusal_message(&anyhow::anyhow!("creating log dir /nope"));
    assert!(msg.contains("refusing to start"), "got: {msg}");
    assert!(msg.contains("creating log dir /nope"), "got: {msg}");
    assert!(msg.contains("[logging].enabled = false"), "got: {msg}");
    assert!(msg.contains("ai-memory doctor"), "got: {msg}");
}

// -----------------------------------------------------------------
// L0.7-2 Tier A — error path closures (init_file_logging /
// build_appender / resolve_log_dir fallback).
// -----------------------------------------------------------------

#[cfg(unix)]
#[test]
fn resolve_log_dir_falls_back_to_platform_default_when_world_writable() {
    // Line 98: unwrap_or_else closure on resolve_log_dir error.
    // resolve_log_dir errors when the config path is world-writable;
    // the fallback then picks the platform default.
    use std::os::unix::fs::PermissionsExt;
    let _env = crate::test_support::env_lock();
    let tmp = tempfile::tempdir().unwrap();
    let bad = tmp.path().join("worldwrite");
    std::fs::create_dir(&bad).unwrap();
    std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o777)).unwrap();
    let cfg = LoggingConfig {
        path: Some(bad.to_string_lossy().into_owned()),
        ..Default::default()
    };
    let p = resolve_log_dir(&cfg);
    // Must NOT return the world-writable path; falls back to
    // platform default which contains "ai-memory".
    assert_ne!(p, bad);
    assert!(p.to_string_lossy().contains("ai-memory"));
}

// The two `tracing::debug!`/`tracing::info!` lazy-format closures
// (init_file_logging line 81 inside the `if let Err(e)` arm, plus
// any subscriber-disabled log lines) are unreachable under the
// default subscriber config — `debug!` is filtered out at INFO
// level. The macro short-circuits before invoking the format
// closure, so the closure body's coverage is structurally bound
// by the subscriber level chosen at startup.
// COVERAGE: tracing::debug! lazy-format closure unreachable when
//           subscriber level < DEBUG (default INFO in tests);
//           exercised by operators running with RUST_LOG=debug.
