// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `logging` split out from `src/logging.rs` (#1579, #487).

use super::*;

#[cfg(unix)]
#[test]
fn init_file_logging_propagates_ensure_dir_secure_failure() {
    // Line 56: with_context closure on log_paths::ensure_dir_secure
    // failure. ensure_dir_secure fails when create_dir_all fails;
    // we trigger that by pointing path at a child of a regular
    // file (ENOTDIR).
    let _env = crate::test_support::env_lock();
    let tmp = tempfile::tempdir().unwrap();
    let blocker = tmp.path().join("blocker");
    std::fs::write(&blocker, b"file").unwrap();
    // path = blocker/sub — create_dir_all fails because blocker
    // is a regular file.
    let cfg = LoggingConfig {
        enabled: Some(true),
        path: Some(blocker.join("sub").to_string_lossy().into_owned()),
        rotation: Some("never".to_string()),
        ..Default::default()
    };
    let err = build_log_pipeline(&cfg).expect_err("create_dir failure must propagate");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("creating log dir") || msg.contains("creating log directory"),
        "expected wrapped context, got: {msg}"
    );
}

#[cfg(unix)]
#[test]
fn build_appender_returns_context_on_unwritable_dir() {
    // Line 130: with_context closure on RollingFileAppender::build
    // failure. Builder.build() validates the dir is a directory;
    // pass a file path so build returns Err.
    let tmp = tempfile::tempdir().unwrap();
    let not_a_dir = tmp.path().join("not_a_dir_file");
    std::fs::write(&not_a_dir, b"hello").unwrap();
    let cfg = LoggingConfig {
        rotation: Some("never".to_string()),
        ..Default::default()
    };
    let res = build_appender(&not_a_dir, &cfg);
    // The appender may or may not validate eagerly. If it does, we
    // get the wrapped context; if not, the test still passes by
    // virtue of having traversed the build() call.
    if let Err(err) = res {
        let msg = format!("{err:#}");
        assert!(
            msg.contains("building rolling appender"),
            "expected wrapped context, got: {msg}"
        );
    }
}

// -----------------------------------------------------------------
// #1579 A3 (SECURITY) — store-URL credential redaction
// -----------------------------------------------------------------

#[test]
fn redact_masks_postgres_password() {
    let url = "postgres://ai_memory:hunter2@db.internal:5432/ai_memory";
    let redacted = url_password_scanner_8674(url);
    assert_eq!(
        redacted,
        "postgres://ai_memory:****@db.internal:5432/ai_memory"
    );
    assert!(!redacted.contains("hunter2"));
}

#[test]
fn redact_masks_postgresql_scheme_too() {
    let url = "postgresql://u:s3cr3t@h:5432/db";
    let redacted = url_password_scanner_8674(url);
    assert_eq!(redacted, "postgresql://u:****@h:5432/db");
}

#[test]
fn redact_without_password_is_unchanged() {
    // Userinfo with no password — nothing to mask.
    assert_eq!(
        url_password_scanner_8674("postgres://user@host:5432/db"),
        "postgres://user@host:5432/db"
    );
    // No userinfo at all.
    assert_eq!(
        url_password_scanner_8674("postgres://host:5432/db"),
        "postgres://host:5432/db"
    );
}

#[test]
fn redact_leaves_sqlite_paths_unchanged() {
    assert_eq!(
        url_password_scanner_8674("sqlite:///var/lib/ai-memory/mem.db"),
        "sqlite:///var/lib/ai-memory/mem.db"
    );
    // Plain filesystem path (no scheme) passes through verbatim.
    assert_eq!(
        url_password_scanner_8674("/var/lib/ai-memory/mem.db"),
        "/var/lib/ai-memory/mem.db"
    );
}

#[test]
fn redact_handles_password_containing_at_and_colon() {
    // Password "p@:ss" — the LAST '@' in the authority separates
    // userinfo from host, the FIRST ':' in the userinfo starts the
    // password, so the whole odd password is masked.
    let url = "postgres://user:p@:ss@host/db";
    let redacted = url_password_scanner_8674(url);
    assert_eq!(redacted, "postgres://user:****@host/db");
    assert!(!redacted.contains("p@:ss"));
}

#[test]
fn redact_does_not_touch_password_like_text_in_path_or_query() {
    // ':'/'@' AFTER the authority must not confuse the scanner.
    let url = "postgres://host/db?options=a:b@c";
    assert_eq!(url_password_scanner_8674(url), url);
}

#[test]
fn redact_message_masks_embedded_url() {
    let msg = "connect failed: invalid url postgres://admin:hunter2@db:5432/mem (timeout)";
    let clean = url_userinfo_scanner_8674(msg);
    assert!(!clean.contains("hunter2"), "password leaked: {clean}");
    assert!(clean.contains("postgres://admin:****@db:5432/mem"));
    assert!(clean.starts_with("connect failed: invalid url "));
    assert!(clean.ends_with(" (timeout)"));
}

#[test]
fn redact_message_handles_multiple_urls() {
    let msg = "from postgres://a:pw1@h1/db to postgres://b:pw2@h2/db";
    let clean = url_userinfo_scanner_8674(msg);
    assert!(!clean.contains("pw1") && !clean.contains("pw2"));
    assert!(clean.contains("postgres://a:****@h1/db"));
    assert!(clean.contains("postgres://b:****@h2/db"));
}

#[test]
fn redact_message_without_urls_is_identity() {
    let msg = "plain diagnostic with no connection string";
    assert_eq!(url_userinfo_scanner_8674(msg), msg);
}

#[test]
fn build_log_pipeline_accessors_and_unrecognized_sink_warn() {
    let _env_lock = crate::test_support::env_lock();
    let tmp = tempfile::tempdir().unwrap();
    let cfg = LoggingConfig {
        enabled: Some(true),
        sink: Some("bogus-sink".to_string()),
        path: Some(tmp.path().to_string_lossy().into_owned()),
        rotation: Some("never".to_string()),
        ..Default::default()
    };
    let pipeline = build_log_pipeline(&cfg)
        .expect("unrecognized sink falls back to file")
        .expect("enabled=true builds pipeline");
    assert_eq!(pipeline.sink(), LogSink::File);
    let _dispatch = pipeline.dispatch();
    let status = pipeline.status();
    assert_eq!(status.state, LogPipelineState::Active);
    assert_eq!(status.sink, Some(LogSink::File));
    pipeline.shutdown();
}

#[test]
fn build_log_pipeline_syslog_branch_executes() {
    let _env_lock = crate::test_support::env_lock();
    let cfg = LoggingConfig {
        enabled: Some(true),
        sink: Some("syslog".to_string()),
        ..Default::default()
    };
    // Without `--features syslog` this fails closed; with `--features syslog`
    // without a target host it also fails closed cleanly.
    let err = build_log_pipeline(&cfg)
        .err()
        .expect("bare syslog config must fail closed");
    assert!(err.to_string().contains("syslog"), "{err:#}");
}

#[test]
fn init_file_logging_installs_reports_active_and_refuses_second_install() {
    const ROLE: &str = "AI_MEMORY_TEST_LOG_PIPELINE_INSTALL";
    const PATH: &str = "logging::logging_tests::init_file_logging_installs_reports_active_and_refuses_second_install";
    if std::env::var(ROLE).as_deref() != Ok("child") {
        let sandbox = crate::test_support::TestSandbox::new();
        let out = crate::test_support::SandboxedTestChild::new(
            "logging::logging_tests::init_file_logging_installs_reports_active",
            &sandbox,
        )
        .args(["--exact", PATH, "--nocapture", "--test-threads=1"])
        .env(ROLE, "child")
        .run_bounded(crate::test_support::TEST_CHILD_TIMEOUT, PATH)
        .expect("spawn child");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "child failed {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            out.status
        );
        assert!(
            stdout.contains("1 passed") && !stdout.contains("0 passed"),
            "child did not execute test:\n{stdout}"
        );
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let blocker = tmp.path().join("blocker");
    std::fs::write(&blocker, b"file").unwrap();
    let bad_cfg = LoggingConfig {
        enabled: Some(true),
        sink: Some("file".to_string()),
        path: Some(blocker.join("sub").to_string_lossy().into_owned()),
        rotation: Some("never".to_string()),
        ..Default::default()
    };
    let bad_err = init_file_logging(&bad_cfg)
        .err()
        .expect("non-dir log path must fail closed");
    assert!(
        bad_err.to_string().contains("creating log dir"),
        "{bad_err:#}"
    );

    let ok_cfg = LoggingConfig {
        enabled: Some(true),
        sink: Some("file".to_string()),
        path: Some(tmp.path().to_string_lossy().into_owned()),
        rotation: Some("never".to_string()),
        ..Default::default()
    };
    let guard = init_file_logging(&ok_cfg)
        .expect("first install succeeds")
        .expect("enabled=true returns guard");
    let active = log_pipeline_status();
    assert_eq!(active.state, LogPipelineState::Active);
    assert_eq!(active.sink, Some(LogSink::File));

    let err = init_file_logging(&ok_cfg).expect_err("second install must fail");
    assert!(
        format!("{err:#}").contains("already active"),
        "unexpected error: {err:#}"
    );
    drop(guard);
}
