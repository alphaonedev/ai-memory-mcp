// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for [`super`] (`src/subscriptions/scan_failure.rs`).

use super::*;

#[tokio::test]
async fn retry_after_failure_async_is_bounded_and_recovers_7366() {
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let got: Result<u32, String> =
        retry_after_failure_async(&[Duration::ZERO; 2], "first".to_string(), || {
            let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            async move {
                if n < 2 {
                    Err("boom".to_string())
                } else {
                    Ok(1)
                }
            }
        })
        .await;
    assert_eq!(got, Ok(1));
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let got: Result<u32, String> =
        retry_after_failure_async(&[Duration::ZERO; 2], "first".to_string(), || {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async { Err("down".to_string()) }
        })
        .await;
    assert!(got.is_err());
    // The first failure was already taken by the caller: one retry per pause.
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
}

/// Captures tracing output so a test can assert what an ERROR line carries.
#[derive(Clone, Default)]
struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut g) = self.0.lock() {
            g.extend_from_slice(buf);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn captured<F: FnOnce()>(f: F) -> String {
    let cap = Capture::default();
    let sub = tracing_subscriber::fmt()
        .with_writer(cap.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    tracing::subscriber::with_default(sub, f);
    let bytes = cap.0.lock().map(|g| g.clone()).unwrap_or_default();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[test]
fn double_failure_error_names_the_event_and_never_the_payload_7504() {
    if crate::config::run_env_isolated_child_or_spawn(
        "subscriptions::scan_failure::tests::double_failure_error_names_the_event_and_never_the_payload_7504",
    ) {
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    // The directory does not exist, so the sqlite open fails: both the
    // lookup and its record failed.
    let path = dir.path().join("missing-dir").join("x.db");
    let details = serde_json::json!({"secret": "PAYLOAD-SECRET-7504"});
    let out = captured(|| {
        record_dispatch_scan_failure(
            &path,
            &ScanFailure {
                event: "memory_store",
                memory_id: "mem-7504",
                namespace: "team/ns-7504",
                agent_id: Some("ai:writer"),
                details: Some(&details),
            },
            "sqlite_error",
        );
    });
    let line = out
        .lines()
        .find(|l| l.contains("ERROR"))
        .unwrap_or_default()
        .to_string();
    assert!(
        line.contains("mem-7504"),
        "memory_id on the ERROR line: {line}"
    );
    assert!(
        line.contains("memory_store"),
        "event kind on the ERROR line: {line}"
    );
    assert!(
        line.contains("team/ns-7504"),
        "namespace on the ERROR line: {line}"
    );
    assert!(
        !out.contains("PAYLOAD-SECRET-7504"),
        "the payload must never be logged"
    );
}

#[test]
fn worker_open_failure_is_logged_at_error_with_the_path_7505() {
    if crate::config::run_env_isolated_child_or_spawn(
        "subscriptions::scan_failure::tests::worker_open_failure_is_logged_at_error_with_the_path_7505",
    ) {
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("missing-dir").join("w.db");
    let out = captured(|| {
        assert!(open_for_retry(&path).is_none());
    });
    let line = out
        .lines()
        .find(|l| l.contains("ERROR"))
        .unwrap_or_default()
        .to_string();
    assert!(line.contains("w.db"), "the path on the ERROR line: {line}");
}

#[test]
fn recorder_migrates_a_fresh_database_through_the_open_funnel_7507() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("fresh.db");
    // A file with no schema at all: the raw open this replaced failed
    // with "no such table: subscription_dlq".
    let id = record_scan_failure_first(
        &path,
        &ScanFailure {
            event: "memory_store",
            memory_id: "m",
            namespace: "team/x",
            agent_id: None,
            details: None,
        },
        "sqlite_error",
    );
    assert!(id.is_some(), "the funnel opens and migrates the database");
}

#[test]
fn sqlstate_class_accepts_only_well_formed_codes_7366() {
    assert_eq!(classify_sqlstate(Some("XX000")), "store_sqlstate_XX000");
    assert_eq!(
        classify_sqlstate(Some("bad code!")),
        error_class::STORE_ERROR
    );
    assert_eq!(classify_sqlstate(None), error_class::STORE_ERROR);
}

#[test]
fn visibility_is_attributed_to_the_writer_only_7366() {
    let row = |payload: &str, sub: &str| DlqEntry {
        id: 1,
        subscription_id: sub.to_string(),
        correlation_id: "c".into(),
        event_type: "memory_store".into(),
        payload: payload.to_string(),
        retry_count: 4,
        last_error: String::new(),
        first_failed_at: String::new(),
        last_failed_at: String::new(),
    };
    let mine = row(r#"{"agent_id":"ai:a"}"#, DISPATCH_SCAN_FAILED_SUB_ID);
    assert!(scan_failure_visible_to(&mine, "ai:a"));
    assert!(!scan_failure_visible_to(&mine, "ai:b"));
    assert!(!scan_failure_visible_to(
        &row(r#"{"agent_id":null}"#, DISPATCH_SCAN_FAILED_SUB_ID),
        "ai:a"
    ));
    assert!(!scan_failure_visible_to(
        &row(r#"{"agent_id":"ai:a"}"#, "some-real-sub"),
        "ai:a"
    ));
}
