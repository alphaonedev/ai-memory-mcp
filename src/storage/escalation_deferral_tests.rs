// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

/// #7241 L1 - an anchor handed to a funnel that runs in a raw transaction
/// with no `WriteTxn` frame is dropped; a debug or test build must trip a
/// `debug_assert!` so a new raw-transaction caller cannot under-anchor
/// silently (ERRORS-19).
#[test]
fn frameless_raw_transaction_anchor_drop_trips_debug_assert_7241() {
    /// Head sequence of the pending watermark the funnel hands over.
    const HEAD_SEQUENCE: i64 = 64;
    let conn = rusqlite::Connection::open_in_memory().expect("open in-memory");
    conn.execute_batch("BEGIN").expect("raw transaction");
    let anchor = crate::governance::audit::PendingAuditAnchor::watermark(
        HEAD_SEQUENCE,
        "head-hash",
        "db-id",
    );
    let before = super::frameless_anchor_drop_count();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        super::defer_audit_anchor(&conn, anchor);
    }));
    if cfg!(debug_assertions) {
        let payload = outcome.expect_err("debug build must trip the assertion");
        let message = payload
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        assert!(
            message.contains("no WriteTxn frame"),
            "panic text: {message}"
        );
    } else {
        assert!(outcome.is_ok(), "release build must not panic");
    }
    assert_eq!(
        super::frameless_anchor_drop_count(),
        before + 1,
        "the frameless drop must be counted (#7281)"
    );
}

/// Vote item 5(a) — a leaked `WriteTxn` whose frame still holds a deferred
/// escalation is detected when the next transaction opens on the database.
#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "stale escalation frame")]
fn leaked_frame_with_intents_is_detected_on_next_open() {
    let dir = tempfile::Builder::new()
        .prefix("issue-4116-leak-")
        .tempdir()
        .expect("tempdir");
    let path = dir.path().join("ai-memory.db");
    let a = crate::db::open(&path).expect("open a");
    let b = crate::db::open(&path).expect("open b");
    let leaked = super::super::connection::WriteTxn::begin(&a).expect("begin a");
    let intent = super::DeferredEscalation {
        pending_id: "leak-4116".to_string(),
        action: crate::models::GovernedAction::Store,
        namespace: "gov4116/leak".to_string(),
        memory_id: None,
        requested_by: "ai:worker".to_string(),
        rule_id: "R-leak".to_string(),
        payload: serde_json::json!({}),
    };
    assert!(super::defer_to_open_txn(a.path(), intent).is_ok());
    std::mem::forget(leaked);
    // BEGIN IMMEDIATE holds the write lock; release connection `a` so `b` can
    // open. The leaked frame stays in the thread-local frame stack (matched
    // by db path), so the expected panic still fires.
    drop(a);
    let _next = super::super::connection::WriteTxn::begin(&b).expect("begin b");
}

/// #4116 F1 — the thread-exit leak report is an ERROR line on stderr and
/// never aborts the process. The child leaks a frame on a thread that then
/// logs through the product's global fmt subscriber (registering the fmt
/// layer's thread-local buffer AFTER the frame stack, so it is destroyed
/// first); `tracing::error!` from `Frames::drop` used to panic there and
/// abort (SIGABRT, "thread local panicked on drop").
#[test]
fn issue_4116_thread_exit_leak_is_reported_on_stderr_and_does_not_abort() {
    const ROLE: &str = "AI_MEMORY_TEST_4116_THREAD_EXIT_LEAK";
    const PATH: &str = "storage::escalation_deferral::tests::issue_4116_thread_exit_leak_is_reported_on_stderr_and_does_not_abort";
    if std::env::var(ROLE).as_deref() != Ok("child") {
        let sandbox = crate::test_support::TestSandbox::new();
        let out = crate::test_support::SandboxedTestChild::new(
            "escalation_deferral::issue_4116_thread_exit_leak",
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
            "child must exit 0, got {:?}\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
            out.status
        );
        assert!(
            stdout.contains("1 passed") && !stdout.contains("0 passed"),
            "child did not run:\n{stdout}"
        );
        assert!(
            stderr.contains("ERROR #4116: thread exited with 1 unreported deferred escalation(s) in 1 unsettled escalation frame(s)"),
            "the leak ERROR line must be on stderr:\n{stderr}"
        );
        assert!(
            !stderr.contains("fatal runtime error"),
            "must not abort:\n{stderr}"
        );
        return;
    }
    crate::logging::init_console_tracing(&[]);
    std::thread::spawn(|| {
        let dir = tempfile::Builder::new()
            .prefix("issue-4116-exit-")
            .tempdir()
            .expect("tempdir");
        let conn = crate::db::open(&dir.path().join("ai-memory.db")).expect("open");
        let leaked = super::super::connection::WriteTxn::begin(&conn).expect("begin");
        let intent = super::DeferredEscalation {
            pending_id: "exit-4116".to_string(),
            action: crate::models::GovernedAction::Store,
            namespace: "gov4116/exit".to_string(),
            memory_id: None,
            requested_by: "ai:worker".to_string(),
            rule_id: "R-exit".to_string(),
            payload: serde_json::json!({}),
        };
        assert!(super::defer_to_open_txn(conn.path(), intent).is_ok());
        std::mem::forget(leaked);
        // Registers the fmt layer's thread-local buffer after the frames.
        tracing::error!("issue 4116 probe: log after the leak");
    })
    .join()
    .expect("leaking thread must not abort or panic");
}
