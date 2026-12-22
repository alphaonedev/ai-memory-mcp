// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Relocated from `ai_memory::store::sal_notify_hooks` (#10749 Phase 3C A13).

use std::path::Path;

use ai_memory::models::agent_notified::AgentNotified;
use ai_memory::store::sal_notify_hooks_test_api::{NotifyHookSlot, has_active_subscription};

fn sample_event(row_id: &'static str) -> AgentNotified<'static> {
    AgentNotified {
        recipient_agent_id: "bob",
        sender_agent_id: "alice",
        inbox_row_id: row_id,
        namespace: "_inbox/bob",
        content: "secret-body-canary-must-not-appear",
    }
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        String::new()
    }
}

fn first_wake(ev: &AgentNotified<'_>) {
    assert_ne!(ev.inbox_row_id, "probe-first-wake", "first_wake_dispatched");
}

fn first_sqlite(conn: &rusqlite::Connection, _path: &Path, ev: &AgentNotified<'_>) {
    let _ = conn.execute(
        "INSERT INTO hook_log (tag, row_id) VALUES ('first', ?1)",
        [ev.inbox_row_id],
    );
}

fn second_wake(ev: &AgentNotified<'_>) {
    assert_ne!(
        ev.inbox_row_id, "probe-second-wake",
        "second_wake_dispatched"
    );
}

fn second_sqlite(conn: &rusqlite::Connection, _path: &Path, ev: &AgentNotified<'_>) {
    let _ = conn.execute(
        "INSERT INTO hook_log (tag, row_id) VALUES ('second', ?1)",
        [ev.inbox_row_id],
    );
}

#[test]
fn unset_slot_is_noop_and_first_writer_wins() {
    let slot = NotifyHookSlot::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let conn = ai_memory::storage::open_unmigrated(&dir.path().join("hook-log.db"))
        .expect("armed unmigrated sqlite");
    conn.execute(
        "CREATE TABLE hook_log (tag TEXT NOT NULL, row_id TEXT NOT NULL)",
        [],
    )
    .expect("create hook_log");
    let path = Path::new(":memory:");

    // Unset: clean no-op on both hooks (does not panic or insert).
    slot.emit_wake(&sample_event("probe-first-wake"));
    slot.emit_sqlite(&conn, path, &sample_event("row-0"));
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM hook_log", [], |r| r.get(0))
        .expect("count");
    assert_eq!(count, 0);

    // First registration takes effect.
    slot.register(first_wake, first_sqlite);
    let wake_err = std::panic::catch_unwind(|| {
        slot.emit_wake(&sample_event("probe-first-wake"));
    })
    .expect_err("first_wake must be dispatched");
    assert!(
        panic_message(wake_err.as_ref()).contains("first_wake_dispatched"),
        "expected first_wake_dispatched sentinel"
    );
    slot.emit_sqlite(&conn, path, &sample_event("row-1"));

    // Second registration is ignored (first-writer-wins immutability).
    slot.register(second_wake, second_sqlite);
    slot.emit_wake(&sample_event("probe-second-wake"));
    let wake_still_first = std::panic::catch_unwind(|| {
        slot.emit_wake(&sample_event("probe-first-wake"));
    })
    .expect_err("first_wake must remain installed after second register");
    assert!(
        panic_message(wake_still_first.as_ref()).contains("first_wake_dispatched"),
        "expected first_wake_dispatched sentinel after second register"
    );
    slot.emit_sqlite(&conn, path, &sample_event("row-2"));

    let mut stmt = conn
        .prepare("SELECT tag, row_id FROM hook_log ORDER BY rowid")
        .expect("prepare");
    let rows: Vec<(String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect();
    assert_eq!(
        rows,
        vec![
            ("first".to_string(), "row-1".to_string()),
            ("first".to_string(), "row-2".to_string()),
        ]
    );
}

#[test]
fn unset_slot_warns_metadata_only_when_subscriptions_active() {
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct BufWriter(Arc<Mutex<Vec<u8>>>);

    if crate::sandboxed_child::run_env_isolated_child_or_spawn(
        "sal_notify_hooks_tests::unset_slot_warns_metadata_only_when_subscriptions_active",
    ) {
        return;
    }
    impl std::io::Write for BufWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufWriter {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    let slot = NotifyHookSlot::new();
    let path = Path::new(":memory:");
    let ev = sample_event("row-unset-warn");

    // Missing subscriptions table: probe is false, emits nothing.
    let bare_dir = tempfile::tempdir().expect("tempdir");
    let bare = ai_memory::storage::open_unmigrated(&bare_dir.path().join("bare.db"))
        .expect("armed bare sqlite");
    assert!(!has_active_subscription(&bare));

    // Real schema with 0 active subscriptions: probe is false, emits nothing.
    let conn = ai_memory::db::open(path).expect("open in-memory db");
    assert!(!has_active_subscription(&conn));

    let buf = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(BufWriter(Arc::clone(&buf)))
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        slot.emit_sqlite(&bare, path, &ev);
        slot.emit_sqlite(&conn, path, &ev);
    });
    let empty_out = String::from_utf8(
        buf.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone(),
    )
    .expect("utf8");
    assert!(
        empty_out.is_empty(),
        "expected no warn with 0 subscriptions"
    );

    // Insert an active subscription row: probe is true, emits metadata-only warn.
    conn.execute(
        "INSERT INTO subscriptions (id, url, events, created_at) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![
            "sub-1",
            "https://example.invalid/hook",
            "agent_notified",
            "2026-12-20T00:00:00Z"
        ],
    )
    .expect("insert subscription");
    assert!(has_active_subscription(&conn));

    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(BufWriter(Arc::clone(&buf)))
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        slot.emit_sqlite(&conn, path, &ev);
    });
    let warn_out = String::from_utf8(
        buf.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone(),
    )
    .expect("utf8");
    assert!(
        warn_out.contains("row-unset-warn") && warn_out.contains("_inbox/bob"),
        "warn must include inbox_row_id and namespace"
    );
    assert!(
        !warn_out.contains("secret-body-canary"),
        "warn must never leak notification body content"
    );
}
