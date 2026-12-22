// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 process hook slot for `agent_notified` wake and SQLite webhook fan-out
//! (#3465 / #10749).
//!
//! Installed once (first-writer-wins) by
//! `crate::write_events::ensure_store_notify_hooks_installed` from daemon/MCP
//! boot, wake-bus subscription, webhook subscription registration, and the
//! HTTP notify handler so `store` (L3) dispatches wakes and SQLite webhook
//! fan-out without an upward edge to `write_events` (L4).

use std::path::Path;
use std::sync::OnceLock;

use crate::models::agent_notified::AgentNotified;

/// Function-pointer bundle installed by `write_events` (L4) into the L3 store
/// hook slot. Strictly `pub(crate)` so external callers cannot inject callbacks.
#[derive(Clone, Copy)]
pub(crate) struct NotifyEventHooks {
    pub(crate) on_wake: fn(&AgentNotified<'_>),
    pub(crate) on_sqlite_notify: fn(&rusqlite::Connection, &Path, &AgentNotified<'_>),
}

static NOTIFY_EVENT_HOOKS: OnceLock<NotifyEventHooks> = OnceLock::new();

fn register_in(slot: &OnceLock<NotifyEventHooks>, hooks: NotifyEventHooks) {
    let _ = slot.set(hooks);
}

fn emit_wake_in(slot: &OnceLock<NotifyEventHooks>, ev: &AgentNotified<'_>) {
    if let Some(hooks) = slot.get() {
        (hooks.on_wake)(ev);
    }
}

fn has_active_subscription(conn: &rusqlite::Connection) -> bool {
    use rusqlite::OptionalExtension as _;
    conn.query_row("SELECT 1 FROM subscriptions LIMIT 1", [], |r| {
        r.get::<_, i64>(0)
    })
    .optional()
    .ok()
    .flatten()
    .is_some()
}

fn emit_sqlite_in(
    slot: &OnceLock<NotifyEventHooks>,
    conn: &rusqlite::Connection,
    db_path: &Path,
    ev: &AgentNotified<'_>,
) {
    if let Some(hooks) = slot.get() {
        (hooks.on_sqlite_notify)(conn, db_path, ev);
    } else if has_active_subscription(conn) {
        const M_UNSET: &str = "sal_notify_hooks unset with active subscriptions; call write_events::init_store_notify_hooks()";
        let (inbox_row_id, namespace) = (ev.inbox_row_id, ev.namespace);
        tracing::warn!(inbox_row_id, namespace, "{M_UNSET}");
    }
}

/// Register the L4 `write_events` notify callbacks (first-writer-wins).
pub(crate) fn register_notify_event_hooks(hooks: NotifyEventHooks) {
    ai_memory_sal::sal_hooks::register_notify_wake_hook(hooks.on_wake);
    register_in(&NOTIFY_EVENT_HOOKS, hooks);
}

/// Emit the low-latency `agent_notified` wake via the installed L4 hook
/// (no-op if no listener/server has registered hooks).
pub(crate) fn emit_agent_notified_wake(ev: &AgentNotified<'_>) {
    ai_memory_sal::sal_hooks::emit_agent_notified_wake(ev);
}

/// Emit the SQLite `agent_notified` wake + webhook fan-out via the installed
/// L4 hook (warns with metadata only if active subscriptions exist while unset).
pub(crate) fn emit_agent_notified_sqlite(
    conn: &rusqlite::Connection,
    db_path: &Path,
    ev: &AgentNotified<'_>,
) {
    emit_sqlite_in(&NOTIFY_EVENT_HOOKS, conn, db_path, ev);
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NotifyHookSlot(OnceLock<NotifyEventHooks>);

    impl NotifyHookSlot {
        const fn new() -> Self {
            Self(OnceLock::new())
        }
    }

    fn sample_event(row_id: &'static str) -> AgentNotified<'static> {
        AgentNotified {
            recipient_agent_id: "bob",
            sender_agent_id: "alice",
            inbox_row_id: row_id,
            namespace: "_inbox/bob",
            content: "secret-body-canary-must-not-appear",
        }
    }

    fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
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
        let conn = crate::storage::open_unmigrated(&dir.path().join("hook-log.db"))
            .expect("armed unmigrated sqlite");
        conn.execute(
            "CREATE TABLE hook_log (tag TEXT NOT NULL, row_id TEXT NOT NULL)",
            [],
        )
        .expect("create hook_log");
        let path = Path::new(":memory:");

        // Unset: clean no-op on both hooks (does not panic or insert).
        emit_wake_in(&slot.0, &sample_event("probe-first-wake"));
        emit_sqlite_in(&slot.0, &conn, path, &sample_event("row-0"));
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM hook_log", [], |r| r.get(0))
            .expect("count");
        assert_eq!(count, 0);

        // First registration takes effect.
        register_in(
            &slot.0,
            NotifyEventHooks {
                on_wake: first_wake,
                on_sqlite_notify: first_sqlite,
            },
        );
        let wake_err = std::panic::catch_unwind(|| {
            emit_wake_in(&slot.0, &sample_event("probe-first-wake"));
        })
        .expect_err("first_wake must be dispatched");
        assert!(
            panic_message(wake_err).contains("first_wake_dispatched"),
            "expected first_wake_dispatched sentinel"
        );
        emit_sqlite_in(&slot.0, &conn, path, &sample_event("row-1"));

        // Second registration is ignored (first-writer-wins immutability).
        register_in(
            &slot.0,
            NotifyEventHooks {
                on_wake: second_wake,
                on_sqlite_notify: second_sqlite,
            },
        );
        emit_wake_in(&slot.0, &sample_event("probe-second-wake"));
        let wake_still_first = std::panic::catch_unwind(|| {
            emit_wake_in(&slot.0, &sample_event("probe-first-wake"));
        })
        .expect_err("first_wake must remain installed after second register");
        assert!(
            panic_message(wake_still_first).contains("first_wake_dispatched"),
            "expected first_wake_dispatched sentinel after second register"
        );
        emit_sqlite_in(&slot.0, &conn, path, &sample_event("row-2"));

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
        if crate::config::run_env_isolated_child_or_spawn(
            "store::sal_notify_hooks::tests::unset_slot_warns_metadata_only_when_subscriptions_active",
        ) {
            return;
        }
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct BufWriter(Arc<Mutex<Vec<u8>>>);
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
        let bare = crate::storage::open_unmigrated(&bare_dir.path().join("bare.db"))
            .expect("armed bare sqlite");
        assert!(!has_active_subscription(&bare));

        // Real schema with 0 active subscriptions: probe is false, emits nothing.
        let conn = crate::db::open(path).expect("open in-memory db");
        assert!(!has_active_subscription(&conn));

        let buf = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(BufWriter(Arc::clone(&buf)))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            emit_sqlite_in(&slot.0, &bare, path, &ev);
            emit_sqlite_in(&slot.0, &conn, path, &ev);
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
            emit_sqlite_in(&slot.0, &conn, path, &ev);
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
}
