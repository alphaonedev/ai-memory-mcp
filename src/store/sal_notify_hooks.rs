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

#[cfg(all(feature = "sal", any(test, feature = "test-support")))]
#[doc(hidden)]
pub mod test_api {
    use super::*;

    /// Isolated hook slot for integration tests (`ai_memory::store::sal_notify_hooks_test_api`).
    pub struct NotifyHookSlot(OnceLock<NotifyEventHooks>);

    impl Default for NotifyHookSlot {
        fn default() -> Self {
            Self::new()
        }
    }

    impl NotifyHookSlot {
        #[must_use]
        pub const fn new() -> Self {
            Self(OnceLock::new())
        }

        pub fn register(
            &self,
            on_wake: fn(&AgentNotified<'_>),
            on_sqlite_notify: fn(&rusqlite::Connection, &Path, &AgentNotified<'_>),
        ) {
            register_in(
                &self.0,
                NotifyEventHooks {
                    on_wake,
                    on_sqlite_notify,
                },
            );
        }

        pub fn emit_wake(&self, ev: &AgentNotified<'_>) {
            emit_wake_in(&self.0, ev);
        }

        pub fn emit_sqlite(
            &self,
            conn: &rusqlite::Connection,
            db_path: &Path,
            ev: &AgentNotified<'_>,
        ) {
            emit_sqlite_in(&self.0, conn, db_path, ev);
        }
    }

    #[must_use]
    pub fn has_active_subscription(conn: &rusqlite::Connection) -> bool {
        super::has_active_subscription(conn)
    }
}
