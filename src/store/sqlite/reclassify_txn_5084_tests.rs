// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #5084 (the #2250 class) — `reclassify_memory_kind` reads the current kind,
//! then writes the new kind and appends a signed event. It must open
//! `BEGIN IMMEDIATE`: a DEFERRED read-then-write fails the lock upgrade with
//! `SQLITE_BUSY_SNAPSHOT` (not retried by `busy_timeout`) when a second
//! connection commits between the read and the write. The interloper is fired
//! from a `trace` callback armed on the store's own connection, so the window
//! is hit deterministically (no sleeps); see
//! `crate::storage::txn_immediate_5084_tests` for the harness.

use super::SqliteStore;
use crate::models::{Memory, MemoryKind, Tier};
use crate::store::CallerContext;
use crate::store::MemoryStoreBatchEmbed;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Cross-thread trace hook for `#5084`: `SqliteStore::reclassify_memory_kind`
/// now executes off the Tokio worker thread via `spawn_blocking` (#10749), so
/// a `thread_local!` hook installed on the test thread would not be visible on
/// the blocking worker thread. A `Send` `Mutex` slot preserves exact
/// determinism across threads.
static RECLASSIFY_HOOK_5084: Mutex<Option<Box<dyn FnOnce() + Send>>> = Mutex::new(None);

fn trace_cb_reclassify_5084(sql: &str) {
    let s = sql.trim_start();
    if !["UPDATE", "INSERT", "DELETE", "REPLACE"]
        .iter()
        .any(|p| s.starts_with(p))
    {
        return;
    }
    let hook = RECLASSIFY_HOOK_5084
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some(cb) = hook {
        cb();
    }
}

fn arm_cross_thread_writer_5084(
    conn_a: &mut rusqlite::Connection,
    path: &std::path::Path,
) -> Arc<AtomicBool> {
    let committed = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&committed);
    let path = path.to_path_buf();
    *RECLASSIFY_HOOK_5084
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(move || {
        let Ok(b) = crate::storage::open(&path) else {
            return;
        };
        if b.busy_timeout(Duration::from_millis(150)).is_err() {
            return;
        }
        let ok = crate::storage::insert(&b, &memory(MemoryKind::Observation)).is_ok();
        flag.store(ok, Ordering::SeqCst);
    }));
    conn_a.trace(Some(trace_cb_reclassify_5084));
    committed
}

fn disarm_cross_thread_writer_5084(conn_a: &mut rusqlite::Connection) -> bool {
    conn_a.trace(None);
    RECLASSIFY_HOOK_5084
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
        .is_none()
}

fn memory(kind: MemoryKind) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "reclassify-5084".to_string(),
        title: format!("reclassify-5084 {}", uuid::Uuid::new_v4()),
        content: "body".to_string(),
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        created_at: now.clone(),
        updated_at: now,
        memory_kind: kind,
        ..Memory::default()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn reclassify_memory_kind_is_immediate_5084() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("reclassify-5084.db");
    let store = SqliteStore::open(&path).expect("open store");
    let id = {
        let conn = store.state.lock().await;
        crate::storage::insert(&conn, &memory(MemoryKind::Observation)).expect("seed memory")
    };
    let committed = {
        let mut conn = store.state.lock().await;
        arm_cross_thread_writer_5084(&mut conn, &path)
    };
    let ctx = CallerContext::for_admin("ai:reclassify-5084");
    let out = store
        .reclassify_memory_kind(&ctx, &id, MemoryKind::Decision)
        .await;
    let fired = {
        let mut conn = store.state.lock().await;
        disarm_cross_thread_writer_5084(&mut conn)
    };
    assert!(
        fired,
        "#5084: the interleaving hook never fired (vacuous pass)"
    );
    assert!(
        matches!(out, Ok(true)),
        "#5084: reclassify_memory_kind must open BEGIN IMMEDIATE and not fail the lock \
         upgrade (base returns SQLITE_BUSY_SNAPSHOT): {out:?}"
    );
    assert!(
        !committed.load(Ordering::SeqCst),
        "#5084: a concurrent writer must not commit inside the read-then-write window"
    );
    let events: i64 = {
        let conn = store.state.lock().await;
        conn.query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = 'memory.reclassified'",
            [],
            |r| r.get(0),
        )
        .expect("count events")
    };
    assert_eq!(
        events, 1,
        "the signed event lands atomically with the write"
    );
}
