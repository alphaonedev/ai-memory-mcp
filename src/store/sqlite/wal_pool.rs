// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10749 — bounded read-only WAL connection pool for [`super::SqliteStore`].
//!
//! Keeps all read-side SQLite queries off the single writer mutex and off the
//! Tokio async worker threads (via `tokio::task::spawn_blocking` in
//! [`super::SqliteStore::with_read`]). Each slot holds an independent
//! `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON` connection opened through
//! [`crate::db::open_read_only`] (which applies the active SQLCipher key,
//! `busy_timeout`, `mmap_size`, and `synchronous` pragmas).
//!
//! No background OS threads are spawned; every connection closes cleanly on
//! `Drop` once the store and any in-flight blocking closures complete.

use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Default number of read-only WAL connections opened per file-backed
/// [`super::SqliteStore`]. Bounded to keep per-store FD usage modest across
/// multi-store test suites while allowing concurrent WAL reads to execute in
/// parallel alongside the single writer.
pub(super) const DEFAULT_WAL_READ_POOL_SIZE: usize = 4;

/// Fixed-size pool of read-only SQLite connections to one WAL database.
///
/// Checkout uses a round-robin `try_lock` scan across all slots so an
/// uncontended reader is acquired immediately; only when every slot is busy
/// does a caller block on its round-robin-assigned slot. Poisoned slot mutexes
/// are recovered via [`std::sync::PoisonError::into_inner`] so a panic in one
/// reader closure cannot permanently wedge the pool.
pub(super) struct SqliteReadPool {
    slots: Vec<Mutex<rusqlite::Connection>>,
    rr: AtomicUsize,
}

impl SqliteReadPool {
    /// Open `size.max(1)` read-only connections against the already-migrated
    /// database at `path`.
    ///
    /// # Errors
    ///
    /// Propagates any [`crate::db::open_read_only`] failure (open error,
    /// SQLCipher key mismatch, PRAGMA failure).
    pub(super) fn open(path: &Path, size: usize) -> anyhow::Result<Self> {
        let count = size.max(1);
        let mut slots = Vec::with_capacity(count);
        for _ in 0..count {
            slots.push(Mutex::new(crate::db::open_read_only(path)?));
        }
        Ok(Self {
            slots,
            rr: AtomicUsize::new(0),
        })
    }

    /// Execute `op` against an available read-only connection.
    pub(super) fn with_conn<T>(&self, op: impl FnOnce(&rusqlite::Connection) -> T) -> T {
        let n = self.slots.len();
        let start = self.rr.fetch_add(1, Ordering::Relaxed) % n;
        for offset in 0..n {
            let idx = (start + offset) % n;
            if let Ok(guard) = self.slots[idx].try_lock() {
                return op(&guard);
            }
        }
        let guard = self.slots[start]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        op(&guard)
    }

    /// Number of read-only connections held by this pool.
    #[must_use]
    pub(super) fn size(&self) -> usize {
        self.slots.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn wal_read_pool_enforces_query_only_and_parallel_readers_10749() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("temp db");
        let writer = crate::db::open(tmp.path()).expect("open writer");
        let pool = Arc::new(SqliteReadPool::open(tmp.path(), 4).expect("open wal read pool"));
        assert_eq!(pool.size(), 4);

        // Every reader slot must enforce PRAGMA query_only = ON.
        let query_only: i64 = pool.with_conn(|conn| {
            conn.query_row("PRAGMA query_only", [], |r| r.get(0))
                .expect("read query_only")
        });
        assert_eq!(query_only, 1, "WAL pool reader must have query_only = ON");

        let write_refused = pool.with_conn(|conn| {
            conn.execute(
                "INSERT INTO memories \
                 (id, tier, namespace, title, content, tags, priority, confidence, \
                  source, access_count, created_at, updated_at, metadata, reflection_depth) \
                 VALUES ('ro-deny', 'mid', 'ns', 't', 'c', '[]', 5, 1.0, 's', 0, \
                         '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '{}', 0)",
                [],
            )
        });
        assert!(
            write_refused.is_err(),
            "WAL pool reader must refuse writes (query_only = ON)"
        );

        // Hold an active write transaction on the writer connection while two
        // concurrent pool readers rendezvous at a Barrier(2): proves both run
        // genuinely in parallel on distinct WAL reader connections without
        // blocking on the writer.
        let txn =
            crate::storage::connection::WriteTxn::begin(&writer).expect("begin immediate txn");
        let barrier = Arc::new(Barrier::new(2));
        let p1 = Arc::clone(&pool);
        let b1 = Arc::clone(&barrier);
        let t1 = std::thread::spawn(move || {
            p1.with_conn(|conn| {
                let n: i64 = conn
                    .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                    .expect("count 1");
                b1.wait();
                n
            })
        });
        let p2 = Arc::clone(&pool);
        let b2 = Arc::clone(&barrier);
        let t2 = std::thread::spawn(move || {
            p2.with_conn(|conn| {
                let n: i64 = conn
                    .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                    .expect("count 2");
                b2.wait();
                n
            })
        });
        assert_eq!(t1.join().expect("reader 1"), 0);
        assert_eq!(t2.join().expect("reader 2"), 0);
        txn.commit().expect("commit txn");
    }
}
