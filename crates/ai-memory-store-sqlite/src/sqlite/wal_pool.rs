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

/// RAII post-op sweep (OWNERSHIP-24, OWNERSHIP-25): guarantees every reader
/// returns to autocommit mode after `op` completes or unwinds so no unclosed
/// read transaction can pin WAL truncation (#10830 SRE-P0-1 sibling).
struct AutocommitSweepGuard<'a>(&'a rusqlite::Connection);

impl Drop for AutocommitSweepGuard<'_> {
    fn drop(&mut self) {
        let _ = crate::storage::connection::ensure_autocommit(self.0);
    }
}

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
    ///
    /// Poisoned slot mutexes are recovered cleanly in BOTH the `try_lock` ring
    /// scan and the blocking fallback (`clear_poison()` + `ensure_autocommit`
    /// sweep), and an RAII guard runs `ensure_autocommit` post-op so a reader
    /// closure can neither permanently sideline a pool slot nor leave an open
    /// read snapshot behind.
    pub(super) fn with_conn<T>(&self, op: impl FnOnce(&rusqlite::Connection) -> T) -> T {
        let n = self.slots.len();
        let start = self.rr.fetch_add(1, Ordering::Relaxed) % n;
        for offset in 0..n {
            let idx = (start + offset) % n;
            match self.slots[idx].try_lock() {
                Ok(guard) => {
                    let _sweep = AutocommitSweepGuard(&guard);
                    return op(&guard);
                }
                Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                    let guard = poisoned.into_inner();
                    self.slots[idx].clear_poison();
                    let _ = crate::storage::connection::ensure_autocommit(&guard);
                    let _sweep = AutocommitSweepGuard(&guard);
                    return op(&guard);
                }
                Err(std::sync::TryLockError::WouldBlock) => {}
            }
        }
        let guard = match self.slots[start].lock() {
            Ok(g) => g,
            Err(poisoned) => {
                let g = poisoned.into_inner();
                self.slots[start].clear_poison();
                let _ = crate::storage::connection::ensure_autocommit(&g);
                g
            }
        };
        let _sweep = AutocommitSweepGuard(&guard);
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
            matches!(
                write_refused,
                Err(rusqlite::Error::SqliteFailure(err, _))
                    if err.code == rusqlite::ErrorCode::ReadOnly
            ),
            "WAL pool reader must refuse writes with ErrorCode::ReadOnly, got: {write_refused:?}"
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

    #[test]
    fn wal_read_pool_recovers_and_clears_poisoned_slot_10749() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("temp db");
        let _writer = crate::db::open(tmp.path()).expect("open writer");
        let pool = SqliteReadPool::open(tmp.path(), 1).expect("open 1-slot wal read pool");

        // Poison the single slot while holding an open read transaction.
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pool.with_conn(|conn| {
                conn.execute_batch("BEGIN DEFERRED")
                    .expect("begin read txn");
                assert!(!conn.is_autocommit(), "read txn must be open before panic");
                panic!("simulated reader panic");
            });
        }));
        assert!(panicked.is_err(), "closure must panic to poison the slot");
        assert!(
            pool.slots[0].is_poisoned(),
            "slot mutex must be poisoned after panic"
        );

        // Next `with_conn` must recover via the `try_lock` ring scan, clear
        // poison, roll back the lingering read transaction, and succeed.
        let (autocommit, count) = pool.with_conn(|conn| {
            let ac = conn.is_autocommit();
            let n: i64 = conn
                .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                .expect("count after recovery");
            (ac, n)
        });
        assert!(
            autocommit,
            "recovered reader slot must be swept back to autocommit"
        );
        assert_eq!(count, 0);
        assert!(
            !pool.slots[0].is_poisoned(),
            "slot poison must be cleared after recovery"
        );
    }

    /// SRE-P0-1 (#10830) sibling site: `SqliteReadPool::with_conn` must also
    /// sweep an unclosed read transaction back to autocommit post-op.
    #[test]
    fn wal_read_pool_sweeps_unclosed_read_txn_post_op_10830() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("temp db");
        let _writer = crate::db::open(tmp.path()).expect("open writer");
        let pool = SqliteReadPool::open(tmp.path(), 1).expect("open 1-slot wal read pool");

        pool.with_conn(|conn| {
            conn.execute_batch("BEGIN DEFERRED;")
                .expect("begin read txn");
            assert!(!conn.is_autocommit());
        });

        let ac = pool.with_conn(rusqlite::Connection::is_autocommit);
        assert!(
            ac,
            "SqliteReadPool::with_conn must run ensure_autocommit post-op"
        );
    }
}
