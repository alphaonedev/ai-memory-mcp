// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #1580 — WAL read-pool for the HTTP SQLite path.
//!
//! ## Why
//!
//! Every HTTP handler reaches SQLite through a single
//! `Arc<Mutex<Connection>>` ([`super::transport::Db`]). The v0.7.0
//! final-gate performance audit (#1579 Tier C1) measured that this one
//! mutex flat-lines read throughput from concurrency 1 → 32 (recall
//! ~3–5 rps at 100k rows regardless of how many requests are in flight)
//! and head-of-line-blocks writes to p50 2.08 s under mixed load. An
//! 8-reader WAL prototype on the identical worst-case recall proved a
//! **4.1×** speed-up: WAL permits any number of concurrent read
//! transactions on **distinct** connections while a single writer
//! proceeds in parallel.
//!
//! ## What
//!
//! This module hand-rolls (no new dependency, per the operator
//! sole-authority rule — mirroring the hand-rolled admission-control
//! [`crate::compose_admission_control`] and per-request timeout layers)
//! a fixed-size pool of **read-only** connections ([`ReadPool`]) plus a
//! narrow-waist [`db_read_op`] helper — the read-side sibling of
//! [`super::transport::db_op`]. Read-only handlers (`get`, `list`,
//! `search`, and recall's SELECT/FTS/HNSW phase) dispatch their SELECTs
//! through the pool; every mutation — including recall's `touch`
//! (`access_count`/`expires_at`/promotion) — stays on the existing
//! single writer connection so write serialization and read-your-writes
//! are unchanged.
//!
//! ## Pool ownership — Db-Arc-keyed registry
//!
//! The pool is **not** a field on [`super::transport::AppState`] (that
//! would churn ~95 `AppState` construction sites) and **not** a single
//! process-global (which would alias across the integration suite's
//! multiple distinct-DB routers — a real correctness hazard). Instead a
//! process-global registry maps each `Db` Arc's identity to its own
//! lazily-built [`ReadPool`]:
//!
//! - **No aliasing** — distinct `app.db` Arcs (distinct daemons/routers
//!   /tests) get distinct pools keyed to their own database file.
//! - **No ABA** — the registry stores a [`Weak`] to the `Db`'s inner
//!   allocation, which pins the address so a dropped `Db`'s slot cannot
//!   be reused by a different database while its entry lives; a failed
//!   `Weak::upgrade` marks the entry stale and it is evicted/rebuilt.
//! - **Per-test-fresh** — every test opens a unique temp DB → a unique
//!   `Db` Arc → its own pool, with nothing to reset between cases.
//! - **Lazy** — the pool materializes on the first read for a given
//!   `Db` (one brief writer lock to learn the on-disk path), so no boot
//!   seeding is required and routers built directly in tests work
//!   without going through `serve()`.
//!
//! The design realizes the per-instance, per-test-fresh correctness the
//! 5-agent vote (memory `4d3ea1c5`) selected (Option B) while keeping
//! the registry's near-zero blast radius.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use crate::config::ResolvedTtl;

use super::transport::{Db, DbOpError};

/// The inner type behind the [`Db`] `Arc<tokio::sync::Mutex<…>>`.
/// Declared here so the registry can hold a [`Weak`] to exactly that
/// allocation for ABA-safe keying.
type DbInner = tokio::sync::Mutex<(rusqlite::Connection, PathBuf, ResolvedTtl, bool)>;

/// Number of read-only connections per pool.
///
/// Matches the 8-reader configuration the #1579 prototype measured at
/// 4.1×. SQLite WAL readers are cheap (one fd + a private page cache);
/// 8 covers the typical multi-core HTTP runtime without exhausting file
/// descriptors even when several routers coexist in one process.
pub const DEFAULT_READ_POOL_SIZE: usize = 8;

/// RAII post-op sweep (OWNERSHIP-24, OWNERSHIP-25): ensures a pooled read-only
/// connection always returns to autocommit mode after `op` finishes or unwinds,
/// so an unclosed `BEGIN DEFERRED` cannot pin SQLite WAL truncation (#10830 SRE-P0-1).
struct AutocommitSweepGuard<'a>(&'a rusqlite::Connection);

impl Drop for AutocommitSweepGuard<'_> {
    fn drop(&mut self) {
        let _ = crate::storage::connection::ensure_autocommit(self.0);
    }
}

/// A fixed-size set of read-only SQLite connections to one database.
///
/// Each connection is guarded by its own [`std::sync::Mutex`] (not the
/// shared writer mutex), so up to `N` reads run genuinely in parallel
/// under WAL. Checkout is round-robin with a `try_lock` ring scan:
/// pick a starting slot, take the first un-contended connection, and
/// only block (on the starting slot) when every connection is busy.
pub struct ReadPool {
    slots: Vec<Mutex<rusqlite::Connection>>,
    rr: AtomicUsize,
    /// `#10830` (`PERF/DIST-P2-2`) — async permit limiter matching `slots.len()`
    /// so >N concurrent HTTP readers queue cheaply on the Tokio runtime instead
    /// of saturating blocking-pool OS threads waiting on `Mutex::lock()`.
    permits: Arc<tokio::sync::Semaphore>,
}

impl ReadPool {
    /// Open a pool of `size` read-only connections against an
    /// already-initialized database at `path`.
    ///
    /// # Errors
    ///
    /// Propagates [`crate::storage::open_read_only`] failures (connection
    /// open, SQLCipher unlock, PRAGMA application).
    ///
    /// # Panics
    ///
    /// Panics if `size == 0` — a zero-connection pool is a programming
    /// error (callers use [`DEFAULT_READ_POOL_SIZE`]).
    pub fn open(path: &Path, size: usize) -> anyhow::Result<Self> {
        assert!(size >= 1, "read-pool size must be >= 1");
        let mut slots = Vec::with_capacity(size);
        for _ in 0..size {
            slots.push(Mutex::new(crate::storage::open_read_only(path)?));
        }
        Ok(Self {
            slots,
            rr: AtomicUsize::new(0),
            permits: Arc::new(tokio::sync::Semaphore::new(size)),
        })
    }

    /// Acquire an async read-slot permit before hopping onto `spawn_blocking`.
    pub async fn acquire_permit(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.permits).acquire_owned().await.ok()
    }

    /// Run `op` against an available read-only connection.
    ///
    /// Round-robins the starting slot, then scans the ring with
    /// `try_lock` so a contended connection is skipped rather than
    /// waited on; if every connection is in use the call blocks on the
    /// round-robin-selected slot. Poisoned slot mutexes are recovered in
    /// BOTH the `try_lock` ring scan and the blocking fallback via
    /// `into_inner` + `clear_poison()` + `ensure_autocommit`, and an RAII
    /// guard sweeps `ensure_autocommit` post-op (on return or panic unwind)
    /// so no lingering read transaction can pin WAL checkpoints (#10830 SRE-P0-1).
    pub fn with_conn<T>(&self, op: impl FnOnce(&rusqlite::Connection) -> T) -> T {
        let n = self.slots.len();
        let start = self.rr.fetch_add(1, Ordering::Relaxed) % n;
        for i in 0..n {
            let idx = (start + i) % n;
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

    /// Number of connections in the pool (test/diagnostic accessor).
    #[must_use]
    pub fn size(&self) -> usize {
        self.slots.len()
    }
}

/// Process-global registry: `Db`-Arc identity → its lazily-built pool.
///
/// Keyed by the raw `Arc::as_ptr` address; the stored [`Weak`] pins the
/// allocation so the address cannot be recycled by a different database
/// while the entry lives (ABA-safe).
///
/// `init_lock` singleflights cold-start [`ReadPool::open`] calls inside the
/// same static (avoiding a second `OnceLock` static). Without singleflight,
/// a cold-start thundering herd of N concurrent HTTP readers all miss `map`
/// simultaneously and open `N * DEFAULT_READ_POOL_SIZE` SQLite connections
/// against the same file; when the N-1 losing pools drop while sibling
/// connections hold POSIX byte-range locks on the same inode, SQLite's
/// `unixClose` defers `close(fd)` onto `unixInodeInfo.pUnused`, leaking
/// `8 * (N - 1)` main-DB file descriptors for the daemon's lifetime.
///
/// Lock order: `init_lock` -> `map` / `db` (never inverted; fast path never
/// touches `init_lock`).
/// Registry value: weak owner pin, normalized database path (for path-based
/// eviction on restore/rekey), and the shared read-only pool.
type RegistryEntry = (Weak<DbInner>, PathBuf, Arc<ReadPool>);

struct PoolRegistry {
    init_lock: Mutex<()>,
    map: Mutex<HashMap<usize, RegistryEntry>>,
}

/// Normalize a database path for path-based pool eviction, falling back to the
/// original path if canonicalization fails (e.g. during/after unlink).
fn normalize_pool_path(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

static REGISTRY: OnceLock<PoolRegistry> = OnceLock::new();

fn registry() -> &'static PoolRegistry {
    REGISTRY.get_or_init(|| PoolRegistry {
        init_lock: Mutex::new(()),
        map: Mutex::new(HashMap::new()),
    })
}

/// Resolve (or lazily build) the [`ReadPool`] for a given writer [`Db`].
///
/// Fast path: a registry hit whose [`Weak`] still upgrades returns the
/// cached pool with no writer lock and no init lock. Slow path (cold or stale
/// entry): serialize under `init_lock`, re-check the registry so racing
/// readers reuse the single opened pool without triggering redundant
/// `ReadPool::open` calls (which leak SQLite POSIX-lock `pUnused` FDs on drop),
/// take one brief writer lock to read the on-disk path, open the pool once,
/// and insert it. Stale entries (their `Db` dropped) are pruned opportunistically.
///
/// Runs inside a `spawn_blocking` worker (it may take the writer's
/// `blocking_lock`), so it must never be called on a tokio runtime
/// thread.
fn pool_for(db: &Db) -> anyhow::Result<Arc<ReadPool>> {
    let key = Arc::as_ptr(db) as usize;
    let reg = registry();

    // Fast path — live cached entry, no writer lock, no init lock.
    {
        let map = reg
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((weak, _, pool)) = map.get(&key) {
            if weak.strong_count() > 0 {
                return Ok(Arc::clone(pool));
            }
        }
    }

    // Slow path — serialize cold-start initialization so only one thread opens
    // `DEFAULT_READ_POOL_SIZE` connections for this database.
    let _init_guard = reg
        .init_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    // Double-check under init_lock: a peer may have just populated the entry.
    {
        let map = reg
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((weak, _, pool)) = map.get(&key) {
            if weak.strong_count() > 0 {
                return Ok(Arc::clone(pool));
            }
        }
    }

    // Cold/stale — learn the path (one brief writer lock) and build once.
    let path = { db.blocking_lock().1.clone() };
    // #1580 — `:memory:` databases are per-connection: a separate
    // read-only connection opens its OWN empty in-memory DB and would
    // never see the writer's rows. Disable the pool for in-memory paths
    // so the caller falls back to the writer connection (the only one
    // that holds the data). Production HTTP daemons always open a file
    // DB; this guards `:memory:` test harnesses + misconfigurations.
    let path_str = path.to_string_lossy();
    if path_str.is_empty() || path_str.contains(":memory:") {
        return Err(anyhow::anyhow!(
            "read-pool disabled for in-memory database ({path_str})"
        ));
    }
    let pool = Arc::new(ReadPool::open(&path, DEFAULT_READ_POOL_SIZE)?);
    let weak = Arc::downgrade(db);
    let stored_path = normalize_pool_path(&path);

    let mut map = reg
        .map
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Prune dead entries so the map can't grow unbounded across many
    // short-lived `Db`s (e.g. a test binary that builds hundreds).
    map.retain(|_, (w, _, _)| w.strong_count() > 0);
    map.insert(key, (weak, stored_path, Arc::clone(&pool)));
    Ok(pool)
}

/// Evict the cached [`ReadPool`] for `db` from the process-global registry
/// (#10830 SRE-P0-1).
///
/// Called on daemon shutdown BEFORE final WAL `TRUNCATE` certification (and
/// before locking `db`, preserving the `init_lock -> map` lock order) so all
/// read-only SQLite file descriptors for `db` are dropped prior to final
/// checkpointing. Also prunes stale dead entries and drops ALL removed
/// [`ReadPool`]s outside registry locks. Returns `true` if a live pool was
/// removed.
pub fn evict_pool_for(db: &Db) -> bool {
    let key = Arc::as_ptr(db) as usize;
    let reg = registry();
    let _init_guard = reg
        .init_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut to_drop: Vec<RegistryEntry> = Vec::new();
    let had_live = {
        let mut map = reg
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let removed = map.remove(&key);
        let had_live = removed
            .as_ref()
            .is_some_and(|(w, _, _)| w.strong_count() > 0);
        if let Some(entry) = removed {
            to_drop.push(entry);
        }
        let dead_keys: Vec<usize> = map
            .iter()
            .filter_map(|(&k, (w, _, _))| (w.strong_count() == 0).then_some(k))
            .collect();
        for k in dead_keys {
            if let Some(entry) = map.remove(&k) {
                to_drop.push(entry);
            }
        }
        had_live
    };
    drop(_init_guard);
    // Drop evicted and pruned ReadPools (closing SQLite FDs) outside all locks.
    drop(to_drop);
    had_live
}

/// Evict all cached [`ReadPool`] entries targeting `path` (comparing both raw
/// and canonicalized paths) (#10830 SRE-P0-1).
///
/// Called prior to in-place SQLite restore or rekey so no pooled reader keeps
/// an open file descriptor pinned to the old inode. Prunes stale dead entries
/// and drops ALL removed pools outside registry locks. Returns the count of
/// live evicted pools.
pub fn evict_pools_for_path(path: &Path) -> usize {
    let normalized = normalize_pool_path(path);
    let reg = registry();
    let _init_guard = reg
        .init_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut to_drop: Vec<RegistryEntry> = Vec::new();
    let mut live_evicted: usize = 0;
    {
        let mut map = reg
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let matching_keys: Vec<usize> = map
            .iter()
            .filter_map(|(&k, (w, stored_path, _))| {
                let matches = stored_path == path
                    || stored_path == &normalized
                    || normalize_pool_path(stored_path) == normalized;
                (matches || w.strong_count() == 0).then_some(k)
            })
            .collect();
        for k in matching_keys {
            if let Some(entry) = map.remove(&k) {
                if entry.0.strong_count() > 0 {
                    live_evicted += 1;
                }
                to_drop.push(entry);
            }
        }
    }
    drop(_init_guard);
    // Drop all evicted and pruned pools outside registry locks so SQLite closes FDs cleanly.
    drop(to_drop);
    live_evicted
}

/// #1580 — the read-side narrow-waist helper, sibling of
/// [`super::transport::db_op`].
///
/// Dispatches a synchronous read-only `rusqlite` closure onto the
/// blocking pool against a pooled read-only connection, so concurrent
/// reads no longer serialize on the single writer mutex. The closure
/// receives `&rusqlite::Connection` (read handlers that also need the
/// resolved TTL or DB path read them from `AppState`, not the writer
/// tuple).
///
/// **Graceful on pool failure**: if the pool cannot be built (e.g. a
/// read-only open failure), the call logs a WARN and falls back to the
/// existing writer connection so the request still succeeds — never a
/// hard failure introduced by the optimization. The return type matches
/// `db_op` (`Result<T, DbOpError>`) so migrating a handler from `db_op` to
/// `db_read_op` is still a drop-in change.
///
/// v1.0.0 #3164 — this used to return `T` and `.expect()` the `JoinError`, so
/// a panic in a read closure (or a `spawn_blocking` cancelled during graceful
/// shutdown) re-panicked the request task. The unwind is now contained and
/// reported as a logged 500. The #1580 fast path is unchanged: the pooled
/// read-only connection is still acquired the same way, and `catch_unwind`
/// costs nothing when nothing panics.
///
/// The writer-connection FALLBACK arm additionally runs the #3163 sweep,
/// because that arm — and only that arm — touches the shared writer.
/// Fast non-blocking lookup of an already-cached [`ReadPool`] for `db` (no
/// `init_lock` and no writer lock). Used by [`db_read_op`] to acquire an async
/// semaphore permit before calling `spawn_blocking`.
fn cached_pool_for(db: &Db) -> Option<Arc<ReadPool>> {
    let key = Arc::as_ptr(db) as usize;
    let map = registry()
        .map
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.get(&key)
        .and_then(|(weak, _, pool)| (weak.strong_count() > 0).then(|| Arc::clone(pool)))
}

pub async fn db_read_op<T, F>(db: Db, op: F) -> Result<T, DbOpError>
where
    T: Send + 'static,
    F: FnOnce(&rusqlite::Connection) -> T + Send + 'static,
{
    // #10830 (`PERF/DIST-P2-2`) — acquire an async semaphore permit BEFORE
    // entering `spawn_blocking` whenever the pool is warm so excess concurrent
    // readers queue asynchronously rather than exhausting blocking OS threads.
    let pre_pool = cached_pool_for(&db);
    let _permit = match pre_pool.as_ref() {
        Some(pool) => pool.acquire_permit().await,
        None => None,
    };
    crate::runtime_context::spawn_blocking_with_tracing(move || {
        let _permit = _permit;
        let outcome =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<T, DbOpError> {
                let pool_res = match pre_pool {
                    Some(pool) => Ok(pool),
                    None => pool_for(&db),
                };
                match pool_res {
                    Ok(pool) => Ok(pool.with_conn(op)),
                    Err(e) => {
                        tracing::warn!(
                            target: "ai_memory::read_pool",
                            error = %e,
                            "read-pool unavailable; falling back to the writer connection"
                        );
                        let guard = db.blocking_lock();
                        if let Err(sweep) = crate::storage::connection::ensure_autocommit(&guard.0)
                        {
                            return Err(DbOpError::WriterTransactionUnclearable(sweep.to_string()));
                        }
                        Ok(op(&guard.0))
                    }
                }
            }));
        match outcome {
            Ok(value) => value,
            Err(payload) => {
                let detail = super::transport::panic_payload_detail(payload.as_ref());
                tracing::error!(
                    target: "ai_memory::read_pool",
                    detail = %detail,
                    "#3164: db_read_op closure panicked; the request fails with 500 instead of \
                     re-panicking the connection task"
                );
                Err(DbOpError::ClosurePanicked(detail))
            }
        }
    })
    .await
    .map_err(|e| DbOpError::WorkerJoin(e.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;
    use std::time::Duration;
    use tokio::sync::Mutex as TokioMutex;

    /// Build a FILE-backed `Db` (the read-pool is disabled for `:memory:`
    /// because separate connections to `:memory:` see separate databases).
    fn file_db() -> (crate::test_tmp_retain::SidecarTempFile, Db) {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let conn = crate::storage::open(tmp.path()).expect("open writer");
        let db: Db = Arc::new(TokioMutex::new((
            conn,
            tmp.path().to_path_buf(),
            crate::config::ResolvedTtl::default(),
            true,
        )));
        (tmp, db)
    }

    /// Insert a bare memory row on the writer connection (avoids building
    /// a full 27-field `Memory`; the read-pool tests only need *some* row
    /// to observe).
    async fn seed_row(db: &Db, id: &str) {
        let now = chrono::Utc::now().to_rfc3339();
        let guard = db.lock().await;
        guard
            .0
            .execute(
                "INSERT INTO memories \
                 (id, tier, namespace, title, content, tags, priority, confidence, \
                  source, access_count, created_at, updated_at, metadata, reflection_depth) \
                 VALUES (?1, 'mid', 'ns', 't', 'c', '[]', 5, 1.0, 's', 0, ?2, ?2, '{}', 0)",
                params![id, now],
            )
            .expect("seed insert");
    }

    fn count_rows(conn: &rusqlite::Connection) -> i64 {
        conn.query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
            .expect("count")
    }

    /// Two concurrent reads are genuinely in flight on DISTINCT pool
    /// connections at the same instant — proven by a `Barrier(2)` rendezvous
    /// INSIDE both reader closures: if the pool served them on one
    /// serialized connection the barrier would never release and the
    /// `timeout` would fire. No wall-clock ratio assertion.
    #[tokio::test]
    async fn read_pool_two_concurrent_readers_inflight_during_held_write() {
        let (_tmp, db) = file_db();
        seed_row(&db, "r1").await;

        let barrier = Arc::new(std::sync::Barrier::new(2));
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);
        let h1 = tokio::spawn(db_read_op(db.clone(), move |conn| {
            let n = count_rows(conn);
            b1.wait();
            n
        }));
        let h2 = tokio::spawn(db_read_op(db.clone(), move |conn| {
            let n = count_rows(conn);
            b2.wait();
            n
        }));

        let joined = tokio::time::timeout(Duration::from_secs(10), async {
            (
                h1.await.unwrap().expect("reader 1 dispatch"),
                h2.await.unwrap().expect("reader 2 dispatch"),
            )
        })
        .await
        .expect("both readers must be in flight concurrently (barrier would hang if serialized)");
        assert_eq!(joined, (1, 1), "both pooled readers see the seeded row");
    }

    /// Read-your-writes: a row committed on the writer is visible through a
    /// freshly-opened pool connection (the pool is built lazily on first
    /// read, AFTER the write committed; WAL readers see the latest commit).
    #[tokio::test]
    async fn read_pool_read_your_writes_after_commit() {
        let (_tmp, db) = file_db();
        seed_row(&db, "ryw1").await;
        let got = db_read_op(db.clone(), |conn| {
            conn.query_row("SELECT COUNT(*) FROM memories WHERE id = 'ryw1'", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap_or(-1)
        })
        .await
        .expect("dispatch");
        assert_eq!(got, 1, "pooled read must see the just-committed row");
    }

    /// A pooled read completes while the writer's tokio mutex is HELD —
    /// proving reads no longer serialize behind the single writer lock
    /// (the F5.11 / recall-touch class of contention). The pool is warmed
    /// first so the read takes the registry fast-path (no writer lock at
    /// all); then we hold the writer guard and assert a concurrent read
    /// still returns under a timeout.
    #[tokio::test]
    async fn read_pool_does_not_block_concurrent_writer_hold() {
        let (_tmp, db) = file_db();
        seed_row(&db, "nb1").await;
        // Warm the pool so the registry has a live entry (fast-path).
        let _ = db_read_op(db.clone(), count_rows).await;

        // Hold the writer's tokio mutex for the whole read.
        let writer_guard = db.lock().await;
        let read =
            tokio::time::timeout(Duration::from_secs(10), db_read_op(db.clone(), count_rows))
                .await
                .expect("pooled read must complete while the writer mutex is held")
                .expect("dispatch");
        assert_eq!(read, 1);
        drop(writer_guard);
    }

    /// v1.0.0 #3164 — a panic inside a READ closure must be contained and
    /// reported, not re-panicked into the request task by an `.expect()` on
    /// the `JoinError`. The pooled connection is read-only and holds no
    /// transaction, so the only casualty is the one request.
    #[tokio::test]
    async fn db_read_op_contains_a_closure_panic_3164() {
        let (_tmp, db) = file_db();
        seed_row(&db, "panic1").await;

        let err = db_read_op(db.clone(), |_conn| -> i64 {
            panic!("#3164: injected panic in a read closure");
        })
        .await
        .expect_err("the panic must surface as a typed dispatch error");
        assert!(
            matches!(err, DbOpError::ClosurePanicked(_)),
            "expected a contained closure panic, got {err:?}"
        );

        // The pool survives: the next read still works.
        let got = db_read_op(db.clone(), count_rows)
            .await
            .expect("the read pool must still serve after a contained panic");
        assert_eq!(got, 1);
    }

    /// The pool is disabled for `:memory:` (per-connection databases) and
    /// `db_read_op` falls back to the writer connection — so a read still
    /// sees rows written on the writer even though no pool is built.
    #[tokio::test]
    async fn read_pool_falls_back_to_writer_for_in_memory_db() {
        let conn = crate::storage::open(std::path::Path::new(":memory:")).unwrap();
        let db: Db = Arc::new(TokioMutex::new((
            conn,
            std::path::PathBuf::from(":memory:"),
            crate::config::ResolvedTtl::default(),
            true,
        )));
        seed_row(&db, "mem1").await;
        // pool_for returns Err for :memory:; db_read_op falls back to the
        // writer guard, which DOES hold the row.
        let got = db_read_op(db.clone(), count_rows).await.expect("dispatch");
        assert_eq!(got, 1, "in-memory fallback reads the writer connection");
    }

    /// Cold-start thundering herd: 32 concurrent readers hitting an uninitialized
    /// `Db` simultaneously must singleflight `ReadPool::open` so only one pool
    /// of `DEFAULT_READ_POOL_SIZE` connections is opened (preventing SQLite
    /// `unixClose` `pUnused` FD leaks on Linux).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn read_pool_cold_start_singleflight_under_thundering_herd() {
        let (tmp, db) = file_db();
        seed_row(&db, "herd1").await;

        let n = 32usize;
        let barrier = Arc::new(tokio::sync::Barrier::new(n));
        let mut handles = Vec::with_capacity(n);
        for _ in 0..n {
            let db_c = db.clone();
            let b = barrier.clone();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                db_read_op(db_c, count_rows).await.expect("dispatch")
            }));
        }
        for h in handles {
            assert_eq!(h.await.expect("join"), 1);
        }

        #[cfg(target_os = "linux")]
        {
            let target = std::fs::canonicalize(tmp.path()).expect("canonicalize db path");
            let open_main_db_fds = std::fs::read_dir("/proc/self/fd")
                .expect("read /proc/self/fd")
                .filter_map(Result::ok)
                .filter_map(|e| std::fs::read_link(e.path()).ok())
                .filter(|p| p == &target)
                .count();
            // 1 writer + DEFAULT_READ_POOL_SIZE readers (+1 headroom for transient
            // SQLite lock handle); without singleflight this leaks dozens/hundreds.
            assert!(
                open_main_db_fds <= DEFAULT_READ_POOL_SIZE + 2,
                "expected bounded FDs for cold-start herd (<= {}), got {open_main_db_fds}",
                DEFAULT_READ_POOL_SIZE + 2
            );
        }
        drop(tmp);
    }

    /// SRE-P0-1 (#10830): if a reader closure leaves a read transaction open
    /// (`BEGIN DEFERRED` without `COMMIT`/`ROLLBACK`), `ReadPool::with_conn`
    /// must sweep it back to autocommit post-op so the pooled reader cannot
    /// pin WAL truncation.
    #[test]
    fn read_pool_sweeps_unclosed_read_txn_post_op_10830() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let writer = crate::storage::open(tmp.path()).expect("open writer");
        let pool = ReadPool::open(tmp.path(), 1).expect("open 1-slot pool");

        pool.with_conn(|conn| {
            conn.execute_batch("BEGIN DEFERRED;")
                .expect("begin read txn");
            let _: i64 = conn
                .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                .expect("select inside txn");
            assert!(!conn.is_autocommit(), "txn open inside closure");
        });

        let autocommit_after = pool.with_conn(rusqlite::Connection::is_autocommit);
        assert!(
            autocommit_after,
            "ReadPool::with_conn must run ensure_autocommit post-op"
        );
        // Verify WAL truncation is unblocked.
        let (busy, log, ckpt): (i64, i64, i64) = writer
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .expect("wal_checkpoint");
        assert_eq!(busy, 0, "unclosed read txn must not block WAL checkpoint");
        assert!(ckpt >= log, "all WAL frames must checkpoint ({ckpt}/{log})");
    }

    /// SRE-P0-1 (#10830): a panicked reader closure poisons its slot mutex;
    /// the next `with_conn` must recover the poisoned slot (including in the
    /// `try_lock` ring scan), clear poison, and sweep autocommit.
    #[test]
    fn read_pool_recovers_and_clears_poisoned_slot_via_try_lock_10830() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let _writer = crate::storage::open(tmp.path()).expect("open writer");
        let pool = ReadPool::open(tmp.path(), 2).expect("open 2-slot pool");

        // Poison slot 0 while inside an open read transaction.
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pool.with_conn(|conn| {
                conn.execute_batch("BEGIN DEFERRED;")
                    .expect("begin read txn");
                panic!("simulated HTTP read-pool closure panic");
            });
        }));
        assert!(panicked.is_err());
        assert!(pool.slots[0].is_poisoned(), "slot 0 must be poisoned");

        // Advance rr once (hits slot 1), then next call starts at slot 0 and
        // MUST recover slot 0 via try_lock and clear its poison flag.
        let _ = pool.with_conn(count_rows);
        let (ac, n) = pool.with_conn(|conn| (conn.is_autocommit(), count_rows(conn)));
        assert!(ac, "recovered slot must be in autocommit mode");
        assert_eq!(n, 0);
        assert!(
            !pool.slots[0].is_poisoned(),
            "slot 0 poison must be cleared after recovery"
        );
    }

    /// SRE-P0-1 (#10830): `evict_pool_for` and `evict_pools_for_path` remove
    /// cached pools from `REGISTRY` and drop their `ReadPool` connections so
    /// final shutdown WAL TRUNCATE checkpointing and DB restore/rekey have zero
    /// live read-pool connections or leaked FDs.
    #[tokio::test]
    async fn read_pool_evict_pool_for_and_evict_pools_for_path_release_fds_10830() {
        let (tmp, db) = file_db();
        seed_row(&db, "evict1").await;

        // Warm pool via db_read_op and capture a Weak handle to prove the
        // `ReadPool` itself is dropped (not retained in REGISTRY) on eviction.
        let got = db_read_op(db.clone(), count_rows).await.expect("warm read");
        assert_eq!(got, 1);
        let first_pool_weak = {
            let key = Arc::as_ptr(&db) as usize;
            let map = registry()
                .map
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (_, _, pool) = map.get(&key).expect("warmed pool must be registered");
            Arc::downgrade(pool)
        };
        assert_eq!(first_pool_weak.strong_count(), 1);

        // `evict_pool_for` removes the live entry, drops the ReadPool, and
        // returns true, then false on a repeat call.
        assert!(evict_pool_for(&db), "first evict_pool_for must remove pool");
        assert_eq!(
            first_pool_weak.strong_count(),
            0,
            "evicted ReadPool must be dropped with zero remaining Arc references"
        );
        assert!(
            !evict_pool_for(&db),
            "second evict_pool_for must report no entry"
        );

        // Final WAL TRUNCATE checkpoint on the writer must succeed cleanly.
        {
            let lock = db.lock().await;
            crate::storage::checkpoint(&lock.0)
                .expect("WAL TRUNCATE checkpoint must succeed after evict_pool_for");
        }

        // Re-warm and verify path-based eviction (`evict_pools_for_path`).
        let got2 = db_read_op(db.clone(), count_rows)
            .await
            .expect("rewarm read");
        assert_eq!(got2, 1);
        assert_eq!(
            evict_pools_for_path(tmp.path()),
            1,
            "evict_pools_for_path must evict the matching pool"
        );
        assert_eq!(
            evict_pools_for_path(tmp.path()),
            0,
            "second evict_pools_for_path must find 0 entries"
        );

        // Once the writer `db` also drops, SQLite releases any POSIX-lock
        // `pUnused` FDs and only `SidecarTempFile`'s own `NamedTempFile` handle
        // (1 FD) remains open on the database inode (down from 10: 1 tmp + 1
        // writer + 8 ReadPool readers).
        drop(db);
        #[cfg(target_os = "linux")]
        {
            let target = std::fs::canonicalize(tmp.path()).expect("canonicalize db path");
            let open_after_drop = std::fs::read_dir("/proc/self/fd")
                .expect("read /proc/self/fd")
                .filter_map(Result::ok)
                .filter_map(|e| std::fs::read_link(e.path()).ok())
                .filter(|p| p == &target)
                .count();
            assert_eq!(
                open_after_drop, 1,
                "only SidecarTempFile's own handle must remain open after pool eviction and writer drop"
            );
        }
    }
}
