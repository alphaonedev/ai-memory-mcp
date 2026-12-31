// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! In-tree `SqliteStore` adapter. Wraps the existing `crate::db` free
//! functions so the production path can migrate to the SAL trait
//! gradually. No behavior change vs. calling `crate::db` directly —
//! this is a thin shim whose only job is to prove the trait surface
//! fits the shape of the shipped code.

use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::Mutex;

use crate::db;

mod arch_parity;
mod archive_migrate_9946;
mod coordination;
mod crud;
mod embeddings_meta;
mod errors;
mod governance;
mod identity_federation;
mod kg;
mod owner_gate;
mod persona_sal;
mod quarantine_archive;
mod recall_notify;
mod resolve_atomic;
mod swarm_cognition;
mod trait_impl;
mod wal_pool;

use errors::box_err;

use crate::store::{BoxBackendError, StoreError, StoreResult};

/// #10749 / `#10830` (`PERF-P1-4`) — shared vector search index handle
/// matching [`crate::handlers::AppState::vector_index`] (`RwLock` for parallel
/// reads across concurrent recalls).
pub type SharedVectorIndex =
    Arc<tokio::sync::RwLock<Option<Box<dyn crate::hnsw::VectorSearchIndex>>>>;

// pm-v3.1 hardcoded-literal ratchet: a string spelled 2+ times in this file is named once.

fn map_worker_join<T>(
    res: Result<StoreResult<T>, tokio::task::JoinError>,
    role: &str,
) -> StoreResult<T> {
    res.map_err(|e| {
        StoreError::Backend(BoxBackendError::new(format!(
            "sqlite {role} worker join error: {e}"
        )))
    })?
}

fn run_write_op<T>(
    conn: &mut rusqlite::Connection,
    op: impl FnOnce(&mut rusqlite::Connection) -> StoreResult<T>,
) -> StoreResult<T> {
    if let Err(e) = crate::storage::connection::ensure_autocommit(conn) {
        return Err(StoreError::Backend(BoxBackendError::new(format!(
            "sqlite writer transaction unclearable: {e}"
        ))));
    }
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| op(conn)));
    let swept = crate::storage::connection::ensure_autocommit(conn);
    match (outcome, swept) {
        (Err(payload), _) => Err(StoreError::Backend(BoxBackendError::new(format!(
            "sqlite write task panicked: {}",
            crate::runtime_context::panic_payload_detail(payload.as_ref())
        )))),
        (Ok(_), Err(e)) => Err(StoreError::Backend(BoxBackendError::new(format!(
            "sqlite writer transaction unclearable after op: {e}"
        )))),
        (Ok(_), Ok(true)) => Err(StoreError::Backend(BoxBackendError::new(
            "sqlite write task left an open transaction; rolled back",
        ))),
        (Ok(res), Ok(false)) => res,
    }
}

fn run_read_op<T>(op: impl FnOnce() -> StoreResult<T>) -> StoreResult<T> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(op)) {
        Ok(res) => res,
        Err(payload) => Err(StoreError::Backend(BoxBackendError::new(format!(
            "sqlite read task panicked: {}",
            crate::runtime_context::panic_payload_detail(payload.as_ref())
        )))),
    }
}

/// #10830 (`DATA-P2-13`) — shared daemon HTTP writer tuple (`AppState.db`
/// shape) so `SqliteStore` and HTTP handlers serialize on ONE SQLite writer
/// connection instead of opening two competing writer handles to the same DB.
pub type SharedSqliteDb = Arc<
    Mutex<(
        rusqlite::Connection,
        PathBuf,
        crate::config::ResolvedTtl,
        bool,
    )>,
>;

enum SqliteWriter {
    Owned(Arc<Mutex<rusqlite::Connection>>),
    Shared(SharedSqliteDb),
}

enum OwnedWriterGuard {
    Owned(tokio::sync::OwnedMutexGuard<rusqlite::Connection>),
    Shared(
        tokio::sync::OwnedMutexGuard<(
            rusqlite::Connection,
            PathBuf,
            crate::config::ResolvedTtl,
            bool,
        )>,
    ),
}

impl std::ops::Deref for OwnedWriterGuard {
    type Target = rusqlite::Connection;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Owned(g) => g,
            Self::Shared(g) => &g.0,
        }
    }
}

impl std::ops::DerefMut for OwnedWriterGuard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Owned(g) => g,
            Self::Shared(g) => &mut g.0,
        }
    }
}

#[cfg(test)]
enum WriterGuard<'a> {
    Owned(tokio::sync::MutexGuard<'a, rusqlite::Connection>),
    Shared(
        tokio::sync::MutexGuard<
            'a,
            (
                rusqlite::Connection,
                PathBuf,
                crate::config::ResolvedTtl,
                bool,
            ),
        >,
    ),
}

#[cfg(test)]
impl std::ops::Deref for WriterGuard<'_> {
    type Target = rusqlite::Connection;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Owned(g) => g,
            Self::Shared(g) => &g.0,
        }
    }
}

#[cfg(test)]
impl std::ops::DerefMut for WriterGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Owned(g) => g,
            Self::Shared(g) => &mut g.0,
        }
    }
}

impl SqliteWriter {
    async fn lock_owned(&self) -> OwnedWriterGuard {
        match self {
            Self::Owned(m) => OwnedWriterGuard::Owned(Arc::clone(m).lock_owned().await),
            Self::Shared(m) => OwnedWriterGuard::Shared(Arc::clone(m).lock_owned().await),
        }
    }

    #[cfg(test)]
    async fn lock(&self) -> WriterGuard<'_> {
        match self {
            Self::Owned(m) => WriterGuard::Owned(m.lock().await),
            Self::Shared(m) => WriterGuard::Shared(m.lock().await),
        }
    }
}

/// SAL adapter over the existing bundled-SQLite storage. Holds a single
/// serialized writer (`SqliteWriter` — either an owned `Arc<Mutex<Connection>>`
/// or the daemon's shared `AppState.db` writer tuple per `#10830 DATA-P2-13`)
/// plus a bounded WAL read-only connection pool (`read_pool`) for concurrent
/// reads. All synchronous `rusqlite` work runs off Tokio worker threads via
/// `tokio::task::spawn_blocking` ([`Self::with_write`] / [`Self::with_read`]).
pub struct SqliteStore {
    state: SqliteWriter,
    path: PathBuf,
    /// #1955 R45 — the record-stop registry key, derived ONCE at open from
    /// the live connection's own reported path (`conn.path()` via
    /// [`crate::storage::record_stop::conn_key`]) rather than the raw open
    /// path in [`Self::path`]. The actuator, the `db::` funnel gate, the
    /// status read and the open-time seed all key the shared
    /// `SQLITE_FLAGS` registry off `conn.path()`; SQLite's VFS resolves
    /// symlinks, so on macOS (temp dir under the `/var -> /private/var`
    /// link) the resolved path differs from the open path. Keying the
    /// SAL-surface gate off [`Self::path`] instead split the registry and
    /// let the SAL gate read a stale RUNNING entry while a stop was engaged
    /// under the resolved key — the SAL 503 refusal silently degraded to
    /// the deeper `db::` `Backend` refusal (fail-closed was preserved only
    /// by that backstop). Caching the connection's key here restores a
    /// single source of truth across every layer at zero hot-path cost.
    record_stop_key: PathBuf,

    /// #3196 / #10749 — bounded pool of **read-only** WAL connections
    /// (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`) serving all
    /// read-only SAL operations (`get`, `list`, `search`, `recall_hybrid`,
    /// `find_paths`, `kg_query`, etc.) in parallel alongside the single writer
    /// [`Self::state`].
    ///
    /// `None` when a separate reader pool cannot be opened (an in-memory
    /// database has no shared on-disk file to reopen, `open_existing_read_only`
    /// keeps its single schema-guarded connection, or an exotic VFS refuses
    /// read-only reopen). In that case [`Self::with_read`] falls back to
    /// [`Self::state`] inside `spawn_blocking` — fail-safe, never fail-open.
    read_pool: Option<Arc<wal_pool::SqliteReadPool>>,
    /// #10749 — optional shared HNSW / [`crate::hnsw::VectorSearchIndex`]
    /// wired by [`Self::with_vector_index`] (default `None` for backwards
    /// compatibility). When present and populated, [`MemoryStore::recall_hybrid`]
    /// runs ANN search outside any DB lock and feeds the precomputed hits into
    /// `db::recall_hybrid_precomputed_hnsw`.
    vector_index: Option<SharedVectorIndex>,
    /// #3344 amendment 2 — per-store amortisation of the `embed_skip`
    /// stale-marker walk. Must NOT be process-global: two SqliteStore
    /// instances in one process (tests, dual-open) each own a timer.
    /// A key rotation is honoured within at most
    /// [`crate::storage::embed_skip::INVALIDATE_MIN_INTERVAL`].
    embed_skip_amort: Arc<crate::storage::embed_skip::EmbedSkipAmortisation>,
}

impl SqliteStore {
    /// Open (or create) a `SqliteStore` at the given path. Delegates
    /// schema init + migration to `crate::db::open`.
    pub fn open(path: impl Into<PathBuf>) -> StoreResult<Self> {
        let path = path.into();
        let conn = db::open(&path).map_err(box_err)?;
        // #1955 R45 — seed the per-DB record-stop flag from the audit
        // chain so a stop persisted before this open survives a restart.
        // A read hiccup is non-fatal (leaves the plane RUNNING).
        if let Err(e) = crate::storage::record_stop::seed_from_conn(&conn) {
            // #3877 — do not swallow the open-seed read failure silently. The
            // per-write gate re-probes FAIL-CLOSED (de-latch), so this is not fatal
            // to boot, but the operator must see that the persisted state could not
            // be derived at open.
            tracing::warn!(
                target: crate::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                "record-stop open-seed read failed (the per-write gate re-probes fail-closed): {e}"
            );
        }
        // #1955 R45 — capture the connection's OWN resolved path as the
        // record-stop registry key so the SAL gate keys the SAME entry the
        // actuator/db-gate/status/seed use (see the `record_stop_key` field
        // doc). Derived from the connection SQLite actually opened, so it is
        // always consistent with those touchpoints regardless of any
        // VFS-level symlink resolution.
        let record_stop_key = crate::storage::record_stop::conn_key(&conn);
        let state = SqliteWriter::Owned(Arc::new(Mutex::new(conn)));
        // #3196 / #10749 — the writer's `db::open` above already brought the
        // on-disk schema to `CURRENT_SCHEMA_VERSION` and initialised WAL mode,
        // so opening the bounded read-only pool is safe.
        let read_pool = Self::open_read_pool(&path).map(Arc::new);
        Ok(Self {
            state,
            path,
            record_stop_key,
            read_pool,
            vector_index: None,
            embed_skip_amort: Arc::new(crate::storage::embed_skip::EmbedSkipAmortisation::new()),
        })
    }

    /// #10830 (`DATA-P2-13`) — construct a `SqliteStore` sharing the daemon's
    /// single HTTP writer connection (`AppState.db`) instead of opening a
    /// competing second writable SQLite connection to the same database file.
    ///
    /// # Errors
    ///
    /// Currently infallible once the caller supplies an open handle; returns
    /// `StoreResult<Self>` for symmetry with [`Self::open`].
    pub async fn from_shared_db(db: SharedSqliteDb) -> StoreResult<Self> {
        let (path, record_stop_key) = {
            let guard = db.lock().await;
            // #1955 R45 + #10830 (`DATA-P2-13`) — seed the per-DB record-stop
            // flag from the persisted audit chain on the shared connection so
            // a persisted stop / freeze_reads cannot be bypassed across restarts.
            if let Err(e) = crate::storage::record_stop::seed_from_conn(&guard.0) {
                tracing::warn!(
                    target: crate::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                    "record-stop open-seed read failed on shared db (the per-write gate re-probes fail-closed): {e}"
                );
            }
            let p = guard.1.clone();
            let k = crate::storage::record_stop::conn_key(&guard.0);
            (p, k)
        };
        let read_pool = Self::open_read_pool(&path).map(Arc::new);
        Ok(Self {
            state: SqliteWriter::Shared(db),
            path,
            record_stop_key,
            read_pool,
            vector_index: None,
            embed_skip_amort: Arc::new(crate::storage::embed_skip::EmbedSkipAmortisation::new()),
        })
    }

    /// v1.0.0 #3435 — open an EXISTING database read-only, for the source
    /// side of `ai-memory migrate` (and any other verb that only READS a
    /// store the operator named).
    ///
    /// Delegates to [`crate::db::open_existing_read_only`], which is the
    /// funnel that CANNOT create: a missing path is the typed
    /// [`crate::db::MISSING_DATABASE_REFUSAL`] instead of `Connection::open`'s
    /// create-then-migrate, and the connection is `SQLITE_OPEN_READ_ONLY` +
    /// `PRAGMA query_only = ON`, so no bootstrap DDL, no migration ladder and
    /// no stray write can touch the source. A source whose schema stamp is
    /// BEHIND this binary is refused with the typed `SchemaBehindReadOnly`
    /// (the writer funnel would silently migrate it in place — a migration
    /// tool must never mutate what it is copying FROM).
    ///
    /// # Errors
    ///
    /// Every error [`crate::db::open_existing_read_only`] can produce.
    pub fn open_existing_read_only(path: impl Into<PathBuf>) -> StoreResult<Self> {
        let path = path.into();
        let conn = db::open_existing_read_only(&path).map_err(box_err)?;
        if let Err(e) = crate::storage::record_stop::seed_from_conn(&conn) {
            // #3877 — do not swallow the open-seed read failure silently. The
            // per-write gate re-probes FAIL-CLOSED (de-latch), so this is not fatal
            // to boot, but the operator must see that the persisted state could not
            // be derived at open.
            tracing::warn!(
                target: crate::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                "record-stop open-seed read failed (the per-write gate re-probes fail-closed): {e}"
            );
        }
        let record_stop_key = crate::storage::record_stop::conn_key(&conn);
        let state = SqliteWriter::Owned(Arc::new(Mutex::new(conn)));
        Ok(Self {
            // ONE schema-guarded read-only connection serves both roles: there
            // is no writer to de-stall from, and `open_existing_read_only` must
            // not open unguarded sidecar connections.
            read_pool: None,
            vector_index: None,
            state,
            path,
            record_stop_key,
            embed_skip_amort: Arc::new(crate::storage::embed_skip::EmbedSkipAmortisation::new()),
        })
    }

    /// #10749 — attach a shared [`crate::hnsw::VectorSearchIndex`] handle
    /// (such as [`crate::handlers::AppState::vector_index`]) so
    /// [`crate::store::MemoryStoreCognition::recall_hybrid`] uses the ANN index instead of falling
    /// back to a linear embedding scan.
    #[must_use]
    pub fn with_vector_index(mut self, vector_index: SharedVectorIndex) -> Self {
        self.vector_index = Some(vector_index);
        self
    }

    /// Number of dedicated read-only WAL pool connections attached to this
    /// store (`0` when running on the single-connection fallback, e.g.
    /// `:memory:` or `open_existing_read_only`).
    #[must_use]
    pub fn read_pool_size(&self) -> usize {
        self.read_pool.as_ref().map_or(0, |pool| pool.size())
    }

    /// #3196 / #10749 — try to open a bounded pool of read-only WAL
    /// connections. Returns `None` (caller falls back to [`Self::state`]
    /// inside `spawn_blocking`) when the database is in-memory — separate
    /// opens would attach fresh empty databases — or when read-only open
    /// fails on an exotic VFS.
    fn open_read_pool(path: &std::path::Path) -> Option<wal_pool::SqliteReadPool> {
        if Self::is_in_memory(path) {
            return None;
        }
        match wal_pool::SqliteReadPool::open(path, wal_pool::DEFAULT_WAL_READ_POOL_SIZE) {
            Ok(pool) => Some(pool),
            Err(e) => {
                tracing::warn!(
                    "SqliteStore: WAL read-only pool unavailable, reads will share the \
                     writer connection via spawn_blocking: {e}"
                );
                None
            }
        }
    }

    /// #3196 — whether `path` names an in-memory SQLite database (which has
    /// no shared on-disk file a second connection could reopen).
    fn is_in_memory(path: &std::path::Path) -> bool {
        let raw = path.to_string_lossy();
        raw.is_empty()
            || raw == ":memory:"
            || raw.contains("mode=memory")
            || raw.contains(":memory:")
    }

    /// #10749 — execute a synchronous write/mutating `rusqlite` closure on the
    /// serialized writer connection off the Tokio worker threads via
    /// `tokio::task::spawn_blocking`. Enforces pre/post autocommit hygiene and
    /// panic containment (mirroring `handlers::transport::db_op`, #3163/#3164).
    async fn with_write<T, F>(&self, op: F) -> StoreResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut rusqlite::Connection) -> StoreResult<T> + Send + 'static,
    {
        // #10749 / #9192 — acquire the writer mutex asynchronously BEFORE
        // spawning onto the blocking pool so dropping/cancelling the future
        // while waiting on the lock never spawns or commits a detached write.
        let mut conn = self.state.lock_owned().await;
        // #3426 / #7596 — propagate the caller's tracing dispatcher and active
        // span across the `spawn_blocking` thread boundary so scoped
        // subscribers (`tracing::subscriber::with_default`) observe events.
        let res = crate::runtime_context::spawn_blocking_with_tracing(move || {
            let outcome = run_write_op(&mut conn, op);
            drop(conn);
            outcome
        })
        .await;
        map_worker_join(res, "write")
    }

    /// #10749 — execute a synchronous read-only `rusqlite` closure off the
    /// Tokio worker threads via `tokio::task::spawn_blocking`, using the
    /// bounded WAL read-only pool when available and falling back to
    /// [`Self::state`] for `:memory:` / single-connection stores.
    async fn with_read<T, F>(&self, op: F) -> StoreResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&rusqlite::Connection) -> StoreResult<T> + Send + 'static,
    {
        let res = if let Some(pool) = self.read_pool.as_ref().map(Arc::clone) {
            crate::runtime_context::spawn_blocking_with_tracing(move || {
                run_read_op(|| pool.with_conn(op))
            })
            .await
        } else {
            let conn = self.state.lock_owned().await;
            crate::runtime_context::spawn_blocking_with_tracing(move || {
                run_read_op(|| {
                    if let Err(e) = crate::storage::connection::ensure_autocommit(&conn) {
                        return Err(StoreError::Backend(BoxBackendError::new(format!(
                            "sqlite reader fallback transaction unclearable: {e}"
                        ))));
                    }
                    op(&conn)
                })
            })
            .await
        };
        map_worker_join(res, "read")
    }

    /// #10749 — `spawn_blocking` write bridge for `#4023` in-transaction
    /// [`crate::storage::StoredNamespaceAuthorizer`] callbacks without `unsafe`
    /// or blocking Tokio workers. Fails closed (`false`) if cancelled.
    async fn with_write_ns_auth<T, F>(
        &self,
        authorize_stored: crate::storage::StoredNamespaceAuthorizer<'_>,
        op: F,
    ) -> StoreResult<T>
    where
        T: Send + 'static,
        F: FnOnce(
                &mut rusqlite::Connection,
                crate::storage::StoredNamespaceAuthorizer<'_>,
            ) -> StoreResult<T>
            + Send
            + 'static,
    {
        let (req_tx, mut req_rx) =
            tokio::sync::mpsc::unbounded_channel::<(String, std::sync::mpsc::SyncSender<bool>)>();
        // Acquire the async writer lock BEFORE spawning the blocking task so
        // cancelling a queued future never spawns a detached writer that runs
        // later, and propagate the caller's tracing dispatch + span across
        // the `spawn_blocking` boundary.
        let mut conn = self.state.lock_owned().await;
        let handle = crate::runtime_context::spawn_blocking_with_tracing(move || {
            let auth = move |ns: &str| -> bool {
                let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
                if req_tx.send((ns.to_string(), reply_tx)).is_err() {
                    return false;
                }
                reply_rx.recv().unwrap_or(false)
            };
            let outcome = run_write_op(&mut conn, |c| op(c, &auth));
            drop(conn);
            outcome
        });
        while let Some((ns, reply_tx)) = req_rx.recv().await {
            let _ = reply_tx.send(authorize_stored(&ns));
        }
        map_worker_join(handle.await, "write")
    }

    /// #10749 — `spawn_blocking` write bridge for `#4447` in-transaction
    /// [`crate::storage::ByIdNamespaceAuthorizer`] callbacks without `unsafe`
    /// or blocking Tokio workers. Fails closed (`false`) if cancelled.
    async fn with_write_by_id_auth<T, F>(
        &self,
        authorize_stored: crate::storage::ByIdNamespaceAuthorizer<'_>,
        op: F,
    ) -> StoreResult<T>
    where
        T: Send + 'static,
        F: FnOnce(
                &mut rusqlite::Connection,
                crate::storage::ByIdNamespaceAuthorizer<'_>,
            ) -> StoreResult<T>
            + Send
            + 'static,
    {
        let (req_tx, mut req_rx) = tokio::sync::mpsc::unbounded_channel::<(
            String,
            String,
            std::sync::mpsc::SyncSender<bool>,
        )>();
        let mut conn = self.state.lock_owned().await;
        let handle = crate::runtime_context::spawn_blocking_with_tracing(move || {
            let auth = move |id: &str, ns: &str| -> bool {
                let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
                if req_tx
                    .send((id.to_string(), ns.to_string(), reply_tx))
                    .is_err()
                {
                    return false;
                }
                reply_rx.recv().unwrap_or(false)
            };
            let outcome = run_write_op(&mut conn, |c| op(c, &auth));
            drop(conn);
            outcome
        });
        while let Some((id, ns, reply_tx)) = req_rx.recv().await {
            let _ = reply_tx.send(authorize_stored(&id, &ns));
        }
        map_worker_join(handle.await, "write")
    }

    /// Path the adapter opened. Useful for diagnostics and for
    /// callers that need to spawn subprocesses (backup, rekey).
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// #9057 — unfiltered by-id read, the twin of
    /// [`crate::store::postgres::PostgresStore::get_any`]: it returns a
    /// tombstoned or quarantined row instead of folding it into `None`.
    /// Reached only through the concrete adapter (`as_any().downcast_ref`),
    /// never the `MemoryStore` trait, so it is never a caller-facing
    /// content read; the federated consolidate finalize uses it to read
    /// back the sources it has just tombstoned.
    ///
    /// # Errors
    ///
    /// The boxed storage error on SQL failure.
    pub async fn get_any(&self, id: &str) -> StoreResult<Option<crate::models::Memory>> {
        let id = id.to_string();
        self.with_read(move |conn| crate::storage::get_any(conn, &id).map_err(box_err))
            .await
    }

    /// #8907 — the stored document bytes of row `id` (`None` when absent
    /// or not recall-visible). Concrete-adapter only, like [`Self::get_any`].
    ///
    /// # Errors
    ///
    /// The boxed storage error on SQL or fail-closed decrypt failure.
    pub async fn read_document_snapshot(
        &self,
        id: &str,
    ) -> StoreResult<Option<crate::storage::embed_cas::DocumentSnapshot>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            crate::storage::embed_cas::read_document(conn, &id)
                .map(|found| found.map(|(_, snapshot)| snapshot))
                .map_err(box_err)
        })
        .await
    }

    /// #8907 — the compare-and-set vector write of a re-embed: ONE
    /// statement that lands only while row `id` still holds `expected`.
    /// Returns the rows affected (`0` = the document moved on, nothing
    /// written).
    ///
    /// # Errors
    ///
    /// The record-stop gate, an empty vector or space, a dimension
    /// mismatch, or the boxed storage error.
    pub async fn update_embedding_if_document(
        &self,
        id: &str,
        embedding: &[f32],
        space: &str,
        expected: &crate::storage::embed_cas::DocumentSnapshot,
    ) -> StoreResult<u64> {
        self.gate_record_stop()?;
        crate::store::reject_unattributed_space(
            ai_memory_sal::sal_embed::OP_UPDATE_EMBEDDING_IF_DOCUMENT,
            space,
        )?;
        let id = id.to_string();
        let embedding = embedding.to_vec();
        let space = space.to_string();
        let expected = expected.clone();
        self.with_write(move |conn| {
            let rows = crate::storage::embed_cas::write_embedding(
                conn,
                &id,
                &embedding,
                &space,
                Some(&expected),
            )
            .map_err(box_err)?;
            Ok(u64::try_from(rows).unwrap_or(u64::MAX))
        })
        .await
    }

    /// #1955 R45 — SAL write-funnel gate. Returns
    /// [`StoreError::Stopped`] when the record plane is stopped so the
    /// SAL surface refuses with the typed error (503) rather than the
    /// `db::`-layer `Backend`-wrapped one.
    fn gate_record_stop(&self) -> StoreResult<()> {
        // Key off `record_stop_key` (the connection's resolved path captured
        // at open), NOT `self.path` (the raw open path) — see the
        // `record_stop_key` field doc for why the two can diverge and why
        // that split silently degraded SAL-layer stop enforcement on macOS.
        crate::store::record_stop::gate_sqlite_path(&self.record_stop_key)
    }

    /// `#10830` (`SEC-P1-5` + `PERF-P1-1`) — lock-free SAL read-freeze gate.
    /// Refuses with [`StoreError::Stopped`] ONLY when `freeze_reads == true`.
    fn gate_read_freeze(&self) -> StoreResult<()> {
        crate::store::record_stop::gate_read_sqlite_path(&self.record_stop_key)
    }
}

#[cfg(not(test))]
fn owner_gate_test_hook(_id: &str) {}

/// #3957 — test-only interleave point between the ownership gate and the
/// write it authorises. A cell arms it for ONE row id; any other id (a
/// concurrent test on another row) passes through untouched. Compiled out
/// of every non-test build.
#[cfg(test)]
type OwnerGateHook = Box<dyn FnOnce() + Send>;
/// Keyed by row id so concurrently running cells never replace each
/// other's armed hook.
#[cfg(test)]
pub(crate) static OWNER_GATE_TEST_HOOK: std::sync::Mutex<
    Option<std::collections::HashMap<String, OwnerGateHook>>,
> = std::sync::Mutex::new(None);

#[cfg(test)]
fn owner_gate_test_hook(id: &str) {
    let hook = OWNER_GATE_TEST_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_mut()
        .and_then(|armed| armed.remove(id));
    if let Some(f) = hook {
        f();
    }
}

#[cfg(test)]
#[allow(unused_imports)]
use crate::models::{AgentRegistration, ConfidenceSource, Memory, MemoryLink, Tier, field_names};
#[cfg(test)]
#[allow(unused_imports)]
use crate::quotas::{self, QuotaStatus};
#[cfg(test)]
#[allow(unused_imports)]
use crate::store::{
    ArchiveImportOutcome, Capabilities, CaptureTurnResult, CaptureTurnWrite, Filter, MemoryStore,
    ReplayTranscriptEntry, UpdatePatch, VerifyFilter, VerifyLinkReport, VerifyReport,
};
#[cfg(test)]
#[allow(unused_imports)]
use errors::*;
#[cfg(test)]
#[allow(unused_imports)]
use owner_gate::*;

#[cfg(test)]
mod delete_link_owner_9466;
#[cfg(test)]
mod owner_gate_txn_3957;
#[cfg(test)]
mod reclassify_txn_5084_tests;
#[cfg(test)]
mod sqlite_tests;
