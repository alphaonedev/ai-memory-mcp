// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! In-tree `SqliteStore` adapter. Wraps the existing `crate::db` free
//! functions so the production path can migrate to the SAL trait
//! gradually. No behavior change vs. calling `crate::db` directly —
//! this is a thin shim whose only job is to prove the trait surface
//! fits the shape of the shipped code.

use crate::models::ConfidenceSource;
use crate::models::field_names;
use std::path::PathBuf;
use std::sync::Arc;

use rusqlite::OptionalExtension;
use tokio::sync::Mutex;

use crate::db;
use crate::models::{AgentRegistration, Memory, MemoryLink, Tier};
use crate::storage::execute_owner_8577 as execute_owner;

mod archive_migrate_9946;
mod wal_pool;

use super::{
    ArchiveImportOutcome, BoxBackendError, CallerContext, Capabilities, CaptureTurnResult,
    CaptureTurnWrite, Filter, MemoryStore, ReplayTranscriptEntry, StoreError, StoreResult,
    UpdatePatch, VerifyFilter, VerifyLinkReport, VerifyReport,
};
use crate::quotas::{self, QuotaStatus};

/// #10749 — shared vector search index handle matching
/// [`crate::handlers::AppState::vector_index`].
pub type SharedVectorIndex = Arc<Mutex<Option<Box<dyn crate::hnsw::VectorSearchIndex>>>>;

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

/// SAL adapter over the existing bundled-SQLite storage. Holds an
/// `Arc<Mutex<Connection>>` for serialized writes plus a bounded WAL read-only
/// connection pool (`read_pool`) for concurrent reads. All synchronous
/// `rusqlite` work runs off Tokio worker threads via
/// `tokio::task::spawn_blocking` ([`Self::with_write`] / [`Self::with_read`]).
pub struct SqliteStore {
    state: Arc<Mutex<rusqlite::Connection>>,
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
        if let Err(e) = crate::store::record_stop::seed_from_conn(&conn) {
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
        let state = Arc::new(Mutex::new(conn));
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
        if let Err(e) = crate::store::record_stop::seed_from_conn(&conn) {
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
        let state = Arc::new(Mutex::new(conn));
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
    /// [`MemoryStore::recall_hybrid`] uses the ANN index instead of falling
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
        let mut conn = Arc::clone(&self.state).lock_owned().await;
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
            let conn = Arc::clone(&self.state).lock_owned().await;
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
        let mut conn = Arc::clone(&self.state).lock_owned().await;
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
        let mut conn = Arc::clone(&self.state).lock_owned().await;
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
            crate::store::embed_cas::OP_UPDATE_EMBEDDING_IF_DOCUMENT,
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

    /// The one funnel of [`MemoryStore::archive_purge`] and
    /// [`MemoryStore::archive_purge_all`] (#9945).
    ///
    /// #936 (security-critical, 2026-05-20) — owner-vs-caller gate.
    /// Same posture as the postgres branch: non-admin callers are
    /// constrained to rows whose `metadata.agent_id` matches the
    /// caller (with the inbox-target carve-out); admin callers
    /// (`ctx.bypass_visibility == true`) bypass the filter. The shared
    /// admin-role allowlist at `handlers::admin_role::require_admin`
    /// exclusively controls who reaches the bypass branch.
    async fn archive_purge_bounded(
        &self,
        ctx: &CallerContext,
        bound: crate::validate::ArchivePurgeBound,
    ) -> StoreResult<usize> {
        self.gate_record_stop()?;
        let bypass = ctx.bypass_visibility;
        let principal = ctx.effective_principal().to_string();
        self.with_write(move |conn| {
            if bypass {
                db::purge_archive(conn, bound).map_err(box_err)
            } else {
                db::purge_archive_for_caller(conn, &principal, bound).map_err(box_err)
            }
        })
        .await
    }
}

/// NOTICE 4c / E-3 — the one verdict for a memory row: its in-row seal
/// verifies against the owner's anchored key (current or retired within its
/// validity window, #10111) AND the one completeness verifier
/// (`row_attest::sqlite::verify_sqlite`) finds no defect in the store and
/// does not name this id. #10094: a row drift (a live row with no, a stale or
/// a delete attestation, and a table head those drifts explain) fails only
/// the rows it names; any store-wide defect makes every row unverified (fail
/// closed: a broken signature, chain, seal or unexplained head cannot be
/// pinned on one row). The rule is `Report::memory_verified`.
///
/// #10171: any [`crate::identity::session_signer::SealDefect`] (including
/// `Unanchored`, `UnknownAgent`, `UnknownKey`, `OutOfRange`, `OtherAgent`,
/// `BadTime`, `MalformedSignature`) is recorded in `findings` so callers see
/// the exact defect reason rather than a bare `false`.
fn memory_signature_verdict(
    conn: &rusqlite::Connection,
    mem: &Memory,
    findings: &mut Vec<String>,
) -> StoreResult<bool> {
    match crate::identity::session_signer::verify_row_seal(mem) {
        crate::identity::session_signer::StoredSealCheck::Verified { .. } => {}
        crate::identity::session_signer::StoredSealCheck::Unsealed => return Ok(false),
        crate::identity::session_signer::StoredSealCheck::Defect(defect) => {
            findings.push(defect.to_string());
            return Ok(false);
        }
    }
    let report = crate::storage::row_attest::sqlite::verify_sqlite(conn).map_err(box_err)?;
    Ok(report.memory_verified(&mem.id))
}

fn box_err<E: std::fmt::Display + 'static>(e: E) -> StoreError {
    if let Some(detail) = schema_ahead_detail(&e) {
        return StoreError::SchemaAheadOfBinary { detail };
    }
    StoreError::Backend(BoxBackendError::new(e.to_string()))
}

/// #8557 / #8790 — the stored-object owner refusal as the ONE
/// `PermissionDenied` envelope the postgres twin returns; anything else is
/// a backend error.
fn owner_refusal_or_backend(e: &anyhow::Error, target: &str) -> StoreError {
    if crate::identity::object_owner::is_owner_refusal(e) {
        StoreError::PermissionDenied {
            action: crate::identity::object_owner::OWNER_GATE_ACTION.to_string(),
            target: target.to_string(),
            reason: crate::errors::msg::CALLER_DOES_NOT_OWN_OBJECT.to_string(),
        }
    } else {
        box_anyhow_ref(e)
    }
}

/// [`box_err`] for a BORROWED `anyhow::Error` (a delegate that first inspects
/// the chain for its own typed variant): same #5035 schema-ahead recovery.
fn box_anyhow_ref(e: &anyhow::Error) -> StoreError {
    match e.downcast_ref::<crate::storage::StorageError>() {
        Some(crate::storage::StorageError::SchemaAheadOfBinary { detail }) => {
            StoreError::SchemaAheadOfBinary {
                detail: detail.clone(),
            }
        }
        _ => StoreError::Backend(BoxBackendError::new(e.to_string())),
    }
}

/// v1.0.0 #5035 — recover the lifetime schema-ahead refusal raised by the
/// shared `db::` write gate (`record_stop::gate_storage_conn`) so the SAL
/// caller gets the typed [`StoreError::SchemaAheadOfBinary`] (HTTP 503,
/// `SCHEMA_AHEAD_OF_BINARY`) instead of a flattened backend string — the same
/// variant the postgres adapter returns. Every delegate funnels through
/// [`box_err`], so the downcast lives here once rather than at ~200 sites.
fn schema_ahead_detail(e: &dyn std::any::Any) -> Option<String> {
    let se = match e.downcast_ref::<anyhow::Error>() {
        Some(chain) => chain.downcast_ref::<crate::storage::StorageError>(),
        None => e.downcast_ref::<crate::storage::StorageError>(),
    }?;
    match se {
        crate::storage::StorageError::SchemaAheadOfBinary { detail } => Some(detail.clone()),
        _ => None,
    }
}

/// #7097 - the action label of an archive refusal; the postgres adapter
/// reports the same string in its `PermissionDenied`.
const ARCHIVE_ACTION: &str = "archive";

/// #7097 - does a LIVE row with this id exist? (A missing id is skipped by
/// `archive_by_ids`; a live row the caller may not touch refuses the batch.)
const SQL_LIVE_ROW_METADATA: &str = "SELECT metadata FROM memories WHERE id = ?1";

fn live_row_metadata(
    conn: &rusqlite::Connection,
    id: &str,
) -> rusqlite::Result<Option<serde_json::Value>> {
    use rusqlite::OptionalExtension;
    let raw: Option<String> = conn
        .query_row(SQL_LIVE_ROW_METADATA, [id], |r| r.get(0))
        .optional()?;
    // A live row whose metadata cannot be parsed has no provable owner: it
    // is still a live row, so surface it as an empty object (unstamped).
    Ok(raw.map(|m| serde_json::from_str(&m).unwrap_or_else(|_| serde_json::json!({}))))
}

/// #7097 / #7596 - the typed refusal for a LIVE row the caller may not
/// archive, `None` for an absent id (a silent skip). An unstamped row carries
/// the postgres reason (`REASON_UNSTAMPED_TENANT_ARCHIVE`); a foreign stamped
/// row carries the bare `CALLER_DOES_NOT_OWN_MEMORY` and the owner goes only
/// to the AUTHZ trace (#3426), exactly as the postgres twin does.
fn archive_refusal(
    conn: &rusqlite::Connection,
    id: &str,
    caller: &str,
) -> rusqlite::Result<Option<StoreError>> {
    let Some(metadata) = live_row_metadata(conn, id)? else {
        return Ok(None);
    };
    let stamp = crate::identity::owner_stamp::OwnerStamp::of(&metadata);
    let reason = if stamp.is_unstamped() {
        crate::errors::msg::REASON_UNSTAMPED_TENANT_ARCHIVE.to_string()
    } else {
        let owner = stamp.owner_for_display();
        tracing::warn!(
            target: crate::handlers::AUTHZ_TRACE_TARGET,
            "sal owner-gate refusal on {ARCHIVE_ACTION}: caller {caller} != owner {owner} (id={id})"
        );
        crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY.to_string()
    };
    Ok(Some(StoreError::PermissionDenied {
        action: ARCHIVE_ACTION.to_string(),
        target: id.to_string(),
        reason,
    }))
}

/// #7099 / #7111 — map the typed `(title, namespace)` slot refusal a routed
/// create funnel returns (`insert_inner`, the consolidate destination
/// admission) onto the SAL `Conflict` the postgres adapter returns. The id is
/// carried verbatim, so a hidden holder (empty id) is never named; write-clock
/// refusals (#10403) fall through to [`write_funnel_err`]. It DECIDES nothing:
/// the admission already ran.
fn slot_conflict_or_backend(e: anyhow::Error) -> StoreError {
    match e.downcast_ref::<crate::storage::ConflictError>() {
        Some(c) => StoreError::Conflict {
            id: c.existing_id.clone(),
        },
        None => write_funnel_err(e),
    }
}

/// #10403 / #10407 — a write funnel error: a refused write clock is the ONE
/// `IntegrityFailed` envelope with the shared reason text the postgres twin
/// returns (`PgWriteClock`), and a post-redaction secret-screen refusal is
/// `InvalidInput` matching the postgres twin; anything else stays a backend
/// detail.
fn write_funnel_err(e: anyhow::Error) -> StoreError {
    match e.downcast::<crate::models::write_clock::WriteClockError>() {
        Ok(refused) => StoreError::IntegrityFailed {
            detail: refused.to_string(),
        },
        Err(other) => match other.downcast::<crate::secret_screen::ResidualRefusal>() {
            Ok(refused) => StoreError::InvalidInput {
                detail: refused.to_string(),
            },
            Err(rest) => box_err(rest),
        },
    }
}

/// #10403 — an idempotent capture / recover funnel error. These funnels
/// carry a string error (`<CODE>: <detail>`), so a refused write clock is
/// recognised by its exact text: the `MEMORY_INSERT_FAILED` envelope around
/// the very refusal `canonical_memory_clocks` gives for the same memory
/// (the captured row differs from `memory` only in metadata). Only that
/// exact string becomes the `IntegrityFailed` envelope the postgres twin
/// returns; every other failure (a begin, dedup or commit outage) keeps its
/// own backend detail and is never reported as a clock refusal.
fn idempotent_write_err(memory: &Memory, e: String) -> StoreError {
    if let Err(refused) = crate::models::write_clock::canonical_memory_clocks(memory) {
        let detail = refused.to_string();
        if e == format!("{}: {detail}", crate::storage::ERR_MEMORY_INSERT) {
            return StoreError::IntegrityFailed { detail };
        }
    }
    box_err(e)
}
/// #4447 — map the typed in-transaction by-id refusal onto the ONE
/// `PermissionDenied` envelope the postgres adapter returns (error parity);
/// anything else stays a backend detail.
fn by_id_refusal(e: anyhow::Error, action: &str) -> StoreError {
    match e.downcast::<crate::storage::InboundByIdNamespaceRefused>() {
        Ok(refused) => StoreError::PermissionDenied {
            action: action.to_string(),
            target: refused.id.clone(),
            reason: refused.to_string(),
        },
        Err(other) => box_err(other),
    }
}

/// #10062 — keep the typed sealed-row export refusal typed across this
/// adapter: [`StoreError::SealedExportRefused`] (code
/// `SEALED_EXPORT_REFUSED`, HTTP 409), exactly what the postgres adapter
/// returns (backend parity). Anything else stays a backend detail.
fn export_refusal(e: anyhow::Error) -> StoreError {
    match e.downcast::<crate::export_sealed::SealedExportRefused>() {
        Ok(refused) => StoreError::SealedExportRefused(refused),
        Err(other) => box_err(other),
    }
}

/// Map the typed coordination-guard refusal onto the SAL error: quota and
/// validation keep their structural variants (the postgres twin maps
/// `prepare_action` to `IntegrityFailed` the same way); a driver fault
/// stays a backend detail, byte-identical to the pre-typed funnel.
fn memory_guard_err(e: crate::errors::MemoryError) -> StoreError {
    match e {
        crate::errors::MemoryError::QuotaExceeded(quota) => StoreError::QuotaExceeded {
            agent_id: quota.agent_id,
            namespace: quota.namespace,
            limit: quota.limit.as_str().to_string(),
            current: quota.current,
            max: quota.max,
        },
        crate::errors::MemoryError::ValidationFailed(detail) => {
            StoreError::IntegrityFailed { detail }
        }
        crate::errors::MemoryError::AuditTrailUnavailable(reason) => {
            StoreError::AuditTrailUnavailable { reason }
        }
        crate::errors::MemoryError::SchemaAheadOfBinary(detail) => {
            StoreError::SchemaAheadOfBinary { detail }
        }
        other => box_err(other.message()),
    }
}

/// v1.0.0 #3474 — SAL-layer `GovernedAction` back to its `models` twin, the
/// inverse of the `From` impl in `store::mod`. The two enums exist so the
/// trait surface need not import the models crate at every site; the sqlite
/// adapter delegates to a `db::` free function that speaks the models form.
fn models_governed_action(action: super::GovernedAction) -> crate::models::GovernedAction {
    match action {
        super::GovernedAction::Store => crate::models::GovernedAction::Store,
        super::GovernedAction::Delete => crate::models::GovernedAction::Delete,
        super::GovernedAction::Promote => crate::models::GovernedAction::Promote,
        super::GovernedAction::Reflect => crate::models::GovernedAction::Reflect,
    }
}

/// Preserve the #3464 authorization refusal across the sqlite SAL adapter so
/// callers receive the same typed 403 as PostgreSQL, never a backend-shaped
/// 500. Every other storage failure retains the established mapping.
fn pubkey_bind_err(error: anyhow::Error, agent_id: &str) -> StoreError {
    use crate::identity::pubkey_bind::{BackfillBoundAtError, BindProofError, StorageAuthRefusal};
    if let Some(bound_at_err) = error.downcast_ref::<BackfillBoundAtError>().or_else(|| {
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<BackfillBoundAtError>())
    }) {
        return StoreError::IntegrityFailed {
            detail: bound_at_err.to_string(),
        };
    }
    if error.downcast_ref::<BindProofError>().is_some()
        || error.downcast_ref::<StorageAuthRefusal>().is_some()
    {
        let reason = error
            .downcast_ref::<StorageAuthRefusal>()
            .copied()
            .or_else(|| {
                error
                    .chain()
                    .find_map(|cause| cause.downcast_ref::<StorageAuthRefusal>().copied())
            })
            .map_or(StorageAuthRefusal::AUDIT_UNCLASSIFIED_REFUSAL, |cause| {
                cause.audit_reason()
            });
        StoreError::PermissionDenied {
            action: crate::handlers::BIND_AGENT_PUBKEY_ACTION.to_string(),
            target: agent_id.to_string(),
            reason: reason.to_string(),
        }
    } else {
        box_err(error)
    }
}

/// #9466 — the one `delete_link` owner read: the raw `metadata` column of
/// row `id`, unfiltered by lifecycle (a tombstoned endpoint is still
/// owner-checked). `None` = no such row. A query error is returned as
/// `what: <error>`, the same context words the postgres adapter uses.
const DELETE_LINK_METADATA_SQL: &str = crate::storage::MEMORY_METADATA_BY_ID_SQL;

/// #9466 — the decoded `metadata` of a present endpoint row, or `None` when
/// the column is not JSON text (never folded to `{}`: that would read the
/// row as unstamped and could take the legacy-unowned admission).
fn delete_link_metadata(
    conn: &rusqlite::Connection,
    id: &str,
    what: &str,
) -> StoreResult<Option<Option<serde_json::Value>>> {
    let raw: Option<rusqlite::types::Value> = conn
        .query_row(
            crate::store::delete_link_owner_sql(id, DELETE_LINK_METADATA_SQL),
            rusqlite::params![id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| box_err(format!("{what}: {e}")))?;
    Ok(raw.map(|value| match value {
        rusqlite::types::Value::Text(text) => serde_json::from_str(&text).ok(),
        _ => None,
    }))
}

/// Parity finding #4 (2026-08) — SAL-level caller-owns mutation gate for
/// the sqlite adapter's `update` / `delete`.
///
/// Pre-fix this adapter discarded `ctx` entirely: the ownership check
/// existed ONLY in the sqlite HTTP handler
/// (`handlers::parity::require_caller_owns_memory`) and the MCP mutate
/// tools, so any OTHER SAL caller — CLI, internal surfaces, federation,
/// any future code path — could rewrite or delete another tenant's row by
/// id. The gate belongs at the SAL layer so every `MemoryStore` trait
/// caller is owner-checked uniformly, not at handlers each new caller must
/// remember to re-implement.
///
/// SCOPE — this arm covers `MemoryStore` trait callers ONLY, so "every
/// surface" is not literal: the MCP paths that bypass the trait and mutate
/// a bare `rusqlite::Connection` never reach it, and their posture is
/// whatever their own call site applies. `mcp::tools::delete` re-applies
/// this very same lenient [`crate::visibility::caller_owns_for_mutation`]
/// predicate before `db::delete`, so it matches this arm exactly. The
/// `mcp::tools::store::synthesis` merge still bypasses this SAL arm
/// (bare `rusqlite::Connection`, never a `SqliteStore`) — but #3173
/// closed the owner-check gap **on that MCP path**: it filters
/// `db::find_synthesis_candidates` to rows the caller may mutate
/// before the curator sees them, and re-checks ownership at every
/// `update`/`delete` verdict (refuse, never silent skip). The
/// candidate probe itself stays NAMESPACE-scoped; the gate is the
/// MCP caller, not this adapter. That split is recorded here
/// deliberately — a SAL gate cannot cover a caller that never
/// constructs a store — so a future reader does not mistake this arm
/// for a whole-crate chokepoint.
///
/// SEMANTICS — the ONE cross-backend unstamped-row policy (#3124).
/// This delegates to the canonical, shared
/// [`crate::visibility::caller_owns_for_mutation`] predicate — the same
/// one every MCP mutate tool uses (`mcp::tools::{update, delete, promote,
/// link, kg_invalidate}`) and the twin of the HTTP
/// `require_caller_owns_memory` gate (src/handlers/parity.rs). An
/// UNSTAMPED row (no / null / `""` `metadata.agent_id`: legacy /
/// pre-v0.6.3 / migrated) is decided by `AI_MEMORY_UNSTAMPED_MUTATION`:
/// admitted with a WARN + counter under `warn` (the default, and this
/// arm's pre-#3124 outcome — refusing outright would turn today-writable
/// legacy rows into inaccessible ones, the data-loss mode the #3115 panel
/// rejected), refused under `refuse`. A MALFORMED (non-string) owner is
/// never matched. Postgres's own #1412/#1628 funnels keep refusing an
/// unstamped row in both postures — `warn` never loosens a funnel that
/// already refused; under `refuse` the two backends agree on every funnel.
///
/// `allow_inbox` mirrors the established per-verb convention exactly:
/// `false` for update/promote (an inbox recipient must not rewrite the
/// sender's row) and `true` for delete (the recipient MAY delete a message
/// addressed to it after consuming it).
///
/// Admin/operator paths (`bypass_visibility = true`, i.e.
/// `CallerContext::for_admin`) skip the gate, same as the SAL-level
/// scope=private read filter. Tenant-facing handlers MUST NOT pass a
/// bypass context.
///
/// Synchronous by design (rust-1.98 CONCURRENCY-24: no `.await` in the
/// body, and `rusqlite::Connection` is `!Sync`, so an `async fn` holding
/// `&Connection` would produce a non-`Send` future the `#[async_trait]`
/// boxing rejects). Callers already hold the connection guard.
fn assert_caller_owns_for_mutation(
    conn: &rusqlite::Connection,
    ctx: &CallerContext,
    id: &str,
    action: &str,
    allow_inbox: bool,
    funnel: &'static str,
) -> StoreResult<()> {
    if ctx.bypass_visibility {
        return Ok(());
    }
    let Some(target) = db::get(conn, id).map_err(box_err)? else {
        return Err(StoreError::NotFound { id: id.to_string() });
    };
    let caller = ctx.effective_principal();
    if crate::visibility::caller_owns_for_mutation(
        &target,
        caller,
        allow_inbox,
        crate::identity::owner_stamp::MutationSite::sqlite(funnel),
    ) {
        return Ok(());
    }
    let stamp = crate::identity::owner_stamp::OwnerStamp::of(&target.metadata);
    let reason = if stamp.is_unstamped() {
        // #3124 — `AI_MEMORY_UNSTAMPED_MUTATION=refuse`: the same stable
        // reason the postgres twin carries for an unstamped row.
        crate::identity::owner_stamp::REASON_UNSTAMPED_REFUSED.to_string()
    } else {
        // #3426 — the refusal reason is the bare SSOT message. Pre-fix it
        // interpolated the ROW OWNER's agent id, which
        // `store_err_to_response` renders straight into the 403 body (the
        // sanitizer only redacts URLs and filesystem paths, not
        // principals), so a refused cross-tenant caller learned WHO holds
        // the row. The owner is emitted only to the structured AUTHZ trace
        // below. Matches the postgres link gate, which already refused
        // with the bare const.
        let owner = stamp.owner_for_display();
        tracing::warn!(
            target: crate::handlers::AUTHZ_TRACE_TARGET,
            "sal owner-gate refusal on {action}: caller {caller} != owner {owner} (id={id})"
        );
        crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY.to_string()
    };
    Err(StoreError::PermissionDenied {
        action: action.to_string(),
        target: id.to_string(),
        reason,
    })
}

/// #8564 — the owner gate of an approved delete / tier-bump execute: the
/// row must be stamped and owned by the agent that REQUESTED the action
/// (the approver only admits it). An unstamped row is refused in every
/// posture, matching the Postgres arms; the inbox carve-out is off.
fn execute_owner_gate(
    conn: &rusqlite::Connection,
    ctx: &CallerContext,
    pa: &crate::models::PendingAction,
    mid: &str,
    arm: db::ExecuteArm,
) -> StoreResult<()> {
    // #8495 r4 Option C, 3-agent vote (6def5ab6): the caller's context
    // decides. A bypass context (federated decide, after its peer-scope
    // check; parity doc federation_signing_check.rs:86-112) keeps its
    // bypass; only a tenant context is gated on the row owner.
    if ctx.bypass_visibility {
        return Ok(());
    }
    let (action, _) = execute_owner::arm_labels(arm);
    let Some(target) = db::get(conn, mid).map_err(box_err)? else {
        return Err(StoreError::NotFound {
            id: mid.to_string(),
        });
    };
    execute_owner::check_execute_owner(&target, pa.requested_by.as_str(), arm)
        .map_err(|refusal| owner_refusal_error(&refusal, action, mid))
}

/// The `PermissionDenied` envelope of an [`execute_owner::ExecuteOwnerRefusal`].
/// The row owner goes only to the structured AUTHZ trace, never the reason
/// that `store_err_to_response` renders into the 403 body (#3426).
fn owner_refusal_error(
    refusal: &execute_owner::ExecuteOwnerRefusal,
    action: &str,
    mid: &str,
) -> StoreError {
    if let execute_owner::ExecuteOwnerRefusal::NotOwner { owner } = refusal {
        tracing::warn!(
            target: crate::handlers::AUTHZ_TRACE_TARGET,
            "sal owner-gate refusal on {action}: requester != owner {owner} (id={mid})"
        );
    }
    StoreError::PermissionDenied {
        action: action.to_string(),
        target: mid.to_string(),
        reason: refusal.reason().to_string(),
    }
}

/// #8577 — the owner rule as a precondition of the approval vote: run on a
/// tenant decide entry AFTER the eligibility refusals and BEFORE the vote is
/// written, so a refusal writes the forensic row and leaves the pending row
/// `pending`. A missing target is left to the execute step.
fn approve_owner_precondition(
    conn: &rusqlite::Connection,
    pa: &crate::models::PendingAction,
) -> anyhow::Result<()> {
    let Some((arm, mid)) = execute_owner::execute_arm_target(pa) else {
        return Ok(());
    };
    let Some(target) = db::get(conn, mid)? else {
        return Ok(());
    };
    if let Err(refusal) = execute_owner::check_execute_owner(&target, pa.requested_by.as_str(), arm)
    {
        execute_owner::record_owner_refusal(conn, pa);
        let (action, _) = execute_owner::arm_labels(arm);
        return Err(anyhow::Error::new(owner_refusal_error(
            &refusal, action, mid,
        )));
    }
    Ok(())
}

/// #8577 — `db::approve_with_approver_type` for a SAL decide entry: a tenant
/// context runs the owner precondition before the vote, a bypass context
/// (federation) does not.
fn approve_for_ctx(
    conn: &rusqlite::Connection,
    ctx: &CallerContext,
    pending_id: &str,
    approver_agent_id: &str,
) -> StoreResult<db::ApproveOutcome> {
    let precondition: Option<db::ApprovePrecondition<'_>> = if ctx.bypass_visibility {
        None
    } else {
        Some(&approve_owner_precondition)
    };
    db::approve_with_approver_type_gated(
        conn,
        pending_id,
        approver_agent_id,
        db::ApproveSurface::Http,
        precondition,
    )
    .map_err(|e| e.downcast::<StoreError>().unwrap_or_else(box_err))
}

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

#[cfg(not(test))]
fn owner_gate_test_hook(_id: &str) {}

#[cfg(test)]
mod delete_link_owner_9466;
#[cfg(test)]
mod owner_gate_txn_3957;
#[cfg(test)]
mod reclassify_txn_5084_tests;

// #1709 Pillar 1 — the actions SELECT column list + row mapping live in
// `crate::actions` (shared with the MCP `memory_action_*` handlers, which hold
// a bare Connection). Referenced below as `crate::actions::{ACTION_SELECT_SQL,
// row_to_action}`.

// #1709 Pillar 1 — the `leases` SELECT column list + row mapping + the four
// lease operations live in `crate::actions` (shared with the MCP
// `memory_lease_*` handlers, which hold a bare Connection). Referenced below
// as `crate::actions::{LEASE_SELECT_BY_ID_SQL, row_to_lease, lease_*}`.

/// #7090 — group a batch by `(quota agent, namespace)` and record one quota
/// increment per group inside the caller's open transaction. Mirrors the
/// postgres `store_batch` grouping: every input row counts (in-batch
/// duplicates included, each was a caller-requested write); the agent is the
/// row's `metadata.agent_id`, else the caller's; bytes are title + content.
/// Tenant callers get the in-transaction ceiling guard, admin contexts stay
/// record-only (per ERRORS-15 the typed quota refusal maps to
/// `StoreError::QuotaExceeded`).
fn record_batch_quota(
    conn: &rusqlite::Connection,
    ctx: &CallerContext,
    memories: &[Memory],
) -> StoreResult<()> {
    let mut groups: std::collections::BTreeMap<(String, String), (i64, i64)> =
        std::collections::BTreeMap::new();
    for memory in memories {
        let owner = match crate::storage::memory_agent_id(memory) {
            "" => ctx.agent_id.clone(),
            claimed => claimed.to_string(),
        };
        let bytes = crate::quotas::memory_charge_bytes(memory);
        let entry = groups
            .entry((owner, memory.namespace.clone()))
            .or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry.1.saturating_add(bytes);
    }
    for ((agent_id, namespace), (count, bytes)) in &groups {
        quotas::record_memory_batch_in_tx(
            conn,
            agent_id,
            namespace,
            *count,
            *bytes,
            !ctx.bypass_visibility,
        )
        .map_err(|e| match e {
            quotas::QuotaCheckError::Quota(q) => StoreError::QuotaExceeded {
                agent_id: q.agent_id,
                namespace: q.namespace,
                limit: q.limit.as_str().to_string(),
                current: q.current,
                max: q.max,
            },
            quotas::QuotaCheckError::Sql(e) => box_err(e),
        })?;
    }
    Ok(())
}

impl SqliteStore {
    #[allow(clippy::too_many_arguments)]
    async fn notify_inner(
        &self,
        ctx: &CallerContext,
        target_agent: &str,
        title: &str,
        payload: &str,
        priority: Option<i32>,
        tier: Option<&Tier>,
        why_trace: Option<&str>,
        system_metadata: Option<&serde_json::Map<String, serde_json::Value>>,
        idempotency_key: Option<&str>,
    ) -> StoreResult<super::NotifyOutcome> {
        // #4338 — refuse an invalid recipient before any quota charge, write
        // or wake; the shared validator never echoes the value.
        crate::validate::validate_notify_target(target_agent).map_err(|e| {
            StoreError::InvalidInput {
                detail: e.to_string(),
            }
        })?;
        // #8487 — a bad idempotency key is refused before any quota charge or
        // write; the error never echoes the key.
        let key = idempotency_key
            .map(crate::notify_dedup::validate_idempotency_key)
            .transpose()
            .map_err(|e| StoreError::InvalidInput {
                detail: e.to_string(),
            })?;
        // Compose the notify memory using the same shape as
        // `mcp::handle_notify`: a memory in `_inbox/<target_agent>` with
        // `metadata.target_agent_id` set so subsequent inbox pulls find it.
        let now = chrono::Utc::now().to_rfc3339();
        let resolved_tier = tier.cloned().unwrap_or(Tier::Short);
        let priority = priority.unwrap_or(5);
        // #3639 — unique stored title + verbatim subject (see
        // `crate::inbox_stored_title`); inserted refuse-on-conflict below.
        let row_id = uuid::Uuid::new_v4().to_string();
        let stored_title = crate::inbox_stored_title(title, &row_id);
        let mut metadata = serde_json::json!({
            "agent_id": &ctx.agent_id,
            (field_names::TARGET_AGENT_ID): target_agent,
            "notify": true,
            (crate::INBOX_SUBJECT_META_KEY): title,
        });
        // #2122 — caller-supplied covenant clause-1 rationale (the payload
        // is verbatim caller content, so the substrate never stamps its own
        // rationale here; see the trait docs).
        if let Some(wt) = why_trace.filter(|s| !s.trim().is_empty()) {
            metadata[crate::storage::META_KEY_WHY_TRACE] = serde_json::json!(wt);
        }
        // #8444 - system-stamped provenance lands at memory formation, never
        // via a post-hoc patch. Stamps overwrite any same-named key.
        if let Some(stamp) = system_metadata {
            for (k, v) in stamp {
                metadata[k.as_str()] = v.clone();
            }
        }
        // #8443: the payload is the sender's content, not the recipient's
        // (parity with the MCP notify funnel). A note to self is owner content.
        if ctx.agent_id != target_agent {
            crate::role_grounding::stamp_content_principal(
                &mut metadata,
                &crate::role_grounding::ContentPrincipal::from_agent_id_or_unknown(&ctx.agent_id),
            );
        }
        let mem = Memory {
            id: row_id,
            tier: resolved_tier,
            namespace: crate::inbox_namespace(target_agent),
            title: stored_title,
            content: payload.to_string(),
            tags: vec!["notify".to_string()],
            priority,
            confidence: 1.0,
            source: "notify".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata,
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
            cid: None,
            valid_from: None,
            valid_until: None,
        };
        let target_agent = target_agent.to_string();
        let title = title.to_string();
        let payload = payload.to_string();
        let sender_agent_id = ctx.agent_id.clone();
        let path = self.path.clone();
        self.with_write(move |conn| {
            // #3358 — trait-routed SQLite notify must enforce the same sender
            // quota as MCP/HTTP SQLite and PostgreSQL. The recipient owns the
            // inbox namespace, but the authenticated sender pays for the write.
            let payload_bytes =
                quotas::coordination_payload_bytes(&[&mem.title, &mem.content], &[&mem.metadata]);
            if let Some(key) = key.as_deref() {
                // #8487 — keyed delivery: probe, charge, insert and dedup row in
                // one funnel (`storage::notify_dedup::persist_keyed`).
                let digest = crate::notify_dedup::content_digest(
                    &target_agent,
                    &title,
                    &payload,
                    crate::models::normalize_priority(i64::from(priority)),
                    &mem.tier,
                );
                let delivery = crate::storage::notify_dedup::KeyedDelivery {
                    sender: &sender_agent_id,
                    target: &target_agent,
                    key,
                    digest: &digest,
                };
                return match crate::storage::notify_dedup::persist_keyed(
                    conn,
                    &mem,
                    &delivery,
                    payload_bytes,
                ) {
                    Ok(crate::storage::notify_dedup::KeyedOutcome::Inserted(new_id)) => {
                        crate::write_events::agent_notified(
                            conn,
                            &path,
                            &crate::write_events::AgentNotified {
                                recipient_agent_id: &target_agent,
                                sender_agent_id: &sender_agent_id,
                                inbox_row_id: &new_id,
                                namespace: &mem.namespace,
                                content: &payload,
                            },
                        );
                        Ok(super::NotifyOutcome {
                            id: new_id,
                            dedup_hit: false,
                        })
                    }
                    Ok(crate::storage::notify_dedup::KeyedOutcome::Hit(id)) => {
                        Ok(super::NotifyOutcome {
                            id,
                            dedup_hit: true,
                        })
                    }
                    Err(crate::storage::notify_dedup::KeyedError::Conflict { original_id }) => {
                        Err(StoreError::Conflict { id: original_id })
                    }
                    Err(crate::storage::notify_dedup::KeyedError::Quota(
                        quotas::QuotaCheckError::Quota(q),
                    )) => Err(StoreError::QuotaExceeded {
                        agent_id: q.agent_id,
                        namespace: q.namespace,
                        limit: q.limit.as_str().to_string(),
                        current: q.current,
                        max: q.max,
                    }),
                    Err(crate::storage::notify_dedup::KeyedError::Quota(
                        quotas::QuotaCheckError::Sql(e),
                    )) => Err(box_err(e)),
                    Err(crate::storage::notify_dedup::KeyedError::Db(e)) => Err(box_err(e)),
                };
            }
            // #4359 — also charges the per-sender aggregate row.
            match quotas::check_and_record_notify(
                conn,
                &sender_agent_id,
                &mem.namespace,
                payload_bytes,
            ) {
                Ok(()) => {}
                Err(quotas::QuotaCheckError::Quota(q)) => {
                    return Err(StoreError::QuotaExceeded {
                        agent_id: q.agent_id,
                        namespace: q.namespace,
                        limit: q.limit.as_str().to_string(),
                        current: q.current,
                        max: q.max,
                    });
                }
                Err(quotas::QuotaCheckError::Sql(e)) => return Err(box_err(e)),
            }
            match db::insert_no_overwrite(conn, &mem) {
                Ok(new_id) => {
                    // #3465 — the row is durable: wake the recipient on the
                    // in-process bus AND fan the `agent_notified` event to
                    // opted-in webhook subscribers.
                    crate::write_events::agent_notified(
                        conn,
                        &path,
                        &crate::write_events::AgentNotified {
                            recipient_agent_id: &target_agent,
                            sender_agent_id: &sender_agent_id,
                            inbox_row_id: &new_id,
                            namespace: &mem.namespace,
                            content: &payload,
                        },
                    );
                    Ok(super::NotifyOutcome {
                        id: new_id,
                        dedup_hit: false,
                    })
                }
                Err(e) => {
                    if let Err(refund_err) =
                        quotas::refund_notify(conn, &sender_agent_id, &mem.namespace, payload_bytes)
                    {
                        quotas::log_refund_op_failed(&sender_agent_id, &refund_err);
                    }
                    Err(box_err(e))
                }
            }
        })
        .await
    }
}

#[async_trait::async_trait]
impl MemoryStore for SqliteStore {
    async fn write_durability(&self) -> StoreResult<crate::write_receipt::WriteDurability> {
        self.with_read(move |conn| {
            crate::write_receipt::WriteDurability::sqlite(conn).map_err(box_err)
        })
        .await
    }

    fn capabilities(&self) -> Capabilities {
        // #1670 — the two transaction-related bits mean DIFFERENT things;
        // sqlite honestly holds one but not the other:
        //
        // * ATOMIC_MULTI_WRITE ("atomic multi-row writes ... under one
        //   transaction") IS advertised: every multi-write op on this
        //   adapter runs as a single `BEGIN IMMEDIATE … COMMIT` atom with
        //   ROLLBACK on any mid-failure — `reflect` (src/storage/reflect.rs),
        //   `consolidate` + the bulk-insert / archive+insert paths
        //   (src/storage/mod.rs). A partial multi-row write can never
        //   commit, so the property the bit names genuinely holds.
        // * TRANSACTIONS ("adapter supports `begin_transaction` for
        //   multi-op atomicity") is WITHHELD: the SAL adapter exposes no
        //   caller-facing `begin_transaction()` handle (the trait default
        //   returns `UnsupportedCapability`), so a caller cannot compose
        //   its OWN multi-op atomic unit. Re-add this bit only once a real
        //   transaction handle is wired through the mutex-guarded
        //   `rusqlite::Connection`.
        //
        // Capability bits must match runtime behaviour (#302 item 6 /
        // #1052 wire-honesty); conflating these two was the bug #1670 fixed.
        Capabilities::FULLTEXT
            | Capabilities::DURABLE
            | Capabilities::STRONG_CONSISTENCY
            | Capabilities::ATOMIC_MULTI_WRITE
    }

    // #9057 — expose the concrete adapter so the consolidate finalize can
    // reach the unfiltered `SqliteStore::get_any` (the PostgresStore
    // precedent, #2587).
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    /// v0.7.0.1 S75 — read `MAX(version)` from the live SQLite
    /// `schema_version` table so `/api/v1/capabilities.db_schema_version`
    /// reflects the actual applied migration ladder rather than a
    /// hard-coded constant. Returns `0` when the table is empty (a
    /// fresh DB that didn't run migrations yet) so the daemon never
    /// 503s the capabilities endpoint on a cold-start race.
    ///
    /// #3182 — PROPAGATE a substrate fault. This used to end in
    /// `.unwrap_or(0)`, so a MISSING or unreadable `schema_version` table
    /// reported the SAME `0` a genuinely fresh database reports. That is the
    /// most dangerous benign answer in the codebase: `0` is a
    /// MIGRATION-LADDER INPUT, so a populated-but-damaged DB could be
    /// presented as fresh and have the ladder replayed from the beginning over
    /// live rows. The empty-table case still yields `0` WITHOUT an error —
    /// `SELECT_SCHEMA_VERSION_SQL` is `COALESCE(MAX(version), 0)`, so it
    /// returns a non-NULL `0` row on an empty table — which is exactly the
    /// cold-start race the doc above describes, and exactly what the postgres
    /// twin does (`v.unwrap_or(0)` on a NULL aggregate, `?` on the query).
    async fn schema_version(&self) -> StoreResult<i64> {
        self.with_read(move |conn| {
            let v: i64 = conn
                .query_row(
                    crate::storage::migrations::SELECT_SCHEMA_VERSION_SQL,
                    [],
                    |row| row.get(0),
                )
                .map_err(box_err)?;
            Ok(v)
        })
        .await
    }

    /// #1955 R45 — engage/release the record-stop: append the signed
    /// attestation to the chain + flip the per-DB cache.
    async fn record_stop(
        &self,
        _ctx: &CallerContext,
        engage: bool,
        issued_by: &str,
        scope: &str,
    ) -> StoreResult<bool> {
        let issued_by = issued_by.to_string();
        let scope = scope.to_string();
        self.with_write(move |conn| {
            let issued_by = issued_by.as_str();
            let scope = scope.as_str();
            crate::store::record_stop::actuate_sqlite(conn, engage, issued_by, scope)
                .map_err(box_err)
        })
        .await
    }

    /// #1955 R45 — current record-stop status, derived from the chain.
    async fn record_stop_status(
        &self,
        _ctx: &CallerContext,
    ) -> StoreResult<crate::store::record_stop::RecordStopStatus> {
        self.with_read(move |conn| crate::store::record_stop::status_sqlite(conn).map_err(box_err))
            .await
    }

    async fn store(&self, ctx: &CallerContext, memory: &Memory) -> StoreResult<String> {
        self.gate_record_stop()?;
        // #2110 — TRACT covenant clause 1 authenticated-origin exemption. The
        // why_trace gate inside `db::insert` keys on PRESENCE, never on the
        // caller-controlled `memory_kind` (a forgeable exemption an external
        // caller could set to `reflection`/`persona`). An authenticated SYSTEM
        // principal (`CallerContext::bypass_visibility` — curator autonomy /
        // consolidation / rollback re-stores, per env #48; external HTTP/MCP
        // tenant callers can NEVER set it) records the substrate rationale so
        // its writes satisfy `AI_MEMORY_REQUIRE_WHY_TRACE` without a bypass.
        let ctx = ctx.clone();
        let memory = memory.clone();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let memory = &memory;
            if ctx.bypass_visibility {
                let mut stamped = memory.clone();
                crate::storage::stamp_substrate_why_trace(&mut stamped.metadata);
                db::insert(conn, &stamped).map_err(write_funnel_err)
            } else {
                // #3696 — the admission runs as THIS caller (the read-visibility
                // identity the SAL read lanes use), so a `(title, namespace)`
                // holder it cannot read is refused typed and unnamed.
                // #8443: `content_principal` is server-stamped; a non-substrate
                // caller's own value is dropped before the row is admitted.
                let mut ingress = memory.clone();
                if !ctx.keep_server_principal {
                    crate::role_grounding::strip_content_principal(&mut ingress.metadata);
                }
                db::insert_as(conn, &ingress, Some(ctx.agent_id.as_str())).map_err(write_funnel_err)
            }
        })
        .await
    }

    /// #3181 — REAL `store_batch`. The trait's documented contract says the
    /// batch "is atomic (all rows commit or none do)" and that "SQLite
    /// inherits it unchanged"; in fact sqlite had NO override, so it inherited
    /// the trait DEFAULT — a per-row `self.store(...)` loop in autocommit. A
    /// mid-batch failure therefore left a COMMITTED PREFIX durable and
    /// returned only `Err`, with no way for the caller to learn how far the
    /// batch got, while the postgres twin rolled the whole batch back. The
    /// documented contract enterprise consumers rely on was simply false on
    /// the default backend.
    ///
    /// One `BEGIN IMMEDIATE` now spans the whole loop, so a failure on row N
    /// rolls rows 1..N back. Transaction-AWARE, the same precedent
    /// `db::insert` / `db::delete` / `archive_by_ids` follow: a nested `BEGIN`
    /// fails with "cannot start a transaction within a transaction", so the tx
    /// is opened ONLY when this call owns it; when the caller already holds
    /// one, the rows join the caller's tx and its commit/rollback provides the
    /// same guarantee.
    ///
    /// Everything else is byte-identical to the default loop — the SAME
    /// `db::insert` funnel per row, in input order — so the #2551 returned-id
    /// contract (ids never rewritten by the conflict arm; in-batch
    /// `(title, namespace)` duplicates collapse LAST-WINS) is unchanged.
    async fn store_batch(
        &self,
        ctx: &CallerContext,
        memories: &[Memory],
    ) -> StoreResult<Vec<String>> {
        self.gate_record_stop()?;
        let ctx = ctx.clone();
        let memories = memories.to_vec();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let memories = memories.as_slice();
            // #3163 / Fable #3237 item 6 — RAII `WriteTxn` (not a raw BEGIN
            // execute_batch). Drop rolls back; a failed COMMIT leaves the
            // guard armed so Drop cannot leave this shared writer inside an
            // open tx.
            let owns_tx = conn.is_autocommit();
            let write_txn = if owns_tx {
                Some(crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?)
            } else {
                None
            };
            let batch = (|| -> StoreResult<Vec<String>> {
                let mut ids = Vec::with_capacity(memories.len());
                for memory in memories {
                    // #2110 — same authenticated-origin why_trace stamp `store`
                    // applies, so a batch write and a single write are governed
                    // identically.
                    // #7099 — the slot admission runs as THIS caller (as `store`
                    // does, #3696), so a `(title, namespace)` holder the caller
                    // cannot read is refused instead of overwritten, and the
                    // typed `ConflictError` maps to `StoreError::Conflict`
                    // (empty id for a hidden holder) like the postgres twin
                    // rather than flattening to `Backend`.
                    let inserted = if ctx.bypass_visibility {
                        let mut stamped = memory.clone();
                        crate::storage::stamp_substrate_why_trace(&mut stamped.metadata);
                        db::insert(conn, &stamped)
                    } else {
                        // #8443: same ingress strip as `store`.
                        let mut ingress = memory.clone();
                        if !ctx.keep_server_principal {
                            crate::role_grounding::strip_content_principal(&mut ingress.metadata);
                        }
                        db::insert_as(conn, &ingress, Some(ctx.agent_id.as_str()))
                    };
                    ids.push(inserted.map_err(slot_conflict_or_backend)?);
                }
                // #7090 — record the quota in the SAME transaction, so a batch
                // that rolls back charges nothing (postgres parity).
                record_batch_quota(conn, ctx, memories)?;
                Ok(ids)
            })();
            match batch {
                Ok(ids) => {
                    if let Some(txn) = write_txn {
                        txn.commit().map_err(box_err)?;
                    }
                    Ok(ids)
                }
                Err(e) => {
                    if let Some(txn) = write_txn {
                        txn.rollback();
                    }
                    Err(e)
                }
            }
        })
        .await
    }

    /// v1.0.0 #2771 — FAIL-CLOSED create: delegates to the sqlite SSOT
    /// `db::insert_no_overwrite`, which shares `db::insert`'s exact write
    /// funnel (record-stop / governance / why-trace / secret-screen / cid /
    /// vector-clock / seal / #2383 reconcile / valid-time canonicalization)
    /// but refuses a `(title, namespace)` collision atomically instead of
    /// upsert-merging. A collision surfaces as the legacy
    /// `crate::storage::ConflictError`, mapped here to the typed
    /// [`StoreError::Conflict`] carrying the existing row's id. HTTP create
    /// still writes the vector out-of-band (`None` here). Fable #3237 item 7
    /// — a SAL caller that DOES pass a vector gets it persisted via
    /// `db::set_embedding` (refused without a space stamp). This adapter
    /// still does NOT implement [`MemoryStore::store_with_embedding`]: that
    /// method's contract is a single inline write postgres has and sqlite
    /// does not.
    async fn store_with_embedding_no_overwrite(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
        embedding: Option<&[f32]>,
        space: Option<&str>,
    ) -> StoreResult<String> {
        self.gate_record_stop()?;
        // #3280 — space is a caller-supplied invariant with no DB
        // dependency (rust-1.98 ERRORS-09 / PERF-15). Validate it BEFORE
        // any write so a missing/blank stamp cannot leave an autocommit
        // orphan that poisons the retry with Conflict. The WriteTxn
        // below additionally rolls back a set_embedding dim-mismatch
        // (the same window) so the row+vector land together or not at
        // all. Fable #3237 item 7 — a SAL caller that DOES pass a
        // vector still gets it persisted (refused without a space
        // stamp); HTTP create writes the vector out-of-band (`None`
        // here).
        let embedding_vec = embedding.filter(|v| !v.is_empty()).map(<[f32]>::to_vec);
        let space_stamp = if embedding_vec.is_some() {
            let stamp =
                space
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| StoreError::InvalidInput {
                        detail:
                            "store_with_embedding_no_overwrite: embedding requires a space stamp"
                                .into(),
                    })?;
            crate::store::reject_unattributed_space("store_with_embedding_no_overwrite", stamp)?;
            Some(stamp.to_string())
        } else {
            None
        };
        let ctx = ctx.clone();
        let memory = memory.clone();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let memory = &memory;
            let map_err = |e: anyhow::Error| match e.downcast_ref::<crate::storage::ConflictError>()
            {
                Some(c) => StoreError::Conflict {
                    id: c.existing_id.clone(),
                },
                None => write_funnel_err(e),
            };
            let owns_tx = conn.is_autocommit();
            let write_txn = if owns_tx {
                Some(crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?)
            } else {
                None
            };
            let written = (|| -> StoreResult<String> {
                let id = if ctx.bypass_visibility {
                    let mut stamped = memory.clone();
                    crate::storage::stamp_substrate_why_trace(&mut stamped.metadata);
                    db::insert_no_overwrite(conn, &stamped).map_err(map_err)?
                } else {
                    db::insert_no_overwrite(conn, memory).map_err(map_err)?
                };
                if let (Some(vec), Some(stamp)) = (embedding_vec.as_deref(), space_stamp.as_deref())
                {
                    db::set_embedding(conn, &id, vec, stamp).map_err(map_err)?;
                }
                Ok(id)
            })();
            match written {
                Ok(id) => {
                    if let Some(txn) = write_txn {
                        txn.commit().map_err(box_err)?;
                    }
                    Ok(id)
                }
                Err(e) => {
                    if let Some(txn) = write_txn {
                        txn.rollback();
                    }
                    Err(e)
                }
            }
        })
        .await
    }

    /// v1.0.0 #2887 — RESTORE-SAFE atomic re-store for the reversible rollback
    /// paths. Delegates to the sqlite SSOT `db::insert_restore_same_id`
    /// (`INSERT … ON CONFLICT(title, namespace) DO UPDATE … WHERE memories.id =
    /// excluded.id`): a same-id restore (incl. against a tombstoned row) merges,
    /// and since #2894 a restore onto a consolidation tombstone re-opens the
    /// row to the snapshot's visible lifecycle (the ONE re-open predicate),
    /// so the restored original is recallable;
    /// a DIFFERENT-id owner is refused with [`StoreError::Conflict`] carrying the
    /// occupant's id, and the foreign row is never clobbered. Mirrors
    /// [`Self::store`]'s `bypass_visibility` substrate why_trace stamp so a
    /// curator/autonomy self-write satisfies `AI_MEMORY_REQUIRE_WHY_TRACE`
    /// without a bypass; maps the legacy `ConflictError` to the SAL
    /// `StoreError::Conflict` exactly like
    /// [`Self::store_with_embedding_no_overwrite`].
    async fn restore_or_conflict(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
    ) -> StoreResult<String> {
        self.gate_record_stop()?;
        let ctx = ctx.clone();
        let memory = memory.clone();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let memory = &memory;
            let map_err = |e: anyhow::Error| match e.downcast_ref::<crate::storage::ConflictError>()
            {
                Some(c) => StoreError::Conflict {
                    id: c.existing_id.clone(),
                },
                None => write_funnel_err(e),
            };
            if ctx.bypass_visibility {
                let mut stamped = memory.clone();
                crate::storage::stamp_substrate_why_trace(&mut stamped.metadata);
                db::insert_restore_same_id(conn, &stamped).map_err(map_err)
            } else {
                db::insert_restore_same_id(conn, memory).map_err(map_err)
            }
        })
        .await
    }

    /// v0.7.0 #1416 — L4 layered-capture idempotent write. Delegates to
    /// the sqlite SSOT `db::capture_turn_idempotent`, which the MCP
    /// `memory_capture_turn` handler also calls, so the dedup-lookup +
    /// atomic three-row transaction lives in exactly one place.
    ///
    /// #2121 — the covenant clause-1 substrate why_trace stamp is keyed on
    /// `ctx.bypass_visibility` (authenticated internal origin), exactly like
    /// [`Self::store`] / [`Self::reflect`]: a tenant capture with no
    /// caller-supplied `metadata.why_trace` is REFUSED under
    /// `AI_MEMORY_REQUIRE_WHY_TRACE=1`.
    async fn capture_turn_idempotent(
        &self,
        ctx: &CallerContext,
        write: &CaptureTurnWrite,
    ) -> StoreResult<CaptureTurnResult> {
        self.gate_record_stop()?;
        let ctx = ctx.clone();
        let write = write.clone();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let write = &write;
            db::capture_turn_idempotent(conn, write, ctx.bypass_visibility)
                .map_err(|e| idempotent_write_err(&write.memory, e))
        })
        .await
    }

    /// #1693 — L2 transcript-recovery idempotent write. Delegates to the
    /// sqlite SSOT `db::recover_turn_idempotent`, which the sync recover path
    /// also calls, so the dual-dedup lookup + atomic two-row transaction
    /// lives in exactly one place.
    ///
    /// #2121 — substrate why_trace stamp keyed on `ctx.bypass_visibility`
    /// (see [`Self::capture_turn_idempotent`]).
    async fn recover_turn_idempotent(
        &self,
        ctx: &CallerContext,
        write: &crate::models::RecoverTurnWrite,
    ) -> StoreResult<crate::models::RecoverTurnResult> {
        self.gate_record_stop()?;
        let ctx = ctx.clone();
        let write = write.clone();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let write = &write;
            db::recover_turn_idempotent(conn, write, ctx.bypass_visibility)
                .map_err(|e| idempotent_write_err(&write.memory, e))
        })
        .await
    }

    /// #1693 — L2 recovery fast-path watermark (indexed
    /// `MAX(created_at) WHERE agent_id_idx`). Mirrors the inline sqlite query
    /// the sync `recover_from_transcript` uses. (`agent_id_idx` is the
    /// generated projection of `metadata.agent_id`, so it selects exactly the
    /// rows the postgres twin's `metadata->>'agent_id' = $1` selects.)
    ///
    /// #3182 — two corrections:
    ///
    /// 1. **PROPAGATE.** This used to end in `.unwrap_or(None)`, so a
    ///    substrate fault answered "this agent has NO watermark" — the same
    ///    value a brand-new agent produces. A caller reading that re-pulls
    ///    from zero (or, on a federation catch-up, silently widens its
    ///    window) believing the substrate answered honestly. The postgres
    ///    twin propagates.
    /// 2. **Byte parity with postgres.** postgres stores `TIMESTAMPTZ`
    ///    (microsecond quantised) and re-renders through chrono, while sqlite
    ///    returns the raw stored TEXT — which `Utc::now().to_rfc3339()` writes
    ///    at NANOSECOND precision. The same logical instant therefore produced
    ///    two DIFFERENT watermark strings per backend. Normalising through
    ///    `parse → truncate-to-microseconds → to_rfc3339` makes them
    ///    byte-identical. A value that does not parse as RFC3339 (legacy /
    ///    hand-written row) is returned VERBATIM rather than dropped: degrade,
    ///    never discard the durable value. Truncation can only move the
    ///    watermark EARLIER (by < 1 µs), which makes the recover fast-path
    ///    marginally more conservative — never skip-happy.
    async fn agent_max_created_at(&self, agent_id: &str) -> StoreResult<Option<String>> {
        let agent_id = agent_id.to_string();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            let v: Option<String> = conn
                .query_row(
                    "SELECT MAX(created_at) FROM memories WHERE agent_id_idx = ?1",
                    rusqlite::params![agent_id],
                    |row| row.get::<_, Option<String>>(0),
                )
                .map_err(box_err)?;
            Ok(v.map(|raw| {
                chrono::DateTime::parse_from_rfc3339(&raw).map_or(raw, |dt| {
                    crate::storage::truncate_to_microseconds(dt.with_timezone(&chrono::Utc))
                        .to_rfc3339()
                })
            }))
        })
        .await
    }

    async fn get(&self, ctx: &CallerContext, id: &str) -> StoreResult<Memory> {
        let ctx = ctx.clone();
        let id = id.to_string();
        self.with_read(move |conn| {
            let ctx = &ctx;
            let id = id.as_str();
            match db::get(conn, id).map_err(box_err)? {
                Some(mem) => {
                    // #910 SAL-level scope=private gate — fold permission
                    // denials into NotFound so the trait does not leak
                    // existence to callers that lack read permission.
                    // Admin/migrate paths set `bypass_visibility` and read
                    // every row regardless of metadata.scope.
                    if ctx.bypass_visibility
                        || crate::visibility::is_readable_on_query(
                            &mem,
                            Some(ctx.effective_principal()),
                            Some(mem.namespace.as_str()),
                        )
                    {
                        Ok(mem)
                    } else {
                        Err(StoreError::NotFound { id: id.to_string() })
                    }
                }
                None => Err(StoreError::NotFound { id: id.to_string() }),
            }
        })
        .await
    }

    async fn update(&self, ctx: &CallerContext, id: &str, patch: UpdatePatch) -> StoreResult<()> {
        self.gate_record_stop()?;
        let ctx = ctx.clone();
        let id = id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let id = id.as_str();
            // #3957 — the ownership gate, the content write and the lifecycle
            // transition run in ONE `BEGIN IMMEDIATE`. The mutex above only
            // serialises THIS process; other OS processes write the same file
            // (MCP stdio, `curator`, every CLI invocation), and without the
            // write lock held from check to write one of them could commit an
            // ownership change between the gate's read and our UPDATE — a
            // mutation authorised against a stale owner (the sqlite twin of
            // #3953). Every early `?` below drops the guard, which rolls back.
            let txn = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            // Parity finding #4 — SAL-level caller-owns gate (postgres parity).
            // Inbox carve-out DISABLED for update, mirroring the HTTP
            // `update_memory` / MCP `memory_update` convention.
            assert_caller_owns_for_mutation(
                conn,
                ctx,
                id,
                "update",
                false,
                crate::identity::owner_stamp::funnel::UPDATE,
            )?;
            owner_gate_test_hook(id);
            // v0.7.0 Provenance Gap 2 (#906) — thread the patch's
            // `source_uri` slot into `update_with_expected_version` so the
            // sqlite SAL adapter honors source_uri rewrites end-to-end.
            // `expected_version=None` preserves the trait's existing
            // last-write-wins contract.
            //
            // #3152 — the patch and the optional lifecycle transition are ONE
            // write transaction: `update_with_expected_version` and
            // `set_lifecycle_state` both JOIN the #3957 `BEGIN IMMEDIATE` opened
            // above (the ownership gate already ran inside it), so an illegal
            // edge, an error or a crash between them leaves the row exactly as it
            // was instead of persisting the patch alone.
            let found = db::in_write_txn(conn, || {
                let (found, _content_changed) = db::update_with_expected_version(
                    conn,
                    id,
                    patch.title.as_deref(),
                    patch.content.as_deref(),
                    patch.tier.as_ref(),
                    patch.namespace.as_deref(),
                    patch.tags.as_ref(),
                    patch.priority,
                    patch.confidence,
                    // #1634 — thread the patch's expires_at; the pg trait
                    // update honored it (#1423) while this adapter passed a
                    // literal None, silently dropping the field for any future
                    // sqlite-backed trait caller.
                    patch.expires_at.as_deref(),
                    patch.metadata.as_ref(),
                    patch.source_uri.as_deref(),
                    None,
                    // v1.0.0 #1834 — thread the patch's valid_until (valid_from immutable).
                    patch.valid_until.as_deref(),
                )?;
                #[cfg(test)]
                crate::recover::in_tx_fault::patched_before_lifecycle(id);
                // #1726 — apply an optional lifecycle transition through the
                // self-validating storage primitive (SELECT-current →
                // can_transition_to → typed InvalidTransition). A request equal
                // to the stored state is an idempotent no-op; an illegal edge
                // surfaces as `StoreError::InvalidTransition` → HTTP 409,
                // byte-parity with the postgres twin.
                if found && let Some(target) = patch.lifecycle_state {
                    db::set_lifecycle_state(conn, id, target)?;
                }
                Ok(found)
            })
            .map_err(|e| {
                // #10403 — a refused patch `expires_at` is the shared
                // `IntegrityFailed` envelope (postgres parity).
                match e.downcast_ref::<crate::storage::InvalidTransition>() {
                    Some(it) => StoreError::InvalidTransition {
                        detail: it.to_string(),
                    },
                    None => write_funnel_err(e),
                }
            })?;
            if !found {
                return Err(StoreError::NotFound { id: id.to_string() });
            }
            txn.commit().map_err(box_err)?;
            Ok(())
        })
        .await
    }

    /// v1.0.0 R19/A3 (#1948) — route-OUT dequarantine (delegates to the raw
    /// [`crate::storage::dequarantine`] primitive).
    async fn dequarantine(&self, id: &str) -> StoreResult<bool> {
        // Wave-2 B5 — route-OUT dequarantine is a record-plane mutation.
        self.gate_record_stop()?;
        let id = id.to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            db::dequarantine(conn, id).map_err(box_err)
        })
        .await
    }

    /// #4208 — evidence-bound route-OUT (see the trait doc).
    async fn dequarantine_verified(
        &self,
        id: &str,
        verified_inbound: &crate::models::Memory,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        let id = id.to_string();
        let verified_inbound = verified_inbound.clone();
        self.with_write(move |conn| {
            let id = id.as_str();
            let verified_inbound = &verified_inbound;
            db::dequarantine_if_verified_unit(conn, id, verified_inbound).map_err(box_err)
        })
        .await
    }

    /// v1.0.0 #2402 — the AUDITED operator release. Delegates to the sqlite
    /// reference free fn [`db::operator_dequarantine`], which carries the
    /// guarded `UPDATE` out of `quarantined` and the `memory.dequarantined`
    /// signed-chain row in ONE transaction so the audit can never lag the
    /// state change (the #1552 parity requirement).
    async fn operator_dequarantine(&self, ctx: &CallerContext, id: &str) -> StoreResult<bool> {
        self.gate_record_stop()?;
        let ctx = ctx.clone();
        let id = id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let id = id.as_str();
            db::operator_dequarantine(conn, id, &ctx.agent_id).map_err(box_err)
        })
        .await
    }

    async fn operator_dequarantine_with_key(
        &self,
        ctx: &CallerContext,
        id: &str,
        operator_key: Option<&crate::storage::decontaminate::OperatorDecontaminateKey>,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        let id = id.to_string();
        let agent_id = ctx.agent_id.clone();
        let operator_key = operator_key
            .map(crate::storage::decontaminate::OperatorDecontaminateKey::clone_for_blocking);
        self.with_write(move |conn| {
            db::decontaminate::operator_dequarantine_with_key_sqlite(
                conn,
                &id,
                &agent_id,
                operator_key.as_ref(),
            )
            .map_err(box_err)
        })
        .await
    }

    async fn decontaminate_subtree(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        dry_run: bool,
        operator_key: Option<&crate::storage::decontaminate::OperatorDecontaminateKey>,
    ) -> StoreResult<crate::storage::decontaminate::SubtreeDecontaminateReport> {
        if !dry_run {
            self.gate_record_stop()?;
        }
        let root_id = root_id.to_string();
        let agent_id = ctx.agent_id.clone();
        let operator_key = operator_key
            .map(crate::storage::decontaminate::OperatorDecontaminateKey::clone_for_blocking);
        self.with_write(move |conn| {
            db::decontaminate::decontaminate_subtree_sqlite(
                conn,
                &root_id,
                max_depth,
                &agent_id,
                dry_run,
                operator_key.as_ref(),
            )
            .map_err(box_err)
        })
        .await
    }

    /// v1.0.0 #2402 — operator quarantine listing (delegates to the raw
    /// [`crate::storage::list_quarantined`] primitive).
    async fn list_quarantined(
        &self,
        namespace: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<crate::models::QuarantinedMemory>> {
        let namespace = namespace.map(str::to_string);
        self.with_read(move |conn| {
            let namespace = namespace.as_deref();
            db::list_quarantined(conn, namespace, limit).map_err(box_err)
        })
        .await
    }

    async fn list_quarantined_by_state(
        &self,
        namespace: Option<&str>,
        state: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<crate::models::QuarantinedMemory>> {
        let namespace = namespace.map(str::to_string);
        let state = state.map(str::to_string);
        self.with_read(move |conn| {
            let namespace = namespace.as_deref();
            let state = state.as_deref();
            db::list_quarantined_by_state(conn, namespace, state, limit).map_err(box_err)
        })
        .await
    }

    async fn get_content_for_quarantine_release(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<String>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            Ok(db::get_any(conn, id).map_err(box_err)?.map(|m| m.content))
        })
        .await
    }

    async fn delete(&self, ctx: &CallerContext, id: &str) -> StoreResult<()> {
        self.gate_record_stop()?;
        let ctx = ctx.clone();
        let id = id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let id = id.as_str();
            // #3957 — gate and delete in ONE `BEGIN IMMEDIATE`, for the reason
            // spelled out on `update` above (cross-PROCESS interleaving).
            let txn = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            // #3730 — retention policy by namespace: an inbox message is archived
            // (`archive_reason = "delete"`), every other row is erased. Looked up
            // FIRST, through the scalar probe (never the full-row `get`, whose
            // mapper is pinned fail-closed on an unopenable at-rest envelope — the
            // #2488 lesson), because the gate below is DERIVED from it.
            let retains = db::namespace_by_id(conn, id)
                .map_err(box_err)?
                .as_deref()
                .is_some_and(crate::visibility::inbox_delete_retains);
            // Parity finding #4 — SAL-level caller-owns gate (postgres parity;
            // pg enforces the same gate in its trait `delete`).
            // Inbox carve-out for delete: the addressed recipient may delete a
            // message sent to it, mirroring HTTP `delete_memory` / MCP
            // `memory_delete` — but ONLY on the path that archives. Passing a
            // bare `true` here admitted the recipient for every delete while the
            // routing below retained only inbox rows, so a non-owner who merely
            // had a row addressed to it could erase that row — sever, tombstone,
            // crypto-erase — in any other namespace (pre-dates #3730 on this
            // adapter; measured 2026-09-15, pinned by
            // recipient_gate_derived_from_namespace_3730). One predicate governs
            // both the admission and the disposition.
            assert_caller_owns_for_mutation(
                conn,
                ctx,
                id,
                "delete",
                retains,
                crate::identity::owner_stamp::funnel::DELETE,
            )?;
            owner_gate_test_hook(id);
            let removed = if retains {
                db::delete_archive_first(conn, id).map_err(box_err)?
            } else {
                db::delete(conn, id).map_err(box_err)?
            };
            txn.commit().map_err(box_err)?;
            if removed {
                Ok(())
            } else {
                Err(StoreError::NotFound { id: id.to_string() })
            }
        })
        .await
    }

    async fn list(&self, ctx: &CallerContext, filter: &Filter) -> StoreResult<Vec<Memory>> {
        let ctx = ctx.clone();
        let filter = filter.clone();
        self.with_read(move |conn| {
            let ctx = &ctx;
            let filter = &filter;
            let tags_first = filter.tags_any.first().map(String::as_str);
            let since = filter.since.map(|d| d.to_rfc3339());
            let until = filter.until.map(|d| d.to_rfc3339());
            // v1.0.0 #2580 — thread the exact metadata-equality axis into the
            // SAME `build_list_query` shape (SQL pushdown, not a post-filter) so
            // sqlite and postgres apply the narrowing at the identical point in
            // the pipeline: BEFORE the SQL `LIMIT`, hence identical row windows
            // and identical counts across backends.
            let metadata_eq = filter
                .metadata_eq
                .as_ref()
                .map(|m| (m.key.as_str(), m.value.as_str()));
            let rows = db::list_filtered(
                conn,
                filter.namespace.as_deref(),
                filter.tier.as_ref(),
                // #1877 — clamp to `LIST_MAX_LIMIT` for SAL parity with
                // `PostgresStore::list` (which clamps to the same cap). Without this
                // a caller with `limit > 1000` read a different window per backend.
                // A single page is <= LIST_MAX_LIMIT by design; #1876 (below) pages
                // PAST the first window via `filter.offset`.
                if filter.limit == 0 {
                    100
                } else {
                    filter.limit.min(crate::storage::LIST_MAX_LIMIT)
                },
                // #1876 — thread the `Filter` OFFSET (was a hardcoded `0`, which
                // structurally capped `list` at the first <=1000-row window and
                // silently truncated every paged consumer — the migrate data-loss
                // class). `build_list_query`'s stable `id ASC` tiebreak makes
                // offset paging skip/dup-free over a static source.
                filter.offset,
                None,
                since.as_deref(),
                until.as_deref(),
                tags_first,
                filter.agent_id.as_deref(),
                // v1.0.0 #1834 — claim-bitemporal AS-OF from the SAL Filter.
                filter.valid_at.as_deref(),
                metadata_eq,
            )
            .map_err(box_err)?;
            // #910 SAL-level scope=private gate (see `is_visible_to_caller`
            // contract on the trait). Every query path that returns Memory
            // rows runs the result set through the canonical predicate so
            // every caller — handler, MCP tool, federation receiver — gets
            // the visibility-filtered set without needing a per-callsite
            // post-filter. Admin/migrate paths set `bypass_visibility` and
            // round-trip every row regardless of metadata.scope.
            if ctx.bypass_visibility {
                return Ok(rows);
            }
            let caller = ctx.effective_principal();
            Ok(rows
                .into_iter()
                .filter(|m| {
                    crate::visibility::is_readable_on_query(
                        m,
                        Some(caller),
                        Some(m.namespace.as_str()),
                    )
                })
                .collect())
        })
        .await
    }

    // #1625 — real prefix listing for the sqlite adapter: offset-paged
    // scan over `db::list` with the prefix + visibility filters applied
    // per page, accumulating until `limit` MATCHES (the trait default
    // used to truncate BEFORE filtering and is now UnsupportedCapability).
    async fn list_by_namespace_prefix(
        &self,
        ctx: &CallerContext,
        prefix: &str,
        limit: usize,
    ) -> StoreResult<Vec<Memory>> {
        const PAGE: usize = 256;
        let ctx = ctx.clone();
        let prefix = prefix.to_string();
        self.with_read(move |conn| {
            let ctx = &ctx;
            let prefix = prefix.as_str();
            let caller = ctx.effective_principal().to_string();
            let mut out: Vec<Memory> = Vec::new();
            let mut offset = 0usize;
            loop {
                let rows = db::list(
                    conn, None, None, PAGE, offset, None, None, None, None, None,
                    None, // #1834 valid_at (no as-of)
                )
                .map_err(box_err)?;
                let page_len = rows.len();
                for m in rows {
                    if !m.namespace.starts_with(prefix) {
                        continue;
                    }
                    let req_ns =
                        crate::visibility::substrate_prefix_admits_row(prefix, &m.namespace)
                            .then_some(m.namespace.as_str());
                    if !ctx.bypass_visibility
                        && !crate::visibility::is_readable_on_query(&m, Some(&caller), req_ns)
                    {
                        continue;
                    }
                    out.push(m);
                    if out.len() >= limit {
                        return Ok(out);
                    }
                }
                if page_len < PAGE {
                    return Ok(out);
                }
                offset += PAGE;
            }
        })
        .await
    }

    async fn search(
        &self,
        ctx: &CallerContext,
        query: &str,
        filter: &Filter,
    ) -> StoreResult<Vec<Memory>> {
        let ctx = ctx.clone();
        let query = query.to_string();
        let filter = filter.clone();
        self.with_read(move |conn| {
            let ctx = &ctx;
            let query = query.as_str();
            let filter = &filter;
            let tags_first = filter.tags_any.first().map(String::as_str);
            let since = filter.since.map(|d| d.to_rfc3339());
            let until = filter.until.map(|d| d.to_rfc3339());
            // db::search already applies the `visibility_clause` over the
            // scope_idx generated column when `as_agent` is supplied — the
            // post-filter below is the belt-and-suspenders mirror of the
            // SAL-level contract so adapters with FTS paths that lack the
            // generated column (or where the column trails the metadata
            // update by a transaction window) still fail-closed.
            // v0.8.0 #1720 A3 — owner-keyed scope=private SQL caller; mirror
            // the #910 post-filter principal (`effective_principal`).
            // v0.8.0 #1720 A7 — on a BYPASS read (admin/migrate/federation
            // catchup/GC) we BOTH pass `vis_caller=None` AND drop `as_agent`.
            // The A2 owner-keyed `visibility_clause` only trust-alls via the
            // `?private_ph IS NULL` sentinel, and `private_ph` is bound from
            // `compute_visibility_prefixes(as_agent)` — so a bypass ctx that
            // carries `as_agent=Some(..)` would bind a NON-null `private_ph`,
            // the sentinel would NOT fire, and the owner-keyed private arm
            // would be false (caller is NULL) — excluding every private row
            // from an admin who is supposed to read everything. Forcing
            // `as_agent=None` on bypass fires the sentinel → trust-all,
            // matching the postgres adapter, whose recall/search/recall_hybrid
            // bind `caller=NULL` on bypass and trust-all via `$N::text IS NULL`
            // REGARDLESS of `as_agent`. `as_agent` ONLY feeds visibility
            // scoping; `filter.namespace` scopes the query independently
            // (separate `db::search` argument), so dropping it here is safe.
            let (vis_caller, vis_as_agent) = if ctx.bypass_visibility {
                (None, None)
            } else {
                (Some(ctx.effective_principal()), ctx.as_agent.as_deref())
            };
            // #3127 — honour `Filter.source_uri` on the sqlite SAL search
            // path (HTTP postgres-flagged tests drive this adapter through
            // the trait). `db::search` is the None-uri wrapper; pass the
            // Filter axis through the SSOT so a compose `q + source_uri`
            // cannot silently drop the URI filter.
            let rows = db::search_with_source_uri(
                conn,
                query,
                filter.namespace.as_deref(),
                filter.tier.as_ref(),
                if filter.limit == 0 { 100 } else { filter.limit },
                None,
                since.as_deref(),
                until.as_deref(),
                tags_first,
                filter.agent_id.as_deref(),
                vis_as_agent,
                false,
                filter.source_uri.as_deref(),
                vis_caller,
            )
            .map_err(box_err)?;
            // #910 SAL-level scope=private gate — see trait docstring +
            // `is_visible_to_caller`.
            if ctx.bypass_visibility {
                return Ok(rows);
            }
            let caller = ctx.effective_principal();
            Ok(rows
                .into_iter()
                .filter(|m| {
                    crate::visibility::is_readable_on_query(
                        m,
                        Some(caller),
                        Some(m.namespace.as_str()),
                    )
                })
                .collect())
        })
        .await
    }

    async fn verify(&self, ctx: &CallerContext, id: &str) -> StoreResult<VerifyReport> {
        let ctx = ctx.clone();
        let id = id.to_string();
        self.with_read(move |conn| {
            let ctx = &ctx;
            let id = id.as_str();
            let Some(mem) = db::get(conn, id).map_err(box_err)? else {
                return Err(StoreError::NotFound { id: id.to_string() });
            };
            // #3176 — the #910 SAL-level scope=private gate. Pre-fix this method
            // DISCARDED `ctx` and read the row through the raw `db::get`, so any
            // trait-routed caller could confirm the EXISTENCE of another agent's
            // scope=private memory and read its integrity findings + CID
            // mismatch — while the postgres twin (which routes through
            // `self.get(ctx, id)`) folded the same request to `NotFound`. Fold to
            // `NotFound` here too so the two adapters leak identically (i.e. not
            // at all). Admin/migrate contexts (`bypass_visibility`) verify every
            // row, exactly as they read every row.
            if !ctx.bypass_visibility
                && !crate::visibility::is_readable_on_query(
                    &mem,
                    Some(ctx.effective_principal()),
                    Some(mem.namespace.as_str()),
                )
            {
                return Err(StoreError::NotFound { id: id.to_string() });
            }
            // #1624 — shared finding-checks (see `store::integrity_findings`)
            // so sqlite and postgres report identical findings for
            // identical rows. Real signature verification lands with #302.
            let mut findings = super::integrity_findings(&mem);
            // v0.9.0 G8 (#1825) — when the row carries a `cid`, load its
            // storage-internal `cid_genesis` pre-image and verify the BLAKE3
            // address (partial-corruption detection). `None` when unstamped or
            // when the pre-image was erased on forget (T7).
            let genesis = db::read_cid_genesis(conn, id).map_err(box_err)?;
            let (cid_ok, cid_mismatch) =
                super::cid_verify_fields(mem.cid.as_deref(), genesis.as_deref());
            let signature_verified = memory_signature_verdict(conn, &mem, &mut findings)?;
            Ok(VerifyReport {
                memory_id: id.to_string(),
                integrity_ok: findings.is_empty(),
                findings,
                signature_verified,
                cid_ok,
                cid_mismatch,
            })
        })
        .await
    }

    async fn link(&self, _ctx: &CallerContext, link: &MemoryLink) -> StoreResult<()> {
        self.gate_record_stop()?;
        let link = link.clone();
        self.with_write(move |conn| {
            let link = &link;
            // #3178 — thread the record's temporal claim
            // (`created_at`/`valid_from`/`valid_until`) into the funnel. Pre-fix
            // this passed ONLY the triple, so a federation replay or any caller
            // supplying explicit stamps had them silently overwritten with
            // wall-clock `now` while the postgres twin (`link_internal`) honoured
            // them — the same `MemoryStore::link(link)` produced different durable
            // rows per backend.
            db::create_link_signed_with_window(
                conn,
                &link.source_id,
                &link.target_id,
                link.relation.as_str(),
                None,
                crate::storage::LinkClaimWindow::from_link(link),
            )
            .map(|_| ())
            .map_err(box_err)
        })
        .await
    }

    async fn restore_link(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        gates: crate::portability::link_restore::LinkRestoreGates,
        tally: &mut crate::portability::link_restore::LinkAdmission,
        warnings: &mut Vec<String>,
    ) -> StoreResult<crate::portability::link_restore::LinkRestoreOutcome> {
        // #10393 — the gates `link` runs (record stop in the gated fn), then
        // the ONE SQLite link write at the level this destination proves.
        // #10414 N-2: the link gates check the caller's principal.
        let link = link.clone();
        let principal = ctx.effective_principal().to_string();
        let mut tally_owned = std::mem::take(tally);
        let mut warnings_owned = std::mem::take(warnings);
        let (outcome, tally_back, warnings_back) = self
            .with_write(move |conn| {
                let res = crate::portability::link_restore::restore_live_link_gated(
                    conn,
                    &link,
                    &principal,
                    gates,
                    &mut tally_owned,
                    &mut warnings_owned,
                )
                .map_err(box_err);
                Ok((res, tally_owned, warnings_owned))
            })
            .await?;
        *tally = tally_back;
        *warnings = warnings_back;
        outcome
    }

    async fn lineage_ancestors(
        &self,
        id: &str,
        max_depth: usize,
    ) -> StoreResult<Vec<crate::models::LineageNode>> {
        // v0.9.0 G13-mem (#1859) — route the SAL trait's lineage-ancestors
        // surface through SQLite's recursive-CTE `db::lineage_ancestors`.
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            db::lineage_ancestors(conn, id, max_depth).map_err(box_err)
        })
        .await
    }

    async fn lineage_descendants(
        &self,
        id: &str,
        max_depth: usize,
    ) -> StoreResult<Vec<crate::models::LineageNode>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            db::lineage_descendants(conn, id, max_depth).map_err(box_err)
        })
        .await
    }

    async fn list_dependents_of_invalidated(
        &self,
        memory_id: &str,
    ) -> StoreResult<Vec<crate::store::InvalidationDependent>> {
        let memory_id = memory_id.to_string();
        self.with_read(move |conn| {
            let memory_id = memory_id.as_str();
            crate::notification::invalidation::list_dependents_of_invalidated(conn, memory_id)
                .map(|rows| {
                    rows.into_iter()
                        .map(|d| crate::store::InvalidationDependent {
                            id: d.id,
                            namespace: d.namespace,
                        })
                        .collect()
                })
                .map_err(box_err)
        })
        .await
    }

    async fn list_outbound_reflects_on(
        &self,
        memory_id: &str,
    ) -> StoreResult<Vec<crate::store::OutboundReflectsOn>> {
        // Twin of `mcp::tools::export_reflection::collect_outbound_reflects_on`.
        let memory_id = memory_id.to_string();
        self.with_read(move |conn| {
            let memory_id = memory_id.as_str();
            let mut stmt = conn
                .prepare(
                    "SELECT target_id, COALESCE(attest_level, ?3), created_at \
                     FROM memory_links \
                     WHERE source_id = ?1 AND relation = ?2 \
                     ORDER BY created_at ASC",
                )
                .map_err(box_err)?;
            let rows = stmt
                .query_map(
                    rusqlite::params![
                        memory_id,
                        crate::models::MemoryLinkRelation::ReflectsOn.as_str(),
                        crate::models::AttestLevel::Unsigned.as_str(),
                    ],
                    |row| {
                        Ok(crate::store::OutboundReflectsOn {
                            target_id: row.get(0)?,
                            attest_level: row.get(1)?,
                            created_at: row.get(2)?,
                        })
                    },
                )
                .map_err(box_err)?;
            rows.collect::<rusqlite::Result<Vec<_>>>().map_err(box_err)
        })
        .await
    }

    async fn load_reflection_for_export(
        &self,
        ctx: &CallerContext,
        memory_id: &str,
    ) -> StoreResult<crate::store::ReflectionExportBundle> {
        let ctx = ctx.clone();
        let memory_id = memory_id.to_string();
        self.with_read(move |conn| {
            let ctx = &ctx;
            let memory_id = memory_id.as_str();
            let read_caller = (!ctx.bypass_visibility).then(|| ctx.effective_principal());
            match crate::mcp::load_reflection_bundle_sqlite(conn, memory_id, read_caller) {
                Ok((reflection, edges)) => Ok(crate::store::ReflectionExportBundle {
                    reflection,
                    edges: edges
                        .into_iter()
                        .map(|e| crate::store::OutboundReflectsOn {
                            target_id: e.target_id,
                            attest_level: e.attest_level,
                            created_at: e.created_at,
                        })
                        .collect(),
                }),
                Err(e) => {
                    if let Some(refused) =
                        e.downcast_ref::<crate::export_sealed::SealedExportRefused>()
                    {
                        return Err(StoreError::SealedExportRefused(refused.clone()));
                    }
                    if e.downcast_ref::<crate::errors::ReflectionNotFound>()
                        .is_some()
                    {
                        return Err(StoreError::NotFound {
                            id: memory_id.to_string(),
                        });
                    }
                    if let Some(own) = e.downcast_ref::<crate::errors::OwnText>() {
                        return Err(StoreError::InvalidInput {
                            detail: own.to_string(),
                        });
                    }
                    Err(box_err(e))
                }
            }
        })
        .await
    }

    async fn replay_transcript_union(
        &self,
        memory_id: &str,
        depth: Option<u32>,
    ) -> StoreResult<Vec<ReplayTranscriptEntry>> {
        let memory_id = memory_id.to_string();
        self.with_read(move |conn| {
            let memory_id = memory_id.as_str();
            crate::transcripts::replay::replay_transcript_union(conn, memory_id, depth)
                .map(|entries| {
                    entries
                        .into_iter()
                        .map(|e| ReplayTranscriptEntry {
                            memory_id: e.memory_id,
                            transcript_id: e.meta.id,
                            namespace: e.meta.namespace,
                            created_at: e.meta.created_at,
                            compressed_size: e.meta.compressed_size,
                            original_size: e.meta.original_size,
                            span_start: e.link.span_start,
                            span_end: e.link.span_end,
                        })
                        .collect()
                })
                .map_err(box_err)
        })
        .await
    }

    async fn fetch_transcript_content(&self, transcript_id: &str) -> StoreResult<Option<String>> {
        let transcript_id = transcript_id.to_string();
        self.with_read(move |conn| {
            let transcript_id = transcript_id.as_str();
            crate::transcripts::storage::fetch(conn, transcript_id).map_err(box_err)
        })
        .await
    }

    async fn store_transcript(
        &self,
        namespace: &str,
        content: &str,
    ) -> StoreResult<crate::transcripts::storage::Transcript> {
        let namespace = namespace.to_string();
        let content = content.to_string();
        self.with_write(move |conn| {
            let namespace = namespace.as_str();
            let content = content.as_str();
            crate::transcripts::storage::store(conn, namespace, content, None).map_err(box_err)
        })
        .await
    }

    async fn link_memory_transcript(
        &self,
        memory_id: &str,
        transcript_id: &str,
        span_start: Option<i64>,
        span_end: Option<i64>,
    ) -> StoreResult<()> {
        let memory_id = memory_id.to_string();
        let transcript_id = transcript_id.to_string();
        self.with_write(move |conn| {
            let memory_id = memory_id.as_str();
            let transcript_id = transcript_id.as_str();
            crate::transcripts::storage::link_transcript(
                conn,
                memory_id,
                transcript_id,
                span_start,
                span_end,
            )
            .map_err(box_err)
        })
        .await
    }

    async fn link_signed(
        &self,
        _ctx: &CallerContext,
        link: &MemoryLink,
        keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<&'static str> {
        self.gate_record_stop()?;
        // F6 Gap 3 (v0.7.0) — route the SAL trait's signed-link surface
        // through SQLite's existing `db::create_link_signed`. Resolves
        // the same `attest_level` literal the Postgres adapter returns
        // so the caller-observable wire shape is byte-identical across
        // backends.
        let link = link.clone();
        let keypair = keypair.cloned();
        self.with_write(move |conn| {
            let link = &link;
            let keypair = keypair.as_ref();
            // #3178 — sign and persist the window the CALLER supplied. Pre-fix the
            // adapter dropped `created_at`/`valid_from`/`valid_until` on the floor
            // and the funnel signed `valid_from = now, valid_until = None`, so a
            // link signed on sqlite could not verify on postgres (and vice versa)
            // and every caller-supplied claim window was lost.
            db::create_link_signed_with_window(
                conn,
                &link.source_id,
                &link.target_id,
                link.relation.as_str(),
                keypair,
                crate::storage::LinkClaimWindow::from_link(link),
            )
            .map_err(box_err)
        })
        .await
    }

    /// v0.7.0 ARCH-2 followup (FX-C2) — per-anchor edge probe. Thin
    /// delegate to the legacy `db::get_links` free-function so the
    /// behaviour is byte-identical to the pre-trait sqlite path
    /// (`src/handlers/links.rs:894`, `src/handlers/power.rs:280`).
    /// Mirrors the Postgres adapter's sqlx-native impl over the same
    /// `memory_links` table; cross-backend parity is pinned by
    /// `sqlite_postgres_parity` tests in this file.
    async fn get_links_for_anchor(&self, anchor_id: &str) -> StoreResult<Vec<MemoryLink>> {
        let anchor_id = anchor_id.to_string();
        self.with_read(move |conn| {
            let anchor_id = anchor_id.as_str();
            db::get_links(conn, anchor_id).map_err(box_err)
        })
        .await
    }

    /// FBL-08 (v1.0.0) — thin delegate to the legacy `db::delete_link`
    /// free-function so the sqlite backend behaviour is byte-identical to
    /// the pre-trait `DELETE /api/v1/links` handler. The Postgres adapter
    /// mirrors this over the same `memory_links` table (+ best-effort AGE
    /// edge unprojection).
    async fn delete_link(
        &self,
        ctx: &CallerContext,
        source_id: &str,
        target_id: &str,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        let ctx = ctx.clone();
        let source_id = source_id.to_string();
        let target_id = target_id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let source_id = source_id.as_str();
            let target_id = target_id.as_str();
            // v1.0.0 #3275 — SAL-side caller-owns gate (defense-in-depth with the
            // #939 HTTP `delete_link` gate; closes the latent owner-blind funnel a
            // future SAL caller could reach). Pre-fix this discarded `_ctx` and
            // let any caller sever any edge in the graph. A non-owner gets
            // `Ok(false)` — the same "no edge removed" a truly-absent edge gives,
            // so there is no existence oracle. Endpoint owners are read UNFILTERED
            // (`db::get_any`) so a tombstoned endpoint is still owner-checked.
            // Operator lanes (`ctx.bypass_visibility`) skip the gate.
            // #9466 — the gate reads each endpoint as Absent / present-with-its-
            // stamps (`delete_link_gate`, the ONE shared predicate): an absent row
            // is a refusal, never an unstamped row; a failed read is returned as
            // the store error and deletes nothing. The reads and the DELETE run in
            // ONE `BEGIN IMMEDIATE` transaction (D-6), so no writer can re-stamp
            // or remove an endpoint between the decision and the delete.
            let txn = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            if !ctx.bypass_visibility {
                let source =
                    delete_link_metadata(conn, source_id, crate::store::DELETE_LINK_SOURCE_LOOKUP)?;
                let target =
                    delete_link_metadata(conn, target_id, crate::store::DELETE_LINK_TARGET_LOOKUP)?;
                if !crate::store::delete_link_gate(
                    crate::store::LinkEndpoint::of_stored(source.as_ref().map(Option::as_ref)),
                    crate::store::LinkEndpoint::of_stored(target.as_ref().map(Option::as_ref)),
                    source_id,
                    ctx.effective_principal(),
                    crate::identity::owner_stamp::MutationSite::sqlite(
                        crate::identity::owner_stamp::funnel::UNLINK,
                    ),
                )? {
                    // Nothing was written; the guard's drop rolls back.
                    return Ok(false);
                }
            }
            owner_gate_test_hook(source_id);
            let removed = db::delete_link(conn, source_id, target_id).map_err(box_err)?;
            txn.commit().map_err(box_err)?;
            Ok(removed)
        })
        .await
    }

    async fn list_links(&self, namespace: Option<&str>) -> StoreResult<Vec<MemoryLink>> {
        // F6 Gap 2 (v0.7.0) — surface `memory_links` to the migrate
        // runner. The namespace filter, when set, matches the source
        // memory's namespace (links live with their source — same
        // affinity SQLite uses for memories on migrate). Ordering by
        // `(source_id, target_id, relation)` is the SAL contract:
        // deterministic across calls and matches the unique key.
        let namespace = namespace.map(str::to_string);
        self.with_read(move |conn| {
            let namespace = namespace.as_deref();
            let mut stmt = conn
                .prepare(
                    "SELECT ml.source_id, ml.target_id, ml.relation, ml.created_at,
                            ml.valid_from, ml.valid_until, ml.observed_by, ml.signature,
                            ml.attest_level, ml.source_cid, ml.target_cid
                     FROM memory_links ml
                     WHERE ?1 IS NULL
                        OR EXISTS (SELECT 1 FROM memories m
                                   WHERE m.id = ml.source_id AND m.namespace = ?1)
                     ORDER BY ml.source_id, ml.target_id, ml.relation",
                )
                .map_err(box_err)?;
            let rows = stmt
                .query_map(rusqlite::params![namespace], |row| {
                    let relation_str: String = row.get(2)?;
                    Ok(MemoryLink {
                        source_id: row.get(0)?,
                        target_id: row.get(1)?,
                        // v0.7.0 fix campaign R1-M4 — parse closed-set
                        // relation. Unknown values fall back to the default
                        // (`related_to`) so the read path never errors; the
                        // SQL CHECK on the write side prevents new bad rows.
                        relation: crate::models::MemoryLinkRelation::from_str(&relation_str)
                            .unwrap_or_default(),
                        created_at: row.get(3)?,
                        valid_from: row.get::<_, Option<String>>(4)?,
                        valid_until: row.get::<_, Option<String>>(5)?,
                        observed_by: row.get::<_, Option<String>>(6)?,
                        signature: row.get::<_, Option<Vec<u8>>>(7)?,
                        // #10414 F3 — the stored claim and the lineage cid
                        // mirror, as the PostgreSQL projection already
                        // returns (#860): migrate hands the claim to the ONE
                        // restore rule, which stores only what the destination
                        // proves, and the cids land verbatim. Before #10414
                        // this projection returned `None` for all three, so a
                        // migrated signed link always landed `unsigned` and its
                        // cids were dropped.
                        attest_level: row.get::<_, Option<String>>(8)?,
                        source_cid: row.get::<_, Option<String>>(9)?,
                        target_cid: row.get::<_, Option<String>>(10)?,
                    })
                })
                .map_err(box_err)?;
            rows.collect::<rusqlite::Result<Vec<_>>>().map_err(box_err)
        })
        .await
    }

    /// PR-C pg-parity (5-agent vote `4d3ea1c5`) — delegate to the sqlite
    /// SSOT decorator free-fn, which already resolves the strongest
    /// incident-edge attestation per id in one batched query. Wrapping it
    /// on the trait gives the postgres verbose-recall branch a
    /// backend-blind method to call for the same wire field.
    async fn latest_link_attest_levels(
        &self,
        ids: &[&str],
    ) -> StoreResult<std::collections::HashMap<String, String>> {
        let ids: Vec<String> = ids.iter().map(|s| (*s).to_string()).collect();
        self.with_read(move |conn| {
            let ids_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
            let ids = ids_refs.as_slice();
            Ok(crate::mcp::recall::latest_link_attest_level_many(conn, ids))
        })
        .await
    }

    async fn register_agent(
        &self,
        _ctx: &CallerContext,
        agent: &AgentRegistration,
    ) -> StoreResult<()> {
        let agent_id = agent.agent_id.clone();
        let agent_type = agent.agent_type.clone();
        let capabilities = agent.capabilities.clone();
        self.with_write(move |conn| {
            db::register_agent(conn, &agent_id, &agent_type, &capabilities)
                .map_err(box_err)
                .map(|_id| ())
        })
        .await
    }

    async fn bind_agent_pubkey(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        pubkey_b64: &str,
        // v1.0.0 #3464 — the possession witness. Threaded straight through to
        // the storage funnel, which is where the append-only history is kept.
        proof: crate::identity::pubkey_bind::PossessionProof,
    ) -> StoreResult<()> {
        self.gate_record_stop()?;
        let agent_id = agent_id.to_string();
        let pubkey_b64 = pubkey_b64.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            let pubkey_b64 = pubkey_b64.as_str();
            db::bind_agent_pubkey(conn, agent_id, pubkey_b64, proof)
                .map_err(|error| pubkey_bind_err(error, agent_id))
        })
        .await
    }

    async fn issue_pubkey_bind_challenge(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        pubkey_b64: &str,
        issuer_daemon_id: &str,
    ) -> StoreResult<crate::identity::pubkey_bind::BindChallenge> {
        self.gate_record_stop()?;
        let agent_id = agent_id.to_string();
        let pubkey_b64 = pubkey_b64.to_string();
        let issuer_daemon_id = issuer_daemon_id.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            let pubkey_b64 = pubkey_b64.as_str();
            let issuer_daemon_id = issuer_daemon_id.as_str();
            db::issue_pubkey_bind_challenge(conn, agent_id, pubkey_b64, issuer_daemon_id)
                .map_err(box_err)
        })
        .await
    }

    async fn consume_pubkey_bind_challenge(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        nonce_b64: &str,
    ) -> StoreResult<Option<crate::identity::pubkey_bind::ConsumedBindChallenge>> {
        self.gate_record_stop()?;
        let agent_id = agent_id.to_string();
        let nonce_b64 = nonce_b64.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            let nonce_b64 = nonce_b64.as_str();
            db::consume_pubkey_bind_challenge(conn, agent_id, nonce_b64).map_err(box_err)
        })
        .await
    }

    async fn agent_pubkey_versions(
        &self,
        agent_id: &str,
    ) -> StoreResult<Vec<crate::storage::AgentPubkeyVersion>> {
        let agent_id = agent_id.to_string();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            db::agent_pubkey_versions(conn, agent_id).map_err(box_err)
        })
        .await
    }

    async fn agent_pubkey_for_attestation_at(
        &self,
        agent_id: &str,
        at_rfc3339: &str,
    ) -> StoreResult<crate::storage::AttestationPubkeyAt> {
        // One mutex hold spans BOTH the history probe and the legacy-flat
        // fallback decision, so a concurrent first bind cannot appear as
        // "no history" in one read and as a flat key in a later read.
        let agent_id = agent_id.to_string();
        let at_rfc3339 = at_rfc3339.to_string();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            let at_rfc3339 = at_rfc3339.as_str();
            db::agent_pubkey_for_attestation_at(conn, agent_id, at_rfc3339).map_err(box_err)
        })
        .await
    }

    async fn agent_pubkey(&self, agent_id: &str) -> StoreResult<Option<String>> {
        let agent_id = agent_id.to_string();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            db::agent_pubkey(conn, agent_id).map_err(box_err)
        })
        .await
    }

    /// #3419 — sqlite twin of the durable admit-once attested-write ledger.
    async fn admit_attested_write(
        &self,
        fingerprint: &[u8],
        agent_id: &str,
        created_at: &str,
    ) -> StoreResult<bool> {
        let fp: [u8; 32] = fingerprint
            .try_into()
            .map_err(|_| StoreError::IntegrityFailed {
                detail: format!(
                    "attested-write fingerprint must be 32 bytes, got {}",
                    fingerprint.len()
                ),
            })?;
        let agent_id = agent_id.to_string();
        let created_at = created_at.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            let created_at = created_at.as_str();
            db::admit_attested_write(conn, &fp, agent_id, created_at).map_err(box_err)
        })
        .await
    }

    /// #9192 — sqlite twin of the durable nonce claim: the same
    /// `federation_nonce_claims` primitive the handler path runs through
    /// `app.db`, so every handle on this file agrees.
    async fn federation_nonce_claim(
        &self,
        key: &crate::identity::replay::NonceClaimKey,
    ) -> StoreResult<crate::identity::replay::NonceClaim> {
        let key = key.clone();
        self.with_write(move |conn| {
            let key = &key;
            crate::identity::replay::claim_nonce_sqlite(conn, key).map_err(box_err)
        })
        .await
    }

    async fn revoke_agent_pubkey(&self, _ctx: &CallerContext, agent_id: &str) -> StoreResult<()> {
        let agent_id = agent_id.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            db::revoke_agent_pubkey(conn, agent_id).map_err(box_err)
        })
        .await
    }

    // ----- #2044 (v1.0.0, #2032-A) — per-agent api-key principal binding ----
    /// #3535 — delegates to the `crate::storage` SSOT, which reads the
    /// incumbent owner of the digest and writes inside one `BEGIN IMMEDIATE`,
    /// so a digest already bound to ANOTHER agent is refused rather than
    /// silently re-pointed. The guard is dropped before this returns, so no
    /// blocking guard crosses an unrelated `.await` (CONCURRENCY-20).
    async fn bind_agent_api_key(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        token_sha256: &str,
    ) -> StoreResult<crate::storage::BindApiKeyOutcome> {
        let agent_id = agent_id.to_string();
        let token_sha256 = token_sha256.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            let token_sha256 = token_sha256.as_str();
            db::bind_agent_api_key(conn, agent_id, token_sha256).map_err(box_err)
        })
        .await
    }

    async fn agent_id_for_api_key(&self, token_sha256: &str) -> StoreResult<Option<String>> {
        let token_sha256 = token_sha256.to_string();
        self.with_read(move |conn| {
            let token_sha256 = token_sha256.as_str();
            db::agent_id_for_api_key(conn, token_sha256).map_err(box_err)
        })
        .await
    }

    async fn revoke_agent_api_key(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
    ) -> StoreResult<usize> {
        let agent_id = agent_id.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            db::revoke_agent_api_key(conn, agent_id).map_err(box_err)
        })
        .await
    }

    /// #3529 — the sqlite guard delegates to the `crate::storage` SSOT, which
    /// does the count and the DELETE inside one `BEGIN IMMEDIATE`. The guard
    /// is dropped before this returns, so no blocking guard crosses an
    /// unrelated `.await` (CONCURRENCY-20).
    async fn revoke_agent_api_key_unless_last(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
    ) -> StoreResult<crate::storage::RevokeUnlessLastOutcome> {
        let agent_id = agent_id.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            db::revoke_agent_api_key_unless_last(conn, agent_id).map_err(box_err)
        })
        .await
    }

    async fn list_agent_api_keys(&self) -> StoreResult<Vec<(String, String)>> {
        self.with_read(move |conn| db::list_agent_api_keys(conn).map_err(box_err))
            .await
    }

    // ----- v0.9.0 G13 (#1828) — identity lineage ----------------------
    // Thin delegations to the sqlite SSOT in `crate::storage`, so the
    // C4 single-transaction append and the C1/C3-anchored walk live in
    // exactly one place (the CLI + verify surfaces share them).

    async fn append_lineage_record(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        record: &crate::identity::lineage::LineageRecord,
        signature: &[u8],
    ) -> StoreResult<()> {
        self.gate_record_stop()?;
        let agent_id = agent_id.to_string();
        let record = record.clone();
        let signature = signature.to_vec();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            let record = &record;
            let signature = signature.as_slice();
            db::append_lineage_record(conn, agent_id, record, signature)
                .map_err(|error| pubkey_bind_err(error, agent_id))
        })
        .await
    }

    async fn read_lineage(
        &self,
        agent_id: &str,
    ) -> StoreResult<Vec<(crate::identity::lineage::LineageRecord, Vec<u8>)>> {
        let agent_id = agent_id.to_string();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            db::read_lineage(conn, agent_id).map_err(box_err)
        })
        .await
    }

    async fn lineage_witness_hashes(&self, agent_id: &str) -> StoreResult<Vec<Vec<u8>>> {
        let agent_id = agent_id.to_string();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            db::lineage_witness_hashes(conn, agent_id).map_err(box_err)
        })
        .await
    }

    async fn current_authoritative_key(&self, agent_id: &str) -> StoreResult<Option<String>> {
        let agent_id = agent_id.to_string();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            Ok(db::current_authoritative_key(conn, agent_id)
                .map_err(box_err)?
                .map(|key| crate::identity::lineage::pubkey_b64(&key)))
        })
        .await
    }

    async fn recover_rebind(
        &self,
        _ctx: &CallerContext,
        anchor_dir: &std::path::Path,
        req: &crate::storage::recovery_rebind::RecoveryRequest<'_>,
        arm: crate::storage::recovery_rebind::RecoveryArm<'_>,
    ) -> StoreResult<crate::storage::recovery_rebind::RecoveryOutcome> {
        self.gate_record_stop()?;
        let anchor_dir = anchor_dir.to_path_buf();
        let agent_id = req.agent_id.to_string();
        let successor_pubkey_b64 = req.successor_pubkey_b64.to_string();
        let quorum = req.quorum.to_vec();
        let suspected_compromise_from_seq = req.suspected_compromise_from_seq;
        let recovery_pubkey_b64 = req.recovery_pubkey_b64.map(str::to_string);
        let not_before = req.not_before.to_string();
        let staged_key_label = req.staged_key_label.map(str::to_string);
        enum OwnedRecoveryArm {
            Signing(ed25519_dalek::SigningKey),
            VerifyOnly,
            MissingPrivateKey,
        }
        let owned_arm = match arm {
            crate::storage::recovery_rebind::RecoveryArm::Signing(k) => {
                OwnedRecoveryArm::Signing(k.clone())
            }
            crate::storage::recovery_rebind::RecoveryArm::VerifyOnly => {
                OwnedRecoveryArm::VerifyOnly
            }
            crate::storage::recovery_rebind::RecoveryArm::MissingPrivateKey => {
                OwnedRecoveryArm::MissingPrivateKey
            }
        };
        self.with_write(move |conn| {
            let owned_req = crate::storage::recovery_rebind::RecoveryRequest {
                agent_id: &agent_id,
                successor_pubkey_b64: &successor_pubkey_b64,
                quorum: &quorum,
                suspected_compromise_from_seq,
                recovery_pubkey_b64: recovery_pubkey_b64.as_deref(),
                not_before: &not_before,
                staged_key_label: staged_key_label.as_deref(),
            };
            let borrowed_arm = match &owned_arm {
                OwnedRecoveryArm::Signing(k) => {
                    crate::storage::recovery_rebind::RecoveryArm::Signing(k)
                }
                OwnedRecoveryArm::VerifyOnly => {
                    crate::storage::recovery_rebind::RecoveryArm::VerifyOnly
                }
                OwnedRecoveryArm::MissingPrivateKey => {
                    crate::storage::recovery_rebind::RecoveryArm::MissingPrivateKey
                }
            };
            let checked = crate::storage::recovery_rebind::recovery_preconditions(
                conn,
                &anchor_dir,
                &owned_req,
                borrowed_arm,
            )
            .map_err(box_err)?;
            crate::storage::recovery_rebind::execute_recovery_rebind(conn, checked).map_err(box_err)
        })
        .await
    }

    // ----- v0.7.0 Wave-3 Continuation 2 — federation surface ---------

    async fn list_memories_updated_since(
        &self,
        since: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<Memory>> {
        // NOTE: federation catchup path — `list_memories_updated_since`
        // is invoked over the `GET /api/v1/sync/since` peer-pull
        // surface, NOT a tenant-facing query. The mTLS-gated peer is
        // authenticated separately (Track Federation §H3 verify) and
        // sync rows must round-trip with full metadata intact, so this
        // method intentionally does NOT apply the scope=private filter.
        // Cross-tenant visibility on the sync surface is enforced by
        // the federation allowlist + peer-attestation gate, not by the
        // SAL row filter. Documented at the trait level — every new
        // query method MUST either apply the filter or document why
        // it bypasses (admin / federation / migration export).
        let since = since.map(str::to_string);
        self.with_read(move |conn| {
            let since = since.as_deref();
            let capped = limit.clamp(1, 10_000);
            db::memories_updated_since(conn, since, capped).map_err(box_err)
        })
        .await
    }

    // #2718 / CB-14 / F7 — same federation catch-up read as above but ALSO
    // returns the RAW pre-drop SQL row count so the `/sync/since`
    // tie-group watermark guard is correct. The sqlite path drops
    // undecryptable rows (#2383), so the post-drop `Vec` length is NOT a
    // safe truncation signal.
    async fn list_memories_updated_since_counted(
        &self,
        since: Option<&str>,
        limit: usize,
    ) -> StoreResult<(Vec<Memory>, usize)> {
        let since = since.map(str::to_string);
        self.with_read(move |conn| {
            let since = since.as_deref();
            let capped = limit.clamp(1, 10_000);
            db::memories_updated_since_counted(conn, since, capped).map_err(box_err)
        })
        .await
    }

    async fn list_memories_after_seq(
        &self,
        after_seq: i64,
        limit: usize,
    ) -> StoreResult<crate::storage::sync_seq::SeqPage> {
        if after_seq < 0 {
            return Err(StoreError::InvalidInput {
                detail: crate::storage::sync_seq::negative_after_seq_detail(after_seq),
            });
        }
        self.with_read(move |conn| {
            let capped = limit.clamp(1, 10_000);
            crate::storage::sync_seq::memories_after_seq(conn, after_seq, capped).map_err(box_err)
        })
        .await
    }

    async fn apply_remote_memory(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
    ) -> StoreResult<String> {
        self.apply_remote_memory_outcome(ctx, memory)
            .await
            .map(crate::storage::InboundMergeOutcome::into_id)
    }

    async fn apply_remote_memory_outcome(
        &self,
        _ctx: &CallerContext,
        memory: &Memory,
    ) -> StoreResult<crate::storage::InboundMergeOutcome> {
        self.gate_record_stop()?;
        let memory = memory.clone();
        self.with_write(move |conn| {
            let memory = &memory;
            db::insert_if_newer_outcome(conn, memory).map_err(write_funnel_err)
        })
        .await
    }

    async fn merge_inbound(
        &self,
        _ctx: &CallerContext,
        inbound: &Memory,
        receiver_verified: bool,
    ) -> StoreResult<String> {
        self.gate_record_stop()?;
        // v0.8.0 Pillar-3 (#1709 / #224) — delegate to the sqlite
        // free-fn, which does the atomic read-by-id → `merge_memory` →
        // full-row write (else `insert_if_newer` fall-through). #2863 — thread
        // the receiver-verified verdict for the atomic agent_attested re-assert.
        let inbound = inbound.clone();
        self.with_write(move |conn| {
            let inbound = &inbound;
            db::merge_inbound(conn, inbound, receiver_verified).map_err(write_funnel_err)
        })
        .await
    }

    async fn merge_inbound_authorized(
        &self,
        _ctx: &CallerContext,
        inbound: &Memory,
        receiver_verified: bool,
        authorize_stored: crate::storage::StoredNamespaceAuthorizer<'_>,
    ) -> StoreResult<crate::storage::InboundMergeOutcome> {
        self.gate_record_stop()?;
        // #4023 — the re-check runs inside the free-fn's BEGIN IMMEDIATE.
        let inbound = inbound.clone();
        self.with_write_ns_auth(authorize_stored, move |conn, auth| {
            db::merge_inbound_authorized(conn, &inbound, receiver_verified, Some(auth)).map_err(
                |e| {
                    // Error parity with postgres (5-agent vote (4d3ea1c5), memory
                    // 179cf088): the in-transaction refusal is ONE typed variant.
                    match e.downcast::<crate::storage::InboundStoredNamespaceRefused>() {
                        Ok(refused) => StoreError::PermissionDenied {
                            action: crate::store::FEDERATION_MERGE_INBOUND.to_string(),
                            target: refused.id.clone(),
                            reason: refused.to_string(),
                        },
                        Err(other) => write_funnel_err(other),
                    }
                },
            )
        })
        .await
    }

    async fn apply_remote_link(
        &self,
        _ctx: &CallerContext,
        link: &MemoryLink,
        attest_level: &str,
    ) -> StoreResult<()> {
        self.gate_record_stop()?;
        let link = link.clone();
        let attest_level = attest_level.to_string();
        self.with_write(move |conn| {
            let link = &link;
            let attest_level = attest_level.as_str();
            db::create_link_inbound(conn, link, attest_level).map_err(box_err)
        })
        .await
    }

    /// #2488 — scalar namespace projection (`SELECT namespace FROM memories
    /// WHERE id = ?1`). Overrides the `get`-composing trait default so the
    /// federation namespace gates never route through `row_to_memory`'s
    /// fail-closed at-rest decrypt; see the trait doc for why that matters.
    async fn namespace_by_id(&self, _ctx: &CallerContext, id: &str) -> StoreResult<Option<String>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            db::namespace_by_id(conn, id).map_err(box_err)
        })
        .await
    }

    /// `_ctx` is deliberately discarded — see the trait doc on
    /// [`MemoryStore::apply_remote_deletion`] (#2488).
    async fn apply_remote_deletion(&self, _ctx: &CallerContext, id: &str) -> StoreResult<bool> {
        self.gate_record_stop()?;
        let id = id.to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            // #8744 + #9147 — erase the archived copy too and tombstone the id
            // (recording an unheld-id tombstone when neither live nor archived exists).
            db::federated_delete(conn, id).map_err(box_err)
        })
        .await
    }

    /// #4447 — in-transaction peer-scope re-check on the `deletions[]` lane.
    async fn apply_remote_deletion_authorized(
        &self,
        _ctx: &CallerContext,
        id: &str,
        authorize_stored: crate::storage::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        let id = id.to_string();
        self.with_write_by_id_auth(authorize_stored, move |conn, auth| {
            db::delete_authorized(conn, &id, auth)
                .map_err(|e| by_id_refusal(e, crate::store::FEDERATION_APPLY_DELETION))
        })
        .await
    }

    /// #4447 — in-transaction peer-scope re-check on the `archives[]` lane.
    async fn apply_remote_archive_authorized(
        &self,
        _ctx: &CallerContext,
        id: &str,
        authorize_stored: crate::storage::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        let id = id.to_string();
        self.with_write_by_id_auth(authorize_stored, move |conn, auth| {
            db::archive_memory_authorized(
                conn,
                &id,
                Some(crate::models::field_names::ARCHIVE_REASON_SYNC_PUSH),
                auth,
            )
            .map_err(|e| by_id_refusal(e, crate::store::FEDERATION_APPLY_ARCHIVE))
        })
        .await
    }

    /// #4447 — in-transaction peer-scope re-check on the `restores[]` lane. The
    /// G30 forget-tombstone gate runs first, exactly as `apply_remote_restore`.
    async fn apply_remote_restore_authorized(
        &self,
        _ctx: &CallerContext,
        id: &str,
        authorize_stored: crate::storage::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        let id = id.to_string();
        self.with_write_by_id_auth(authorize_stored, move |conn, auth| {
            if db::memory_is_tombstoned(conn, &id).map_err(box_err)? {
                return Ok(false);
            }
            db::restore_archived_authorized(conn, &id, auth)
                .map_err(|e| by_id_refusal(e, crate::store::FEDERATION_APPLY_RESTORE))
        })
        .await
    }

    /// #4447 — in-transaction peer-scope re-check on the `links[]` lane.
    async fn apply_remote_link_authorized(
        &self,
        _ctx: &CallerContext,
        link: &MemoryLink,
        attest_level: &str,
        authorize_stored: crate::storage::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<()> {
        self.gate_record_stop()?;
        let link = link.clone();
        let attest_level = attest_level.to_string();
        self.with_write_by_id_auth(authorize_stored, move |conn, auth| {
            db::create_link_inbound_authorized(conn, &link, &attest_level, auth)
                .map_err(|e| by_id_refusal(e, crate::store::FEDERATION_APPLY_LINK))
        })
        .await
    }

    /// #3075 — delegates VERBATIM to `db::upsert_pending_action`, the free
    /// function the sqlite `/sync/push` `pendings[]` loop has always called.
    /// Owner-BLIND by trait contract: the peer-scope gate (#2478) plus the
    /// #1920 authorship gate are the authorization on this lane.
    async fn apply_remote_pending_action(
        &self,
        _ctx: &CallerContext,
        pa: &crate::models::PendingAction,
    ) -> StoreResult<()> {
        self.gate_record_stop()?;
        let pa = pa.clone();
        self.with_write(move |conn| {
            let pa = &pa;
            db::upsert_pending_action(conn, pa).map_err(box_err)
        })
        .await
    }

    /// #3075 / FED-RQ-01 — delegates VERBATIM to
    /// [`crate::checkpoints::apply_inbound_resolution`], the free function the
    /// sqlite `/sync/push` `checkpoints[]` loop has always called. The reserved-
    /// anchor refusal, the pending->resolved CAS and the first-resolution-wins
    /// classification therefore have exactly ONE sqlite implementation, and the
    /// receiver never re-signs (the sender's attestation is persisted verbatim).
    async fn apply_remote_checkpoint_resolution(
        &self,
        _ctx: &CallerContext,
        incoming: &crate::models::Checkpoint,
    ) -> StoreResult<crate::checkpoints::InboundResolutionOutcome> {
        self.gate_record_stop()?;
        let incoming = incoming.clone();
        self.with_write(move |conn| {
            let incoming = &incoming;
            crate::checkpoints::apply_inbound_resolution(conn, incoming)
                .map_err(|e| box_err(anyhow::Error::from(e)))
        })
        .await
    }

    /// #3075 — the #2447 `restores[]` scope probe, read through the SAME
    /// unscoped scalar accessor the sqlite receive loop already calls, so the
    /// trait route and the inline route cannot disagree about what "provably no
    /// archived row" means. `_ctx` is discarded for the reason the trait doc
    /// gives on the live twin: this value renders a REFUSAL and is never
    /// returned to the peer.
    async fn archived_namespace_by_id(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<String>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            db::archived_namespace_by_id(conn, id).map_err(box_err)
        })
        .await
    }

    /// #3075 — federated archive, delegating VERBATIM to the free function the
    /// sqlite `/sync/push` `archives[]` loop has always called, with the shared
    /// `sync_push` reason marker. Owner-BLIND by contract (see the trait doc):
    /// the peer-scope gate is the authorization on this lane, and adding a
    /// tenant predicate here would make the trait route refuse rows the inline
    /// receive loop applies.
    async fn apply_remote_archive(&self, _ctx: &CallerContext, id: &str) -> StoreResult<bool> {
        self.gate_record_stop()?;
        let id = id.to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            db::archive_memory(
                conn,
                id,
                Some(crate::models::field_names::ARCHIVE_REASON_SYNC_PUSH),
            )
            .map_err(box_err)
        })
        .await
    }

    /// #3075 — federated restore. The #1848 / G30 forget-tombstone gate runs
    /// FIRST and reports a tombstoned id as the lane's no-op (`Ok(false)`), so a
    /// peer cannot undo a local forget by pushing a restore; then the owner-BLIND
    /// `db::restore_archived` (the operator un-forget funnel, #1771) does the
    /// move. Byte-for-byte the order the inline receive loop uses.
    async fn apply_remote_restore(&self, _ctx: &CallerContext, id: &str) -> StoreResult<bool> {
        self.gate_record_stop()?;
        let id = id.to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            // #4029 — the tombstone gate and the restore share ONE write
            // transaction (a separate probe raced a forget on another connection).
            db::restore_archived_unless_tombstoned(conn, id).map_err(box_err)
        })
        .await
    }

    async fn recall_hybrid(
        &self,
        ctx: &CallerContext,
        query: &str,
        query_embedding: Option<&[f32]>,
        filter: &Filter,
    ) -> StoreResult<Vec<(Memory, f64)>> {
        let limit = if filter.limit == 0 { 10 } else { filter.limit };
        let namespace = filter.namespace.clone();
        // #10749 — when a shared vector index is wired onto `SqliteStore` and
        // the caller supplied a query embedding, run the ANN walk OFF Tokio
        // worker threads and OUTSIDE any SQLite connection lock (no lock
        // nesting), then pass the precomputed hits into the WAL read phase.
        let precomputed_hits: Option<Vec<crate::hnsw::VectorHit>> =
            if let (Some(qe), Some(vi_arc)) = (query_embedding, self.vector_index.as_ref()) {
                let ann_limit = limit.saturating_mul(5).max(50);
                let allowlist_ids: Option<Vec<String>> = match namespace.as_deref() {
                    Some(ns) if crate::hnsw::vector_ns_allowlist_enabled() => {
                        let ns_owned = ns.to_string();
                        match self
                            .with_read(move |conn| {
                                db::vector_recall_allowlist_ids(conn, &ns_owned).map_err(box_err)
                            })
                            .await
                        {
                            Ok(ids) => Some(ids),
                            Err(e) => {
                                tracing::warn!(
                                    "recall_hybrid (SAL-sqlite): allowlist fetch failed; \
                                     falling back to unfiltered ANN search: {e}"
                                );
                                None
                            }
                        }
                    }
                    _ => None,
                };
                let guard = Arc::clone(vi_arc).lock_owned().await;
                let qe_owned = qe.to_vec();
                tokio::task::spawn_blocking(move || {
                    guard
                        .as_ref()
                        .map(|idx| idx.search(&qe_owned, ann_limit, allowlist_ids.as_deref()))
                })
                .await
                .map_err(|e| {
                    StoreError::Backend(BoxBackendError::new(format!(
                        "sqlite recall_hybrid vector_index worker join error: {e}"
                    )))
                })?
            } else {
                None
            };

        let query_owned = query.to_string();
        let qe_owned = query_embedding.map(<[f32]>::to_vec);
        let tags_first = filter.tags_any.first().cloned();
        let since = filter.since.map(|d| d.to_rfc3339());
        let until = filter.until.map(|d| d.to_rfc3339());
        // v1.0.0 #1834 — claim-bitemporal AS-OF from the SAL Filter.
        let valid_at = filter.valid_at.clone();
        let active_embedding_space = filter.active_embedding_space.clone();
        let bypass_visibility = ctx.bypass_visibility;
        let effective_principal = ctx.effective_principal().to_string();
        let as_agent = ctx.as_agent.clone();
        let ns_for_read = namespace.clone();

        // Phase 1 (WAL read pool): pure-read FTS5 + HNSW/semantic + visibility gate.
        let results = self
            .with_read(move |conn| {
                let scoring = crate::config::ResolvedScoring::default();
                // v0.8.0 #1720 A3/A7 — owner-keyed scope=private visibility caller
                // for the SQL `visibility_clause` private arm. On a BYPASS read drop
                // `as_agent` so the `?private_ph IS NULL` sentinel fires.
                let (vis_caller, vis_as_agent) = if bypass_visibility {
                    (None, None)
                } else {
                    (Some(effective_principal.as_str()), as_agent.as_deref())
                };
                let rows = if let Some(qe) = qe_owned.as_deref() {
                    if let Some(hits) = precomputed_hits.as_deref() {
                        db::recall_hybrid_precomputed_hnsw(
                            conn,
                            &query_owned,
                            qe,
                            ns_for_read.as_deref(),
                            limit,
                            tags_first.as_deref(),
                            since.as_deref(),
                            until.as_deref(),
                            hits,
                            crate::SECS_PER_HOUR,
                            crate::SECS_PER_DAY,
                            vis_as_agent,
                            None,
                            &scoring,
                            false,
                            None,
                            vis_caller,
                            active_embedding_space.as_deref(),
                            valid_at.as_deref(),
                        )
                        .map_err(box_err)?
                        .0
                    } else {
                        db::recall_hybrid(
                            conn,
                            &query_owned,
                            qe,
                            ns_for_read.as_deref(),
                            limit,
                            tags_first.as_deref(),
                            since.as_deref(),
                            until.as_deref(),
                            None,
                            crate::SECS_PER_HOUR,
                            crate::SECS_PER_DAY,
                            vis_as_agent,
                            None,
                            &scoring,
                            false,
                            // v0.7.0 Cluster-A PERF-3 — Filter has no source-URI
                            // axis on the SAL surface today; pass `None` so the
                            // SQL push-down is inactive.
                            None,
                            vis_caller,
                            // v1.0.0 #2167 §3 — the active embedder fingerprint from
                            // the recall Filter gates every stored vector.
                            active_embedding_space.as_deref(),
                            // v1.0.0 #1834 — SAL semantic recall filters by valid-time.
                            valid_at.as_deref(),
                        )
                        .map_err(box_err)?
                        .0
                    }
                } else {
                    db::recall(
                        conn,
                        &query_owned,
                        ns_for_read.as_deref(),
                        limit,
                        tags_first.as_deref(),
                        since.as_deref(),
                        until.as_deref(),
                        crate::SECS_PER_HOUR,
                        crate::SECS_PER_DAY,
                        vis_as_agent,
                        None,
                        false,
                        None,
                        vis_caller,
                        // v1.0.0 #1834 — SAL keyword recall filters by valid-time.
                        valid_at.as_deref(),
                    )
                    .map_err(box_err)?
                    .0
                };
                // #910 SAL-level scope=private gate — belt-and-suspenders mirror of
                // the SQL visibility predicate.
                if bypass_visibility {
                    Ok(rows)
                } else {
                    Ok(rows
                        .into_iter()
                        .filter(|(m, _)| {
                            crate::visibility::is_readable_on_query(
                                m,
                                Some(effective_principal.as_str()),
                                Some(m.namespace.as_str()),
                            )
                        })
                        .collect())
                }
            })
            .await?;

        // Phase 2 (writer, best-effort): v0.9.0 P0-1 (#1869) append-only
        // `recall_observations` ledger write. Never fails the recall.
        if !filter.skip_access_ledger {
            let mode = if query_embedding.is_some() {
                "hybrid"
            } else {
                "keyword"
            };
            let ledger_rows: Vec<(String, f64)> =
                results.iter().map(|(m, s)| (m.id.clone(), *s)).collect();
            let principal = ctx.effective_principal().to_string();
            let ns_for_ledger = namespace;
            if let Err(e) = self
                .with_write(move |conn| {
                    if crate::observations::table_exists(conn) {
                        let recall_id = uuid::Uuid::new_v4().to_string();
                        #[allow(clippy::cast_possible_wrap)]
                        let candidates: Vec<
                            crate::observations::Candidate<'_>,
                        > = ledger_rows
                            .iter()
                            .enumerate()
                            .map(|(i, (id, s))| crate::observations::Candidate {
                                memory_id: id.as_str(),
                                retriever: mode,
                                rank: (i + 1) as i64,
                                score: *s,
                            })
                            .collect();
                        if let Err(err) = crate::observations::record_recall_with_identity(
                            conn,
                            &recall_id,
                            &candidates,
                            Some(principal.as_str()),
                            ns_for_ledger.as_deref(),
                        ) {
                            tracing::warn!(
                                "recall (SAL-sqlite): ledger append failed (non-fatal): {err}"
                            );
                        }
                    }
                    Ok(())
                })
                .await
            {
                tracing::warn!("recall (SAL-sqlite): ledger dispatch failed (non-fatal): {e}");
            }
        }
        // #3323 + #1953 recall-purity — recall appends only to the append-only
        // `recall_observations` ledger above, never mutating `token_cost_counters`.
        Ok(results)
    }

    async fn touch_after_recall(&self, ids: &[String]) -> StoreResult<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let ids = ids.to_vec();
        self.with_write(move |conn| {
            let ids = ids.as_slice();
            // v0.7.0 #1079 — collapse the per-id `db::touch` loop
            // (BEGIN+3UPDATE+COMMIT per id) into a single
            // `db::touch_many` call. Pre-#1079 a 10-result recall paid
            // 40 SQLite write-lock acquisitions; batched form pays 1
            // outer transaction with 3N cached UPDATE statements.
            let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
            if let Err(e) =
                db::touch_many(conn, &id_refs, crate::SECS_PER_HOUR, crate::SECS_PER_DAY)
            {
                tracing::warn!("touch_many failed for {} memories: {e}", ids.len());
            }
            // v0.7.0 Form 5 / Cluster G — opportunistic freshness-decay
            // update on touch. Gated on `AI_MEMORY_CONFIDENCE_DECAY=1`
            // (default-off; audit-honest contract). When enabled, the
            // recall path stamps `confidence_decayed_at`, overwrites
            // `confidence` with the decayed value, and flips
            // `confidence_source` to `'decayed'` so the forensic bundle
            // reflects the provenance change.
            //
            // v0.7.0 #1079 — wrap the per-id decay-touch loop in a single
            // BEGIN/COMMIT pair so each id pays only the UPDATE cost.
            if crate::confidence::decay::decay_enabled() {
                // #3163 — the RAII guard ends this transaction on EVERY exit,
                // including a panic unwind out of `apply_decay_touch`. Pre-fix an
                // unwind here stranded an open write transaction on the SAL
                // store's own long-lived shared writer connection
                // (`SqliteStore::state`), which is a second non-poisoning
                // `tokio::sync::Mutex` with exactly the `Db` hazard.
                match crate::storage::connection::WriteTxn::begin(conn) {
                    Err(e) => tracing::warn!("decay-touch BEGIN failed: {e}"),
                    Ok(write_txn) => {
                        for id in ids {
                            if let Err(e) = crate::confidence::decay::apply_decay_touch(conn, id) {
                                tracing::warn!(
                                    "confidence decay touch failed for memory {id}: {e}"
                                );
                            }
                        }
                        // A failed COMMIT leaves the guard armed, so the drop that
                        // follows rolls the partial decay-touch back rather than
                        // handing the next SAL caller a mid-transaction connection.
                        if let Err(e) = write_txn.commit() {
                            tracing::warn!("decay-touch COMMIT failed: {e}");
                        }
                    }
                }
            }
            Ok(())
        })
        .await
    }

    async fn fold_recall_accesses(&self) -> StoreResult<usize> {
        // Wave-2 B10 — SAL twin of the gated SSOT fold (mid→long promote).
        self.gate_record_stop()?;
        // v0.9.0 P0-1 (#1869) — delegate to the substrate fold
        // (`db::fold_recall_accesses`) with the same compiled default
        // extend windows the SAL touch verb uses (1h short / 1d mid),
        // which equal the daemon's resolved-TTL defaults.
        self.with_write(move |conn| {
            db::fold_recall_accesses(conn, crate::SECS_PER_HOUR, crate::SECS_PER_DAY)
                .map_err(box_err)
        })
        .await
    }

    async fn pending_decide(
        &self,
        _ctx: &CallerContext,
        id: &str,
        approve: bool,
        decided_by: &str,
    ) -> StoreResult<bool> {
        let id = id.to_string();
        let decided_by = decided_by.to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            let decided_by = decided_by.as_str();
            db::decide_pending_action(conn, id, approve, decided_by).map_err(box_err)
        })
        .await
    }

    async fn get_pending(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<crate::models::PendingAction>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            db::get_pending_action(conn, id).map_err(box_err)
        })
        .await
    }

    /// v1.0.0 #3474 — thin delegate to the sqlite `pending_actions` INSERT.
    async fn queue_pending_action(
        &self,
        _ctx: &CallerContext,
        action: super::GovernedAction,
        namespace: &str,
        memory_id: Option<&str>,
        requested_by: &str,
        payload: &serde_json::Value,
    ) -> StoreResult<String> {
        self.gate_record_stop()?;
        let namespace = namespace.to_string();
        let memory_id = memory_id.map(str::to_string);
        let requested_by = requested_by.to_string();
        let payload = payload.clone();
        self.with_write(move |conn| {
            let namespace = namespace.as_str();
            let memory_id = memory_id.as_deref();
            let requested_by = requested_by.as_str();
            let payload = &payload;
            db::queue_pending_action(
                conn,
                models_governed_action(action),
                namespace,
                memory_id,
                requested_by,
                payload,
            )
            .map_err(box_err)
        })
        .await
    }

    async fn set_namespace_standard(
        &self,
        ctx: &CallerContext,
        namespace: &str,
        standard_id: &str,
        parent: Option<&str>,
    ) -> StoreResult<()> {
        let ctx = ctx.clone();
        let namespace = namespace.to_string();
        let standard_id = standard_id.to_string();
        let parent = parent.map(str::to_string);
        self.with_write(move |conn| {
            let ctx = &ctx;
            let namespace = namespace.as_str();
            let standard_id = standard_id.as_str();
            let parent = parent.as_deref();
            // #3758 — the REBIND gate: the standard CURRENTLY bound decides, through
            // the same predicate CLEAR uses. Pre-fix this adapter discarded `ctx`
            // and any trait-routed caller could replace another tenant's
            // governance standard. Owner read + upsert in ONE WriteTxn (the #3237
            // item 5 TOCTOU discipline of the CLEAR twin).
            let write_txn = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            // #4356 — plus the ancestor-owner gate on a first bind (shared verdict).
            crate::storage::ns_standard_ancestor::set_admission_conn(
                conn,
                ctx.effective_principal(),
                ctx.bypass_visibility,
                namespace,
            )
            .map_err(|r| crate::store::set_refusal_to_store_err(r, namespace))?;
            db::set_namespace_standard(conn, namespace, standard_id, parent).map_err(|e| {
                // #4492 — the bind-time chain-depth refusal is typed input, not a
                // backend fault (byte-identical to the postgres adapter).
                if crate::storage::bind_chain_depth::is_bind_chain_over_depth(&e) {
                    StoreError::InvalidInput {
                        detail: crate::governance::bind_chain_depth::BIND_CHAIN_OVER_DEPTH
                            .to_string(),
                    }
                } else {
                    box_err(e)
                }
            })?;
            write_txn.commit().map_err(box_err)
        })
        .await
    }

    async fn namespace_governing_ancestor(
        &self,
        namespace: &str,
    ) -> StoreResult<crate::ns_standard_ancestor::GoverningAncestor> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            crate::storage::ns_standard_ancestor::governing_ancestor_binding(conn, namespace)
                .map_err(box_err)
        })
        .await
    }

    async fn clear_namespace_standard(
        &self,
        ctx: &CallerContext,
        namespace: &str,
    ) -> StoreResult<bool> {
        let ctx = ctx.clone();
        let namespace = namespace.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let namespace = namespace.as_str();
            // #3176 — SAL-level #1777 owner gate + #2545 fail-closed
            // unresolvable-standard refusal, the sqlite mirror of the postgres
            // twin. Pre-fix this adapter DISCARDED `ctx` and went straight to the
            // bare `DELETE FROM namespace_meta`: the gate existed only on the MCP
            // (`handle_namespace_clear_standard`) and postgres surfaces, so a
            // trait-routed sqlite caller could DISARM the governance standard
            // protecting every memory in another tenant's namespace — an
            // un-bind primitive postgres refuses. Clearing a standard reverts the
            // namespace to permissive allow-on-silence, so it is gated exactly
            // like SETTING one.
            //
            // The DECISION (and both refusal strings) live in
            // `crate::store::authorize_clear_namespace_standard`; this adapter
            // only reads the three-state binding, mirroring the postgres reads
            // one-for-one so the two cannot classify the same row differently.
            // `CAST(... AS TEXT)` is the sqlite analogue of postgres' `->>`
            // (both yield the unquoted scalar as text, NULL-preserving) so a
            // non-string `agent_id` cannot become a hard decode error on one
            // backend and a value on the other.
            // Fable #3237 item 5 — owner read + DELETE in ONE WriteTxn so a
            // concurrent SET cannot sneak a foreign standard in between the
            // check and the act (TOCTOU).
            let write_txn = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            if !ctx.bypass_visibility {
                // #3758 — the read is the ONE sqlite binding reader, shared with
                // the SET gate above and the MCP funnel.
                let binding = db::namespace_standard_binding(conn, namespace).map_err(box_err)?;
                crate::store::authorize_clear_namespace_standard(ctx, namespace, &binding)?;
            }
            let cleared = db::clear_namespace_standard(conn, namespace).map_err(box_err)?;
            write_txn.commit().map_err(box_err)?;
            Ok(cleared)
        })
        .await
    }

    async fn get_namespace_standard(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
    ) -> StoreResult<Option<(String, Option<String>)>> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            // db::get_namespace_standard returns the standard memory + parent
            // — we only need the (standard_id, parent_namespace) tuple here.
            let mut stmt = conn
                .prepare(
                    "SELECT standard_id, parent_namespace FROM namespace_meta WHERE namespace = ?1",
                )
                .map_err(box_err)?;
            // #2503 — `standard_id` is NULLABLE and a SEVERED row (its standard
            // memory reaped; see `storage::sever_namespace_standards`) holds NULL.
            // Decoding it as a non-nullable `String` made every severed row a
            // hard `Err` out of this method — i.e. a 5xx on the HTTP surface for a
            // state the substrate now creates deliberately. Decode as `Option` and
            // collapse NULL to "no standard bound", which is what a severed row
            // means and what the sqlite free-function `db::get_namespace_standard`
            // already reports; the postgres twin does the same, so the two
            // backends agree.
            let mut rows = stmt
                .query_map(rusqlite::params![namespace], |row| {
                    Ok((
                        row.get::<_, Option<String>>(0)?,
                        row.get::<_, Option<String>>(1)?,
                    ))
                })
                .map_err(box_err)?;
            match rows.next() {
                Some(Ok((Some(standard_id), parent))) => Ok(Some((standard_id, parent))),
                Some(Ok((None, _))) => Ok(None),
                Some(Err(e)) => Err(box_err(e)),
                None => Ok(None),
            }
        })
        .await
    }

    // v0.7.0 Wave-3 Continuation 3 — lifecycle write paths for sqlite.
    // Delegates to the legacy `db::*` free functions so behaviour is
    // byte-identical to the pre-Wave-3 sqlite path.

    async fn forget(
        &self,
        _ctx: &CallerContext,
        namespace: Option<&str>,
        pattern: Option<&str>,
        tier: Option<&Tier>,
        archive: bool,
    ) -> StoreResult<usize> {
        self.gate_record_stop()?;
        if namespace.is_none() && pattern.is_none() && tier.is_none() {
            return Err(StoreError::InvalidInput {
                detail: crate::errors::msg::FORGET_FILTER_REQUIRED.to_string(),
            });
        }
        let namespace = namespace.map(str::to_string);
        let pattern = pattern.map(str::to_string);
        let tier = tier.cloned();
        self.with_write(move |conn| {
            let namespace = namespace.as_deref();
            let pattern = pattern.as_deref();
            let tier = tier.as_ref();
            db::forget(conn, namespace, pattern, tier, archive).map_err(box_err)
        })
        .await
    }

    async fn forget_distinct_namespaces(
        &self,
        pattern: Option<&str>,
        tier: Option<&Tier>,
    ) -> StoreResult<Vec<String>> {
        let pattern = pattern.map(str::to_string);
        let tier = tier.cloned();
        self.with_read(move |conn| {
            let pattern = pattern.as_deref();
            let tier = tier.as_ref();
            db::forget_distinct_namespaces(conn, pattern, tier).map_err(box_err)
        })
        .await
    }

    /// #2121 — the covenant clause-1 substrate why_trace stamp on the
    /// consolidated summary is keyed on `ctx.bypass_visibility`
    /// (authenticated internal origin — the curator `ConsolidationPass`
    /// runs `for_admin`), exactly like [`Self::store`] / [`Self::reflect`].
    /// A tenant consolidate whose merged metadata carries no why_trace is
    /// REFUSED under `AI_MEMORY_REQUIRE_WHY_TRACE=1`.
    async fn consolidate(
        &self,
        ctx: &CallerContext,
        ids: &[String],
        title: &str,
        summary: &str,
        namespace: &str,
        tier: &Tier,
        source: &str,
        consolidator_agent_id: &str,
    ) -> StoreResult<String> {
        self.consolidate_with_expected_versions(
            ctx,
            ids,
            title,
            summary,
            namespace,
            tier,
            source,
            consolidator_agent_id,
            None,
        )
        .await
    }

    async fn consolidate_with_expected_versions(
        &self,
        ctx: &CallerContext,
        ids: &[String],
        title: &str,
        summary: &str,
        namespace: &str,
        tier: &Tier,
        source: &str,
        consolidator_agent_id: &str,
        expected_versions: Option<&[i64]>,
    ) -> StoreResult<String> {
        super::validate_consolidation_input(ids, summary, expected_versions)?;
        self.gate_record_stop()?;
        let ctx = ctx.clone();
        let ids = ids.to_vec();
        let title = title.to_string();
        let summary = summary.to_string();
        let namespace = namespace.to_string();
        let tier = tier.clone();
        let source = source.to_string();
        let consolidator_agent_id = consolidator_agent_id.to_string();
        let expected_versions = expected_versions.map(<[_]>::to_vec);
        self.with_write(move |conn| {
            let ctx = &ctx;
            let ids = ids.as_slice();
            let title = title.as_str();
            let summary = summary.as_str();
            let namespace = namespace.as_str();
            let tier = &tier;
            let source = source.as_str();
            let consolidator_agent_id = consolidator_agent_id.as_str();
            let expected_versions = expected_versions.as_deref();
            db::consolidate_with_expected_versions(
                conn,
                ids,
                title,
                summary,
                namespace,
                tier,
                source,
                consolidator_agent_id,
                ctx.bypass_visibility,
                expected_versions,
            )
            .map_err(|e| {
                // #7091 — typed refusals, mirroring the postgres twin (ERRORS-15):
                // a version mismatch, a hidden source (`InvalidTransition`) and a
                // missing source (`NotFound`) keep their variant instead of
                // flattening to `Backend`.
                if let Some(vc) = e.downcast_ref::<crate::storage::VersionConflict>() {
                    return super::consolidation_version_conflict(&vc.id, vc.expected, vc.current);
                }
                if let Some(it) = e.downcast_ref::<crate::storage::InvalidTransition>() {
                    return StoreError::InvalidTransition {
                        detail: it.to_string(),
                    };
                }
                if let Some(crate::storage::StorageError::MemoryNotFound { id, .. }) =
                    e.downcast_ref::<crate::storage::StorageError>()
                {
                    return StoreError::NotFound { id: id.clone() };
                }
                // #7111 — a hidden holder of the summary's title slot is the
                // typed, unnamed conflict (postgres parity), not `Backend`.
                slot_conflict_or_backend(e)
            })
        })
        .await
    }

    async fn set_row_metadata(
        &self,
        _ctx: &CallerContext,
        id: &str,
        metadata_json: &str,
    ) -> StoreResult<()> {
        self.gate_record_stop()?;
        let id = id.to_string();
        let metadata_json = metadata_json.to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            let metadata_json = metadata_json.as_str();
            db::set_row_metadata(conn, id, metadata_json).map_err(box_err)
        })
        .await
    }

    async fn raise_link_attestation(
        &self,
        _ctx: &CallerContext,
        req: &crate::storage::RaiseLinkAttestRequest,
    ) -> StoreResult<crate::storage::RaiseLinkAttestOutcome> {
        self.gate_record_stop()?;
        let req = req.clone();
        self.with_write(move |conn| {
            let req = &req;
            db::raise_link_attestation(conn, req).map_err(|e| match e {
                crate::storage::RaiseLinkAttestError::NotFound => StoreError::NotFound {
                    id: format!("{}|{}|{}", req.source_id, req.target_id, req.relation),
                },
                crate::storage::RaiseLinkAttestError::Conflict(detail) => {
                    StoreError::Conflict { id: detail }
                }
                crate::storage::RaiseLinkAttestError::InvalidInput(detail) => {
                    StoreError::InvalidInput { detail }
                }
                crate::storage::RaiseLinkAttestError::Database(detail) => {
                    StoreError::BackendUnavailable {
                        backend: "sqlite".to_string(),
                        detail,
                        sqlstate: None,
                    }
                }
            })
        })
        .await
    }

    async fn reflect(
        &self,
        ctx: &CallerContext,
        input: &crate::storage::reflect::ReflectInput,
        signing_key: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> Result<crate::storage::reflect::ReflectOutcome, crate::storage::reflect::ReflectError>
    {
        let bypass_visibility = ctx.bypass_visibility;
        let as_agent = ctx.as_agent.clone();
        let principal = ctx.effective_principal().to_string();
        let input_owned = input.clone();
        let signing_key_owned = signing_key.cloned();
        self.with_write(move |conn| {
            let mut hooks = db::ReflectHooks::empty();
            hooks.active_keypair = signing_key_owned.as_ref();
            let res = if bypass_visibility {
                let mut stamped = input_owned;
                crate::storage::stamp_substrate_why_trace(&mut stamped.metadata);
                match as_agent.as_deref() {
                    // #9185 (L-F, I-3) + #9953 F2 — derived curator reflection pass.
                    Some(p) => db::reflect_with_hooks_derived_internal(conn, &stamped, &hooks, p),
                    // Admin/substrate context: unscoped source read + internal bypass.
                    None => db::reflect_with_hooks_internal(conn, &stamped, &hooks),
                }
            } else {
                // #3014 + #3176 — TENANT reflect: gate attestation & scope source read.
                let mut stamped = input_owned;
                if let Err(e) = crate::identity::attest::gate_unsigned_surface_attestation(
                    &mut stamped.metadata,
                ) {
                    return Ok(Err(crate::storage::reflect::ReflectError::Validation(
                        e.to_string(),
                    )));
                }
                db::reflect_with_hooks_for_caller(conn, &stamped, &hooks, Some(&principal))
            };
            Ok(res)
        })
        .await
        .map_err(|e| crate::storage::reflect::ReflectError::Database(e.to_string()))?
    }

    async fn get_reflection_origin(
        &self,
        id: &str,
    ) -> StoreResult<Option<crate::federation::reflection_bookkeeping::ReflectionOrigin>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            crate::federation::reflection_bookkeeping::reflection_origin(conn, id).map_err(box_err)
        })
        .await
    }

    async fn list_recall_observations(
        &self,
        scope: crate::observations::ObservationScope<'_>,
        recall_id: Option<&str>,
        consumed: Option<bool>,
        since: Option<&str>,
        until: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<crate::observations::Observation>> {
        let scope_agent = match scope {
            crate::observations::ObservationScope::All => None,
            crate::observations::ObservationScope::Agent(a) => Some(a.to_string()),
        };
        let recall_id = recall_id.map(str::to_string);
        let since = since.map(str::to_string);
        let until = until.map(str::to_string);
        self.with_read(move |conn| {
            let scope = match scope_agent.as_deref() {
                None => crate::observations::ObservationScope::All,
                Some(a) => crate::observations::ObservationScope::Agent(a),
            };
            crate::observations::list_observations(
                conn,
                scope,
                recall_id.as_deref(),
                consumed,
                since.as_deref(),
                until.as_deref(),
                limit,
            )
            .map_err(box_err)
        })
        .await
    }

    async fn record_recall_observation(
        &self,
        recall_id: &str,
        candidates: &[(String, String, i64, f64)],
        agent_id: Option<&str>,
        namespace: Option<&str>,
    ) -> StoreResult<usize> {
        let recall_id = recall_id.to_string();
        let candidates = candidates.to_vec();
        let agent_id = agent_id.map(str::to_string);
        let namespace = namespace.map(str::to_string);
        self.with_write(move |conn| {
            let recall_id = recall_id.as_str();
            let candidates = candidates.as_slice();
            let agent_id = agent_id.as_deref();
            let namespace = namespace.as_deref();
            let cands: Vec<crate::observations::Candidate<'_>> = candidates
                .iter()
                .map(
                    |(memory_id, retriever, rank, score)| crate::observations::Candidate {
                        memory_id,
                        retriever,
                        rank: *rank,
                        score: *score,
                    },
                )
                .collect();
            crate::observations::record_recall_with_identity(
                conn, recall_id, &cands, agent_id, namespace,
            )
            .map_err(box_err)
        })
        .await
    }

    async fn mark_recall_consumed(
        &self,
        recall_id: &str,
        cited_memory_ids: &[String],
        consumed_by: &str,
        consuming_agent: Option<&str>,
    ) -> StoreResult<usize> {
        let recall_id = recall_id.to_string();
        let cited_memory_ids = cited_memory_ids.to_vec();
        let consumed_by = consumed_by.to_string();
        let consuming_agent = consuming_agent.map(str::to_string);
        self.with_write(move |conn| {
            let recall_id = recall_id.as_str();
            let cited_memory_ids = cited_memory_ids.as_slice();
            let consumed_by = consumed_by.as_str();
            let consuming_agent = consuming_agent.as_deref();
            let refs: Vec<&str> = cited_memory_ids.iter().map(String::as_str).collect();
            crate::observations::mark_consumed_guarded(
                conn,
                recall_id,
                &refs,
                consumed_by,
                consuming_agent,
            )
            .map_err(box_err)
        })
        .await
    }

    async fn recall_observation_gc(&self, ttl_days: i64) -> StoreResult<usize> {
        self.with_write(move |conn| {
            let cutoff =
                (chrono::Utc::now() - chrono::Duration::days(ttl_days.max(1))).to_rfc3339();
            crate::observations::gc::prune_before(conn, &cutoff).map_err(box_err)
        })
        .await
    }

    async fn reown(
        &self,
        ctx: &CallerContext,
        namespace: Option<&str>,
        to_id: &str,
        select: crate::storage::ReownSelect,
        dry_run: bool,
    ) -> StoreResult<crate::storage::ReownReport> {
        if !dry_run {
            self.gate_record_stop()?;
        }
        let ctx = ctx.clone();
        let namespace = namespace.map(str::to_string);
        let to_id = to_id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let namespace = namespace.as_deref();
            let to_id = to_id.as_str();
            crate::storage::reown(conn, namespace, to_id, select, dry_run, &ctx.agent_id)
                .map_err(box_err)
        })
        .await
    }

    async fn swarm_rewind(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        dry_run: bool,
    ) -> StoreResult<crate::storage::SwarmRewindReport> {
        // Boids item 3 (#3266) — delegates to the existing funnel, which gates
        // record-stop itself on a real run.
        if !dry_run {
            self.gate_record_stop()?;
        }
        let ctx = ctx.clone();
        let root_id = root_id.to_string();
        let target_kind = target_kind.to_string();
        let freeze_routine_ids = freeze_routine_ids.to_vec();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let root_id = root_id.as_str();
            let target_kind = target_kind.as_str();
            let freeze_routine_ids = freeze_routine_ids.as_slice();
            crate::storage::swarm_rewind(
                conn,
                root_id,
                max_depth,
                &ctx.agent_id,
                target_kind,
                freeze_routine_ids,
                dry_run,
            )
            .map_err(box_err)
        })
        .await
    }

    async fn swarm_rewind_with_auto_freeze(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        auto_freeze_routines: bool,
        dry_run: bool,
    ) -> StoreResult<crate::storage::SwarmRewindReport> {
        if !dry_run {
            self.gate_record_stop()?;
        }
        let ctx = ctx.clone();
        let root_id = root_id.to_string();
        let target_kind = target_kind.to_string();
        let freeze_routine_ids = freeze_routine_ids.to_vec();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let root_id = root_id.as_str();
            let target_kind = target_kind.as_str();
            let freeze_routine_ids = freeze_routine_ids.as_slice();
            crate::storage::swarm_rewind_with_auto_freeze(
                conn,
                root_id,
                max_depth,
                &ctx.agent_id,
                target_kind,
                freeze_routine_ids,
                auto_freeze_routines,
                dry_run,
            )
            .map_err(box_err)
        })
        .await
    }

    async fn corroborate_memory(
        &self,
        _ctx: &CallerContext,
        input: &crate::corroboration::CorroborateInput,
        policy: crate::corroboration::ResolvedCorroborationConfig,
    ) -> Result<crate::corroboration::CorroborationOutcome, crate::corroboration::CorroborationError>
    {
        self.gate_record_stop()?;
        let input = input.clone();
        self.with_write(move |conn| {
            Ok(crate::corroboration::corroborate_sqlite(
                conn, &input, policy,
            ))
        })
        .await
        .map_err(|e| crate::corroboration::CorroborationError::Storage(e.to_string()))?
    }

    async fn inbound_taint_op(
        &self,
        op: crate::federation::inbound_taint::InboundTaintOp<'_>,
    ) -> StoreResult<Option<String>> {
        use crate::federation::inbound_taint::{InboundTaintOp, inbound_taint_op_sqlite};

        match op {
            InboundTaintOp::FindContaminatedAncestor {
                memory_id,
                extra_parents,
            } => {
                let memory_id = memory_id.to_string();
                let extra_parents = extra_parents.to_vec();
                self.with_read(move |conn| {
                    let op = InboundTaintOp::FindContaminatedAncestor {
                        memory_id: &memory_id,
                        extra_parents: &extra_parents,
                    };
                    inbound_taint_op_sqlite(conn, op).map_err(box_err)
                })
                .await
            }
            InboundTaintOp::StampContaminated {
                memory_id,
                contaminated_from,
            } => {
                self.gate_record_stop()?;
                let memory_id = memory_id.to_string();
                let contaminated_from = contaminated_from.to_string();
                self.with_write(move |conn| {
                    let op = InboundTaintOp::StampContaminated {
                        memory_id: &memory_id,
                        contaminated_from: &contaminated_from,
                    };
                    inbound_taint_op_sqlite(conn, op).map_err(box_err)
                })
                .await
            }
            InboundTaintOp::PropagateLink {
                source_id,
                target_id,
                relation,
            } => {
                self.gate_record_stop()?;
                let source_id = source_id.to_string();
                let target_id = target_id.to_string();
                let relation = relation.to_string();
                self.with_write(move |conn| {
                    let op = InboundTaintOp::PropagateLink {
                        source_id: &source_id,
                        target_id: &target_id,
                        relation: &relation,
                    };
                    inbound_taint_op_sqlite(conn, op).map_err(box_err)
                })
                .await
            }
        }
    }

    async fn stamp_contaminated_descendants(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
    ) -> StoreResult<crate::storage::ContaminationStampReport> {
        self.gate_record_stop()?;
        let ctx = ctx.clone();
        let root_id = root_id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let root_id = root_id.as_str();
            let authority = if ctx.bypass_visibility
                || ctx.effective_principal() == crate::identity::sentinels::DAEMON_PRINCIPAL
            {
                crate::storage::StampAuthority::Admin
            } else {
                crate::storage::StampAuthority::Caller(ctx.effective_principal())
            };
            crate::storage::stamp_contaminated_descendants_as(conn, root_id, max_depth, authority)
                .map_err(box_err)
        })
        .await
    }

    async fn swarm_rewind_with_options(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        dry_run: bool,
        options: &crate::storage::SwarmRewindOptions,
    ) -> StoreResult<crate::storage::SwarmRewindReport> {
        if !dry_run {
            self.gate_record_stop()?;
        }
        let ctx = ctx.clone();
        let root_id = root_id.to_string();
        let target_kind = target_kind.to_string();
        let freeze_routine_ids = freeze_routine_ids.to_vec();
        let options = options.clone();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let root_id = root_id.as_str();
            let target_kind = target_kind.as_str();
            let freeze_routine_ids = freeze_routine_ids.as_slice();
            let options = &options;
            crate::storage::swarm_rewind_with_options(
                conn,
                root_id,
                max_depth,
                &ctx.agent_id,
                target_kind,
                freeze_routine_ids,
                dry_run,
                options,
            )
            .map_err(box_err)
        })
        .await
    }

    async fn action_create(
        &self,
        _ctx: &CallerContext,
        action: &crate::models::Action,
    ) -> StoreResult<String> {
        self.gate_record_stop()?;
        let action = action.clone();
        self.with_write(move |conn| {
            let action = &action;
            crate::actions::create_guarded(conn, action.clone())
                .map(|a| a.id)
                .map_err(memory_guard_err)
        })
        .await
    }

    async fn action_get(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<crate::models::Action>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            crate::actions::get(conn, id).map_err(box_err)
        })
        .await
    }

    async fn action_transition(
        &self,
        _ctx: &CallerContext,
        id: &str,
        to: crate::models::ActionState,
        claimed_by: Option<&str>,
        now: i64,
    ) -> StoreResult<crate::models::Action> {
        self.gate_record_stop()?;
        let id = id.to_string();
        let claimed_by = claimed_by.map(str::to_string);
        self.with_write(move |conn| {
            let id = id.as_str();
            let claimed_by = claimed_by.as_deref();
            match crate::actions::transition(conn, id, to, claimed_by, now).map_err(box_err)? {
                crate::actions::TransitionOutcome::NotFound => {
                    Err(StoreError::NotFound { id: id.to_string() })
                }
                crate::actions::TransitionOutcome::Illegal { from, to } => {
                    Err(StoreError::InvalidInput {
                        detail: crate::actions::illegal_transition_detail(from, to),
                    })
                }
                crate::actions::TransitionOutcome::Updated(a) => Ok(a),
            }
        })
        .await
    }

    async fn action_transition_cas(
        &self,
        _ctx: &CallerContext,
        id: &str,
        from: crate::models::ActionState,
        to: crate::models::ActionState,
        claimed_by: Option<&str>,
        now: i64,
    ) -> StoreResult<crate::actions::CasOutcome> {
        // Wave-2 B5 — B2 gated the postgres twin; sqlite CAS was the
        // remaining backend-parity hole (ERRORS-09).
        self.gate_record_stop()?;
        let id = id.to_string();
        let claimed_by = claimed_by.map(str::to_string);
        self.with_write(move |conn| {
            let id = id.as_str();
            let claimed_by = claimed_by.as_deref();
            crate::actions::transition_cas(conn, id, from, to, claimed_by, now).map_err(box_err)
        })
        .await
    }

    async fn action_transition_cas_once(
        &self,
        _ctx: &CallerContext,
        t: &crate::actions::RemoteTransition<'_>,
    ) -> StoreResult<crate::actions::RemoteCasOutcome> {
        // #4024 — the ONE sqlite implementation (the direct-db receive funnel
        // calls the same free fn), gated like `action_transition_cas`.
        self.gate_record_stop()?;
        let action_id = t.action_id.to_string();
        let from = t.from;
        let to = t.to;
        let claimed_by = t.claimed_by.map(str::to_string);
        let now = t.now;
        let nonce_bytes = t.nonce.as_bytes().to_vec();
        let digest = t.digest;
        self.with_write(move |conn| {
            let nonce = crate::actions::OpNonce::new(&nonce_bytes).ok_or_else(|| {
                StoreError::InvalidInput {
                    detail: "invalid remote transition nonce length".to_string(),
                }
            })?;
            let owned = crate::actions::RemoteTransition {
                action_id: &action_id,
                from,
                to,
                claimed_by: claimed_by.as_deref(),
                now,
                nonce,
                digest,
            };
            crate::actions::transition_cas_once(conn, &owned).map_err(box_err)
        })
        .await
    }

    async fn action_list(
        &self,
        _ctx: &CallerContext,
        namespace: Option<&str>,
        state: Option<crate::models::ActionState>,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::Action>> {
        let namespace = namespace.map(str::to_string);
        self.with_read(move |conn| {
            let namespace = namespace.as_deref();
            crate::actions::list(conn, namespace, state, limit).map_err(box_err)
        })
        .await
    }

    async fn action_add_edge(
        &self,
        ctx: &CallerContext,
        from_action: &str,
        to_action: &str,
        edge_type: crate::models::EdgeType,
        now: i64,
    ) -> StoreResult<()> {
        self.gate_record_stop()?;
        let ctx = ctx.clone();
        let from_action = from_action.to_string();
        let to_action = to_action.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let from_action = from_action.as_str();
            let to_action = to_action.as_str();
            // #8790 — the caller must own both existing endpoints.
            let principal = crate::identity::object_owner::MutationPrincipal::from_context(ctx);
            crate::identity::object_owner::authorize_action_edge(
                conn,
                &principal,
                from_action,
                to_action,
            )
            .map_err(|e| owner_refusal_or_backend(&e, from_action))?;
            // #3008 — a self-edge / ordering-cycle edge is refused (would wedge the
            // frontier). The typed outcome is mapped to an integrity error here.
            match crate::actions::add_edge(conn, from_action, to_action, edge_type, now)
                .map_err(box_err)?
            {
                crate::actions::AddEdgeOutcome::Added => Ok(()),
                crate::actions::AddEdgeOutcome::SelfEdge => Err(StoreError::IntegrityFailed {
                    detail: format!("refused self-edge on action {from_action}"),
                }),
                crate::actions::AddEdgeOutcome::WouldCycle => Err(StoreError::IntegrityFailed {
                    detail: format!(
                        "refused edge {from_action} -> {to_action}: would close an ordering cycle"
                    ),
                }),
            }
        })
        .await
    }

    async fn action_edges_for(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
    ) -> StoreResult<Vec<crate::models::ActionEdge>> {
        let action_id = action_id.to_string();
        self.with_read(move |conn| {
            let action_id = action_id.as_str();
            crate::actions::edges_for(conn, action_id).map_err(box_err)
        })
        .await
    }

    async fn action_frontier(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::Action>> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            crate::actions::frontier(conn, namespace, limit).map_err(box_err)
        })
        .await
    }

    async fn action_next(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        agent_id: Option<&str>,
    ) -> StoreResult<Option<crate::models::Action>> {
        let namespace = namespace.to_string();
        let agent_id = agent_id.map(str::to_string);
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            let agent_id = agent_id.as_deref();
            crate::actions::next_action(conn, namespace, agent_id).map_err(box_err)
        })
        .await
    }

    async fn lease_acquire(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
        holder: &str,
        now: i64,
        expires_at: i64,
    ) -> StoreResult<crate::models::Lease> {
        self.gate_record_stop()?;
        let action_id = action_id.to_string();
        let holder = holder.to_string();
        self.with_write(move |conn| {
            let action_id = action_id.as_str();
            let holder = holder.as_str();
            match crate::actions::lease_acquire(conn, action_id, holder, now, expires_at)
                .map_err(box_err)?
            {
                crate::actions::LeaseAcquire::Conflict => Err(StoreError::Conflict {
                    id: action_id.to_string(),
                }),
                crate::actions::LeaseAcquire::Acquired(l) => Ok(l),
            }
        })
        .await
    }

    async fn lease_renew(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
        holder: &str,
        now: i64,
        expires_at: i64,
    ) -> StoreResult<crate::models::Lease> {
        self.gate_record_stop()?;
        let action_id = action_id.to_string();
        let holder = holder.to_string();
        self.with_write(move |conn| {
            let action_id = action_id.as_str();
            let holder = holder.as_str();
            crate::actions::lease_renew(conn, action_id, holder, now, expires_at)
                .map_err(box_err)?
                .ok_or(StoreError::NotFound {
                    id: action_id.to_string(),
                })
        })
        .await
    }

    async fn lease_release(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
        holder: &str,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        let action_id = action_id.to_string();
        let holder = holder.to_string();
        self.with_write(move |conn| {
            let action_id = action_id.as_str();
            let holder = holder.as_str();
            crate::actions::lease_release(conn, action_id, holder).map_err(box_err)
        })
        .await
    }

    async fn lease_get(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
    ) -> StoreResult<Option<crate::models::Lease>> {
        let action_id = action_id.to_string();
        self.with_read(move |conn| {
            let action_id = action_id.as_str();
            crate::actions::lease_get(conn, action_id).map_err(box_err)
        })
        .await
    }

    async fn lease_sweep_expired(&self, now: i64) -> StoreResult<usize> {
        // Wave-2 B9 — pg twin gates; the sqlite SAL path used to skip
        // `gate_record_stop` and land in the (previously ungated) audited
        // reclaim. ERRORS-09.
        self.gate_record_stop()?;
        self.with_write(move |conn| {
            // #2371 — emit one coordination-audit `signed_events` row per reclaimed
            // lease (the FORCED-revocation twin of the voluntary lease-op audit).
            crate::actions::sweep_expired_leases_audited(conn, now).map_err(box_err)
        })
        .await
    }

    async fn sweep_pending_action_timeouts(
        &self,
        default_secs: i64,
    ) -> StoreResult<Vec<(String, String)>> {
        self.gate_record_stop()?;
        // FBL-22 — thin delegate to the existing rusqlite free fn, which
        // already SELECTs the candidate `(id, namespace)` pairs, flips them to
        // `status='expired'` in one transaction, and returns them (the RETURNING
        // equivalent). The postgres twin is `PostgresStore`'s
        // `UPDATE ... RETURNING`.
        self.with_write(move |conn| {
            crate::db::sweep_pending_action_timeouts(conn, default_secs).map_err(box_err)
        })
        .await
    }

    async fn signal_send(
        &self,
        _ctx: &CallerContext,
        signal: &crate::models::Signal,
        keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<&'static str> {
        self.gate_record_stop()?;
        // #4408 — refuse an invalid recipient before any sign or write; the
        // shared validator never echoes the value.
        crate::validate::validate_signal_recipient(signal.to_agent.as_deref()).map_err(|e| {
            StoreError::InvalidInput {
                detail: e.to_string(),
            }
        })?;
        // #1709 Pillar 1 — mirror `link_signed`: sign a clone when a signing
        // keypair is present, else persist the signal verbatim (unsigned).
        let signal = signal.clone();
        let keypair = keypair.cloned();
        self.with_write(move |conn| {
            let signal = &signal;
            let keypair = keypair.as_ref();
            match keypair {
                Some(kp) if kp.can_sign() => {
                    let mut signed = signal.clone();
                    crate::signals::sign_into(&mut signed, kp).map_err(box_err)?;
                    crate::signals::insert(conn, &signed).map_err(box_err)?;
                    Ok(crate::models::AttestLevel::SelfSigned.as_str())
                }
                _ => {
                    crate::signals::insert(conn, signal).map_err(box_err)?;
                    Ok(crate::models::AttestLevel::Unsigned.as_str())
                }
            }
        })
        .await
    }

    async fn signal_get(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<crate::models::Signal>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            crate::signals::get(conn, id).map_err(box_err)
        })
        .await
    }

    async fn signal_inbox(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        to_agent: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::Signal>> {
        let namespace = namespace.to_string();
        let to_agent = to_agent.map(str::to_string);
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            let to_agent = to_agent.as_deref();
            crate::signals::list_inbox(conn, namespace, to_agent, limit).map_err(box_err)
        })
        .await
    }

    async fn signal_thread(
        &self,
        _ctx: &CallerContext,
        correlation_id: &str,
    ) -> StoreResult<Vec<crate::models::Signal>> {
        let correlation_id = correlation_id.to_string();
        self.with_read(move |conn| {
            let correlation_id = correlation_id.as_str();
            crate::signals::thread(conn, correlation_id).map_err(box_err)
        })
        .await
    }

    async fn signal_ack(&self, _ctx: &CallerContext, id: &str, now: i64) -> StoreResult<bool> {
        self.gate_record_stop()?;
        let id = id.to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            crate::signals::mark_acked(conn, id, now).map_err(box_err)
        })
        .await
    }

    async fn checkpoint_create(
        &self,
        _ctx: &CallerContext,
        cp: &crate::models::Checkpoint,
    ) -> StoreResult<String> {
        self.gate_record_stop()?;
        let cp = cp.clone();
        self.with_write(move |conn| {
            let cp = &cp;
            crate::checkpoints::insert(conn, cp).map_err(box_err)
        })
        .await
    }

    async fn checkpoint_get(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<crate::models::Checkpoint>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            crate::checkpoints::get(conn, id).map_err(box_err)
        })
        .await
    }

    async fn checkpoint_list(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        state: Option<crate::models::CheckpointState>,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::Checkpoint>> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            crate::checkpoints::list(conn, namespace, state, limit).map_err(box_err)
        })
        .await
    }

    async fn checkpoint_resolve(
        &self,
        _ctx: &CallerContext,
        id: &str,
        state: crate::models::CheckpointState,
        resolved_by: &str,
        resolution: Option<&str>,
        resolution_note: Option<&str>,
        resolved_at: i64,
        keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<crate::checkpoints::ResolveOutcome> {
        self.gate_record_stop()?;
        let id = id.to_string();
        let resolved_by = resolved_by.to_string();
        let resolution = resolution.map(str::to_string);
        let resolution_note = resolution_note.map(str::to_string);
        let keypair = keypair.cloned();
        self.with_write(move |conn| {
            let id = id.as_str();
            let resolved_by = resolved_by.as_str();
            let resolution = resolution.as_deref();
            let resolution_note = resolution_note.as_deref();
            let keypair = keypair.as_ref();
            crate::checkpoints::resolve(
                conn,
                id,
                state,
                resolved_by,
                resolution,
                resolution_note,
                resolved_at,
                keypair,
            )
            .map_err(box_err)
        })
        .await
    }

    async fn checkpoint_query(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        condition_type: Option<crate::models::ConditionType>,
        state: Option<crate::models::CheckpointState>,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::Checkpoint>> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            crate::checkpoints::query(conn, namespace, condition_type, state, limit)
                .map_err(box_err)
        })
        .await
    }

    async fn routine_create(
        &self,
        _ctx: &CallerContext,
        r: &crate::models::Routine,
    ) -> StoreResult<String> {
        self.gate_record_stop()?;
        let r = r.clone();
        self.with_write(move |conn| {
            let r = &r;
            crate::routines::routine_insert(conn, r).map_err(box_err)
        })
        .await
    }

    async fn routine_get(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<crate::models::Routine>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            crate::routines::routine_get(conn, id).map_err(box_err)
        })
        .await
    }

    async fn routine_list(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        state: Option<crate::models::RoutineState>,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::Routine>> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            crate::routines::routine_list(conn, namespace, state, limit).map_err(box_err)
        })
        .await
    }

    async fn routine_freeze(
        &self,
        _ctx: &CallerContext,
        id: &str,
        frozen_at: i64,
        keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<Option<crate::models::Routine>> {
        self.gate_record_stop()?;
        let id = id.to_string();
        let keypair = keypair.cloned();
        self.with_write(move |conn| {
            let id = id.as_str();
            let keypair = keypair.as_ref();
            crate::routines::routine_freeze(conn, id, frozen_at, keypair).map_err(box_err)
        })
        .await
    }

    async fn routine_materialize(
        &self,
        ctx: &CallerContext,
        routine_id: &str,
        arguments: &serde_json::Value,
    ) -> StoreResult<Vec<String>> {
        self.gate_record_stop()?;
        let ctx = ctx.clone();
        let routine_id = routine_id.to_string();
        let arguments = arguments.clone();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let routine_id = routine_id.as_str();
            let arguments = &arguments;
            let routine = crate::routines::routine_get(conn, routine_id)
                .map_err(box_err)?
                .ok_or_else(|| box_err("routine not found"))?;
            if routine.state != crate::models::RoutineState::Frozen {
                return Err(box_err(crate::routines::ROUTINE_NOT_FROZEN));
            }
            crate::routines::materialization::materialize_template_for_caller(
                conn,
                &routine,
                arguments,
                chrono::Utc::now().timestamp(),
                Some(&ctx.agent_id),
            )
            .map_err(box_err)
        })
        .await
    }

    async fn routine_run_create(
        &self,
        _ctx: &CallerContext,
        run: &crate::models::RoutineRun,
    ) -> StoreResult<String> {
        self.gate_record_stop()?;
        let run = run.clone();
        self.with_write(move |conn| {
            let run = &run;
            crate::routines::run_insert(conn, run).map_err(box_err)
        })
        .await
    }

    async fn routine_run_get(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<crate::models::RoutineRun>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            crate::routines::run_get(conn, id).map_err(box_err)
        })
        .await
    }

    async fn routine_runs_for(
        &self,
        _ctx: &CallerContext,
        routine_id: &str,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::RoutineRun>> {
        let routine_id = routine_id.to_string();
        self.with_read(move |conn| {
            let routine_id = routine_id.as_str();
            crate::routines::runs_for(conn, routine_id, limit).map_err(box_err)
        })
        .await
    }

    async fn routine_run_set_state(
        &self,
        _ctx: &CallerContext,
        run_id: &str,
        state: crate::models::RoutineRunState,
        finished_at: Option<i64>,
        created_action_ids: Option<&serde_json::Value>,
        error: Option<&str>,
    ) -> StoreResult<Option<crate::models::RoutineRun>> {
        self.gate_record_stop()?;
        let run_id = run_id.to_string();
        let created_action_ids = created_action_ids.cloned();
        let error = error.map(str::to_string);
        self.with_write(move |conn| {
            let run_id = run_id.as_str();
            let created_action_ids = created_action_ids.as_ref();
            let error = error.as_deref();
            crate::routines::run_set_state(
                conn,
                run_id,
                state,
                finished_at,
                created_action_ids,
                error,
            )
            .map_err(box_err)
        })
        .await
    }

    async fn run_gc(&self, archive: bool) -> StoreResult<usize> {
        self.gate_record_stop()?;
        self.with_write(move |conn| db::gc(conn, archive).map_err(box_err))
            .await
    }

    async fn size_gc(
        &self,
        namespace: &str,
        max_corpus_bytes: i64,
        archive: bool,
    ) -> StoreResult<usize> {
        self.gate_record_stop()?;
        let namespace = namespace.to_string();
        self.with_write(move |conn| {
            let namespace = namespace.as_str();
            db::size_gc(conn, namespace, max_corpus_bytes, archive).map_err(box_err)
        })
        .await
    }

    async fn archive_restore(&self, ctx: &CallerContext, id: &str) -> StoreResult<bool> {
        // v1.0.0 #3271 (in-class parity) — honour the trait's caller-owns
        // contract on this adapter too. Pre-fix this method discarded `_ctx`
        // and called the owner-BLIND `db::restore_archived`, exactly as the
        // postgres twin did. The HTTP restore handler's sqlite branch has
        // gated since #940 (it calls `db::restore_archived_for_caller`
        // directly), so this was a latent landmine rather than a live bypass —
        // but the trait method is a public SAL surface and the next caller to
        // reach for it must not silently inherit an owner-blind un-archive.
        // A non-owner gets `Ok(false)` (→ handler 404), the same disposition a
        // truly-absent id gives — no existence oracle. Operator lanes
        // (`ctx.bypass_visibility`) keep the owner-blind funnel, matching
        // `archive_purge` right above and the postgres twin.
        self.gate_record_stop()?;
        let ctx = ctx.clone();
        let id = id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let id = id.as_str();
            if ctx.bypass_visibility {
                db::restore_archived(conn, id).map_err(box_err)
            } else {
                db::restore_archived_for_caller(conn, id, ctx.effective_principal())
                    .map_err(box_err)
            }
        })
        .await
    }

    async fn archive_purge(
        &self,
        ctx: &CallerContext,
        older_than: crate::validate::RetentionDays,
    ) -> StoreResult<usize> {
        self.archive_purge_bounded(
            ctx,
            crate::validate::ArchivePurgeBound::OlderThan(older_than),
        )
        .await
    }

    async fn archive_purge_all(&self, ctx: &CallerContext) -> StoreResult<usize> {
        self.archive_purge_bounded(ctx, crate::validate::ArchivePurgeBound::AllRows)
            .await
    }

    async fn archive_by_ids(
        &self,
        ctx: &CallerContext,
        ids: &[String],
        reason: Option<&str>,
    ) -> StoreResult<usize> {
        self.gate_record_stop()?;
        // #3193 (in-class parity, 2026-08-22) — honour the trait's
        // caller-owns contract on this adapter too. Pre-fix this method
        // discarded `_ctx` and called the owner-BLIND `db::archive_memory`,
        // exactly as the postgres twin did. It is unreachable from the
        // HTTP archive handler today (that branch calls
        // `db::archive_memory_for_caller` directly, per #940), so this is a
        // latent landmine rather than a live bypass — but the trait method
        // is a public SAL surface and the next caller to reach for it must
        // not silently inherit an owner-blind bulk soft-delete.
        //
        // `archive_memory_for_caller` is sqlite's own #940 gate: it permits
        // owner, inbox-target, and the legacy-unowned carve-out (#3124),
        // and reports a refusal as `Ok(false)`. This SAL batch turns a
        // refusal of a LIVE row into `PermissionDenied` for the whole batch
        // (#7097, postgres parity). Operator lanes
        // (`ctx.bypass_visibility`) keep the owner-blind funnel.
        let ctx = ctx.clone();
        let ids = ids.to_vec();
        let reason = reason.map(str::to_string);
        self.with_write(move |conn| {
            let ctx = &ctx;
            let ids = ids.as_slice();
            let reason = reason.as_deref();
            // Parity finding #2 (2026-08) — ALL-OR-NOTHING batch, matching the
            // postgres twin (`PostgresStore::archive_by_ids`, ONE `pool.begin()`
            // spanning every id). Pre-fix this looped `db::archive_memory`, which
            // opens its OWN `BEGIN IMMEDIATE` PER ID, so a failure part-way
            // through left a PARTIALLY archived batch committed: the prefix of
            // ids had their live rows DELETED and moved to `archived_memories`
            // while the remainder stayed live, and the caller saw only an `Err`
            // with no way to learn how far the batch got. Replay / DR tooling
            // could not assume the same post-failure state machine on the two
            // backends. Wrapping the whole loop in ONE transaction (and calling
            // the tx-free `archive_memory_no_tx` core inside it) makes a
            // mid-batch failure roll the ENTIRE batch back, so the batch is
            // atomic on both backends.
            //
            // Transaction-aware for the same reason `update_with_expected_version`
            // is (a nested `BEGIN` fails with "cannot start a transaction within
            // a transaction"): open our own tx ONLY when the caller does not
            // already hold one.
            //
            // #3193 — owner gate INSIDE the same tx, before the owner-blind
            // `archive_memory_no_tx` core. A foreign-owned / unstamped-refused
            // LIVE id refuses the whole batch with `PermissionDenied` (#7097,
            // the postgres contract); an id with no live row is `continue` (not
            // counted), so absent ids are not an existence oracle. Operator lanes
            // (`ctx.bypass_visibility`) skip the gate. The predicate is the
            // ONE #3124 owner predicate shared with `db::archive_memory_for_caller`
            // (`db::caller_may_mutate_live_row`, a plain read) so a nested
            // `BEGIN` is never opened inside this outer tx.
            let owns_tx = conn.is_autocommit();
            let write_txn = if owns_tx {
                Some(crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?)
            } else {
                None
            };
            let caller = ctx.effective_principal().to_string();
            let bypass = ctx.bypass_visibility;
            let batch = (|| -> StoreResult<usize> {
                let mut moved = 0usize;
                for id in ids {
                    if !bypass {
                        // v1.0.0 #3296 A5 (ERRORS-19) — PROPAGATE the probe's
                        // Result. Pre-fix this `.unwrap_or(false)` masked a DB
                        // error as a non-ownership SKIP, silently leaving a row
                        // live (the caller saw a smaller `moved` count with no
                        // error), while the postgres twin was hardened the
                        // opposite way in the same commit — the two adapters
                        // disagreed on probe-error disposition. The probe maps a
                        // missing row to `Ok(false)`, so the only `Err` here is a
                        // genuine backend fault, which must roll the whole batch
                        // back (the closure returns `StoreResult`).
                        let owned = db::caller_may_mutate_live_row(
                            conn,
                            id,
                            &caller,
                            crate::identity::owner_stamp::funnel::ARCHIVE,
                        )
                        .map_err(box_err)?;
                        if !owned {
                            // #7097 - postgres parity: a LIVE row the caller may
                            // not archive refuses the whole batch with
                            // `PermissionDenied` (the tx rolls back, nothing is
                            // archived); an id with no live row stays a silent
                            // skip (the count-delta contract, not an existence
                            // oracle for absent ids).
                            if let Some(refusal) =
                                archive_refusal(conn, id, &caller).map_err(box_err)?
                            {
                                return Err(refusal);
                            }
                            continue;
                        }
                    }
                    if db::archive_memory_no_tx(conn, id, reason).map_err(box_err)? {
                        moved += 1;
                    }
                }
                Ok(moved)
            })();
            match batch {
                Ok(moved) => {
                    if let Some(txn) = write_txn {
                        txn.commit().map_err(box_err)?;
                    }
                    Ok(moved)
                }
                Err(e) => {
                    if let Some(txn) = write_txn {
                        txn.rollback();
                    }
                    Err(e)
                }
            }
        })
        .await
    }

    async fn export_memories(&self) -> StoreResult<Vec<Memory>> {
        // NOTE: operator/admin export surface — not tenant-facing.
        // Backs the `/api/v1/admin/export` endpoint (api-key gated).
        // Intentionally does NOT apply the scope=private filter so a
        // full-fidelity backup round-trips every row regardless of
        // metadata.scope. Admin-only by contract; documented at the
        // trait level.
        self.with_read(move |conn| db::export_all(conn).map_err(export_refusal))
            .await
    }

    async fn export_links(&self) -> StoreResult<Vec<MemoryLink>> {
        self.with_read(move |conn| {
            // #10409 — match `PostgresStore::export_links` (L-1): omit `"unsigned"`
            // while preserving non-unsigned levels so both backends emit identical
            // link shapes (`db::export_links` keeps `attest_level: None` for L-8).
            crate::portability::link_restore::export_links_with_attestation(conn).map_err(box_err)
        })
        .await
    }

    async fn read_atom_columns(
        &self,
        ctx: &CallerContext,
        ids: &[String],
    ) -> StoreResult<Vec<crate::portability::dto::AtomColumnsDto>> {
        super::require_atom_columns_admin(ctx, super::OP_READ_ATOM_COLUMNS)?;
        let ids = ids.to_vec();
        self.with_read(move |conn| {
            let ids = ids.as_slice();
            crate::portability::atom_columns::read(conn, ids).map_err(box_err)
        })
        .await
    }

    async fn apply_atom_columns(
        &self,
        ctx: &CallerContext,
        entries: &[crate::portability::dto::AtomColumnsDto],
    ) -> StoreResult<crate::portability::atom_columns::AtomColumnsApplied> {
        super::require_atom_columns_admin(ctx, "apply_atom_columns")?;
        let entries = entries.to_vec();
        self.with_write(move |conn| {
            let entries = entries.as_slice();
            // ONE BEGIN IMMEDIATE transaction for the whole sidecar: a refusal
            // drops the guard (ROLLBACK) and leaves every column as it was.
            let txn = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            let applied = crate::portability::atom_columns::apply(conn, entries, &|_| true)
                .map_err(|e| super::atom_columns_store_err(&e))?;
            txn.commit().map_err(box_err)?;
            Ok(applied)
        })
        .await
    }

    #[allow(clippy::too_many_lines)]
    async fn import_rows(
        &self,
        ctx: &CallerContext,
        req: super::AdminImportRequest,
    ) -> StoreResult<super::AdminImportOutcome> {
        use std::collections::{HashMap, HashSet};

        use crate::models::{GovernanceDecision, field_names};
        use crate::portability::{atom_columns, link_restore};

        let super::AdminImportRequest {
            caller,
            memories,
            links,
            atom_entries,
            agent_lineage,
            signed_events,
            quarantine_unverified,
        } = req;
        let atom_bundle_ids: HashSet<String> = if atom_entries.is_empty() {
            HashSet::new()
        } else {
            memories.iter().map(|m| m.id.clone()).collect()
        };
        if !atom_entries.is_empty() {
            let view: HashSet<&str> = atom_bundle_ids.iter().map(String::as_str).collect();
            if let Err(refused) = atom_columns::check_bundle(&atom_entries, &view) {
                return Err(StoreError::InvalidInput {
                    detail: refused.reason,
                });
            }
        }

        let ctx = ctx.clone();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let import_txn = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            let prior_lineage = if agent_lineage.is_empty() {
                Vec::new()
            } else {
                crate::portability::lineage_rebind::sqlite_prior_lineage_state(conn, &agent_lineage)
                    .map_err(|e| StoreError::IntegrityFailed {
                        detail: e.to_string(),
                    })?
            };
            let claimed_agent_memories: Vec<Memory> = if agent_lineage.is_empty() {
                Vec::new()
            } else {
                memories
                    .iter()
                    .filter(|m| m.namespace == crate::models::AGENTS_NAMESPACE)
                    .cloned()
                    .collect()
            };
            let mut imported = 0usize;
            let mut stored_ids: Vec<String> = Vec::new();
            let mut atom_written: HashSet<String> = HashSet::new();
            let mut atom_merged: HashMap<String, String> = HashMap::new();
            let mut pubkey_bindings_stripped = 0usize;
            let mut quarantined_unverified = 0usize;
            let mut errors = Vec::new();
            let mut pending: Vec<serde_json::Value> = Vec::new();

            for mut mem in memories {
                let original_claim = super::restamp_imported_agent_id(&mut mem, &caller);
                if crate::storage::strip_unproven_agent_pubkey_binding(&mut mem) {
                    pubkey_bindings_stripped += 1;
                    errors.push(crate::handlers::errors::import_pubkey_stripped_warning(
                        &mem.id,
                    ));
                }
                let resolved_pubkeys = if let Some(author) =
                    crate::identity::attest::presented_attestation_author_needing_bound_key(
                        &mem,
                        original_claim.as_deref(),
                    ) {
                    match db::agent_pubkey_for_attestation_at(conn, author, &mem.created_at) {
                        Ok(bound) => Some(bound),
                        Err(_) => {
                            errors.push(crate::handlers::errors::import_key_history_unavailable_msg());
                            continue;
                        }
                    }
                } else {
                    None
                };
                let attest = crate::identity::attest::reconcile_imported_attestation(
                    &mut mem,
                    original_claim.as_deref(),
                    true,
                    resolved_pubkeys.as_ref(),
                );
                if let Some(cause) = attest.skipped() {
                    errors.push(crate::handlers::errors::import_attest_refused_msg(&cause));
                    continue;
                }
                crate::portability::import::normalise_import_overlay(&mut mem, false);
                if let Err(e) = crate::validate::RequestValidator::validate_memory(&mem) {
                    errors.push(crate::handlers::sanitize_bulk_row_error(&e.to_string()).to_string());
                    continue;
                }
                if crate::portability::import::quarantine_if_unverified_import(
                    &mut mem,
                    quarantine_unverified,
                ) {
                    quarantined_unverified += 1;
                }
                let agent_id = mem
                    .metadata
                    .get("agent_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or(caller.as_str());
                let payload_for_pending =
                    serde_json::to_value(&mem).unwrap_or_else(|_| serde_json::json!({}));
                if let Err(reason) = crate::mcp::consult_pre_governance_decision_gate(
                    &mem.namespace,
                    "store",
                    agent_id,
                    None,
                ) {
                    errors.push(crate::handlers::errors::import_pre_governance_refusal_msg(
                        &mem.id, &reason,
                    ));
                    continue;
                }
                match db::enforce_governance(
                    conn,
                    crate::models::GovernedAction::Store,
                    &mem.namespace,
                    agent_id,
                    None,
                    None,
                    &payload_for_pending,
                    ctx.capability.as_ref(),
                ) {
                    Ok(GovernanceDecision::Allow) => {}
                    Ok(GovernanceDecision::Deny(refusal)) => {
                        let mut msg =
                            String::with_capacity(mem.id.len() + 2 + 50 + refusal.reason.len());
                        msg.push_str(&mem.id);
                        msg.push_str(": ");
                        msg.push_str(&crate::governance::deny_message(
                            "import",
                            crate::governance::DenyGate::Governance,
                            &refusal.reason,
                        ));
                        errors.push(msg);
                        continue;
                    }
                    Ok(GovernanceDecision::Pending(pending_id)) => {
                        pending.push(serde_json::json!({
                            "id": mem.id,
                            "namespace": mem.namespace,
                            (field_names::PENDING_ID): pending_id,
                        }));
                        continue;
                    }
                    Err(e) => {
                        errors.push(crate::handlers::errors::import_governance_error_msg(
                            &mem.id, &e,
                        ));
                        continue;
                    }
                }
                match atom_columns::in_row_savepoint(conn, || {
                    let before = match db::get(conn, &mem.id)? {
                        None => None,
                        Some(existing) => Some((
                            !db::imported_row_diverges(&existing, &mem),
                            atom_columns::columns_all_null(conn, &mem.id)?,
                        )),
                    };
                    let stored = db::insert_with_source_clock(conn, &mem)?;
                    let takes = match before {
                        None => true,
                        Some((before_same, before_all_null)) => {
                            let after_same = db::get(conn, &mem.id)?
                                .is_some_and(|after| !db::imported_row_diverges(&after, &mem));
                            atom_columns::written_row_takes_entry(
                                before_same,
                                before_all_null,
                                after_same,
                            )
                        }
                    };
                    Ok((takes, stored))
                }) {
                    Ok((takes, stored_id)) => {
                        imported += 1;
                        if stored_id != mem.id {
                            atom_merged.insert(mem.id.clone(), stored_id.clone());
                        } else if takes {
                            atom_written.insert(stored_id.clone());
                        }
                        stored_ids.push(stored_id);
                    }
                    Err(e) => {
                        errors
                            .push(crate::handlers::sanitize_bulk_row_error(&e.to_string()).to_string());
                    }
                }
            }

            let (link_receipt, landed_links) = link_restore::restore_links_on_conn(
                conn,
                links,
                &caller,
                crate::handlers::sanitize_bulk_row_error,
            );

            let mut atoms_absent = None;
            if !atom_entries.is_empty() {
                if let Err(refused) = atom_columns::check_merged(&atom_entries, &atom_merged) {
                    drop(import_txn);
                    return Err(StoreError::InvalidInput {
                        detail: refused.reason,
                    });
                }
                let applied =
                    atom_columns::apply(conn, &atom_entries, &|id| atom_written.contains(id))
                        .map_err(|e| super::atom_columns_store_err(&e))?;
                atoms_absent = Some(applied.parents_absent);
            }

            let (agent_lineage_staged, lineage_rebound, lineage_warnings) = if agent_lineage.is_empty()
            {
                (0, 0, Vec::new())
            } else {
                let (staged, _, rebound, _, warnings) =
                    crate::portability::lineage_rebind::sqlite_stage_and_rebind_lineage(
                        conn,
                        &prior_lineage,
                        &claimed_agent_memories,
                        &agent_lineage,
                        &signed_events,
                    )
                    .map_err(|e| StoreError::IntegrityFailed {
                        detail: e.to_string(),
                    })?;
                (staged, rebound, warnings)
            };
            import_txn.commit().map_err(box_err)?;
            Ok(super::AdminImportOutcome {
                imported,
                stored_ids,
                landed_links,
                link_receipt,
                errors,
                pending,
                pubkey_bindings_stripped,
                atoms_absent,
                agent_lineage_staged,
                lineage_rebound,
                lineage_warnings,
                quarantined_unverified,
            })
        })
        .await
    }

    async fn import_lineage(
        &self,
        _ctx: &CallerContext,
        req: super::LineageImportRequest,
    ) -> StoreResult<super::LineageImportOutcome> {
        self.gate_record_stop()?;
        self.with_write(move |conn| {
            let import_txn = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            let prior = crate::portability::lineage_rebind::sqlite_prior_lineage_state(
                conn,
                &req.agent_lineage,
            )
            .map_err(|e| StoreError::IntegrityFailed {
                detail: e.to_string(),
            })?;
            let claimed_memories = req.memories.clone();
            for mut mem in req.memories {
                let _ = super::restamp_imported_agent_id(&mut mem, &req.caller);
                let _ = crate::storage::strip_unproven_agent_pubkey_binding(&mut mem);
                let exists: i64 = conn
                    .query_row(
                        crate::storage::SQL_COUNT_MEMORY_BY_NS_TITLE,
                        rusqlite::params![&mem.namespace, &mem.title],
                        |r| r.get(0),
                    )
                    .map_err(box_err)?;
                if exists == 0 {
                    db::insert_with_source_clock(conn, &mem).map_err(write_funnel_err)?;
                }
            }
            let (agent_lineage_staged, signed_events_staged, rebound, lineage_verdict, warnings) =
                crate::portability::lineage_rebind::sqlite_stage_and_rebind_lineage(
                    conn,
                    &prior,
                    &claimed_memories,
                    &req.agent_lineage,
                    &req.signed_events,
                )
                .map_err(|e| StoreError::IntegrityFailed {
                    detail: e.to_string(),
                })?;
            import_txn.commit().map_err(box_err)?;
            Ok(super::LineageImportOutcome {
                agent_lineage_staged,
                signed_events_staged,
                rebound,
                lineage_verdict,
                warnings,
            })
        })
        .await
    }

    async fn export_memories_page(
        &self,
        cursor: Option<&crate::export_paging::ExportCursor>,
        limit: usize,
        as_of: chrono::DateTime<chrono::Utc>,
        namespace: Option<&str>,
    ) -> StoreResult<crate::export_paging::ExportMemoriesPage> {
        let cursor = cursor.cloned();
        let namespace = namespace.map(str::to_string);
        self.with_read(move |conn| {
            let cursor = cursor.as_ref();
            let namespace = namespace.as_deref();
            db::export_page::memories_page(conn, cursor, limit, as_of, namespace)
                .map_err(export_refusal)
        })
        .await
    }

    async fn export_links_page(
        &self,
        scope: &crate::export_paging::ExportPageScope,
        survivors: &std::collections::HashSet<String>,
    ) -> StoreResult<crate::export_paging::ExportLinksPage> {
        let scope = scope.clone();
        let survivors = survivors.clone();
        self.with_read(move |conn| {
            let scope = &scope;
            let survivors = &survivors;
            db::export_page::links_page(conn, scope, survivors).map_err(box_err)
        })
        .await
    }

    async fn build_namespace_chain(&self, namespace: &str) -> StoreResult<Vec<String>> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            Ok(db::build_namespace_chain(conn, namespace))
        })
        .await
    }

    async fn resolve_governance_policy(
        &self,
        namespace: &str,
    ) -> StoreResult<Option<crate::models::GovernancePolicy>> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            // #4043 — a read fault propagates (postgres parity); it is never `None`.
            db::resolve_governance_policy(conn, namespace).map_err(box_err)
        })
        .await
    }

    async fn resolve_require_approval_above_depth(
        &self,
        namespace: &str,
    ) -> StoreResult<Option<u32>> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            db::resolve_require_approval_above_depth(conn, namespace).map_err(box_err)
        })
        .await
    }

    async fn governance_approve_with_consensus(
        &self,
        ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<super::ApproveOutcome> {
        let ctx = ctx.clone();
        let pending_id = pending_id.to_string();
        let approver_agent_id = approver_agent_id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let pending_id = pending_id.as_str();
            let approver_agent_id = approver_agent_id.as_str();
            // #1796 (5-agent vote 4d3ea1c5) — the SAL trait is the store-backed
            // (multi-tenant daemon) surface; enforce the Human-arm self-approval
            // gate UNCONDITIONALLY for behavioural parity with the postgres trait
            // impl (`governance_approve_with_consensus`, #1793). The single-operator
            // opt-in lives only on the MCP/CLI free-fn direct callers.
            let outcome = approve_for_ctx(conn, ctx, pending_id, approver_agent_id)?;
            // Translate the db-layer ApproveOutcome → SAL ApproveOutcome.
            let sal_outcome = match outcome {
                db::ApproveOutcome::Approved => super::ApproveOutcome::Approved,
                db::ApproveOutcome::Pending { votes, quorum } => {
                    super::ApproveOutcome::Pending { votes, quorum }
                }
                // #1620 — typed not-found maps to StoreError::NotFound so
                // the HTTP layer 404s, byte-parity with the postgres
                // adapter's get_pending(None) arm.
                db::ApproveOutcome::NotFound => {
                    return Err(super::StoreError::NotFound {
                        id: pending_id.to_string(),
                    });
                }
                db::ApproveOutcome::Rejected(reason) => super::ApproveOutcome::Rejected(reason),
            };
            Ok(sal_outcome)
        })
        .await
    }

    async fn is_registered_agent(&self, agent_id: &str) -> StoreResult<bool> {
        let agent_id = agent_id.to_string();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            // #3182 — PROPAGATE. `db::is_registered_agent` used to swallow every
            // rusqlite error into `false`, so a dropped/locked/corrupt `memories`
            // table answered "this agent is not registered" — a benign-looking
            // answer that feeds the governance `Registered` level and the
            // pending-action approver gates, and that the postgres twin reports as
            // an error. A substrate fault must not be indistinguishable from a
            // negative registration lookup.
            db::is_registered_agent(conn, agent_id).map_err(box_err)
        })
        .await
    }

    async fn enforce_governance_action(
        &self,
        action: super::GovernedAction,
        namespace: &str,
        agent_id: &str,
        memory_id: Option<&str>,
        memory_owner: Option<&str>,
        payload: &serde_json::Value,
        capability: Option<&crate::governance::capability::CapabilityToken>,
    ) -> StoreResult<crate::models::GovernanceDecision> {
        let db_action = match action {
            super::GovernedAction::Store => crate::models::GovernedAction::Store,
            super::GovernedAction::Delete => crate::models::GovernedAction::Delete,
            super::GovernedAction::Promote => crate::models::GovernedAction::Promote,
            // v0.7.0 L1-8: Reflect is gated by require_approval_above_depth
            // in the MCP handler; map to Store-level for conservative
            // fallback enforcement if called through this path.
            super::GovernedAction::Reflect => crate::models::GovernedAction::Reflect,
        };
        let namespace = namespace.to_string();
        let agent_id = agent_id.to_string();
        let memory_id = memory_id.map(str::to_string);
        let memory_owner = memory_owner.map(str::to_string);
        let payload = payload.clone();
        let capability = capability.cloned();
        self.with_write(move |conn| {
            let namespace = namespace.as_str();
            let agent_id = agent_id.as_str();
            let memory_id = memory_id.as_deref();
            let memory_owner = memory_owner.as_deref();
            let payload = &payload;
            let capability = capability.as_ref();
            // v0.9.0 G10.1 (#1827) — `capability` threads straight into
            // `db::enforce_governance`, whose Enforce arm applies the
            // capability grant joiner (`governance::capability::apply_at_gate`)
            // — the same single wiring hook the postgres adapter calls, so the
            // two backends cannot drift.
            db::enforce_governance(
                conn,
                db_action,
                namespace,
                agent_id,
                memory_id,
                memory_owner,
                payload,
                capability,
            )
            .map_err(box_err)
        })
        .await
    }

    // -------- v0.7.0 Wave-3 Continuation 6 — quota + verify-link ---------

    /// #3181 — REAL sqlite quota gate. The trait default is a silent no-op
    /// `Ok(())`, documented as safe because "non-postgres adapters … enforce
    /// at the handler layer (sqlite)" — true for the HTTP/MCP handlers (which
    /// call `quotas::check_and_record`) but NOT for a TRAIT-routed caller,
    /// which got no quota gate at all while the postgres twin enforced one.
    ///
    /// Delegates to `quotas::check_memory_quota`, the read-only multi-row twin
    /// of the postgres arithmetic (day-rolled daily counter, cumulative
    /// storage bytes, defaults when no row exists yet), and maps the typed
    /// breach onto the SAME `StoreError::QuotaExceeded` envelope postgres
    /// returns so the 429 wire shape is byte-identical across backends.
    ///
    /// An empty/anonymous principal is UNCHARGED, mirroring both the postgres
    /// twin and the sqlite handler's skip-on-empty.
    async fn check_memory_quota(
        &self,
        ctx: &CallerContext,
        namespace: &str,
        additional_count: i64,
        additional_bytes: i64,
    ) -> StoreResult<()> {
        if ctx.agent_id.is_empty() {
            return Ok(());
        }
        let agent_id = ctx.agent_id.clone();
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            match quotas::check_memory_quota(
                conn,
                &agent_id,
                namespace,
                additional_count,
                additional_bytes,
            ) {
                Ok(()) => Ok(()),
                Err(quotas::QuotaCheckError::Quota(q)) => Err(StoreError::QuotaExceeded {
                    agent_id: q.agent_id,
                    namespace: q.namespace,
                    limit: q.limit.as_str().to_string(),
                    current: q.current,
                    max: q.max,
                }),
                Err(quotas::QuotaCheckError::Sql(e)) => Err(box_err(e)),
            }
        })
        .await
    }

    async fn quota_status(&self, agent_id: &str) -> StoreResult<QuotaStatus> {
        // v0.7.0 #1156 — SAL trait keeps the legacy single-arg shape;
        // the rollup view is the agent-wide aggregate so postgres-
        // backed callers see the same response shape pre-#1156
        // returned. Callers that want a single-`(agent, namespace)`
        // row land on the new `quota_status_ns` SAL method (added in
        // the same change so wire shape parity holds across adapters).
        // Note: `get_aggregate_status` materialises a default row via
        // `ensure_row` when absent, so this must run on the writer connection.
        let agent_id = agent_id.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            quotas::get_aggregate_status(conn, agent_id).map_err(box_err)
        })
        .await
    }

    async fn quota_status_ns(&self, agent_id: &str, namespace: &str) -> StoreResult<QuotaStatus> {
        // `quotas::get_status` calls `ensure_row` (may INSERT default row),
        // so this must run on the writer connection.
        let agent_id = agent_id.to_string();
        let namespace = namespace.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            let namespace = namespace.as_str();
            quotas::get_status(conn, agent_id, namespace).map_err(box_err)
        })
        .await
    }

    /// FBL-12 residual (#2378) — delegate to the existing rusqlite
    /// `crate::quotas::charge_update_growth` so both backends share
    /// semantics. (The sqlite HTTP `PUT /memories/{id}` branch already
    /// charges via the rusqlite conn directly; this trait impl exists for
    /// cross-adapter completeness so any future trait-routed caller gets
    /// the same enforcement.) The `QuotaCheckError` variants map to the
    /// same typed `StoreError` shapes the postgres impl returns.
    async fn charge_update_growth(
        &self,
        _ctx: &CallerContext,
        owner: &str,
        ns: &str,
        old_bytes: i64,
        new_bytes: i64,
    ) -> StoreResult<i64> {
        if owner.is_empty() {
            return Ok(0);
        }
        let owner = owner.to_string();
        let ns = ns.to_string();
        self.with_write(move |conn| {
            let owner = owner.as_str();
            let ns = ns.as_str();
            match quotas::charge_update_growth(conn, owner, ns, old_bytes, new_bytes) {
                Ok(delta) => Ok(delta),
                Err(quotas::QuotaCheckError::Quota(qe)) => Err(StoreError::QuotaExceeded {
                    agent_id: qe.agent_id,
                    namespace: qe.namespace,
                    limit: qe.limit.as_str().to_string(),
                    current: qe.current,
                    max: qe.max,
                }),
                Err(quotas::QuotaCheckError::Sql(e)) => Err(box_err(e)),
            }
        })
        .await
    }

    async fn quota_status_list(&self) -> StoreResult<Vec<QuotaStatus>> {
        self.with_read(move |conn| quotas::list_status(conn, None).map_err(box_err))
            .await
    }

    async fn quota_status_list_ns(&self, namespace: &str) -> StoreResult<Vec<QuotaStatus>> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let namespace = namespace.as_str();
            quotas::list_status(conn, Some(namespace)).map_err(box_err)
        })
        .await
    }

    /// #3064 lane L-PGP family F3 — delegates to the sqlite SSOT
    /// `crate::confidence::calibrate::calibrate_from_shadow`, so the wire
    /// bytes on this backend are what `memory_calibrate_confidence` emits
    /// (bounded-window refusal, two-pass streaming aggregation,
    /// `recall_outcome` backfill on the admin sweep, and all).
    ///
    /// v1.0.0 #3507 — `ctx` selects the audience through the SHARED
    /// [`CallerContext::calibration_audience`], the same helper the postgres
    /// adapter calls, so the caller gate cannot drift between backends. An
    /// unusable principal is refused as `InvalidInput`, never widened.
    async fn calibrate_confidence_report(
        &self,
        ctx: &CallerContext,
        days: i64,
        now: chrono::DateTime<chrono::Utc>,
    ) -> StoreResult<crate::confidence::calibrate::CalibrationReport> {
        let audience = ctx
            .calibration_audience()
            .map_err(|detail| StoreError::InvalidInput { detail })?;
        self.with_write(move |conn| {
            crate::confidence::calibrate::calibrate_from_shadow(conn, days, now, &audience)
                .map_err(box_err)
        })
        .await
    }

    async fn verify_link(&self, filter: VerifyFilter) -> StoreResult<VerifyLinkReport> {
        // Filter shape: at least one of `(source_id, target_id)` OR
        // `link_id` must be set. `link_id` on the SQLite path is the
        // canonical `source_id|target_id|relation` triple — SQLite has
        // no separate rowid surface for links (composite PK). Postgres
        // honors the same convention so the wire shape is stable.
        if filter.source_id.is_none() && filter.link_id.is_none() {
            return Err(StoreError::InvalidInput {
                detail: crate::errors::msg::VERIFY_LINK_ARGS_REQUIRED.to_string(),
            });
        }

        // Resolve the (source, target, relation) triple from either
        // axis. `link_id` of form "src|tgt|rel" wins; otherwise read
        // (source, target?) and resolve the first outbound link from
        // source when target is unset.
        let (source_id, target_id, relation_filter) = if let Some(link_id) =
            filter.link_id.as_deref()
        {
            let parts: Vec<&str> = link_id.split('|').collect();
            if parts.len() != 3 {
                return Err(StoreError::InvalidInput {
                    detail: format!(
                        "link_id must be canonical source_id|target_id|relation triple, got {link_id}"
                    ),
                });
            }
            (
                parts[0].to_string(),
                Some(parts[1].to_string()),
                Some(parts[2].to_string()),
            )
        } else {
            (filter.source_id.unwrap_or_default(), filter.target_id, None)
        };

        self.with_read(move |conn| {

            // Build the WHERE clause for resolving the first matching row.
            let row: Option<(
                String,
                String,
                String,
                Option<String>,
                Option<String>,
                Option<String>,
                Option<String>,
                Option<Vec<u8>>,
                Option<String>,
            )> = match (target_id.as_deref(), relation_filter.as_deref()) {
                (Some(t), Some(r)) => conn
                    .query_row(
                        "SELECT source_id, target_id, relation, created_at, valid_from, valid_until, \
                                observed_by, signature, attest_level
                         FROM memory_links \
                         WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3 \
                         LIMIT 1",
                        rusqlite::params![source_id, t, r],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, Option<String>>(3)?,
                                r.get::<_, Option<String>>(4)?,
                                r.get::<_, Option<String>>(5)?,
                                r.get::<_, Option<String>>(6)?,
                                r.get::<_, Option<Vec<u8>>>(7)?,
                                r.get::<_, Option<String>>(8)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(box_err)?,
                (Some(t), None) => conn
                    .query_row(
                        "SELECT source_id, target_id, relation, created_at, valid_from, valid_until, \
                                observed_by, signature, attest_level
                         FROM memory_links \
                         WHERE source_id = ?1 AND target_id = ?2 \
                         ORDER BY created_at ASC LIMIT 1",
                        rusqlite::params![source_id, t],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, Option<String>>(3)?,
                                r.get::<_, Option<String>>(4)?,
                                r.get::<_, Option<String>>(5)?,
                                r.get::<_, Option<String>>(6)?,
                                r.get::<_, Option<Vec<u8>>>(7)?,
                                r.get::<_, Option<String>>(8)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(box_err)?,
                (None, _) => conn
                    .query_row(
                        "SELECT source_id, target_id, relation, created_at, valid_from, valid_until, \
                                observed_by, signature, attest_level
                         FROM memory_links \
                         WHERE source_id = ?1 \
                         ORDER BY created_at ASC LIMIT 1",
                        rusqlite::params![source_id],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, Option<String>>(3)?,
                                r.get::<_, Option<String>>(4)?,
                                r.get::<_, Option<String>>(5)?,
                                r.get::<_, Option<String>>(6)?,
                                r.get::<_, Option<Vec<u8>>>(7)?,
                                r.get::<_, Option<String>>(8)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(box_err)?,
            };

            let Some((src, tgt, rel, ca, vf, vu, obs, sig, attest)) = row else {
                return Err(StoreError::NotFound {
                    id: format!(
                        "link {source_id} -> {} {}",
                        target_id.as_deref().unwrap_or("?"),
                        relation_filter.as_deref().unwrap_or("?")
                    ),
                });
            };

            let attest_level =
                attest.unwrap_or_else(|| crate::models::AttestLevel::Unsigned.as_str().to_string());
            let signature_present = sig.is_some();
            let mut findings: Vec<String> = Vec::new();

            // Cryptographic verify path: when a signature blob is present,
            // try to look up the enrolled peer key and re-verify the
            // canonical CBOR. Failure to look up the key is a finding (not
            // an error) — the row stays `verified=true` if the structural
            // check passed, with a finding noting the gap. This matches
            // `sync_push`'s defensive accept-and-flag posture.
            let verified = if signature_present {
                let observed = obs.as_deref().unwrap_or("");
                match crate::identity::verify::lookup_peer_public_key(observed) {
                    None => {
                        findings.push(format!(
                            "signature present but no enrolled public key for observed_by={observed}"
                        ));
                        // Without a key we cannot verify — surface false
                        // here so callers don't treat the row as trusted.
                        false
                    }
                    Some(pubkey) => {
                        let signable = crate::identity::sign::SignableLink {
                            src_id: &src,
                            dst_id: &tgt,
                            relation: &rel,
                            observed_by: obs.as_deref(),
                            created_at: ca.as_deref(),
                            valid_from: vf.as_deref(),
                            valid_until: vu.as_deref(),
                        };
                        let sig_bytes = sig.as_deref().unwrap_or(&[]);
                        match crate::identity::verify::verify(&pubkey, &signable, sig_bytes) {
                            Ok(()) => true,
                            Err(e) => {
                                findings.push(crate::errors::msg::signature_verify_failed(e));
                                false
                            }
                        }
                    }
                }
            } else {
                // Unsigned link: structurally-valid rows pass verify with
                // `signature_verified=false`. The cert harness reads
                // `attest_level=unsigned` to decide whether to trust.
                true
            };

            Ok(VerifyLinkReport {
                source_id: src,
                target_id: tgt,
                relation: rel,
                verified,
                attest_level,
                signature_present,
                observed_by: obs,
                signed_at: if verified && signature_present {
                    vf
                } else {
                    None
                },
                findings,
            })
        })
        .await
    }

    async fn find_paths(
        &self,
        ctx: &CallerContext,
        source_id: &str,
        target_id: &str,
        max_depth: Option<usize>,
        max_results: Option<usize>,
    ) -> StoreResult<Vec<Vec<String>>> {
        // #3196 / #10749 — run the read-heavy traversal on the bounded WAL
        // read-only pool via `with_read` (`spawn_blocking`) so bounded walks
        // never contend the writer mutex or block Tokio worker threads.
        let source_id = source_id.to_string();
        let target_id = target_id.to_string();
        let caller = (!ctx.bypass_visibility).then(|| ctx.effective_principal().to_string());
        self.with_read(move |conn| {
            let paths = db::find_paths(conn, &source_id, &target_id, max_depth, max_results, false)
                .map_err(|e| {
                    e.downcast_ref::<crate::storage::StorageError>()
                        .filter(|se| {
                            matches!(se, crate::storage::StorageError::TraversalBudgetExceeded)
                        })
                        .map_or_else(
                            || box_anyhow_ref(&e),
                            |_| StoreError::TraversalBudgetExceeded {
                                detail: crate::storage::find_paths_budget_exceeded_message(),
                            },
                        )
                })?;
            // #910 SAL-level scope=private gate (path-traversal flavour) —
            // any path that walks through a memory the caller cannot see is
            // dropped. Fail-closed on missing nodes.
            let mut visible_cache: std::collections::HashMap<String, bool> =
                std::collections::HashMap::new();
            let mut filtered: Vec<Vec<String>> = Vec::with_capacity(paths.len());
            'outer: for path in paths {
                for node in &path {
                    let entry = visible_cache.entry(node.clone()).or_insert_with(|| {
                        match db::get(conn, node) {
                            Ok(Some(mem)) => crate::visibility::is_readable_on_query(
                                &mem,
                                caller.as_deref(),
                                (node == &source_id || node == &target_id)
                                    .then_some(mem.namespace.as_str()),
                            ),
                            // Fail-closed: missing node ⇒ drop the path.
                            Ok(None) | Err(_) => false,
                        }
                    });
                    if !*entry {
                        continue 'outer;
                    }
                }
                filtered.push(path);
            }
            Ok(filtered)
        })
        .await
    }

    // ----- v0.7.0 ARCH-2 followup (FX-C2-batch3) read-only impls --------
    //
    // Thin delegates over the legacy `db::*` free-functions; the SAL
    // adapter's job here is only to expose the routing surface, not to
    // re-implement the query. Postgres parity tests pin byte-equal
    // wire shapes across backends.

    async fn list_namespaces(&self) -> StoreResult<Vec<crate::models::NamespaceCount>> {
        self.with_read(move |conn| db::list_namespaces(conn).map_err(box_err))
            .await
    }

    async fn get_taxonomy(
        &self,
        namespace_prefix: Option<&str>,
        max_depth: usize,
        limit: usize,
    ) -> StoreResult<crate::models::Taxonomy> {
        let namespace_prefix = namespace_prefix.map(str::to_string);
        self.with_read(move |conn| {
            let namespace_prefix = namespace_prefix.as_deref();
            db::get_taxonomy(conn, namespace_prefix, max_depth, limit).map_err(box_err)
        })
        .await
    }

    async fn list_agents(&self) -> StoreResult<Vec<AgentRegistration>> {
        self.with_read(move |conn| db::list_agents(conn).map_err(box_err))
            .await
    }

    async fn list_pending_actions(
        &self,
        status: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::PendingAction>> {
        let status = status.map(str::to_string);
        self.with_read(move |conn| {
            let status = status.as_deref();
            db::list_pending_actions(conn, status, limit).map_err(box_err)
        })
        .await
    }

    async fn entity_get_by_alias(
        &self,
        alias: &str,
        namespace: Option<&str>,
    ) -> StoreResult<Option<crate::models::EntityRecord>> {
        let alias = alias.to_string();
        let namespace = namespace.map(str::to_string);
        self.with_read(move |conn| {
            let alias = alias.as_str();
            let namespace = namespace.as_deref();
            db::entity_get_by_alias(conn, alias, namespace).map_err(box_err)
        })
        .await
    }

    async fn health_check(&self) -> StoreResult<bool> {
        self.with_read(move |conn| db::health_check(conn).map_err(box_err))
            .await
    }

    /// #1393 sub-unit 2 — see the trait doc. One `BEGIN`/`COMMIT`: read the
    /// current kind, refuse `reflection`/`persona` (mirror the upsert CASE),
    /// no-op when already the target, `UPDATE` kind + bump `version`, then
    /// append the `memory.reclassified` `signed_event` in the SAME tx so the
    /// audit is atomic with the write.
    async fn reclassify_memory_kind(
        &self,
        ctx: &CallerContext,
        id: &str,
        new_kind: crate::models::MemoryKind,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        let ctx = ctx.clone();
        let id = id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let id = id.as_str();
            // BEGIN IMMEDIATE (#5084, the #2250 class): this is a read-then-write
            // (SELECT memory_kind, then UPDATE + signed-event append); a DEFERRED
            // upgrade fails with SQLITE_BUSY_SNAPSHOT (not retried by
            // busy_timeout) when another connection commits in between. Dropping
            // `tx` on an early return rolls back.
            let tx = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            let row: Option<(String, String, Option<String>)> = conn
                .query_row(
                    "SELECT memory_kind, namespace, metadata FROM memories WHERE id = ?1",
                    rusqlite::params![id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(box_err)?;
            let Some((old_kind, namespace, metadata_raw)) = row else {
                return Ok(false);
            };
            // #9220 — TOCTOU defense-in-depth: a non-admin caller may only
            // reclassify a memory it can read inside the same write transaction.
            if !ctx.bypass_visibility {
                let metadata_val: serde_json::Value = metadata_raw
                    .as_deref()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or(serde_json::Value::Null);
                if !crate::visibility::is_visible_by_fields(
                    id,
                    &namespace,
                    &metadata_val,
                    ctx.effective_principal(),
                ) {
                    return Ok(false);
                }
            }
            let new_kind_str = new_kind.as_str();
            // Protection: never clobber a reflection/persona kind (mirror the
            // upsert-CASE invariant in crate::storage); no-op when unchanged.
            if old_kind == crate::models::MemoryKind::Reflection.as_str()
                || old_kind == crate::models::MemoryKind::Persona.as_str()
                || old_kind == new_kind_str
            {
                return Ok(false);
            }
            let changed = conn
                .execute(
                    "UPDATE memories SET memory_kind = ?1, version = MIN(version, 9223372036854775806) + 1 \
                     WHERE id = ?2 AND memory_kind NOT IN ('reflection', 'persona')",
                    rusqlite::params![new_kind_str, id],
                )
                .map_err(box_err)?;
            if changed == 0 {
                return Ok(false);
            }
            let action_kind = "memory.reclassified";
            let ph = crate::signed_events::payload_hash(
                format!("{action_kind}|{id}|{old_kind}|{new_kind_str}").as_bytes(),
            );
            // v73 (#1822, G5a) — bind the TRIGGERING CAUSE of this write into
            // the signed chain: caller identity + the reclassify action + its
            // identity-only inputs (memory id + old/new kind). The inputs are
            // secret-screened inside `compute_cause_hash`, so a credential
            // that ever appeared in an id/kind can never be recovered from the
            // stored `cause_hash` (K4). `with_daemon_signature` folds the
            // cause into the Ed25519 signing input, and the cause is carried
            // into the row's `cause_hash` column (present-only chain fold).
            let cause = crate::signed_events::compute_cause_hash(
                &ctx.agent_id,
                action_kind,
                id,
                &format!("{id}|{old_kind}|{new_kind_str}"),
            );
            let event = crate::signed_events::SignedEvent::with_daemon_signature(
                ph,
                ctx.agent_id.clone(),
                action_kind.to_string(),
                chrono::Utc::now().to_rfc3339(),
                Some(&cause),
            );
            let anchor =
                crate::signed_events::append_signed_event_no_tx(conn, &event).map_err(box_err)?;
            tx.commit_and_emit(anchor).map_err(box_err)?;
            Ok(true)
        })
        .await
    }

    /// #1727 (v0.8.0) — NON-DESTRUCTIVE undo of an in-place edit. Delegates
    /// to the sqlite reference free fn [`db::undo_in_place_edit`]. The caller
    /// is resolved from `ctx`: an admin/operator context
    /// (`bypass_visibility`) passes `None` (dual-ownership gate skipped),
    /// otherwise the effective principal enforces the strict-equality gate
    /// on BOTH the live row and the snapshot. CLI-ONLY by deliberate
    /// security design (no MCP tool / HTTP route) — see the trait doc.
    async fn undo_in_place_edit(
        &self,
        ctx: &CallerContext,
        id: &str,
        dry_run: bool,
    ) -> StoreResult<crate::store::UndoOutcome> {
        self.gate_record_stop()?;
        let caller = (!ctx.bypass_visibility).then(|| ctx.effective_principal().to_string());
        let id = id.to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            db::undo_in_place_edit(conn, id, caller.as_deref(), dry_run).map_err(|e| {
                // Downcast the storage-layer typed errors to the SAL envelope so
                // a not-found surfaces as NotFound and an ownership rejection as
                // PermissionDenied (mirrors the InvalidTransition downcast above).
                if let Some(se) = e.downcast_ref::<crate::storage::StorageError>() {
                    match se {
                        crate::storage::StorageError::MemoryNotFound { .. } => {
                            return StoreError::NotFound { id: id.to_string() };
                        }
                        crate::storage::StorageError::LinkPermissionDenied { reason } => {
                            return StoreError::PermissionDenied {
                                action: crate::store::UNDO_IN_PLACE_EDIT_ACTION.to_string(),
                                target: id.to_string(),
                                reason: reason.clone(),
                            };
                        }
                        _ => {}
                    }
                }
                box_err(e)
            })
        })
        .await
    }

    async fn stats(&self) -> StoreResult<crate::models::Stats> {
        let path = self.path.clone();
        self.with_read(move |conn| db::stats(conn, &path).map_err(box_err))
            .await
    }

    /// v0.7.0 SAL-routing batch-4 (FX-C2) — close `db::set_embedding`
    /// gap by overriding `update_embedding` (default impl is no-op).
    /// Mirrors the Postgres adapter's path so `app.store.update_embedding`
    /// is the canonical embedding-update surface across backends.
    async fn update_embedding(
        &self,
        _ctx: &CallerContext,
        id: &str,
        embedding: Option<&[f32]>,
        space: &str,
    ) -> StoreResult<()> {
        // #3085 — refuse an unattributed (empty) space stamp for a REAL
        // vector with the SAME typed error the pg twin returns (the sqlite
        // funnel `db::set_embedding` also refuses, but as a boxed backend
        // error — pin the parity here).
        if embedding.is_some_and(|v| !v.is_empty()) {
            crate::store::reject_unattributed_space("update_embedding", space)?;
        }
        let id = id.to_string();
        let embedding = embedding.map(<[_]>::to_vec);
        let space = space.to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            let embedding = embedding.as_deref();
            let space = space.as_str();
            match embedding {
                // #2167 — vector + space stamped atomically; a cleared embedding
                // NULLs the space too (empty-vector path in `set_embedding`).
                Some(vec) => db::set_embedding(conn, id, vec, space).map_err(box_err),
                None => db::set_embedding(conn, id, &[], space).map_err(box_err),
            }
        })
        .await
    }

    /// v1.0.0 #2639 — bounded scan of rows whose `memories.embedding`
    /// column is NULL, so the `serve`-boot embedding-backfill sweep
    /// ([`crate::store::run_embedding_backfill_on_store`]) actually covers
    /// an HTTP-only sqlite daemon.
    ///
    /// **Why this override exists.** The trait method used to default to
    /// `Ok(Vec::new())` and ONLY `PostgresStore` implemented it, on the
    /// stated assumption that "sqlite side-table embeddings are backfilled
    /// by the MCP boot path". Sqlite embeddings are NOT in a side table
    /// (`memories.embedding` is a real column, written by
    /// [`Self::update_embedding`] → `db::set_embedding`), and the MCP boot
    /// backfill runs only in the stdio process — so `ai-memory serve --db
    /// x.db` ran no sweep whatsoever and any row that reached storage
    /// without a vector was permanently unreachable by semantic / hybrid
    /// recall while still answering keyword search. Degraded-but-repairable
    /// became permanent purely because the repair path was a silent default.
    ///
    /// Delegates to `db::get_unembedded_ids_batch`, which is the SAME
    /// bounded scan the MCP-boot backfill drains and which already applies
    /// the #1779 decrypt-or-skip resolver, so an at-rest-encrypted row whose
    /// envelope will not open is SKIPPED rather than embedded as its empty
    /// seal placeholder (embedding the placeholder would overwrite a good
    /// store-time vector under the replace-semantics writer).
    async fn list_unembedded(
        &self,
        ctx: &CallerContext,
        limit: usize,
    ) -> StoreResult<Vec<(String, String, String)>> {
        // #1586 (SEC) — this returns id+title+content of EVERY unembedded row
        // regardless of namespace/scope, so it is an admin-only sweep
        // primitive. Mirrors the `PostgresStore` gate verbatim: a non-admin
        // context gets an empty result, never cross-tenant private content.
        // The sole production caller is the serve-boot sweep under
        // `CallerContext::for_admin`. The `ctx` is load-bearing, not
        // decorative.
        if !ctx.bypass_visibility {
            // #1586 / #3241 — empty here is the documented admin gate
            // ("you may not see this corpus"), NOT "nothing to embed".
            // The serve-boot sweep is the sole caller and uses for_admin.
            // Do not change this to UnsupportedCapability (SUCCESSOR-RULES
            // §3; pinned by cov_ga2_postgres list_unembedded_refuses_non_admin).
            return Ok(Vec::new());
        }
        let amort = Arc::clone(&self.embed_skip_amort);
        self.with_write(move |conn| {
            db::get_unembedded_ids_batch_amortised(conn, limit, &amort).map_err(box_err)
        })
        .await
    }

    /// v1.0.0 #3345 — sqlite arm of the curator-report backlog collapse.
    /// Delegates to the shared `curator::reports` primitives so the CLI's
    /// direct-connection path and this SAL path cannot diverge.
    async fn prune_curator_reports(
        &self,
        ctx: &CallerContext,
        apply: bool,
    ) -> StoreResult<crate::curator::reports::PruneReport> {
        // Admin-only: the collapse rewrites substrate rows across every owner.
        // Unlike `list_unembedded` (whose empty vec is the documented gate)
        // this refuses LOUDLY — a silent zero-count "success" would tell an
        // operator their 25k-row backlog was already clean.
        if !ctx.bypass_visibility {
            return Err(StoreError::PermissionDenied {
                action: "prune_curator_reports".to_string(),
                target: crate::autonomy::CURATOR_REPORTS_NAMESPACE.to_string(),
                reason: "admin context required".to_string(),
            });
        }
        self.with_write(move |conn| {
            crate::curator::reports::prune_reports(conn, apply).map_err(box_err)
        })
        .await
    }

    /// #3181 — REAL `set_embeddings_batch`. The trait default loops
    /// `update_embedding` in autocommit and increments `written` UNCONDITIONALLY
    /// once per entry, so it reported a write for an id that no longer exists
    /// (a GHOST count — a claims-truth defect: the embedding-backfill logs and
    /// the caller's progress accounting both consumed that number), and a
    /// mid-batch fault left a committed prefix. The postgres twin already ran
    /// one transaction per chunk and counted `rows_affected`.
    ///
    /// This delegates to the sqlite SSOT `db::set_embeddings_batch`, which the
    /// trait doc has always named as the shape to mirror: ONE transaction per
    /// chunk, per-namespace dim validation, and `changes()`-derived counts, so
    /// a vanished id contributes 0 and a fault aborts at most one chunk.
    async fn set_embeddings_batch(
        &self,
        _ctx: &CallerContext,
        entries: &[(String, Vec<f32>)],
        space: &str,
    ) -> StoreResult<usize> {
        let entries = entries.to_vec();
        let space = space.to_string();
        self.with_write(move |conn| {
            let entries = entries.as_slice();
            let space = space.as_str();
            db::set_embeddings_batch(conn, entries, space).map_err(box_err)
        })
        .await
    }

    async fn find_by_title_namespace(
        &self,
        title: &str,
        namespace: &str,
        viewer: Option<&str>,
    ) -> StoreResult<Option<String>> {
        let title = title.to_string();
        let namespace = namespace.to_string();
        let viewer = viewer.map(str::to_string);
        self.with_read(move |conn| {
            let title = title.as_str();
            let namespace = namespace.as_str();
            let viewer = viewer.as_deref();
            db::find_by_title_namespace(conn, title, namespace, viewer).map_err(box_err)
        })
        .await
    }

    async fn get_embedding(&self, _ctx: &CallerContext, id: &str) -> StoreResult<Option<Vec<f32>>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            db::get_embedding(conn, id).map_err(box_err)
        })
        .await
    }

    async fn get_embedding_with_space(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<(Vec<f32>, Option<String>)>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            db::get_embedding_with_space(conn, id).map_err(box_err)
        })
        .await
    }

    async fn next_versioned_title(&self, base_title: &str, namespace: &str) -> StoreResult<String> {
        let base_title = base_title.to_string();
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let base_title = base_title.as_str();
            let namespace = namespace.as_str();
            db::next_versioned_title(conn, base_title, namespace).map_err(box_err)
        })
        .await
    }

    async fn find_contradictions(&self, title: &str, namespace: &str) -> StoreResult<Vec<Memory>> {
        let title = title.to_string();
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let title = title.as_str();
            let namespace = namespace.as_str();
            // #3712 — the trait method carries no caller identity and has no
            // production caller (both write surfaces call `db::` directly with
            // their viewer); trust-all here is the documented posture, not a gap.
            db::find_contradictions(conn, title, namespace, None).map_err(box_err)
        })
        .await
    }

    async fn invalidate_link(
        &self,
        source_id: &str,
        target_id: &str,
        relation: &str,
        valid_until: Option<&str>,
        actor: Option<&str>,
    ) -> StoreResult<crate::store::KgInvalidateRow> {
        let source_id = source_id.to_string();
        let target_id = target_id.to_string();
        let relation = relation.to_string();
        let valid_until = valid_until.map(str::to_string);
        let actor = actor.map(str::to_string);
        self.with_write(move |conn| {
            let source_id = source_id.as_str();
            let target_id = target_id.as_str();
            let relation = relation.as_str();
            let valid_until = valid_until.as_deref();
            let actor = actor.as_deref();
            // #3203 — carry the ACTING principal into the audit leaf.
            match db::invalidate_link(conn, source_id, target_id, relation, valid_until, actor)
                .map_err(box_err)?
            {
                Some(res) => Ok(crate::store::KgInvalidateRow {
                    found: true,
                    valid_until: res.valid_until,
                    previous_valid_until: res.previous_valid_until,
                }),
                None => Ok(crate::store::KgInvalidateRow {
                    found: false,
                    valid_until: String::new(),
                    previous_valid_until: None,
                }),
            }
        })
        .await
    }

    async fn check_duplicate_with_text(
        &self,
        query_embedding: &[f32],
        query_text: &str,
        namespace: Option<&str>,
        threshold: f32,
    ) -> StoreResult<crate::models::DuplicateCheck> {
        let query_embedding = query_embedding.to_vec();
        let query_text = query_text.to_string();
        let namespace = namespace.map(str::to_string);
        self.with_read(move |conn| {
            let query_embedding = query_embedding.as_slice();
            let query_text = query_text.as_str();
            let namespace = namespace.as_deref();
            db::check_duplicate_with_text(conn, query_embedding, query_text, namespace, threshold)
                .map_err(box_err)
        })
        .await
    }

    async fn notify(
        &self,
        ctx: &CallerContext,
        target_agent: &str,
        title: &str,
        payload: &str,
        priority: Option<i32>,
        tier: Option<&Tier>,
        why_trace: Option<&str>,
    ) -> StoreResult<String> {
        self.notify_outcome(
            ctx,
            target_agent,
            title,
            payload,
            priority,
            tier,
            why_trace,
            None,
        )
        .await
        .map(|o| o.id)
    }

    async fn a2a_task_insert(
        &self,
        task: &crate::storage::a2a_tasks::A2aTaskRow,
    ) -> StoreResult<()> {
        let task = task.clone();
        self.with_write(move |conn| {
            let task = &task;
            crate::storage::a2a_tasks::a2a_task_insert(conn, task).map_err(box_err)
        })
        .await
    }

    async fn a2a_task_get(
        &self,
        agent_id: &str,
        id: &str,
    ) -> StoreResult<Option<crate::storage::a2a_tasks::A2aTaskRow>> {
        let agent_id = agent_id.to_string();
        let id = id.to_string();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            let id = id.as_str();
            crate::storage::a2a_tasks::a2a_task_get(conn, agent_id, id).map_err(box_err)
        })
        .await
    }

    async fn a2a_task_list(
        &self,
        agent_id: &str,
        filter: &crate::storage::a2a_tasks::A2aTaskFilter,
    ) -> StoreResult<crate::storage::a2a_tasks::A2aTaskPage> {
        let agent_id = agent_id.to_string();
        let filter = filter.clone();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            let filter = &filter;
            crate::storage::a2a_tasks::a2a_task_list(conn, agent_id, filter).map_err(box_err)
        })
        .await
    }

    async fn a2a_task_transition(
        &self,
        agent_id: &str,
        id: &str,
        from_states: &[&str],
        to_state: &str,
        update: &crate::storage::a2a_tasks::A2aTaskUpdate,
    ) -> StoreResult<bool> {
        let agent_id = agent_id.to_string();
        let id = id.to_string();
        let from_states: Vec<String> = from_states.iter().map(|s| (*s).to_string()).collect();
        let to_state = to_state.to_string();
        let update = update.clone();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            let id = id.as_str();
            let from_states_refs: Vec<&str> = from_states.iter().map(String::as_str).collect();
            let from_states = from_states_refs.as_slice();
            let to_state = to_state.as_str();
            let update = &update;
            crate::storage::a2a_tasks::a2a_task_transition(
                conn,
                agent_id,
                id,
                from_states,
                to_state,
                update,
            )
            .map_err(box_err)
        })
        .await
    }

    async fn a2a_task_export(&self) -> StoreResult<Vec<crate::storage::a2a_tasks::A2aTaskRow>> {
        self.with_read(move |conn| {
            crate::storage::a2a_tasks::a2a_task_export(conn).map_err(box_err)
        })
        .await
    }

    async fn notify_stamped(
        &self,
        ctx: &CallerContext,
        target_agent: &str,
        title: &str,
        payload: &str,
        priority: Option<i32>,
        tier: Option<&Tier>,
        why_trace: Option<&str>,
        system_metadata: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> StoreResult<String> {
        self.notify_inner(
            ctx,
            target_agent,
            title,
            payload,
            priority,
            tier,
            why_trace,
            system_metadata,
            None,
        )
        .await
        .map(|o| o.id)
    }

    async fn notify_outcome(
        &self,
        ctx: &CallerContext,
        target_agent: &str,
        title: &str,
        payload: &str,
        priority: Option<i32>,
        tier: Option<&Tier>,
        why_trace: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> StoreResult<super::NotifyOutcome> {
        self.notify_inner(
            ctx,
            target_agent,
            title,
            payload,
            priority,
            tier,
            why_trace,
            None,
            idempotency_key,
        )
        .await
    }

    // ------------------------------------------------------------------
    // v0.7.0 ARCH-2 FX-C2-batch5 — final 6 trait additions
    // ------------------------------------------------------------------

    /// FX-C2-batch5 — SqliteStore override of the default
    /// `execute_pending_action` (which returned `UnsupportedCapability`).
    /// Delegates to the canonical sqlite primitive `db::execute_pending_action`
    /// so the SAL trait is the canonical execute surface across backends.
    ///
    /// #8564 — the delete and tier-bump arms run under the REQUESTER's
    /// owner gate ([`execute_owner_gate`]), the SQLite twin of the
    /// Postgres arms (f30c81a7f): another agent's row and an unstamped
    /// row are refused `PermissionDenied` and left untouched.
    async fn execute_pending_action(
        &self,
        ctx: &CallerContext,
        pending_id: &str,
    ) -> StoreResult<Option<String>> {
        self.gate_record_stop()?;
        let ctx = ctx.clone();
        let pending_id = pending_id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let pending_id = pending_id.as_str();
            let gate = |conn: &rusqlite::Connection,
                        pa: &crate::models::PendingAction,
                        mid: &str,
                        arm: db::ExecuteArm|
             -> anyhow::Result<()> {
                execute_owner_gate(conn, ctx, pa, mid, arm).map_err(anyhow::Error::new)
            };
            db::execute_pending_action_gated(conn, pending_id, Some(&gate)).map_err(|e| {
                if let Some(se) = e.downcast_ref::<db::StorageError>() {
                    match se {
                        db::StorageError::PendingReplayAdmissionDenied {
                            pending_id,
                            reason,
                            ..
                        } => {
                            return StoreError::PermissionDenied {
                                action: crate::store::EXECUTE_PENDING_ACTION.to_string(),
                                target: pending_id.clone(),
                                reason: reason.clone(),
                            };
                        }
                        db::StorageError::MemoryNotFound { id, .. } => {
                            return StoreError::NotFound { id: id.clone() };
                        }
                        _ => {}
                    }
                }
                e.downcast::<StoreError>().unwrap_or_else(box_err)
            })
        })
        .await
    }

    /// #4025 — the federated approve-then-effect unit (see
    /// `db::approve_execute_pending_action`): the approval commits only after
    /// the effect landed. Store-backed surface ⇒ the Http eligibility posture,
    /// parity with `approve_with_approver_type` above.
    async fn approve_execute_pending_action(
        &self,
        _ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<crate::storage::FederatedApproveOutcome> {
        self.gate_record_stop()?;
        let pending_id = pending_id.to_string();
        let approver_agent_id = approver_agent_id.to_string();
        self.with_write(move |conn| {
            let pending_id = pending_id.as_str();
            let approver_agent_id = approver_agent_id.as_str();
            db::approve_execute_pending_action(
                conn,
                pending_id,
                approver_agent_id,
                db::ApproveSurface::Http,
            )
            .map_err(box_err)
        })
        .await
    }

    /// FX-C2-batch5 — Sqlite override matching the nominal SQLite
    /// primitive name. Delegates to `db::approve_with_approver_type`
    /// directly (bypassing the trait's default forward to
    /// `governance_approve_with_consensus` for one less indirection).
    async fn approve_with_approver_type(
        &self,
        ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<super::ApproveOutcome> {
        let ctx = ctx.clone();
        let pending_id = pending_id.to_string();
        let approver_agent_id = approver_agent_id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let pending_id = pending_id.as_str();
            let approver_agent_id = approver_agent_id.as_str();
            // #1796 (5-agent vote 4d3ea1c5) — store-backed (multi-tenant) surface;
            // enforce the Human-arm gate UNCONDITIONALLY for parity with the
            // postgres trait impl (#1793). MCP/CLI single-operator opt-in lives on
            // the free-fn direct callers only.
            let outcome = approve_for_ctx(conn, ctx, pending_id, approver_agent_id)?;
            let sal = match outcome {
                db::ApproveOutcome::Approved => super::ApproveOutcome::Approved,
                db::ApproveOutcome::Pending { votes, quorum } => {
                    super::ApproveOutcome::Pending { votes, quorum }
                }
                // #1620 — typed not-found maps to StoreError::NotFound so
                // the HTTP layer 404s, byte-parity with the postgres
                // adapter's get_pending(None) arm.
                db::ApproveOutcome::NotFound => {
                    return Err(super::StoreError::NotFound {
                        id: pending_id.to_string(),
                    });
                }
                db::ApproveOutcome::Rejected(reason) => super::ApproveOutcome::Rejected(reason),
            };
            Ok(sal)
        })
        .await
    }

    /// v1.0.0 #3448 — SAL port of the #3388 approver-gated reject. Delegates
    /// to `db::reject_with_approver_type` with `ApproveSurface::Http`, exactly
    /// as the `approve_with_approver_type` override above does: this trait
    /// surface is the store-backed (multi-tenant) daemon, so the gate is
    /// enforced UNCONDITIONALLY for parity with the postgres impl. The
    /// single-operator MCP/CLI opt-in lives on the free-fn direct callers only.
    ///
    /// `db::RejectOutcome::NotFound` is carried through as
    /// [`super::RejectOutcome::NotFound`] rather than mapped to
    /// `StoreError::NotFound` (which is what the approve override does),
    /// because the reject surfaces render "not found or already decided" as
    /// their own 404 envelope and that wire text must stay byte-identical.
    async fn reject_with_approver_type(
        &self,
        _ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<super::RejectOutcome> {
        let pending_id = pending_id.to_string();
        let approver_agent_id = approver_agent_id.to_string();
        self.with_write(move |conn| {
            let pending_id = pending_id.as_str();
            let approver_agent_id = approver_agent_id.as_str();
            let outcome = db::reject_with_approver_type(
                conn,
                pending_id,
                approver_agent_id,
                db::ApproveSurface::Http,
            )
            .map_err(box_err)?;
            Ok(match outcome {
                db::RejectOutcome::Rejected => super::RejectOutcome::Rejected,
                db::RejectOutcome::Refused(reason) => super::RejectOutcome::Refused(reason),
                db::RejectOutcome::NotFound => super::RejectOutcome::NotFound,
            })
        })
        .await
    }

    /// FX-C2-batch5 — Sqlite override matching the nominal SQLite
    /// primitive name. Delegates to `db::decide_pending_action`.
    async fn decide_pending_action(
        &self,
        _ctx: &CallerContext,
        id: &str,
        approve: bool,
        decided_by: &str,
    ) -> StoreResult<bool> {
        let id = id.to_string();
        let decided_by = decided_by.to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            let decided_by = decided_by.as_str();
            db::decide_pending_action(conn, id, approve, decided_by).map_err(box_err)
        })
        .await
    }

    /// FX-C2-batch5 — outbound knowledge-graph traversal. Thin
    /// delegate to `db::kg_query`; projects the per-hop SQLite
    /// `KgQueryNode` rows into the SAL `KgQueryRow` shape.
    async fn kg_query(
        &self,
        source_id: &str,
        max_depth: usize,
        include_invalidated: bool,
    ) -> StoreResult<Vec<super::KgQueryRow>> {
        let source_id = source_id.to_string();
        self.with_read(move |conn| {
            let source_id = source_id.as_str();
            let nodes = db::kg_query(
                conn,
                source_id,
                max_depth,
                None,
                None,
                None,
                include_invalidated,
            )
            .map_err(box_err)?;
            Ok(nodes
                .into_iter()
                .map(|n| super::KgQueryRow {
                    target_id: n.target_id,
                    relation: n.relation,
                    depth: n.depth,
                    path: n.path,
                    // #3424 — carry the five display fields the sqlite row ALREADY
                    // has. They were dropped here, which is half of why the two
                    // backends projected different wire shapes.
                    title: n.title,
                    target_namespace: n.target_namespace,
                    valid_from: n.valid_from,
                    valid_until: n.valid_until,
                    observed_by: n.observed_by,
                })
                .collect())
        })
        .await
    }

    /// FX-C2-batch5 — knowledge-graph timeline scan. Thin delegate to
    /// `db::kg_timeline`; projects the per-event SQLite
    /// `KgTimelineEvent` rows into the SAL `KgTimelineRow` shape.
    async fn kg_timeline(
        &self,
        source_id: &str,
        since: Option<&str>,
        until: Option<&str>,
        limit: Option<usize>,
    ) -> StoreResult<Vec<super::KgTimelineRow>> {
        let source_id = source_id.to_string();
        let since = since.map(str::to_string);
        let until = until.map(str::to_string);
        self.with_read(move |conn| {
            let source_id = source_id.as_str();
            let since = since.as_deref();
            let until = until.as_deref();
            let events = db::kg_timeline(conn, source_id, since, until, limit).map_err(box_err)?;
            Ok(events
                .into_iter()
                .map(|e| super::KgTimelineRow {
                    target_id: e.target_id,
                    relation: e.relation,
                    valid_from: e.valid_from,
                    valid_until: e.valid_until,
                    observed_by: e.observed_by,
                    title: e.title,
                    target_namespace: e.target_namespace,
                })
                .collect())
        })
        .await
    }

    /// FX-C2-batch5 — register a knowledge-graph entity. Thin delegate
    /// to `db::entity_register`; idempotent on
    /// `(canonical_name, namespace)`.
    async fn entity_register(
        &self,
        ctx: &CallerContext,
        canonical_name: &str,
        namespace: &str,
        aliases: &[String],
        extra_metadata: &serde_json::Value,
        agent_id: Option<&str>,
    ) -> StoreResult<crate::models::EntityRegistration> {
        // #8497 - owner = the caller context's verified principal, the same
        // shared rule the postgres twin applies.
        let owner = crate::identity::entity_owner::trait_entity_owner(
            &ctx.agent_id,
            agent_id,
            extra_metadata,
            namespace,
            canonical_name,
        )
        .map_err(|m| StoreError::PermissionDenied {
            action: crate::identity::entity_owner::OP_ENTITY_REGISTER.to_string(),
            target: format!("{namespace}/{canonical_name}"),
            reason: m.to_string(),
        })?;
        let ctx = ctx.clone();
        let canonical_name = canonical_name.to_string();
        let namespace = namespace.to_string();
        let aliases = aliases.to_vec();
        let extra_metadata = extra_metadata.clone();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let canonical_name = canonical_name.as_str();
            let namespace = namespace.as_str();
            let aliases = aliases.as_slice();
            let extra_metadata = &extra_metadata;
            // #8557 — the alias merge is owner-gated on the context principal.
            let principal = crate::identity::object_owner::MutationPrincipal::from_context(ctx);
            db::entity_register_as(
                conn,
                canonical_name,
                namespace,
                aliases,
                extra_metadata,
                Some(&owner),
                &principal,
            )
            .map_err(|e| owner_refusal_or_backend(&e, namespace))
        })
        .await
    }

    /// FX-C2-batch5 — list archived memories. Thin delegate to
    /// `db::list_archived`; returns the same JSON row shape across
    /// backends.
    async fn list_archived(
        &self,
        namespace: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> StoreResult<Vec<serde_json::Value>> {
        let namespace = namespace.map(str::to_string);
        self.with_read(move |conn| {
            let namespace = namespace.as_deref();
            db::list_archived(conn, namespace, limit, offset).map_err(box_err)
        })
        .await
    }

    async fn export_archived_page(
        &self,
        namespace: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> StoreResult<Vec<crate::portability::read::ArchivedMemoryRow>> {
        let namespace = namespace.map(str::to_string);
        self.with_read(move |conn| {
            let namespace = namespace.as_deref();
            archive_migrate_9946::export_archived_page_sqlite(conn, namespace, limit, offset)
        })
        .await
    }

    async fn import_archived(
        &self,
        rows: &[crate::portability::read::ArchivedMemoryRow],
    ) -> StoreResult<ArchiveImportOutcome> {
        self.gate_record_stop()?;
        let rows = rows.to_vec();
        self.with_write(move |conn| {
            let rows = rows.as_slice();
            archive_migrate_9946::import_archived_sqlite(conn, rows)
        })
        .await
    }

    async fn archive_stats(&self) -> StoreResult<serde_json::Value> {
        self.with_read(move |conn| db::archive_stats(conn).map_err(box_err))
            .await
    }
}

// #1643 — the `SqliteTransaction` placeholder (a `Transaction` impl
// whose commit AND rollback silently no-op'd) is deleted. It was
// unreachable in production (`begin_transaction` keeps its
// `UnsupportedCapability` trait default), but a future override would
// have handed callers a transaction that doesn't transact — the
// classic loaded-footgun. When real SAL transactions land, implement
// them honestly (`crate::storage::connection::WriteTxn`, BEGIN IMMEDIATE, through the mutex)
// rather than resurrecting the no-op.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Tier;

    fn test_memory(title: &str, content: &str) -> Memory {
        let now = chrono::Utc::now().to_rfc3339();
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: "sal-test".to_string(),
            title: title.to_string(),
            content: content.to_string(),
            tags: vec!["test".to_string()],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({"agent_id": "alice"}),
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
        }
    }

    // FBL-08 (v1.0.0 pre-ship 3x7) — SqliteStore::delete_link removes the
    // directional edge from the CONFIGURED store and reports removal
    // truthfully. This is the trait method the postgres `DELETE
    // /api/v1/links` handler now routes through instead of running
    // `db::delete_link` against an unrelated local sqlite file.
    #[tokio::test]
    async fn fbl08_delete_link_removes_edge_and_reports_removal() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let store = SqliteStore::open(tmp.path()).expect("open");
        let ctx = CallerContext::for_agent("alice");
        let a = test_memory("fbl08-src", "source body");
        let b = test_memory("fbl08-dst", "target body");
        let src = store.store(&ctx, &a).await.expect("store a");
        let dst = store.store(&ctx, &b).await.expect("store b");
        let link = MemoryLink {
            source_id: src.clone(),
            target_id: dst.clone(),
            relation: crate::models::MemoryLinkRelation::default(),
            created_at: chrono::Utc::now().to_rfc3339(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        store.link_signed(&ctx, &link, None).await.expect("link");
        let before = store.get_links_for_anchor(&src).await.expect("links");
        assert_eq!(before.len(), 1, "edge should exist before delete");
        // First delete removes it and reports true.
        let removed = store.delete_link(&ctx, &src, &dst).await.expect("delete");
        assert!(removed, "delete_link must report the edge was removed");
        let after = store.get_links_for_anchor(&src).await.expect("links");
        assert!(
            after.is_empty(),
            "edge must be gone from the configured store after delete"
        );
        // Re-deleting a gone edge reports false — never a lie.
        let again = store.delete_link(&ctx, &src, &dst).await.expect("delete");
        assert!(!again, "re-deleting a gone edge must report false");
    }

    #[tokio::test]
    async fn inherited_trait_defaults_roundtrip_cov() {
        // Coverage: SqliteStore inherits the #2638 `store_with_embedding`
        // refuse (embeddings are written out-of-band; a success here would
        // drop the vector). #3181 — `store_batch` and `set_embeddings_batch`
        // are overrides (atomic batch / actual-row counts), pinned further
        // by `tests/sal_parity_batch_atomicity_3181.rs`. `list_unembedded`
        // is implemented (#2639) but admin-gated (#1586): a tenant context
        // still gets empty.
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let store = SqliteStore::open(tmp.path()).expect("open");
        let ctx = CallerContext::for_agent("alice");

        let m = test_memory("def-emb", "store_with_embedding must not drop the vector");
        match store
            .store_with_embedding(&ctx, &m, Some(&[0.1f32, 0.2, 0.3]), Some("test#none"))
            .await
        {
            Err(StoreError::UnsupportedCapability { capability }) => {
                assert_eq!(capability, "STORE_WITH_EMBEDDING");
            }
            Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
            Ok(_) => {
                panic!("store_with_embedding must never report SUCCESS while dropping the vector")
            }
        }
        assert!(
            store.get(&ctx, &m.id).await.is_err(),
            "a refused write must not have persisted the row"
        );

        let batch = vec![
            test_memory("def-batch-1", "batch row one body"),
            test_memory("def-batch-2", "batch row two body"),
        ];
        let ids = store.store_batch(&ctx, &batch).await.expect("store_batch");
        assert_eq!(ids.len(), 2);

        // A row the remaining assertions can key on.
        store.store(&ctx, &m).await.expect("store");

        // v1.0.0 #2639 — `list_unembedded` is now IMPLEMENTED on this
        // adapter, but it is admin-only: a tenant context still gets an
        // empty result (the #1586 cross-tenant-content gate), never the
        // corpus. The real scan is covered by
        // `list_unembedded_scans_null_embedding_rows_for_admin_2639`.
        // `set_embeddings_batch` counts ROWS ACTUALLY UPDATED (#3181).
        let unembedded = store
            .list_unembedded(&ctx, 10)
            .await
            .expect("list_unembedded (tenant ctx)");
        assert!(
            unembedded.is_empty(),
            "a non-admin caller must never receive unembedded corpus rows"
        );
        // update_embedding writes `memories.embedding`;
        // set_embeddings_batch default loops it and counts.
        let written = store
            .set_embeddings_batch(
                &ctx,
                &[(m.id.clone(), vec![0.4f32, 0.5])],
                &crate::embeddings::embedding_space_fingerprint("test-space"),
            )
            .await
            .expect("set_embeddings_batch");
        assert_eq!(
            written, 1,
            "set_embeddings_batch counts the row it actually updated"
        );
    }

    /// v1.0.0 #2639 — `SqliteStore::list_unembedded` REALLY enumerates
    /// `memories.embedding IS NULL` rows for an admin sweep context, so the
    /// `serve`-boot backfill covers an HTTP-only sqlite daemon. Pre-#2639
    /// the adapter inherited the `Ok(Vec::new())` trait default, so the
    /// sweep read "nothing to embed" on EVERY boot and unembedded rows were
    /// permanently invisible to semantic + hybrid recall.
    #[tokio::test]
    async fn list_unembedded_scans_null_embedding_rows_for_admin_2639() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let store = SqliteStore::open(tmp.path()).expect("open");
        let tenant = CallerContext::for_agent("alice");
        let admin = CallerContext::for_admin("test-backfill");

        let a = test_memory("unembedded-a", "alpha body text");
        let b = test_memory("unembedded-b", "beta body text");
        store.store(&tenant, &a).await.expect("store a");
        store.store(&tenant, &b).await.expect("store b");

        let rows = store
            .list_unembedded(&admin, 10)
            .await
            .expect("admin list_unembedded");
        let ids: Vec<&str> = rows.iter().map(|(id, _, _)| id.as_str()).collect();
        assert!(
            ids.contains(&a.id.as_str()) && ids.contains(&b.id.as_str()),
            "both NULL-embedding rows must be enumerated, got {ids:?}"
        );

        // The `limit` is honoured so the boot sweep stays bounded.
        let one = store
            .list_unembedded(&admin, 1)
            .await
            .expect("bounded scan");
        assert_eq!(one.len(), 1, "limit must bound the scan");

        // A row that gains a vector leaves the scan set — the sweep is
        // monotone and terminates.
        store
            .update_embedding(
                &admin,
                &a.id,
                Some(&[0.1f32, 0.2, 0.3]),
                &crate::embeddings::embedding_space_fingerprint("test-space"),
            )
            .await
            .expect("update_embedding");
        let after = store.list_unembedded(&admin, 10).await.expect("rescan");
        let after_ids: Vec<&str> = after.iter().map(|(id, _, _)| id.as_str()).collect();
        assert!(
            !after_ids.contains(&a.id.as_str()),
            "an embedded row must drop out of the unembedded scan, got {after_ids:?}"
        );
        assert!(
            after_ids.contains(&b.id.as_str()),
            "the still-unembedded row must remain enumerable"
        );
    }

    /// #3344 — an undecryptable sealed row is skipped, remembered in
    /// `embed_skip`, omitted from a second scan, and retried after the
    /// stored fingerprint goes stale (healing path).
    #[tokio::test]
    async fn list_unembedded_persists_skip_for_undecryptable_3344() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let path = tmp.path().to_path_buf();
        let store = SqliteStore::open(&path).expect("open");
        let admin = CallerContext::for_admin("test-3344");
        let unique = uuid::Uuid::new_v4();
        let sealed_id = format!("unemb3344-sealed-{unique}");
        let plain = test_memory("plain-3344", "plain unencrypted body");
        let plain_id = store.store(&admin, &plain).await.expect("store plain");
        {
            let conn = store.state.lock().await;
            conn.execute(
                "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, \
                     confidence, source, created_at, updated_at, metadata, encrypted_envelope) \
                 VALUES (?1, 'mid', 'sal-test', 'sealed', '', '[]', 5, 1.0, 'test', \
                     datetime('now'), datetime('now'), '{\"agent_id\":\"ai:sal-test\"}', ?2)",
                rusqlite::params![&sealed_id, vec![3u8, 0xde, 0xad, 0xbe, 0xef]],
            )
            .expect("insert sealed");
        }
        let first = store
            .list_unembedded(&admin, 1_000)
            .await
            .expect("first scan");
        assert!(
            !first.iter().any(|(id, _, _)| id == &sealed_id),
            "ALLOWED: undecryptable sealed row must be skipped"
        );
        assert!(
            first
                .iter()
                .any(|(id, _, c)| id == &plain_id && c == "plain unencrypted body"),
            "ALLOWED: plain row is returned verbatim, got {first:?}"
        );
        let skip_count: i64 = {
            let conn = store.state.lock().await;
            conn.query_row(
                "SELECT COUNT(*) FROM embed_skip WHERE memory_id = ?1",
                rusqlite::params![&sealed_id],
                |r| r.get(0),
            )
            .expect("skip count")
        };
        assert_eq!(skip_count, 1, "first scan must persist a skip marker");

        let tenant = CallerContext::for_agent("alice");
        let denied = store
            .list_unembedded(&tenant, 1_000)
            .await
            .expect("DENIED scan");
        assert!(
            denied.is_empty(),
            "DENIED: non-admin list_unembedded must be empty"
        );

        {
            let conn = store.state.lock().await;
            conn.execute(
                "UPDATE embed_skip SET key_fingerprint = 'stale-fp' WHERE memory_id = ?1",
                rusqlite::params![&sealed_id],
            )
            .expect("stale the skip");
        }
        // Planting a stale stored fingerprint is not a live-key change.
        // A fresh store instance is the amortisation reset (no process-global).
        drop(store);
        let store = SqliteStore::open(&path).expect("reopen");
        let retried = store
            .list_unembedded(&admin, 1_000)
            .await
            .expect("retry scan");
        assert!(
            !retried.iter().any(|(id, _, _)| id == &sealed_id),
            "retry still cannot decrypt, so the row stays omitted"
        );
        let fp: String = {
            let conn = store.state.lock().await;
            conn.query_row(
                "SELECT key_fingerprint FROM embed_skip WHERE memory_id = ?1",
                rusqlite::params![&sealed_id],
                |r| r.get(0),
            )
            .expect("fp after retry")
        };
        assert_ne!(
            fp, "stale-fp",
            "healing must re-record under the live key fingerprint, got {fp}"
        );
    }

    #[tokio::test]
    async fn list_by_namespace_prefix_finds_matches_beyond_first_page_1625() {
        // #1625 — the old trait default applied `limit` BEFORE the
        // prefix filter, so matches sorting after the first `limit`
        // rows were invisible. Seed 260 high-priority non-matching
        // rows (crossing the 256-row page) + 2 LOW-priority matching
        // rows that sort last; the paged adapter impl must find both.
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let store = SqliteStore::open(tmp.path()).expect("open");
        let ctx = CallerContext::for_agent("alice");
        for i in 0..260 {
            let mut m = test_memory(&format!("bulk-{i}"), "filler row");
            m.namespace = "bulk/noise".to_string();
            m.priority = 9;
            store.store(&ctx, &m).await.expect("store bulk");
        }
        for i in 0..2 {
            let mut m = test_memory(&format!("pfx-{i}"), "target row");
            m.namespace = "pfx/sub".to_string();
            m.priority = 1;
            store.store(&ctx, &m).await.expect("store pfx");
        }
        let got = store
            .list_by_namespace_prefix(&ctx, "pfx", 10)
            .await
            .expect("prefix list");
        assert_eq!(
            got.len(),
            2,
            "#1625: both prefix matches must surface despite 260 noise rows sorting first"
        );
        assert!(got.iter().all(|m| m.namespace.starts_with("pfx")));
    }

    #[tokio::test]
    async fn trait_update_threads_expires_at_1634() {
        // #1634 — the sqlite adapter passed a literal None into the
        // expires_at slot (the pg twin honored it per #1423), so any
        // trait caller setting it had the field silently dropped.
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let store = SqliteStore::open(tmp.path()).expect("open");
        let ctx = CallerContext::for_agent("alice");
        let m = test_memory("exp-1634", "expiry-thread fixture body");
        store.store(&ctx, &m).await.expect("store");
        let caller_input = "2027-01-01T00:00:00+00:00";
        let patch = UpdatePatch {
            expires_at: Some(caller_input.to_string()),
            ..Default::default()
        };
        store.update(&ctx, &m.id, patch).await.expect("update");
        let got = store.get(&ctx, &m.id).await.expect("get");
        // #2332 (FBL-02): the update funnel canonicalizes expires_at to the
        // fixed-UTC rendering, so the row holds the canonical form of the
        // caller's instant — same instant, canonical bytes.
        let want = crate::validate::canonicalize_valid_time(caller_input)
            .expect("caller input is valid RFC3339");
        assert_eq!(
            got.expires_at.as_deref(),
            Some(want.as_str()),
            "#1634: patch.expires_at must reach the row (canonicalized per #2332)"
        );
    }

    #[tokio::test]
    async fn trait_update_threads_lifecycle_state_1726() {
        // #1726 — the SAL `update` path enforces the lifecycle transition
        // machine via `patch.lifecycle_state`. Legal `open → active` persists;
        // illegal `open → done` (skips active) is rejected with the typed
        // `StoreError::InvalidTransition` (→ HTTP 409). Pre-#1726 the gate had
        // zero callers and any edge was silently written.
        use crate::models::LifecycleState;
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");

        // Legal: open -> active.
        let m = test_memory("lc-1726-legal", "lifecycle trait fixture body");
        store.store(&ctx, &m).await.expect("store legal");
        let legal = UpdatePatch {
            lifecycle_state: Some(LifecycleState::Active),
            ..Default::default()
        };
        store
            .update(&ctx, &m.id, legal)
            .await
            .expect("open->active");
        assert_eq!(
            store.get(&ctx, &m.id).await.expect("get").lifecycle_state,
            LifecycleState::Active,
            "a legal transition through the trait update path must persist"
        );

        // Illegal: open -> done on a fresh row.
        let m2 = test_memory("lc-1726-illegal", "lifecycle trait fixture body two");
        store.store(&ctx, &m2).await.expect("store illegal");
        let illegal = UpdatePatch {
            lifecycle_state: Some(LifecycleState::Done),
            ..Default::default()
        };
        let err = store
            .update(&ctx, &m2.id, illegal)
            .await
            .expect_err("open->done must be rejected");
        assert!(
            matches!(err, StoreError::InvalidTransition { .. }),
            "expected StoreError::InvalidTransition, got: {err:?}"
        );
        assert_eq!(
            store.get(&ctx, &m2.id).await.expect("get").lifecycle_state,
            LifecycleState::Open,
            "a rejected transition must leave the row untouched"
        );
    }

    #[tokio::test]
    async fn roundtrip_store_get() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let store = SqliteStore::open(tmp.path()).expect("open");
        let ctx = CallerContext::for_agent("alice");
        let mem = test_memory("hello", "world one two three four five six seven");
        let stored_id = store.store(&ctx, &mem).await.expect("store");
        let loaded = store.get(&ctx, &stored_id).await.expect("get");
        assert_eq!(loaded.title, "hello");
    }

    #[tokio::test]
    async fn get_missing_returns_not_found() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let store = SqliteStore::open(tmp.path()).expect("open");
        let ctx = CallerContext::for_agent("alice");
        let err = store
            .get(&ctx, "00000000-0000-0000-0000-000000000000")
            .await
            .expect_err("should be NotFound");
        assert!(matches!(err, StoreError::NotFound { .. }));
    }

    #[tokio::test]
    async fn capabilities_declare_sqlite_reality() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let store = SqliteStore::open(tmp.path()).expect("open");
        let caps = store.capabilities();
        assert!(caps.contains(Capabilities::DURABLE));
        assert!(caps.contains(Capabilities::FULLTEXT));
        assert!(caps.contains(Capabilities::STRONG_CONSISTENCY));
        // NATIVE_VECTOR is intentionally NOT set — semantic search
        // happens above this layer via crate::hnsw, not inside the
        // adapter.
        assert!(!caps.contains(Capabilities::NATIVE_VECTOR));
        // #1670 — TRANSACTIONS stays WITHHELD (no caller-facing
        // `begin_transaction()` handle), but ATOMIC_MULTI_WRITE IS set:
        // the adapter's multi-write ops run as a single BEGIN IMMEDIATE
        // atom. The two bits name different properties; sqlite holds one.
        assert!(!caps.contains(Capabilities::TRANSACTIONS));
        assert!(caps.contains(Capabilities::ATOMIC_MULTI_WRITE));
    }

    /// #1670 — capability-bit ↔ runtime cross-check (extends the #1052
    /// wire-honesty family): the adapter advertises ATOMIC_MULTI_WRITE, and
    /// a multi-row write that fails partway genuinely leaves NO partial
    /// commit. `consolidate` over one real + one missing id errors, and the
    /// `BEGIN IMMEDIATE` ROLLBACK must mean the merged row never lands —
    /// proving the advertised property at runtime, not just on the wire.
    #[tokio::test]
    async fn atomic_multi_write_bit_matches_consolidate_rollback_1670() {
        let store = fresh_store();
        assert!(
            store
                .capabilities()
                .contains(Capabilities::ATOMIC_MULTI_WRITE),
            "ATOMIC_MULTI_WRITE must be advertised"
        );
        let ctx = CallerContext::for_agent("ai:consolidator");
        // Seed one real source (test_memory lands in the `sal-test` ns).
        let real = store
            .store(&ctx, &test_memory("src-a", "content a"))
            .await
            .expect("seed store");
        let ns_filter = Filter {
            namespace: Some("sal-test".to_string()),
            limit: 100,
            ..Default::default()
        };
        let before = store
            .list(&ctx, &ns_filter)
            .await
            .expect("list before")
            .len();

        // One valid + one MISSING id → the BEGIN IMMEDIATE block must roll
        // back, so the `merged` row is never committed.
        let res = store
            .consolidate(
                &ctx,
                &[real, "does-not-exist".to_string()],
                "merged",
                "summary",
                "sal-test",
                &Tier::Long,
                "test",
                "ai:consolidator",
            )
            .await;
        assert!(res.is_err(), "consolidate over a missing id must error");

        let after = store.list(&ctx, &ns_filter).await.expect("list after");
        assert_eq!(
            before,
            after.len(),
            "ATOMIC_MULTI_WRITE: a partially-failed consolidate must leave NO new row"
        );
        assert!(
            !after.iter().any(|m| m.title == "merged"),
            "the rolled-back `merged` consolidation row must not exist"
        );
    }

    /// `verify` flags a row whose `metadata.agent_id` is missing — the
    /// integrity check `super::integrity_findings` exists for exactly this
    /// corruption class (direct on-disk tampering / a legacy pre-covenant
    /// row), so the corrupt state MUST be established via a RAW write.
    ///
    /// #2106 (covenant clause 2, PR #2101) closed the omission-erasure hole:
    /// `update_with_expected_version` now overlays the OLD row's immutable
    /// provenance keys (`agent_id` / `derived_from` /
    /// `consolidated_from_agents`) back onto any patch that omits them, so a
    /// caller `update(metadata: {})` can NO LONGER wipe authorship — erasure
    /// being strictly worse than the rewrite the clause-2 gate already
    /// refuses. The former version of this test corrupted agent_id via that
    /// very `update(metadata: {})` path; post-#2106 that path preserves
    /// agent_id, so this test now (a) asserts the covenant preservation and
    /// (b) exercises the real `verify` detection via a raw metadata wipe.
    #[tokio::test]
    async fn verify_flags_missing_agent_id_update_preserves_2106() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let store = SqliteStore::open(tmp.path()).expect("open");
        let ctx = CallerContext::for_agent("alice");
        let mut mem = test_memory("hello", "x content long enough to pass validate");
        mem.content = "nonempty for store".to_string();
        let id = store.store(&ctx, &mem).await.expect("store");

        // #2106 — a full-object metadata patch that OMITS agent_id must NOT
        // erase the stored author; the provenance overlay preserves it, so
        // `verify` still sees a clean row.
        store
            .update(
                &ctx,
                &id,
                UpdatePatch {
                    metadata: Some(serde_json::json!({})),
                    ..Default::default()
                },
            )
            .await
            .expect("update");
        let preserved = store.verify(&ctx, &id).await.expect("verify");
        assert!(
            preserved.integrity_ok,
            "#2106: an omitting metadata patch must PRESERVE agent_id, not erase it"
        );

        // Raw on-disk corruption (bypassing the caller preservation overlay)
        // wipes agent_id — the tampering class the integrity check detects.
        // Scope the connection guard so it is released before `verify` re-locks.
        {
            let conn = store.state.lock().await;
            conn.execute(
                "UPDATE memories SET metadata = '{}' WHERE id = ?1",
                rusqlite::params![id],
            )
            .expect("raw metadata wipe");
        }
        // #910 / #1624 — tenant verify folds a now-invisible row to
        // NotFound (empty owner vs named caller). The integrity finding
        // is an admin/bypass scan; using the tenant ctx here returned
        // NotFound and the SAL-only gate failed closed on that unwrap.
        match store.verify(&ctx, &id).await {
            Err(StoreError::NotFound { .. }) => {}
            other => panic!("tenant verify after authorship wipe must be NotFound, got {other:?}"),
        }
        let admin = CallerContext::for_admin("test-verify-2106");
        let report = store.verify(&admin, &id).await.expect("admin verify");
        assert!(!report.integrity_ok);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("metadata.agent_id"))
        );
    }

    // ---------------------------------------------------------------------
    // L0.7-6 Tier E coverage — round-trip every trait method on a tempfile
    // SQLite store so the adapter's plumbing (the bulk of the lines this
    // file owns) is exercised without a live process. Each test uses a
    // fresh tempfile DB so cross-test isolation is guaranteed.
    // ---------------------------------------------------------------------

    fn fresh_store() -> SqliteStore {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let path = tmp.path().to_path_buf();
        // Drop the SidecarTempFile guard so close() doesn't race the DB
        // open; the path leaks but it's under the OS tmp dir which
        // colima/macOS reaps. Tests run hermetically inside a worktree
        // tempdir; no /tmp violation per project rule.
        crate::test_tmp_retain::retain(tmp);
        SqliteStore::open(&path).expect("open SqliteStore")
    }

    #[tokio::test]
    async fn sweep_pending_action_timeouts_delegates_and_returns_pairs_fbl22() {
        // FBL-22 — the SAL sqlite delegate must flip a stale pending row to
        // `status='expired'` and return its `(id, namespace)` pair (the free-fn
        // internals are exhaustively covered in `storage/mod.rs`; this pins the
        // trait-surface wiring). A non-positive default disables the sweep.
        let store = fresh_store();
        {
            let conn = store.state.lock().await;
            conn.execute(
                "INSERT INTO pending_actions
                     (id, action_type, namespace, payload, requested_by, requested_at,
                      status, default_timeout_seconds)
                 VALUES (?1, 'store', ?2, '{}', 'tester', ?3, 'pending', NULL)",
                rusqlite::params![
                    "stale-sal-1",
                    "ns/sal",
                    (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339()
                ],
            )
            .expect("insert stale pending row");
        }
        let expired = store
            .sweep_pending_action_timeouts(crate::SECS_PER_HOUR)
            .await
            .expect("sweep");
        assert_eq!(
            expired,
            vec![("stale-sal-1".to_string(), "ns/sal".to_string())],
            "the stale pending row is returned as an (id, namespace) pair"
        );
        let status: String = {
            let conn = store.state.lock().await;
            conn.query_row(
                "SELECT status FROM pending_actions WHERE id = ?1",
                rusqlite::params!["stale-sal-1"],
                |r| r.get(0),
            )
            .expect("fetch swept row")
        };
        assert_eq!(status, "expired", "row transitioned to expired");
        let none = store
            .sweep_pending_action_timeouts(0)
            .await
            .expect("sweep disabled");
        assert!(none.is_empty(), "non-positive default sweeps nothing");
    }

    #[tokio::test]
    async fn schema_version_returns_nonzero_after_open() {
        let store = fresh_store();
        let v = store.schema_version().await.expect("schema_version");
        // db::open runs the migration ladder; schema_version should be
        // strictly positive after open. (The exact value tracks the
        // CURRENT_SCHEMA_VERSION constant which moves; assert >0 only.)
        assert!(v > 0, "expected positive schema_version, got {v}");
    }

    #[tokio::test]
    async fn list_returns_stored_memories() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let mem = test_memory("listme", "content for list query");
        let id = store.store(&ctx, &mem).await.expect("store");
        let filter = Filter {
            namespace: Some("sal-test".to_string()),
            limit: 10,
            ..Filter::default()
        };
        let rows = store.list(&ctx, &filter).await.expect("list");
        assert!(rows.iter().any(|m| m.id == id), "list omitted stored id");
    }

    #[tokio::test]
    async fn list_default_limit_when_zero() {
        // Filter.limit == 0 should be treated as "100" by the adapter
        // (per the implementation comment). Verify by storing one row
        // and confirming a zero-limit list still returns it.
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let mem = test_memory("default-limit", "needs sufficient content for fts");
        store.store(&ctx, &mem).await.expect("store");
        let filter = Filter {
            namespace: Some("sal-test".to_string()),
            limit: 0,
            ..Filter::default()
        };
        let rows = store.list(&ctx, &filter).await.expect("list zero-limit");
        assert!(
            !rows.is_empty(),
            "zero-limit should fall back to default 100"
        );
    }

    #[tokio::test]
    async fn search_finds_keyword_match() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let mem = test_memory("searchable", "fts5 token jellyfish for unique grep");
        store.store(&ctx, &mem).await.expect("store");
        let filter = Filter {
            limit: 10,
            ..Filter::default()
        };
        let hits = store
            .search(&ctx, "jellyfish", &filter)
            .await
            .expect("search");
        assert!(
            hits.iter().any(|m| m.title == "searchable"),
            "fts search missed the unique token"
        );
    }

    #[tokio::test]
    async fn update_missing_returns_not_found() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let err = store
            .update(
                &ctx,
                "11111111-1111-1111-1111-111111111111",
                UpdatePatch {
                    title: Some("never".to_string()),
                    ..Default::default()
                },
            )
            .await
            .expect_err("update missing id");
        assert!(matches!(err, StoreError::NotFound { .. }));
    }

    #[tokio::test]
    async fn delete_missing_returns_not_found() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let err = store
            .delete(&ctx, "22222222-2222-2222-2222-222222222222")
            .await
            .expect_err("delete missing");
        assert!(matches!(err, StoreError::NotFound { .. }));
    }

    #[tokio::test]
    async fn delete_then_get_chain() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let mem = test_memory("ephemeral", "stored briefly for delete test");
        let id = store.store(&ctx, &mem).await.expect("store");
        store.delete(&ctx, &id).await.expect("delete existing");
        let err = store.get(&ctx, &id).await.expect_err("get after delete");
        assert!(matches!(err, StoreError::NotFound { .. }));
    }

    #[tokio::test]
    async fn verify_missing_returns_not_found() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let err = store
            .verify(&ctx, "33333333-3333-3333-3333-333333333333")
            .await
            .expect_err("verify missing");
        assert!(matches!(err, StoreError::NotFound { .. }));
    }

    #[tokio::test]
    async fn link_and_list_links_round_trip() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let a = test_memory("source-mem", "content for link source");
        let b = test_memory("target-mem", "content for link target");
        let a_id = store.store(&ctx, &a).await.expect("store a");
        let b_id = store.store(&ctx, &b).await.expect("store b");
        let link = MemoryLink {
            source_id: a_id.clone(),
            target_id: b_id.clone(),
            relation: crate::models::MemoryLinkRelation::RelatedTo,
            created_at: chrono::Utc::now().to_rfc3339(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        store.link(&ctx, &link).await.expect("link insert");
        let listed = store.list_links(None).await.expect("list_links");
        assert!(
            listed
                .iter()
                .any(|l| l.source_id == a_id && l.target_id == b_id),
            "list_links missed the just-inserted row"
        );
        // namespace-filtered: same namespace produces the row.
        let same_ns = store
            .list_links(Some("sal-test"))
            .await
            .expect("list_links by ns");
        assert!(
            same_ns
                .iter()
                .any(|l| l.source_id == a_id && l.target_id == b_id),
            "namespace filter dropped a same-ns link"
        );
        // namespace-filtered: missing namespace produces no row.
        let missing_ns = store
            .list_links(Some("nonexistent"))
            .await
            .expect("list_links missing ns");
        assert!(
            !missing_ns
                .iter()
                .any(|l| l.source_id == a_id && l.target_id == b_id),
            "namespace filter must exclude links whose source lives elsewhere"
        );
    }

    #[tokio::test]
    async fn get_links_for_anchor_returns_inbound_and_outbound() {
        // v0.7.0 ARCH-2 followup (FX-C2) — per-anchor probe must
        // return BOTH the outbound (source==anchor) and inbound
        // (target==anchor) edges, mirroring `db::get_links`. Pins the
        // SQLite half of the cross-backend parity contract.
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let a = test_memory("anchor", "central memory for the probe");
        let b = test_memory("downstream", "memory that anchor points to");
        let c = test_memory("upstream", "memory that points to anchor");
        let a_id = store.store(&ctx, &a).await.expect("store anchor");
        let b_id = store.store(&ctx, &b).await.expect("store downstream");
        let c_id = store.store(&ctx, &c).await.expect("store upstream");
        // anchor -> downstream
        store
            .link(
                &ctx,
                &MemoryLink {
                    source_id: a_id.clone(),
                    target_id: b_id.clone(),
                    relation: crate::models::MemoryLinkRelation::RelatedTo,
                    created_at: chrono::Utc::now().to_rfc3339(),
                    valid_from: None,
                    valid_until: None,
                    observed_by: None,
                    signature: None,
                    attest_level: None,
                    source_cid: None,
                    target_cid: None,
                },
            )
            .await
            .expect("link a->b");
        // upstream -> anchor
        store
            .link(
                &ctx,
                &MemoryLink {
                    source_id: c_id.clone(),
                    target_id: a_id.clone(),
                    relation: crate::models::MemoryLinkRelation::Contradicts,
                    created_at: chrono::Utc::now().to_rfc3339(),
                    valid_from: None,
                    valid_until: None,
                    observed_by: None,
                    signature: None,
                    attest_level: None,
                    source_cid: None,
                    target_cid: None,
                },
            )
            .await
            .expect("link c->a");
        let edges = store
            .get_links_for_anchor(&a_id)
            .await
            .expect("get_links_for_anchor");
        assert_eq!(edges.len(), 2, "expected exactly 2 edges for the anchor");
        assert!(
            edges
                .iter()
                .any(|l| l.source_id == a_id && l.target_id == b_id),
            "missing outbound edge anchor->downstream"
        );
        assert!(
            edges
                .iter()
                .any(|l| l.source_id == c_id && l.target_id == a_id),
            "missing inbound edge upstream->anchor"
        );
    }

    #[tokio::test]
    async fn get_links_for_anchor_empty_for_unlinked_id() {
        // Unlinked id must yield Ok(empty). Pins the "no rows" branch of
        // the FX-C2 trait addition so downstream consumers can rely on
        // empty-vec semantics rather than `NotFound`.
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let m = test_memory("alone", "no edges from or to this memory");
        let id = store.store(&ctx, &m).await.expect("store");
        let edges = store
            .get_links_for_anchor(&id)
            .await
            .expect("get_links_for_anchor on unlinked id");
        assert!(edges.is_empty(), "unlinked id must yield empty vec");
    }

    #[tokio::test]
    async fn get_links_for_anchor_projects_attest_level_and_temporal() {
        // FX-C2 wire-shape contract: the per-anchor probe MUST project
        // the temporal-validity columns (`valid_from`, `valid_until`,
        // `observed_by`) + `attest_level` because the
        // `memory_get_links` MCP tool docstring promises them. This
        // test inserts a signed-ish link with explicit temporal anchors
        // and verifies all three round-trip.
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let a = test_memory("anchor-temp", "anchor for temporal-fields probe");
        let b = test_memory("target-temp", "target for temporal-fields probe");
        let a_id = store.store(&ctx, &a).await.expect("store a");
        let b_id = store.store(&ctx, &b).await.expect("store b");
        // Use the raw SQLite path to set valid_from/valid_until/observed_by
        // since the simple `link` trait method doesn't expose them. The
        // schema CHECK requires `attest_level=self_signed/peer_attested`
        // to carry a 64-byte signature; `unsigned` lets us round-trip
        // the temporal-validity fields without composing a real
        // signature blob (the verifier surface — exercised in dedicated
        // tests).
        {
            let conn = store.state.lock().await;
            conn.execute(
                "INSERT INTO memory_links (source_id, target_id, relation, created_at,
                                           valid_from, valid_until, observed_by, attest_level)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                rusqlite::params![
                    &a_id,
                    &b_id,
                    "related_to",
                    chrono::Utc::now().to_rfc3339(),
                    "2026-01-01T00:00:00Z",
                    "2026-12-31T23:59:59Z",
                    "ai:tester@host",
                    "unsigned",
                ],
            )
            .expect("temporal insert");
        }
        let edges = store
            .get_links_for_anchor(&a_id)
            .await
            .expect("get_links_for_anchor");
        let row = edges
            .iter()
            .find(|l| l.source_id == a_id && l.target_id == b_id)
            .expect("just-inserted edge");
        assert_eq!(row.valid_from.as_deref(), Some("2026-01-01T00:00:00Z"));
        assert_eq!(row.valid_until.as_deref(), Some("2026-12-31T23:59:59Z"));
        assert_eq!(row.observed_by.as_deref(), Some("ai:tester@host"));
        assert_eq!(row.attest_level.as_deref(), Some("unsigned"));
    }

    #[tokio::test]
    async fn link_signed_unsigned_falls_through() {
        // link_signed with None keypair must land "unsigned" attest.
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let a = test_memory("ls-a", "content for ls a");
        let b = test_memory("ls-b", "content for ls b");
        let a_id = store.store(&ctx, &a).await.expect("a");
        let b_id = store.store(&ctx, &b).await.expect("b");
        let link = MemoryLink {
            source_id: a_id,
            target_id: b_id,
            relation: crate::models::MemoryLinkRelation::Supersedes,
            created_at: chrono::Utc::now().to_rfc3339(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        let attest = store
            .link_signed(&ctx, &link, None)
            .await
            .expect("link_signed unsigned path");
        assert_eq!(attest, "unsigned");
    }

    #[tokio::test]
    async fn register_agent_then_is_registered() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let agent = AgentRegistration {
            agent_id: "ai:tester@host".to_string(),
            agent_type: "ai".to_string(),
            capabilities: vec!["memory.read".to_string()],
            registered_at: chrono::Utc::now().to_rfc3339(),
            last_seen_at: chrono::Utc::now().to_rfc3339(),
        };
        store
            .register_agent(&ctx, &agent)
            .await
            .expect("register_agent");
        let yes = store
            .is_registered_agent("ai:tester@host")
            .await
            .expect("is_registered yes");
        assert!(yes, "registered agent must be detected");
        let no = store
            .is_registered_agent("ai:unknown@host")
            .await
            .expect("is_registered no");
        assert!(!no, "unknown agent must be unregistered");
    }

    #[tokio::test]
    async fn list_memories_updated_since_no_filter() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let mem = test_memory("since-test", "content for since-query test");
        store.store(&ctx, &mem).await.expect("store");
        let all = store
            .list_memories_updated_since(None, 100)
            .await
            .expect("list_since none");
        assert!(
            all.iter().any(|m| m.title == "since-test"),
            "no-since filter must return all memories"
        );
    }

    #[tokio::test]
    async fn apply_remote_memory_is_idempotent() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let mem = test_memory("remote", "remote content for apply path");
        let id1 = store
            .apply_remote_memory(&ctx, &mem)
            .await
            .expect("apply 1");
        let id2 = store
            .apply_remote_memory(&ctx, &mem)
            .await
            .expect("apply 2 idempotent");
        assert_eq!(id1, id2, "insert_if_newer must be idempotent on same row");
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // intentional: serialise the global permissions-mode window across the await
    async fn apply_remote_link_attest_threading() {
        // Serialise against the a3 governance tests that flip the global
        // permissions mode to Enforce + install a deny-all link rule, whose
        // window would otherwise race this apply_remote_link call. #626 QC.
        let _gate = crate::config::lock_permissions_mode_for_test();
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let a = test_memory("rl-a", "content rl a");
        let b = test_memory("rl-b", "content rl b");
        let a_id = store.store(&ctx, &a).await.expect("a");
        let b_id = store.store(&ctx, &b).await.expect("b");
        let link = MemoryLink {
            source_id: a_id,
            target_id: b_id,
            relation: crate::models::MemoryLinkRelation::DerivedFrom,
            created_at: chrono::Utc::now().to_rfc3339(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        // attest_level threads through; "unsigned" is the safe default.
        store
            .apply_remote_link(&ctx, &link, "unsigned")
            .await
            .expect("apply_remote_link");
    }

    #[tokio::test]
    async fn apply_remote_deletion_returns_false_for_missing() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let gone = store
            .apply_remote_deletion(&ctx, "44444444-4444-4444-4444-444444444444")
            .await
            .expect("apply_remote_deletion missing");
        assert!(
            !gone,
            "apply_remote_deletion must return false for missing id"
        );
    }

    #[tokio::test]
    async fn recall_hybrid_keyword_fallback_no_embedding() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let mem = test_memory(
            "recall-target",
            "indigo elephant chess fts5 token recall test",
        );
        store.store(&ctx, &mem).await.expect("store");
        let filter = Filter {
            limit: 10,
            ..Filter::default()
        };
        let hits = store
            .recall_hybrid(&ctx, "elephant", None, &filter)
            .await
            .expect("recall_hybrid keyword fallback");
        assert!(
            !hits.is_empty(),
            "recall_hybrid keyword fallback returned nothing"
        );
        assert!(hits[0].1 > 0.0, "score must be positive");
    }

    #[tokio::test]
    async fn recall_hybrid_skip_access_ledger_writes_nothing() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let mem = test_memory(
            "skip-ledger-target",
            "indigo elephant chess fts5 token skip ledger",
        );
        store.store(&ctx, &mem).await.expect("store");
        let recorded = store
            .recall_hybrid(
                &ctx,
                "elephant",
                None,
                &Filter {
                    limit: 10,
                    ..Filter::default()
                },
            )
            .await
            .expect("default recall records the ledger");
        assert!(!recorded.is_empty(), "default recall must hit the row");
        let after_default = store
            .list_recall_observations(
                crate::observations::ObservationScope::All,
                None,
                None,
                None,
                None,
                100,
            )
            .await
            .expect("list after default");
        assert_eq!(
            after_default.len(),
            recorded.len(),
            "default recall_hybrid writes one observation per returned row"
        );
        store
            .recall_hybrid(
                &ctx,
                "elephant",
                None,
                &Filter {
                    limit: 10,
                    skip_access_ledger: true,
                    ..Filter::default()
                },
            )
            .await
            .expect("skipped recall");
        let after_skip = store
            .list_recall_observations(
                crate::observations::ObservationScope::All,
                None,
                None,
                None,
                None,
                100,
            )
            .await
            .expect("list after skip");
        assert_eq!(
            after_skip.len(),
            after_default.len(),
            "skip_access_ledger must not append a second observation set"
        );
    }

    #[tokio::test]
    async fn touch_after_recall_is_noop_on_empty_ids() {
        let store = fresh_store();
        store
            .touch_after_recall(&[])
            .await
            .expect("touch_after_recall empty");
    }

    #[tokio::test]
    async fn touch_after_recall_warn_path_on_missing_id() {
        // touch_after_recall logs-and-swallows touch errors; verify the
        // bulk-path returns Ok even when an id is unknown.
        let store = fresh_store();
        let unknown = vec!["55555555-5555-5555-5555-555555555555".to_string()];
        store
            .touch_after_recall(&unknown)
            .await
            .expect("touch must tolerate unknown ids");
    }

    #[tokio::test]
    async fn forget_invalid_input_without_filter() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let err = store
            .forget(&ctx, None, None, None, false)
            .await
            .expect_err("forget without filter");
        assert!(matches!(err, StoreError::InvalidInput { .. }));
    }

    #[tokio::test]
    async fn forget_by_namespace_succeeds_even_on_empty() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        // No matching rows yet → count is 0 but no error.
        let n = store
            .forget(&ctx, Some("nonexistent-ns"), None, None, false)
            .await
            .expect("forget by ns");
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn run_gc_returns_zero_on_empty_db() {
        let store = fresh_store();
        let n = store.run_gc(false).await.expect("gc empty");
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn archive_purge_empty_archive_purges_nothing() {
        let store = fresh_store();
        // Admin context — full owner-blind wipe (the operator path).
        // The non-admin owner-scoped path is exercised by the
        // regression test in `tests/archive_purge_owner_gate.rs`.
        let admin = CallerContext::for_admin("ops:admin");
        // Empty archive ⇒ 0 purged.
        let n = store
            .archive_purge(&admin, crate::validate::RetentionDays::new(1).unwrap())
            .await
            .expect("archive_purge");
        assert_eq!(n, 0);
        // The explicit purge-all (#9945) — still zero on empty archive.
        let n = store
            .archive_purge_all(&admin)
            .await
            .expect("archive_purge_all");
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn archive_by_ids_is_zero_for_unknown_ids() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let moved = store
            .archive_by_ids(
                &ctx,
                &["66666666-6666-6666-6666-666666666666".to_string()],
                Some("manual"),
            )
            .await
            .expect("archive_by_ids unknown");
        assert_eq!(moved, 0);
    }

    #[tokio::test]
    async fn archive_restore_returns_false_for_missing() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let restored = store
            .archive_restore(&ctx, "77777777-7777-7777-7777-777777777777")
            .await
            .expect("archive_restore missing");
        assert!(!restored);
    }

    /// v1.0.0 #3271 — the SAL `archive_restore` trait method honours the
    /// caller-owns contract on THIS adapter too (pre-fix it discarded `_ctx`
    /// and called the owner-blind `db::restore_archived`). A non-owner gets
    /// `Ok(false)` — the SAME disposition a missing id gives, so there is no
    /// enumeration oracle over another tenant's archived ids. The owner can
    /// still restore.
    #[tokio::test]
    async fn archive_restore_refuses_non_owner_3271() {
        let store = fresh_store();
        let alice = CallerContext::for_agent("alice");
        let mut mem = test_memory("owned-by-alice-3271", "secret");
        mem.metadata = serde_json::json!({ "agent_id": "alice" });
        let id = store.store(&alice, &mem).await.expect("store");
        let moved = store
            .archive_by_ids(&alice, &[id.clone()], None)
            .await
            .expect("archive");
        assert_eq!(moved, 1);

        // A different tenant must NOT restore alice's archived row.
        let bob = CallerContext::for_agent("bob");
        let restored = store
            .archive_restore(&bob, &id)
            .await
            .expect("archive_restore bob");
        assert!(
            !restored,
            "a non-owner must not restore another tenant's archived row"
        );

        // The refusal did not restore it — the owner still can.
        let restored = store
            .archive_restore(&alice, &id)
            .await
            .expect("archive_restore alice");
        assert!(restored, "the owner must still be able to restore");
    }

    /// v1.0.0 #3275 — the SAL `delete_link` funnel is owner-gated (pre-fix it
    /// discarded `_ctx` and let any caller sever any edge). A non-owner of
    /// EITHER endpoint gets `Ok(false)` (no edge removed, no oracle); the owner
    /// severs it for real.
    #[tokio::test]
    async fn delete_link_refuses_non_owner_3275() {
        let store = fresh_store();
        let alice = CallerContext::for_agent("alice");
        let mut a = test_memory("link-src-3275", "source");
        a.metadata = serde_json::json!({ "agent_id": "alice" });
        let mut b = test_memory("link-dst-3275", "target");
        b.metadata = serde_json::json!({ "agent_id": "alice" });
        let src = store.store(&alice, &a).await.expect("store a");
        let dst = store.store(&alice, &b).await.expect("store b");
        let link = MemoryLink {
            source_id: src.clone(),
            target_id: dst.clone(),
            relation: crate::models::MemoryLinkRelation::default(),
            created_at: chrono::Utc::now().to_rfc3339(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        store.link_signed(&alice, &link, None).await.expect("link");

        // A non-owner of both endpoints cannot sever the edge.
        let bob = CallerContext::for_agent("bob");
        let removed = store
            .delete_link(&bob, &src, &dst)
            .await
            .expect("delete_link bob");
        assert!(!removed, "a non-owner must not sever another tenant's edge");
        assert_eq!(
            store.get_links_for_anchor(&src).await.expect("links").len(),
            1,
            "the edge must survive a non-owner delete attempt"
        );

        // The owner severs it for real.
        let removed = store
            .delete_link(&alice, &src, &dst)
            .await
            .expect("delete_link alice");
        assert!(removed, "the owner must sever the edge");
    }

    // #2196 (data-integrity archive-parity) — a memory archived in a
    // non-`open` lifecycle_state must restore in THAT state, not silently
    // COALESCE to `open`. sqlite has always threaded lifecycle_state; this
    // test is the sqlite half of the cross-backend parity pair (the pg twin
    // `archive_lifecycle_state_survives_restore_parity_2196` FAILS on the
    // pre-fix postgres archive INSERT that omitted lifecycle_state).
    #[tokio::test]
    async fn archive_lifecycle_state_survives_restore_parity_2196() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let mut mem = test_memory("lifecycle-roundtrip-2196", "content");
        mem.lifecycle_state = crate::models::LifecycleState::Blocked;
        let id = store.store(&ctx, &mem).await.expect("store");

        let moved = store
            .archive_by_ids(&ctx, &[id.clone()], Some("manual"))
            .await
            .expect("archive_by_ids");
        assert_eq!(moved, 1);

        let restored = store
            .archive_restore(&ctx, &id)
            .await
            .expect("archive_restore");
        assert!(restored, "restore must succeed");

        let got = store.get(&ctx, &id).await.expect("get restored");
        assert_eq!(
            got.lifecycle_state,
            crate::models::LifecycleState::Blocked,
            "lifecycle_state must survive the archive->restore round-trip",
        );

        // #2195 (F1 audit pin) - restore is DELETE-on-restore: the archive copy
        // must be GONE after a successful restore, so a second restore of the
        // same id is a no-op (Ok(false)). If restore RETAINED the copy, the copy
        // would still be present and this second call would surface it (returning
        // true / erroring on the now-active row) - this pins the delete-on-restore
        // disposition that no prior test covered.
        let second = store
            .archive_restore(&ctx, &id)
            .await
            .expect("second restore");
        assert!(
            !second,
            "archive copy must be deleted on restore (second restore is a no-op)",
        );
    }

    // #2195 (data-integrity archive-parity) — re-archiving the SAME id whose
    // payload changed between archivings must be LAST-WINS (sqlite `INSERT OR
    // REPLACE`). The pg twin `archive_rearchive_is_last_wins_parity_2195`
    // FAILS on the pre-fix postgres `ON CONFLICT (id) DO UPDATE` that
    // refreshed only archived_at/archive_reason (first-payload-wins).
    #[tokio::test]
    async fn archive_rearchive_is_last_wins_parity_2195() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let m1 = test_memory("rearchive-lastwins-2195", "content-v1");
        let id = store.store(&ctx, &m1).await.expect("store v1");

        // First archive: cold-storage copy carries content-v1, row deleted.
        let moved = store
            .archive_by_ids(&ctx, &[id.clone()], Some("manual"))
            .await
            .expect("archive v1");
        assert_eq!(moved, 1);

        // Re-seed the SAME id into `memories` with changed content through the
        // LOCAL write path, then re-archive so the archive INSERT hits the ON
        // CONFLICT (id) path. (#9149: the federation `merge_inbound` funnel now
        // drops a push of an archived id, so it can no longer re-seed it.)
        let mut m2 = m1.clone();
        m2.id = id.clone();
        m2.content = "content-v2".to_string();
        m2.updated_at = (chrono::Utc::now() + chrono::Duration::seconds(5)).to_rfc3339();
        let reseeded = store.store(&ctx, &m2).await.expect("store v2");
        assert_eq!(reseeded, id, "the local re-seed keeps the archived id");

        let moved = store
            .archive_by_ids(&ctx, &[id.clone()], Some("manual"))
            .await
            .expect("archive v2");
        assert_eq!(moved, 1);

        let restored = store
            .archive_restore(&ctx, &id)
            .await
            .expect("archive_restore");
        assert!(restored, "restore must succeed");

        let got = store.get(&ctx, &id).await.expect("get restored");
        assert_eq!(
            got.content, "content-v2",
            "re-archive must be last-wins (the newest payload), not first-wins",
        );

        // #2195 (F1 audit pin) - delete-on-restore: the archive copy must be gone
        // after the restore, so a second restore of the same id is a no-op
        // (Ok(false)). Retention would leave the copy present and this would not
        // return false - pins the disposition no prior test covered.
        let second = store
            .archive_restore(&ctx, &id)
            .await
            .expect("second restore");
        assert!(
            !second,
            "archive copy must be deleted on restore (second restore is a no-op)",
        );
    }

    #[tokio::test]
    async fn export_memories_and_links_round_trip() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let mem = test_memory("export-me", "content for export round trip");
        store.store(&ctx, &mem).await.expect("store");
        let memories = store.export_memories().await.expect("export_memories");
        assert!(memories.iter().any(|m| m.title == "export-me"));
        let links = store.export_links().await.expect("export_links");
        // Empty DB has no links yet — confirm the call succeeds.
        assert!(links.is_empty() || links.iter().all(|l| !l.source_id.is_empty()));
    }

    #[tokio::test]
    async fn build_namespace_chain_includes_self() {
        let store = fresh_store();
        let chain = store
            .build_namespace_chain("project/foo")
            .await
            .expect("build_namespace_chain");
        // The chain always includes the leaf namespace itself.
        assert!(
            chain.iter().any(|s| s == "project/foo"),
            "chain must include leaf, got {chain:?}"
        );
    }

    #[tokio::test]
    async fn resolve_governance_policy_none_on_fresh_db() {
        let store = fresh_store();
        let policy = store
            .resolve_governance_policy("any/ns")
            .await
            .expect("resolve_governance_policy");
        assert!(policy.is_none(), "fresh DB must have no policy");
    }

    #[tokio::test]
    async fn enforce_governance_action_allow_on_fresh_db() {
        // Pin the mode explicitly. The ungoverned-namespace fail-closed fix
        // makes "no policy in the chain" mode-DEPENDENT (Advisory allows,
        // Enforce refuses), so a sibling test flipping the process-wide mode
        // would otherwise make this assertion racy.
        let _mode = crate::config::lock_permissions_mode_for_test();
        crate::config::override_active_permissions_mode_for_test(
            crate::config::PermissionsMode::Advisory,
        );
        let store = fresh_store();
        let decision = store
            .enforce_governance_action(
                super::super::GovernedAction::Store,
                "free-ns",
                "alice",
                None,
                None,
                &serde_json::json!({}),
                None,
            )
            .await
            .expect("enforce_governance_action");
        assert!(matches!(decision, crate::models::GovernanceDecision::Allow));
        crate::config::clear_permissions_mode_override_for_test();
    }

    #[tokio::test]
    async fn get_namespace_standard_none_initially() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let std_row = store
            .get_namespace_standard(&ctx, "no-such-ns")
            .await
            .expect("get_namespace_standard");
        assert!(std_row.is_none());
    }

    #[tokio::test]
    async fn set_then_get_then_clear_namespace_standard() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        // Standard memory has to exist first.
        let std_mem = test_memory("std-doc", "documentation for ns standard");
        let std_id = store.store(&ctx, &std_mem).await.expect("store std");
        store
            .set_namespace_standard(&ctx, "ns/with/standard", &std_id, None)
            .await
            .expect("set_namespace_standard");
        let got = store
            .get_namespace_standard(&ctx, "ns/with/standard")
            .await
            .expect("get_namespace_standard");
        assert_eq!(got.as_ref().map(|(s, _)| s.as_str()), Some(std_id.as_str()));
        let removed = store
            .clear_namespace_standard(&ctx, "ns/with/standard")
            .await
            .expect("clear_namespace_standard");
        assert!(removed);
        let after = store
            .get_namespace_standard(&ctx, "ns/with/standard")
            .await
            .expect("get after clear");
        assert!(after.is_none());
    }

    #[tokio::test]
    async fn quota_status_auto_inserts_default_row() {
        let store = fresh_store();
        let q = store
            .quota_status("ai:quota-test")
            .await
            .expect("quota_status");
        assert_eq!(q.agent_id, "ai:quota-test");
    }

    #[tokio::test]
    async fn quota_status_list_returns_inserted_row() {
        let store = fresh_store();
        // Force a row via quota_status, then list.
        let _ = store.quota_status("ai:listed").await.expect("seed");
        let rows = store.quota_status_list().await.expect("quota_status_list");
        assert!(rows.iter().any(|r| r.agent_id == "ai:listed"));
    }

    #[tokio::test]
    async fn verify_link_rejects_missing_filter() {
        let store = fresh_store();
        let filter = VerifyFilter::default();
        let err = store
            .verify_link(filter)
            .await
            .expect_err("verify_link without source/link_id");
        assert!(matches!(err, StoreError::InvalidInput { .. }));
    }

    #[tokio::test]
    async fn verify_link_rejects_malformed_link_id() {
        let store = fresh_store();
        let filter = VerifyFilter {
            link_id: Some("notatriple".to_string()),
            ..Default::default()
        };
        let err = store
            .verify_link(filter)
            .await
            .expect_err("verify_link malformed link_id");
        assert!(matches!(err, StoreError::InvalidInput { .. }));
    }

    #[tokio::test]
    async fn verify_link_resolves_unsigned_link() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let a = test_memory("vl-a", "content for vl a");
        let b = test_memory("vl-b", "content for vl b");
        let a_id = store.store(&ctx, &a).await.expect("a");
        let b_id = store.store(&ctx, &b).await.expect("b");
        let link = MemoryLink {
            source_id: a_id.clone(),
            target_id: b_id.clone(),
            relation: crate::models::MemoryLinkRelation::RelatedTo,
            created_at: chrono::Utc::now().to_rfc3339(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        store.link(&ctx, &link).await.expect("insert link");
        let report = store
            .verify_link(VerifyFilter {
                source_id: Some(a_id.clone()),
                target_id: Some(b_id.clone()),
                link_id: None,
            })
            .await
            .expect("verify_link");
        assert_eq!(report.source_id, a_id);
        assert_eq!(report.target_id, b_id);
        // Unsigned link reports verified=true with signature_present=false.
        assert!(report.verified);
        assert!(!report.signature_present);
        assert_eq!(report.attest_level, "unsigned");
    }

    #[tokio::test]
    async fn verify_link_source_only_resolves_first_outbound() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let a = test_memory("solo-source", "content for solo source");
        let b = test_memory("solo-target", "content for solo target");
        let a_id = store.store(&ctx, &a).await.expect("a");
        let b_id = store.store(&ctx, &b).await.expect("b");
        let link = MemoryLink {
            source_id: a_id.clone(),
            target_id: b_id,
            relation: crate::models::MemoryLinkRelation::Supersedes,
            created_at: chrono::Utc::now().to_rfc3339(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        store.link(&ctx, &link).await.expect("link");
        let report = store
            .verify_link(VerifyFilter {
                source_id: Some(a_id),
                ..Default::default()
            })
            .await
            .expect("source-only verify_link");
        assert!(report.verified);
    }

    #[tokio::test]
    async fn find_paths_returns_empty_for_unknown_endpoints() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let paths = store
            .find_paths(
                &ctx,
                "88888888-8888-8888-8888-888888888888",
                "99999999-9999-9999-9999-999999999999",
                None,
                None,
            )
            .await
            .expect("find_paths");
        assert!(paths.is_empty());
    }

    #[tokio::test]
    async fn notify_creates_inbox_row() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let id = store
            .notify(
                &ctx,
                "ai:notify-target",
                "hello",
                "payload body",
                None,
                None,
                None,
            )
            .await
            .expect("notify");
        let mem = store.get(&ctx, &id).await.expect("get notify");
        assert_eq!(mem.namespace, "_inbox/ai:notify-target");
        assert!(mem.tags.iter().any(|t| t == "notify"));
        let status = store
            .quota_status_ns(&ctx.agent_id, &mem.namespace)
            .await
            .expect("sender quota status");
        assert_eq!(status.current_memories_today, 1);
        assert!(status.current_storage_bytes > 0);
    }

    #[tokio::test]
    async fn notify_refuses_sender_over_quota_without_writing_3358() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let target = "ai:notify-quota-target";
        let namespace = crate::inbox_namespace(target);
        {
            let conn = store.state.lock().await;
            quotas::get_status(&conn, &ctx.agent_id, &namespace).expect("seed quota row");
            conn.execute(
                "UPDATE agent_quotas SET max_memories_per_day = 0
                 WHERE agent_id = ?1 AND namespace = ?2",
                rusqlite::params![ctx.agent_id, namespace],
            )
            .expect("tighten sender quota");
        }

        let err = store
            .notify(
                &ctx,
                target,
                "must be refused",
                "must not reach the inbox",
                None,
                None,
                None,
            )
            .await
            .expect_err("notify over quota must fail closed");

        assert!(matches!(
            err,
            StoreError::QuotaExceeded {
                agent_id,
                namespace: error_namespace,
                ..
            } if agent_id == ctx.agent_id && error_namespace == namespace
        ));
        let conn = store.state.lock().await;
        let inbox_rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE namespace = ?1",
                [&namespace],
                |row| row.get(0),
            )
            .expect("count inbox rows");
        assert_eq!(inbox_rows, 0, "an over-quota notify must not materialise");
    }

    #[tokio::test]
    async fn notify_distinct_recipient_flood_is_bound_per_sender_4359() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("flooder-4359");
        {
            let conn = store.state.lock().await;
            quotas::get_status(&conn, &ctx.agent_id, quotas::NOTIFY_AGGREGATE_NAMESPACE)
                .expect("seed aggregate row");
            conn.execute(
                "UPDATE agent_quotas SET max_memories_per_day = 3
                 WHERE agent_id = ?1 AND namespace = ?2",
                rusqlite::params![ctx.agent_id, quotas::NOTIFY_AGGREGATE_NAMESPACE],
            )
            .expect("tighten aggregate");
        }
        for index in 0..3 {
            store
                .notify(&ctx, &format!("ai:d-{index}"), "t", "p", None, None, None)
                .await
                .expect("under the sender ceiling");
        }
        let err = store
            .notify(&ctx, "ai:d-3", "t", "p", None, None, None)
            .await
            .expect_err("4th distinct recipient refused");
        assert!(matches!(
            err,
            StoreError::QuotaExceeded { ref namespace, .. }
                if namespace == quotas::NOTIFY_AGGREGATE_NAMESPACE
        ));
        let conn = store.state.lock().await;
        let rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE namespace = '_inbox/ai:d-3'",
                [],
                |r| r.get(0),
            )
            .expect("count");
        assert_eq!(rows, 0, "refused notify must not materialise");
        let agg = quotas::peek_status(&conn, &ctx.agent_id, quotas::NOTIFY_AGGREGATE_NAMESPACE)
            .expect("aggregate status");
        assert_eq!(agg.current_memories_today, 3);
    }

    #[tokio::test]
    async fn consolidate_round_trips_two_sources() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        // Seed two memories that the consolidate path will merge.
        let a = test_memory("consolidate-source-a", "content a one two three four");
        let b = test_memory("consolidate-source-b", "content b one two three four");
        let a_id = store.store(&ctx, &a).await.expect("store a");
        let b_id = store.store(&ctx, &b).await.expect("store b");
        // The legacy db::consolidate accepts the call against the live
        // ids and produces a new memory id; the adapter simply forwards.
        let consolidated_id = store
            .consolidate(
                &ctx,
                &[a_id, b_id],
                "merged-title",
                "merged summary content for the consolidator",
                "sal-test",
                &Tier::Mid,
                "consolidate-test",
                "alice",
            )
            .await
            .expect("consolidate two sources");
        // The resulting memory must be retrievable.
        let mem = store
            .get(&ctx, &consolidated_id)
            .await
            .expect("get consolidated");
        assert_eq!(mem.title, "merged-title");
    }

    #[tokio::test]
    async fn begin_transaction_stays_unsupported_1643() {
        // #1643 — the no-op SqliteTransaction placeholder is deleted;
        // pin that begin_transaction fails LOUDLY (Unsupported) until
        // a real implementation lands, so no caller can ever hold a
        // transaction handle that doesn't transact.
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let store = SqliteStore::open(tmp.path()).expect("open");
        let ctx = CallerContext::for_agent("alice");
        let err = match store.begin_transaction(&ctx).await {
            Ok(_) => panic!("begin_transaction must be unsupported"),
            Err(e) => e,
        };
        assert!(
            matches!(err, StoreError::UnsupportedCapability { .. }),
            "got: {err:?}"
        );
    }

    #[tokio::test]
    async fn store_path_accessor_returns_open_path() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let path = tmp.path().to_path_buf();
        let store = SqliteStore::open(&path).expect("open");
        assert_eq!(store.path(), path.as_path());
    }

    #[tokio::test]
    async fn pending_decide_false_when_no_row_matches() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let res = store
            .pending_decide(&ctx, "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", true, "alice")
            .await
            .expect("pending_decide miss");
        assert!(!res, "pending_decide must return false for unknown id");
    }

    #[tokio::test]
    async fn get_pending_returns_none_for_unknown() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let row = store
            .get_pending(&ctx, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
            .await
            .expect("get_pending miss");
        assert!(row.is_none());
    }

    // ===== v0.7.0 ARCH-2 followup (FX-C2-batch3) — trait unit tests ======
    //
    // Each new trait method gets a happy-path test + an empty/edge-case
    // test. Postgres-side parity tests live under the
    // `sqlite_postgres_parity` module gated on
    // `AI_MEMORY_TEST_POSTGRES_URL`.

    #[tokio::test]
    async fn list_namespaces_groups_and_orders_by_count() {
        // FX-C2-batch3 — `list_namespaces` returns `(namespace, count)`
        // rows sorted by count desc with deterministic alphabetic
        // tie-break, mirroring `db::list_namespaces`.
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        for (ns, n) in &[("alpha", 3usize), ("beta", 1usize), ("gamma", 2usize)] {
            for i in 0..*n {
                let mut m =
                    test_memory(&format!("{ns}-{i}"), "content body for the namespace probe");
                m.namespace = (*ns).to_string();
                store.store(&ctx, &m).await.expect("store");
            }
        }
        let rows = store.list_namespaces().await.expect("list_namespaces");
        let alpha = rows.iter().find(|r| r.namespace == "alpha").expect("alpha");
        let beta = rows.iter().find(|r| r.namespace == "beta").expect("beta");
        let gamma = rows.iter().find(|r| r.namespace == "gamma").expect("gamma");
        assert_eq!(alpha.count, 3);
        assert_eq!(beta.count, 1);
        assert_eq!(gamma.count, 2);
        // Densest namespace surfaces first.
        let alpha_pos = rows
            .iter()
            .position(|r| r.namespace == "alpha")
            .expect("alpha pos");
        let beta_pos = rows
            .iter()
            .position(|r| r.namespace == "beta")
            .expect("beta pos");
        assert!(
            alpha_pos < beta_pos,
            "expected alpha (count=3) before beta (count=1)"
        );
    }

    #[tokio::test]
    async fn list_namespaces_empty_store_returns_empty_vec() {
        let store = fresh_store();
        let rows = store
            .list_namespaces()
            .await
            .expect("list_namespaces on empty store");
        assert!(rows.is_empty(), "empty store must yield empty vec");
    }

    #[tokio::test]
    async fn get_taxonomy_assembles_hierarchical_tree() {
        // FX-C2-batch3 — `get_taxonomy` projects a hierarchical tree
        // whose ancestor `subtree_count`s sum every descendant's count.
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        for (ns, n) in &[
            ("alphaone", 1usize),
            ("alphaone/team", 2usize),
            ("alphaone/team/secrets", 1usize),
        ] {
            for i in 0..*n {
                let mut m = test_memory(&format!("{ns}-{i}"), "taxonomy fixture body content");
                m.namespace = (*ns).to_string();
                store.store(&ctx, &m).await.expect("store");
            }
        }
        let tax = store
            .get_taxonomy(Some("alphaone"), 8, 100)
            .await
            .expect("get_taxonomy");
        // 1 (alphaone) + 2 (alphaone/team) + 1 (alphaone/team/secrets) = 4
        assert_eq!(tax.total_count, 4, "total prefix count");
        assert_eq!(tax.tree.namespace, "alphaone");
        assert_eq!(tax.tree.subtree_count, 4);
        assert!(!tax.truncated);
    }

    #[tokio::test]
    async fn get_taxonomy_empty_prefix_yields_empty_total() {
        let store = fresh_store();
        let tax = store
            .get_taxonomy(Some("nonexistent"), 8, 100)
            .await
            .expect("get_taxonomy");
        assert_eq!(tax.total_count, 0);
        assert!(tax.tree.children.is_empty());
    }

    #[tokio::test]
    async fn list_agents_roundtrip_through_register() {
        // FX-C2-batch3 — `list_agents` enumerates the `_agents`
        // namespace and parses the metadata blob into the
        // `AgentRegistration` shape.
        let store = fresh_store();
        let ctx = CallerContext::for_agent("daemon");
        let agent = AgentRegistration {
            agent_id: "ai:tester@host".to_string(),
            agent_type: "test".to_string(),
            capabilities: vec!["recall".to_string(), "store".to_string()],
            registered_at: String::new(),
            last_seen_at: String::new(),
        };
        store
            .register_agent(&ctx, &agent)
            .await
            .expect("register_agent");
        let listed = store
            .list_agents()
            .await
            .expect(crate::mcp::error_text::site::LIST_AGENTS);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].agent_id, "ai:tester@host");
        assert_eq!(listed[0].agent_type, "test");
        assert!(listed[0].capabilities.contains(&"recall".to_string()));
        assert!(!listed[0].registered_at.is_empty());
    }

    #[tokio::test]
    async fn list_agents_empty_store_returns_empty_vec() {
        let store = fresh_store();
        let listed = store
            .list_agents()
            .await
            .expect(crate::mcp::error_text::site::LIST_AGENTS);
        assert!(listed.is_empty());
    }

    #[tokio::test]
    async fn list_pending_actions_filters_by_status() {
        // FX-C2-batch3 — status filter passes through verbatim.
        use crate::models::GovernedAction;
        let store = fresh_store();
        {
            let conn = store.state.lock().await;
            db::queue_pending_action(
                &conn,
                GovernedAction::Store,
                "ns",
                None,
                "alice",
                &serde_json::json!({"title":"t","content":"c"}),
            )
            .expect("queue 1");
            db::queue_pending_action(
                &conn,
                GovernedAction::Store,
                "ns",
                None,
                "bob",
                &serde_json::json!({"title":"t2","content":"c2"}),
            )
            .expect("queue 2");
        }
        let all = store
            .list_pending_actions(None, 100)
            .await
            .expect("list all");
        assert_eq!(all.len(), 2);
        let pending = store
            .list_pending_actions(Some("pending"), 100)
            .await
            .expect("list pending");
        assert_eq!(pending.len(), 2, "both rows start pending");
        let approved = store
            .list_pending_actions(Some("approved"), 100)
            .await
            .expect("list approved");
        assert!(approved.is_empty(), "no approved rows yet");
    }

    #[tokio::test]
    async fn entity_get_by_alias_resolves_canonical_record() {
        // FX-C2-batch3 — `entity_get_by_alias` returns the canonical
        // entity record (entity_id + canonical_name + namespace +
        // alias set).
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        // Stamp the metadata so the entity passes the kind=entity
        // CHECK in `db::entity_get_by_alias`.
        let mut m = test_memory("alphaone-co", "company entity row body fixture");
        m.namespace = "alphaone".to_string();
        m.metadata = serde_json::json!({
            "kind": "entity",
            "agent_id": "alice",
        });
        let id = store.store(&ctx, &m).await.expect("store");
        {
            let conn = store.state.lock().await;
            // SQLite `entity_aliases` table shape is
            // (entity_id, alias, created_at); namespace comes from the
            // JOIN with memories.
            conn.execute(
                "INSERT INTO entity_aliases (entity_id, alias, created_at) VALUES (?1, ?2, ?3)",
                rusqlite::params![&id, "AlphaOne", chrono::Utc::now().to_rfc3339()],
            )
            .expect("insert alias");
        }
        let rec = store
            .entity_get_by_alias("AlphaOne", Some("alphaone"))
            .await
            .expect("entity_get_by_alias");
        let rec = rec.expect("entity must resolve");
        assert_eq!(rec.entity_id, id);
        assert_eq!(rec.canonical_name, "alphaone-co");
        assert_eq!(rec.namespace, "alphaone");
        assert!(rec.aliases.iter().any(|a| a == "AlphaOne"));
    }

    #[tokio::test]
    async fn entity_get_by_alias_returns_none_for_unknown() {
        let store = fresh_store();
        let rec = store
            .entity_get_by_alias("never-registered", None)
            .await
            .expect("entity_get_by_alias miss");
        assert!(rec.is_none());
    }

    #[tokio::test]
    async fn entity_get_by_alias_empty_alias_returns_none() {
        // Empty / whitespace-only alias is rejected at the storage
        // layer — verify the SAL preserves the contract.
        let store = fresh_store();
        let rec = store
            .entity_get_by_alias("   ", None)
            .await
            .expect("entity_get_by_alias whitespace");
        assert!(rec.is_none());
    }

    #[tokio::test]
    async fn health_check_returns_true_on_open_store() {
        let store = fresh_store();
        let ok = store.health_check().await.expect("health_check");
        assert!(ok);
    }

    #[tokio::test]
    async fn stats_projects_full_shape() {
        // FX-C2-batch3 — `stats` projects total, per-tier, per-namespace,
        // expiring_soon, links_count, db_size_bytes for the open store.
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        for i in 0..3 {
            let mut m = test_memory(
                &format!("title-{i}"),
                "stats fixture body content adequate length",
            );
            m.namespace = "alphaone".to_string();
            store.store(&ctx, &m).await.expect("store");
        }
        let s = store.stats().await.expect("stats");
        assert_eq!(s.total, 3);
        // by_namespace must include alphaone with count=3
        let alpha = s
            .by_namespace
            .iter()
            .find(|r| r.namespace == "alphaone")
            .expect("alphaone in stats.by_namespace");
        assert_eq!(alpha.count, 3);
        // db_size_bytes is best-effort — fresh DB is non-zero
        // (rusqlite at least writes the page header).
        assert!(s.db_size_bytes > 0, "expected non-zero db file size");
    }

    // ------------------------------------------------------------------
    // FX-C2 batch-4 — parity tests for the new trait methods.
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn update_embedding_persists_via_set_embedding() {
        // FX-C2-batch4 — `SqliteStore::update_embedding` overrides the
        // default no-op and delegates to `db::set_embedding` so the
        // create.rs:475 embedding write is now SAL-routable.
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let mem = test_memory("with-embed", "embedding-fixture body content");
        let id = store.store(&ctx, &mem).await.expect("store");
        // Use a 4-d vector to keep the test cheap. The dim-mismatch
        // check inside `db::set_embedding` is keyed off the namespace's
        // first established dim, so a fresh store accepts any dim.
        let vec = vec![0.1_f32, 0.2, 0.3, 0.4];
        store
            .update_embedding(
                &ctx,
                &id,
                Some(&vec),
                &crate::embeddings::embedding_space_fingerprint("test-space"),
            )
            .await
            .expect("update_embedding");
        // Verify by re-reading the column. We deliberately read via
        // the lock since the SAL doesn't expose a `get_embedding`
        // surface yet (recall_hybrid is the consumer).
        let conn = store.state.lock().await;
        let blob: Vec<u8> = conn
            .query_row(
                "SELECT embedding FROM memories WHERE id = ?1",
                rusqlite::params![&id],
                |r| r.get(0),
            )
            .expect("read embedding");
        assert!(!blob.is_empty(), "embedding blob should be populated");
    }

    #[tokio::test]
    async fn find_by_title_namespace_resolves_id() {
        // FX-C2-batch4 — `find_by_title_namespace` returns the live
        // row's id when `(title, namespace)` matches.
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let mem = test_memory("conflict-target", "find_by_title body");
        let id = store.store(&ctx, &mem).await.expect("store");
        let found = store
            .find_by_title_namespace(&mem.title, &mem.namespace, None)
            .await
            .expect("find_by_title_namespace");
        assert_eq!(found.as_deref(), Some(id.as_str()));
    }

    #[tokio::test]
    async fn find_by_title_namespace_returns_none_for_unknown() {
        let store = fresh_store();
        let found = store
            .find_by_title_namespace("never-stored", "alphaone", None)
            .await
            .expect("find_by_title_namespace miss");
        assert!(found.is_none());
    }

    #[tokio::test]
    async fn next_versioned_title_first_use_returns_base() {
        // FX-C2-batch4 — on a fresh store the base title is free.
        let store = fresh_store();
        let picked = store
            .next_versioned_title("My Title", "alphaone")
            .await
            .expect("next_versioned_title");
        assert_eq!(picked, "My Title");
    }

    #[tokio::test]
    async fn next_versioned_title_appends_suffix_on_collision() {
        // FX-C2-batch4 — when the base title is taken, append `(2)`.
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let mut mem = test_memory("dup-title", "versioned body content");
        mem.namespace = "alphaone".to_string();
        store.store(&ctx, &mem).await.expect("store");
        let picked = store
            .next_versioned_title("dup-title", "alphaone")
            .await
            .expect("next_versioned_title");
        assert_eq!(picked, "dup-title (2)");
    }

    #[tokio::test]
    async fn find_contradictions_returns_fts_matches() {
        // FX-C2-batch4 — `find_contradictions` returns FTS-similar
        // candidates in the same namespace.
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let mut a = test_memory("rust language semantics", "rust language safety guarantees");
        a.namespace = "alphaone".to_string();
        let mut b = test_memory(
            "completely unrelated cookbook",
            "fish stew recipe and instructions",
        );
        b.namespace = "alphaone".to_string();
        store.store(&ctx, &a).await.expect("store a");
        store.store(&ctx, &b).await.expect("store b");
        let hits = store
            .find_contradictions("rust language", "alphaone")
            .await
            .expect("find_contradictions");
        // The FTS5 match query must surface the "rust language" memory;
        // the recipe row should NOT trigger an FTS hit.
        assert!(
            hits.iter().any(|m| m.title.contains("rust language")),
            "FTS match should surface the rust-language row"
        );
        assert!(
            !hits.iter().any(|m| m.title.contains("cookbook")),
            "unrelated row must not appear"
        );
    }

    #[tokio::test]
    async fn invalidate_link_marks_found_with_previous_value() {
        // FX-C2-batch4 — `invalidate_link` sets `valid_until` on the
        // matching `(source, target, relation)` triple and surfaces
        // `previous_valid_until` (None on first invalidation).
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let src = test_memory("src-row", "source memory body content");
        let dst = test_memory("dst-row", "destination memory body content");
        let src_id = store.store(&ctx, &src).await.expect("store src");
        let dst_id = store.store(&ctx, &dst).await.expect("store dst");
        let link = crate::models::MemoryLink {
            source_id: src_id.clone(),
            target_id: dst_id.clone(),
            relation: crate::models::MemoryLinkRelation::RelatedTo,
            created_at: chrono::Utc::now().to_rfc3339(),
            signature: None,
            observed_by: None,
            valid_from: None,
            valid_until: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        store.link(&ctx, &link).await.expect("create link");
        let row = store
            .invalidate_link(
                &src_id,
                &dst_id,
                "related_to",
                Some("2030-01-01T00:00:00Z"),
                None,
            )
            .await
            .expect("invalidate_link");
        assert!(row.found, "link must be marked found");
        assert_eq!(row.valid_until, "2030-01-01T00:00:00Z");
        assert!(row.previous_valid_until.is_none(), "no prior invalidation");
    }

    #[tokio::test]
    async fn invalidate_link_returns_not_found_for_unknown_triple() {
        // FX-C2-batch4 — non-existent triple surfaces `found = false`,
        // not an error.
        let store = fresh_store();
        let row = store
            .invalidate_link("nope-src", "nope-dst", "related_to", None, None)
            .await
            .expect("invalidate_link miss");
        assert!(!row.found);
        assert!(row.valid_until.is_empty());
    }

    #[tokio::test]
    async fn check_duplicate_with_text_exact_content_hash_short_circuits() {
        // FX-C2-batch4 — phase 1 SHA-256 short-circuit returns
        // `similarity=1.0` when `format!("{title} {content}")` is
        // byte-equal to an existing row's text.
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let mut mem = test_memory("dup-test-title", "dup-test body content");
        mem.namespace = "alphaone".to_string();
        store.store(&ctx, &mem).await.expect("store");
        let query_text = format!("{} {}", mem.title, mem.content);
        // Empty embedding is fine — phase 1 (hash) doesn't need it.
        let check = store
            .check_duplicate_with_text(&[], &query_text, Some("alphaone"), 0.8)
            .await
            .expect("check_duplicate_with_text");
        assert!(check.is_duplicate);
        let n = check.nearest.expect("nearest must be populated on dup");
        assert!((n.similarity - 1.0).abs() < f32::EPSILON);
    }

    #[tokio::test]
    async fn check_duplicate_with_text_no_match_returns_false() {
        // FX-C2-batch4 — empty candidate pool surfaces non-dup with
        // candidates_scanned=0.
        let store = fresh_store();
        let check = store
            .check_duplicate_with_text(&[], "no-match text", Some("alphaone"), 0.8)
            .await
            .expect("check_duplicate_with_text empty");
        assert!(!check.is_duplicate);
        assert_eq!(check.candidates_scanned, 0);
    }

    // ------------------------------------------------------------------
    // FX-C2-batch5 — parity tests for the final 6 trait methods.
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn fx_c2_batch5_decide_pending_action_alias_matches_pending_decide() {
        // The `decide_pending_action` trait method is a nominal alias
        // for `pending_decide`; the two surfaces must produce
        // identical results.
        use crate::models::GovernedAction;
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let pid = {
            let conn = store.state.lock().await;
            db::queue_pending_action(
                &conn,
                GovernedAction::Store,
                "ns-decide-alias",
                None,
                "alice",
                &serde_json::json!({"title":"t","content":"c"}),
            )
            .expect("queue")
        };
        let result = store
            .decide_pending_action(&ctx, &pid, true, "alice")
            .await
            .expect("decide_pending_action");
        assert!(result, "first decide must transition the row");
        let second = store
            .decide_pending_action(&ctx, &pid, true, "alice")
            .await
            .expect("decide_pending_action second");
        assert!(!second, "already-decided rows must be no-op");
    }

    #[tokio::test]
    async fn fx_c2_batch5_approve_with_approver_type_matches_governance_path() {
        // The `approve_with_approver_type` trait method is a nominal
        // alias for `governance_approve_with_consensus`; under Human
        // approver_type the result is identical.
        use crate::models::GovernedAction;
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let pid = {
            let conn = store.state.lock().await;
            let pid = db::queue_pending_action(
                &conn,
                GovernedAction::Store,
                "ns-approve-alias",
                None,
                "alice",
                &serde_json::json!({"title":"t","content":"c"}),
            )
            .expect("queue");
            // #1787 — the Human arm now gates under the multi-tenant opt-in
            // (reject self-approval + require a registered approver). Register
            // the (non-requester) approver so this test is deterministic
            // regardless of a leaked AI_MEMORY_AGENT_ID from a concurrent test.
            db::register_agent(&conn, "approver", "ai:generic", &[]).ok();
            pid
        };
        let outcome = store
            .approve_with_approver_type(&ctx, &pid, "approver")
            .await
            .expect("approve_with_approver_type");
        assert!(matches!(outcome, crate::store::ApproveOutcome::Approved));
    }

    // =================================================================
    // v1.0.0 #3448 — SAL port of the #3388 approver-gated reject.
    //
    // The store trait surface is the multi-tenant daemon, so the gate is
    // UNCONDITIONAL here (`ApproveSurface::Http`), exactly as the
    // `approve_with_approver_type` override above. These pin sqlite's half
    // of the backend parity the postgres suite
    // (`tests/reject_approver_gate_3448_pg.rs`) pins for the other half.
    // =================================================================

    /// #3448 DENIED — the requester may not veto their own action through the
    /// store surface, exactly as `approve_with_approver_type` refuses them.
    #[tokio::test]
    async fn reject_with_approver_type_refuses_requester_self_veto_3448() {
        use crate::models::GovernedAction;
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice3448");
        let pid = {
            let conn = store.state.lock().await;
            let pid = db::queue_pending_action(
                &conn,
                GovernedAction::Store,
                "ns-reject-self-3448",
                None,
                "alice3448",
                &serde_json::json!({"title":"t","content":"c"}),
            )
            .expect("queue");
            // Registered, so only the separation-of-duties rule can refuse.
            db::register_agent(&conn, "alice3448", "ai:generic", &[]).ok();
            pid
        };
        let outcome = store
            .reject_with_approver_type(&ctx, &pid, "alice3448")
            .await
            .expect("reject_with_approver_type");
        match outcome {
            crate::store::RejectOutcome::Refused(reason) => assert!(
                reason.contains("self-approval"),
                "expected the self-veto refusal, got: {reason}"
            ),
            other => panic!("expected Refused, got {other:?}"),
        }
        let conn = store.state.lock().await;
        let pa = db::get_pending_action(&conn, &pid)
            .expect("read")
            .expect("row present");
        assert_eq!(pa.status, "pending", "a refused veto must not decide");
        assert!(pa.decided_by.is_none(), "no decider may be recorded");
    }

    /// #3448 DENIED — an unregistered non-requester may not veto.
    #[tokio::test]
    async fn reject_with_approver_type_refuses_unregistered_approver_3448() {
        use crate::models::GovernedAction;
        let store = fresh_store();
        let ctx = CallerContext::for_agent("mallory3448");
        let pid = {
            let conn = store.state.lock().await;
            db::queue_pending_action(
                &conn,
                GovernedAction::Store,
                "ns-reject-unreg-3448",
                None,
                "alice3448",
                &serde_json::json!({"title":"t","content":"c"}),
            )
            .expect("queue")
        };
        let outcome = store
            .reject_with_approver_type(&ctx, &pid, "mallory3448")
            .await
            .expect("reject_with_approver_type");
        match outcome {
            crate::store::RejectOutcome::Refused(reason) => assert!(
                reason.contains("is not a registered agent"),
                "expected the unregistered-approver refusal, got: {reason}"
            ),
            other => panic!("expected Refused, got {other:?}"),
        }
        let conn = store.state.lock().await;
        let pa = db::get_pending_action(&conn, &pid)
            .expect("read")
            .expect("row present");
        assert_eq!(pa.status, "pending", "a refused veto must not decide");
    }

    /// #3448 ALLOWED — a registered non-requester approver still vetoes, and
    /// an absent id stays a `NotFound` no-op rather than becoming a refusal.
    #[tokio::test]
    async fn reject_with_approver_type_allows_registered_approver_3448() {
        use crate::models::GovernedAction;
        let store = fresh_store();
        let ctx = CallerContext::for_agent("bob3448");
        let pid = {
            let conn = store.state.lock().await;
            let pid = db::queue_pending_action(
                &conn,
                GovernedAction::Store,
                "ns-reject-ok-3448",
                None,
                "alice3448",
                &serde_json::json!({"title":"t","content":"c"}),
            )
            .expect("queue");
            db::register_agent(&conn, "bob3448", "ai:generic", &[]).ok();
            pid
        };
        let outcome = store
            .reject_with_approver_type(&ctx, &pid, "bob3448")
            .await
            .expect("reject_with_approver_type");
        assert_eq!(outcome, crate::store::RejectOutcome::Rejected);
        {
            let conn = store.state.lock().await;
            let pa = db::get_pending_action(&conn, &pid)
                .expect("read")
                .expect("row present");
            assert_eq!(pa.status, "rejected");
            assert_eq!(pa.decided_by.as_deref(), Some("bob3448"));
        }
        // Second call: already decided collapses to NotFound (the handlers'
        // existing 404 envelope), never to a refusal.
        let repeat = store
            .reject_with_approver_type(&ctx, &pid, "bob3448")
            .await
            .expect("reject_with_approver_type second");
        assert_eq!(repeat, crate::store::RejectOutcome::NotFound);
    }

    #[tokio::test]
    async fn fx_c2_batch5_execute_pending_action_sqlite_override() {
        // Before FX-C2-batch5 the SqliteStore relied on the trait
        // default (UnsupportedCapability); this test pins the new
        // override.
        use crate::models::GovernedAction;
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let memory_payload = serde_json::to_value(test_memory("fx-c2-b5-exec", "executed payload"))
            .expect("serialize memory");
        let pid = {
            let conn = store.state.lock().await;
            let pid = db::queue_pending_action(
                &conn,
                GovernedAction::Store,
                "alphaone",
                None,
                "alice",
                &memory_payload,
            )
            .expect("queue");
            // #1787 — register a non-requester approver ("alice" is the
            // requester here) so the Human-arm opt-in gate (reject self-approval
            // + require a registered approver) cannot reject this approval under
            // a leaked AI_MEMORY_AGENT_ID from a concurrent test.
            db::register_agent(&conn, "approver", "ai:generic", &[]).ok();
            // #1796 — Http surface enforces unconditionally; a registered
            // non-requester approver ("approver" != requester "alice") approves
            // deterministically regardless of any leaked AI_MEMORY_AGENT_ID.
            db::approve_with_approver_type(&conn, &pid, "approver", db::ApproveSurface::Http)
                .expect("approve");
            pid
        };
        let executed = store
            .execute_pending_action(&ctx, &pid)
            .await
            .expect("execute_pending_action");
        // Store action returns the resulting memory id.
        assert!(executed.is_some(), "store action must return a memory id");
    }

    #[tokio::test]
    async fn fx_c2_batch5_kg_query_returns_outbound_neighbors() {
        // Insert a source memory + a target + a related_to link; the
        // trait method must surface the neighbor through the CTE
        // traversal.
        use crate::models::{MemoryLink, MemoryLinkRelation};
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let src = store
            .store(&ctx, &test_memory("kg-src", "source body"))
            .await
            .expect("src");
        let dst = store
            .store(&ctx, &test_memory("kg-dst", "target body"))
            .await
            .expect("dst");
        let now = chrono::Utc::now().to_rfc3339();
        let link = MemoryLink {
            source_id: src.clone(),
            target_id: dst.clone(),
            relation: MemoryLinkRelation::RelatedTo,
            created_at: now.clone(),
            valid_from: Some(now.clone()),
            valid_until: None,
            observed_by: Some("alice".to_string()),
            attest_level: Some("unsigned".to_string()),
            signature: None,
            source_cid: None,
            target_cid: None,
        };
        store.link(&ctx, &link).await.expect("link");
        let rows = store.kg_query(&src, 2, false).await.expect("kg_query");
        assert_eq!(rows.len(), 1, "exactly one neighbor expected");
        assert_eq!(rows[0].target_id, dst);
        assert_eq!(rows[0].depth, 1);
    }

    #[tokio::test]
    async fn fx_c2_batch5_kg_timeline_orders_by_valid_from() {
        // Two outbound assertions with explicit valid_from; the
        // timeline must surface them in ASC order. We write the
        // memory_links rows directly so we can pin valid_from
        // explicitly (the `link` trait method does not surface a
        // valid_from override).
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let src = store
            .store(&ctx, &test_memory("tl-src", "tl source body"))
            .await
            .expect("src");
        let dst_old = store
            .store(&ctx, &test_memory("tl-dst-old", "tl old body"))
            .await
            .expect("dst-old");
        let dst_new = store
            .store(&ctx, &test_memory("tl-dst-new", "tl new body"))
            .await
            .expect("dst-new");
        {
            let conn = store.state.lock().await;
            conn.execute(
                "INSERT INTO memory_links \
                 (source_id, target_id, relation, created_at, valid_from, attest_level) \
                 VALUES (?1, ?2, 'related_to', ?3, ?4, 'unsigned')",
                rusqlite::params![
                    &src,
                    &dst_new,
                    "2030-01-02T00:00:01Z",
                    "2030-01-02T00:00:00Z"
                ],
            )
            .expect("insert new link");
            conn.execute(
                "INSERT INTO memory_links \
                 (source_id, target_id, relation, created_at, valid_from, attest_level) \
                 VALUES (?1, ?2, 'related_to', ?3, ?4, 'unsigned')",
                rusqlite::params![
                    &src,
                    &dst_old,
                    "2030-01-01T00:00:01Z",
                    "2030-01-01T00:00:00Z"
                ],
            )
            .expect("insert old link");
        }
        let events = store
            .kg_timeline(&src, None, None, None)
            .await
            .expect("kg_timeline");
        assert_eq!(events.len(), 2, "two timeline events expected");
        assert_eq!(events[0].target_id, dst_old, "older event first");
        assert_eq!(events[1].target_id, dst_new, "newer event second");
    }

    #[tokio::test]
    async fn fx_c2_batch5_entity_register_creates_new_entity() {
        // Idempotent registration creates a new row on first call.
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let reg = store
            .entity_register(
                &ctx,
                "Acme Corp",
                "alphaone-test",
                &["ACME".to_string(), "acme-corp".to_string()],
                &serde_json::json!({"website":"https://acme.example"}),
                Some("alice"),
            )
            .await
            .expect("entity_register");
        assert!(reg.created, "first registration must create the entity row");
        assert_eq!(reg.canonical_name, "Acme Corp");
        assert_eq!(reg.namespace, "alphaone-test");
        assert!(reg.aliases.iter().any(|a| a == "ACME"));
    }

    #[tokio::test]
    async fn fx_c2_batch5_entity_register_unions_aliases_on_reregister() {
        // Second call with new aliases merges into the existing row.
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        store
            .entity_register(
                &ctx,
                "BetaCo",
                "alphaone-test",
                &["beta".to_string()],
                &serde_json::json!({}),
                Some("alice"),
            )
            .await
            .expect("first");
        let reg = store
            .entity_register(
                &ctx,
                "BetaCo",
                "alphaone-test",
                &["BETA-CORP".to_string()],
                &serde_json::json!({}),
                Some("alice"),
            )
            .await
            .expect("reregister");
        assert!(!reg.created, "re-registration must NOT create a new row");
        assert!(reg.aliases.iter().any(|a| a == "beta"));
        assert!(reg.aliases.iter().any(|a| a == "BETA-CORP"));
    }

    #[tokio::test]
    async fn fx_c2_batch5_list_archived_returns_archived_rows() {
        // Insert + archive a memory; list_archived must surface it.
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let id = store
            .store(&ctx, &test_memory("archived-row", "to be archived"))
            .await
            .expect("store");
        // Forget with archive=true so the row lands on archived_memories.
        let archived = store
            .forget(&ctx, Some("sal-test"), None, None, true)
            .await
            .expect("forget");
        assert!(archived > 0, "forget must archive at least one row");
        let listed = store
            .list_archived(Some("sal-test"), 100, 0)
            .await
            .expect("list_archived");
        assert_eq!(listed.len(), 1, "one archived row expected");
        let row = &listed[0];
        assert_eq!(
            row.get("id").and_then(|v| v.as_str()),
            Some(id.as_str()),
            "archived row id must match"
        );
    }

    #[tokio::test]
    async fn fx_c2_batch5_list_archived_namespace_filter_excludes_other_tenants() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let mut m = test_memory("ns-a-row", "body");
        m.namespace = "tenant-a".to_string();
        store.store(&ctx, &m).await.expect("store-a");
        let mut m2 = test_memory("ns-b-row", "body");
        m2.namespace = "tenant-b".to_string();
        store.store(&ctx, &m2).await.expect("store-b");
        store
            .forget(&ctx, Some("tenant-a"), None, None, true)
            .await
            .expect("forget-a");
        store
            .forget(&ctx, Some("tenant-b"), None, None, true)
            .await
            .expect("forget-b");
        let tenant_a = store
            .list_archived(Some("tenant-a"), 100, 0)
            .await
            .expect("list a");
        assert_eq!(tenant_a.len(), 1);
        assert_eq!(
            tenant_a[0].get("namespace").and_then(|v| v.as_str()),
            Some("tenant-a")
        );
        let global = store.list_archived(None, 100, 0).await.expect("list all");
        assert_eq!(global.len(), 2, "global list must surface both tenants");
    }

    #[test]
    fn phase2_run_write_op_ok_err_panic_and_open_tx_rollback() {
        let mut conn = crate::db::open(std::path::Path::new(":memory:")).expect("open mem");
        let val = run_write_op(&mut conn, |_| Ok(7_u32)).expect("ok write");
        assert_eq!(val, 7);

        let err = run_write_op::<()>(&mut conn, |_| {
            Err(StoreError::NotFound {
                id: "missing".to_string(),
            })
        })
        .unwrap_err();
        assert!(matches!(err, StoreError::NotFound { .. }));

        let str_panic = run_write_op::<()>(&mut conn, |_| panic!("boom-str")).unwrap_err();
        assert!(str_panic.to_string().contains("boom-str"), "{str_panic}");
        assert!(conn.is_autocommit());

        let owned_panic =
            run_write_op::<()>(&mut conn, |_| panic!("{}", "boom-owned")).unwrap_err();
        assert!(
            owned_panic.to_string().contains("boom-owned"),
            "{owned_panic}"
        );

        let non_str_panic =
            run_write_op::<()>(&mut conn, |_| std::panic::panic_any(42_usize)).unwrap_err();
        assert!(
            non_str_panic.to_string().contains("non-string panic"),
            "{non_str_panic}"
        );

        let leaked_tx = run_write_op(&mut conn, |c| {
            c.execute_batch("BEGIN IMMEDIATE").map_err(box_err)?;
            Ok(())
        })
        .unwrap_err();
        assert!(
            leaked_tx.to_string().contains("open transaction"),
            "{leaked_tx}"
        );
        assert!(
            conn.is_autocommit(),
            "run_write_op must sweep open transaction back to autocommit"
        );
    }

    #[test]
    fn phase2_run_read_op_ok_err_and_panics() {
        assert_eq!(run_read_op(|| Ok(9_u32)).expect("ok read"), 9);
        assert!(matches!(
            run_read_op::<()>(|| Err(StoreError::NotFound {
                id: "missing".to_string(),
            })),
            Err(StoreError::NotFound { .. })
        ));
        let p1 = run_read_op::<()>(|| panic!("read-boom")).unwrap_err();
        assert!(p1.to_string().contains("read-boom"), "{p1}");
        let p2 = run_read_op::<()>(|| panic!("{}", "read-owned")).unwrap_err();
        assert!(p2.to_string().contains("read-owned"), "{p2}");
        let p3 = run_read_op::<()>(|| std::panic::panic_any(7_u32)).unwrap_err();
        assert!(p3.to_string().contains("non-string panic"), "{p3}");
    }

    #[tokio::test]
    async fn phase2_map_worker_join_covers_ok_err_panic_and_abort() {
        let ok = map_worker_join(Ok(Ok(11_u32)), "write").expect("ok");
        assert_eq!(ok, 11);
        assert!(matches!(
            map_worker_join::<()>(
                Ok(Err(StoreError::NotFound {
                    id: "missing".to_string(),
                })),
                "read",
            ),
            Err(StoreError::NotFound { .. })
        ));

        let panicked: Result<StoreResult<()>, tokio::task::JoinError> = tokio::spawn(async {
            panic!("join-boom");
        })
        .await;
        let err = map_worker_join(panicked, "write").unwrap_err();
        assert!(
            err.to_string().contains("sqlite write worker join error"),
            "{err}"
        );

        let handle = tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            Ok::<(), StoreError>(())
        });
        handle.abort();
        let aborted = handle.await;
        let abort_err = map_worker_join(aborted, "read").unwrap_err();
        assert!(
            abort_err
                .to_string()
                .contains("sqlite read worker join error"),
            "{abort_err}"
        );
    }

    #[tokio::test]
    async fn phase2_sqlite_store_pool_helpers_and_read_only_open() {
        assert!(SqliteStore::is_in_memory(std::path::Path::new("")));
        assert!(SqliteStore::is_in_memory(std::path::Path::new(":memory:")));
        assert!(SqliteStore::is_in_memory(std::path::Path::new(
            "file:memdb1?mode=memory"
        )));
        assert!(SqliteStore::is_in_memory(std::path::Path::new(
            "file::memory:?cache=shared"
        )));
        assert!(!SqliteStore::is_in_memory(std::path::Path::new(
            "regular.db"
        )));

        assert!(SqliteStore::open_read_pool(std::path::Path::new(":memory:")).is_none());
        let missing = std::path::PathBuf::from("nonexistent-dir-10749/missing.db");
        assert!(SqliteStore::open_read_pool(&missing).is_none());
        assert!(SqliteStore::open_existing_read_only(&missing).is_err());

        let mem_store = SqliteStore::open(":memory:").expect("open mem");
        assert_eq!(mem_store.read_pool_size(), 0);
        assert_eq!(mem_store.path(), std::path::Path::new(":memory:"));

        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let store = SqliteStore::open(tmp.path()).expect("open file store");
        assert!(
            store.read_pool_size() > 0,
            "file-backed store must open WAL read pool"
        );
        assert_eq!(store.path(), tmp.path());

        let ctx = CallerContext::for_agent("alice");
        let id = store
            .store(&ctx, &test_memory("ro-title", "ro-body"))
            .await
            .expect("store row");

        let ro = SqliteStore::open_existing_read_only(tmp.path()).expect("open read-only");
        assert_eq!(ro.read_pool_size(), 0);
        assert_eq!(ro.path(), tmp.path());
        let fetched = ro.get(&ctx, &id).await.expect("ro get");
        assert_eq!(fetched.title, "ro-title");
    }

    #[tokio::test]
    async fn phase2_with_write_and_with_read_cover_wal_pool_and_memory_fallback() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let file_store = SqliteStore::open(tmp.path()).expect("open file");
        let mem_store = SqliteStore::open(":memory:").expect("open mem");

        for store in [&file_store, &mem_store] {
            let v = store.with_write(|_| Ok(1_u32)).await.expect("write ok");
            assert_eq!(v, 1);
            assert!(matches!(
                store
                    .with_write::<(), _>(|_| Err(StoreError::NotFound {
                        id: "missing".to_string(),
                    }))
                    .await,
                Err(StoreError::NotFound { .. })
            ));
            let wp = store
                .with_write::<(), _>(|_| panic!("with-write-panic"))
                .await
                .unwrap_err();
            assert!(wp.to_string().contains("with-write-panic"), "{wp}");
            let wl = store
                .with_write(|c| {
                    c.execute_batch("BEGIN IMMEDIATE").map_err(box_err)?;
                    Ok(())
                })
                .await
                .unwrap_err();
            assert!(wl.to_string().contains("open transaction"), "{wl}");
            // Subsequent write still succeeds cleanly after panic and rollback.
            assert_eq!(store.with_write(|_| Ok(2_u32)).await.expect("post-heal"), 2);

            let rv = store.with_read(|_| Ok(3_u32)).await.expect("read ok");
            assert_eq!(rv, 3);
            assert!(matches!(
                store
                    .with_read::<(), _>(|_| Err(StoreError::NotFound {
                        id: "missing".to_string(),
                    }))
                    .await,
                Err(StoreError::NotFound { .. })
            ));
            let rp = store
                .with_read::<(), _>(|_| panic!("with-read-panic"))
                .await
                .unwrap_err();
            assert!(rp.to_string().contains("with-read-panic"), "{rp}");
        }
    }

    #[tokio::test]
    async fn phase2_with_write_auth_bridges_allow_deny_and_contain_panics() {
        let store = SqliteStore::open(":memory:").expect("open mem");

        let allowed = store
            .with_write_ns_auth(&|ns| ns == "allowed-ns", |_conn, auth| {
                Ok(auth("allowed-ns"))
            })
            .await
            .expect("ns auth allow");
        assert!(allowed);

        let denied = store
            .with_write_ns_auth(&|ns| ns == "allowed-ns", |_conn, auth| Ok(auth("other-ns")))
            .await
            .expect("ns auth deny");
        assert!(!denied);

        let ns_panic = store
            .with_write_ns_auth::<(), _>(&|_| true, |_conn, _auth| panic!("ns-auth-panic"))
            .await
            .unwrap_err();
        assert!(ns_panic.to_string().contains("ns-auth-panic"), "{ns_panic}");

        let by_id_ok = store
            .with_write_by_id_auth(&|id, ns| id == "m-1" && ns == "ns-1", |_conn, auth| {
                Ok((auth("m-1", "ns-1"), auth("m-2", "ns-1")))
            })
            .await
            .expect("by-id auth");
        assert_eq!(by_id_ok, (true, false));

        let by_id_panic = store
            .with_write_by_id_auth::<(), _>(&|_, _| true, |_conn, _auth| panic!("by-id-auth-panic"))
            .await
            .unwrap_err();
        assert!(
            by_id_panic.to_string().contains("by-id-auth-panic"),
            "{by_id_panic}"
        );
    }

    #[tokio::test]
    async fn phase2_with_vector_index_recall_hybrid_covers_allowlist_unfiltered_and_none() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let base_store = SqliteStore::open(tmp.path()).expect("open file");
        let ctx = CallerContext::for_agent("alice");
        let mut m = test_memory("vec-title", "vector searchable content");
        m.namespace = "vec-ns".to_string();
        let emb = vec![1.0_f32, 0.0, 0.0, 0.0];
        let id = base_store.store(&ctx, &m).await.expect("store row");
        base_store
            .update_embedding(&ctx, &id, Some(&emb), "test-space:4")
            .await
            .expect("update_embedding");

        // SharedVectorIndex(None) falls back to linear scan cleanly.
        let none_vi: SharedVectorIndex = Arc::new(Mutex::new(None));
        let none_store = SqliteStore::open(tmp.path())
            .expect("reopen")
            .with_vector_index(none_vi);
        let filter_ns = Filter {
            namespace: Some("vec-ns".to_string()),
            limit: 5,
            ..Filter::default()
        };
        let hits_none = none_store
            .recall_hybrid(&ctx, "unrelated-fts-query", Some(&emb), &filter_ns)
            .await
            .expect("recall with None vi");
        assert!(hits_none.iter().any(|(row, _)| row.id == id));

        // SharedVectorIndex(Some(idx)) with namespace allowlist + unfiltered + bypass.
        let idx = crate::hnsw::VectorIndex::build(vec![(id.clone(), emb.clone())]);
        let some_vi: SharedVectorIndex = Arc::new(Mutex::new(Some(Box::new(idx))));
        let wired = SqliteStore::open(tmp.path())
            .expect("reopen wired")
            .with_vector_index(some_vi);
        let hits_ns = wired
            .recall_hybrid(&ctx, "unrelated-fts-query", Some(&emb), &filter_ns)
            .await
            .expect("recall wired ns");
        assert!(hits_ns.iter().any(|(row, _)| row.id == id));

        let mut bypass_ctx = CallerContext::for_agent("admin");
        bypass_ctx.bypass_visibility = true;
        let filter_all = Filter {
            namespace: None,
            limit: 0,
            ..Filter::default()
        };
        let hits_all = wired
            .recall_hybrid(&bypass_ctx, "unrelated-fts-query", Some(&emb), &filter_all)
            .await
            .expect("recall wired unfiltered");
        assert!(hits_all.iter().any(|(row, _)| row.id == id));

        // Capabilities + get_any sanity on file-backed WAL pool.
        let caps = wired.capabilities();
        assert!(caps.contains(Capabilities::FULLTEXT));
        let fetched_any = wired.get_any(&id).await.expect("get_any");
        assert!(fetched_any.is_some());
    }

    #[tokio::test]
    async fn phase2_sqlite_store_sal_read_and_write_wrappers() {
        let store = SqliteStore::open(":memory:").expect("open mem");
        let ctx = CallerContext::for_agent("alice");
        let older = (chrono::Utc::now() - chrono::Duration::seconds(10)).to_rfc3339();
        let newer = chrono::Utc::now().to_rfc3339();

        let mut src = test_memory("sal-src", "source memory body");
        src.created_at = newer.clone();
        src.updated_at = newer;
        let mut dst = test_memory("sal-dst", "target memory body");
        dst.metadata = serde_json::json!({"agent_id": "alice", "scope": "collective"});
        dst.created_at = older.clone();
        dst.updated_at = older;
        let dst_id = store.store(&ctx, &dst).await.expect("store dst");
        let src_id = store.store(&ctx, &src).await.expect("store src");

        let link = MemoryLink {
            source_id: src_id.clone(),
            target_id: dst_id.clone(),
            relation: crate::models::MemoryLinkRelation::ReflectsOn,
            created_at: chrono::Utc::now().to_rfc3339(),
            signature: None,
            observed_by: Some("alice".to_string()),
            valid_from: None,
            valid_until: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        store.link(&ctx, &link).await.expect("link reflects_on");
        let outbound = store
            .list_outbound_reflects_on(&src_id)
            .await
            .expect("list_outbound_reflects_on");
        assert_eq!(outbound.len(), 1);
        assert_eq!(outbound[0].target_id, dst_id);

        assert!(
            store
                .fetch_transcript_content("missing-transcript-id")
                .await
                .expect("fetch_transcript_content")
                .is_none()
        );

        let nonce_key =
            crate::identity::replay::NonceClaimKey::for_unverified_peer("peer-a", "nonce-10749")
                .expect("nonce key");
        let first_claim = store
            .federation_nonce_claim(&nonce_key)
            .await
            .expect("first nonce claim");
        assert_eq!(first_claim, crate::identity::replay::NonceClaim::Claimed);
        let dup_claim = store
            .federation_nonce_claim(&nonce_key)
            .await
            .expect("dup nonce claim");
        assert_eq!(
            dup_claim,
            crate::identity::replay::NonceClaim::AlreadyClaimed
        );

        assert!(matches!(
            store.list_memories_after_seq(-1, 10).await,
            Err(StoreError::InvalidInput { .. })
        ));
        let page = store
            .list_memories_after_seq(0, 10)
            .await
            .expect("list_memories_after_seq");
        assert!(page.memories.len() >= 2);

        let _anc = store
            .namespace_governing_ancestor("sal-test/child")
            .await
            .expect("namespace_governing_ancestor");

        let nss = store
            .forget_distinct_namespaces(Some("sal"), Some(&Tier::Mid))
            .await
            .expect("forget_distinct_namespaces");
        assert!(nss.contains(&"sal-test".to_string()));

        assert!(
            store
                .action_list(&ctx, Some("sal-test"), None, 10)
                .await
                .expect("action_list")
                .is_empty()
        );
        assert!(
            store
                .signal_thread(&ctx, "corr-none")
                .await
                .expect("signal_thread")
                .is_empty()
        );
        assert!(
            store
                .checkpoint_list(&ctx, "sal-test", None, 10)
                .await
                .expect("checkpoint_list")
                .is_empty()
        );
        assert!(
            store
                .checkpoint_query(&ctx, "sal-test", None, None, 10)
                .await
                .expect("checkpoint_query")
                .is_empty()
        );
        assert!(
            store
                .routine_run_get(&ctx, "run-none")
                .await
                .expect("routine_run_get")
                .is_none()
        );
        assert!(
            store
                .routine_runs_for(&ctx, "routine-none", 10)
                .await
                .expect("routine_runs_for")
                .is_empty()
        );

        let _decontam = store
            .decontaminate_subtree(&ctx, &src_id, 4, true, None)
            .await
            .expect("decontaminate_subtree dry-run");
        let _rewind = store
            .swarm_rewind_with_auto_freeze(&ctx, &src_id, 4, "all", &[], false, true)
            .await
            .expect("swarm_rewind_with_auto_freeze dry-run");

        let corr = store
            .corroborate_memory(
                &ctx,
                &crate::corroboration::CorroborateInput {
                    memory_id: dst_id.clone(),
                    writer_id: "bob".to_string(),
                    model_family: Some("claude".to_string()),
                    evidence: Some("verified".to_string()),
                    source_memory_id: None,
                    operator_endorsed: false,
                },
                crate::corroboration::ResolvedCorroborationConfig::default(),
            )
            .await
            .expect("corroborate_memory");
        assert_eq!(corr.memory_id, dst_id);
    }
}
