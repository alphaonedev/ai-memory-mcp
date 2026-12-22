// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;
use tokio::sync::Mutex;

use crate::config::ResolvedTtl;

/// v0.7.0 PERF-1 (FX-3) — `spawn_blocking` helper for HTTP handler DB I/O.
///
/// Wraps a synchronous `rusqlite` operation in `tokio::task::spawn_blocking`
/// so it runs on the blocking pool instead of pinning a tokio worker thread.
/// Pre-fix every HTTP handler held the `tokio::sync::Mutex` AND executed
/// synchronous `rusqlite` calls (FTS5 scans, multi-row UPDATEs on touch,
/// trigger fires) on the tokio worker that picked up the request. With
/// the default multi-threaded runtime (`#tokio = ncpu`), N concurrent
/// recalls serialised completely on the single-connection mutex AND stole
/// worker slots from non-DB tasks (federation receive, webhook dispatch,
/// metrics scrape). p99 floor under N concurrent recalls was
/// `N × wall_time(FTS+touch)` rather than `max(wall_time)`.
///
/// Helper contract:
///
/// - Takes a `Db` clone (the `Arc<Mutex<...>>` extractor handle) and an
///   `FnOnce(&mut (Connection, PathBuf, ResolvedTtl, bool)) -> T` closure
///   so callers can access every field the existing pattern reads
///   (`lock.0` = Connection, `lock.1` = DB path, `lock.2` = `ResolvedTtl`,
///   `lock.3` = SAL-enabled flag).
/// - Acquires `Mutex::lock_owned().await` BEFORE `spawn_blocking` so a
///   cancelled queued caller never spawns a detached writer, then moves
///   the guard onto a blocking worker off the Tokio runtime threads while
///   propagating the caller's tracing dispatch and current span.
/// - Returns `Result<T, DbOpError>`. v1.0.0 #3164: this used to return `T`
///   and `.expect()` the `JoinError`, so a panic anywhere in the closure —
///   or a `spawn_blocking` cancelled during graceful shutdown — RE-PANICKED
///   the request task instead of producing a 500. Join and panic failures
///   are now typed and logged; domain errors still ride inside `T`.
///
/// The helper deliberately does NOT take `headers: HeaderMap` /
/// `caller: &str` etc. — every closure already captures whatever extra
/// context it needs by move. The helper is the narrow waist: lock +
/// run + drop, no business logic.
///
/// Limit-of-applicability: closures that hold `await` points inside
/// CANNOT use this helper (the `spawn_blocking` worker is a sync
/// context). Handlers that interleave SQL with vector-index
/// `Mutex::lock().await` or federation `broadcast_*().await` must
/// either restructure to drop the DB lock first (the common case),
/// or keep the legacy `.lock().await` pattern when the interleave is
/// load-bearing (e.g. `recall` keeps the lock across `decorate_memory`
/// re-queries). The recall + create hot paths carry follow-up
/// trackers (the in-tree `#982` docstring at `src/handlers/recall.rs:485`
/// already calls out the deeper restructure).
///
/// Type parameter `T` requires `Send + 'static` because the closure's
/// return value crosses the spawn_blocking boundary back to the tokio
/// runtime.
///
/// # Errors
///
/// Returns [`DbOpError`] only for DISPATCH failures — the closure
/// panicked, the blocking worker could not be joined, or the shared
/// writer connection was left in (or found in) a transaction that had to
/// be swept. Domain errors still ride inside `T`, so a handler that
/// already renders `Result<T, E>` can fold the two with
/// [`flatten_db_op`].
pub async fn db_op<T, F>(
    db: Arc<Mutex<(rusqlite::Connection, std::path::PathBuf, ResolvedTtl, bool)>>,
    op: F,
) -> Result<T, DbOpError>
where
    T: Send + 'static,
    F: FnOnce(&mut (rusqlite::Connection, std::path::PathBuf, ResolvedTtl, bool)) -> T
        + Send
        + 'static,
{
    let mut guard = db.lock_owned().await;
    crate::runtime_context::spawn_blocking_with_tracing(move || {
        // v1.0.0 #3163 PRE-SWEEP — the writer is a SINGLE connection behind a
        // NON-poisoning `tokio::sync::Mutex`, so acquiring the guard proves
        // nothing about the connection's transaction state. Before running any
        // statement, prove the connection is in autocommit. If it is not and
        // it cannot be cleared, REFUSE: running new writes inside a foreign,
        // unowned transaction is exactly the mixed-state outcome the prime
        // directive forbids. Because the check is on ACQUISITION, a transient
        // failure self-heals on the next request without any poison flag,
        // reopen, or extra state on the `Db` tuple.
        if let Err(e) = crate::storage::connection::ensure_autocommit(&guard.0) {
            return Err(DbOpError::WriterTransactionUnclearable(e.to_string()));
        }

        // Contain an unwind out of `op` so the guard below always runs and the
        // mutex is never released with a half-finished transaction on it.
        // `AssertUnwindSafe` is required because `&mut guard` is not
        // `UnwindSafe`; it is justified precisely because the ONE shared
        // invariant that an unwind could break — the connection's transaction
        // state — is re-established immediately afterwards rather than
        // assumed.
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| op(&mut guard)));

        // v1.0.0 #3163 POST-SWEEP — runs on EVERY exit: a clean return, a
        // closure that returned an `Err`-shaped `T` with the transaction still
        // open, and a panic unwind. `WriteTxn` already makes the substrate's
        // own BEGIN sites unwind-safe; this is the defense-in-depth layer that
        // holds even for a transaction this crate did not open.
        let swept = crate::storage::connection::ensure_autocommit(&guard.0);
        drop(guard);

        match (outcome, swept) {
            (Err(payload), _) => {
                let detail = panic_payload_detail(payload.as_ref());
                tracing::error!(
                    target: DB_OP_TRACE_TARGET,
                    detail = %detail,
                    "#3164: db_op closure panicked; the writer transaction was swept and the \
                     request fails with 500 instead of re-panicking the connection task"
                );
                Err(DbOpError::ClosurePanicked(detail))
            }
            (Ok(_), Err(e)) => Err(DbOpError::WriterTransactionUnclearable(e.to_string())),
            (Ok(_), Ok(true)) => {
                // The closure returned normally but left a transaction open,
                // which the sweep has just ROLLED BACK. Its writes are gone, so
                // reporting success would be a wrong result — fail closed.
                tracing::error!(
                    target: DB_OP_TRACE_TARGET,
                    "#3163: db_op closure returned with an OPEN write transaction; it has been \
                     rolled back and the request fails closed rather than reporting a write \
                     that no longer exists"
                );
                Err(DbOpError::OrphanedTransaction)
            }
            (Ok(value), Ok(false)) => Ok(value),
        }
    })
    .await
    .map_err(|e| DbOpError::WorkerJoin(e.to_string()))?
}

/// Tracing target for the #3163/#3164 writer-lane integrity events.
pub(crate) const DB_OP_TRACE_TARGET: &str = "ai_memory::handlers::db_op";

/// Render a caught panic payload as a log-safe string. `panic!` payloads are
/// `&'static str` or `String` in practice; anything else is reported by shape.
pub(crate) fn panic_payload_detail(payload: &(dyn std::any::Any + Send)) -> String {
    crate::runtime_context::panic_payload_detail(payload)
}

/// v1.0.0 #3163/#3164 — why a `db_op` / `db_read_op` dispatch did not deliver
/// a result.
///
/// Every variant is an INFRASTRUCTURE failure, never a request-shape failure:
/// domain errors continue to ride inside the closure's own return type. All
/// of them map to a 5xx. Keeping them typed (rather than a re-panic or a
/// stringly-typed `anyhow`) is what lets a handler log the exact cause and
/// lets the fleet distinguish "a handler has a bug" from "this daemon's writer
/// connection is wedged".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbOpError {
    /// The closure panicked. The unwind was contained; the writer connection
    /// was swept back to autocommit before the mutex was released.
    ClosurePanicked(String),
    /// The `spawn_blocking` worker could not be joined — in practice a runtime
    /// shutdown or a cancelled task, not a closure fault.
    WorkerJoin(String),
    /// The closure returned normally but left an open write transaction, which
    /// was rolled back. Its writes did NOT persist, so the request fails
    /// closed rather than reporting a phantom success.
    OrphanedTransaction,
    /// The shared writer connection is inside a transaction that could not be
    /// rolled back. The daemon refuses to write through it; the next
    /// acquisition retries the sweep.
    WriterTransactionUnclearable(String),
}

impl std::fmt::Display for DbOpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ClosurePanicked(detail) => write!(f, "database worker panicked: {detail}"),
            Self::WorkerJoin(detail) => write!(f, "database worker did not complete: {detail}"),
            Self::OrphanedTransaction => {
                f.write_str("database worker left an open write transaction; it was rolled back")
            }
            Self::WriterTransactionUnclearable(detail) => write!(
                f,
                "writer connection is stuck inside a transaction that could not be rolled back: \
                 {detail}"
            ),
        }
    }
}

impl std::error::Error for DbOpError {}

/// v1.0.0 #3164 — fold a `db_op` / `db_read_op` DISPATCH failure into the
/// closure's own error type, so a handler that already renders `Result<T, E>`
/// keeps exactly one error path instead of a nested `Result<Result<..>, ..>`.
///
/// `anyhow::Error` satisfies the `From<DbOpError>` bound for free (`DbOpError`
/// is `Error + Send + Sync + 'static`), which covers every substrate closure.
///
/// # Errors
///
/// Returns the closure's own `E` when the closure ran and failed, and
/// `E::from(DbOpError)` when the dispatch itself failed.
pub fn flatten_db_op<T, E>(outcome: Result<Result<T, E>, DbOpError>) -> Result<T, E>
where
    E: From<DbOpError>,
{
    match outcome {
        Ok(inner) => inner,
        Err(dispatch) => Err(E::from(dispatch)),
    }
}
