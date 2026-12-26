// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10830` (`DATA-P1-5`) — transient `SQLITE_BUSY`/`SQLITE_LOCKED` retry
//! policy for [`super::sink::SqliteSignedEventsSink`].

use std::path::Path;

use super::types::shown;

/// Maximum inline retries for transient `SQLITE_BUSY` / `SQLITE_LOCKED` before
/// returning `Err` to the supervisor (retaining the crash-spool artifact
/// instead of shunting the occurrence to non-replaying DLQ).
pub(super) const APPEND_BUSY_MAX_RETRIES: usize = 3;

/// Base backoff in ms between inline `SQLITE_BUSY`/`SQLITE_LOCKED` retries.
pub(super) const APPEND_BUSY_BACKOFF_BASE_MS: u64 = 15;

/// Action to take after a failed `signed_events` append attempt on SQLite.
pub(super) enum BusyDecision {
    /// Sleep completed; caller should retry the append immediately.
    Retry,
    /// Transient contention persisted past inline budget; return `Err` so the
    /// crash spool is retained and the supervisor retries with backoff.
    RetainSpool,
    /// Not a transient lock/busy error; fall through to permanent handling.
    NotBusy,
}

/// Classify an `anyhow::Error` produced by `append_signed_event` as a
/// recoverable `SQLITE_CONSTRAINT_UNIQUE` chain-head race vs everything else.
pub(super) fn is_unique_constraint_race(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(rusqlite::Error::SqliteFailure(code, message)) =
            cause.downcast_ref::<rusqlite::Error>()
        {
            if code.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
                && message.as_deref().is_some_and(|message| {
                    message.contains("signed_events.sequence")
                        || message.contains("idx_signed_events_sequence")
                })
            {
                return true;
            }
        }
    }
    false
}

/// Classify an `anyhow::Error` as transient `SQLITE_BUSY` or `SQLITE_LOCKED`.
pub(super) fn is_sqlite_busy_or_locked(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(rusqlite::Error::SqliteFailure(code, _)) =
            cause.downcast_ref::<rusqlite::Error>()
        {
            if matches!(
                code.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            ) {
                return true;
            }
        }
    }
    false
}

/// Handle a failed append attempt when it may be transient `SQLITE_BUSY` or
/// `SQLITE_LOCKED` contention.
pub(super) fn handle_busy_retry(
    err: &anyhow::Error,
    busy_retries: &mut usize,
    conn_path: &Path,
    agent_id: &str,
    event_id: &str,
) -> BusyDecision {
    if !is_sqlite_busy_or_locked(err) {
        return BusyDecision::NotBusy;
    }
    if *busy_retries < APPEND_BUSY_MAX_RETRIES {
        *busy_retries += 1;
        tracing::warn!(
            attempt = *busy_retries,
            db = %shown(conn_path),
            "deferred_audit sink: SQLITE_BUSY/SQLITE_LOCKED on signed_events — \
             retrying (budget {APPEND_BUSY_MAX_RETRIES})"
        );
        let backoff_ms =
            APPEND_BUSY_BACKOFF_BASE_MS.saturating_mul(1_u64 << (*busy_retries).min(4));
        std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
        return BusyDecision::Retry;
    }
    tracing::warn!(
        db = %shown(conn_path),
        agent_id = %agent_id,
        event_id = %event_id,
        "deferred_audit sink: SQLITE_BUSY/SQLITE_LOCKED persisted past inline \
         retry budget — retaining crash spool and returning Err to supervisor \
         instead of shunting to DLQ"
    );
    BusyDecision::RetainSpool
}

/// Exponential backoff between supervisor restarts after a sink panic or
/// transient drain failure.
pub(super) fn panic_retry_backoff(restart: u32) -> std::time::Duration {
    let exponent = restart.saturating_sub(1).min(10);
    let millis = super::types::PANIC_RETRY_BACKOFF_BASE_MS
        .saturating_mul(1_u64 << exponent)
        .min(super::types::PANIC_RETRY_BACKOFF_MAX_MS);
    std::time::Duration::from_millis(millis)
}
