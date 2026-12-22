// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Narrow `test-support` seam for integration tests moved out of
//! `governance::deferred_audit` (#10749 Phase 3c).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;

use super::journal::DeferredAuditJournal;
use super::queue::{DeferredAuditQueue, DeferredAuditShutdown};
use super::sink::{AppendOutcome, DbOpener, SqliteSignedEventsSink};
use super::types::DeferredAuditMetrics;
use crate::signed_events::SignedEvent;

pub fn append_occurrence_serialized(
    conn: &rusqlite::Connection,
    event: &SignedEvent,
) -> Result<AppendOutcome> {
    super::sink::append_occurrence_serialized(conn, event)
}

pub fn land_occurrence_in_dlq_serialized(
    conn: &rusqlite::Connection,
    event: &SignedEvent,
    reason: &str,
) -> Result<(AppendOutcome, bool)> {
    super::sink::land_occurrence_in_dlq_serialized(conn, event, reason)
}

#[must_use]
pub fn is_unique_constraint_race(err: &anyhow::Error) -> bool {
    super::sink::is_unique_constraint_race(err)
}

pub fn find_spool_path(
    journal: &DeferredAuditJournal,
    occurrence_id: &str,
) -> Result<Option<PathBuf>> {
    journal.find_spool_path(occurrence_id)
}

pub fn sink_with_metrics_journal_and_opener(
    db_path: impl Into<PathBuf>,
    metrics: DeferredAuditMetrics,
    journal: Option<Arc<DeferredAuditJournal>>,
    opener: DbOpener,
) -> SqliteSignedEventsSink {
    SqliteSignedEventsSink::with_metrics_journal_and_opener(db_path, metrics, journal, opener)
}

#[doc(hidden)]
pub struct DeferredAuditShutdownForTest(DeferredAuditShutdown);

pub fn install_deferred_audit_drainer_with_shutdown_and_opener(
    db_path: &Path,
    opener: DbOpener,
) -> (DeferredAuditQueue, DeferredAuditShutdownForTest) {
    let (queue, shutdown) =
        super::install_deferred_audit_drainer_with_shutdown_and_opener(db_path, opener);
    (queue, DeferredAuditShutdownForTest(shutdown))
}

pub async fn close_and_flush_shutdown(
    shutdown: DeferredAuditShutdownForTest,
    timeout: Duration,
) -> Result<bool> {
    shutdown
        .0
        .close_and_flush(timeout)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))
}

#[cfg(unix)]
#[must_use]
pub fn spool_ancestor_permissions_trusted(uid: u32, mode: u32, effective_uid: u32) -> bool {
    super::spool_fs::spool_ancestor_permissions_trusted(uid, mode, effective_uid)
}

#[cfg(unix)]
#[must_use]
pub fn current_euid_for_test() -> u32 {
    super::spool_fs::current_euid_for_test()
}

pub fn journal_frame(payload: &[u8]) -> Result<Vec<u8>> {
    super::spool_fs::journal_frame(payload)
}

pub(super) fn recovery_test_barrier() {
    const READY_ENV: &str = "AI_MEMORY_TEST_RECOVERY_SNAPSHOT_READY";
    const RELEASE_ENV: &str = "AI_MEMORY_TEST_RECOVERY_SNAPSHOT_RELEASE";
    let (Some(ready), Some(release)) = (std::env::var_os(READY_ENV), std::env::var_os(RELEASE_ENV))
    else {
        return;
    };
    std::fs::write(ready, b"ready").expect("write recovery snapshot-ready marker");
    let release = PathBuf::from(release);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !release.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "recovery snapshot release timeout"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}
