// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SQLite wiring for the deferred governance-audit drainer (`#10749` Wave 5-2).
//!
//! Supplies [`crate::storage::open`] as the `DbOpener` port for
//! [`crate::governance::deferred_audit`] so L1 `governance` never imports
//! upward into `crate::storage`.

use std::path::{Path, PathBuf};

use anyhow::Result;
use tokio::task::JoinHandle;

use crate::governance::deferred_audit::{
    DeferredAuditMetrics, DeferredAuditQueue, DeferredAuditShutdown, DrainError,
    SqliteSignedEventsSink, install_deferred_audit_drainer_with_journal_and_opener,
    install_deferred_audit_drainer_with_opener,
    install_deferred_audit_drainer_with_shutdown_and_opener, recover_deferred_audit_with_opener,
};

impl SqliteSignedEventsSink {
    /// Construct without opening — the connection is opened lazily on first
    /// `append` via [`crate::storage::open`].
    #[must_use]
    pub fn new(db_path: impl Into<PathBuf>) -> Self {
        Self::new_with_opener(db_path, crate::storage::open)
    }

    /// Construct a sink wired to a metrics handle, opening via
    /// [`crate::storage::open`].
    #[must_use]
    pub fn with_metrics(db_path: impl Into<PathBuf>, metrics: DeferredAuditMetrics) -> Self {
        Self::with_metrics_and_opener(db_path, metrics, crate::storage::open)
    }
}

/// Replay any pre-crash deferred-audit journal records into `signed_events`
/// using [`crate::storage::open`].
///
/// # Errors
/// Propagates journal/spool I/O or SQLite open/query failures.
pub fn recover_deferred_audit(journal_path: &Path, db_path: &Path) -> Result<usize> {
    recover_deferred_audit_with_opener(journal_path, db_path, crate::storage::open)
}

/// Build a deferred-audit queue + spawn a supervised SQLite drainer using
/// [`crate::storage::open`].
#[must_use]
pub fn install_deferred_audit_drainer(
    db_path: &Path,
) -> (
    DeferredAuditQueue,
    JoinHandle<std::result::Result<(), DrainError>>,
) {
    install_deferred_audit_drainer_with_opener(db_path, crate::storage::open)
}

/// Crash-durable journal-backed variant of [`install_deferred_audit_drainer`]
/// using [`crate::storage::open`].
#[must_use]
pub fn install_deferred_audit_drainer_with_journal(
    db_path: &Path,
) -> (
    DeferredAuditQueue,
    JoinHandle<std::result::Result<(), DrainError>>,
) {
    install_deferred_audit_drainer_with_journal_and_opener(db_path, crate::storage::open)
}

/// Journal-backed production installer with an explicit receiver-owned
/// shutdown barrier, using [`crate::storage::open`].
#[must_use]
pub(crate) fn install_deferred_audit_drainer_with_shutdown(
    db_path: &Path,
) -> (DeferredAuditQueue, DeferredAuditShutdown) {
    install_deferred_audit_drainer_with_shutdown_and_opener(db_path, crate::storage::open)
}

#[cfg(test)]
mod test_constructors {
    use std::path::PathBuf;
    use std::sync::Arc;

    use crate::governance::deferred_audit::{
        DeferredAuditJournal, DeferredAuditMetrics, SqliteSignedEventsSink,
    };

    impl SqliteSignedEventsSink {
        #[must_use]
        pub(crate) fn with_metrics_and_journal(
            db_path: impl Into<PathBuf>,
            metrics: DeferredAuditMetrics,
            journal: Option<Arc<DeferredAuditJournal>>,
        ) -> Self {
            Self::with_metrics_journal_and_opener(db_path, metrics, journal, crate::storage::open)
        }
    }
}
