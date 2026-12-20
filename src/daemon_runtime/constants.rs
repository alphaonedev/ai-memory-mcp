// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared constants, shutdown error classification, and type aliases for
//! [`crate::daemon_runtime`]. Leaf module: imports only `crate::*` and `std`.

use std::sync::Arc;
use std::time::Duration;

#[cfg(test)]
pub(crate) use crate::models::config_defaults::DEFAULT_DB;
pub(super) const DEFAULT_PORT: u16 = 9077;
pub(super) const GC_INTERVAL_SECS: u64 = 30 * crate::SECS_PER_MINUTE as u64;
/// WAL auto-checkpoint cadence in the HTTP daemon. Bounds `*-wal`
/// file growth between `SQLite`'s internal page-count checkpoints.
pub(super) const WAL_CHECKPOINT_INTERVAL_SECS: u64 = 10 * crate::SECS_PER_MINUTE as u64;
/// v0.7.0 K2 — pending_actions timeout sweeper cadence. Fires every
/// 60s and transitions `status='pending'` rows whose age exceeds the
/// per-row `default_timeout_seconds` (or the global default below) to
/// `status='expired'`.
pub(super) const PENDING_TIMEOUT_SWEEP_INTERVAL_SECS: u64 = 60;
/// Default per-row TTL applied when a `pending_actions` row has a NULL
/// `default_timeout_seconds`. 24 hours — matches the operator-facing
/// `doctor` warning window so a row already classed CRITICAL by
/// `doctor_oldest_pending_age_secs` is also a sweeper candidate.
pub(super) const PENDING_TIMEOUT_DEFAULT_SECS: i64 = crate::SECS_PER_DAY;
/// v0.7.0 I3 — transcript archive→prune sweeper cadence. The lifecycle
/// scan walks every transcript row plus a per-candidate join into
/// `memories`, so we run it less aggressively than the K2 60-second
/// pending-actions sweeper. 10 minutes is fast enough that operator-
/// visible drift between TTL expiry and archive is bounded by one
/// tick, and slow enough that the scan never dominates a busy
/// daemon's wall-clock.
pub(super) const TRANSCRIPT_LIFECYCLE_SWEEP_INTERVAL_SECS: u64 = 600;
/// v0.7.0 K8 — agent-quota daily-counter reset cadence. The sweep
/// zeroes `current_memories_today` + `current_links_today` for every
/// row whose `day_started_at` predates the current UTC date. 60-second
/// cadence matches the K2 pending-actions sweeper — a single SQL
/// UPDATE that touches at most one row per registered agent per
/// midnight crossing.
pub(super) const AGENT_QUOTA_RESET_INTERVAL_SECS: u64 = 60;

/// The B3 family-descriptor embedding cache shape (`Arc<RwLock<Option<…>>>`)
/// threaded through `bootstrap_serve` + `AppState`.
pub(super) type FamilyEmbeddingsCache =
    Arc<tokio::sync::RwLock<Option<Vec<(crate::profile::Family, Vec<f32>)>>>>;

/// Marker returned when daemon shutdown cannot prove that every writer has
/// stopped. The binary boundary maps this to `EX_TEMPFAIL` before dropping the
/// Tokio runtime, so an uncancellable synchronous writer cannot stall runtime
/// destruction or race a final witness/checkpoint.
#[derive(Debug)]
pub struct FatalShutdownError {
    pub(super) reason: &'static str,
    pub(super) detail: Option<String>,
}

impl FatalShutdownError {
    pub(super) const fn new(reason: &'static str) -> Self {
        Self {
            reason,
            detail: None,
        }
    }

    pub(super) fn with_detail(reason: &'static str, detail: String) -> Self {
        Self {
            reason,
            detail: Some(detail),
        }
    }
}

impl std::fmt::Display for FatalShutdownError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "fatal daemon shutdown: {}", self.reason)?;
        if let Some(detail) = &self.detail {
            write!(formatter, ": {detail}")?;
        }
        Ok(())
    }
}

impl std::error::Error for FatalShutdownError {}

pub(super) const FINAL_CERTIFICATION_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const SERVER_AUX_TASK_REGISTRY_POISONED: &str =
    "server auxiliary task registry poisoned";

pub(super) fn fatal_shutdown(reason: &'static str) -> anyhow::Error {
    tracing::error!(
        reason,
        "fatal daemon shutdown; final witness/checkpoint skipped"
    );
    eprintln!(
        "ai-memory: fatal daemon shutdown: {reason}; final witness/checkpoint skipped (exit 75)"
    );
    anyhow::Error::new(FatalShutdownError::new(reason))
}

pub(super) fn classify_server_failure(error: anyhow::Error) -> anyhow::Error {
    let detail = format!("{error:#}");
    tracing::error!(%error, "daemon server setup failed; operator correction required");
    eprintln!("ai-memory: fatal daemon server setup failure: {detail} (exit 75)");
    anyhow::Error::new(FatalShutdownError::with_detail(
        "daemon server setup failed",
        detail,
    ))
}
