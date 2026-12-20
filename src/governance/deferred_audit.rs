// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 Policy-Engine Item 3 — deferred audit-log queue for the
//! storage governance pre-write hook.
//!
//! # The gap this closes
//!
//! The substrate's `GOVERNANCE_PRE_WRITE` hook (installed in
//! `daemon_runtime::bootstrap_serve`, consulted from every
//! `storage::insert*` call) ran
//! [`super::agent_action::check_agent_action_no_audit`] — the
//! `_no_audit` suffix is there because emitting a `signed_events` row
//! from INSIDE the in-flight INSERT transaction would re-enter the
//! same `Connection` and deadlock under the substrate's
//! `Arc<Mutex<Connection>>` lock.
//!
//! Consequence: **storage refusals were typed-but-not-cryptographically-logged**.
//! Other paths (the audited [`super::agent_action::check_agent_action`]
//! variant) DO chain-log via `signed_events`. That asymmetry was the
//! known gap in the bypass-impossibility audit story.
//!
//! # The fix — deferred chain-log
//!
//! This module ships a process-wide `DeferredAuditQueue`:
//!
//! 1. The storage hook captures the refusal verdict + agent identity
//!    + canonical action payload as a [`DeferredAuditEvent`] and
//!    submits it to the queue via [`DeferredAuditQueue::submit`]. Journaled
//!    submission synchronously acquires the spool lock and fsyncs before the
//!    in-memory send; failures are reported and the governed action stays
//!    blocked.
//! 2. A background drainer task ([`spawn_drainer_task`]) owns a FRESH
//!    `Connection` (opened against the same `db_path` but NOT the
//!    substrate writer's connection — SQLite WAL allows parallel
//!    readers and the drainer's writes don't contend with the
//!    in-flight `storage::insert` transaction because it has
//!    already released its lock by the time the drainer runs).
//! 3. For every received event, the drainer appends a
//!    `governance.refusal` row to `signed_events`. The chain-log
//!    property closes.
//!
//! # Supervisor pattern
//!
//! The drainer task is wrapped by [`spawn_supervised_drainer`], which
//! keeps ownership of the receiver while catching sink panics. It can
//! therefore rebuild the sink and retry the in-flight event without
//! dropping the receiver or the queued audit chain.
//!
//! # Backpressure / lossiness
//!
//! The channel is `tokio::sync::mpsc::unbounded_channel` by design:
//!
//! - Refusals are rare (a properly-configured fleet refuses
//!   << 1% of writes).
//! - A bounded channel would silently drop on full — and a silent
//!   audit drop IS a security regression we cannot accept.
//! - Memory pressure under attack is bounded by the rate at which the
//!   drainer can append `signed_events` rows; on macOS / Linux a
//!   single SQLite append in WAL mode is ~25-100 microseconds, so a
//!   sustained refusal load can therefore contend on the synchronous durable
//!   admission path; this is intentional fail-closed backpressure.
//!
//! # Graceful shutdown
//!
//! [`close_and_flush`] drops the sender and
//! awaits the supervisor task to terminate. The drainer drains every
//! still-buffered event before exiting; each pending event MUST reach
//! acknowledged terminal residence in `signed_events` or
//! `signed_events_dlq`. An unresolved sink exhausts its finite retry budget
//! and terminates the supervisor visibly rather than making shutdown appear
//! clean.

mod journal;
mod queue;
mod sink;
mod spool_fs;
mod types;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::task::JoinHandle;

pub use self::journal::DeferredAuditJournal;
use self::journal::JOURNAL_MUTEX_POISONED;
pub(crate) use self::queue::DeferredAuditShutdown;
use self::queue::spawn_supervised_drainer_inner;
pub use self::queue::{
    DeferredAuditQueue, close_and_flush, spawn_drainer_task, spawn_supervised_drainer,
};
use self::sink::occurrence_residence;
pub use self::sink::{AppendOutcome, DeferredAuditSink, SqliteSignedEventsSink, dlq_size};
use self::spool_fs::journal_spool_dir;
pub use self::types::{
    AUDIT_ADMISSION_FAILED, DeferredAuditEvent, DeferredAuditMetrics, DrainError, DrainFlushError,
    DrainTerminalState, GOVERNANCE_REFUSAL_EVENT_TYPE,
};
use self::types::{SUPERVISOR_MAX_RETRIES, shown};
use crate::signed_events::payload_hash;
use std::collections::HashMap;
use tokio::sync::oneshot;

pub fn recover_deferred_audit(journal_path: &Path, db_path: &Path) -> Result<usize> {
    if !journal_path.exists() && !journal_spool_dir(journal_path).exists() {
        return Ok(0);
    }
    let journal = DeferredAuditJournal::open(journal_path)?;
    // Recovery is one cross-process claim: snapshot, residence checks, DB
    // append/DLQ landing, spool acknowledgement, and legacy truncation must
    // not interleave with another daemon recovering the same journal.
    let mut usage = journal.spool_usage.lock().expect(JOURNAL_MUTEX_POISONED);
    let _spool_guard = journal.lock_spool()?;
    let events = journal.replay_locked()?;
    recovery_test_barrier();
    if events.is_empty() {
        journal.truncate()?;
        return Ok(0);
    }
    let conn = crate::db::open(db_path).context("recover_deferred_audit: open db for dedup")?;
    let mut sink = SqliteSignedEventsSink {
        db_path: db_path.to_path_buf(),
        conn: None,
        metrics: None,
        // The outer recovery claim owns acknowledgement. Letting the sink
        // acknowledge would recursively acquire the non-reentrant spool lock.
        journal: None,
    };
    let mut recovered = 0usize;
    let mut unresolved = false;
    let mut legacy_credits: HashMap<Vec<u8>, i64> = HashMap::new();
    for ev in &events {
        let hash = match ev.canonical_bytes() {
            Ok(b) => payload_hash(&b),
            Err(e) => {
                unresolved = true;
                tracing::warn!("recover_deferred_audit: retaining undecodable record: {e:#}");
                break;
            }
        };
        let already_chained = if let Some(occurrence_id) = &ev.occurrence_id {
            match occurrence_residence(&conn, occurrence_id, &hash) {
                Ok(Some(_)) => {
                    journal.acknowledge_locked(ev, occurrence_id, &mut usage)?;
                    true
                }
                Ok(None) => false,
                Err(error) => {
                    unresolved = true;
                    tracing::error!(%occurrence_id, %error, "recovery occurrence-id collision");
                    break;
                }
            }
        } else {
            let credits = match legacy_credits.entry(hash.clone()) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let chain_count = conn
                        .query_row(
                            "SELECT COUNT(*) FROM signed_events \
                             WHERE event_type = ?1 AND payload_hash = ?2",
                            rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE, &hash],
                            |r| r.get::<_, i64>(0),
                        )
                        .context("recover_deferred_audit: legacy cardinality query")?;
                    let dlq_count = conn.query_row(
                        "SELECT COUNT(*) FROM signed_events_dlq WHERE event_type = ?1 AND payload_hash = ?2",
                        rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE, &hash],
                        |r| r.get::<_, i64>(0),
                    ).context("recover_deferred_audit: legacy DLQ cardinality query")?;
                    entry.insert(chain_count + dlq_count)
                }
            };
            if *credits > 0 {
                *credits -= 1;
                true
            } else {
                false
            }
        };
        if already_chained {
            continue;
        }
        match sink.append(ev) {
            Ok(AppendOutcome::Appended) => {
                if let Some(occurrence_id) = &ev.occurrence_id {
                    journal.acknowledge_locked(ev, occurrence_id, &mut usage)?;
                }
                recovered += 1;
            }
            Ok(AppendOutcome::DlqLanded) => {
                if let Some(occurrence_id) = &ev.occurrence_id {
                    journal.acknowledge_locked(ev, occurrence_id, &mut usage)?;
                }
                const M_DAU_01: &str = "recover_deferred_audit: event durably landed in DLQ";
                tracing::warn!(occurrence_id = ?ev.occurrence_id, "{M_DAU_01}");
            }
            Err(e) => {
                unresolved = true;
                tracing::warn!(occurrence_id = ?ev.occurrence_id, "recover_deferred_audit: sink append failed; retaining journal: {e:#}");
                break;
            }
        }
    }
    if unresolved {
        const M_DAU_03: &str =
            "recover_deferred_audit: one or more records remain unresolved; journal retained";
        tracing::warn!(path = %shown(&journal_path), "{M_DAU_03}");
    } else {
        journal.truncate()?;
    }
    if recovered > 0 {
        const M_DAU_REC: &str = "recover_deferred_audit: replayed";
        tracing::info!("{M_DAU_REC} {recovered} pre-crash refusal(s) into signed_events");
    }
    Ok(recovered)
}

pub const DEFAULT_SHUTDOWN_DRAIN_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(SHUTDOWN_DRAIN_TIMEOUT_SECS);

/// Whole-seconds component of [`DEFAULT_SHUTDOWN_DRAIN_TIMEOUT`]. Named so
/// the magnitude is not an inline literal inside the `Duration` const.
const SHUTDOWN_DRAIN_TIMEOUT_SECS: u64 = 5;

/// Poll cadence for [`drain_pending`]. The drainer advances its atomic
/// counters from another task, so the shutdown path samples them on this
/// interval rather than busy-spinning.
const DRAIN_POLL_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(DRAIN_POLL_INTERVAL_MILLIS);

/// Whole-milliseconds component of [`DRAIN_POLL_INTERVAL`].
const DRAIN_POLL_INTERVAL_MILLIS: u64 = 10;

/// Wait (bounded) until every event submitted to the queue has been
/// terminally completed by the drainer — acknowledged after proven
/// `signed_events`/DLQ residence, or recorded as a send failure. Unresolved
/// sink attempts do not count as completion.
///
/// This legacy observability helper does not establish a producer barrier and
/// is therefore not used by the daemon's production shutdown path. Unlike
/// [`close_and_flush`], it does NOT require the producer-side senders
/// to be dropped: the daemon installs the queue's sender clones inside
/// process-wide `OnceLock` governance hooks
/// (`storage::GOVERNANCE_PRE_WRITE`, `wire_check::GOVERNANCE_PRE_ACTION`)
/// that live for the entire process lifetime, so the channel never closes
/// and the drainer's `recv().await` never returns `None`. Awaiting the
/// supervisor would therefore block forever. Instead we wait for the
/// drainer to catch up to the submitted count by polling the shared atomic
/// metrics.
///
/// MUST be called only after the caller has independently proved that every
/// write path which can submit a refusal has quiesced.
///
/// Returns `true` when the queue fully drained within `timeout`, `false`
/// when the timeout elapsed with events still in flight (the caller should
/// log the residual so the audit gap is visible to operators).
pub async fn drain_pending(metrics: &DeferredAuditMetrics, timeout: std::time::Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if drain_accounted(metrics) >= metrics.submitted_count() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(DRAIN_POLL_INTERVAL).await;
    }
}

/// Number of submitted events the drainer has terminally finished with.
/// `completed` covers acknowledged chain/DLQ residence; a closed receiver
/// bumps `send_failures`. Unresolved retries never make a shutdown look clean.
#[must_use]
fn drain_accounted(metrics: &DeferredAuditMetrics) -> u64 {
    metrics
        .completed_count()
        .saturating_add(metrics.send_failure_count())
}

// ---------------------------------------------------------------------------
// Convenience installer for the daemon path
// ---------------------------------------------------------------------------

/// Build a queue + spawn a supervised drainer in one call. Returns
/// the producer handle and the supervisor `JoinHandle` — the daemon
/// stashes the queue on `AppState` and the join handle in
/// `task_handles` so `serve` aborts it on shutdown.
///
/// The drainer opens a FRESH `Connection` per its sink (via
/// `SqliteSignedEventsSink::new(db_path)`); on respawn after panic
/// the sink is rebuilt verbatim. No connection is shared with the
/// substrate writer.
#[must_use]
pub fn install_deferred_audit_drainer(
    db_path: &Path,
) -> (
    DeferredAuditQueue,
    JoinHandle<std::result::Result<(), DrainError>>,
) {
    let (queue, receiver) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let db_path_buf = db_path.to_path_buf();
    let metrics_for_factory = metrics.clone();
    let supervisor = spawn_supervised_drainer(
        receiver,
        move || {
            SqliteSignedEventsSink::with_metrics(db_path_buf.clone(), metrics_for_factory.clone())
        },
        metrics,
        SUPERVISOR_MAX_RETRIES,
    );
    (queue, supervisor)
}

/// v0.8.0 PE-4 (#1732) — filename suffix for the crash-durable journal,
/// appended to the resolved db path (e.g. `ai-memory.db` →
/// `ai-memory.db.deferred-audit.journal`).
const DEFERRED_AUDIT_JOURNAL_SUFFIX: &str = ".deferred-audit.journal";

/// Resolve the journal path that sits beside the db file.
#[must_use]
pub fn deferred_audit_journal_path(db_path: &Path) -> PathBuf {
    let mut s = db_path.as_os_str().to_os_string();
    s.push(DEFERRED_AUDIT_JOURNAL_SUFFIX);
    PathBuf::from(s)
}

/// v0.8.0 PE-4 (#1732) — crash-durable variant of
/// [`install_deferred_audit_drainer`]. Used by the `serve` + `mcp` boot
/// paths. Performs **boot drain-on-recovery FIRST** (replay any pre-crash
/// journal records into `signed_events`, idempotently, then truncate),
/// then opens the journal and builds the queue WITH it so every
/// subsequent `submit` is durable before the mpsc send. Recovery runs
/// synchronously before this returns, so the caller installing the live
/// governance hooks afterward gets replay-all-then-go-live ordering.
///
/// If the journal cannot be opened, returns a closed queue so every attempted
/// submission fails visibly; production never downgrades to volatile audit
/// delivery under corruption or resource exhaustion.
#[must_use]
pub fn install_deferred_audit_drainer_with_journal(
    db_path: &Path,
) -> (
    DeferredAuditQueue,
    JoinHandle<std::result::Result<(), DrainError>>,
) {
    let journal_path = deferred_audit_journal_path(db_path);
    // Boot recovery FIRST (replay-all-then-go-live): chain any pre-crash
    // refusals into signed_events before the live queue/hooks exist.
    if let Err(e) = recover_deferred_audit(&journal_path, db_path) {
        const M_DAU_FAIL_A: &str = "deferred-audit boot recovery failed for";
        const M_DAU_FAIL_B: &str = "audit delivery is FAIL-CLOSED:";
        let p = shown(&journal_path);
        tracing::error!("{M_DAU_FAIL_A} {p}; {M_DAU_FAIL_B} {e:#}");
        let (queue, receiver) = DeferredAuditQueue::new();
        drop(receiver);
        return (queue, tokio::spawn(async { Ok(()) }));
    }
    let journal = match DeferredAuditJournal::open(&journal_path) {
        Ok(j) => Arc::new(j),
        Err(e) => {
            const M_DAU_OPEN_A: &str = "deferred-audit journal open failed for";
            const M_DAU_OPEN_B: &str = "audit delivery is FAIL-CLOSED:";
            let p = shown(&journal_path);
            tracing::error!("{M_DAU_OPEN_A} {p}; {M_DAU_OPEN_B} {e:#}");
            let (queue, receiver) = DeferredAuditQueue::new();
            drop(receiver);
            return (queue, tokio::spawn(async { Ok(()) }));
        }
    };
    let (queue, receiver) = DeferredAuditQueue::new_with_journal(Some(journal));
    let metrics = queue.metrics();
    let db_path_buf = db_path.to_path_buf();
    let metrics_for_factory = metrics.clone();
    let journal_for_factory = queue.journal.clone();
    let supervisor = spawn_supervised_drainer(
        receiver,
        move || {
            SqliteSignedEventsSink::with_metrics_and_journal(
                db_path_buf.clone(),
                metrics_for_factory.clone(),
                journal_for_factory.clone(),
            )
        },
        metrics,
        SUPERVISOR_MAX_RETRIES,
    );
    (queue, supervisor)
}

/// Journal-backed production installer with an explicit receiver-owned
/// shutdown barrier. Intended for the HTTP daemon, whose process-global hook
/// sender clones cannot be dropped during graceful shutdown.
#[must_use]
pub(crate) fn install_deferred_audit_drainer_with_shutdown(
    db_path: &Path,
) -> (DeferredAuditQueue, DeferredAuditShutdown) {
    let journal_path = deferred_audit_journal_path(db_path);
    if let Err(e) = recover_deferred_audit(&journal_path, db_path) {
        const M_DAU_FAIL_A: &str = "deferred-audit boot recovery failed for";
        const M_DAU_FAIL_B: &str = "audit delivery is FAIL-CLOSED:";
        let p = shown(&journal_path);
        tracing::error!("{M_DAU_FAIL_A} {p}; {M_DAU_FAIL_B} {e:#}");
        let (queue, receiver) = DeferredAuditQueue::new();
        drop(receiver);
        return (
            queue,
            DeferredAuditShutdown {
                close: None,
                supervisor: tokio::spawn(async { Ok(()) }),
            },
        );
    }
    let journal = match DeferredAuditJournal::open(&journal_path) {
        Ok(journal) => Arc::new(journal),
        Err(e) => {
            const M_DAU_OPEN_A: &str = "deferred-audit journal open failed for";
            const M_DAU_OPEN_B: &str = "audit delivery is FAIL-CLOSED:";
            let p = shown(&journal_path);
            tracing::error!("{M_DAU_OPEN_A} {p}; {M_DAU_OPEN_B} {e:#}");
            let (queue, receiver) = DeferredAuditQueue::new();
            drop(receiver);
            return (
                queue,
                DeferredAuditShutdown {
                    close: None,
                    supervisor: tokio::spawn(async { Ok(()) }),
                },
            );
        }
    };
    let (queue, receiver) = DeferredAuditQueue::new_with_journal(Some(journal));
    let metrics = queue.metrics();
    let db_path_buf = db_path.to_path_buf();
    let metrics_for_factory = metrics.clone();
    let journal_for_factory = queue.journal.clone();
    let (close, shutdown) = oneshot::channel();
    let supervisor = spawn_supervised_drainer_inner(
        receiver,
        move || {
            SqliteSignedEventsSink::with_metrics_and_journal(
                db_path_buf.clone(),
                metrics_for_factory.clone(),
                journal_for_factory.clone(),
            )
        },
        metrics,
        SUPERVISOR_MAX_RETRIES,
        Some(shutdown),
    );
    (
        queue,
        DeferredAuditShutdown {
            close: Some(close),
            supervisor,
        },
    )
}

#[cfg(not(test))]
fn recovery_test_barrier() {}

#[cfg(test)]
fn recovery_test_barrier() {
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

#[cfg(test)]
mod drainer_tests;
#[cfg(test)]
mod journal_tests;
#[cfg(test)]
mod recovery_tests;
#[cfg(test)]
mod sink_tests;
#[cfg(test)]
mod spool_tests;
#[cfg(test)]
use {
    self::sink::{
        append_occurrence_serialized, is_unique_constraint_race, land_occurrence_in_dlq_serialized,
    },
    self::spool_fs::{
        create_new_private_file, create_or_validate_spool_dir, journal_frame, scan_spool_usage,
        spool_ancestor_permissions_trusted,
    },
    self::types::{JOURNAL_MAX_FRAME_BYTES, JOURNAL_OVERFLOW_PREFIX, JOURNAL_SPOOL_MAX_BYTES},
    crate::governance::agent_action::{AgentAction, Decision},
    crate::signed_events::{SignedEvent, append_signed_event_no_tx},
    std::io::Write,
    std::sync::atomic::{AtomicU64, Ordering},
};

#[cfg(test)]
mod support_tests;
