// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Deferred audit sink trait, SQLite writer, and duplicate/DLQ accounting.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use anyhow::{Context, Result};

use crate::signed_events::{SignedEvent, append_signed_event_no_tx, payload_hash};

use super::journal::DeferredAuditJournal;
use super::types::{
    APPEND_UNIQUE_RACE_MAX_RETRIES, DeferredAuditEvent, DeferredAuditMetrics,
    GOVERNANCE_REFUSAL_EVENT_TYPE, shown,
};

pub(super) fn occurrence_residence(
    conn: &rusqlite::Connection,
    occurrence_id: &str,
    expected_hash: &[u8],
) -> Result<Option<AppendOutcome>> {
    use rusqlite::OptionalExtension as _;
    let chained: Option<Vec<u8>> = conn
        .query_row(
            "SELECT payload_hash FROM signed_events WHERE event_type = ?1 AND id = ?2",
            rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE, occurrence_id],
            |row| row.get(0),
        )
        .optional()
        .context("deferred-audit occurrence residence: chain query")?;
    let mut stmt = conn
        .prepare("SELECT payload_hash FROM signed_events_dlq WHERE event_type = ?1 AND id = ?2")
        .context("deferred-audit occurrence residence: prepare DLQ query")?;
    let dlq_hashes = stmt
        .query_map(
            rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE, occurrence_id],
            |row| row.get::<_, Vec<u8>>(0),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if chained.as_deref().is_some_and(|hash| hash != expected_hash)
        || dlq_hashes.iter().any(|hash| hash != expected_hash)
    {
        anyhow::bail!("deferred-audit occurrence-id collision with different payload");
    }
    match (chained.is_some(), dlq_hashes.is_empty()) {
        (true, false) => anyhow::bail!("deferred-audit occurrence has dual chain/DLQ residence"),
        (true, true) => Ok(Some(AppendOutcome::Appended)),
        (false, false) => Ok(Some(AppendOutcome::DlqLanded)),
        (false, true) => Ok(None),
    }
}

pub(super) fn append_occurrence_serialized(
    conn: &rusqlite::Connection,
    event: &SignedEvent,
) -> Result<AppendOutcome> {
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)
        .context("deferred-audit occurrence append: begin IMMEDIATE transaction")?;
    if let Some(outcome) = occurrence_residence(&tx, &event.id, &event.payload_hash)? {
        tx.commit()
            .context("deferred-audit occurrence append: commit residence check")?;
        return Ok(outcome);
    }
    let anchor = append_signed_event_no_tx(&tx, event)
        .context("deferred-audit occurrence append: append signed event")?;
    crate::signed_events::commit_and_emit(tx, anchor)
        .context("deferred-audit occurrence append: commit signed event")?;
    Ok(AppendOutcome::Appended)
}

pub(super) fn land_occurrence_in_dlq_serialized(
    conn: &rusqlite::Connection,
    event: &SignedEvent,
    failure_reason: &str,
) -> Result<(AppendOutcome, bool)> {
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)
        .context("deferred-audit DLQ landing: begin IMMEDIATE transaction")?;
    if let Some(outcome) = occurrence_residence(&tx, &event.id, &event.payload_hash)? {
        tx.commit()
            .context("deferred-audit DLQ landing: commit residence check")?;
        return Ok((outcome, false));
    }
    tx.execute(
        "INSERT INTO signed_events_dlq \
         (id, agent_id, event_type, payload_hash, signature, attest_level, \
          timestamp, failure_reason, failed_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        rusqlite::params![
            event.id,
            event.agent_id,
            event.event_type,
            event.payload_hash,
            event.signature,
            event.attest_level,
            event.timestamp,
            failure_reason,
            chrono::Utc::now().to_rfc3339(),
        ],
    )
    .context("SqliteSignedEventsSink: DLQ insert")?;
    tx.commit()
        .context("deferred-audit DLQ landing: commit DLQ row")?;
    Ok((AppendOutcome::DlqLanded, true))
}

// ---------------------------------------------------------------------------
// Drainer / supervisor
// ---------------------------------------------------------------------------

/// Outcome of one drainer-side append attempt.
///
/// Cluster-C SEC-3 (issue #767) — splits a sink's per-event verdict
/// into three buckets so the drainer's metrics + DLQ accounting line
/// up with the operator-facing semantics:
///
/// * [`AppendOutcome::Appended`] — the occurrence is terminally resident in
///   `signed_events`, either freshly inserted or idempotently observed.
///   Drainer handling increments `appended`; an idempotent observation does not
///   imply that this call advanced the chain.
/// * [`AppendOutcome::DlqLanded`] — the occurrence is terminally resident in
///   `signed_events_dlq`, either freshly inserted after a chain failure or
///   idempotently observed. Drainer handling counts this as an append failure;
///   `dlq_landed` increments only for a DLQ row freshly inserted by this sink.
/// * Returning `Err(_)` from `append` means end-to-end sink completion failed.
///   Chain or DLQ residence may or may not already exist; examples include a
///   DB landing failure and a post-residence journal-acknowledgement failure.
///   Drainer handling increments `append_failures` and requires operator
///   intervention. A DB landing failure on the journal-backed production path
///   retains the spool artifact. A post-residence acknowledgement error can
///   occur before or after unlink; terminal DB evidence already exists and an
///   idempotent retry or recovery pass can detect that residence and retry
///   acknowledgement without duplicating the DB row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppendOutcome {
    /// Event is terminally resident in `signed_events` (new or pre-existing).
    Appended,
    /// Event is terminally resident in `signed_events_dlq` (new or
    /// pre-existing).
    DlqLanded,
}

/// Sink trait: an abstraction over "where the drainer writes the
/// audit row". The production wiring opens a fresh SQLite
/// `Connection` per drainer task and writes through `signed_events`
/// with DLQ fallback; tests substitute a mock sink to assert
/// per-event behavior or inject panics for supervisor-recovery
/// coverage.
///
/// `append` MUST be `&mut` so a test sink can record events into an
/// owned `Vec` without interior mutability. Production sinks
/// (SQLite-backed) hold their state behind the impl.
///
pub trait DeferredAuditSink: Send + 'static {
    /// Persist one event.
    ///
    /// # Errors
    ///
    /// Returns `Err` when end-to-end sink completion fails. Chain or DLQ
    /// residence may or may not already exist (for example, a DB landing
    /// failure versus a post-residence journal-acknowledgement failure). On a
    /// journal-backed path, DB landing failure retains the spool artifact;
    /// acknowledgement failure may occur before or after unlink, with terminal
    /// DB evidence already established. Chain-insert failure followed by
    /// successful DLQ landing and acknowledgement is reported via
    /// [`AppendOutcome::DlqLanded`].
    fn append(&mut self, event: &DeferredAuditEvent) -> Result<AppendOutcome>;

    /// Retry an event after the preceding [`Self::append`] panicked.
    ///
    /// A panic can occur after persistence but before `append` returns, so
    /// production sinks should make this retry idempotent. Keeping retry
    /// provenance in this separate method is load-bearing: ordinary duplicate
    /// submissions are distinct audit occurrences and MUST each advance the
    /// chain. The default preserves compatibility for sinks that cannot
    /// distinguish the post-commit case.
    ///
    /// # Errors
    ///
    /// Identical to [`Self::append`].
    fn append_retry(&mut self, event: &DeferredAuditEvent) -> Result<AppendOutcome> {
        self.append(event)
    }
}

/// Production sink: opens a fresh SQLite `Connection` against the
/// daemon's database path and appends a `governance.refusal` row to
/// `signed_events` for each event.
///
/// One `Connection` per drainer task — NOT shared with the substrate writer.
/// SQLite WAL permits independent readers, while writer contention is
/// serialized by `BEGIN IMMEDIATE` and handled fail closed.
///
/// # Cluster-C SEC-3 (issue #767) — race-retry + DLQ
///
/// The sink serializes occurrence-residence checks and chain insertion in one
/// `BEGIN IMMEDIATE` transaction. If chain insertion fails, DLQ fallback opens
/// a second `BEGIN IMMEDIATE` transaction and rechecks both tables before it
/// inserts, preventing cross-process dual chain/DLQ residence. A bounded retry
/// remains for defensive `signed_events.sequence` UNIQUE races. A failure to
/// obtain either writer transaction leaves the durable spool occurrence intact
/// for a later retry.
pub struct SqliteSignedEventsSink {
    pub(super) db_path: PathBuf,
    pub(super) conn: Option<rusqlite::Connection>,
    pub(super) metrics: Option<DeferredAuditMetrics>,
    pub(super) journal: Option<Arc<DeferredAuditJournal>>,
}

impl SqliteSignedEventsSink {
    /// Construct without opening — the connection is opened lazily
    /// on first `append`. This pattern lets the supervisor restart
    /// the sink across drainer respawns without holding a closed
    /// `Connection` handle.
    ///
    /// Built without a metrics handle; race-retry + DLQ-land events
    /// will not increment any external counters. Use
    /// [`Self::with_metrics`] (or [`spawn_supervised_drainer`] which
    /// threads the metrics handle automatically) for full
    /// observability.
    #[must_use]
    pub fn new(db_path: impl Into<PathBuf>) -> Self {
        Self {
            db_path: db_path.into(),
            conn: None,
            metrics: None,
            journal: None,
        }
    }

    /// Construct a sink wired to a metrics handle. `dlq_landed` increments
    /// only when this sink freshly inserts a DLQ row; `unique_race_retries`
    /// increments for each classified chain-sequence retry.
    #[must_use]
    pub fn with_metrics(db_path: impl Into<PathBuf>, metrics: DeferredAuditMetrics) -> Self {
        Self {
            db_path: db_path.into(),
            conn: None,
            metrics: Some(metrics),
            journal: None,
        }
    }

    pub(super) fn with_metrics_and_journal(
        db_path: impl Into<PathBuf>,
        metrics: DeferredAuditMetrics,
        journal: Option<Arc<DeferredAuditJournal>>,
    ) -> Self {
        Self {
            db_path: db_path.into(),
            conn: None,
            metrics: Some(metrics),
            journal,
        }
    }

    fn acknowledge(&self, event: &DeferredAuditEvent) -> Result<()> {
        if let Some(journal) = &self.journal {
            journal.acknowledge(event)?;
        }
        Ok(())
    }

    fn ensure_conn(&mut self) -> Result<&rusqlite::Connection> {
        if self.conn.is_none() {
            let conn = crate::db::open(&self.db_path).with_context(|| {
                format!(
                    "SqliteSignedEventsSink: open {} for deferred-audit drainer",
                    shown(&self.db_path)
                )
            })?;
            self.conn = Some(conn);
        }
        // We just inserted Some — unwrap is safe.
        Ok(self.conn.as_ref().expect("conn populated above"))
    }

    fn bump_dlq(&self) {
        if let Some(m) = &self.metrics {
            m.dlq_landed.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn bump_race_retry(&self) {
        if let Some(m) = &self.metrics {
            m.unique_race_retries.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl DeferredAuditSink for SqliteSignedEventsSink {
    fn append(&mut self, event: &DeferredAuditEvent) -> Result<AppendOutcome> {
        let bytes = event
            .canonical_bytes()
            .context("SqliteSignedEventsSink: canonical_bytes")?;
        let hash = payload_hash(&bytes);
        self.append_hashed(event, hash)
    }

    fn append_retry(&mut self, event: &DeferredAuditEvent) -> Result<AppendOutcome> {
        let bytes = event
            .canonical_bytes()
            .context("SqliteSignedEventsSink::append_retry: canonical_bytes")?;
        let hash = payload_hash(&bytes);

        // This probe is intentionally retry-only and occurrence-scoped.
        // Payload equality cannot distinguish a post-commit panic from a
        // pre-commit panic when an older identical occurrence already exists.
        // New queue/journal events therefore reuse their occurrence UUID as
        // signed_events.id. Payload-hash fallback exists only for legacy
        // journal records that predate occurrence IDs.
        if let Some(occurrence_id) = &event.occurrence_id {
            let residence = occurrence_residence(self.ensure_conn()?, occurrence_id, &hash)?;
            if let Some(outcome) = residence {
                self.acknowledge(event)?;
                return Ok(outcome);
            }
        } else {
            let query = (
                "SELECT EXISTS(SELECT 1 FROM signed_events \
                     WHERE event_type = ?1 AND payload_hash = ?2)",
                &hash as &dyn rusqlite::ToSql,
            );
            match self.ensure_conn()?.query_row(
                query.0,
                rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE, query.1],
                |row| row.get::<_, bool>(0),
            ) {
                Ok(true) => {
                    tracing::warn!(
                        agent_id = %event.agent_id,
                        "deferred_audit sink: retry found the canonical event already chained; \
                         treating the append as idempotently complete"
                    );
                    return Ok(AppendOutcome::Appended);
                }
                Ok(false) => {}
                Err(e) => {
                    // A damaged/mismatched table can make the dedup probe
                    // fail. Continue into the normal append path so its
                    // established failure handling can land the event in
                    // the DLQ instead of losing it at this advisory probe.
                    tracing::warn!(
                        error = %e,
                        agent_id = %event.agent_id,
                        "deferred_audit sink: idempotency probe failed; continuing to \
                         append so the normal DLQ fallback remains available"
                    );
                }
            }
        }

        self.append_hashed(event, hash)
    }
}

impl SqliteSignedEventsSink {
    fn append_hashed(
        &mut self,
        event: &DeferredAuditEvent,
        hash: Vec<u8>,
    ) -> Result<AppendOutcome> {
        // v0.7.0 #1035 — sign the payload_hash with the daemon's
        // process-wide audit key when installed. The forensic JSONL
        // sink and this SQL sink share the same key (installed by
        // `audit::init`); a downstream auditor with the daemon's
        // verifying key validates both chains uniformly.
        let (signature, attest_level) = match crate::governance::daemon_signer::sign(
            crate::governance::daemon_signer::DaemonDomain::Governance,
            &hash,
        ) {
            Some((sig, level)) => (Some(sig), level.to_string()),
            None => (
                None,
                crate::models::AttestLevel::Unsigned.as_str().to_string(),
            ),
        };
        let signed = SignedEvent {
            id: event
                .occurrence_id
                .clone()
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
            agent_id: event.agent_id.clone(),
            event_type: GOVERNANCE_REFUSAL_EVENT_TYPE.to_string(),
            payload_hash: hash,
            signature,
            attest_level,
            timestamp: event.timestamp.to_rfc3339(),
            ..SignedEvent::default()
        };

        // The IMMEDIATE transaction serializes the stable-occurrence residence
        // check with the chain insertion. The bounded UNIQUE retry remains a
        // defensive guard for chain-head constraint failures.
        let conn_path = self.db_path.clone();
        let mut last_err: Option<anyhow::Error> = None;
        for attempt in 0..=APPEND_UNIQUE_RACE_MAX_RETRIES {
            let conn = self.ensure_conn()?;
            match append_occurrence_serialized(conn, &signed) {
                Ok(outcome) => {
                    self.acknowledge(event)?;
                    return Ok(outcome);
                }
                Err(e) => {
                    if is_unique_constraint_race(&e) && attempt < APPEND_UNIQUE_RACE_MAX_RETRIES {
                        self.bump_race_retry();
                        tracing::warn!(
                            attempt = attempt + 1,
                            db = %shown(&conn_path),
                            "deferred_audit sink: SQLITE_CONSTRAINT_UNIQUE on signed_events.sequence — \
                             chain-head race; retrying (budget {APPEND_UNIQUE_RACE_MAX_RETRIES})"
                        );
                        last_err = Some(e);
                        continue;
                    }
                    last_err = Some(e);
                    break;
                }
            }
        }

        // Either the retry budget was exhausted on UNIQUE races OR
        // the first attempt produced a non-race error. Attempt DLQ landing.
        //
        // #1046 (Agent-6 #7) — chain-log property advisory.
        // The audit-chain delivery contract is:
        //
        //   **chain residence, successful DLQ evidence, or explicit error
        //   with retained journal evidence on the production path**
        //
        // Specifically:
        //   - On the happy path, every refusal lands exactly one
        //     `governance.refusal` row in `signed_events` (the
        //     append-only chain advances by one).
        //   - On the DLQ-landing path (this branch), the refusal
        //     row does NOT advance the chain — instead a row lands
        //     in `signed_events_dlq` with the same `id`,
        //     `agent_id`, `payload_hash`, and `failure_reason` for
        //     chain-aware operator investigation.
        //   - v1.0.0 has no boot-time replay sweep or replay CLI.
        //     Operators preserve the database and DLQ rows, stop
        //     writers, and escalate rather than copying/deleting
        //     rows with ad hoc SQL.
        //
        // The current chain-log property is the load-bearing contract: the
        // cryptographic chain never carries a "phantom" refusal
        // (every chain row is a real append), and DLQ rows are
        // preserved for explicit operator disposition.
        let err = last_err.unwrap_or_else(|| anyhow::anyhow!("unknown drainer sink error"));
        let failure_reason = format!("{err:#}");
        let conn = self.ensure_conn()?;
        let (outcome, freshly_landed) =
            land_occurrence_in_dlq_serialized(conn, &signed, &failure_reason)?;
        if freshly_landed {
            tracing::error!(
                failure_reason = %failure_reason,
                agent_id = %signed.agent_id,
                event_id = %signed.id,
                "deferred_audit sink: append exhausted retries or hit non-race error — \
                 event landed in signed_events_dlq (chain row NOT advanced; \
                 chain-aware operator disposition needed; no automatic replay)"
            );
            self.bump_dlq();
        }
        self.acknowledge(event)?;
        Ok(outcome)
    }
}

/// Cluster-C SEC-3 (issue #767) — classify an `anyhow::Error` produced
/// by `append_signed_event` as a recoverable `SQLITE_CONSTRAINT_UNIQUE`
/// chain-head race vs everything else.
///
/// The classification walks the chain of causes and matches on
/// `rusqlite::Error::SqliteFailure` with extended code
/// `SQLITE_CONSTRAINT_UNIQUE` (2067). We deliberately use the typed
/// matcher rather than string-matching the rendered error so a future
/// rusqlite version that tweaks the `Display` impl doesn't silently
/// flip every race into a DLQ-land.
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

/// Cluster-C SEC-3 (issue #767) — live count of rows in
/// `signed_events_dlq`.
///
/// Surfaced via the capabilities-v3 envelope's
/// `approval.deferred_audit_dlq_size` field so operator dashboards
/// see the current DLQ depth without scraping logs. The capabilities
/// pathway treats this query as best-effort and falls back to `0` if
/// this function returns an error.
///
/// # Errors
///
/// Returns an error if the `SELECT COUNT(*)` query fails.
pub fn dlq_size(conn: &rusqlite::Connection) -> Result<u64> {
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM signed_events_dlq", [], |r| r.get(0))
        .context("dlq_size: SELECT COUNT")?;
    Ok(u64::try_from(count).unwrap_or(0))
}
