// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Core event, error, and metrics types for deferred audit delivery.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use anyhow::{Context, Result};

use crate::governance::agent_action::{AgentAction, Decision};

/// #6106 — every path this module renders (the spool, staging and journal
/// paths sit next to the database, so they carry the `db =` value) goes
/// through the db-path display funnel, never `Path::display`.
pub(super) fn shown(path: &Path) -> String {
    crate::url_display::db_path_display(path)
}

/// Cluster-C SEC-3 (issue #767) — maximum number of times a sink will
/// retry a single audit append after a `SQLITE_CONSTRAINT_UNIQUE` race
/// (concurrent writer beat us to the same `sequence` value on the
/// `idx_signed_events_sequence` UNIQUE index). The BEGIN IMMEDIATE wrap
/// in `append_signed_event` should make true contention rare; this
/// retry budget is the safety belt. After exhausting it, the sink attempts
/// `signed_events_dlq` landing. If that also fails, it returns an explicit
/// error; journal-backed production delivery retains admitted spool evidence
/// for a later recovery attempt, so the failure is never silent.
pub(super) const APPEND_UNIQUE_RACE_MAX_RETRIES: usize = 5;

/// Delay the first panic retry by this many milliseconds. Retrying a
/// persistently panicking sink without a suspension point can monopolize a
/// Tokio worker and amplify panic-hook/log output.
pub(super) const PANIC_RETRY_BACKOFF_BASE_MS: u64 = 10;

/// Cap panic-retry backoff so a transiently repaired sink is retried while
/// persistent failure remains scheduler-friendly and operationally visible.
pub(super) const PANIC_RETRY_BACKOFF_MAX_MS: u64 = 1_000;
/// Production retry budget for one unresolved in-flight occurrence. Three
/// retries after the initial attempt preserve prefix order without allowing a
/// permanent sink failure to head-of-line block the queue indefinitely.
pub(super) const SUPERVISOR_MAX_RETRIES: u32 = 3;

/// Defensive upper bound for one journal frame. Refusal payloads are normally
/// only a few KiB; bounding recovery prevents a corrupt length prefix from
/// driving an unbounded allocation.
pub(super) const JOURNAL_MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
pub(super) const JOURNAL_MAX_FRAME_BYTES: u64 = JOURNAL_MAX_PAYLOAD_BYTES as u64 + 36;

/// Suffix for the per-occurrence crash spool used by new-format records.
pub(super) const JOURNAL_SPOOL_SUFFIX: &str = ".spool";
pub(super) const JOURNAL_SPOOL_MAX_ENTRIES: usize = 4_096;
pub(super) const JOURNAL_SPOOL_MAX_BYTES: u64 = 32 * 1024 * 1024;
pub(super) const JOURNAL_LEGACY_REPLAY_MAX_BYTES: u64 = 32 * 1024 * 1024;
pub(super) const JOURNAL_OVERFLOW_MARKER_LIMIT: usize = 256;
pub(super) const JOURNAL_OVERFLOW_PREFIX: &str = ".overflow-";
#[cfg(target_os = "macos")]
pub(super) const SPOOL_ANCESTOR_LABEL: &str = "deferred-audit spool ancestor";
pub(super) const JOURNAL_OVERFLOW_SATURATED: &str = ".overflow-saturated";
pub(super) const JOURNAL_OVERFLOW_MARKER_LABEL: &str = "deferred-audit overflow marker";
pub(super) const JOURNAL_PENDING_NAME_INVALID: &str =
    "deferred-audit pending filename is not canonical";
/// Stable fail-closed reason propagated when a blocking verdict cannot be
/// durably admitted to the deferred audit path.
pub const AUDIT_ADMISSION_FAILED: &str =
    "governance refusal audit admission failed; action remains blocked";

/// Wire-name for the deferred refusal audit row. Audit-side dashboards
/// filter on this string to surface storage-hook refusals separate
/// from the existing `governance.check` rows produced by the audited
/// `check_agent_action` path.
pub const GOVERNANCE_REFUSAL_EVENT_TYPE: &str = "governance.refusal";

/// One refusal captured by the storage hook, awaiting flush to the
/// `signed_events` chain.
///
/// All fields are owned (no borrows) so the event can cross the mpsc
/// channel boundary without lifetime gymnastics. `payload_bytes` is
/// the canonical-JSON encoding of `{action, decision}` — the same
/// shape the audited path commits to via
/// `agent_action::emit_check_event`. The drainer hashes this on the
/// way to `signed_events.payload_hash`.
#[derive(Debug, Clone)]
pub struct DeferredAuditEvent {
    /// Stable identity for one queue submission. [`DeferredAuditQueue::submit`]
    /// replaces this with a fresh UUID for every call, so submitting the same
    /// cloned event twice still represents two audit occurrences. The ID is
    /// journaled and reused as `signed_events.id`, which makes panic retry and
    /// crash recovery unambiguous. `None` is accepted only for legacy journal
    /// records written before occurrence IDs were introduced.
    pub occurrence_id: Option<String>,
    /// Agent identity at the moment of refusal (resolved from request
    /// or process context). Lands in `signed_events.agent_id`.
    pub agent_id: String,
    /// The action that was refused. Cloned from the hook input.
    pub action: AgentAction,
    /// The verdict — must be a BLOCKING variant (`Refuse` or
    /// `Escalate`, §22 PE-5); non-blocking events (Allow / Warn) do
    /// not enter the queue (the submit helpers gate on
    /// `Decision::is_blocking`).
    pub decision: Decision,
    /// Wall-clock timestamp of refusal. Lands in
    /// `signed_events.timestamp` as RFC3339.
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

impl DeferredAuditEvent {
    /// Build a deferred event from the hook's three inputs. Returns
    /// `None` when `decision` does not BLOCK the action — callers
    /// should only submit blocking verdicts to the queue (Allow /
    /// Warn paths do not chain-log a row). A blocking verdict is a
    /// `Refuse` OR an `Escalate` (§22 PE-5): both halt the action,
    /// so both chain-log here. The non-blocking Allow / Warn paths
    /// still return `None`.
    #[must_use]
    pub fn from_refusal(agent_id: &str, action: &AgentAction, decision: &Decision) -> Option<Self> {
        if !decision.is_blocking() {
            return None;
        }
        Some(Self {
            occurrence_id: Some(uuid::Uuid::new_v4().to_string()),
            agent_id: agent_id.to_string(),
            action: action.clone(),
            decision: decision.clone(),
            timestamp: chrono::Utc::now(),
        })
    }

    /// Extract the rule_id from the refusal verdict. Used by the
    /// drainer to surface the firing rule in the audit row's
    /// canonical payload.
    #[must_use]
    pub fn rule_id(&self) -> Option<&str> {
        match &self.decision {
            Decision::Refuse { rule_id, .. } | Decision::Escalate { rule_id, .. } => {
                Some(rule_id.as_str())
            }
            _ => None,
        }
    }

    /// Extract the refusal reason from the verdict (verbatim
    /// operator-authored string).
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        match &self.decision {
            Decision::Refuse { reason, .. } | Decision::Escalate { reason, .. } => {
                Some(reason.as_str())
            }
            _ => None,
        }
    }

    /// Canonical JSON shape the drainer hashes for
    /// `signed_events.payload_hash`. Stable across versions: a
    /// flat object with `action`, `decision`, `agent_id`,
    /// `timestamp` keys — same outline as
    /// `agent_action::emit_check_event` plus the agent + timestamp.
    ///
    /// # Errors
    ///
    /// Returns an error only if `serde_json` cannot serialize the
    /// action variant (in practice never happens for the canonical
    /// AgentAction shapes).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        let mut canonical = serde_json::json!({
            "action": self.action,
            "decision": self.decision,
            "agent_id": self.agent_id,
            "timestamp": self.timestamp.to_rfc3339(),
        });
        if let Some(occurrence_id) = &self.occurrence_id {
            canonical["occurrence_id"] = serde_json::Value::String(occurrence_id.clone());
        }
        serde_json::to_vec(&canonical).context("DeferredAuditEvent::canonical_bytes")
    }

    /// v0.8.0 PE-4 (#1732) — inverse of [`Self::canonical_bytes`]:
    /// decode a journal record's payload back into a
    /// `DeferredAuditEvent`. `AgentAction` / `Decision` are both
    /// `Deserialize`, so the flat `{action, decision, agent_id,
    /// timestamp}` object round-trips. Used by [`recover_deferred_audit`]
    /// to replay crash-durable journal records on boot.
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes are not the canonical JSON shape
    /// (missing field, undecodable variant, malformed timestamp). Recovery
    /// propagates that error and preserves the durable evidence, failing
    /// closed; only a physically incomplete trailing legacy frame is ignored.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let v: serde_json::Value =
            serde_json::from_slice(bytes).context("from_canonical_bytes: parse json")?;
        let action: AgentAction = serde_json::from_value(
            v.get("action")
                .cloned()
                .context("from_canonical_bytes: missing action")?,
        )
        .context("from_canonical_bytes: decode action")?;
        let decision: Decision = serde_json::from_value(
            v.get("decision")
                .cloned()
                .context("from_canonical_bytes: missing decision")?,
        )
        .context("from_canonical_bytes: decode decision")?;
        let agent_id = v
            .get("agent_id")
            .and_then(serde_json::Value::as_str)
            .context("from_canonical_bytes: missing agent_id")?
            .to_string();
        let ts_str = v
            .get("timestamp")
            .and_then(serde_json::Value::as_str)
            .context("from_canonical_bytes: missing timestamp")?;
        let timestamp = chrono::DateTime::parse_from_rfc3339(ts_str)
            .context("from_canonical_bytes: parse timestamp")?
            .with_timezone(&chrono::Utc);
        Ok(Self {
            occurrence_id: v
                .get("occurrence_id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
            agent_id,
            action,
            decision,
            timestamp,
        })
    }
}

/// v1.0.0 #3164 — the TERMINAL state of a deferred-audit drainer supervisor.
///
/// The supervisor used to `panic!` when a sink exhausted `max_restarts`. That
/// was deliberately fail-loud, but a panic in a `tokio::spawn`ed task kills
/// only THAT task: the daemon kept serving with the audit drainer permanently
/// dead, and nothing observed it until shutdown awaited the `JoinHandle`. The
/// state is now typed, returned from the supervisor, published on the shared
/// metrics the instant it is entered, and reported by `ai-memory doctor` —
/// so a fleet can SEE a dead drainer while the process is still running.
///
/// Fail-loud semantics are unchanged: the supervisor still stops rather than
/// advancing past an unresolved occurrence, and [`close_and_flush`] still
/// refuses to report a clean drain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DrainTerminalState {
    /// The sink kept returning `Err` and exhausted the restart budget.
    SinkUnresolved,
    /// The sink kept PANICKING and exhausted the restart budget.
    SinkPanicked,
}

impl DrainTerminalState {
    /// Numeric code published on the shared metrics. `0` is reserved for
    /// "running / never terminally failed".
    const CODE_RUNNING: u8 = 0;
    const CODE_SINK_UNRESOLVED: u8 = 1;
    const CODE_SINK_PANICKED: u8 = 2;

    /// The metric code for this state.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::SinkUnresolved => Self::CODE_SINK_UNRESOLVED,
            Self::SinkPanicked => Self::CODE_SINK_PANICKED,
        }
    }

    /// Decode a metric code. `None` means the drainer has not terminally
    /// failed.
    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            Self::CODE_SINK_UNRESOLVED => Some(Self::SinkUnresolved),
            Self::CODE_SINK_PANICKED => Some(Self::SinkPanicked),
            _ => None,
        }
    }

    /// Stable lowercase tag for logs, metrics labels, and the `doctor` fact.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SinkUnresolved => "sink_unresolved",
            Self::SinkPanicked => "sink_panicked",
        }
    }
}

/// v1.0.0 #3164 — the typed terminal failure of a deferred-audit drainer.
///
/// Replaces the two `panic!` sites in the supervisor. Carrying the cause as a
/// value (rather than a panic payload that only `JoinError::is_panic` could
/// observe) is what lets the shutdown path distinguish "the drainer stopped
/// because the sink is unresolvable" from "the supervisor task itself was
/// cancelled or aborted".
#[derive(Debug)]
pub enum DrainError {
    /// The sink remained unresolved across the whole restart budget. The
    /// in-flight occurrence was NOT advanced past.
    SinkUnresolved {
        /// The exhausted restart budget.
        max_restarts: u32,
        /// Rendered cause of the final failed append.
        detail: String,
    },
    /// The sink panicked on every attempt across the whole restart budget.
    /// The in-flight event is unflushed; journal recovery is available only
    /// when journaling was successfully enabled.
    SinkPanicked {
        /// The exhausted restart budget.
        max_restarts: u32,
    },
}

impl DrainError {
    /// The terminal state this error represents.
    #[must_use]
    pub fn terminal_state(&self) -> DrainTerminalState {
        match self {
            Self::SinkUnresolved { .. } => DrainTerminalState::SinkUnresolved,
            Self::SinkPanicked { .. } => DrainTerminalState::SinkPanicked,
        }
    }
}

impl std::fmt::Display for DrainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SinkUnresolved {
                max_restarts,
                detail,
            } => write!(
                f,
                "deferred_audit supervisor: sink remained unresolved and exhausted \
                 max_restarts={max_restarts}; refusing to advance beyond the in-flight \
                 occurrence: {detail}"
            ),
            Self::SinkPanicked { max_restarts } => write!(
                f,
                "deferred_audit supervisor: sink panicked and exhausted \
                 max_restarts={max_restarts}; drain is incomplete and the in-flight event \
                 is unflushed (journal recovery is available only when journaling was \
                 successfully enabled)"
            ),
        }
    }
}

impl std::error::Error for DrainError {}

/// v1.0.0 #3164 — the outcome of awaiting a deferred-audit supervisor.
///
/// `close_and_flush` used to return only `tokio::task::JoinError`, which
/// conflated "the supervisor panicked" with "the drainer gave up for a stated
/// reason". Both are still hard failures; they are now distinguishable.
#[derive(Debug)]
pub enum DrainFlushError {
    /// The supervisor task itself failed to join (panicked or was aborted).
    Join(tokio::task::JoinError),
    /// The supervisor exited with a typed terminal state.
    Drain(DrainError),
}

impl std::fmt::Display for DrainFlushError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Join(e) => write!(f, "deferred-audit supervisor join failed: {e}"),
            Self::Drain(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for DrainFlushError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Join(e) => Some(e),
            Self::Drain(e) => Some(e),
        }
    }
}

impl From<tokio::task::JoinError> for DrainFlushError {
    fn from(e: tokio::task::JoinError) -> Self {
        Self::Join(e)
    }
}

impl From<DrainError> for DrainFlushError {
    fn from(e: DrainError) -> Self {
        Self::Drain(e)
    }
}

/// Shared counters surfaced for observability. Cloning is cheap
/// (just `Arc` bumps); the public read path is on the queue handle.
#[derive(Debug, Clone, Default)]
pub struct DeferredAuditMetrics {
    /// Number of submission attempts. Includes events rejected during durable
    /// journal admission and events not delivered because the receiver closed.
    pub submitted: Arc<AtomicU64>,
    /// Number of drainer events terminally resident in `signed_events`,
    /// whether freshly appended or idempotently observed.
    pub appended: Arc<AtomicU64>,
    /// Number of submitted occurrences whose terminal chain/DLQ residence and
    /// required acknowledgement completed. This is the shutdown drain
    /// accounting counter; unresolved retry attempts never advance it.
    pub completed: Arc<AtomicU64>,
    /// Number of submit attempts that failed durable journal admission or
    /// channel delivery (drainer dropped / shutdown raced).
    pub send_failures: Arc<AtomicU64>,
    /// Number of drainer iterations that failed the sink append, landed in
    /// the DLQ, or terminated after exhausting the panic-restart budget. A
    /// non-zero value indicates degraded audit delivery; the supervisor
    /// surfaces the exact cause in tracing logs.
    pub append_failures: Arc<AtomicU64>,
    /// Number of sink panics observed by the supervisor. This includes a
    /// terminal panic that exhausts the configured restart budget.
    /// Should be zero in healthy operation.
    pub drainer_panics: Arc<AtomicU64>,
    /// Cluster-C SEC-3 (issue #767) — number of fresh rows this sink inserted
    /// into `signed_events_dlq` after exhausting the
    /// `SQLITE_CONSTRAINT_UNIQUE` retry budget or hitting a non-race chain
    /// error, which this sink does not retry. Surfaced via the capabilities-v3
    /// envelope's `approval.deferred_audit_dlq_size` field (live count
    /// query) and via this counter (cumulative since process boot).
    pub dlq_landed: Arc<AtomicU64>,
    /// Cluster-C SEC-3 (issue #767) — cumulative number of
    /// `SQLITE_CONSTRAINT_UNIQUE` race retries observed by the
    /// production sink. Every retry indicates the chain-head read
    /// raced a sibling-connection writer; a sustained non-zero value
    /// hints at write-contention pressure on the audit chain (e.g. a
    /// burst of refusals while the substrate writer is also churning
    /// out `memory_link.created` rows).
    pub unique_race_retries: Arc<AtomicU64>,
    /// v1.0.0 #3164 — the drainer supervisor's TERMINAL state, as a
    /// [`DrainTerminalState::code`] (`0` = running / never terminally failed).
    ///
    /// Published the instant the supervisor gives up, so the condition is
    /// observable while the daemon is still serving instead of only when the
    /// shutdown path finally awaits the `JoinHandle`. Read it through
    /// [`DeferredAuditMetrics::terminal_state`].
    pub terminal_state: Arc<AtomicU8>,
}

impl DeferredAuditMetrics {
    /// v1.0.0 #3164 — the drainer supervisor's terminal state, or `None` while
    /// it is running (or exited gracefully on a closed, fully-drained queue).
    ///
    /// A `Some(_)` here means audit delivery is DEAD for this process: the
    /// daemon may still be serving, but no further refusal will reach
    /// `signed_events`. Fleet operators alert on this.
    #[must_use]
    pub fn terminal_state(&self) -> Option<DrainTerminalState> {
        DrainTerminalState::from_code(self.terminal_state.load(Ordering::Relaxed))
    }

    /// Record the supervisor's terminal state. First writer wins, so the
    /// ORIGINAL cause survives a later observation.
    ///
    /// Also publishes the state on the Prometheus registry
    /// (`ai_memory_deferred_audit_drainer_terminal_state`), which is the
    /// surface a fleet alerts on: a daemon whose audit drainer is dead keeps
    /// serving requests, so the condition is invisible without it.
    pub(super) fn record_terminal_state(&self, state: DrainTerminalState) {
        if self
            .terminal_state
            .compare_exchange(
                DrainTerminalState::CODE_RUNNING,
                state.code(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            crate::metrics::registry()
                .deferred_audit_drainer_terminal_state
                .set(i64::from(state.code()));
        }
    }

    /// Number of events submitted since process boot.
    #[must_use]
    pub fn submitted_count(&self) -> u64 {
        self.submitted.load(Ordering::Relaxed)
    }

    /// Number of events observed terminally resident in `signed_events` since
    /// process boot, whether freshly appended or already present.
    #[must_use]
    pub fn appended_count(&self) -> u64 {
        self.appended.load(Ordering::Relaxed)
    }

    /// Number of occurrences with acknowledged terminal chain/DLQ residence.
    #[must_use]
    pub fn completed_count(&self) -> u64 {
        self.completed.load(Ordering::Relaxed)
    }

    /// Number of durable-admission or channel-delivery failures.
    #[must_use]
    pub fn send_failure_count(&self) -> u64 {
        self.send_failures.load(Ordering::Relaxed)
    }

    /// Number of failed append attempts, including retryable sink errors, DLQ
    /// residence, and exhausted panic-restart budgets.
    #[must_use]
    pub fn append_failure_count(&self) -> u64 {
        self.append_failures.load(Ordering::Relaxed)
    }

    /// Number of supervisor-observed drainer panics.
    #[must_use]
    pub fn panic_count(&self) -> u64 {
        self.drainer_panics.load(Ordering::Relaxed)
    }

    /// Cluster-C SEC-3 — cumulative number of fresh `signed_events_dlq` rows
    /// inserted by this sink since process boot.
    #[must_use]
    pub fn dlq_landed_count(&self) -> u64 {
        self.dlq_landed.load(Ordering::Relaxed)
    }

    /// Cluster-C SEC-3 — cumulative number of UNIQUE-constraint race
    /// retries observed by the production sink since process boot.
    #[must_use]
    pub fn unique_race_retry_count(&self) -> u64 {
        self.unique_race_retries.load(Ordering::Relaxed)
    }
}
