// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Configuration, watermark state, pure poll-decision logic, and report
//! types for the L3 substrate watcher (`crate::recover::watcher`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::recover::line_file::{LineFileState, WatchSource};
use crate::recover::transcript_paths::HostKind;
use crate::recover::{DEFAULT_RECOVER_LIMIT, RecoverReport};

/// Floor on the operator-configurable poll interval. Below this the
/// watcher would busy-poll the filesystem for no practical benefit —
/// host transcripts are written per-turn, not sub-second.
pub const MIN_POLL_INTERVAL_SECS: u64 = 1;

/// Ceiling on the operator-configurable poll interval. Above this the
/// L3 backstop stops being meaningfully "continuous"; the L2
/// recover-on-boot backstop already covers unbounded session-boundary
/// gaps.
pub const MAX_POLL_INTERVAL_SECS: u64 = 3600;

/// Default poll interval when the operator doesn't override it.
/// Bridges the gap between L1 (per-turn, if the agent behaves) and L2
/// (session-boundary) without materially increasing DB load — an
/// unchanged-host tick costs zero DB opens.
pub const DEFAULT_POLL_INTERVAL_SECS: u64 = 5;

/// Shutdown-flag check granularity for the blocking daemon loop.
/// Mirrors `curator::run_daemon`'s 500ms tick.
pub(super) const SHUTDOWN_POLL_TICK: Duration = Duration::from_millis(500);

/// Default per-host, per-tick atomisation cap. Mirrors
/// [`DEFAULT_RECOVER_LIMIT`] so the watcher's FIRST tick against a
/// pre-existing, never-recovered transcript can't blow past a sane
/// bound in one call — the remainder is picked up on later ticks since
/// the dedup table + fast-path watermark only ever advance forward.
pub const DEFAULT_WATCH_LIMIT: usize = DEFAULT_RECOVER_LIMIT;

/// Max number of extra re-parse attempts the `Ok`-arm bounded-retry
/// (issue #2150) makes for a single `(mtime, len)` delta whose recovery
/// returned `Ok(report)` with `report.errors` set — a per-turn write
/// that failed *transiently* (e.g. `SQLITE_BUSY` on the per-turn
/// `BEGIN IMMEDIATE` while a live MCP session holds the write lock) but
/// rolled back atomically, so it is retryable. The `#2134` Err-arm
/// retry only covers the hard `Err` case; this bounds the
/// `Ok`-with-embedded-errors case so the failed turn is retried across
/// ticks instead of being stranded once the transcript goes static.
///
/// The bound is what makes this CONVERGE (issue #2126): a
/// *persistently*-erroring turn (a validation reject / quota that never
/// clears) is re-parsed at most `WATCH_RECOVERY_MAX_RETRIES` times per
/// delta, then the watermark advances and re-parsing stops — never the
/// unbounded busy-loop #2126 case (b) forbids (M-DOCUMENTED-MAGIC:
/// documented magic value).
pub const WATCH_RECOVERY_MAX_RETRIES: u8 = 3;

/// Clamp an operator-supplied poll interval (seconds) into the sane
/// `[MIN_POLL_INTERVAL_SECS, MAX_POLL_INTERVAL_SECS]` band.
#[must_use]
pub fn clamp_poll_interval(secs: u64) -> Duration {
    Duration::from_secs(secs.clamp(MIN_POLL_INTERVAL_SECS, MAX_POLL_INTERVAL_SECS))
}

/// Hosts the watcher polls when the operator doesn't restrict via
/// `--host`. Deliberately excludes [`HostKind::Auto`] — the watcher
/// tracks each concrete host's candidate independently (rather than
/// `Auto`'s cross-host "most-recent wins" union) so a Claude Code
/// session and a concurrent Codex session are BOTH captured, not just
/// whichever one most recently touched disk.
#[must_use]
pub fn default_watch_hosts() -> Vec<HostKind> {
    vec![HostKind::ClaudeCode, HostKind::Codex, HostKind::Gemini]
}

/// Per-host last-observed file identity + freshness. `None`/default
/// means "no transcript resolved for this host as of the last tick" —
/// a legitimate steady state (no agent of that kind has written here
/// yet).
#[derive(Debug, Clone, Default)]
pub struct HostPollState {
    pub(super) path: Option<PathBuf>,
    pub(super) mtime: Option<SystemTime>,
    pub(super) len: u64,
    /// `true` when the LAST recovery for this host hit the per-tick
    /// `--limit` cap (`RecoverReport.lines_skipped_limit > 0`), leaving
    /// an un-drained tail. The next tick MUST re-run recovery even when
    /// the file's `(mtime, len)` are unchanged, or the remainder of an
    /// oversized transcript that then goes static is never recovered
    /// (issue #2117 — contradicting the module doc "the remainder is
    /// picked up on later ticks"). Dedup keeps the re-poll idempotent:
    /// already-atomised lines are skipped, only the tail advances.
    pub(super) pending_drain: bool,
    /// Bounded-retry budget spent on the CURRENTLY-armed `(mtime, len)`
    /// watermark (issue #2150). `0` = not retrying (the steady state);
    /// `> 0` = a prior tick's recovery returned `Ok(report)` with
    /// `report.errors` set (a *transient* per-turn write failure that
    /// rolled back), so the same delta is being re-parsed to retry the
    /// failed turn. Acts as the "armed" signal for change-detection the
    /// same way [`pending_drain`](Self::pending_drain) does: while it is
    /// `> 0`, [`decide_poll`] forces `Recover` even on a byte-identical
    /// static file, so the failed turn is retried instead of stranded.
    /// Capped at [`WATCH_RECOVERY_MAX_RETRIES`] then RESET to `0` (with
    /// the watermark advanced) so a permanently-erroring turn CONVERGES
    /// (issue #2126) rather than busy-looping. Also reset to `0` whenever
    /// a genuine new `(mtime, len)` delta is observed — a fresh capture
    /// opportunity gets a fresh budget.
    pub(super) retry_attempts: u8,
}

/// The per-host diff decision for a single poll tick — the PURE core of
/// [`super::poll_once`]'s change detection, split out so the new-file /
/// unchanged / grown / limit-tail branches are directly unit-testable
/// without a real `$HOME`-rooted resolver walk (issue #2118). Given the
/// prior [`HostPollState`] plus this tick's freshly-observed candidate
/// path + `(mtime, len)`, it decides whether recovery must run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollDecision {
    /// No transcript candidate resolved this tick — a benign steady
    /// state. `poll_once` clears any prior state and does not touch the
    /// DB.
    NoCandidate,
    /// A candidate resolved but it is byte-identical to the last
    /// observation (same path, `mtime`, and `len`) AND no prior tick
    /// left an un-drained limit-tail — skip recovery for this tick.
    Unchanged,
    /// Recovery must run: a new path, a grown / mtime-advanced file, OR
    /// an identical-but-still-draining file whose prior tick capped out
    /// on `--limit` (`pending_drain`, issue #2117).
    Recover,
}

/// Pure change-detection decision for one host-tick. See
/// [`PollDecision`]. Deliberately free of any filesystem / DB / resolver
/// side effect so every branch is covered by fast unit tests.
#[must_use]
pub fn decide_poll(
    prev: &HostPollState,
    candidate: Option<&std::path::Path>,
    observed_mtime: Option<SystemTime>,
    observed_len: u64,
) -> PollDecision {
    let Some(path) = candidate else {
        return PollDecision::NoCandidate;
    };
    let identical = prev.path.as_deref() == Some(path)
        && prev.mtime == observed_mtime
        && prev.len == observed_len;
    // An armed retry budget (`retry_attempts > 0`, issue #2150) forces
    // `Recover` on a byte-identical static file exactly as an un-drained
    // limit-tail (`pending_drain`, #2117) does: a prior tick's recovery
    // returned `Ok(report)` with a *transient* per-turn write failure, so
    // the same delta must be re-parsed to retry the failed turn (dedup
    // keeps it idempotent). The budget is bounded (#2126), so this cannot
    // busy-loop.
    if identical && !prev.pending_drain && prev.retry_attempts == 0 {
        PollDecision::Unchanged
    } else {
        PollDecision::Recover
    }
}

/// Compose the operator-facing WARN emitted when the issue #2150 bounded
/// retry gives up on a delta whose recovery keeps returning embedded
/// per-turn errors ([`WATCH_RECOVERY_MAX_RETRIES`] attempts exhausted).
/// Extracted as a pure function (M-REGULAR-FN) so the stranded-turn count
/// + remediation text are unit-testable without a `tracing` subscriber.
/// Names the stranded-turn count and the two remediations the operator
/// has: `touch` the transcript so its `(mtime, len)` changes and the
/// watcher re-detects the delta, or re-run the in-session L2 rehydrator.
#[must_use]
pub(super) fn exhaustion_warning(
    host: HostKind,
    transcript: &std::path::Path,
    stranded: usize,
) -> String {
    let transcript = transcript.display();
    format!(
        "L3 watch [{host}]: bounded recovery retry exhausted after \
         {WATCH_RECOVERY_MAX_RETRIES} attempt(s) — {stranded} turn(s) still failing \
         capture on {transcript} and will NOT be retried further; remediation: \
         `touch {transcript}` to re-detect the delta, or re-run \
         `ai-memory recover-previous-session`",
        host = host.as_str(),
    )
}

/// Poll-loop configuration. Built once at CLI dispatch time and moved
/// into the blocking daemon body.
///
/// `Debug` is hand-written: the SAL `store` field is `Arc<dyn MemoryStore>`,
/// which is not `Debug` (E0277 under `--features sal`). Presence is logged;
/// the handle itself is not (API-04 — the store is not a printable value).
#[derive(Clone)]
pub struct WatchConfig {
    /// Hosts to poll every tick. See [`default_watch_hosts`].
    pub hosts: Vec<HostKind>,
    /// #3587 U2 — line-file sources (`--host file:<path>`, repeatable).
    /// [`HostKind`] stays transcript-only; these live beside it.
    pub line_files: Vec<PathBuf>,
    /// Interval between ticks. Always pre-clamped via
    /// [`clamp_poll_interval`] by the CLI surface.
    pub poll_interval: Duration,
    /// agent_id to attribute captured memories to.
    pub agent_id: String,
    /// Namespace override; `None` defers to `RecoverOpts`'s own
    /// default-namespace resolution.
    pub namespace: Option<String>,
    /// Max lines atomised per host, per tick.
    pub limit: usize,
    /// Parse + report only, no writes.
    pub dry_run: bool,
    /// #3587 U2 — when set (sal build, postgres store URL), transcript
    /// recovery and line-file ingest write through the SAL
    /// `recover_turn_idempotent` path instead of the local sqlite file.
    #[cfg(feature = "sal")]
    pub store: Option<std::sync::Arc<dyn crate::store::MemoryStore>>,
}

impl std::fmt::Debug for WatchConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut ds = f.debug_struct("WatchConfig");
        ds.field("hosts", &self.hosts)
            .field("line_files", &self.line_files)
            .field("poll_interval", &self.poll_interval)
            .field("agent_id", &self.agent_id)
            .field("namespace", &self.namespace)
            .field("limit", &self.limit)
            .field("dry_run", &self.dry_run);
        #[cfg(feature = "sal")]
        {
            ds.field(
                "store",
                &self.store.as_ref().map(|_| "Arc<dyn MemoryStore>"),
            );
        }
        ds.finish()
    }
}

impl WatchConfig {
    /// Sensible defaults for a given agent_id; callers override any
    /// field that diverges (mirrors `RecoverOpts::for_session_start_hook`).
    #[must_use]
    pub fn new(agent_id: String) -> Self {
        Self {
            hosts: default_watch_hosts(),
            line_files: Vec::new(),
            poll_interval: Duration::from_secs(DEFAULT_POLL_INTERVAL_SECS),
            agent_id,
            namespace: None,
            limit: DEFAULT_WATCH_LIMIT,
            dry_run: false,
            #[cfg(feature = "sal")]
            store: None,
        }
    }
}

/// Outcome of a single per-host poll attempt this tick. Serialized for
/// `--once`/`--json` reporting and for the periodic daemon-mode
/// tracing summary.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HostTickOutcome {
    /// Which source this outcome is for. Transcript hosts serialize as
    /// the kebab-case [`HostKind`] tag (byte-identical `--json` wire);
    /// line-file sources serialize as `file:<abs path>`.
    pub host: WatchSource,
    /// `true` when this tick detected a change (new/modified/grown
    /// transcript) and ran a recovery parse.
    pub changed: bool,
    /// Populated only when `changed` — the recovery report from the
    /// shared L2 pipeline.
    pub recover_report: Option<RecoverReport>,
    /// Best-effort error (e.g. a recovery DB-open failure). A per-host
    /// error never aborts the tick for the remaining hosts.
    pub error: Option<String>,
}

impl HostTickOutcome {
    pub(super) fn unchanged(host: HostKind) -> Self {
        Self {
            host: WatchSource::Transcript(host),
            changed: false,
            recover_report: None,
            error: None,
        }
    }

    pub(super) fn unchanged_file(path: PathBuf) -> Self {
        Self {
            host: WatchSource::LineFile(path),
            changed: false,
            recover_report: None,
            error: None,
        }
    }
}

/// Per-run poll watermarks for transcript hosts and line-file sources.
#[derive(Debug, Default)]
pub struct WatchPollState {
    /// Last-observed `(path, mtime, len)` per [`HostKind`].
    pub hosts: HashMap<HostKind, HostPollState>,
    /// Last-observed `(dev, ino, len, offset)` per line-file path.
    pub files: HashMap<PathBuf, LineFileState>,
}

/// Cumulative report across one or more ticks — the `--once`/`--json`
/// wire shape and the daemon-mode periodic tracing-summary source.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WatchReport {
    /// Total ticks run so far (1 for `--once`).
    pub ticks: u64,
    /// Total host-ticks across all ticks where a change was detected.
    pub changes_detected: u64,
    /// Total new memories atomised across every tick.
    pub memories_captured: u64,
    /// Total per-host errors across every tick.
    pub errors: u64,
    /// Per-host outcomes for the MOST RECENT tick only (bounds the
    /// JSON payload for long-running `--daemon` reporting; the
    /// cumulative counters above cover the full run).
    pub last_tick: Vec<HostTickOutcome>,
}

impl WatchReport {
    /// Fold one tick's outcomes into the cumulative counters and
    /// replace `last_tick`.
    pub fn absorb_tick(&mut self, outcomes: Vec<HostTickOutcome>) {
        self.ticks += 1;
        for o in &outcomes {
            if o.changed {
                self.changes_detected += 1;
            }
            if let Some(r) = &o.recover_report {
                // Count the REAL number of lines atomised this tick, NOT
                // `memories_created.len()` — the latter is truncated to
                // `QUIET_MEMORY_ID_PREVIEW_CAP` (10) because `poll_once`
                // runs recovery in `quiet` mode, and DEFAULT_WATCH_LIMIT
                // (100) ≫ 10, so the headline metric would under-report
                // by up to 10× in the common case (issue #2116).
                // `lines_atomised` is the untruncated count (and, in
                // `--dry-run`, the would-be-written count).
                self.memories_captured += u64::from(r.lines_atomised);
                // Surface errors EMBEDDED in an otherwise-successful
                // `RecoverReport` (a transcript parse failure returns
                // `Ok(report)` with `report.errors` set — the deliberate
                // never-wedge contract in `recover_from_transcript`; per-turn
                // `write_recovered_turn` failures land here too). Without
                // this a parse-failed tick counted these as zero and the
                // `errors_total` metric lied (issue #2136). The `Ok` arm sets
                // `o.error = None`, so this never double-counts with the
                // outcome-level bump below.
                self.errors += u64::try_from(r.errors.len()).unwrap_or(u64::MAX);
            }
            if o.error.is_some() {
                self.errors += 1;
            }
        }
        self.last_tick = outcomes;
    }
}
