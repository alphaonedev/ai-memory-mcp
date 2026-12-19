// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 substrate watcher — continuous, std-only poll-based filesystem
//! capture daemon (issue [#1978](https://github.com/alphaonedev/ai-memory-mcp/issues/1978),
//! the L3 layer of the #1389 layered-capture architecture).
//!
//! ## Poll (portable default) + OPT-IN `notify` event path
//!
//! The canonical L3 design (policy memory `f62cb182`, #1389 design
//! comment) describes "a daemon thread subscribing to filesystem
//! notifications (the `notify` crate: inotify / `FSEvents` /
//! `ReadDirectoryChangesW`)". This module's **std-only bounded poll
//! loop** (`std::fs::metadata` mtime/size diffing) is the portable
//! default — continuous, bounded, backend-agnostic capture across every
//! known host transcript directory, feeding the shared L2 parser pipeline
//! with L2-identical idempotency, and depending on NO external crate.
//!
//! With the OPT-IN `fs-notify` cargo feature compiled in (issue #1978;
//! the `notify` crate add was operator-authorized 2026-07-18), an
//! inotify/`FSEvents`/`ReadDirectoryChangesW` event-driven path runs
//! ALONGSIDE this poll loop — see [`notify_backed_watch`]. It only
//! changes WHEN a recovery pass runs; it triggers the SAME [`poll_once`]
//! funnel on a filesystem event and FALLS BACK to this poll loop on any
//! init failure, so the poll path stays the load-bearing default and the
//! build is byte-identical when the feature is off.
//!
//! ## Mechanism
//!
//! [`run_watch_daemon`] ticks every `poll_interval` (operator-clamped
//! to [`MIN_POLL_INTERVAL_SECS`]..=[`MAX_POLL_INTERVAL_SECS`]). Each
//! tick, for every watched [`HostKind`] it resolves that host's current
//! most-recently-modified transcript candidate via
//! [`transcript_paths::resolve_transcript`] — the SAME resolver L2
//! (`recover_from_transcript`) uses — reads that file's `(mtime, len)`
//! via `std::fs::metadata`, and compares against the last-observed
//! state for that host ([`poll_once`]). On a detected change (new
//! file, size growth, or mtime advance) it calls
//! [`super::recover_from_transcript`] with that exact path pinned as
//! `transcript_override`, so the new lines are parsed via the shared L2
//! parser table, deduped through `transcript_line_dedup` (the same
//! idempotency L2 and L4 share), and atomised — identical semantics to
//! a manual `ai-memory recover-previous-session` run, just triggered by
//! the poll tick instead of a session boundary.
//!
//! An unchanged host costs one directory-listing + a handful of
//! `stat(2)`-class calls per tick (no DB touch at all); a changed host
//! additionally pays one `recover_from_transcript` call (parse + dedup
//! + write, bounded by `--limit` exactly as the L2 CLI/MCP surfaces
//! are). A stat/parse failure on one host never affects the others
//! (graceful per-host degradation — the same "never wedge the caller"
//! contract L2 documents).
//!
//! ## Shutdown
//!
//! [`run_watch_daemon`] is a synchronous, blocking function (mirrors
//! [`crate::curator::run_daemon`]) driven by an `Arc<AtomicBool>`
//! checked every [`SHUTDOWN_POLL_TICK`]. The CLI async wrapper
//! (`cli::watch::run_watch_daemon_with_primitives`) bridges a
//! `tokio::sync::Notify` (fired on SIGINT, or — on unix — SIGTERM; see
//! `crate::cli::watch::run`) into that flag via `spawn_blocking` — the
//! identical bridge the curator daemon uses.
//!
//! ## Opt-in
//!
//! The watcher never runs unless an operator explicitly invokes
//! `ai-memory watch --once` or `ai-memory watch --daemon`. There is no
//! implicit activation from `serve`, `mcp`, or any other surface.

mod line_files;
mod state;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use super::line_file::WatchSource;
use super::transcript_paths::{self, HostKind};
use super::{RecoverOpts, RecoverReport, recover_from_transcript};

pub use state::{
    DEFAULT_POLL_INTERVAL_SECS, DEFAULT_WATCH_LIMIT, HostPollState, HostTickOutcome,
    MAX_POLL_INTERVAL_SECS, MIN_POLL_INTERVAL_SECS, PollDecision, WATCH_RECOVERY_MAX_RETRIES,
    WatchConfig, WatchPollState, WatchReport, clamp_poll_interval, decide_poll,
    default_watch_hosts,
};
use state::{SHUTDOWN_POLL_TICK, exhaustion_warning};

/// Run exactly one poll tick against every configured host, mutating
/// `states` with the freshly observed `(path, mtime, len)` per host and
/// returning the per-host outcome. Deliberately free of any sleep/loop
/// concern so it is directly unit-testable — [`run_watch_daemon`] is a
/// thin sleep-and-repeat wrapper around this function. The pure
/// new/unchanged/grown/limit-tail branch decision lives in
/// [`decide_poll`] (issue #2118).
///
/// Each tick resolves each host's transcript candidate against the
/// process working directory. The daemon deliberately tracks the
/// project rooted at the directory it was launched from; that directory
/// is invariant for the process's lifetime, so re-reading it every tick
/// (rather than capturing it once) is a harmless equivalent — a
/// `watch --daemon` started from a given cwd watches THAT cwd's session
/// transcripts for its whole run.
///
/// # Panics
///
/// Does not panic.
#[must_use]
pub fn poll_once(
    db_path: &std::path::Path,
    cfg: &WatchConfig,
    states: &mut WatchPollState,
) -> Vec<HostTickOutcome> {
    poll_once_with_resolver(db_path, cfg, states, transcript_paths::resolve_transcript)
}

/// [`poll_once`] with an injectable transcript resolver. The production
/// entry point [`poll_once`] passes [`transcript_paths::resolve_transcript`]
/// (which walks the real `$HOME`-rooted host directories); unit tests
/// inject a pure resolver so they can drive the change-detection +
/// recovery wiring hermetically instead of depending on the ambient
/// filesystem (M-MOCKABLE-SYSCALLS; issue #2118).
///
/// # Panics
///
/// Does not panic.
#[must_use]
pub fn poll_once_with_resolver<R>(
    db_path: &std::path::Path,
    cfg: &WatchConfig,
    states: &mut WatchPollState,
    resolve: R,
) -> Vec<HostTickOutcome>
where
    R: Fn(HostKind, &std::path::Path) -> Result<Option<PathBuf>, transcript_paths::ResolveError>,
{
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut outcomes = Vec::with_capacity(cfg.hosts.len().saturating_add(cfg.line_files.len()));

    for &host in &cfg.hosts {
        let candidate = match resolve(host, &cwd) {
            Ok(p) => p,
            Err(e) => {
                outcomes.push(HostTickOutcome {
                    host: WatchSource::Transcript(host),
                    changed: false,
                    recover_report: None,
                    error: Some(format!("resolve_transcript: {e}")),
                });
                continue;
            }
        };

        let entry = states.hosts.entry(host).or_default();

        // Observe this tick's freshness (a no-candidate tick observes
        // nothing), then let the pure decider pick the branch.
        let metadata = candidate.as_ref().and_then(|p| std::fs::metadata(p).ok());
        let mtime = metadata.as_ref().and_then(|m| m.modified().ok());
        let len = metadata.as_ref().map_or(0, std::fs::Metadata::len);

        match decide_poll(entry, candidate.as_deref(), mtime, len) {
            PollDecision::NoCandidate => {
                // No transcript for this host as of this tick — clear any
                // prior state (a previously-resolved file may have been
                // deleted / rotated away) and move on; benign steady
                // state.
                *entry = HostPollState::default();
                outcomes.push(HostTickOutcome::unchanged(host));
            }
            PollDecision::Unchanged => {
                outcomes.push(HostTickOutcome::unchanged(host));
            }
            PollDecision::Recover => {
                // `candidate` is `Some` on this branch (decide_poll only
                // returns `Recover`/`Unchanged` when a candidate
                // resolved).
                let path = candidate.expect("Recover implies a resolved candidate");

                // Issue #2150 counter-reset: a Recover driven by a GENUINE
                // new `(mtime, len)` delta (distinct from the currently-armed
                // retry watermark) is a fresh capture opportunity, so it gets
                // a fresh retry budget. Only a re-poll of the SAME armed
                // watermark (a `retry_attempts > 0` re-detection of a static
                // file) keeps its running count. Computed BEFORE the watermark
                // is advanced below so a flaky-but-progressing transcript
                // never exhausts its budget prematurely.
                let same_as_armed_watermark = entry.path.as_deref() == Some(path.as_path())
                    && entry.mtime == mtime
                    && entry.len == len;
                if !same_as_armed_watermark {
                    entry.retry_attempts = 0;
                }

                // Detected: a new path, the same path grew / its mtime
                // advanced, OR a prior tick left an un-drained limit-tail
                // (issue #2117). Feed the change into the shared L2
                // recovery pipeline, pinning the exact path this tick
                // observed (bypassing the resolver's own re-walk since
                // we've already picked the winner for this tick).
                //
                // `bypass_fast_path` is set: the watcher has already made
                // its own `(mtime, len)` change decision above, so the L2
                // watermark short-circuit is redundant here — and, on a
                // `pending_drain` re-drain whose watermark advanced past
                // the now-static file's mtime, it would fast-path past the
                // un-drained tail and silently strand it (issue #2126,
                // re-opening the #2117 loss). Bypassing makes recovery
                // actually parse so the tail drains across ticks; dedup
                // keeps every re-parse idempotent.
                let opts = RecoverOpts {
                    host,
                    transcript_override: Some(path.clone()),
                    since_iso: None,
                    namespace: cfg.namespace.clone(),
                    limit: cfg.limit,
                    dry_run: cfg.dry_run,
                    quiet: true,
                    agent_id: cfg.agent_id.clone(),
                    bypass_fast_path: true,
                };

                match recover_one(db_path, cfg, &opts) {
                    Ok(report) => {
                        // Issue #2150 — bounded retry of the `Ok`-with-
                        // embedded-errors case. A recovery that returns
                        // `Ok(report)` with `report.errors` set had a per-turn
                        // write fail TRANSIENTLY (e.g. `SQLITE_BUSY` on the
                        // per-turn `BEGIN IMMEDIATE` while a live MCP session
                        // holds the write lock) and roll back atomically — no
                        // dedup row, so the turn is retryable. The #2134
                        // Err-arm retry does NOT cover this (it is `Ok`, not
                        // `Err`); left unhandled the watermark would advance
                        // and, if the transcript then went static, the failed
                        // turn would be stranded forever (the L2 boot backstop
                        // is fast-path-gated, src/recover/mod.rs:373-385).
                        //
                        // So when a non-dry-run tick returns embedded errors
                        // and the retry budget is not spent, ADVANCE the
                        // watermark (so a later genuine delta is
                        // distinguishable for the counter-reset above) but ARM
                        // the retry (`retry_attempts > 0`), which forces
                        // `decide_poll` to `Recover` the SAME static delta next
                        // tick — dedup keeps the re-parse idempotent, exactly
                        // like the #2134 Err lane. The budget is BOUNDED to
                        // `WATCH_RECOVERY_MAX_RETRIES`: a permanently-erroring
                        // turn (validation reject, quota — errors that never
                        // clear) is re-parsed at most that many times per delta
                        // and then CONVERGES (watermark advances, counter
                        // resets, re-parsing stops), never the unbounded
                        // busy-loop #2126 case (b) forbids. `--dry-run` never
                        // arms a retry (no dedup rows ⇒ no progress ⇒ it would
                        // busy-loop, the same guard as `pending_drain`).
                        let retry_armed = !cfg.dry_run
                            && !report.errors.is_empty()
                            && entry.retry_attempts < WATCH_RECOVERY_MAX_RETRIES;

                        // Advance the `(path, mtime, len)` watermark (issue
                        // #2134 committed it only on the `Ok` arm; that still
                        // holds — a hard `Err` leaves it unadvanced below). On
                        // the retry path advancing is safe *because* the armed
                        // counter re-detects the delta regardless.
                        entry.path = Some(path);
                        entry.mtime = mtime;
                        entry.len = len;

                        if retry_armed {
                            // M-DOCUMENTED-MAGIC / num-overflow-explicit: the
                            // `< WATCH_RECOVERY_MAX_RETRIES` guard bounds the
                            // `u8` so `+ 1` cannot overflow.
                            entry.retry_attempts += 1;
                        } else {
                            // Success, OR the retry budget is exhausted. On
                            // EXHAUSTION with errors still present, emit a WARN
                            // naming the stranded-turn count + remediation so
                            // the loss is loud, not silent (issue #2136 made it
                            // visible; this makes the give-up explicit).
                            if !cfg.dry_run
                                && !report.errors.is_empty()
                                && entry.retry_attempts >= WATCH_RECOVERY_MAX_RETRIES
                            {
                                // obs-error-chain / M-LOG-STRUCTURED: surfaced
                                // once, at the give-up boundary, with the
                                // actionable remediation. `entry.path` was just
                                // set to the observed path above.
                                if let Some(stranded_path) = entry.path.as_deref() {
                                    tracing::warn!(
                                        "{}",
                                        exhaustion_warning(
                                            host,
                                            stranded_path,
                                            report.errors.len()
                                        )
                                    );
                                }
                            }
                            entry.retry_attempts = 0;
                        }

                        // Carry an un-drained limit-tail forward so the
                        // next tick re-runs recovery on the (now static)
                        // file until every deduped line is consumed
                        // (issue #2117). In `--dry-run` NO dedup rows are
                        // written, so a re-drain can never make progress —
                        // every tick would re-parse the same first `limit`
                        // lines forever (a busy-loop). So dry-run never
                        // arms `pending_drain`: one inspection parse per
                        // detected `(mtime, len)` change, then the next
                        // identical tick short-circuits to `Unchanged`
                        // (issue #2126 case (b)).
                        entry.pending_drain = !cfg.dry_run && report.lines_skipped_limit > 0;
                        outcomes.push(HostTickOutcome {
                            host: WatchSource::Transcript(host),
                            changed: true,
                            recover_report: Some(report),
                            error: None,
                        });
                    }
                    Err(e) => {
                        // Recovery failed (a transient DB-open error while a
                        // live MCP session shares the DB, or a partial
                        // write). Leave the prior `(path, mtime, len)`
                        // watermark UNADVANCED and `pending_drain` UNTOUCHED
                        // (issue #2134): the next tick then re-detects the
                        // SAME `(mtime, len)` delta — or the still-armed
                        // `pending_drain` for a failed drain re-run — and
                        // retries recovery even on a now-static transcript.
                        // Dedup keeps the retry idempotent; it is bounded to
                        // one attempt per `--interval-secs` tick and
                        // CONVERGES once the transient failure clears (unlike
                        // the non-converging dry-run re-parse #2126 case (b)
                        // guards against), so it is not a busy-loop of that
                        // kind. Embedded per-turn `RecoverReport.errors` on
                        // the `Ok` arm are surfaced separately (issue #2136).
                        outcomes.push(HostTickOutcome {
                            host: WatchSource::Transcript(host),
                            changed: true,
                            recover_report: None,
                            error: Some(e.to_string()),
                        });
                    }
                }
            }
        }
    }

    outcomes.extend(line_files::poll_line_files_sqlite(
        db_path,
        cfg,
        &mut states.files,
    ));
    outcomes
}

fn recover_one(
    db_path: &std::path::Path,
    cfg: &WatchConfig,
    opts: &RecoverOpts,
) -> Result<RecoverReport, super::RecoverError> {
    #[cfg(not(feature = "sal"))]
    let _ = cfg;
    #[cfg(feature = "sal")]
    if let Some(store) = cfg.store.as_ref() {
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                return handle.block_on(super::recover_from_transcript_store(store.as_ref(), opts));
            }
            Err(_) => {
                return Err(super::RecoverError::InvalidOpts(
                    "SAL recover requires a tokio runtime (no silent sqlite fallback)".to_string(),
                ));
            }
        }
    }
    recover_from_transcript(db_path, opts)
}

/// Emit the per-host tracing summary for the CHANGED outcomes of one
/// tick. Shared by the std-only poll loop
/// ([`run_watch_daemon_with_resolver`]) and the OPT-IN `fs-notify` event
/// loop ([`notify_backed_watch`]) so both surface identical
/// operator-facing logs.
fn log_changed_outcomes(outcomes: &[HostTickOutcome]) {
    for o in outcomes.iter().filter(|o| o.changed) {
        if let Some(e) = &o.error {
            tracing::warn!("L3 watch: {} tick error: {e}", o.host.as_label());
        } else if let Some(r) = &o.recover_report {
            tracing::info!(
                "L3 watch: {} captured {} new memories \
                 (skipped_dedup={}, skipped_limit={}, errors={})",
                o.host.as_label(),
                // `lines_atomised`, not the quiet-truncated
                // `memories_created.len()` (issue #2116).
                r.lines_atomised,
                r.lines_skipped_dedup,
                r.lines_skipped_limit,
                r.errors.len(),
            );
        }
    }
}

/// Blocking L3 daemon body. Loops until `shutdown` flips, sleeping in
/// [`SHUTDOWN_POLL_TICK`] increments between full `cfg.poll_interval`
/// ticks (mirrors [`crate::curator::run_daemon`]'s shutdown-check
/// granularity). Never panics on a per-host recovery failure — see
/// [`poll_once`]'s per-host error handling.
///
/// When the OPT-IN `fs-notify` feature is compiled in (issue #1978), the
/// event-driven inotify/FSEvents/ReadDirectoryChangesW loop is tried
/// FIRST; it FALLS BACK to the poll loop below on any init failure
/// (unsupported platform, watch-limit exhaustion, no watchable directory,
/// or a mid-run watcher fault) so capture NEVER silently stops (North
/// Star: DEGRADE, never corrupt). When the feature is off the notify
/// block is compiled out and this function is byte-identical to the
/// std-only poll loop — the poll watcher stays the portable default.
pub fn run_watch_daemon(db_path: PathBuf, cfg: WatchConfig, shutdown: Arc<AtomicBool>) {
    #[cfg(feature = "fs-notify")]
    {
        if run_watch_daemon_notify(&db_path, &cfg, &shutdown) {
            return;
        }
    }
    run_watch_daemon_with_resolver(db_path, cfg, shutdown, transcript_paths::resolve_transcript);
}

/// [`run_watch_daemon`] with an injectable transcript resolver, so the
/// shutdown-latency test can drive the loop without walking the real
/// `$HOME`-rooted host directories (M-MOCKABLE-SYSCALLS; issue #2118).
/// Production uses [`run_watch_daemon`].
pub fn run_watch_daemon_with_resolver<R>(
    db_path: PathBuf,
    cfg: WatchConfig,
    shutdown: Arc<AtomicBool>,
    resolve: R,
) where
    R: Fn(HostKind, &std::path::Path) -> Result<Option<PathBuf>, transcript_paths::ResolveError>,
{
    let mut states = WatchPollState::default();
    let mut report = WatchReport::default();
    let hosts_str: Vec<&str> = cfg.hosts.iter().map(|h| h.as_str()).collect();
    tracing::info!(
        "L3 watch daemon started (hosts={:?}, interval={}s, dry_run={})",
        hosts_str,
        cfg.poll_interval.as_secs(),
        cfg.dry_run,
    );

    while !shutdown.load(Ordering::Relaxed) {
        let outcomes = poll_once_with_resolver(&db_path, &cfg, &mut states, &resolve);
        log_changed_outcomes(&outcomes);
        report.absorb_tick(outcomes);

        let deadline = Instant::now() + cfg.poll_interval;
        while Instant::now() < deadline {
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(SHUTDOWN_POLL_TICK.min(cfg.poll_interval));
        }
    }
    tracing::info!(
        "L3 watch daemon shutdown (ticks={}, changes_detected={}, memories_captured={}, errors={})",
        report.ticks,
        report.changes_detected,
        report.memories_captured,
        report.errors,
    );
}

/// Event-driven L3 watch loop (#1978 OPT-IN `fs-notify` feature).
///
/// Builds the watch set from the configured hosts' transcript parent
/// directories ([`transcript_paths::watch_dirs`]) and drives the shared
/// [`notify_backed_watch`] core with the production resolver + tracing
/// logger. Returns `true` if the loop ran to `shutdown`, `false` if it
/// could not initialize (caller then falls back to the poll loop).
#[cfg(feature = "fs-notify")]
fn run_watch_daemon_notify(
    db_path: &std::path::Path,
    cfg: &WatchConfig,
    shutdown: &Arc<AtomicBool>,
) -> bool {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut dirs = Vec::new();
    for &host in &cfg.hosts {
        dirs.extend(transcript_paths::watch_dirs(host, &cwd));
    }
    // #3587 U2 — native fs-notify for line-file sources is a parent-directory
    // watch; polling is the fallback only when that directory is unwatchable.
    for path in &cfg.line_files {
        if let Some(parent) = path.parent() {
            dirs.push(parent.to_path_buf());
        }
    }
    notify_backed_watch(
        db_path,
        cfg,
        shutdown,
        &dirs,
        transcript_paths::resolve_transcript,
        log_changed_outcomes,
    )
}

/// Injectable core of the [`run_watch_daemon_notify`] event loop
/// (M-MOCKABLE-SYSCALLS; issue #1978). `watch_dirs`, `resolve`, and
/// `on_outcomes` are parameters so a hermetic test can point the watcher
/// at a temp directory, inject a pure resolver, and observe recovery
/// ticks without touching the real `$HOME` or opening a DB (mirrors the
/// [`poll_once_with_resolver`] injection seam). Production
/// ([`run_watch_daemon_notify`]) passes the real per-host watch dirs,
/// [`transcript_paths::resolve_transcript`], and the tracing logger.
///
/// # Design — DEGRADE, never corrupt (North Star)
///
/// The `notify` crate only changes WHEN a poll runs; it does NOT fork the
/// capture logic — every filesystem event triggers the SAME
/// [`poll_once_with_resolver`] recovery funnel (debounced/coalesced), so
/// the L2-identical `(mtime, len)` change detection + `transcript_line_dedup`
/// idempotency are unchanged. A periodic BACKSTOP poll at
/// `cfg.poll_interval` still runs even under a silent event stream, so a
/// dropped inotify event (queue overflow under load) degrades to the poll
/// cadence rather than losing capture. On any init failure (no watcher, no
/// watchable dir) or a mid-run watcher fault the fn returns `false` and the
/// caller resumes the pure poll loop — capture never silently stops.
///
/// Returns `true` if the loop ran to `shutdown`, `false` if no directory
/// could be watched or the watcher faulted (caller falls back to poll).
///
/// # Panics
///
/// Does not panic.
#[cfg(feature = "fs-notify")]
pub fn notify_backed_watch<R, F>(
    db_path: &std::path::Path,
    cfg: &WatchConfig,
    shutdown: &Arc<AtomicBool>,
    watch_dirs: &[PathBuf],
    resolve: R,
    mut on_outcomes: F,
) -> bool
where
    R: Fn(HostKind, &std::path::Path) -> Result<Option<PathBuf>, transcript_paths::ResolveError>,
    F: FnMut(&[HostTickOutcome]),
{
    use notify::{EventKind, RecursiveMode, Watcher};
    use std::collections::HashSet;
    use std::sync::mpsc::{RecvTimeoutError, channel};
    use std::time::Duration;

    /// Coalescing window after the first event of a write burst. A host
    /// writes a transcript turn as several syscalls (create/append/
    /// rename); this short settle lets one recovery pass cover the whole
    /// turn instead of one pass per syscall.
    const NOTIFY_DEBOUNCE: Duration = Duration::from_millis(200);

    let (tx, rx) = channel();
    let mut watcher = match notify::recommended_watcher(move |res| {
        let _ = tx.send(res);
    }) {
        Ok(w) => w,
        Err(e) => {
            tracing::warn!("L3 watch: notify init failed ({e}); using poll fallback");
            return false;
        }
    };

    let mut watched = 0usize;
    let mut seen: HashSet<PathBuf> = HashSet::new();
    for dir in watch_dirs {
        // Watch the target dir if it exists, else its parent (one level up,
        // never higher) so a not-yet-created per-cwd project dir's creation
        // + first file still fire events under a recursive watch.
        let target = if dir.is_dir() {
            Some(dir.clone())
        } else {
            dir.parent()
                .filter(|p| p.is_dir())
                .map(std::path::Path::to_path_buf)
        };
        if let Some(target) = target {
            if seen.insert(target.clone())
                && watcher.watch(&target, RecursiveMode::Recursive).is_ok()
            {
                watched += 1;
            }
        }
    }
    if watched == 0 {
        tracing::warn!("L3 watch: no watchable transcript directory; using poll fallback");
        return false;
    }
    tracing::info!(
        "L3 watch daemon started (fs-notify, {watched} dir(s) watched, backstop={}s, dry_run={})",
        cfg.poll_interval.as_secs(),
        cfg.dry_run,
    );

    let mut states = WatchPollState::default();
    let mut report = WatchReport::default();

    // A single recovery pass — shared by the initial catch-up tick, every
    // event-driven tick, and the periodic backstop tick.
    let mut run_tick = |states: &mut WatchPollState, report: &mut WatchReport| {
        let outcomes = poll_once_with_resolver(db_path, cfg, states, &resolve);
        on_outcomes(&outcomes);
        report.absorb_tick(outcomes);
    };

    // Initial catch-up: capture anything written between the last shutdown
    // and the watch arming (a session that wrote while the daemon started).
    run_tick(&mut states, &mut report);
    let mut last_poll = Instant::now();

    while !shutdown.load(Ordering::Relaxed) {
        match rx.recv_timeout(SHUTDOWN_POLL_TICK) {
            Ok(Ok(event)) => {
                // Ignore pure Access events (a concurrent tail/cat) so a
                // reader never spins the loop; any content mutation ticks.
                if !matches!(event.kind, EventKind::Access(_)) {
                    std::thread::sleep(NOTIFY_DEBOUNCE);
                    while rx.try_recv().is_ok() {} // drain the coalesced burst
                    if shutdown.load(Ordering::Relaxed) {
                        break;
                    }
                    run_tick(&mut states, &mut report);
                    last_poll = Instant::now();
                }
            }
            // A watcher-level error event (e.g. a transient inotify queue
            // overflow) — the backstop below still guarantees capture.
            Ok(Err(_)) => {}
            Err(RecvTimeoutError::Timeout) => {
                // Backstop poll: even if notify DROPS an event under load,
                // the loop still captures at the operator's poll cadence.
                // The notify path is a latency optimization ON TOP OF the
                // poll guarantee, never a replacement for it.
                if last_poll.elapsed() >= cfg.poll_interval {
                    run_tick(&mut states, &mut report);
                    last_poll = Instant::now();
                }
            }
            // The watcher thread died. Fall back to the poll loop — capture
            // must never stop.
            Err(RecvTimeoutError::Disconnected) => {
                tracing::warn!("L3 watch: notify channel disconnected; falling back to poll loop");
                return false;
            }
        }
    }

    tracing::info!(
        "L3 watch daemon shutdown (fs-notify; ticks={}, changes_detected={}, \
         memories_captured={}, errors={})",
        report.ticks,
        report.changes_detected,
        report.memories_captured,
        report.errors,
    );
    true
}

#[cfg(test)]
mod test_fixtures {
    use std::io::Write;
    use std::path::PathBuf;
    use std::time::Duration;

    use super::{DEFAULT_POLL_INTERVAL_SECS, DEFAULT_WATCH_LIMIT, HostKind, WatchConfig};

    /// In-tree scratch root honoring the project no-`/tmp` HARD RULE.
    pub(super) fn fresh_dir() -> tempfile::TempDir {
        let root = std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(".local-runs")
            .join("issue-1978-poll-watcher-unit-test");
        std::fs::create_dir_all(&root).ok();
        tempfile::tempdir_in(&root).expect("tempdir under .local-runs")
    }

    pub(super) fn write_transcript(dir: &std::path::Path, lines: &[&str]) -> PathBuf {
        let p = dir.join("session.jsonl");
        let mut f = std::fs::File::create(&p).unwrap();
        for l in lines {
            writeln!(f, "{l}").unwrap();
        }
        f.flush().unwrap();
        p
    }

    pub(super) fn append_transcript_line(transcript: &std::path::Path, line: &str) {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(transcript)
            .unwrap();
        writeln!(f, "{line}").unwrap();
        f.flush().unwrap();
    }

    pub(super) const USER_LINE_1: &str = r#"{"timestamp":"2026-05-28T12:00:00Z","type":"user","message":{"content":[{"type":"text","text":"first directive"}]}}"#;

    /// One distinct Claude-Code JSONL user turn per `n` (distinct text +
    /// timestamp → distinct dedup key → each atomises separately). Used
    /// to build oversized transcripts for the `--limit` drain tests.
    pub(super) fn turn_line(n: u32) -> String {
        format!(
            r#"{{"timestamp":"2026-05-28T12:{n:02}:00Z","type":"user","message":{{"content":[{{"type":"text","text":"directive {n}"}}]}}}}"#
        )
    }

    pub(super) fn base_config(agent_id: &str) -> WatchConfig {
        WatchConfig {
            hosts: vec![HostKind::ClaudeCode],
            line_files: Vec::new(),
            poll_interval: Duration::from_secs(DEFAULT_POLL_INTERVAL_SECS),
            agent_id: agent_id.to_string(),
            namespace: Some("test-watch".to_string()),
            limit: DEFAULT_WATCH_LIMIT,
            dry_run: false,
            #[cfg(feature = "sal")]
            store: None,
        }
    }

    /// Build a migrated sqlite DB at `name` under `dir`, then install a
    /// `BEFORE INSERT` trigger on `memories` that `RAISE(ABORT)`s — so
    /// every L2 per-turn `insert` fails with `MEMORY_INSERT_FAILED`, which
    /// `recover_from_transcript` surfaces as `Ok(report)` with
    /// `report.errors` set (the never-wedge contract; a rolled-back per-turn
    /// write ⇒ no dedup row ⇒ retryable). A hermetic, fast, deterministic
    /// stand-in for the #2150 TRANSIENT per-turn write failure (the issue
    /// names `SQLITE_BUSY` on the per-turn `BEGIN IMMEDIATE`; any
    /// Ok-embedded per-turn write error drives the IDENTICAL `poll_once`
    /// retry logic). The bootstrap `SCHEMA` re-run on the next `open()`
    /// uses `CREATE ... IF NOT EXISTS`, so this custom-named trigger
    /// survives every subsequent open.
    pub(super) fn poison_write_db(dir: &std::path::Path, name: &str) -> PathBuf {
        let db = dir.join(name);
        let conn = crate::storage::open(&db).expect("open+migrate db");
        conn.execute_batch(
            "CREATE TRIGGER ai_memory_2150_poison_insert \
             BEFORE INSERT ON memories \
             BEGIN SELECT RAISE(ABORT, 'poisoned-write-2150'); END;",
        )
        .expect("install poison trigger");
        db
    }
}

#[cfg(test)]
mod tests;
