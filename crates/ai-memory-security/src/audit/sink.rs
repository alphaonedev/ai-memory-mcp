// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use anyhow::{Context, Result, anyhow};
use chrono::Utc;

use crate::runtime_context::RuntimeContext;

use super::fail_closed;
use super::types::{compute_self_hash, now_unix_ms, sanitize_field};
use super::verify::read_chain_tail;
use super::{
    AuditEvent, AuditTarget, AuditTrailState, AuditTrailStatus, CHAIN_HEAD_PREV_HASH,
    CRASH_AFTER_MARK, CRASH_AFTER_TRUNCATE, CRASH_BEFORE_APPEND, CRASH_BEFORE_MARK, EventBuilder,
    MAX_AUDIT_SEQUENCE, SCHEMA_VERSION, SeqMark, SequenceGap, audit_trail_latched, crash_snapshot,
    mark_append_only, open_seq_mark, read_seq_mark, require_audit_trail_enabled, seq_mark_path,
    truncation_refused_for_test,
};

// Sink — process-wide singleton holding the file handle + chain head.
// ---------------------------------------------------------------------------

// v0.7.x (issue #1174 follow-up #1192) — sink + sequence moved into
// `RuntimeContext::audit`. The accessors below preserve byte-equivalent
// semantics: every read goes through `RuntimeContext::global().audit.*`
// so the V-4 hash chain invariant + the F2 sequence-restart invariant
// are observed identically by `init`, `emit`, `verify_chain`, and the
// `init_for_test` / `shutdown_for_test` helpers.

/// Initialised audit sink — writer handle protected by a mutex so the
/// chain head update + write are atomic across emission threads. The
/// writer is `dyn Write + Send` so tests can substitute an in-memory
/// `Vec<u8>` for the production `File`.
pub struct AuditSink {
    pub(super) inner: Mutex<SinkInner>,
    #[allow(dead_code)]
    pub(super) redact_content: bool,
}

impl std::fmt::Debug for AuditSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditSink")
            .field("redact_content", &self.redact_content)
            .finish_non_exhaustive()
    }
}

pub(super) struct SinkInner {
    pub(super) writer: Box<dyn Write + Send>,
    /// `self_hash` of the last line written, used as the next line's
    /// `prev_hash`. Starts as [`CHAIN_HEAD_PREV_HASH`] for a fresh log.
    pub(super) last_hash: String,
    /// Source path, when the sink wraps a real file. `None` for
    /// in-memory test sinks.
    pub(super) path: Option<PathBuf>,
    /// #4086 — the persisted sequence high-water mark next to a real file
    /// (`None` for in-memory test sinks).
    pub(super) seq_mark: Option<SeqMark>,
    /// #4211 — a read+append handle on the trail file (`None` for in-memory
    /// test sinks). It carries the exclusive lock around each append and is
    /// how a failed append's own bytes are measured and removed.
    pub(super) trail: Option<File>,
    /// #4211 — the trail ends in bytes of a failed append that could not be
    /// removed. The next record is line-aligned first.
    pub(super) torn: Option<Torn>,
}

/// #4211 — what a failed append left at the end of the trail when its bytes
/// could not be removed (the append-only OS flag refuses truncation).
#[derive(Debug)]
pub(super) enum Torn {
    /// Part of a record: once line-aligned it is an unparseable line, which
    /// `verify` reports as a [`VerifyFailureKind::TornRecord`].
    Fragment,
    /// The whole record except its newline. Once line-aligned it is a valid
    /// line in chain order, so it becomes the chain head.
    CompleteRecord { self_hash: String },
}

/// #4211 — the exclusive lock on the trail file for one append, released on
/// drop. Every ai-memory writer takes it, so the bytes past the pre-write
/// length can only be this append's own while it is held. `None` when the
/// sink has no file or the platform refused the lock (truncation is then
/// never attempted).
struct TrailLock<'a>(Option<&'a File>);

impl<'a> TrailLock<'a> {
    fn acquire(trail: Option<&'a File>) -> Self {
        Self(trail.filter(|f| f.lock().is_ok()))
    }

    fn held(&self) -> bool {
        self.0.is_some()
    }
}

impl Drop for TrailLock<'_> {
    fn drop(&mut self) {
        if let Some(f) = self.0 {
            let _ = f.unlock();
        }
    }
}

/// #4211 — what became of a failed append's bytes.
#[derive(Debug)]
enum Undo {
    /// Nothing of the record remains: the trail is as it was before.
    Clean,
    /// The record and its newline are fully on disk after all.
    Completed,
    /// Bytes remain that could not be removed.
    Torn(Torn),
}

/// #4211 — after `write_all(record)` failed, restore the trail to its
/// pre-write length when the bytes past it are provably this append's own
/// (a prefix of `record`) and `locked` allows it. The caller passes `locked`
/// only when the lock is held AND the loss is already durable in the #4086
/// high-water (#4298). Otherwise report what is left so the next record can
/// be line-aligned.
fn undo_failed_append(
    trail: Option<&File>,
    pre_len: Option<u64>,
    locked: bool,
    record: &[u8],
    self_hash: &str,
) -> Undo {
    let Some(mut f) = trail else {
        // In-memory sink: no file to leave a fragment in.
        return Undo::Clean;
    };
    let (Some(pre), Ok(meta)) = (pre_len, f.metadata()) else {
        return Undo::Torn(Torn::Fragment);
    };
    let now = meta.len();
    if now == pre {
        return Undo::Clean;
    }
    let landed = now
        .checked_sub(pre)
        .and_then(|n| usize::try_from(n).ok())
        .filter(|n| *n <= record.len());
    let Some(landed) = landed else {
        // Shrunk, or grew by more than this record: not only our bytes.
        return Undo::Torn(Torn::Fragment);
    };
    let mut ours = vec![0u8; landed];
    let read = f
        .seek(SeekFrom::Start(pre))
        .and_then(|_| f.read_exact(&mut ours));
    if read.is_err() || ours != record[..landed] {
        return Undo::Torn(Torn::Fragment);
    }
    if landed == record.len() {
        return Undo::Completed;
    }
    if locked && !truncation_refused_for_test() && f.set_len(pre).is_ok() {
        let _ = f.sync_data();
        return Undo::Clean;
    }
    if landed + 1 == record.len() {
        // Only the newline is missing: finishing the line may still work.
        if f.write_all(b"\n").is_ok() {
            return Undo::Completed;
        }
        return Undo::Torn(Torn::CompleteRecord {
            self_hash: self_hash.to_string(),
        });
    }
    Undo::Torn(Torn::Fragment)
}

/// Initialise the audit sink. Called at most once per process from
/// [`init_from_config`]; subsequent calls replace the prior sink so
/// test-only callers can swap targets.
///
/// # Errors
/// - The audit directory cannot be created.
/// - The audit log file cannot be opened in append mode.
/// - Reading the existing chain tail (to seed `last_hash`) fails.
pub fn init(path: &Path, redact_content: bool, append_only_hint: bool) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        crate::log_paths::ensure_dir_secure(parent)
            .with_context(|| format!("creating audit log dir {}", parent.display()))?;
    }

    // Seed the chain head from the existing tail of the log so a
    // restart on an existing file continues the chain.
    //
    // **F2 (v0.7.0 round-2-fixes):** also seed the per-process
    // SEQUENCE counter from the trailing record's `sequence` so the
    // next emit produces `last_sequence + 1`, monotonic across
    // daemon restarts. Pre-fix the SEQUENCE was reset to 0 here,
    // which made `audit verify` flag "sequence not monotonic:
    // prior=N, this=1" on the first event after every restart —
    // the hash chain was intact but the sequence integer reset.
    //
    // #4190 — `Ok(None)` (no trail yet, or only blank lines) is the ONLY case
    // that starts at genesis. A trail that exists but whose tail cannot be
    // read (an I/O or permission error, bytes that are not UTF-8, a torn or
    // corrupt last record) is an `Err` that refuses boot through
    // `init_from_config` (#3651, exit 78). Pre-#4190 every one of those was
    // treated as "no chain" and a NEW chain was appended at genesis into the
    // same file, forking it silently.
    let (last_hash, tail_sequence) = match read_chain_tail(path).with_context(|| {
        format!(
            "reading the audit trail tail {} to continue its hash chain; a trail \
             that exists but cannot be read is never restarted at genesis (that \
             would fork the chain), so repair or move the trail",
            path.display()
        )
    })? {
        Some((hash, seq)) => (hash, seq),
        None => (CHAIN_HEAD_PREV_HASH.to_string(), 0),
    };

    // #4086: resume from the persisted high-water, not only from the last
    // WRITTEN line, so numbers consumed by events lost before the restart are
    // never reused. A corrupt mark refuses init (and so boot, #3651).
    if tail_sequence > MAX_AUDIT_SEQUENCE {
        return Err(anyhow!(
            "audit log {} ends at sequence {tail_sequence}, beyond the maximum sequence \
             {MAX_AUDIT_SEQUENCE}; refusing to continue it",
            path.display()
        ));
    }
    let mark_path = seq_mark_path(path);
    let existing_mark = read_seq_mark(&mark_path)?;
    let high_water = existing_mark.unwrap_or(0);
    let last_sequence = tail_sequence.max(high_water);
    if last_sequence > tail_sequence {
        let lost = SequenceGap {
            from: tail_sequence + 1,
            to: last_sequence,
        };
        // Nothing else will say this before `audit verify` runs: the process
        // that lost them is gone, and `tracing` may be off.
        let _ = writeln!(
            std::io::stderr(),
            "ai-memory: audit trail {}: {} event(s) (sequence {lost}) were numbered \
             but never written before the last shutdown; numbering resumes after them \
             and `ai-memory audit verify` reports them as a gap (#4086)",
            path.display(),
            lost.len()
        );
    }

    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("opening audit log {}", path.display()))?;

    if append_only_hint {
        // Best-effort. Errors here are documented and informational —
        // the hash chain is the load-bearing tamper-evidence.
        if let Err(e) = mark_append_only(path) {
            tracing::warn!(
                "audit: append-only OS flag could not be set on {} ({e}); \
                 the hash chain remains the authoritative tamper-evidence",
                path.display()
            );
        }
    }

    let seq_mark = open_seq_mark(&mark_path, existing_mark, last_sequence)?;
    // #4211: a second handle, for the per-append lock and the undo of a
    // failed append (reading and truncating what it left).
    let trail = OpenOptions::new()
        .read(true)
        .append(true)
        .open(path)
        .with_context(|| format!("opening audit log {}", path.display()))?;

    let sink = AuditSink {
        inner: Mutex::new(SinkInner {
            writer: Box::new(file),
            last_hash,
            path: Some(path.to_path_buf()),
            seq_mark: Some(seq_mark),
            trail: Some(trail),
            torn: None,
        }),
        redact_content,
    };

    let audit = &RuntimeContext::global().audit;
    audit.sequence.store(last_sequence, Ordering::SeqCst);
    if let Ok(mut guard) = audit.sink.write() {
        *guard = Some(std::sync::Arc::new(sink));
    }
    Ok(())
}

/// Whether the audit subsystem is currently enabled. Cheap.
#[must_use]
pub fn is_enabled() -> bool {
    RuntimeContext::global()
        .audit
        .sink
        .read()
        .map(|g| g.is_some())
        .unwrap_or(false)
}

/// Write an event to the configured sink. No-op when audit is disabled.
/// Failures are logged via `tracing::error!` and dropped — audit is
/// **never** allowed to fail a memory operation.
pub fn emit(builder: EventBuilder) {
    if let Err(e) = try_emit(builder) {
        // #4318 — DEBUG per event: `serve` and `mcp` route tracing to stderr,
        // so a per-event ERROR defeated the #3975 rate limit. The ERROR goes
        // out with the rate-limited diagnostic in `note_emit_failure`.
        tracing::debug!("audit: emission failed: {e}");
    }
}

/// #3975 — the metric an operator watches for a trail that stopped
/// recording. Named by the stderr diagnostic so one leads to the other.
pub const AUDIT_WRITE_FAILURES_TOTAL: &str = "ai_memory_audit_write_failures_total";

/// #3975 — count one lost audit event and, at most once a minute (the #3651
/// log-sink diagnostic interval), say so on stderr.
/// `tracing` is not enough: it is a no-op unless the logging pipeline is
/// enabled, and the audit trail is the record an operator relies on when it
/// is not.
fn note_emit_failure(err: &anyhow::Error) {
    // #4400 — under AI_MEMORY_REQUIRE_AUDIT_TRAIL a failure latches the
    // process so later mutating operations are refused.
    fail_closed::note_failure_for_latch();
    let delivery = &RuntimeContext::global().audit.delivery;
    if let Some(suppressed) = delivery.record_failure(now_unix_ms()) {
        let line = audit_failure_diagnostic(err, suppressed);
        // #4318 — the ERROR is rate-limited with the stderr line.
        tracing::error!("{line}");
        // Nothing is left to report a failing stderr to.
        let _ = writeln!(std::io::stderr(), "{line}");
    }
}

pub(super) fn audit_failure_diagnostic(err: &anyhow::Error, suppressed: u64) -> String {
    format!(
        "ai-memory: the audit trail failed to record an event: {err} \
         ({suppressed} further failures since the previous report); audit \
         events are being lost, see {AUDIT_WRITE_FAILURES_TOTAL}"
    )
}

#[must_use]
pub fn audit_trail_status() -> AuditTrailStatus {
    let audit = &RuntimeContext::global().audit;
    let active = audit.sink.read().map(|g| g.is_some()).unwrap_or(false);
    if !active {
        return AuditTrailStatus {
            state: AuditTrailState::NotActive,
            records_written: None,
            write_failures: None,
            last_write_unix_ms: None,
            fail_closed: require_audit_trail_enabled(),
            latched: audit_trail_latched(),
        };
    }
    AuditTrailStatus {
        state: AuditTrailState::Active,
        records_written: Some(audit.delivery.delivered()),
        write_failures: Some(audit.delivery.write_failures()),
        last_write_unix_ms: audit.delivery.last_success_unix_ms(),
        fail_closed: require_audit_trail_enabled(),
        latched: audit_trail_latched(),
    }
}

/// Inner emission with proper `Result` so tests can assert directly on
/// the writer. `emit` swallows errors so production never blocks. Every
/// failure after a sink is found is counted and reported (#3975); no sink
/// (auditing off) is not a failure.
pub(super) fn try_emit(builder: EventBuilder) -> Result<()> {
    try_emit_inner(builder)
        .map(|_written| ())
        .inspect_err(note_emit_failure)
}

/// `Ok(true)` when the event was written, `Ok(false)` when no sink is
/// installed (auditing is off, nothing to record).
fn try_emit_inner(builder: EventBuilder) -> Result<bool> {
    let audit = &RuntimeContext::global().audit;
    let sink = {
        let guard = audit
            .sink
            .read()
            .map_err(|_| anyhow!("audit sink rwlock poisoned"))?;
        match guard.as_ref() {
            Some(s) => s.clone(),
            None => return Ok(false),
        }
    };

    let mut inner = sink
        .inner
        .lock()
        .map_err(|_| anyhow!("audit sink mutex poisoned"))?;

    let sequence = audit
        .sequence
        .fetch_add(1, Ordering::SeqCst)
        .checked_add(1)
        .filter(|s| *s <= MAX_AUDIT_SEQUENCE)
        .ok_or_else(|| anyhow!("audit sequence exhausted"))?;

    // #4086: the number is consumed. If the event does not reach the trail,
    // persist the number as the high-water BEFORE reporting the failure, so a
    // restart cannot reuse it and hide the loss.
    let written = write_event(&mut inner, builder, sequence);
    if let Err(err) = written {
        return Err(match inner.seq_mark.as_mut().map(|m| m.record(sequence)) {
            Some(Err(mark_err)) => err.context(format!(
                "{mark_err:#}; a restart may reuse this sequence number (#4086)"
            )),
            _ => err,
        });
    }
    RuntimeContext::global()
        .audit
        .delivery
        .record_success(now_unix_ms());
    Ok(true)
}

/// Build, hash and append one event as `sequence`. Advances the chain head
/// once the line has been handed to the writer.
fn write_event(inner: &mut SinkInner, builder: EventBuilder, sequence: u64) -> Result<()> {
    let SinkInner {
        writer,
        last_hash,
        path,
        seq_mark,
        trail,
        torn,
    } = inner;
    let lock = TrailLock::acquire(trail.as_ref());
    // #4211: a previous failed append left bytes that could not be removed.
    // Start this record on its own line (the #4205 rule), so it is never
    // glued onto them.
    if let Some(left) = torn.take() {
        let aligned = match trail.as_ref() {
            Some(f) => crate::governance::audit::align_to_line_end(f),
            None => Ok(()),
        };
        if let Err(e) = aligned {
            *torn = Some(left);
            return Err(e).context("line-aligning the audit trail after a torn write (#4211)");
        }
        if let Torn::CompleteRecord { self_hash } = left {
            *last_hash = self_hash;
        }
    }
    let mut ev = AuditEvent {
        schema_version: SCHEMA_VERSION,
        timestamp: Utc::now().to_rfc3339(),
        sequence,
        actor: builder.actor,
        action: builder.action,
        target: AuditTarget {
            memory_id: sanitize_field(&builder.target.memory_id, 128),
            namespace: sanitize_field(&builder.target.namespace, 128),
            title: builder.target.title.map(|t| sanitize_field(&t, 200)),
            tier: builder.target.tier,
            scope: builder.target.scope,
        },
        outcome: builder.outcome,
        auth: builder.auth,
        session_id: builder.session_id,
        request_id: builder.request_id,
        error: builder.error,
        prev_hash: last_hash.clone(),
        self_hash: String::new(),
    };

    let self_hash = compute_self_hash(&ev);
    ev.self_hash = self_hash.clone();

    // #4211: the record and its newline go out as ONE buffer through ONE
    // `write_all` (never `writeln!`, which writes them separately). A failed
    // append's bytes are removed when they are provably ours; otherwise the
    // next record is line-aligned and verify reports the torn line.
    let mut record = serde_json::to_vec(&ev).context("serializing audit event")?;
    record.push(b'\n');
    let pre_len = trail
        .as_ref()
        .and_then(|f| f.metadata().ok())
        .map(|m| m.len());
    // #4299: WRITE-AHEAD. The number goes into the mark (in place, no fsync)
    // BEFORE the append, under the trail lock, so a process that dies after
    // numbering the event and before writing it, even on the first byte,
    // leaves that number on disk and verify reports it as a gap. A failed
    // write-ahead never costs the event: the event is still appended (the
    // durable record matters more than its index), and the failure is said.
    if let Some(mark) = seq_mark.as_mut()
        && let Err(e) = mark.advance(sequence)
    {
        let _ = writeln!(
            std::io::stderr(),
            "ai-memory: audit trail {}: {e:#}; the event is still written, but if this \
             write also fails and the process dies before the loss is recorded, the \
             loss leaves no trace (#4299)",
            path.as_deref()
                .map_or_else(|| "?".into(), |p| p.display().to_string())
        );
    }
    crash_snapshot(CRASH_BEFORE_APPEND, path.as_deref());
    if let Err(write_err) = writer.write_all(&record) {
        crash_snapshot(CRASH_BEFORE_MARK, path.as_deref());
        // #4298: make the loss DURABLE before any of its evidence is removed.
        // The #4086 high-water records this sequence (fdatasync'd) FIRST; only
        // then may the partial record be truncated. The reverse order left a
        // window where a crash showed a clean trail and a mark that did not
        // cover the lost number: a false "no gap" (the partial line, before
        // #4211, at least failed verify). If the mark cannot be written, the
        // bytes are never truncated: they stay as the evidence (the Torn path).
        let loss_durable = match seq_mark.as_mut() {
            Some(mark) => mark.record(sequence).is_ok(),
            None => trail.is_none(),
        };
        crash_snapshot(CRASH_AFTER_MARK, path.as_deref());
        let may_truncate = lock.held() && loss_durable;
        match undo_failed_append(trail.as_ref(), pre_len, may_truncate, &record, &self_hash) {
            Undo::Clean => crash_snapshot(CRASH_AFTER_TRUNCATE, path.as_deref()),
            Undo::Completed => {
                *last_hash = self_hash;
                return Ok(());
            }
            Undo::Torn(left) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "ai-memory: audit trail {}: a failed write left bytes that could not be \
                     removed (the append-only flag, or bytes that are not this write's); the next \
                     record starts a new line and `ai-memory audit verify` reports a TornRecord \
                     (#4211)",
                    path.as_deref()
                        .map_or_else(|| "?".into(), |p| p.display().to_string())
                );
                *torn = Some(left);
            }
        }
        return Err(write_err).context("appending audit line");
    }
    // #3975: a failed flush was discarded (`.ok()`). The line may or may not
    // be durable, so the chain head still advances exactly as before (the
    // line WAS handed to the writer), but the failure is counted and
    // reported like any other lost write.
    let flushed = writer.flush();
    *last_hash = self_hash;
    flushed.context("flushing audit line")
}
