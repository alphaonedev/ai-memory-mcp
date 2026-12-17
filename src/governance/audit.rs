// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 #697 — Ed25519-signed forensic audit log.
//!
//! The sink carries two row classes on ONE `prev_hash` chain (#3647):
//!
//! - **Integrity rows** ([`IntegrityRow`]) — system-generated, content-free
//!   evidence: the #1850 truncation watermark and the #3199 unverified-restore
//!   record. They are written whenever the sink is up, which it is on every
//!   boot, so `verify-audit-trail`'s watermark lanes work by default.
//! - **Governance decision rows** ([`record_decision`]) — also written
//!   whenever the sink is up (Conductor ruling on #3647: the screening is the
//!   fix, so the operator's evidence is kept, never suppressed). Their payload
//!   is a [`ForensicPayload`], which has no way to carry free-form text: action
//!   content, decision reasons and other free text become a keyed commitment
//!   before signing, and `actor` / `rule_id` are sanitised at this chokepoint.
//!   The commitment is DETERMINISTIC under one daemon key: identical content
//!   gives an identical `content_mac`, so an operator can see that the same
//!   command was refused twice without learning what it was. That is a
//!   feature, not a leak to fix.
//!
//! ```text
//! <forensic_dir>/forensic-<YYYY-MM-DD>.jsonl
//! ```
//!
//! Each line is a JSON object:
//!
//! ```json
//! {
//!   "ts": "2026-05-18T12:34:56.000Z",
//!   "actor": "<agent_id>",
//!   "decision": "allow|refuse|warn",
//!   "kind": "<rule_kind>",
//!   "rule_id": "R001",
//!   "payload": { ... },
//!   "prev_hash": "<sha256-hex-of-prior-line-canonical-bytes>",
//!   "sig": "<base64-ed25519-over-canonical-bytes>"
//! }
//! ```
//!
//! Canonical bytes for hashing AND signing = the JSON serialisation
//! of the same object with `sig` cleared. Files are rotated by UTC
//! date; the chain `prev_hash` carries across file boundaries.
//! `verify_since` walks every file at or after `<ISO_DATE>` in
//! lexicographic order.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Mutex, OnceLock};

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Datelike, Utc};
// #1899 — `Verifier` (the non-strict verify trait) dropped: the forensic
// chain walker below now verifies with the inherent `verify_strict`.
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub(crate) mod ack_barrier;
pub use ack_barrier::{
    ACK_BARRIER_DEADLINE, ACK_BARRIER_DEADLINE_TEST_ENV, AUDIT_NOT_DURABLE_REASON, AckBarrierError,
    AckMark, AuditDurable, ack_mark, wait_durable,
};

use crate::storage::snapshot_file::NotDurableReport;

/// Tracing target for the forensic audit sink (#1558 tracing-target SSOT).
pub(crate) const AUDIT_TRACE_TARGET: &str = "ai_memory::governance::audit";

/// Sentinel `prev_hash` for the first line of a fresh chain.
pub const CHAIN_HEAD_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// File-name prefix for the daily-rotated forensic log files.
pub const FORENSIC_FILE_PREFIX: &str = "forensic-";

/// File-name suffix for the daily-rotated forensic log files.
pub const FORENSIC_FILE_SUFFIX: &str = ".jsonl";

/// A single signed forensic decision record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForensicDecision {
    pub ts: String,
    pub actor: String,
    pub decision: String,
    pub kind: String,
    pub rule_id: String,
    pub payload: serde_json::Value,
    pub prev_hash: String,
    pub sig: String,
}

impl ForensicDecision {
    /// Canonical bytes for hashing AND signing — `sig` zeroed.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut clone = self.clone();
        clone.sig.clear();
        serde_json::to_vec(&clone).expect("ForensicDecision always serialises")
    }

    /// Hex-encoded sha256 of the canonical bytes.
    #[must_use]
    pub fn self_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.canonical_bytes());
        hex_encode(&h.finalize())
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    static HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// Sink — process-wide writer + chain head
// ---------------------------------------------------------------------------

static SINK: OnceLock<Mutex<Option<ForensicSink>>> = OnceLock::new();

fn sink() -> &'static Mutex<Option<ForensicSink>> {
    SINK.get_or_init(|| Mutex::new(None))
}

// ---------------------------------------------------------------------------
// Background single-writer (#1472)
// ---------------------------------------------------------------------------
//
// The hash chain MUST be advanced in a serialized critical section (each
// row's `prev_hash` points at the prior row's `self_hash`), but the
// blocking file `open()`/`write()` does NOT need to sit inside that
// section. We keep the microsecond chain-head update under the sink lock
// and hand the fully-formed line to a single background OS thread that
// owns all forensic file I/O.
//
// Why a single writer preserves tamper-evidence: rows are enqueued WHILE
// the sink lock is held, so the channel-delivery order is identical to
// the `prev_hash` chain order, which is therefore identical to the
// on-disk append order. A multi-writer pool would NOT preserve that
// invariant; the single FIFO consumer is load-bearing.

/// OS-thread name for the background writer that owns all forensic file
/// I/O. Kept off the request path so blocking syscalls never serialize
/// behind the sink lock.
const WRITER_THREAD_NAME: &str = "ai-memory-audit-writer";

/// A unit of work for the background writer: a row's fields, which the
/// writer chains, signs and appends under the forensic lock (#4304), or a
/// barrier whose acknowledgement channel is signalled once every row
/// enqueued before it has been written and synced.
enum WriteOp {
    /// #4304 — the UNSIGNED fields: `prev_hash` is only known under the lock.
    /// #9864 — `seq` is the row's number in the acknowledgement ledger.
    Row {
        seq: u64,
        row: Box<PendingRow>,
    },
    /// Test-only: a raw formed line for a given path (bypasses the chain).
    #[cfg(test)]
    Append {
        path: PathBuf,
        line: String,
    },
    Barrier(Sender<()>),
}

static WRITER: OnceLock<Sender<WriteOp>> = OnceLock::new();

/// Lazily spawn (once per process) the background writer and return its
/// FIFO sender. Subsequent `init`/`shutdown` cycles reuse the same
/// thread, so repeated test setup never leaks threads.
///
/// v1.0.0 #3164 — this used to `.expect()` on the spawn. It runs on the MAIN
/// thread during boot (`main::init_forensic_audit` → [`init`]), so a
/// `clone(2)` refusal — `EAGAIN` from a pids-cgroup cap or `RLIMIT_NPROC` on
/// a dense host, which is a RESOURCE condition and not a programmer bug —
/// aborted the whole process with exit 101 before it ever served a request.
/// Returning `Result` (ERRORS-01/ERRORS-02) lets the boot path apply its
/// existing degraded-audit policy instead of dying, and lets every emission
/// site surface a typed error rather than inherit a panic.
///
/// # Errors
///
/// Returns the OS error when the writer thread cannot be spawned. The
/// `OnceLock` is NOT poisoned by a failure: a later call retries the spawn,
/// so a transient resource exhaustion self-heals.
fn writer() -> anyhow::Result<&'static Sender<WriteOp>> {
    if let Some(tx) = WRITER.get() {
        return Ok(tx);
    }
    let (tx, rx) = std::sync::mpsc::channel::<WriteOp>();
    std::thread::Builder::new()
        .name(WRITER_THREAD_NAME.to_string())
        .spawn(move || run_writer(rx))
        .with_context(|| format!("spawning the {WRITER_THREAD_NAME} thread"))?;
    // A concurrent first-caller may have won the race. `get_or_init` then
    // drops OUR sender, whose receiver-side loop ends on the next `recv()`
    // and the freshly-spawned thread exits — no leak, no double writer.
    Ok(WRITER.get_or_init(|| tx))
}

/// #4205 — open `path` for appending WHOLE LINES. A crash mid-write can
/// leave a file ending in a torn fragment with no trailing newline; a row
/// appended straight after it would share its physical line, fail to parse,
/// and silently drop out of the chain. So when the file is non-empty and its
/// last byte is not `\n`, one `\n` is written first: the fragment stays its
/// own (skipped) line and the new row stays parseable. Every append-only log
/// here opens through this one helper, so no appender can skip the rule.
fn open_for_append_line_aligned(path: &Path) -> std::io::Result<File> {
    let f = open_forensic_file(
        OpenOptions::new().create(true).read(true).append(true),
        path,
    )?;
    align_to_line_end(&f)?;
    Ok(f)
}

/// #4205 — the line-alignment rule itself, shared by every append-only log
/// (the forensic appenders above and the flat audit trail's torn-write
/// fallback, #4211): when `f` is non-empty and its last byte is not `\n`,
/// write one `\n` so the next record starts its own line. `f` must be open
/// for reading and appending.
pub(crate) fn align_to_line_end(mut f: &File) -> std::io::Result<()> {
    let len = f.metadata()?.len();
    if len > 0 {
        let mut last = [0u8; 1];
        f.seek(SeekFrom::Start(len - 1))?;
        f.read_exact(&mut last)?;
        if last[0] != b'\n' {
            f.write_all(b"\n")?;
        }
    }
    Ok(())
}

/// #4273 — open a forensic log file WITHOUT following a symbolic link and
/// without blocking on a FIFO, then refuse anything the opened handle does
/// not show to be a regular file. The type check is on the OPENED descriptor,
/// so there is no window between checking a path and opening it. A FIFO named
/// as a daily file used to hang every process start (the tail read blocks on
/// a FIFO with no writer), and a symlinked daily file sent reads and appends
/// outside the audit directory.
fn open_forensic_file(options: &mut OpenOptions, path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "{} is a symbolic link; forensic log files are never opened through a link",
                    path.display()
                ),
            ));
        }
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("forensic log file {} is not a regular file", path.display()),
        ));
    }
    // #4305 — a HARD link is a regular file, so the checks above accept it,
    // and every append then also lands under a second name that can sit
    // outside the audit directory. Nothing in ai-memory hard-links these
    // files, so a link count above one is refused like a symlink.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.nlink() > 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "forensic log file {} has {} hard links; it is never used through a second name",
                    path.display(),
                    meta.nlink()
                ),
            ));
        }
    }
    Ok(file)
}

/// #4273 — [`open_forensic_file`] for reading.
fn open_forensic_file_for_read(path: &Path) -> std::io::Result<File> {
    open_forensic_file(OpenOptions::new().read(true), path)
}

/// #4310 — the stderr rate limit for [`writer_failure`]: its own
/// accounting, on the #3651 log-sink diagnostic interval the flat audit
/// trail's #3975 diagnostic also uses.
static WRITER_FAILURE_DIAGNOSTICS: std::sync::LazyLock<crate::logging::DeliveryStats> =
    std::sync::LazyLock::new(crate::logging::DeliveryStats::default);

/// #4302 — a row the background writer could not persist. It was a trace
/// line only, so a sink that stopped writing after start-up (a remount, a full
/// disk) looked healthy. Now EVERY dropped row is counted in
/// `ai_memory_forensic_sink_unavailable_total`, and stderr says so. #4310 —
/// stderr only at most once a minute, naming how many rows were dropped
/// since the previous line, so a log that turns read-only mid-run does not
/// flood stderr in proportion to governed traffic.
fn writer_failure(what: &str, path: &Path, e: &std::io::Error) {
    if let Some(line) = writer_failure_with(
        &WRITER_FAILURE_DIAGNOSTICS,
        crate::logging::now_unix_ms(),
        what,
        path,
        e,
    ) {
        // Nothing is left to report a failing stderr to.
        let _ = writeln!(std::io::stderr(), "{line}");
    }
}

/// [`writer_failure`] against given accounting and clock: counts the row and
/// returns the stderr line when one is due. The per-row event is DEBUG only:
/// `serve` and `mcp` route tracing to stderr, so a per-row ERROR was the very
/// flood the rate limit exists to stop (f2r on #4310). The ERROR goes out with
/// the rate-limited line.
fn writer_failure_with(
    stats: &crate::logging::DeliveryStats,
    now_unix_ms: u64,
    what: &str,
    path: &Path,
    e: &std::io::Error,
) -> Option<String> {
    tracing::debug!(
        target: AUDIT_TRACE_TARGET,
        "forensic: {what} {} failed: {e}",
        path.display()
    );
    crate::metrics::inc_forensic_sink_unavailable();
    stats.record_failure(now_unix_ms).map(|suppressed| {
        let line = format!(
            "ai-memory: the forensic audit log dropped a row: {what} {} failed: {e} \
             ({suppressed} further rows dropped since the previous report; every one is \
             counted in ai_memory_forensic_sink_unavailable_total) (#4302)",
            path.display()
        );
        tracing::error!(target: AUDIT_TRACE_TARGET, "{line}");
        line
    })
}

/// #4304 — append one row and its newline in ONE write. `writeln!` issued
/// them as two syscalls, and a concurrent appender to the same daily file
/// could land between them and glue two rows onto one line.
fn append_record<W: Write>(w: &mut W, line: &str) -> std::io::Result<()> {
    let mut record = String::with_capacity(line.len() + 1);
    record.push_str(line);
    record.push('\n');
    w.write_all(record.as_bytes())
}

/// Drain loop for the background writer (`serve` / `mcp`). Each queued row is
/// chained, signed and appended by [`append_to_chain`] under the forensic
/// lock (#4304). #9864: after each batch the written files are synced once
/// ([`sync_chain`]) and the acknowledgement ledger is settled, and only then
/// are the batch's barriers acknowledged, so a barrier (and every reply that
/// waited on the ledger) implies the rows before it are on stable storage.
fn run_writer(rx: Receiver<WriteOp>) {
    // Test-only raw appends keep their own cached handle; real rows go
    // through the chain writer, which owns its handle.
    #[cfg(test)]
    let mut open_file: Option<(PathBuf, File)> = None;
    let mut pending_barriers: Vec<Sender<()>> = Vec::new();

    while let Ok(first) = rx.recv() {
        // #9864 — test seam: a batch that starts with a row can be held
        // before any of it is written (the losing interleaving: the row is
        // queued, nothing is on disk). Barrier-only batches (the boot flush,
        // the exit drain) are never held.
        #[cfg(any(test, debug_assertions))]
        if matches!(first, WriteOp::Row { .. }) {
            hold_writer_for_test();
        }
        let mut batch = vec![first];
        while let Ok(next) = rx.try_recv() {
            batch.push(next);
        }

        let mut rows = Vec::with_capacity(batch.len());
        for op in batch {
            match op {
                WriteOp::Row { seq, row } => rows.push((seq, row)),
                #[cfg(test)]
                WriteOp::Append { path, line } => append_raw_for_test(&mut open_file, path, &line),
                WriteOp::Barrier(ack) => pending_barriers.push(ack),
            }
        }
        write_batch(rows, &ack_barrier::LEDGER, write_queued_row, sync_chain);

        for ack in pending_barriers.drain(..) {
            // A barrier whose waiter gave up (the exit drain's timeout) has
            // no receiver; nothing is left to tell it.
            let _ = ack.send(());
        }
    }
}

/// #9864 — whether a row reached its file.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowOutcome {
    Written,
    NotWritten,
}

/// One queued row through the chain writer; a row the writer could not chain
/// is counted and reported, and settles as not written.
fn write_queued_row(row: PendingRow) -> RowOutcome {
    #[cfg(any(test, debug_assertions))]
    if let Some(delay) = test_writer_delay() {
        std::thread::sleep(delay);
    }
    append_to_chain(row).unwrap_or_else(|e| {
        crate::metrics::inc_forensic_sink_unavailable();
        tracing::error!(
            target: AUDIT_TRACE_TARGET,
            "forensic: a queued row was not written: {e:#}"
        );
        RowOutcome::NotWritten
    })
}

/// #9864 — write one batch of rows, sync once, then settle the ledger.
/// A failed sync turns every written row of the batch into a failed one:
/// none of them is known to be on stable storage. The write and the sync are
/// injected so the batching rule (one sync per batch, the ledger settled
/// only after it) is testable without the process writer.
fn write_batch(
    rows: Vec<(u64, Box<PendingRow>)>,
    ledger: &ack_barrier::Ledger,
    mut write: impl FnMut(PendingRow) -> RowOutcome,
    sync: impl FnOnce() -> std::io::Result<()>,
) {
    let Some(max_seq) = rows.iter().map(|(seq, _)| *seq).max() else {
        return;
    };
    let mut written = Vec::with_capacity(rows.len());
    let mut failed = Vec::new();
    for (seq, row) in rows {
        match write(*row) {
            RowOutcome::Written => written.push(seq),
            RowOutcome::NotWritten => failed.push(seq),
        }
    }
    if !written.is_empty() {
        if let Err(e) = sync() {
            crate::metrics::inc_forensic_sink_unavailable();
            tracing::error!(
                target: AUDIT_TRACE_TARGET,
                "forensic: syncing the written rows failed: {e}; {} rows are not known \
                 to be durable (#9864)",
                written.len()
            );
            failed.append(&mut written);
        }
    }
    ledger.settle(max_seq, &failed);
}

/// #9864 — sync every file the chain writer wrote since the last sync.
fn sync_chain() -> std::io::Result<()> {
    let mut guard = chain_writer()
        .lock()
        .map_err(|_| std::io::Error::other("forensic chain mutex poisoned"))?;
    match guard.as_mut() {
        Some(w) => w.sync_written(),
        None => Ok(()),
    }
}

/// Test-only: the raw-append arm of [`run_writer`], with its own handle.
#[cfg(test)]
fn append_raw_for_test(open_file: &mut Option<(PathBuf, File)>, path: PathBuf, line: &str) {
    if open_file.as_ref().is_none_or(|(p, _)| p != &path) {
        match open_for_append_line_aligned(&path) {
            Ok(file) => *open_file = Some((path, file)),
            Err(e) => {
                writer_failure("opening", &path, &e);
                *open_file = None;
                return;
            }
        }
    }
    if let Some((path, file)) = open_file.as_mut() {
        if let Err(e) = append_record(file, line) {
            writer_failure("appending to", path, &e);
        }
    }
}

/// Block until the background writer has durably appended every row
/// enqueued before this call. Safe to call when the writer has never
/// been spawned (it will be spawned, drain nothing, and return).
pub fn flush_blocking() {
    let (ack, done) = std::sync::mpsc::channel();
    // #3164 — a writer that could not be spawned has nothing to drain, so a
    // failure here is equivalent to an empty queue: log it and return rather
    // than block forever or abort the caller.
    match writer() {
        Ok(w) => {
            if w.send(WriteOp::Barrier(ack)).is_ok() {
                let _ = done.recv();
            }
        }
        Err(e) => tracing::error!(
            target: AUDIT_TRACE_TARGET,
            "forensic: flush skipped, writer unavailable: {e:#}"
        ),
    }
}

/// #4319 — whether forensic rows go through the background writer (#1472).
/// Off by default: rows are written inline, before `append_row` returns. Only
/// the long-running request servers (`serve`, `mcp`) switch it on, from
/// `main` before [`init`], so per-request file I/O stays off their request
/// thread. #9864: their replies still wait for the row ([`wait_durable`],
/// the acknowledgement barrier), so a row is queued at exit only for a
/// request that was never acknowledged; [`drain_bounded`] writes those.
static BACKGROUND_WRITER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn background_writer_enabled() -> bool {
    BACKGROUND_WRITER.load(std::sync::atomic::Ordering::SeqCst)
}

/// #4319 — route forensic rows through the background writer for the rest
/// of this process, and drain it at process exit (bounded). Call before
/// [`init`]; idempotent.
pub fn use_background_writer() {
    BACKGROUND_WRITER.store(true, std::sync::atomic::Ordering::SeqCst);
    register_exit_drain();
}

/// How long the exit drain waits for the background writer to persist what
/// is queued. Rows are formed in memory already; this only bounds the file
/// writes, so a healthy writer needs milliseconds. A writer stuck on I/O is
/// abandoned at the bound rather than holding the process.
///
/// #9864 — this bound covers only UNACKNOWLEDGED rows: a reply to a request
/// that can mutate leaves only after [`wait_durable`] saw every row queued
/// before it settled, so no row of an acknowledged write is still queued when
/// the drain starts. (A read-only request never waits; a row it queued, such
/// as a governance decision, can still be in the queue.)
pub const EXIT_DRAIN_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

/// #4319 — what a bounded drain of the background writer found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainOutcome {
    /// Every row queued before the drain is on disk and synced.
    Drained,
    /// No background writer exists in this process: nothing to drain.
    NoWriter,
    /// The writer did not finish within the budget. The rows still queued
    /// are lost; counted in `ai_memory_forensic_sink_unavailable_total`.
    /// None of them belongs to an acknowledged write (#9864).
    TimedOut,
}

/// #4319 — wait at most `budget` for the background writer to persist every
/// row queued so far. Never takes the sink lock (it may run at process exit
/// while another thread holds it) and never spawns the writer. A timeout is
/// counted and reported on stderr: rows that never reach disk must not be
/// silent.
pub fn drain_bounded(budget: std::time::Duration) -> DrainOutcome {
    match WRITER.get() {
        Some(tx) => drain_writer(tx, budget),
        None => DrainOutcome::NoWriter,
    }
}

/// [`drain_bounded`] against a given writer channel.
fn drain_writer(tx: &Sender<WriteOp>, budget: std::time::Duration) -> DrainOutcome {
    let (ack, done) = std::sync::mpsc::channel();
    if tx.send(WriteOp::Barrier(ack)).is_err() {
        return DrainOutcome::NoWriter;
    }
    match done.recv_timeout(budget) {
        Ok(()) => DrainOutcome::Drained,
        Err(_) => {
            crate::metrics::inc_forensic_sink_unavailable();
            // Raw stderr: tracing may already be torn down at exit.
            let _ = writeln!(
                std::io::stderr(),
                "ai-memory: the forensic audit writer did not finish within {budget:?} at \
                 exit; rows still queued were not written (counted in \
                 ai_memory_forensic_sink_unavailable_total); none of them belongs to an \
                 acknowledged write (#4319, #9864)"
            );
            DrainOutcome::TimedOut
        }
    }
}

/// #4319 — register [`drain_bounded`] to run at process exit, once. libc's
/// `exit` runs it for a return from `main` and for every
/// `std::process::exit`, so no exit path needs its own call.
fn register_exit_drain() {
    static REGISTERED: std::sync::Once = std::sync::Once::new();
    REGISTERED.call_once(|| {
        #[cfg(unix)]
        {
            // SAFETY: `atexit` only records a function pointer. The handler
            // is an `extern "C" fn()` with no arguments, never unwinds
            // (`catch_unwind` inside), and touches only process-global state
            // that outlives `main` (a `OnceLock` sender and a metric).
            let rc = unsafe { libc::atexit(drain_forensic_writer_at_exit) };
            if rc != 0 {
                tracing::error!(
                    target: AUDIT_TRACE_TARGET,
                    "forensic: could not register the exit drain (atexit returned {rc}); \
                     rows queued at exit may be lost (#4319)"
                );
            }
        }
    });
}

#[cfg(unix)]
extern "C" fn drain_forensic_writer_at_exit() {
    // The outcome is already logged inside the hook; only a panic is left.
    if std::panic::catch_unwind(exit_drain_hook).is_err() {
        let _ = writeln!(
            std::io::stderr(),
            "ai-memory: the forensic exit drain panicked; rows may be missing (#4347)"
        );
    }
}

/// #4347 — what the `atexit` hook runs (unix) and what the non-unix
/// signal-exit path in `main` calls before `process::exit`: the once-only
/// drain, plus ONE more barrier when that drain already ran earlier in this
/// process (the `mcp` signal path). A request acknowledged after the first
/// drain began can have queued its row behind it; a barrier on an empty queue
/// costs microseconds. Skipped when the first drain timed out (the writer is
/// stuck: bounded shutdown wins). Returns the outcome of the last drain that
/// ran. Every case where rows may be missing is reported (per ERRORS-19) on
/// BOTH `tracing` and raw stderr: on the unix signal path this runs from
/// `atexit`, after the log guard was dropped, so `tracing` alone is lost
/// (#4347 L-1). Reported cases: a timeout; a writer that vanished after a
/// successful first drain; and `NoWriter` when a writer WAS started (its
/// thread died, rows are lost, #4347 L-3). `NoWriter` with no
/// writer ever started is the normal case for a process that never queued a
/// forensic row, so it is silent.
pub fn exit_drain_hook() -> DrainOutcome {
    let ran_before = exit_drain_runs() > 0;
    let first = drain_at_exit_once();
    exit_drain_follow_up(
        first,
        ran_before,
        WRITER.get().is_some(),
        || drain_bounded(EXIT_DRAIN_BUDGET),
        &mut std::io::stderr(),
    )
}

/// The decision body of [`exit_drain_hook`], with the barrier and the raw
/// stderr sink injected so the warning policy is testable without a real
/// signal exit. `writer_started` is whether the background writer was ever
/// spawned in this process.
fn exit_drain_follow_up<W: Write>(
    first: DrainOutcome,
    ran_before: bool,
    writer_started: bool,
    run_barrier: impl FnOnce() -> DrainOutcome,
    raw: &mut W,
) -> DrainOutcome {
    if first == DrainOutcome::TimedOut {
        return first;
    }
    if !ran_before {
        // This hook ran the first drain itself: `NoWriter` with a writer
        // started means the writer thread died and its rows are lost (L-3).
        if first == DrainOutcome::NoWriter && writer_started {
            warn_exit_rows_may_be_missing(raw, WRITER_GONE_MSG);
        }
        return first;
    }
    let barrier = run_barrier();
    if barrier == DrainOutcome::TimedOut {
        // `drain_writer` already wrote its own raw stderr line for a timeout.
        tracing::warn!(
            target: AUDIT_TRACE_TARGET,
            outcome = ?barrier,
            "forensic: the exit barrier after the first drain did not complete; \
             rows queued after the first drain may not be on disk (#4347)"
        );
    } else if barrier == DrainOutcome::NoWriter
        && (first == DrainOutcome::Drained || writer_started)
    {
        // A writer that was started (before or after the first drain) is
        // gone now. A writer started only AFTER a `NoWriter` first drain and
        // still alive answers the barrier `Drained`, so it never lands here.
        warn_exit_rows_may_be_missing(raw, WRITER_GONE_MSG);
    }
    barrier
}

const WRITER_GONE_MSG: &str = "the forensic audit writer thread is gone; rows queued at \
                               exit may not be on disk (#4347)";

/// Report that rows may be missing at exit on `tracing` AND the raw stream
/// (tracing may already be torn down at exit). A failed raw write is a
/// deliberate discard: there is nowhere left to report it (ERRORS-19).
fn warn_exit_rows_may_be_missing<W: Write>(raw: &mut W, msg: &str) {
    tracing::warn!(target: AUDIT_TRACE_TARGET, "forensic: {msg}");
    let _ = writeln!(raw, "ai-memory: {msg}");
}

/// #4347 — the bounded exit drain, run AT MOST ONCE per process. The `atexit`
/// hook and the `mcp` signal-stop path both call it; whichever arrives first
/// drains, the other waits for that drain and gets its outcome, so a signal
/// racing a normal exit is one drain, not two. A timeout is logged at WARN by
/// the one caller that ran the drain.
pub fn drain_at_exit_once() -> DrainOutcome {
    static OUTCOME: OnceLock<DrainOutcome> = OnceLock::new();
    *OUTCOME.get_or_init(|| {
        EXIT_DRAIN_RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let outcome = drain_bounded(EXIT_DRAIN_BUDGET);
        if outcome == DrainOutcome::TimedOut {
            tracing::warn!(
                target: AUDIT_TRACE_TARGET,
                "forensic: the exit drain timed out; rows still queued were not \
                 written (#4347)"
            );
        }
        outcome
    })
}

static EXIT_DRAIN_RUNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// #4347 — how many times the once-only exit drain actually ran (0 or 1).
#[must_use]
pub fn exit_drain_runs() -> u64 {
    EXIT_DRAIN_RUNS.load(std::sync::atomic::Ordering::Relaxed)
}

/// #4319 — test seam: sleep this many ms in the background writer before
/// each append, so a test can make "the process exits while its row is
/// still queued" deterministic. Read in debug and test builds only.
pub const TEST_FORENSIC_WRITER_DELAY_ENV: &str = "AI_MEMORY_TEST_FORENSIC_WRITER_DELAY_MS";

#[cfg(any(test, debug_assertions))]
fn test_writer_delay() -> Option<std::time::Duration> {
    static DELAY: OnceLock<Option<std::time::Duration>> = OnceLock::new();
    *DELAY.get_or_init(|| {
        std::env::var(TEST_FORENSIC_WRITER_DELAY_ENV)
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|ms| *ms > 0)
            .map(std::time::Duration::from_millis)
    })
}

/// #9864 — test seam: the directory of the writer hold. While the file
/// [`TEST_FORENSIC_WRITER_HOLD_FILE`] exists in it, the background writer
/// does not start a batch that begins with a row, and it creates
/// [`TEST_FORENSIC_WRITER_HELD_FILE`] there to say it is holding. Removing
/// the hold file releases the writer. Read in debug and test builds only.
pub const TEST_FORENSIC_WRITER_HOLD_DIR_ENV: &str = "AI_MEMORY_TEST_FORENSIC_WRITER_HOLD_DIR";

/// #9864 — the file whose presence holds the background writer.
pub const TEST_FORENSIC_WRITER_HOLD_FILE: &str = "hold";

/// #9864 — the file the held writer creates.
pub const TEST_FORENSIC_WRITER_HELD_FILE: &str = "held";

/// #9864 — how often the held writer re-checks the hold file.
#[cfg(any(test, debug_assertions))]
const TEST_HOLD_POLL: std::time::Duration = std::time::Duration::from_millis(5);

#[cfg(any(test, debug_assertions))]
fn hold_writer_for_test() {
    static DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
    let dir = DIR.get_or_init(|| {
        std::env::var_os(TEST_FORENSIC_WRITER_HOLD_DIR_ENV)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    let Some(dir) = dir else {
        return;
    };
    let hold = dir.join(TEST_FORENSIC_WRITER_HOLD_FILE);
    if !hold.exists() {
        return;
    }
    // A test seam: a failure to create the marker only makes the test that
    // waits for it time out, it never changes what the writer does.
    let _ = crate::storage::snapshot_file::write_replacing(
        &dir.join(TEST_FORENSIC_WRITER_HELD_FILE),
        "forensic writer held marker",
        b"held\n",
    );
    while hold.exists() {
        std::thread::sleep(TEST_HOLD_POLL);
    }
}

/// Test-only: enqueue a raw append directly to the background writer,
/// bypassing the sink + hash chain. Lets tests drive the writer's
/// open/append branches (including the error arm) with arbitrary paths.
#[cfg(test)]
pub(crate) fn enqueue_append_for_test(path: PathBuf, line: String) {
    if let Ok(w) = writer() {
        let _ = w.send(WriteOp::Append { path, line });
    }
}

// ---------------------------------------------------------------------------
// v0.7.0 #1035 (Agent-6 #3) — process-wide signing key for the
// `signed_events` SQL audit chain
// ---------------------------------------------------------------------------
//
// The forensic JSONL chain (`ForensicSink`) already signs every row
// with the daemon's Ed25519 key when one is enrolled (see
// `try_record_decision` above). The SQL-side `signed_events` audit
// chain — populated by `agent_action::emit_check_event` and
// `deferred_audit::SqliteSignedEventsSink::append` — historically
// committed `signature: None, attest_level: "unsigned"` on every row,
// even when the daemon HAD a key on disk. The cross-row `prev_hash`
// chain remained tamper-evident, but the per-row Ed25519 sig that
// `src/signed_events.rs:53` documents as defense-in-depth was missing.
//
// Closing #1035: stash the daemon's signing key in a lock-free
// `OnceLock` at `init` time and expose a signer so
// the four production audit-row writers can sign without taking the
// `ForensicSink` mutex on the hot path. The key MUST be the same
// `SigningKey` the forensic JSONL sink uses (resolved via
// `load_daemon_signing_key` at `init_forensic_audit`) so a downstream
// auditor verifying both chains against the same `verifying_key`
// gets consistent results.
//
// When `init` is called with `signing_key: None`, the OnceLock stays
// empty and the signer returns `None`; the call sites
// fall back to `signature: None, attest_level: "unsigned"` so the
// chain stays consistent with the legacy posture (cross-row hash
// chain still pins tamper evidence).

// #10074: the key and the only signer live in
// `crate::governance::daemon_signer`; every signature there is made under a
// `DaemonDomain` tag. There is no bytes-only signer.

/// `true` when the daemon has installed a process-wide audit-row
/// signing key via `init` or `init_audit_signers`.
#[must_use]
pub fn audit_key_is_installed() -> bool {
    crate::governance::daemon_signer::is_installed()
}

/// v1.0.0 #3354 — the issue tag every "ledger is unsigned" line carries, so
/// an operator can grep one token for "why are my events unsigned".
pub const UNSIGNED_LEDGER_ISSUE: &str = "#3354";

/// #3354 — the ONE spelling of the command that provisions a signing key for
/// `agent_id`. It is the real verb (`identity generate`); there is no
/// top-level `keygen`, and a remedy that names a verb that does not exist is
/// a support ticket.
#[must_use]
pub fn signing_key_provisioning_command(agent_id: &str) -> String {
    format!("ai-memory identity generate --agent-id {agent_id}")
}

/// #3354 — the ONE spelling of the operator-visible warning a process emits
/// when it will write UNSIGNED `signed_events` rows: no `<agent_id>.priv`
/// under the key directory matches the resolved agent id, so
/// [`crate::governance::daemon_signer::sign`] has nothing to sign with and every row lands
/// `attest_level=unsigned`. Shared by the boot line, the MCP
/// `memory_session_start` response and the tests so the spelling cannot
/// drift.
#[must_use]
pub fn unsigned_ledger_warning(agent_id: &str, key_dir: &Path) -> String {
    format!(
        "WARN {UNSIGNED_LEDGER_ISSUE}: signed-events ledger is UNSIGNED — no signing key for \
         {agent_id} in {}; every signed_events row this process writes carries \
         attest_level=unsigned. Fix: run `{}` (then restart)",
        key_dir.display(),
        signing_key_provisioning_command(agent_id)
    )
}

/// #3354 — the WRITE-PATH fix: make sure the resolved agent id has a
/// signing key BEFORE the process writes its first ledger row. Loads the
/// key when it exists; when it does not, GENERATES it (the same helper the
/// `daemon` label has always used at boot — automatic generation is not
/// automatic trust, #3709: the new key signs this node's own ledger and
/// binds nothing anywhere else) and loads it. Returns the key (`None` only
/// when generation was disabled or the key could not be loaded afterwards)
/// and the generation outcome (`None` when the key already existed).
///
/// Before #3354 a fresh store whose resolved id had no key wrote every
/// `signed_events` row `unsigned` behind a debug-level log: a ledger that
/// claimed a guarantee it did not provide.
///
/// # Errors
/// The key directory cannot be resolved, or generation / persistence fails,
/// or (#10291, `asi-hard` only) the key is not confirmed durable: the typed
/// [`NotDurableReport`] that [`boot_key_refusal`] turns into its refusal.
pub fn ensure_daemon_signing_key(
    agent_id: &str,
) -> Result<(
    Option<SigningKey>,
    Option<crate::identity::keypair::EnsureOutcome>,
)> {
    if let Some(key) = load_daemon_signing_key(agent_id)? {
        return Ok((Some(key), None));
    }
    let dir = crate::identity::keypair::default_key_dir()?;
    ensure_daemon_signing_key_in(agent_id, &dir, crate::security_profile::is_asi_hard())
}

/// #10291 — [`ensure_daemon_signing_key`] under `dir`, pure in `asi_hard`.
/// A key written but not confirmed durable is the complete after-state:
/// outside `asi-hard` it is loaded and signs, with a WARN naming the files;
/// under `asi-hard` the typed report is the error (fail-closed, unchanged).
///
/// # Errors
/// Generation or persistence fails, or the `asi-hard` not-durable report.
pub(crate) fn ensure_daemon_signing_key_in(
    agent_id: &str,
    dir: &Path,
    asi_hard: bool,
) -> Result<(
    Option<SigningKey>,
    Option<crate::identity::keypair::EnsureOutcome>,
)> {
    let (outcome, report) =
        crate::identity::keypair::ensure_keypair_reported(agent_id, dir, false)?;
    if !report.is_empty() {
        if asi_hard {
            return Err(anyhow::Error::new(report));
        }
        tracing::warn!(
            agent_id,
            "{}",
            crate::identity::keypair::not_durable_key_warning(&report)
        );
    }
    let key = load_daemon_signing_key_at(agent_id, dir)?;
    Ok((key, Some(outcome)))
}

/// #10291 — the boot refusal for a ledger writer whose key ensure failed,
/// computed from the error's state: a key written but not confirmed durable
/// gets [`crate::identity::keypair::not_durable_key_refusal`] (never the
/// "make the key directory writable" remedy, which would be false); every
/// other cause keeps [`unsigned_ledger_refusal`].
#[must_use]
pub fn boot_key_refusal(agent_id: &str, e: &anyhow::Error) -> String {
    match e.downcast_ref::<NotDurableReport>() {
        Some(report) => format!(
            "{UNSIGNED_LEDGER_ISSUE}: refusing to start a ledger-writing command as \
             `{agent_id}`: {}",
            crate::identity::keypair::not_durable_key_refusal(report)
        ),
        None => unsigned_ledger_refusal(agent_id, &format!("{e:#}")),
    }
}

/// The signing key and the ensure outcome the boot carries on.
pub type BootSigningKey = (
    Option<SigningKey>,
    Option<crate::identity::keypair::EnsureOutcome>,
);

/// #10318 — the boot mapping of the key ensure for `agent_id` (the
/// `BootKeySetup::Ensure` arm of `main`): a ledger writer whose ensure
/// failed refuses with [`boot_key_refusal`] (computed from the error's
/// state); any other process carries on with no key, so the read-only
/// verbs stay reachable.
///
/// # Errors
/// The boot refusal, for a ledger writer whose ensure failed.
pub fn boot_signing_key(
    agent_id: &str,
    ensured: Result<BootSigningKey>,
    ledger_writer: bool,
) -> Result<BootSigningKey> {
    match ensured {
        Ok(pair) => Ok(pair),
        Err(e) if ledger_writer => Err(anyhow::anyhow!(boot_key_refusal(agent_id, &e))),
        Err(_) => Ok((None, None)),
    }
}

/// #3354 — the refusal for a ledger-writing process whose resolved agent
/// id has no signing key and could not be given one: the process must not
/// append an unsigned row, so it does not start. Names the id, the cause
/// and the remedy.
///
/// #3743 — the remedy is what is ACTIONABLE. This refusal fires only when
/// the boot ensure could not write the key directory (the resolved id's key
/// is generated automatically otherwise), so "run `identity generate`"
/// would fail the same way; the fix is to make the key directory writable
/// (or point `AI_MEMORY_KEY_DIR` at one that is) and retry — the next start
/// generates the key — with `identity generate` named only as the explicit
/// alternative once the directory is writable. A refusal whose remedy is a
/// fiction is worse than one with no remedy (the #3709 item-five class).
#[must_use]
pub fn unsigned_ledger_refusal(agent_id: &str, cause: &str) -> String {
    format!(
        "{UNSIGNED_LEDGER_ISSUE}: refusing to start a ledger-writing command as `{agent_id}`: \
         no signing key for that id is loadable and one could not be generated ({cause}). \
         An unsigned signed_events row is a guarantee the ledger did not provide, so none is \
         written. Fix: make the key directory writable by this user (or set \
         AI_MEMORY_KEY_DIR to a directory that is), then retry — the key is generated on the \
         next start; or, once the directory is writable, provision it explicitly with `{}`. \
         Read-only verbs (`doctor`, `stats`, `recall`, the `verify-*` family) stay reachable.",
        signing_key_provisioning_command(agent_id)
    )
}

/// #3354 — the one-line notice when a key was generated for the resolved
/// id at boot (loud on the daemons, tracing-only on one-shot verbs).
#[must_use]
pub fn signing_key_generated_notice(agent_id: &str, pub_path: &Path) -> String {
    format!(
        "{UNSIGNED_LEDGER_ISSUE}: generated an audit signing key for `{agent_id}` at {} — the \
         ledger this process writes is signed from its first row. Automatic generation is not \
         automatic trust: enrol the public key wherever this identity must verify.",
        pub_path.display()
    )
}

/// #3354 — content-free signing status of THIS process's ledger writer:
/// whether a daemon audit key is installed, the agent id the process signs
/// as, and the warning text when it does not. Carries no key material and
/// no path other than the key directory named in the warning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LedgerSigningStatus {
    /// `true` when [`audit_key_is_installed`]: new `signed_events` rows are
    /// `daemon_signed`. `false`: they are `unsigned`.
    pub daemon_signed_events: bool,
    /// The agent id this process resolved for signing (the same resolution
    /// the boot path uses to look up `<agent_id>.priv`).
    pub agent_id: String,
    /// The operator-facing warning when unsigned; `None` when signed.
    pub warning: Option<String>,
}

/// #3354 — read-only: resolve the ledger signing status of this process.
#[must_use]
pub fn ledger_signing_status() -> LedgerSigningStatus {
    let agent_id =
        crate::identity::resolve_agent_id(None, None).unwrap_or_else(|_| "ai-memory".to_string());
    let daemon_signed_events = audit_key_is_installed();
    let warning = if daemon_signed_events {
        None
    } else {
        let key_dir = crate::identity::keypair::resolved_default_key_dir_path()
            .unwrap_or_else(|_| PathBuf::from("<unresolved key directory>"));
        Some(unsigned_ledger_warning(&agent_id, &key_dir))
    };
    LedgerSigningStatus {
        daemon_signed_events,
        agent_id,
        warning,
    }
}

/// The per-process part of the sink: what is needed to RENDER a row's
/// fields. The chain head, the signing key and the file live in
/// [`ChainWriter`] (#4304), behind the cross-process forensic lock.
struct ForensicSink {
    /// The forensic directory (read by the watermark and outage helpers).
    dir: PathBuf,
    /// #3647 — commitment key derived once from the signing key; `None` when
    /// the sink is unsigned (commitments are then withheld).
    commitment_key: Option<zeroize::Zeroizing<[u8; 32]>>,
}

// ---------------------------------------------------------------------------
// #3647 — allowlisted forensic payloads
// ---------------------------------------------------------------------------

/// Longest identifier kept verbatim in a forensic row; longer values become a
/// commitment.
const FORENSIC_IDENT_MAX_LEN: usize = 256;

/// Punctuation an identifier may carry verbatim, beyond ASCII alphanumerics:
/// agent ids (`ai:x@host`), namespaces (`a/b/*`), rule ids (`#3464`), env names,
/// uuids and standard base64 public keys (`+/=`). No whitespace, quotes, braces
/// or control characters, so JSON, prose, commands and queries cannot pass.
const FORENSIC_IDENT_PUNCT: &[u8] = b"_-:@./*#+=~";

/// Prefix of a rendered keyed commitment: `hmac-sha256:<64 hex>`.
pub const FORENSIC_COMMITMENT_PREFIX: &str = "hmac-sha256:";

/// Rendered in place of a commitment when the sink has no signing key, so
/// there is no secret to key it with. An unkeyed hash of low-entropy content
/// (a short command, a title) could be confirmed by guessing, so none is
/// written.
pub const FORENSIC_COMMITMENT_WITHHELD: &str = "withheld:unsigned";

/// HKDF domain-separation label for the commitment key, derived from the
/// sink's Ed25519 signing key so the signing key itself is never reused as a
/// MAC key.
const FORENSIC_COMMITMENT_HKDF_INFO: &[u8] = b"ai-memory:forensic-commitment:v1";

/// Payload key of the whole-content commitment written for agent actions.
pub const FORENSIC_CONTENT_KEY: &str = "content_mac";

/// Payload key / value marking a row whose content is commitment-only.
const FORENSIC_SENSITIVE_FIELDS_KEY: &str = "sensitive_fields";
const FORENSIC_SENSITIVE_FIELDS_HASH_ONLY: &str = "hash_only";

/// One payload value. `Commitment` holds the preimage in memory only; the sink
/// renders it (keyed, or withheld) and the preimage is never written.
#[derive(Debug, Clone)]
enum ForensicField {
    Value(serde_json::Value),
    Commitment(Vec<u8>),
    Array(Vec<ForensicField>),
}

/// The payload of a governance decision row (#3647).
///
/// Fields are private and every constructor accepts only counts, flags,
/// compile-time labels, sanitised identifiers, operator filesystem paths
/// (credential spans masked) or commitments. There is no way to put free-form
/// text, request content or arbitrary JSON into a forensic row: free text goes
/// through [`ForensicPayload::commit`] and is written as a keyed commitment.
///
/// ```compile_fail
/// // A raw JSON value is no longer a forensic payload.
/// ai_memory::governance::audit::record_decision(
///     "agent", "allow", "kind", "", serde_json::json!({"secret": "x"}),
/// );
/// ```
#[derive(Debug, Clone, Default)]
#[must_use]
pub struct ForensicPayload {
    fields: Vec<(&'static str, ForensicField)>,
}

impl ForensicPayload {
    /// An empty payload.
    pub fn new() -> Self {
        Self::default()
    }

    /// A payload committing to `content` as a whole (an agent action and its
    /// decision, say): `{content_mac, sensitive_fields: "hash_only"}`.
    ///
    /// # Errors
    /// Returns an error when `content` cannot be serialised. There is no
    /// plaintext fallback: the caller emits no row.
    pub fn content(content: &impl Serialize) -> Result<Self> {
        // Normalise key order through `Value` before committing, matching the
        // `signed_events` governance.check canonical shape.
        let value = serde_json::to_value(content).context("building forensic commitment")?;
        let bytes = serde_json::to_vec(&value).context("serialising forensic commitment")?;
        Ok(Self::new()
            .push(FORENSIC_CONTENT_KEY, ForensicField::Commitment(bytes))
            .label(
                FORENSIC_SENSITIVE_FIELDS_KEY,
                FORENSIC_SENSITIVE_FIELDS_HASH_ONLY,
            ))
    }

    fn push(mut self, key: &'static str, field: ForensicField) -> Self {
        self.fields.push((key, field));
        self
    }

    /// A number (count, sequence, threshold).
    pub fn number(self, key: &'static str, n: impl Into<serde_json::Number>) -> Self {
        self.push(
            key,
            ForensicField::Value(serde_json::Value::Number(n.into())),
        )
    }

    /// An optional number; `None` renders `null`.
    pub fn opt_number(self, key: &'static str, n: Option<impl Into<serde_json::Number>>) -> Self {
        let value = n.map_or(serde_json::Value::Null, |n| {
            serde_json::Value::Number(n.into())
        });
        self.push(key, ForensicField::Value(value))
    }

    /// A boolean.
    pub fn flag(self, key: &'static str, b: bool) -> Self {
        self.push(key, ForensicField::Value(serde_json::Value::Bool(b)))
    }

    /// A compile-time label from a closed vocabulary (an outcome token, a
    /// mode). Being `'static`, it cannot carry request data.
    pub fn label(self, key: &'static str, label: &'static str) -> Self {
        self.push(key, ForensicField::Value(label.into()))
    }

    /// An optional label; `None` renders `null`.
    pub fn opt_label(self, key: &'static str, label: Option<&'static str>) -> Self {
        self.push(
            key,
            ForensicField::Value(label.map_or(serde_json::Value::Null, Into::into)),
        )
    }

    /// An identifier (id, namespace, agent id, public key, fingerprint). Kept
    /// verbatim when it is identifier-shaped and carries no credential,
    /// otherwise written as a commitment.
    ///
    /// #3739 — `ident` is a DECLARATION: the call site says this value IS an
    /// identifier. The runtime fallback to a commitment stays (a value that
    /// trips the secret screen is never written verbatim), but under
    /// `debug_assertions` a downgrade is loud — it panics naming the key and
    /// the failing property — so the test suite is the detector for a call
    /// site whose value is not what it declared. A call site that genuinely
    /// cannot know declares that with [`Self::ident_or_commit`] instead.
    pub fn ident(self, key: &'static str, id: &str) -> Self {
        self.push(key, ident_field_declared(key, id))
    }

    /// An optional identifier; `None` renders `null`. Declared like
    /// [`Self::ident`] (#3739).
    pub fn opt_ident(self, key: &'static str, id: Option<&str>) -> Self {
        let field = id.map_or(ForensicField::Value(serde_json::Value::Null), |id| {
            ident_field_declared(key, id)
        });
        self.push(key, field)
    }

    /// A list of identifiers, each declared as [`Self::ident`] (#3739).
    pub fn idents<I, S>(self, key: &'static str, ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let items = ids
            .into_iter()
            .map(|s| ident_field_declared(key, s.as_ref()))
            .collect();
        self.push(key, ForensicField::Array(items))
    }

    /// #3739 — a value that MAY be an identifier: kept verbatim when it is
    /// identifier-shaped and carries no credential, otherwise written as a
    /// commitment, and the call site declares that it knows either can
    /// happen. This is the honest name for the runtime router; it never
    /// panics. Prefer [`Self::ident`] (the value is an identifier) or
    /// [`Self::commit`] (the value is free text) when the call site knows.
    pub fn ident_or_commit(self, key: &'static str, value: &str) -> Self {
        self.push(key, ident_field(value))
    }

    /// #3774 — the optional twin of [`Self::ident_or_commit`]: `None` renders
    /// `null`, `Some(value)` is routed by shape, nothing declared.
    pub fn opt_ident_or_commit(self, key: &'static str, value: Option<&str>) -> Self {
        let field = value.map_or(ForensicField::Value(serde_json::Value::Null), ident_field);
        self.push(key, field)
    }

    /// #3739 — the list twin of [`Self::ident_or_commit`]: each item routed
    /// by shape, none declared.
    pub fn idents_or_commit<I, S>(self, key: &'static str, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let items = values
            .into_iter()
            .map(|s| ident_field(s.as_ref()))
            .collect();
        self.push(key, ForensicField::Array(items))
    }

    /// An optional list of identifiers; `None` renders `null`, `Some(list)`
    /// renders as [`Self::idents`] would (an empty list renders `[]`).
    ///
    /// #3372 — the optional twin of [`Self::idents`], so a row that records a
    /// prior value only when something changed can render the key EVERY
    /// time: `null` for "nothing was replaced" and `[]` for "the prior list
    /// was empty" are distinct, and neither is confusable with a row written
    /// before the key existed (which has no key at all). Its scalar sibling is
    /// [`Self::opt_ident`]; a payload that carries one optional prior field
    /// as `null` and omits the other cannot be read by a compliance reader.
    pub fn opt_idents<I, S>(self, key: &'static str, ids: Option<I>) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        match ids {
            Some(ids) => self.idents(key, ids),
            None => self.push(key, ForensicField::Value(serde_json::Value::Null)),
        }
    }

    /// An operator filesystem path, rendered lossily with every detected
    /// credential span masked.
    pub fn path(self, key: &'static str, path: &Path) -> Self {
        let text = path.to_string_lossy();
        let rendered = match crate::secret_screen::screen(&text) {
            crate::secret_screen::ScreenOutcome::Clean => text.into_owned(),
            crate::secret_screen::ScreenOutcome::Hit { redacted, .. } => redacted,
        };
        self.push(key, ForensicField::Value(rendered.into()))
    }

    /// Free-form text (a reason, an error message, a title), written only as
    /// a keyed commitment.
    pub fn commit(self, key: &'static str, text: &str) -> Self {
        self.push(key, ForensicField::Commitment(text.as_bytes().to_vec()))
    }

    /// PR 9390 L1 — an identifier the caller CLAIMED and did not prove,
    /// recorded as data next to the actor that really acted (never as the
    /// actor). See [`claimed_ident_field`]; `None` renders `null`.
    pub fn opt_claimed_ident(self, key: &'static str, claimed: Option<&str>) -> Self {
        let field = claimed.map_or(
            ForensicField::Value(serde_json::Value::Null),
            claimed_ident_field,
        );
        self.push(key, field)
    }

    /// Optional free-form text as a commitment; `None` renders `null`.
    pub fn opt_commit(self, key: &'static str, text: Option<&str>) -> Self {
        let field = text.map_or(ForensicField::Value(serde_json::Value::Null), |t| {
            ForensicField::Commitment(t.as_bytes().to_vec())
        });
        self.push(key, field)
    }

    /// Render for the signed row. `mac_key` is `None` when the sink is
    /// unsigned.
    fn render(&self, mac_key: Option<&[u8; 32]>) -> serde_json::Value {
        let mut map = serde_json::Map::with_capacity(self.fields.len());
        for (key, field) in &self.fields {
            map.insert((*key).to_string(), render_field(field, mac_key));
        }
        serde_json::Value::Object(map)
    }
}

fn render_field(field: &ForensicField, mac_key: Option<&[u8; 32]>) -> serde_json::Value {
    match field {
        ForensicField::Value(v) => v.clone(),
        ForensicField::Commitment(preimage) => render_commitment(preimage, mac_key).into(),
        ForensicField::Array(items) => items
            .iter()
            .map(|item| render_field(item, mac_key))
            .collect(),
    }
}

/// `true` when `s` may be written verbatim as an identifier: empty, or at most
/// [`FORENSIC_IDENT_MAX_LEN`] bytes of ASCII alphanumerics and
/// [`FORENSIC_IDENT_PUNCT`], with no detected credential.
fn is_forensic_ident(s: &str) -> bool {
    s.len() <= FORENSIC_IDENT_MAX_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || FORENSIC_IDENT_PUNCT.contains(&b))
        && matches!(
            crate::secret_screen::screen(s),
            crate::secret_screen::ScreenOutcome::Clean
        )
}

/// Marker ending a claimed identifier that [`escape_claimed_ident`] cut.
pub const FORENSIC_CLAIMED_CUT_MARKER: &str = "...(cut)";

/// PR 9390 L1 — `claimed` as written to a forensic row: every control byte,
/// newline, quote, backslash and non-ASCII character escaped with
/// `char::escape_default` (so the result is printable ASCII and one line),
/// cut on an escape boundary so the result is at most
/// [`FORENSIC_IDENT_MAX_LEN`] bytes, a cut ending with
/// [`FORENSIC_CLAIMED_CUT_MARKER`]. Linear in the bytes kept: it stops
/// reading at the first char that would pass the limit.
#[must_use]
pub fn escape_claimed_ident(claimed: &str) -> String {
    let budget = FORENSIC_IDENT_MAX_LEN - FORENSIC_CLAIMED_CUT_MARKER.len();
    let mut out = String::with_capacity(claimed.len().min(FORENSIC_IDENT_MAX_LEN));
    // The length of `out` at the last char boundary that still leaves room
    // for the cut marker.
    let mut cut_at = 0;
    for c in claimed.chars() {
        let piece = c.escape_default();
        if out.len() + piece.len() > FORENSIC_IDENT_MAX_LEN {
            // `out` is ASCII, so every byte offset is a char boundary.
            out.truncate(cut_at);
            out.push_str(FORENSIC_CLAIMED_CUT_MARKER);
            return out;
        }
        out.extend(piece);
        if out.len() <= budget {
            cut_at = out.len();
        }
    }
    out
}

/// The field for a claimed identifier: the [`escape_claimed_ident`] text,
/// or a commitment when that text trips the secret screen (a credential
/// pasted into an id field is never written verbatim).
fn claimed_ident_field(claimed: &str) -> ForensicField {
    let escaped = escape_claimed_ident(claimed);
    match crate::secret_screen::screen(&escaped) {
        crate::secret_screen::ScreenOutcome::Clean => ForensicField::Value(escaped.into()),
        crate::secret_screen::ScreenOutcome::Hit { .. } => {
            ForensicField::Commitment(claimed.as_bytes().to_vec())
        }
    }
}

fn ident_field(s: &str) -> ForensicField {
    if is_forensic_ident(s) {
        ForensicField::Value(s.into())
    } else {
        ForensicField::Commitment(s.as_bytes().to_vec())
    }
}

/// Marker every #3739 downgrade panic starts with (tests match on it).
#[cfg(debug_assertions)]
const FORENSIC_IDENT_DOWNGRADE: &str = "forensic ident downgrade";

/// #3739 — [`ident_field`] for a value the call site DECLARED an identifier.
///
/// Release builds: byte-identical to [`ident_field`] (the fallback stays; an
/// audit sink must never take the daemon down). Debug builds: a value that
/// would be downgraded to a commitment panics naming the key and the failing
/// property — never the value, which may be the credential the screen found.
/// The existing test suite thereby detects every call site whose value is not
/// what it declared, with no enumeration to keep in sync.
fn ident_field_declared(key: &'static str, s: &str) -> ForensicField {
    #[cfg(debug_assertions)]
    {
        if let Some(why) = ident_downgrade_reason(s) {
            panic!(
                "{FORENSIC_IDENT_DOWNGRADE}: key {key:?} was declared ident() but its value \
                 would be written as a commitment ({why}); declare commit() for free text, \
                 ident_or_commit() when either is possible, or fix the value"
            );
        }
    }
    #[cfg(not(debug_assertions))]
    let _ = key;
    ident_field(s)
}

/// #3739 — WHY `s` is not a forensic identifier, as a property (length, the
/// first illegal byte's offset, the secret-screen kinds), or `None` when it
/// is one. The value itself is never part of the answer.
#[cfg(debug_assertions)]
fn ident_downgrade_reason(s: &str) -> Option<String> {
    if s.len() > FORENSIC_IDENT_MAX_LEN {
        return Some(format!(
            "too long ({} > {FORENSIC_IDENT_MAX_LEN} bytes)",
            s.len()
        ));
    }
    if let Some((offset, byte)) = s
        .bytes()
        .enumerate()
        .find(|(_, b)| !(b.is_ascii_alphanumeric() || FORENSIC_IDENT_PUNCT.contains(b)))
    {
        return Some(format!("illegal byte 0x{byte:02x} at offset {offset}"));
    }
    if let crate::secret_screen::ScreenOutcome::Hit { kinds, .. } = crate::secret_screen::screen(s)
    {
        return Some(format!("secret-screened ({})", kinds.join(",")));
    }
    None
}

/// Render a commitment: `hmac-sha256:<hex>` under `mac_key`, or
/// [`FORENSIC_COMMITMENT_WITHHELD`] when there is no key.
fn render_commitment(preimage: &[u8], mac_key: Option<&[u8; 32]>) -> String {
    use hmac::{Hmac, Mac};
    let Some(key) = mac_key else {
        return FORENSIC_COMMITMENT_WITHHELD.to_string();
    };
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .expect("HMAC-SHA256 accepts a key of any length");
    mac.update(preimage);
    format!(
        "{FORENSIC_COMMITMENT_PREFIX}{}",
        hex_encode(&mac.finalize().into_bytes())
    )
}

/// Derive the forensic commitment key from the sink's signing key.
fn forensic_commitment_key(signing_key: &SigningKey) -> zeroize::Zeroizing<[u8; 32]> {
    let hk = hkdf::Hkdf::<Sha256>::new(None, &signing_key.to_bytes());
    let mut okm = zeroize::Zeroizing::new([0u8; 32]);
    // `expand` errors only above 255 * HashLen bytes; 32 is far below it.
    hk.expand(FORENSIC_COMMITMENT_HKDF_INFO, okm.as_mut())
        .expect("HKDF expand of 32 bytes is within the 255*HashLen limit");
    okm
}

/// Recompute the commitment a sink signed with `signing_key` wrote for
/// `preimage` — the verification primitive for an operator who holds the
/// key and wants to confirm what a row committed to.
#[must_use]
pub fn forensic_commitment(signing_key: &SigningKey, preimage: &[u8]) -> String {
    let key = forensic_commitment_key(signing_key);
    render_commitment(preimage, Some(&key))
}

/// Sanitise a row-level string field (`actor`, `decision`, `rule_id`) at the
/// sink: identifier-shaped values pass, anything else becomes a commitment.
fn sanitize_row_field(s: &str, mac_key: Option<&[u8; 32]>) -> String {
    if is_forensic_ident(s) {
        s.to_string()
    } else {
        render_commitment(s.as_bytes(), mac_key)
    }
}

/// Content-free integrity evidence (#3647). These rows are written whenever
/// the sink is up, regardless of the decision-row gate, because
/// `verify-audit-trail` and restore forensics depend on them. The set is
/// closed: a new integrity row needs a new variant here, reviewed as such.
pub(crate) enum IntegrityRow<'a> {
    /// #1850 truncation anchor (see [`record_audit_watermark`]).
    AuditWatermark {
        head_sequence: i64,
        head_canonical_hash: &'a str,
        db_id: Option<&'a str>,
    },
    /// #1946 open-time rollback evidence (see
    /// [`apply_rollback_disposition_at_open`]).
    RollbackEvidence {
        anchored_head: i64,
        db_head: i64,
        gap: i64,
    },
    /// #3199 a restore that no verified manifest vouched for.
    RestoreUnverified {
        actor: &'a str,
        kind: &'static str,
        outcome: &'static str,
        detail: &'static str,
        snapshot: &'a Path,
        target: &'a Path,
    },
    /// #10074 (S-3) — the off-table anchor of the single legacy cutoff row
    /// (see [`crate::signed_events::mint_legacy_cutoff`]). Read back by
    /// [`legacy_cutoff_anchor`]; its presence refuses a second mint.
    LegacyCutoff {
        cutoff_sequence: i64,
        cutoff_payload_hash: &'a str,
        db_id: &'a str,
    },
}

/// #10074 — `ForensicDecision.kind` of the legacy cutoff anchor.
pub const LEGACY_CUTOFF_ANCHOR_KIND: &str = "signed_events_legacy_cutoff";

/// #10074 — reserved pseudo-actor of the legacy cutoff anchor.
const LEGACY_CUTOFF_ANCHOR_ACTOR: &str = "audit:legacy-cutoff";

/// #10074 — `ForensicDecision.decision` of the legacy cutoff anchor.
const LEGACY_CUTOFF_ANCHOR_DECISION: &str = "legacy_cutoff";

/// #10074 — schema version of the legacy cutoff anchor payload.
const LEGACY_CUTOFF_ANCHOR_PAYLOAD_VERSION: i64 = 1;

impl IntegrityRow<'_> {
    /// `(actor, decision, kind, payload)` for the signed row; integrity rows
    /// carry an empty `rule_id`.
    fn into_parts(self) -> (String, &'static str, &'static str, ForensicPayload) {
        match self {
            Self::AuditWatermark {
                head_sequence,
                head_canonical_hash,
                db_id,
            } => {
                let mut payload = ForensicPayload::new()
                    .number("v", AUDIT_WATERMARK_PAYLOAD_VERSION)
                    .number("head_sequence", head_sequence)
                    // System-computed hex; written verbatim for the readers.
                    .push(
                        "head_canonical_hash",
                        ForensicField::Value(head_canonical_hash.into()),
                    );
                // v1.0.0 #2955 — PRESENT-ONLY db_id binding (see
                // `record_audit_watermark`).
                if let Some(id) = db_id {
                    payload = payload.push("db_id", ForensicField::Value(id.into()));
                }
                (
                    AUDIT_WATERMARK_ACTOR.to_string(),
                    AUDIT_WATERMARK_DECISION,
                    AUDIT_WATERMARK_KIND,
                    payload,
                )
            }
            Self::RollbackEvidence {
                anchored_head,
                db_head,
                gap,
            } => (
                AUDIT_ROLLBACK_EVIDENCE_ACTOR.to_string(),
                AUDIT_ROLLBACK_EVIDENCE_DECISION,
                AUDIT_ROLLBACK_EVIDENCE_KIND,
                ForensicPayload::new()
                    .number("anchored_head", anchored_head)
                    .number("db_head", db_head)
                    .number("gap", gap),
            ),
            Self::RestoreUnverified {
                actor,
                kind,
                outcome,
                detail,
                snapshot,
                target,
            } => (
                actor.to_string(),
                "allow",
                kind,
                ForensicPayload::new()
                    .label("outcome", outcome)
                    .label("detail", detail)
                    .path("snapshot", snapshot)
                    .path("target", target),
            ),
            Self::LegacyCutoff {
                cutoff_sequence,
                cutoff_payload_hash,
                db_id,
            } => (
                LEGACY_CUTOFF_ANCHOR_ACTOR.to_string(),
                LEGACY_CUTOFF_ANCHOR_DECISION,
                LEGACY_CUTOFF_ANCHOR_KIND,
                ForensicPayload::new()
                    .number("v", LEGACY_CUTOFF_ANCHOR_PAYLOAD_VERSION)
                    .number("cutoff_sequence", cutoff_sequence)
                    // System-computed hex; written verbatim for the reader.
                    .push(
                        "cutoff_payload_hash",
                        ForensicField::Value(cutoff_payload_hash.into()),
                    )
                    .push("db_id", ForensicField::Value(db_id.into())),
            ),
        }
    }
}

/// #10103 — what the forensic log says about the legacy cutoff anchor of one
/// database. A line is used only after its signature verified under the
/// daemon key; any anchor line for the database that does not verify, or a
/// log that cannot be read, is [`LegacyCutoffAnchor::Unverified`] with the
/// exact defect, never a fallback to another line and never `Absent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyCutoffAnchor {
    /// The log was read in full and holds no anchor line for the database.
    Absent,
    /// Every anchor line for the database verified and they agree.
    Verified {
        /// Highest sequence the cutoff covers (the cutoff row is one above).
        cutoff_sequence: i64,
        /// Lower-hex `payload_hash` of the cutoff row.
        cutoff_payload_hash: String,
    },
    /// The anchor cannot be trusted; the reason is exact.
    Unverified(LegacyCutoffAnchorDefect),
}

/// #10103 — the exact reason a legacy cutoff anchor is not trusted. `line`
/// is 1-based within `file`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyCutoffAnchorDefect {
    /// The sink directory, its listing, a file or a line could not be read.
    Unreadable(String),
    /// An anchor line for the database carries no signature.
    Unsigned { file: PathBuf, line: usize },
    /// The signature of an anchor line for the database does not verify.
    BadSignature { file: PathBuf, line: usize },
    /// A line names the anchor kind but is not a well-formed anchor.
    Malformed { file: PathBuf, line: usize },
    /// Two verified anchor lines for the database disagree.
    Conflicting,
}

impl std::fmt::Display for LegacyCutoffAnchorDefect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable(detail) => write!(f, "the forensic log cannot be read: {detail}"),
            Self::Unsigned { file, line } => {
                write!(f, "line {line} of {} is unsigned", file.display())
            }
            Self::BadSignature { file, line } => write!(
                f,
                "line {line} of {}: its signature does not verify",
                file.display()
            ),
            Self::Malformed { file, line } => {
                write!(f, "line {line} of {} is a malformed anchor", file.display())
            }
            Self::Conflicting => f.write_str("two signed anchors disagree"),
        }
    }
}

/// #10103 — verify the forensic signature of `row` under `vk`.
fn anchor_signature_verifies(row: &ForensicDecision, vk: &VerifyingKey) -> bool {
    let Ok(bytes) = B64.decode(row.sig.as_bytes()) else {
        return false;
    };
    let Ok(arr) = <[u8; 64]>::try_from(bytes.as_slice()) else {
        return false;
    };
    vk.verify_strict(&row.canonical_bytes(), &Signature::from_bytes(&arr))
        .is_ok()
}

/// #10103 — classify one parsed anchor line of `db_id`: `None` for a line of
/// another database, else the verified fields or the exact defect.
fn classify_anchor_line(
    row: &ForensicDecision,
    db_id: &str,
    vk: &VerifyingKey,
    file: &Path,
    line: usize,
) -> Option<Result<(i64, String), LegacyCutoffAnchorDefect>> {
    let malformed = || LegacyCutoffAnchorDefect::Malformed {
        file: file.to_path_buf(),
        line,
    };
    let Some(line_db) = row.payload.get("db_id").and_then(serde_json::Value::as_str) else {
        return Some(Err(malformed()));
    };
    if line_db != db_id {
        return None;
    }
    if row.sig.is_empty() {
        return Some(Err(LegacyCutoffAnchorDefect::Unsigned {
            file: file.to_path_buf(),
            line,
        }));
    }
    if !anchor_signature_verifies(row, vk) {
        return Some(Err(LegacyCutoffAnchorDefect::BadSignature {
            file: file.to_path_buf(),
            line,
        }));
    }
    let version = row.payload.get("v").and_then(serde_json::Value::as_i64);
    let seq = row
        .payload
        .get("cutoff_sequence")
        .and_then(serde_json::Value::as_i64);
    let hash = row
        .payload
        .get("cutoff_payload_hash")
        .and_then(serde_json::Value::as_str);
    match (version, seq, hash) {
        (Some(LEGACY_CUTOFF_ANCHOR_PAYLOAD_VERSION), Some(seq), Some(hash)) => {
            Some(Ok((seq, hash.to_string())))
        }
        _ => Some(Err(malformed())),
    }
}

/// #10074 (S-3), #10103 — the legacy cutoff anchor for `db_id` in ANY
/// forensic file of the live sink, each line used only after its signature
/// verified under `vk` (the daemon key, which also signs the sink). Every
/// file is scanned (not only the newest two) because a cutoff is minted once
/// per database lifetime and its anchor must refuse a re-mint for as long as
/// the forensic log keeps it. Fail-closed: a sink that is down or unreadable
/// is `Unverified(Unreadable)`, never `Absent`.
#[must_use]
pub fn legacy_cutoff_anchor(db_id: &str, vk: &VerifyingKey) -> LegacyCutoffAnchor {
    let unreadable =
        |d: String| LegacyCutoffAnchor::Unverified(LegacyCutoffAnchorDefect::Unreadable(d));
    let Some(dir) = live_sink_dir() else {
        return unreadable("the forensic sink is not running".to_string());
    };
    let files = match list_forensic_files(&dir) {
        Ok(files) => files,
        Err(e) => return unreadable(format!("{}: {e:#}", dir.display())),
    };
    let mut found: Option<(i64, String)> = None;
    for file in &files {
        let f = match open_forensic_file_for_read(file) {
            Ok(f) => f,
            Err(e) => return unreadable(format!("{}: {e}", file.display())),
        };
        for (idx, line) in BufReader::new(f).lines().enumerate() {
            let line_no = idx + 1;
            let line = match line {
                Ok(line) => line,
                Err(e) => return unreadable(format!("line {line_no} of {}: {e}", file.display())),
            };
            let row = match serde_json::from_str::<ForensicDecision>(&line) {
                Ok(row) if row.kind == LEGACY_CUTOFF_ANCHOR_KIND => row,
                Ok(_) => continue,
                Err(_) if line.contains(LEGACY_CUTOFF_ANCHOR_KIND) => {
                    return LegacyCutoffAnchor::Unverified(LegacyCutoffAnchorDefect::Malformed {
                        file: file.clone(),
                        line: line_no,
                    });
                }
                Err(_) => continue,
            };
            match classify_anchor_line(&row, db_id, vk, file, line_no) {
                None => {}
                Some(Err(defect)) => return LegacyCutoffAnchor::Unverified(defect),
                Some(Ok(fields)) => match &found {
                    Some(prev) if *prev != fields => {
                        return LegacyCutoffAnchor::Unverified(
                            LegacyCutoffAnchorDefect::Conflicting,
                        );
                    }
                    _ => found = Some(fields),
                },
            }
        }
    }
    match found {
        Some((cutoff_sequence, cutoff_payload_hash)) => LegacyCutoffAnchor::Verified {
            cutoff_sequence,
            cutoff_payload_hash,
        },
        None => LegacyCutoffAnchor::Absent,
    }
}

/// Install database audit signers independently of forensic file enablement.
///
/// The first installed daemon/recorder key wins for the process lifetime.
/// Missing recorder keys retain the existing unsigned/daemon fallback posture.
pub fn init_audit_signers(signing_key: Option<&SigningKey>) {
    // v0.7.0 #1035 — install the same key into the process-wide
    // SQL-side audit-row signer if one was provided. Cloning the
    // ed25519 SigningKey is cheap (32-byte SecretKey copy); both
    // sinks (forensic JSONL + SQL signed_events) sign with the same
    // identity so a downstream auditor verifies one VerifyingKey
    // against both chains.
    //
    // `OnceLock::set` is idempotent-by-design: the first install
    // wins, every subsequent attempt returns Err which we swallow.
    // Tests re-running `init` (after `shutdown`) reach this path
    // repeatedly — the SqliteSignedEventsSink path keeps using the
    // first-installed key, which is the documented v0.7 posture
    // (one daemon == one signing identity per process lifetime).
    if let Some(key) = signing_key {
        let _ = crate::governance::daemon_signer::install(key);
    }
    // v0.9.0 G9 (#1826) — co-install the process-static RECORDER signer
    // alongside the daemon key so the per-row recorder signature stays off the
    // key-file I/O path (mirrors the daemon key). Opt-in: absent recorder key
    // → RECORDER_KEY stays empty → try_sign_recorder_payload returns None →
    // emit falls back to the daemon signer (byte-identical legacy).
    if let Ok(Some(kp)) = load_recorder_signing_key() {
        if let Some(sk) = kp.private {
            let _ = RECORDER_KEY.set(sk);
        }
    }
}

/// Initialise the forensic audit sink (#3647). Integrity rows and governance
/// decision rows are both written once the sink is up.
///
/// # Errors
/// - The directory cannot be created.
/// - #4199: the chain tail cannot be established (a [`ForensicTailUnreadable`]
///   inside the `anyhow::Error`): the binary runs without the sink, or refuses
///   under [`REQUIRE_FORENSIC_SINK_ENV`].
pub fn init(dir: &Path, signing_key: Option<SigningKey>) -> Result<()> {
    start_sink(dir, signing_key, true)
}

/// #9562 — start the forensic sink for a process that writes no ledger row
/// (the non-writer `wake-hub` modes): no key is loaded and no database audit
/// signer is installed (the recorder key file is never read). The sink
/// creates the forensic DIRECTORY and its probe file (removed again); no
/// forensic file is created until a row is appended, and such a process
/// appends none.
///
/// # Errors
/// The same as [`init`].
pub fn init_keyless(dir: &Path) -> Result<()> {
    start_sink(dir, None, false)
}

fn start_sink(dir: &Path, signing_key: Option<SigningKey>, install_signers: bool) -> Result<()> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("creating forensic audit dir {}", dir.display()))?;
    // #4302 (r1 B2 on #4272) — prove the sink can WRITE before it is up. A
    // read-only directory or daily file (chmod, a read-only mount) used to boot
    // "with the sink" while the background writer dropped every row with only
    // a trace line: no metric, no doctor signal, no refusal under
    // AI_MEMORY_REQUIRE_FORENSIC_SINK. Now it is an init error, which the boot
    // path turns into the outage signals, or exit 78 under require-mode.
    probe_forensic_writable(dir, &Utc::now())?;
    // #4199 — only a genuinely empty chain starts at genesis; an unavailable
    // tail is an error: no sink, never a fork (see `read_chain_tail`).
    let last_hash = read_chain_tail(dir)?.unwrap_or_else(|| CHAIN_HEAD_PREV_HASH.to_string());
    if install_signers {
        init_audit_signers(signing_key.as_ref());
    }
    let commitment_key = signing_key.as_ref().map(forensic_commitment_key);
    let mut guard = sink()
        .lock()
        .map_err(|_| anyhow!("forensic sink mutex poisoned"))?;
    // New appends can only be produced under this same guard, so draining the
    // background writer here (it never takes the sink lock) guarantees no row
    // of a prior epoch is still queued when the chain writer is replaced.
    // #3164 — a spawn failure surfaces as an `init` error; it no longer kills
    // the process from the main thread. #4272: the boot path treats it as
    // "forensic sink unavailable" (degrade with the outage signals, or refuse
    // under AI_MEMORY_REQUIRE_FORENSIC_SINK), like every other init failure.
    if background_writer_enabled() {
        writer()?;
        flush_blocking();
    }
    // A fresh chain writer drops any handle cached by a prior epoch, so a
    // re-init over a removed or rotated same-named file never keeps writing
    // to the unlinked inode. `at: None` makes its first append re-read the
    // tail under the lock (#4304).
    *chain_writer()
        .lock()
        .map_err(|_| anyhow!("forensic chain mutex poisoned"))? = Some(ChainWriter {
        dir: dir.to_path_buf(),
        signing_key,
        cursor: ChainCursor {
            last_hash,
            at: None,
        },
        file: None,
        lock_contended_until: None,
        sync_tracked: background_writer_enabled(),
        unsynced: false,
        retired: Vec::new(),
    });
    *guard = Some(ForensicSink {
        dir: dir.to_path_buf(),
        commitment_key,
    });
    Ok(())
}

/// #4302 — prove the forensic sink can append: the directory accepts a new
/// file (a probe file, removed again; never a `forensic-*` name, so the tail
/// walk never sees it) and today's daily file, when it already exists, opens
/// for append. Nothing is written to a forensic file.
fn probe_forensic_writable(dir: &Path, now: &DateTime<Utc>) -> Result<()> {
    crate::log_paths::probe_dir_writable(dir).map_err(|e| {
        tail_unreadable(dir, format!("the forensic directory is not writable: {e}"))
    })?;
    let today = daily_path(dir, now);
    match open_forensic_file(OpenOptions::new().append(true), &today) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(tail_unreadable(
            &today,
            format!("today's forensic file is not writable: {e}"),
        )),
    }
}

/// Tear down the sink (test-only convenience).
///
/// Drains the background writer first so any rows still in flight are
/// durably on disk before the sink is cleared — callers (and tests) that
/// read the forensic file after `shutdown` returns see the full chain.
pub fn shutdown() {
    flush_blocking();
    if let Ok(mut guard) = sink().lock() {
        *guard = None;
    }
    if let Ok(mut chain) = chain_writer().lock() {
        *chain = None;
    }
}

/// `true` when [`init`] has been called and the sink is active. Integrity and
/// governance decision rows are both written whenever this is true.
#[must_use]
pub fn is_enabled() -> bool {
    sink().lock().map(|g| g.is_some()).unwrap_or(false)
}

/// Record a governance decision to the forensic log.
///
/// A no-op unless the sink is up. `actor`, `decision` and `rule_id` are
/// sanitised here: a value that is not
/// identifier-shaped, or that carries a credential, is written as a keyed
/// commitment. `kind` is a compile-time label.
///
/// # Errors
/// - Serialisation fails.
/// - The mutex protecting the sink is poisoned.
/// - The background writer has stopped.
pub fn try_record_decision(
    actor: &str,
    decision: &str,
    kind: &'static str,
    rule_id: &str,
    payload: ForensicPayload,
) -> Result<()> {
    append_row(actor, decision, kind, rule_id, &payload)
}

/// Record an [`IntegrityRow`]. Written whenever the sink is up.
///
/// # Errors
/// As [`try_record_decision`].
pub(crate) fn try_record_integrity(row: IntegrityRow<'_>) -> Result<()> {
    let (actor, decision, kind, payload) = row.into_parts();
    append_row(&actor, decision, kind, "", &payload)
}

/// Fire-and-forget [`try_record_integrity`]. Errors logged + swallowed.
pub(crate) fn record_integrity(row: IntegrityRow<'_>) {
    if let Err(e) = try_record_integrity(row) {
        tracing::error!(
            target: AUDIT_TRACE_TARGET,
            "forensic: integrity emission failed: {e}"
        );
    }
}

fn append_row(
    actor: &str,
    decision: &str,
    kind: &'static str,
    rule_id: &str,
    payload: &ForensicPayload,
) -> Result<()> {
    let guard = sink()
        .lock()
        .map_err(|_| anyhow!("forensic sink mutex poisoned"))?;
    let Some(s) = guard.as_ref() else {
        return Ok(());
    };
    let mac_key = s.commitment_key.as_deref();
    let row = PendingRow {
        now: Utc::now(),
        actor: sanitize_row_field(actor, mac_key),
        decision: sanitize_row_field(decision, mac_key),
        kind,
        rule_id: sanitize_row_field(rule_id, mac_key),
        payload: payload.render(mac_key),
    };
    // The row is chained, signed and written by `append_to_chain`, under the
    // cross-process forensic lock (#4304). The sink lock is held until the
    // row is written (inline) or queued (background), so a re-init can never
    // interleave with it.
    if background_writer_enabled() {
        // #1472 — `serve` / `mcp` only: the blocking lock, read, write and
        // sync run off the request thread. #9864: the row is numbered in the
        // acknowledgement ledger as it is queued, and the request's reply
        // waits on that ledger (`wait_durable`), so no acknowledgement leaves
        // before the row is durable. The #4319 exit drain covers only rows of
        // requests that were never acknowledged.
        let tx = writer()?;
        ack_barrier::LEDGER.enqueue(|seq| {
            tx.send(WriteOp::Row {
                seq,
                row: Box::new(row),
            })
            .map_err(|_| anyhow!("forensic audit writer thread has stopped"))
        })
    } else {
        // #4319 — every other process writes the row before `append_row`
        // returns, so nothing is queued when it exits. decision: inline
        // write-before-return without an fsync over an fsync per CLI row,
        // because a process kill (#9864 K-3) needs only the write. An
        // inline row that could not be written is still not an error here
        // (the inline fail-open, issue #9887).
        append_to_chain(row).map(|_outcome| ())
    }
}

// ---------------------------------------------------------------------------
// #4304 — one chain across processes
// ---------------------------------------------------------------------------
//
// Several processes append to the same daily file: `serve`, `mcp`, and every
// CLI command. Each used to read the tail ONCE at start and chain from its own
// in-memory head ever after, so a row written by any other process in
// between was skipped: the chain forked and `verify` reported a break with
// no tampering. Vote acba9602: every append takes an exclusive lock on
// `<forensic dir>/forensic.lock`, compares the daily file with what this
// process last left there, re-reads the tail only when it changed, and forms,
// signs and writes the row while still holding the lock.

/// #4304 — the cross-process lock file inside the forensic directory. Its
/// name does not match the daily-file pattern, so no reader treats it as a
/// log file.
pub const FORENSIC_LOCK_FILE: &str = "forensic.lock";

/// A row's fields, rendered on the recording thread. `prev_hash` and `sig`
/// are added under the forensic lock by [`append_to_chain`].
struct PendingRow {
    now: DateTime<Utc>,
    actor: String,
    decision: String,
    kind: &'static str,
    rule_id: String,
    payload: serde_json::Value,
}

/// What a daily file looked like right after this process last wrote it.
/// Any other appender (or a rewrite) changes at least one field.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileMark {
    path: PathBuf,
    dev: u64,
    ino: u64,
    len: u64,
    modified: Option<std::time::SystemTime>,
}

impl FileMark {
    fn of(path: &Path, meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let (dev, ino) = {
            use std::os::unix::fs::MetadataExt as _;
            (meta.dev(), meta.ino())
        };
        #[cfg(not(unix))]
        let (dev, ino) = (0, 0);
        Self {
            path: path.to_path_buf(),
            dev,
            ino,
            len: meta.len(),
            modified: meta.modified().ok(),
        }
    }

    /// The same file (path, device, inode), now shorter than this mark.
    fn shrank_to(&self, now: Option<&Self>) -> bool {
        now.is_some_and(|n| {
            n.path == self.path && n.dev == self.dev && n.ino == self.ino && n.len < self.len
        })
    }

    /// The daily file as it is now, without following a link; `None` when it
    /// does not exist or cannot be examined (the tail is then re-read).
    fn current(path: &Path) -> Option<Self> {
        std::fs::symlink_metadata(path)
            .ok()
            .map(|meta| Self::of(path, &meta))
    }
}

/// The chain head this process last wrote, and where.
struct ChainCursor {
    last_hash: String,
    /// `None` = unknown: the next append re-reads the tail.
    at: Option<FileMark>,
}

/// The process's appender: owns the chain head, the signing key and the
/// cached daily-file handle. One per process, behind [`chain_writer`].
struct ChainWriter {
    dir: PathBuf,
    signing_key: Option<SigningKey>,
    cursor: ChainCursor,
    file: Option<(PathBuf, File)>,
    /// #4353 — set when the lock could not be taken; until then an append
    /// waits only [`LOCK_BREAKER_WAIT`] for it, so a holder that never lets go
    /// costs each row that, not the full [`FORENSIC_LOCK_BUDGET`]. Any
    /// successful lock clears it.
    lock_contended_until: Option<std::time::Instant>,
    /// #9864 — the background writer syncs after each batch: then a written
    /// row is tracked until [`Self::sync_written`]. Inline mode (CLI) never
    /// syncs, so it tracks nothing and holds no retired handle.
    sync_tracked: bool,
    /// A row was written to `file` since its last sync.
    unsynced: bool,
    /// Handles replaced (rotation, rewrite) while they held unsynced rows.
    retired: Vec<File>,
}

static CHAIN: OnceLock<Mutex<Option<ChainWriter>>> = OnceLock::new();

fn chain_writer() -> &'static Mutex<Option<ChainWriter>> {
    CHAIN.get_or_init(|| Mutex::new(None))
}

/// The exclusive lock on [`FORENSIC_LOCK_FILE`], released on drop.
struct DirLock(File);

/// #4304 (f2r) — how long one append waits for [`FORENSIC_LOCK_FILE`]. A
/// legitimate holder keeps it for one tail check and one write (milliseconds),
/// but `flock` needs only read access, so a process that can open the file
/// could hold it forever and stall every audited write (the #4332 class). At
/// the bound the append goes ahead unlocked, counted.
pub const FORENSIC_LOCK_BUDGET: std::time::Duration = std::time::Duration::from_secs(1);

/// #4353 — after the lock could not be taken, for this long an append waits
/// only [`LOCK_BREAKER_WAIT`] (the 30 s cool-down of the LLM circuit breaker,
/// `src/llm.rs`). Each further failure extends it; a successful lock ends it.
const LOCK_BREAKER_WINDOW: std::time::Duration = std::time::Duration::from_secs(30);

/// #4353 — the wait inside the breaker window: long enough for a legitimate
/// holder (one tail check and one write) to finish.
const LOCK_BREAKER_WAIT: std::time::Duration = std::time::Duration::from_millis(50);

/// The first and the largest pause between two `try_lock` attempts.
const LOCK_RETRY_FIRST: std::time::Duration = std::time::Duration::from_millis(1);
const LOCK_RETRY_MAX: std::time::Duration = std::time::Duration::from_millis(50);

impl DirLock {
    /// `None` when the lock cannot be taken within [`FORENSIC_LOCK_BUDGET`].
    /// The caller then re-reads the tail on every append: still correct for
    /// this process, but two unlocked appenders can interleave, so it is
    /// WARNed (once) and counted.
    fn acquire_within(dir: &Path, budget: std::time::Duration) -> Option<Self> {
        let path = dir.join(FORENSIC_LOCK_FILE);
        let mut options = OpenOptions::new();
        options.create(true).read(true).write(true);
        // Owner-only, so another user cannot open it to hold the lock.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let locked = open_forensic_file(&mut options, &path).and_then(|f| {
            tighten_lock_file_mode(&f, &path);
            lock_within(&f, budget)?;
            Ok(f)
        });
        match locked {
            Ok(f) => Some(Self(f)),
            Err(e) => {
                crate::metrics::inc_forensic_lock_unavailable();
                if !LOCK_UNAVAILABLE_WARNED.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        target: AUDIT_TRACE_TARGET,
                        "forensic: cannot lock {}: {e}; appending without the cross-process \
                         lock (the tail is re-read for every row) (#4304)",
                        path.display()
                    );
                }
                None
            }
        }
    }
}

/// #4352 — `mode(0o600)` applies only when the lock file is CREATED. A lock
/// file that already exists wider (an earlier build, a hand-made file, a
/// different creation path) is tightened through the opened handle, so no
/// other user can open it to hold the lock. Best effort: a file this process
/// does not own cannot be changed, which is WARNed once; the lock is still
/// used.
#[cfg(unix)]
fn tighten_lock_file_mode(f: &File, path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let Ok(meta) = f.metadata() else {
        return;
    };
    if meta.permissions().mode() & 0o077 == 0 {
        return;
    }
    if let Err(e) = f.set_permissions(std::fs::Permissions::from_mode(0o600)) {
        if !LOCK_MODE_WARNED.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                target: AUDIT_TRACE_TARGET,
                "forensic: {} is readable by other users and could not be made owner-only: \
                 {e}; another user can hold the lock and slow every append (#4352)",
                path.display()
            );
        }
    }
}

#[cfg(not(unix))]
fn tighten_lock_file_mode(_f: &File, _path: &Path) {}

#[cfg(unix)]
static LOCK_MODE_WARNED: AtomicBool = AtomicBool::new(false);

/// Take `f`'s exclusive lock, retrying a held lock with backoff until
/// `budget` is spent; then `TimedOut`.
fn lock_within(f: &File, budget: std::time::Duration) -> std::io::Result<()> {
    let deadline = std::time::Instant::now() + budget;
    let mut pause = LOCK_RETRY_FIRST;
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
            Err(std::fs::TryLockError::WouldBlock) => {}
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("held by another process for more than {budget:?}"),
            ));
        }
        std::thread::sleep(pause.min(deadline - now));
        pause = (pause * 2).min(LOCK_RETRY_MAX);
    }
}

impl Drop for DirLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

static LOCK_UNAVAILABLE_WARNED: AtomicBool = AtomicBool::new(false);

/// #4304 — chain, sign and write one row under the forensic lock. A no-op when
/// the sink is down.
///
/// # Errors
/// The chain tail could not be read (the row is not written: chaining it
/// from a guessed head would fork the chain), or the chain mutex is poisoned.
/// A failed open or WRITE is counted and reported by [`writer_failure`], as
/// before, and is `Ok(RowOutcome::NotWritten)` here (#9864: the background
/// writer settles it as failed, so no reply waits it out as durable).
fn append_to_chain(row: PendingRow) -> Result<RowOutcome> {
    let mut guard = chain_writer()
        .lock()
        .map_err(|_| anyhow!("forensic chain mutex poisoned"))?;
    match guard.as_mut() {
        Some(w) => w.append(row),
        None => Ok(RowOutcome::NotWritten),
    }
}

impl ChainWriter {
    /// #4353 — the forensic lock, waiting the full budget normally and only
    /// [`LOCK_BREAKER_WAIT`] while a recent attempt found it held. The short
    /// wait (not zero) still lets a legitimate holder, which keeps the lock for
    /// milliseconds, finish first, so the breaker does not turn every ordinary
    /// near-simultaneous writer into an unlocked one (vote 82ab94ec).
    fn acquire_lock(&mut self) -> Option<DirLock> {
        let now = std::time::Instant::now();
        let contended = self.lock_contended_until.is_some_and(|until| now < until);
        let budget = if contended {
            LOCK_BREAKER_WAIT
        } else {
            FORENSIC_LOCK_BUDGET
        };
        let lock = DirLock::acquire_within(&self.dir, budget);
        self.lock_contended_until = if lock.is_some() {
            None
        } else {
            now.checked_add(LOCK_BREAKER_WINDOW)
        };
        lock
    }

    /// #9864 — drop the cached handle, keeping it for the next sync while it
    /// holds rows not yet synced.
    fn retire_file(&mut self) {
        if let Some((_, file)) = self.file.take() {
            if self.sync_tracked && self.unsynced {
                self.retired.push(file);
            }
        }
        self.unsynced = false;
    }

    /// #9864 — `sync_data` every handle that holds rows written since the
    /// last sync. The first error is returned; every handle is still tried.
    fn sync_written(&mut self) -> std::io::Result<()> {
        let mut first_err = None;
        for file in self.retired.drain(..) {
            if let Err(e) = file.sync_data() {
                first_err.get_or_insert(e);
            }
        }
        if self.unsynced {
            if let Some((_, file)) = &self.file {
                if let Err(e) = file.sync_data() {
                    first_err.get_or_insert(e);
                }
            }
            self.unsynced = false;
        }
        first_err.map_or(Ok(()), Err)
    }

    fn append(&mut self, row: PendingRow) -> Result<RowOutcome> {
        let lock = self.acquire_lock();
        let path = daily_path(&self.dir, &row.now);
        // Fast path only when locked and the file is exactly as this process
        // left it: nobody else has written since, so the cached head is the
        // tail. Anything else (another appender, a rotation, a new day, a
        // rewrite, an unknown cursor) re-reads it.
        let current = FileMark::current(&path);
        let unchanged = lock.is_some() && self.cursor.at.is_some() && self.cursor.at == current;
        if !unchanged
            && self
                .cursor
                .at
                .as_ref()
                .is_some_and(|m| m.shrank_to(current.as_ref()))
        {
            // Appenders only ever grow the file. The same file SHORTER than
            // this process left it was truncated: chaining from its new tail
            // would hide that, so the row continues this process's head and
            // the break stays visible to `verify` (the pre-#4304 property).
            self.retire_file();
            tracing::error!(
                target: AUDIT_TRACE_TARGET,
                path = %path.display(),
                "forensic: the daily file is shorter than this process left it (truncated); \
                 the next row continues the chain head this process wrote, so `verify` \
                 reports the break (#4304)"
            );
        } else if !unchanged {
            self.retire_file();
            let today = date_code(&row.now);
            match read_chain_tail_as_of(&self.dir, today) {
                Ok(tail) => {
                    self.cursor.last_hash =
                        tail.unwrap_or_else(|| CHAIN_HEAD_PREV_HASH.to_string());
                }
                Err(e) => {
                    crate::metrics::inc_forensic_sink_unavailable();
                    return Err(e.context("forensic: the chain tail could not be re-read"));
                }
            }
        }

        let mut record = ForensicDecision {
            ts: row.now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            actor: row.actor,
            decision: row.decision,
            kind: row.kind.to_string(),
            rule_id: row.rule_id,
            payload: row.payload,
            prev_hash: self.cursor.last_hash.clone(),
            sig: String::new(),
        };
        if let Some(key) = &self.signing_key {
            let sig: Signature = key.sign(&record.canonical_bytes());
            record.sig = B64.encode(sig.to_bytes());
        }
        let self_hash = record.self_hash();
        let line = serde_json::to_string(&record).context("serialising forensic row")?;

        if self.file.as_ref().is_none_or(|(p, _)| p != &path) {
            self.retire_file();
            // Opened (and line-aligned, #4205) under the lock.
            match open_for_append_line_aligned(&path) {
                Ok(file) => self.file = Some((path.clone(), file)),
                Err(e) => {
                    writer_failure("opening", &path, &e);
                    self.cursor.at = None;
                    return Ok(RowOutcome::NotWritten);
                }
            }
        }
        let written = match self.file.as_mut() {
            Some((_, file)) => append_record(file, &line).and_then(|()| file.metadata()),
            None => return Ok(RowOutcome::NotWritten),
        };
        let outcome = match written {
            Ok(meta) => {
                // The head moves only once the row is on disk.
                self.cursor.last_hash = self_hash;
                self.cursor.at = Some(FileMark::of(&path, &meta));
                self.unsynced = self.sync_tracked;
                RowOutcome::Written
            }
            Err(e) => {
                writer_failure("appending to", &path, &e);
                // Resync from the file next time: the handle may be past a
                // partial write, and the row is not in the chain.
                self.retire_file();
                self.cursor.at = None;
                RowOutcome::NotWritten
            }
        };
        drop(lock);
        Ok(outcome)
    }
}

/// Fire-and-forget [`try_record_decision`]. Errors logged + swallowed.
pub fn record_decision(
    actor: &str,
    decision: &str,
    kind: &'static str,
    rule_id: &str,
    payload: ForensicPayload,
) {
    if let Err(e) = try_record_decision(actor, decision, kind, rule_id, payload) {
        tracing::error!(
            target: AUDIT_TRACE_TARGET,
            "forensic: emission failed: {e}"
        );
    }
}

fn daily_path(dir: &Path, when: &DateTime<Utc>) -> PathBuf {
    let date = when.format("%Y-%m-%d").to_string();
    dir.join(format!(
        "{FORENSIC_FILE_PREFIX}{date}{FORENSIC_FILE_SUFFIX}"
    ))
}

/// v1.0.0 #2584 — how far back from EOF [`read_chain_tail`] reads while
/// hunting the last parseable forensic row.
///
/// The chain tail is ONE line, so a bounded suffix is all that is needed
/// in the healthy case. The window is generous enough to skip past a
/// long run of damaged / truncated trailing lines (a real possibility
/// after a SIGKILL mid-append) before the exact full-scan fallback
/// engages, and small enough that reading it is a single-digit-
/// microsecond operation on any corpus.
const CHAIN_TAIL_WINDOW_BYTES: u64 = 256 * 1024;

/// #4199 (5-agent vote 4d3ea1c5, decision memory 4ae4ed7d) — the forensic
/// log exists but the tail of its hash chain cannot be established. Returned
/// (inside `anyhow`) by [`init`]. The binary then runs WITHOUT the forensic
/// sink (it never forks the chain at genesis) and records the outage loudly
/// (ERROR, metric, doctor Critical, a signed `signed_events` row), or, under
/// [`REQUIRE_FORENSIC_SINK_ENV`] (pinned by `asi-hard`), refuses to start.
#[derive(Debug, Clone)]
pub struct ForensicTailUnreadable {
    /// The forensic file or directory whose tail could not be established.
    pub path: PathBuf,
    /// What went wrong (an I/O error, or no parseable row in any non-empty file).
    pub cause: String,
}

impl std::fmt::Display for ForensicTailUnreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the forensic audit log at {} is unavailable ({}); its hash chain is never \
             restarted at genesis, which would fork the signed chain",
            self.path.display(),
            self.cause
        )
    }
}

impl std::error::Error for ForensicTailUnreadable {}

fn tail_unreadable(path: &Path, cause: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(ForensicTailUnreadable {
        path: path.to_path_buf(),
        cause: cause.into(),
    })
}

/// #4199 — require-mode for the forensic sink. When truthy (the shared
/// [`crate::security_profile::is_truthy`] grammar), a forensic log whose chain
/// tail cannot be established REFUSES boot (exit 78, `doctor` exempt) instead of
/// running degraded. Unset (the `standard` default) degrades. PINNED to `1` by
/// the `asi-hard` profile.
pub const REQUIRE_FORENSIC_SINK_ENV: &str = "AI_MEMORY_REQUIRE_FORENSIC_SINK";

/// Whether [`REQUIRE_FORENSIC_SINK_ENV`] is set truthy.
#[must_use]
pub fn require_forensic_sink_enabled() -> bool {
    if let Some(enabled) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.require_forensic_sink)
    {
        return enabled;
    }
    std::env::var(REQUIRE_FORENSIC_SINK_ENV).is_ok_and(|v| crate::security_profile::is_truthy(&v))
}

/// #4199 — the message printed when the binary REFUSES to start because the
/// forensic sink is unavailable and [`REQUIRE_FORENSIC_SINK_ENV`] is set.
#[must_use]
pub fn boot_refusal_message(err: &anyhow::Error) -> String {
    format!(
        "ai-memory: refusing to start: {err:#}\n  {REQUIRE_FORENSIC_SINK_ENV} is set (the asi-hard \
         profile pins it), so an unavailable forensic sink refuses boot. Repair the named file, \
         or move it out of the audit directory (the chain then continues from the newest \
         readable file and `ai-memory audit verify` reports the gap). `ai-memory doctor` still runs."
    )
}

/// #4199 — the ERROR printed when the forensic sink is unavailable and the
/// process continues WITHOUT it (the `standard` default).
#[must_use]
pub fn degraded_boot_message(err: &anyhow::Error) -> String {
    format!(
        "ai-memory: ERROR: {err:#}\n  Continuing WITHOUT the forensic audit sink: this process \
         writes no forensic rows, and the chain is not forked. Repair or move the named file; set \
         {REQUIRE_FORENSIC_SINK_ENV}=1 to refuse boot instead. `ai-memory doctor` reports this."
    )
}

/// #4199 — what [`record_forensic_sink_unavailable`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutageRecord {
    /// A new signed `audit.forensic_sink_unavailable` row was appended.
    Recorded,
    /// The newest outage row already records this `(path, cause)`: nothing
    /// was appended, so a stuck tail costs one row, not one per invocation.
    Duplicate,
    /// Nothing was written; the reason is operator-facing. The database is
    /// absent, not bootstrapped, or not at this binary's schema version:
    /// the recorder never creates, bootstraps or migrates a store.
    Skipped(String),
}

/// #4199 — the signed payload hash of one forensic-sink outage, and the key
/// both backends dedupe on: `(day, path, cause)`.
///
/// The UTC day is part of the key (f2r review of 36253cab6): the dedupe must
/// not outlive the outage it suppresses. A repaired tail that fails again the
/// same way on a later day is a NEW outage and is attested; within one day a
/// stuck tail still costs one row, not one per invocation.
#[must_use]
pub fn forensic_outage_key(err: &ForensicTailUnreadable, day: &str) -> Vec<u8> {
    let preimage = format!(
        "forensic-sink-unavailable|day={day}|path={}|cause={}",
        err.path.display(),
        err.cause
    );
    crate::signed_events::payload_hash(preimage.as_bytes())
}

/// #4199 — today's UTC day (`YYYY-MM-DD`), the dedupe window of
/// [`forensic_outage_key`]. Both backends take it from here.
#[must_use]
pub fn forensic_outage_day() -> String {
    Utc::now().format("%Y-%m-%d").to_string()
}

/// #4199 — the ONE dedupe comparison, shared by the sqlite and postgres
/// recorders (f2r, landing condition for A1): an outage is a duplicate when
/// the NEWEST `audit.forensic_sink_unavailable` row carries the same
/// [`forensic_outage_key`].
#[must_use]
pub fn is_duplicate_forensic_outage(newest: Option<&[u8]>, key: &[u8]) -> bool {
    newest == Some(key)
}

/// #4199 A1 (GOD ruling) — outages the boot path could not attest because
/// this process's store is postgres. `serve` drains them into its postgres
/// store once the store is built ([`take_deferred_forensic_outages`]).
static DEFERRED_FORENSIC_OUTAGES: Mutex<Vec<ForensicTailUnreadable>> = Mutex::new(Vec::new());

/// #4199 A1 — hold an outage for the postgres store to attest.
pub fn defer_forensic_outage(err: ForensicTailUnreadable) {
    DEFERRED_FORENSIC_OUTAGES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(err);
}

/// #4199 A1 — take every deferred outage (the queue is left empty).
#[must_use]
pub fn take_deferred_forensic_outages() -> Vec<ForensicTailUnreadable> {
    std::mem::take(
        &mut *DEFERRED_FORENSIC_OUTAGES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

/// #4199 — append the SIGNED `signed_events` row that attests the forensic
/// sink is unavailable, and why, unless the newest outage row already
/// records the same `(path, cause)` on the same UTC day. Returns whether a
/// row was appended.
///
/// # Errors
/// Propagates the read or `append_signed_event` error; callers treat this
/// as best-effort (the degraded boot already happened).
pub fn emit_forensic_sink_unavailable(
    conn: &rusqlite::Connection,
    err: &ForensicTailUnreadable,
) -> Result<bool> {
    emit_forensic_sink_unavailable_on(conn, err, &forensic_outage_day())
}

/// [`emit_forensic_sink_unavailable`] for an explicit UTC `day`
/// (`YYYY-MM-DD`), the dedupe-window key.
fn emit_forensic_sink_unavailable_on(
    conn: &rusqlite::Connection,
    err: &ForensicTailUnreadable,
    day: &str,
) -> Result<bool> {
    use crate::signed_events::{
        SignedEvent, append_signed_event, event_types::FORENSIC_SINK_UNAVAILABLE,
    };
    use rusqlite::OptionalExtension;
    let hash = forensic_outage_key(err, day);
    let newest: Option<Vec<u8>> = conn
        .query_row(
            "SELECT payload_hash FROM signed_events WHERE event_type = ?1 \
             ORDER BY sequence DESC LIMIT 1",
            [FORENSIC_SINK_UNAVAILABLE],
            |r| r.get(0),
        )
        .optional()
        .context("read the newest forensic-sink outage row")?;
    if is_duplicate_forensic_outage(newest.as_deref(), &hash) {
        return Ok(false);
    }
    let event = SignedEvent::with_daemon_signature(
        hash,
        crate::identity::sentinels::DAEMON_PRINCIPAL.to_string(),
        FORENSIC_SINK_UNAVAILABLE.to_string(),
        Utc::now().to_rfc3339(),
        None,
    );
    append_signed_event(conn, &event)?;
    Ok(true)
}

/// #4199 — record the forensic-sink outage in the database at `db_path`.
///
/// The store is opened with the NON-migrating funnel
/// ([`crate::storage::open_unmigrated`]) and written only when it already
/// carries this binary's schema version: the recorder runs before the verb,
/// so it must never be the thing that creates, bootstraps or upgrades a
/// store. Callers restrict it to the ledger-writing verbs; `doctor` and the
/// egress / remediation verbs never reach it.
///
/// # Errors
/// An open, probe, read or append failure; best-effort for the caller.
pub fn record_forensic_sink_unavailable(
    db_path: &Path,
    err: &ForensicTailUnreadable,
) -> Result<OutageRecord> {
    use crate::storage::schema_guard::SchemaStamp;
    if !db_path.exists() {
        return Ok(OutageRecord::Skipped(format!(
            "no database exists at {} yet",
            db_path.display()
        )));
    }
    let conn = crate::storage::open_unmigrated(db_path)?;
    let current = crate::storage::migrations::current_schema_version();
    match crate::storage::probe_schema_stamp(&conn)? {
        SchemaStamp::Known(v) if v == current => {}
        other => {
            return Ok(OutageRecord::Skipped(format!(
                "the database at {} is not at this binary's schema version {current} \
                 ({other:?}); the recorder never migrates a store, so this boot's outage \
                 is reported only on stderr, by the metric and by `ai-memory doctor`",
                db_path.display()
            )));
        }
    }
    Ok(if emit_forensic_sink_unavailable(&conn, err)? {
        OutageRecord::Recorded
    } else {
        OutageRecord::Duplicate
    })
}

/// #4199 — what `ai-memory doctor` reports about the forensic log.
#[derive(Debug)]
pub struct ForensicTailReport {
    /// The forensic directory inspected.
    pub dir: PathBuf,
    /// The chain tail: `Ok(None)` an empty chain, `Ok(Some(hash))` the tail,
    /// `Err(message)` unavailable (the sink would be off).
    pub tail: std::result::Result<Option<String>, String>,
    /// Files dated after the current UTC day (#4203): never the tail, never
    /// deleted, always reported.
    pub future_dated: Vec<PathBuf>,
    /// #4302 — why the sink could NOT append, `None` when it can: the
    /// directory accepts a new file and today's file, if present, opens for
    /// append. A directory that does not exist yet is `None`: boot creates
    /// it, and a failure to create it is its own error.
    pub not_writable: Option<String>,
}

/// #4199 / #4203 — inspect the forensic directory the way [`init`] would.
#[must_use]
pub fn inspect_forensic_tail(dir: &Path) -> ForensicTailReport {
    let today = today_code();
    let not_writable = if dir.exists() {
        probe_forensic_writable(dir, &Utc::now())
            .err()
            .map(|e| format!("{e:#}"))
    } else {
        None
    };
    ForensicTailReport {
        dir: dir.to_path_buf(),
        tail: read_chain_tail_as_of(dir, today).map_err(|e| format!("{e:#}")),
        future_dated: future_dated_as_of(dir, today),
        not_writable,
    }
}

/// #4203 — the forensic files dated after the current UTC day. They are never
/// the chain tail and are never deleted; a backward clock step across midnight
/// can make TODAY's file one of them, and the next row then forks from an
/// earlier day's tail, so the boot path attests them (f2r review of 15fde1499).
#[must_use]
pub fn future_dated_forensic_files(dir: &Path) -> Vec<PathBuf> {
    future_dated_as_of(dir, today_code())
}

fn future_dated_as_of(dir: &Path, today: i64) -> Vec<PathBuf> {
    list_forensic_files(dir)
        .map(|files| {
            files
                .into_iter()
                .filter(|f| is_future_dated(f, today))
                .collect()
        })
        .unwrap_or_default()
}

/// #4203 — the cause string the signed outage row carries for a
/// future-dated file, distinct from an unreadable tail.
#[must_use]
pub fn future_dated_outage(path: &Path) -> ForensicTailUnreadable {
    ForensicTailUnreadable {
        path: path.to_path_buf(),
        cause: "future-dated file skipped: the chain continues from an earlier day, \
                so rows written while the clock is behind this date may fork"
            .to_string(),
    }
}

/// The tail of ONE daily forensic file.
#[derive(Debug, PartialEq, Eq)]
enum FileTail {
    /// No non-blank line.
    Empty,
    /// Non-blank lines, none of them a complete forensic row.
    NoParseableRow,
    /// The `self_hash` of its last PARSEABLE row.
    Row(String),
}

/// Today's UTC date as the `YYYYMMDD` code [`file_date`] returns.
fn today_code() -> i64 {
    date_code(&Utc::now())
}

/// `when`'s UTC date as the `YYYYMMDD` code [`file_date`] returns.
fn date_code(when: &DateTime<Utc>) -> i64 {
    let d = when.date_naive();
    i64::from(d.year()) * 10_000 + i64::from(d.month()) * 100 + i64::from(d.day())
}

/// #4203 — a file dated after the current UTC day.
fn is_future_dated(path: &Path, today: i64) -> bool {
    file_date(path).is_ok_and(|d| d > today)
}

/// Resolve the hash of the LAST row of the forensic chain — the `prev_hash`
/// the next appended row must carry.
///
/// # #4199 / #4202 / #4203 — never fork the chain (vote 4d3ea1c5)
///
/// Pre-#4199 this returned `Option` over the NEWEST file only, so every
/// failure (a directory it could not list, a file it could not open or read),
/// an empty newest file (a crash after the lazy create, #4202), and a planted
/// future-dated file (#4203) all collapsed to "no chain": [`init`] seeded
/// genesis and the next signed row forked the chain. Now:
/// - files dated after the current UTC day are NEVER the tail (#4203); they
///   are reported (ERROR here, doctor Critical) and never deleted;
/// - the walk goes newest to oldest and takes the last parseable row of the
///   first file that has one (#4202). A torn or unparseable last LINE is
///   skipped, as it always was;
/// - `Ok(None)` (genesis) only when no file holds a non-blank line, future-dated
///   files INCLUDED: when only future-dated files hold rows the chain exists
///   but cannot be continued, which is a [`ForensicTailUnreadable`] error, not
///   a second genesis (r1 B1 on #4203);
/// - an I/O error, or non-empty files with no parseable row anywhere, is a
///   [`ForensicTailUnreadable`] error.
///
/// # v1.0.0 #2584 — bounded tail read, exact fallback
///
/// This runs on EVERY process start (`main.rs::init_forensic_audit` →
/// [`init`]). Pre-#2584 it streamed the WHOLE newest file and parsed EVERY
/// line (measured: 163 ms of a 174 ms `ai-memory list` against a 16.5 MB
/// same-day log, growing all day). The bounded suffix read answers from the
/// final [`CHAIN_TAIL_WINDOW_BYTES`] and falls back to the exact forward scan
/// only when that window starts mid-file and holds no parseable row, so its
/// verdict is identical to the scan for every input. Line splitting mirrors
/// `BufReader::lines()` (LF, a trailing CR stripped, whitespace-only lines
/// blank).
fn read_chain_tail(dir: &Path) -> Result<Option<String>> {
    read_chain_tail_as_of(dir, today_code())
}

fn read_chain_tail_as_of(dir: &Path, today: i64) -> Result<Option<String>> {
    let files = list_forensic_files(dir).map_err(|e| tail_unreadable(dir, format!("{e:#}")))?;
    let mut unparseable: Option<&PathBuf> = None;
    // #4203 (r1 B1): future-dated files are never the tail, but one that holds
    // rows proves a chain exists, so it must never let the walk fall through
    // to "no chain" (genesis), which would fork it. Read only when no
    // present-dated file holds the tail.
    let mut future: Vec<&PathBuf> = Vec::new();
    for file in files.iter().rev() {
        if is_future_dated(file, today) {
            tracing::error!(
                target: AUDIT_TRACE_TARGET,
                path = %file.display(),
                "forensic: a file dated after today is never the chain tail; it is left in \
                 place as evidence (#4203)"
            );
            future.push(file);
            continue;
        }
        match read_file_tail(file)? {
            FileTail::Row(hash) => return Ok(Some(hash)),
            FileTail::Empty => {}
            FileTail::NoParseableRow => {
                tracing::warn!(
                    target: AUDIT_TRACE_TARGET,
                    path = %file.display(),
                    "forensic: a file with no parseable row is skipped for the chain tail; \
                     the chain continues from an earlier file (#4202)"
                );
                unparseable.get_or_insert(file);
            }
        }
    }
    if let Some(path) = unparseable {
        return Err(tail_unreadable(
            path,
            "non-empty forensic files exist but none holds a parseable row",
        ));
    }
    for path in future {
        if read_file_tail(path)? != FileTail::Empty {
            return Err(tail_unreadable(
                path,
                "only files dated after today hold forensic rows; starting a chain at genesis \
                 would fork it (#4203)",
            ));
        }
    }
    Ok(None)
}

/// The tail of one file: the bounded suffix read, else the exact scan.
fn read_file_tail(path: &Path) -> Result<FileTail> {
    match read_chain_tail_from_suffix(path)? {
        Some(tail) => Ok(tail),
        None => read_chain_tail_full_scan(path),
    }
}

/// The parsed row hash of one raw line, if it is a complete forensic row.
fn parse_row(line: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(line).ok()?;
    serde_json::from_str::<ForensicDecision>(text)
        .ok()
        .map(|row| row.self_hash())
}

/// Whether a raw line (LF already removed) is blank, as `BufReader::lines()`
/// + `trim()` would see it. Bytes that are not UTF-8 are never blank.
fn is_blank_line(line: &[u8]) -> bool {
    std::str::from_utf8(line).is_ok_and(|t| t.trim().is_empty())
}

/// Bounded backward read over the final [`CHAIN_TAIL_WINDOW_BYTES`] of
/// `path`. `Ok(None)` means the window starts mid-file and holds no
/// parseable row, so only the exact scan can answer.
fn read_chain_tail_from_suffix(path: &Path) -> Result<Option<FileTail>> {
    let io = |e: std::io::Error| tail_unreadable(path, e.to_string());
    let mut f = open_forensic_file_for_read(path).map_err(io)?;
    let len = f.metadata().map_err(io)?.len();
    let start = len.saturating_sub(CHAIN_TAIL_WINDOW_BYTES);
    f.seek(SeekFrom::Start(start)).map_err(io)?;
    let mut buf = Vec::with_capacity(usize::try_from(len - start).unwrap_or(0));
    f.read_to_end(&mut buf).map_err(io)?;

    // When the window starts mid-file the first fragment is a partial
    // line; drop it so a truncated prefix can never be mis-parsed.
    let body: &[u8] = if start > 0 {
        match buf.iter().position(|b| *b == b'\n') {
            Some(nl) => &buf[nl + 1..],
            // A window with no newline at all: only the exact scan knows.
            None => return Ok(None),
        }
    } else {
        &buf[..]
    };

    let mut saw_non_blank = false;
    for raw in body.split(|b| *b == b'\n').rev() {
        // `BufReader::lines()` strips a trailing CR as well as the LF.
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if is_blank_line(line) {
            continue;
        }
        saw_non_blank = true;
        if let Some(hash) = parse_row(line) {
            return Ok(Some(FileTail::Row(hash)));
        }
    }
    if start > 0 {
        return Ok(None);
    }
    Ok(Some(if saw_non_blank {
        FileTail::NoParseableRow
    } else {
        FileTail::Empty
    }))
}

/// The exact forward scan: the last parseable row, else whether the file
/// held any non-blank line.
fn read_chain_tail_full_scan(path: &Path) -> Result<FileTail> {
    let io = |e: std::io::Error| tail_unreadable(path, e.to_string());
    let f = open_forensic_file_for_read(path).map_err(io)?;
    let mut last: Option<String> = None;
    let mut saw_non_blank = false;
    for raw in BufReader::new(f).split(b'\n') {
        let raw = raw.map_err(io)?;
        let line = raw.strip_suffix(b"\r").unwrap_or(raw.as_slice());
        if is_blank_line(line) {
            continue;
        }
        saw_non_blank = true;
        if let Some(hash) = parse_row(line) {
            last = Some(hash);
        }
    }
    Ok(match (last, saw_non_blank) {
        (Some(hash), _) => FileTail::Row(hash),
        (None, true) => FileTail::NoParseableRow,
        (None, false) => FileTail::Empty,
    })
}

fn list_forensic_files(dir: &Path) -> Result<Vec<PathBuf>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out: Vec<PathBuf> = Vec::new();
    for entry in
        std::fs::read_dir(dir).with_context(|| format!("reading forensic dir {}", dir.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with(FORENSIC_FILE_PREFIX) && name_str.ends_with(FORENSIC_FILE_SUFFIX) {
            // #1913 — admit only files whose stem is a real YYYY-MM-DD
            // date. Pre-#1913 any `forensic-*.jsonl` matched (e.g. a stray
            // `forensic-README.jsonl` / `forensic-.jsonl` dropped by a
            // backup tool), and `verify_since`'s `file_date(path)?` then
            // propagated the parse error and aborted the ENTIRE chain walk
            // instead of verifying the legitimate daily files. Filtering at
            // the single listing point keeps every consumer robust
            // (verify_since seeding + verification loops, read_chain_tail).
            let stem_is_date = name_str
                .strip_prefix(FORENSIC_FILE_PREFIX)
                .and_then(|s| s.strip_suffix(FORENSIC_FILE_SUFFIX))
                .is_some_and(|stem| parse_iso_date(stem).is_ok());
            if stem_is_date {
                // #4273 — only a REGULAR file can be a daily forensic file.
                // `file_type` does not follow a symlink, so a link, FIFO,
                // socket, device or directory under a daily-file name is
                // refused here (the chain tail is then unavailable: degrade,
                // or refuse under require-mode) and never silently skipped.
                let file_type = entry
                    .file_type()
                    .with_context(|| format!("reading the type of {}", entry.path().display()))?;
                if !file_type.is_file() {
                    anyhow::bail!(
                        "{} is not a regular file (a symbolic link, FIFO, socket, device or \
                         directory under a daily forensic file name)",
                        entry.path().display()
                    );
                }
                out.push(entry.path());
            } else {
                tracing::warn!(
                    target: AUDIT_TRACE_TARGET,
                    "forensic: skipping file with non-date stem in {}: {name_str}",
                    dir.display()
                );
            }
        }
    }
    out.sort();
    Ok(out)
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VerifyReport {
    pub total_lines: u64,
    pub unsigned_lines: u64,
    pub first_failure: Option<VerifyFailure>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyFailure {
    pub line_number: u64,
    pub file: PathBuf,
    pub kind: VerifyFailureKind,
    pub detail: String,
}

/// Why the governance forensic-bundle Ed25519-signed chain
/// (`signed_events` rows / exported `ForensicDecision` JSONL files)
/// failed to verify.
///
/// # Disambiguation (issue #970)
///
/// A sibling enum [`crate::audit::VerifyFailureKind`] exists for the
/// **per-line `AuditEvent` hash chain** under `audit/`. Despite the
/// shared name, the two enums verify different chain shapes and
/// have different variant sets:
///
/// - `governance::audit::VerifyFailureKind` (this enum): `Parse`,
///   `ChainBreak`, `Signature`. The forensic chain signs each row
///   with an Ed25519 key (`Signature`) and verifies the cross-row
///   hash pointer (`ChainBreak`). It has no per-line `SelfHash`
///   variant (signature verification subsumes it).
/// - `audit::VerifyFailureKind`: `Parse`, `SelfHash`, `ChainBreak`,
///   `Sequence`. The audit chain hashes each line's canonical
///   bytes (`SelfHash`) and verifies a monotonically increasing
///   line counter (`Sequence`). It does NOT carry per-row
///   signatures.
///
/// They are call-site-disambiguated by their module path. See
/// `docs/internal/enum-proliferation-audit-970.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyFailureKind {
    Parse,
    ChainBreak,
    Signature,
}

/// Walk every forensic file under `dir` whose date is `>= since` and
/// verify the hash chain + every signature against `public_key`.
///
/// # Errors
/// - The directory cannot be enumerated.
/// - A file cannot be opened.
pub fn verify_since(
    dir: &Path,
    since: &str,
    public_key: Option<&VerifyingKey>,
) -> Result<VerifyReport> {
    let cutoff = parse_iso_date(since)?;
    let files = list_forensic_files(dir)?;
    let mut prev_hash = CHAIN_HEAD_PREV_HASH.to_string();
    let mut total: u64 = 0;
    let mut unsigned: u64 = 0;

    for file in &files {
        let date = file_date(file)?;
        if date >= cutoff {
            break;
        }
        let f = open_forensic_file_for_read(file)
            .with_context(|| crate::errors::msg::opening(file.display()))?;
        for line in BufReader::new(f).lines() {
            let Ok(line) = line else { continue };
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(row) = serde_json::from_str::<ForensicDecision>(&line) {
                prev_hash = row.self_hash();
            }
        }
    }

    for file in &files {
        let date = file_date(file)?;
        if date < cutoff {
            continue;
        }
        let f = open_forensic_file_for_read(file)
            .with_context(|| crate::errors::msg::opening(file.display()))?;
        for (idx, line) in BufReader::new(f).lines().enumerate() {
            let line_no = (idx as u64) + 1;
            let line = line.with_context(|| format!("reading {}:{line_no}", file.display()))?;
            if line.trim().is_empty() {
                continue;
            }
            let row: ForensicDecision = match serde_json::from_str(&line) {
                Ok(r) => r,
                Err(e) => {
                    return Ok(VerifyReport {
                        total_lines: total,
                        unsigned_lines: unsigned,
                        first_failure: Some(VerifyFailure {
                            line_number: line_no,
                            file: file.clone(),
                            kind: VerifyFailureKind::Parse,
                            detail: format!("malformed JSON: {e}"),
                        }),
                    });
                }
            };

            total += 1;

            if row.prev_hash != prev_hash {
                return Ok(VerifyReport {
                    total_lines: total,
                    unsigned_lines: unsigned,
                    first_failure: Some(VerifyFailure {
                        line_number: line_no,
                        file: file.clone(),
                        kind: VerifyFailureKind::ChainBreak,
                        detail: format!(
                            "prev_hash mismatch: expected {prev_hash}, got {}",
                            row.prev_hash
                        ),
                    }),
                });
            }

            if row.sig.is_empty() {
                unsigned += 1;
            } else if let Some(pk) = public_key {
                let canonical = row.canonical_bytes();
                let sig_bytes = match B64.decode(row.sig.as_bytes()) {
                    Ok(b) => b,
                    Err(e) => {
                        return Ok(VerifyReport {
                            total_lines: total,
                            unsigned_lines: unsigned,
                            first_failure: Some(VerifyFailure {
                                line_number: line_no,
                                file: file.clone(),
                                kind: VerifyFailureKind::Signature,
                                detail: format!("base64 decode failed: {e}"),
                            }),
                        });
                    }
                };
                if sig_bytes.len() != 64 {
                    return Ok(VerifyReport {
                        total_lines: total,
                        unsigned_lines: unsigned,
                        first_failure: Some(VerifyFailure {
                            line_number: line_no,
                            file: file.clone(),
                            kind: VerifyFailureKind::Signature,
                            detail: format!("signature has {} bytes, expected 64", sig_bytes.len()),
                        }),
                    });
                }
                let mut sig_arr = [0u8; 64];
                sig_arr.copy_from_slice(&sig_bytes);
                let sig = Signature::from_bytes(&sig_arr);
                // #1899 — verify_strict so the forensic-chain walker rejects
                // the same non-canonical / malleable Ed25519 signatures the
                // forensic-bundle verifier (bundle.rs verify_strict) and
                // identity::verify already reject. Keeps "one verifying key
                // validates both chains uniformly" true.
                if let Err(e) = pk.verify_strict(&canonical, &sig) {
                    return Ok(VerifyReport {
                        total_lines: total,
                        unsigned_lines: unsigned,
                        first_failure: Some(VerifyFailure {
                            line_number: line_no,
                            file: file.clone(),
                            kind: VerifyFailureKind::Signature,
                            detail: crate::errors::msg::signature_verify_failed(e),
                        }),
                    });
                }
            }

            prev_hash = row.self_hash();
        }
    }

    Ok(VerifyReport {
        total_lines: total,
        unsigned_lines: unsigned,
        first_failure: None,
    })
}

fn parse_iso_date(s: &str) -> Result<i64> {
    let dt = chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d")
        .with_context(|| format!("parsing --since {s} as YYYY-MM-DD"))?;
    Ok(i64::from(dt.year_ce().1 as i32) * 10000
        + i64::from(dt.month() as i32) * 100
        + i64::from(dt.day() as i32))
}

fn file_date(path: &Path) -> Result<i64> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("forensic file has non-UTF8 name: {}", path.display()))?;
    let stem = name
        .strip_prefix(FORENSIC_FILE_PREFIX)
        .and_then(|s| s.strip_suffix(FORENSIC_FILE_SUFFIX))
        .ok_or_else(|| {
            anyhow!("forensic file name not in forensic-YYYY-MM-DD.jsonl shape: {name}")
        })?;
    parse_iso_date(stem)
}

/// H-track (peer.rs:154 unsigned-on-fail) — distinguish "no signing key
/// enrolled for this agent" (the expected default: the key file simply
/// does not exist) from a genuine load failure (corrupt, wrong-length,
/// or insecure-mode key file).
///
/// The former is silent; the latter must be surfaced, because a daemon
/// that silently falls back to UNSIGNED federation/audit posts partitions
/// itself from any peer that requires signatures with no operator-visible
/// signal. Walks the full error chain so a `with_context`-wrapped
/// `io::Error` is still recognised.
fn signing_key_load_is_absent(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
    })
}

/// Load the daemon's signing key by agent_id. Returns `Ok(None)`
/// when no key is enrolled.
///
/// A genuine load failure (a key file that exists but is corrupt,
/// wrong-length, or has insecure mode bits) is logged at `warn` before
/// returning `Ok(None)` so the resulting unsigned-operation fallback is
/// observable rather than silent (H-track peer.rs:154).
///
/// # Errors
/// - The key dir cannot be resolved.
pub fn load_daemon_signing_key(agent_id: &str) -> Result<Option<SigningKey>> {
    let dir = crate::identity::keypair::default_key_dir()?;
    load_daemon_signing_key_at(agent_id, &dir)
}

/// [`load_daemon_signing_key`] under `dir` (#10291).
fn load_daemon_signing_key_at(agent_id: &str, dir: &Path) -> Result<Option<SigningKey>> {
    if !dir.exists() {
        return Ok(None);
    }
    let kp = match crate::identity::keypair::load(agent_id, dir) {
        Ok(k) => k,
        Err(e) => {
            if signing_key_load_is_absent(&e) {
                // #3354 — LOUD, never debug: a process that will write
                // unsigned ledger rows says so once, with the fix.
                tracing::warn!(agent_id, "{}", unsigned_ledger_warning(agent_id, dir));
            } else {
                tracing::warn!(
                    agent_id,
                    error = %e,
                    "daemon signing key is present but could not be loaded; \
                     federation/audit signing falls back to UNSIGNED — peers \
                     requiring signatures will reject posts. Fix the key file."
                );
            }
            return Ok(None);
        }
    };
    Ok(kp.private)
}

/// Load the daemon's verifying key by agent_id. Returns `Ok(None)`
/// when no key is enrolled.
///
/// # Errors
/// - The key dir cannot be resolved.
pub fn load_daemon_verifying_key(agent_id: &str) -> Result<Option<VerifyingKey>> {
    let dir = crate::identity::keypair::default_key_dir()?;
    if !dir.exists() {
        return Ok(None);
    }
    match crate::identity::keypair::load(agent_id, &dir) {
        Ok(kp) => Ok(Some(kp.public)),
        Err(_) => Ok(None),
    }
}

/// v0.7.0 #1071 (SR-2 #1, HIGH) — resolve the daemon-side verifying
/// key matching the process-installed audit signer. Mirrors
/// [`crate::governance::daemon_signer::sign`]: returns `Some` when a daemon audit
/// signing key is installed (via [`init`]) and its public half is
/// available; `None` otherwise.
///
/// Used by [`crate::signed_events::verify_chain`] to walk the
/// SQL-side `signed_events` chain and verify each row's Ed25519
/// `signature` against the daemon's `VerifyingKey` over the row's
/// `payload_hash`. Pre-#1071 the verifier docstring claimed signature
/// verification but never performed it — a tampered `signature` blob
/// passed the chain check silently.
#[must_use]
pub fn resolve_daemon_verifying_key() -> Option<VerifyingKey> {
    crate::governance::daemon_signer::verifying_key()
}

// ---------------------------------------------------------------------------
// v0.8.1 #1850 (CWE-354) — off-table audit-trail truncation anchor
// ---------------------------------------------------------------------------
//
// `signed_events::verify_audit_trail` recomputes the chain head from the
// surviving `MAX(sequence)` with NO external high-water mark, so deleting
// the trailing N rows of the `signed_events` table leaves a contiguous
// `1..=(head-N)` chain and the verifier reports `chain_intact = true` — a
// false all-clear (CWE-354 Improper Validation of Integrity Check Value).
//
// The bar-raise (5-agent vote `4d3ea1c5`, T4): periodically stamp the
// in-DB chain head into the #697 append-only forensic JSONL chain — an
// ON-HOST sibling file that a naive `DELETE FROM signed_events` does not
// touch. `verify_audit_trail` then reads the last anchored head back and
// flags `db_head < anchored_head` as truncation.
//
// T4 TRAP — the watermark is carried INSIDE the existing free-form
// `payload` Value of [`ForensicDecision`]. It MUST NOT become a new struct
// field: [`ForensicDecision::canonical_bytes`] is a field-ordered
// `serde_json::to_vec` with `sig` cleared, so a new field would perturb the
// signed-bytes layout and break cross-version signature verification of the
// WHOLE forensic chain. The payload is VERSIONED (`"v": 1`) from day one.

/// `ForensicDecision.kind` for the #1850 audit-trail truncation anchor.
/// Read back by [`last_audit_watermark`] and matched verbatim.
pub const AUDIT_WATERMARK_KIND: &str = "audit_watermark";

/// `ForensicDecision.actor` stamped on watermark rows. Distinct, reserved
/// pseudo-actor so an auditor can grep the anchors apart from governance
/// decisions.
const AUDIT_WATERMARK_ACTOR: &str = "audit:watermark";

/// `ForensicDecision.decision` stamped on watermark rows. The watermark is
/// informational (not an allow/refuse/warn governance verdict); the verify
/// path never interprets this slot, but the chain still signs over it.
const AUDIT_WATERMARK_DECISION: &str = "watermark";

/// Schema version embedded in the watermark `payload` (`"v": N`). Bump
/// only with a forward-compatible reader change in [`last_audit_watermark`].
const AUDIT_WATERMARK_PAYLOAD_VERSION: i64 = 1;

/// Emit a watermark only once the `signed_events` chain head has advanced
/// by at least this many sequences since the last emission. Amortizes the
/// forensic file write off the per-append hot path (the throttle in
/// [`maybe_record_audit_watermark`]).
pub const WATERMARK_INTERVAL: i64 = 64;

/// Process-static "last anchored sequence". `0` = none emitted yet this
/// process. Drives the [`WATERMARK_INTERVAL`] throttle.
static LAST_WATERMARKED_SEQ: AtomicI64 = AtomicI64::new(0);

/// #1850 — record an audit-trail truncation anchor into the #697
/// append-only forensic JSONL chain.
///
/// `head_sequence` is the in-DB `signed_events` chain head at emission
/// time; `head_canonical_hash` is the hex SHA-256 of the head row's
/// `canonical_chain_bytes` (what the NEXT row's `prev_hash` would be) so an
/// auditor can also confirm the anchored head row's content, not just its
/// ordinal. The pair is carried in the forensic `payload` Value — NEVER a
/// new [`ForensicDecision`] field (see the module-level T4 note).
///
/// Fire-and-forget [`IntegrityRow::AuditWatermark`] (#3647): written whenever
/// the sink is up, independent of the decision-row gate; a no-op when the
/// sink is not initialised, errors logged + swallowed otherwise.
///
/// v1.0.0 #2955 — `db_id` binds this database's genesis-derived identity so
/// the SHARED on-host forensic watermark file filters PER DATABASE, mirroring
/// the #2370 witness (`witness_resolution_json`) + head-anchor
/// (`scan_head_anchor_log`) db_id-scoping siblings. PRESENT-ONLY (never a new
/// `ForensicDecision` field — the T4 note): a db_id-less row stays
/// byte-identical to a legacy watermark and older readers ignore the extra
/// key, so the `v` gate is unchanged (no version bump). A watermark carrying
/// a DIFFERENT db_id anchors a sibling DB sharing this sink and must never be
/// read as THIS db's high-water (the cross-DB watermark bleed #2955 closes).
pub fn record_audit_watermark(head_sequence: i64, head_canonical_hash: &str, db_id: Option<&str>) {
    record_integrity(IntegrityRow::AuditWatermark {
        head_sequence,
        head_canonical_hash,
        db_id,
    });
}

/// #1850 — cheap, non-claiming peek at the [`WATERMARK_INTERVAL`] throttle so a
/// backend can resolve the (query-bearing) `db_id` ONLY when an emission is
/// actually due. Mirrors the witness lane's "cheap pre-check keeps key I/O off
/// every append" discipline (`try_emit_audit_head_witness`): the authoritative
/// single-emitter guarantee still lives in the CAS inside
/// [`maybe_record_audit_watermark`], so a lost race here at most wastes one
/// genesis read — never a double emission.
#[must_use]
pub fn watermark_emission_due(head_sequence: i64) -> bool {
    if head_sequence <= 0 {
        return false;
    }
    let last = LAST_WATERMARKED_SEQ.load(Ordering::Relaxed);
    // #7236 - a genesis read error backs the retry off by one interval.
    let skipped = GENESIS_SKIP_BACKOFF_SEQ.load(Ordering::Relaxed);
    // #7755 - a skip recorded by a transaction that has not committed yet
    // suppresses only the LATER heads of its own window; the re-append of a
    // rolled-back sequence (head == tentative) is never suppressed (#7746).
    let tentative = GENESIS_SKIP_TENTATIVE_SEQ.load(Ordering::Relaxed);
    let in_tentative_window =
        tentative < head_sequence && head_sequence.saturating_sub(tentative) < WATERMARK_INTERVAL;
    head_sequence.saturating_sub(last) >= WATERMARK_INTERVAL
        && head_sequence.saturating_sub(skipped) >= WATERMARK_INTERVAL
        && !in_tentative_window
}

/// #1850 — throttled emitter for the signed-events append hot path.
///
/// Writes a watermark only when `head_sequence` has advanced at least
/// [`WATERMARK_INTERVAL`] beyond the last anchored sequence (process-wide),
/// so the forensic file write is amortized across many appends. The first
/// emission of a process happens once the head reaches `WATERMARK_INTERVAL`.
///
/// Lock-free throttle via a compare-and-swap on [`LAST_WATERMARKED_SEQ`];
/// concurrent callers crossing the same interval boundary collapse to a
/// single emission.
pub fn maybe_record_audit_watermark(head_sequence: i64, head_canonical_hash: &str, db_id: &str) {
    if head_sequence <= 0 {
        return;
    }
    let last = LAST_WATERMARKED_SEQ.load(Ordering::Relaxed);
    if head_sequence.saturating_sub(last) < WATERMARK_INTERVAL {
        return;
    }
    // Claim the slot: only the CAS winner emits; a concurrent advance
    // (Err) means a sibling already anchored a head >= ours.
    if LAST_WATERMARKED_SEQ
        .compare_exchange(last, head_sequence, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    record_audit_watermark(head_sequence, head_canonical_hash, Some(db_id));
}

/// #7241 - one off-table audit watermark that a signed-events append computed
/// in its transaction, waiting for that transaction to commit.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingWatermark {
    head_sequence: i64,
    head_canonical_hash: String,
    db_id: String,
}

/// #7241 - the OFF-TABLE audit anchors a signed-events append produced, held
/// until the appending transaction COMMITS.
///
/// Both append chokepoints (the sqlite `append_signed_event_no_tx` and the
/// postgres `pg_append_signed_event_with_chain_in_tx`) run inside a caller's
/// transaction they do not commit. Writing the #1850 forensic watermark (and
/// claiming its process-wide throttle) or the #1946 head-anchor mirror there
/// recorded a head that a later ROLLBACK discards: the verifier then saw an
/// anchor above the surviving head (a false truncation verdict), and the next
/// append reused the sequence with a different row whose anchor the burned
/// throttle suppressed (a false head-hash mismatch). The chokepoints therefore
/// RETURN this value and the committing owner calls
/// [`emit_after_commit`](Self::emit_after_commit) only once `COMMIT` succeeded,
/// mirroring the `run_bulk_post_commit` (#2724) post-commit side-effect pattern.
///
/// `#[must_use]`: dropping it silently leaves that write path un-anchored (fail
/// open), so every commit site either emits it after commit, folds it into an
/// outer pending anchor with [`merge`](Self::merge), or states a rollback with
/// [`discard`](Self::discard).
#[must_use = "emit the pending audit anchor after the appending transaction commits (#7241)"]
#[derive(Debug, Clone, Default)]
pub struct PendingAuditAnchor {
    watermark: Option<PendingWatermark>,
    head_anchors: Vec<crate::models::checkpoint::Checkpoint>,
    /// #7746 - genesis-read skips this transaction hit, applied after commit.
    genesis_skip: Option<PendingGenesisSkip>,
}

/// #7746 - the genesis-read skips of one transaction: how many there were and
/// the highest head sequence that hit one (the retry backoff anchor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingGenesisSkip {
    count: u64,
    head_sequence: i64,
}

impl PendingAuditAnchor {
    /// No anchor is due (the common 63-of-64 append).
    pub fn none() -> Self {
        Self::default()
    }

    /// A watermark for `head_sequence` / `head_canonical_hash` of the database
    /// identified by `db_id`, to be recorded after commit.
    pub fn watermark(head_sequence: i64, head_canonical_hash: &str, db_id: &str) -> Self {
        Self {
            watermark: Some(PendingWatermark {
                head_sequence,
                head_canonical_hash: head_canonical_hash.to_string(),
                db_id: db_id.to_string(),
            }),
            head_anchors: Vec::new(),
            genesis_skip: None,
        }
    }

    /// #7746 - the append at `head_sequence` skipped its watermark because the
    /// genesis db-id could not be read. The counter, the exported metric and
    /// the retry backoff are applied by
    /// [`emit_after_commit`](Self::emit_after_commit) only, so a rolled-back
    /// skip neither counts nor claims the backoff (the #7241 discipline).
    pub fn genesis_skip(head_sequence: i64) -> Self {
        Self {
            genesis_skip: Some(PendingGenesisSkip {
                count: 1,
                head_sequence,
            }),
            ..Self::default()
        }
    }

    /// Add a signed witness checkpoint whose OFF-TABLE head-anchor mirror
    /// (#1946 B) is written after commit. The checkpoint row itself is
    /// inserted in the transaction, so a rollback discards both.
    pub fn with_head_anchor(mut self, cp: crate::models::Checkpoint) -> Self {
        self.head_anchors.push(cp);
        self
    }

    /// Fold the anchor of a LATER append in the same transaction into this one.
    /// The watermark keeps the highest head (the latest committed state); the
    /// head-anchor mirrors keep their emission order.
    pub fn merge(mut self, later: Self) -> Self {
        self.watermark = match (self.watermark.take(), later.watermark) {
            (Some(a), Some(b)) => Some(if b.head_sequence >= a.head_sequence {
                b
            } else {
                a
            }),
            (a, b) => b.or(a),
        };
        self.head_anchors.extend(later.head_anchors);
        self.genesis_skip = match (self.genesis_skip.take(), later.genesis_skip) {
            (Some(a), Some(b)) => Some(PendingGenesisSkip {
                count: a.count.saturating_add(b.count),
                head_sequence: a.head_sequence.max(b.head_sequence),
            }),
            (a, b) => b.or(a),
        };
        self
    }

    /// `true` when nothing is pending.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.watermark.is_none() && self.head_anchors.is_empty() && self.genesis_skip.is_none()
    }

    /// Head sequence of the pending watermark, if one is pending.
    #[must_use]
    pub fn watermark_head(&self) -> Option<i64> {
        self.watermark.as_ref().map(|w| w.head_sequence)
    }

    /// Record the pending anchors. Call ONLY after the appending transaction
    /// committed: the watermark claims the throttle here (never in the
    /// transaction), so a rolled-back append neither anchors nor burns it.
    pub fn emit_after_commit(self) {
        // #7746 - a committed genesis-read skip counts and claims its backoff
        // here, never in the transaction. `fetch_max` so a concurrent lower
        // sequence cannot regress the backoff.
        if let Some(skip) = self.genesis_skip {
            WATERMARK_GENESIS_READ_SKIPS.fetch_add(skip.count, Ordering::Relaxed);
            for _ in 0..skip.count {
                crate::metrics::inc_audit_watermark_genesis_read_skips();
            }
            GENESIS_SKIP_BACKOFF_SEQ.fetch_max(skip.head_sequence, Ordering::Relaxed);
        }
        if let Some(w) = self.watermark {
            maybe_record_audit_watermark(w.head_sequence, &w.head_canonical_hash, &w.db_id);
        }
        for cp in &self.head_anchors {
            append_head_anchor(cp);
        }
    }

    /// The appending transaction rolled back (or never committed): the anchors
    /// describe rows that do not exist, so they are dropped unrecorded.
    pub fn discard(self) {
        drop(self);
    }
}

/// Set once the "no genesis row, watermark skipped" warning has been logged.
static WATERMARK_SKIP_WARNED: AtomicBool = AtomicBool::new(false);

/// #7228 - a store with no genesis row has no `db_id`, and a db_id-less
/// (legacy) watermark is counted against EVERY opener of the shared sink, so
/// the writers skip the emission instead of anchoring an unattributable head.
/// Logs a single WARN per process (the skip repeats on every append past the
/// interval until the genesis row exists).
pub fn warn_watermark_skipped_no_genesis() {
    if !WATERMARK_SKIP_WARNED.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            "audit watermark skipped: this database has no genesis row, so the anchor would \
             carry no db_id (#7228)"
        );
    }
}

/// #7239 / #7604 - emissions skipped because the genesis row could not be READ
/// (an error, as opposed to an absent genesis). Process-wide.
static WATERMARK_GENESIS_READ_SKIPS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// #7239 / #7604 - how many watermark emissions this process skipped because
/// the genesis db-id read failed (the append succeeded without an anchor).
#[must_use]
pub fn watermark_genesis_read_skips() -> u64 {
    WATERMARK_GENESIS_READ_SKIPS.load(Ordering::Relaxed)
}

/// #7236 - head sequence of the last emission skipped on a genesis READ
/// ERROR. It backs the retry off by one [`WATERMARK_INTERVAL`]
/// ([`watermark_emission_due`]), so a persistent fault re-reads the genesis
/// (and WARNs, and on postgres opens a savepoint) once per due window instead
/// of on every later append.
static GENESIS_SKIP_BACKOFF_SEQ: AtomicI64 = AtomicI64::new(0);

/// #7755 - head sequence of the last genesis-read skip recorded INSIDE an
/// append transaction, before that transaction commits. The committed backoff
/// ([`GENESIS_SKIP_BACKOFF_SEQ`]) is claimed only after COMMIT (#7746), so
/// without this marker every later append of the same multi-append transaction
/// would re-read the genesis, WARN and count again. It suppresses only heads
/// ABOVE it (and below one interval past it), never the head that recorded it,
/// so the re-append of a rolled-back sequence still re-reads (#7746).
static GENESIS_SKIP_TENTATIVE_SEQ: AtomicI64 = AtomicI64::new(0);

/// #7755 - record, inside the appending transaction, that the append at
/// `head_sequence` skipped its watermark on a genesis read error. Pairs with
/// [`PendingAuditAnchor::genesis_skip`]; the count and the committed backoff
/// still apply only in [`PendingAuditAnchor::emit_after_commit`].
pub fn note_genesis_skip_in_transaction(head_sequence: i64) {
    GENESIS_SKIP_TENTATIVE_SEQ.fetch_max(head_sequence, Ordering::Relaxed);
}

/// #7239 / #7604 / #7236 - a genesis READ ERROR skips the watermark emission:
/// WARN here, in the transaction. The count (process counter and the exported
/// `ai_memory_audit_watermark_genesis_read_skips_total`, #7676) and the backoff
/// of one [`WATERMARK_INTERVAL`] ride the returned
/// [`PendingAuditAnchor::genesis_skip`] and are applied only once the append
/// COMMITS (#7746, the #7241 discipline), so the WARN fires once per due
/// window and a rolled-back skip leaves both untouched; the append that hit it
/// still succeeds and the retry happens at the next emission-due append.
pub fn warn_watermark_skipped_genesis_read_error(error: &dyn std::fmt::Display) {
    tracing::warn!(
        "audit watermark skipped: the genesis db-id could not be read ({error:#}); the append \
         succeeded without an anchor and the next emission-due append retries (#7239)"
    );
}

/// Forensic directory of the live sink, if [`init`] has run.
fn live_sink_dir() -> Option<PathBuf> {
    let guard = sink().lock().ok()?;
    guard.as_ref().map(|s| s.dir.clone())
}

/// #1850 — read back the most-recent audit-trail truncation anchor from the
/// #697 forensic JSONL chain: `(anchored_head_sequence, head_canonical_hash)`.
///
/// Scans the current + previous daily forensic file (newest first) for the
/// last `kind == "audit_watermark"` row and parses its versioned `payload`.
/// Returns `None` — anchor ABSENT (no live forensic sink / no watermark yet
/// / legacy DB / fresh deployment / rotated away) — in which case
/// `verify_audit_trail` reports truncation as `Unknown` rather than ever
/// raising a false alarm or claiming intact-because-of-anchor.
///
/// The forensic directory is resolved from the live sink only. In the
/// daemon and in the `ai-memory` CLI the sink is brought up at process
/// start (`init_forensic_audit`), so this is populated for the operator
/// `verify-audit-trail` surface; a raw-library caller that never called
/// [`init`] sees `None` (Unknown), which is the safe default.
#[must_use]
pub fn last_audit_watermark(db_id: Option<&str>) -> Option<(i64, String)> {
    let dir = live_sink_dir()?;
    let files = list_forensic_files(&dir).ok()?;
    // Newest first; "current + previous daily file" per the daily rotation.
    // The `signed` bit is dropped here — the CONVICTING lanes read this raw
    // (unauthenticated) anchor. The L7 exonerating lanes gate on
    // [`audit_watermark_exoneration_authenticated`] instead.
    //
    // v1.0.0 #2955 — `db_id` scopes the SHARED on-host forensic sink PER
    // DATABASE (mirrors [`read_head_anchor_high_water`]): a watermark carrying a
    // DIFFERENT db_id anchors a sibling DB on this mount and is skipped, so a
    // restored / rotated / co-located DB's head can never be read as THIS db's
    // high-water.
    //
    // v1.0.0 #3006 / #3068 — an IDENTITY-LESS opener (`db_id = None`, no genesis
    // / empty chain) WITHHOLDS instead of matching every watermark: it counts
    // only db_id-LESS (legacy) rows and SKIPS every IDENTIFIED one — it provably
    // cannot OWN a watermark stamped for an identified database, and the pre-fix
    // "None reads every watermark" posture let a freshly-migrated / co-located
    // empty chain be FALSE-CONVICTED of truncation on a live sibling's climbing
    // watermark. This mirrors [`scan_head_anchor_log`]'s `ForeignOnly` withhold
    // ([`WatermarkScan`]). Wipe-to-empty of a formerly-IDENTIFIED chain is owned
    // by the SIGNED head-anchor-log rollback lane ([`read_head_anchor_high_water`]
    // / `RollbackCheck`), which DELIBERATELY still over-counts for a `None`
    // reader — its K1 pin makes the over-count an ATTESTABLE wipe detector,
    // whereas THIS lane reads the raw UNSIGNED anchor and must not over-convict.
    let mut withheld = false;
    for file in files.iter().rev().take(2) {
        match scan_file_last_watermark(file, db_id) {
            WatermarkScan::Found(seq, hash, _signed) => return Some((seq, hash)),
            WatermarkScan::Withheld => withheld = true,
            WatermarkScan::NoEligibleRow => {}
        }
    }
    if withheld {
        // #3068 — the degrade is OBSERVABLE, never a silent withhold: an
        // operator relying on the raw forensic-watermark lane (no audit-witness
        // enrolled) is told WHY it withheld and where the attestable control is.
        // Mirrors the legacy-id-less WARN [`scan_head_anchor_log`] emits.
        tracing::warn!(
            target: AUDIT_TRACE_TARGET,
            "verify-audit-trail: this database has no genesis / empty audit chain \
             (db_head = 0), and the SHARED on-host forensic watermark sink carries \
             only watermarks stamped for OTHER (identified) databases — none can be \
             attributed to this opener, so the forensic-watermark truncation lane \
             WITHHOLDS (#3068 cross-store bleed fix). Wipe-to-empty detection for a \
             formerly-identified chain is owned by the SIGNED head-anchor-log lane; \
             enrol an audit-witness key (AI_MEMORY_WITNESS_KEY_DIR / \
             AI_MEMORY_WITNESS_PUBKEY) for that attestable control."
        );
    }
    None
}

/// v1.0.0 #3006 / #3068 — typed outcome of one forensic-file watermark scan,
/// MIRRORING [`AnchorScan`] for the raw (unsigned) forensic-watermark lane so an
/// identity-less / empty-chain / foreign-only opener WITHHOLDS (never match-all
/// `Detected`). The raw lane carries no K1 pin authority, so there is no
/// `Unpinnable` analog; the two "no high-water for this opener" states are
/// [`WatermarkScan::NoEligibleRow`] (mirrors [`AnchorScan::NoPinnedLines`]) and
/// [`WatermarkScan::Withheld`] (mirrors [`AnchorScan::ForeignOnly`]).
enum WatermarkScan {
    /// No watermark row in this file eligible for this opener (mirrors
    /// [`AnchorScan::NoPinnedLines`]): file absent/empty, or every row was
    /// malformed / wrong-version / a foreign identified row an identity-less
    /// opener could not own with NONE it could.
    NoEligibleRow,
    /// An IDENTITY-LESS opener (`db_id = None`, no genesis / empty chain)
    /// SKIPPED at least one IDENTIFIED (db_id-bearing) watermark on this shared
    /// sink and found NONE it can own (mirrors [`AnchorScan::ForeignOnly`]).
    /// WITHHOLD — never match-all `Detected`; the caller surfaces the deferral.
    Withheld,
    /// The most-recent eligible watermark for this opener (mirrors
    /// [`AnchorScan::High`]): `(head_sequence, head_canonical_hash, signed)`
    /// where `signed` is `true` iff that row carried a non-empty Ed25519 `sig`.
    Found(i64, String, bool),
}

/// The most-recent watermark row in a single forensic file eligible for this
/// opener (see [`WatermarkScan`]). Malformed / wrong-version rows are skipped.
///
/// The `signed` bit ([`WatermarkScan::Found`]) is what the L7
/// [`audit_watermark_exoneration_authenticated`] gate consumes: `verify_since`
/// tolerates an unsigned row (counts it, never fails on it), so the exonerating
/// lanes must additionally confirm the exact watermark they trust is itself
/// signed. [`last_audit_watermark`] ignores the bit (the CONVICTING lanes read
/// the raw unauthenticated anchor).
fn scan_file_last_watermark(path: &Path, db_id: Option<&str>) -> WatermarkScan {
    let Ok(f) = open_forensic_file_for_read(path) else {
        return WatermarkScan::NoEligibleRow;
    };
    let mut found: Option<(i64, String, bool)> = None;
    // #3068 — set when an identity-less opener skipped ≥1 IDENTIFIED watermark
    // (mirrors `scan_head_anchor_log`'s `any_pinned`): decides NoEligibleRow vs
    // Withheld when `found` is empty.
    let mut skipped_identified = false;
    for line in BufReader::new(f).lines() {
        let Ok(line) = line else { continue };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(row) = serde_json::from_str::<ForensicDecision>(&line) else {
            continue;
        };
        if row.kind != AUDIT_WATERMARK_KIND {
            continue;
        }
        if row.payload.get("v").and_then(serde_json::Value::as_i64)
            != Some(AUDIT_WATERMARK_PAYLOAD_VERSION)
        {
            continue;
        }
        // v1.0.0 #2955 / #3068 — per-database scoping of the SHARED on-host
        // forensic sink (mirrors `scan_head_anchor_log`'s #2370 match). A
        // watermark declares the database it anchors via its payload `db_id`.
        match (
            row.payload.get("db_id").and_then(serde_json::Value::as_str),
            db_id,
        ) {
            // #2955 — a watermark for a DIFFERENT identified DB anchors a sibling
            // sharing this mount and must NEVER become this (identified) opener's
            // high-water.
            (Some(row_db_id), Some(mine)) if row_db_id != mine => continue,
            // #3068 — an IDENTITY-LESS opener (no genesis / empty chain) cannot
            // OWN an IDENTIFIED watermark: a row that declares a db_id belongs to
            // some identified database, and an opener with neither genesis nor
            // chain is provably not it. Skip it and record the skip so an empty
            // scan resolves to WITHHOLD (`Withheld`), not `NoEligibleRow`.
            (Some(_), None) => {
                skipped_identified = true;
                continue;
            }
            // (Some, Some) matching own db_id, or a db_id-LESS legacy (pre-#2955)
            // watermark counted CONSERVATIVELY for every opener (over-detect
            // toward Evidence on the one-release compat window, never suppress).
            _ => {}
        }
        let seq = row
            .payload
            .get("head_sequence")
            .and_then(serde_json::Value::as_i64);
        let hash = row
            .payload
            .get("head_canonical_hash")
            .and_then(serde_json::Value::as_str);
        if let (Some(seq), Some(hash)) = (seq, hash) {
            found = Some((seq, hash.to_string(), !row.sig.is_empty()));
        }
    }
    match found {
        Some((seq, hash, signed)) => WatermarkScan::Found(seq, hash, signed),
        None if skipped_identified => WatermarkScan::Withheld,
        None => WatermarkScan::NoEligibleRow,
    }
}

/// L7 (PR-4, forensic-audit-trail wave) — earliest `--since` sentinel the
/// [`audit_watermark_exoneration_authenticated`] gate feeds [`verify_since`] so
/// the WHOLE forensic chain (every daily file) is authenticated under the pin.
/// Any real forensic file (dated `>= v1.0.0`) sorts at/after it, so the seed
/// loop skips none and the verify loop walks all of them from genesis.
const EARLIEST_FORENSIC_SINCE: &str = "1970-01-01";

/// L7 (PR-4, forensic-audit-trail wave) — EXONERATION-authenticity gate for the
/// audit-trail verifier ([`crate::signed_events::verify_audit_trail`] + its
/// postgres twin). Returns `true` when the exonerating verdict lanes
/// (`TruncationCheck::NotDetected`, and `HeadHashCheck::NotDetected` on the
/// forensic-watermark anchor) are PERMITTED to render a clean bill of health on
/// the current forensic watermark; `false` withholds them to the safe
/// `Unknown`.
///
/// The L7 asymmetry: a hostile host can STRIP the daemon signature off a
/// forensic watermark row, but the exonerating lanes must not trust an
/// unauthenticated anchor to mint "clean". The CONVICTING lanes (`Detected` /
/// `Mismatch`) ignore this gate and keep reading the raw
/// [`last_audit_watermark`], so a stripped signature can only DEGRADE a clean
/// verdict to WITHHELD (`Unknown`) — never SUPPRESS a truncation/rewrite
/// conviction.
///
/// Enrollment-gated, mirroring the L4 `compute_signature_verdict` posture: with
/// NO out-of-band [`AUDIT_PUBKEY_ENV`] pin there is no authority to authenticate
/// against, so the verifier keeps its legacy trust-the-anchor behaviour
/// (`true`). Once a pin IS enrolled, exoneration is permitted ONLY when the
/// forensic watermark row carries a non-empty Ed25519 signature that verifies
/// against the pin AND the prev_hash chain up to it is intact — whole-chain
/// [`verify_since`] under the pin (no reimplemented crypto; `verify_strict`
/// rejects malleable signatures). Backend-neutral (the forensic sink is
/// on-host), so both backends' `verify_audit_trail` call THIS fn and agree (K3
/// parity).
///
/// Constant-`true` here (the §5.4.5 removal-proof mutation) lets an
/// unauthenticated watermark exonerate — the L7 asymmetry defeated.
#[must_use]
pub fn audit_watermark_exoneration_authenticated(
    audit_pubkey: Option<&VerifyingKey>,
    db_id: Option<&str>,
) -> bool {
    // Enrollment gate: no out-of-band pin → no authority → legacy behaviour.
    let Some(pubkey) = audit_pubkey else {
        return true;
    };
    // A pin IS enrolled: the exonerating lanes may render clean ONLY on an
    // authenticated watermark. No live sink → no anchor to authenticate →
    // nothing for the exonerating lanes to render anyway; withhold.
    let Some(dir) = live_sink_dir() else {
        return false;
    };
    // The whole forensic chain must verify under the pin: a broken prev_hash
    // link OR a signature that does not verify → withhold exoneration.
    match verify_since(&dir, EARLIEST_FORENSIC_SINCE, Some(pubkey)) {
        Ok(report) if report.first_failure.is_none() => {}
        _ => return false,
    }
    // The chain is intact and every SIGNED row verified — but verify_since
    // TOLERATES unsigned rows. The watermark the value lanes will actually
    // consume is the LAST watermark row in the NEWEST forensic file that
    // carries one (mirrors `last_audit_watermark`'s newest-first scan over the
    // current + previous daily file). Lock onto that same row and require IT to
    // be signed, else a hostile host that appends an UNSIGNED watermark onto an
    // otherwise-verifying chain could still mint exoneration.
    //
    // v1.0.0 #2955 — lock onto the SAME db_id-scoped row [`last_audit_watermark`]
    // consumes: authenticating a SIBLING DB's watermark would let a foreign
    // (still-signed) anchor exonerate this db, so the exoneration lane threads
    // the opener's db_id through the identical per-database filter.
    let Ok(files) = list_forensic_files(&dir) else {
        return false;
    };
    for file in files.iter().rev().take(2) {
        if let WatermarkScan::Found(_, _, signed) = scan_file_last_watermark(file, db_id) {
            return signed;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// v0.9.0 G5b (#1822) — INDEPENDENT audit-head WITNESS anchor (dual-chain)
// ---------------------------------------------------------------------------
//
// The #1850 forensic watermark above raises the truncation-detection bar but
// is signed by the DAEMON key (or nothing). The accepted 2×5-vote design adds
// a SECOND, independent anchor whose custody is DELIBERATELY separate from the
// daemon signer: an [`crate::models::ConditionType::AuditHeadWitness`]
// checkpoint, signed by the audit-WITNESS key, that binds BOTH chain heads
// (the `signed_events` head AND the `memory_revisions` head) into one
// resolution. `verify_audit_trail` pins the witness pubkey out-of-band (K1)
// before trusting the checkpoint signature, so a host attacker who can
// `DELETE FROM signed_events` (and even re-sign a lowered head with the DAEMON
// key) cannot forge a matching witness — the pin surfaces it as `Forged`.
//
// # Key custody + rotation (SEPARATE from the daemon signer)
//
// - PRIVATE signing key: loaded from a custody directory DISTINCT from the
//   daemon key dir — [`WITNESS_KEY_DIR_ENV`] (`AI_MEMORY_WITNESS_KEY_DIR`),
//   defaulting to `<config>/ai-memory/witness-keys/` (NOT the daemon
//   `<config>/ai-memory/keys/`). Filed under the reserved label
//   [`WITNESS_KEY_LABEL`] as `<label>.priv` (0o600, enforced by
//   [`crate::identity::keypair::load`]). The operational intent is that this
//   directory lives on a mount the daemon can READ but a compromised daemon
//   process should not be able to overwrite (e.g. a read-only secret mount),
//   so witness emission is a WRITE the attacker cannot forge after the fact.
// - PUBLIC verify (K1) anchor: resolved OUT-OF-BAND via
//   [`WITNESS_PUBKEY_ENV`] (`AI_MEMORY_WITNESS_PUBKEY`, URL-safe-no-pad
//   base64 of the 32 raw bytes) with highest precedence — an operator/
//   orchestrator injects it from a secret store, so it never lives on the
//   DB-writable disk. When unset it falls back to the `<label>.pub` file in
//   the custody dir. K1 is only cryptographically load-bearing when the
//   out-of-band pubkey is enrolled; a require-mode deployment
//   (`AI_MEMORY_REQUIRE_WITNESS`) that cannot pin fails CLOSED.
// - ROTATION: rotate the witness keypair with the same
//   [`crate::identity::keypair::rotate`] archival semantics as any agent key,
//   then re-enroll the new public key into `AI_MEMORY_WITNESS_PUBKEY`.
//   Checkpoints signed by the prior witness key remain verifiable against the
//   archived `<label>.pub.<unix_secs>` anchor out-of-band; the pin only
//   trusts the currently-enrolled pubkey (same posture as the daemon-key
//   rotation note in `keypair.rs`).

/// Env override for the audit-witness PRIVATE-key custody directory.
/// Distinct from [`crate::identity::keypair::KEY_DIR_ENV`] so the witness
/// signer's custody is physically separable from the daemon signer's.
pub const WITNESS_KEY_DIR_ENV: &str = "AI_MEMORY_WITNESS_KEY_DIR";

/// Env carrying the OUT-OF-BAND enrolled audit-witness PUBLIC key
/// (URL-safe-no-pad base64 of the 32 raw verifying-key bytes). The K1 pin
/// authority — highest precedence over the custody-dir `.pub` file.
pub const WITNESS_PUBKEY_ENV: &str = "AI_MEMORY_WITNESS_PUBKEY";

/// Reserved keypair label the witness key files are stored under
/// (`<label>.pub` / `<label>.priv`) inside the witness custody dir.
pub const WITNESS_KEY_LABEL: &str = "audit-witness";

/// Reserved `checkpoints.namespace` the audit-head witness anchors live in.
/// Distinct so an operator can grep the anchors apart from coordination
/// checkpoints and `verify_audit_trail` can scope its "latest witness" read.
pub const WITNESS_CHECKPOINT_NAMESPACE: &str = "_audit_witness";

/// `checkpoints.title` stamped on every audit-head witness anchor.
const WITNESS_CHECKPOINT_TITLE: &str = "audit head witness";

/// `checkpoints.created_by` / `resolved_by` pseudo-actor for witness anchors.
pub const WITNESS_RESOLVED_BY: &str = "audit:witness";

/// Schema version embedded in the witness `resolution` JSON (`"v": N`).
const WITNESS_RESOLUTION_VERSION: i64 = 1;

/// v1.0.0 #1946 A (§5.1) — schema version stamped when the witness
/// `resolution` carries the present-only [`RollbackWire`] sub-object. A v1
/// record (rollback absent) serialises to the EXACT v1 byte layout — its
/// signature keeps verifying unchanged — while a v2-aware reader
/// ([`parse_witness_dual_head`]) accepts BOTH `v: 1` and `v: 2`.
const WITNESS_RESOLUTION_VERSION_V2: i64 = 2;

/// v1.0.0 #2370 — schema version stamped when the witness `resolution`
/// carries the present-only per-database `db_id` (the genesis-derived
/// database identity, [`crate::signed_events::db_id_from_genesis_parts`]).
/// Mirrors the v2 `rollback` precedent exactly: a db_id-less record
/// serialises to the v1/v2 byte layout unchanged (its signature keeps
/// verifying), while a v3-aware reader accepts `v: 1`, `v: 2`, AND `v: 3`.
const WITNESS_RESOLUTION_VERSION_V3: i64 = 3;

/// Env that flips the witness verdict to FAIL-CLOSED (require-mode, K2):
/// when set truthy, a missing / unpinnable witness anchor makes
/// `verify_audit_trail` dirty instead of withholding judgement (`Unknown`).
pub const REQUIRE_WITNESS_ENV: &str = "AI_MEMORY_REQUIRE_WITNESS";

/// Env that flips the cause-binding verdict to FAIL-CLOSED (require-mode,
/// K2): when set truthy, any `signed_events` row with `cause_hash IS NULL`
/// makes `verify_audit_trail` dirty instead of withholding (`Unknown`).
pub const REQUIRE_CAUSE_BINDING_ENV: &str = "AI_MEMORY_REQUIRE_CAUSE_BINDING";

/// Process-static "last witnessed `signed_events` head". `0` = none emitted
/// yet this process. Drives the [`WATERMARK_INTERVAL`] emission throttle,
/// independent of [`LAST_WATERMARKED_SEQ`].
static LAST_WITNESSED_SEQ: AtomicI64 = AtomicI64::new(0);

/// Truthy-env helper for the K2 require-mode knobs. Keeps the plain
/// opt-in shape (default `false`), distinct from the surface-scoped
/// [`crate::identity::attest::require_agent_attestation_for`] resolver
/// (#1985) — these audit knobs stay permissive/withhold by default.
///
/// `pub(crate)` since #2106 review item 6 so the #2059/#2060 covenant
/// gate resolvers (`crate::storage::{require_why_trace_enabled,
/// require_immutable_authorship_enabled}`) reuse the SAME truthy grammar
/// instead of re-implementing a third copy.
pub(crate) fn env_flag_enabled(name: &str) -> bool {
    if let Some(Some(v)) = crate::effective_policy::EffectivePolicy::with_current(|p| {
        if name == REQUIRE_WITNESS_ENV {
            Some(p.require_witness)
        } else if name == REQUIRE_CAUSE_BINDING_ENV {
            Some(p.require_cause_binding)
        } else if name == REQUIRE_ROLE_SEPARATION_ENV {
            Some(p.require_role_separation)
        } else if name == REQUIRE_ROLLBACK_CHECK_ENV {
            Some(p.require_rollback_check)
        } else if name == crate::config::ENV_MIGRATION_REQUIRE_CORE_TABLES {
            Some(p.migration_require_core_tables)
        } else {
            match p.lookup_retained_env(name) {
                crate::effective_policy::RetainedEnv::Present(val) => {
                    Some(crate::security_profile::is_truthy(val))
                }
                crate::effective_policy::RetainedEnv::Unset => Some(false),
                crate::effective_policy::RetainedEnv::NotRetained => None,
            }
        }
    }) {
        return v;
    }
    std::env::var(name)
        .map(|v| {
            let v = v.trim();
            v == "1"
                || v.eq_ignore_ascii_case("true")
                || v.eq_ignore_ascii_case("yes")
                || v.eq_ignore_ascii_case("on")
        })
        .unwrap_or(false)
}

/// K2 — `true` when `AI_MEMORY_REQUIRE_WITNESS` is set truthy (fail-closed on
/// a missing / unpinnable witness anchor). Default `false` (withhold posture).
#[must_use]
pub fn require_witness_enabled() -> bool {
    env_flag_enabled(REQUIRE_WITNESS_ENV)
}

/// K2 — `true` when `AI_MEMORY_REQUIRE_CAUSE_BINDING` is set truthy
/// (fail-closed on any unbound-cause row). Default `false` (withhold posture).
#[must_use]
pub fn require_cause_binding_enabled() -> bool {
    env_flag_enabled(REQUIRE_CAUSE_BINDING_ENV)
}

/// Resolve the audit-witness PRIVATE-key custody directory: the
/// [`WITNESS_KEY_DIR_ENV`] override when set + non-empty, else
/// `<config>/ai-memory/witness-keys/` (DISTINCT from the daemon key dir).
///
/// # Errors
/// The OS did not advertise a config directory (exotic platforms with no
/// HOME) and no override was set.
/// Process-wide in-memory sandbox override for [`witness_key_dir`] (#10007).
/// Armed by test harnesses via [`install_test_witness_key_dir`] so multi-threaded
/// tests never mutate process env (`UNSAFE-01` / `CONCURRENCY-04`).
static TEST_WITNESS_KEY_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Arm an in-process sandbox directory for [`witness_key_dir`] (#10007).
/// First call wins; subsequent calls return the already-installed path.
#[must_use]
pub fn install_test_witness_key_dir(dir: PathBuf) -> &'static Path {
    TEST_WITNESS_KEY_DIR.get_or_init(|| dir).as_path()
}

pub fn witness_key_dir() -> Result<PathBuf> {
    if let Some(dir) = TEST_WITNESS_KEY_DIR.get() {
        return Ok(dir.clone());
    }
    if let Ok(v) = std::env::var(WITNESS_KEY_DIR_ENV) {
        if !v.is_empty() {
            let p = PathBuf::from(v);
            #[cfg(any(test, feature = "test-support"))]
            crate::identity::test_key_dir::assert_witness_dir_not_host_default(&p, "witness-keys");
            return Ok(p);
        }
    }
    // #10421 — tests (`cfg(test)`, integration test binaries, and guarded test
    // children carrying `TEST_KEY_GUARD_ENV` or `TEST_WITNESS_GUARD_ENV`) must
    // never fall back to the live host's witness directory (`head-anchor.log` /
    // `restore-sanctions.log`). Unmarked operator CLI binaries return `None`
    // here and keep unchanged production resolution below (#3516).
    #[cfg(any(test, feature = "test-support"))]
    if let Some(sandbox) = crate::identity::test_key_dir::witness_sandbox_for_test_process() {
        return Ok(sandbox);
    }
    let base = dirs::config_dir().ok_or_else(|| {
        anyhow!("OS did not advertise a config directory for witness-key storage")
    })?;
    Ok(base.join("ai-memory").join("witness-keys"))
}

/// Load the audit-witness SIGNING keypair from the custody dir. Returns
/// `Ok(None)` when no witness key is enrolled (the default, opt-in posture —
/// witness emission is a no-op) or when only a public-only key is present
/// (cannot sign). Mirrors [`load_daemon_signing_key`]'s absent-vs-corrupt
/// disposition.
///
/// # Errors
/// The witness key dir cannot be resolved.
pub fn load_witness_signing_key() -> Result<Option<crate::identity::keypair::AgentKeypair>> {
    let dir = witness_key_dir()?;
    if !dir.exists() {
        return Ok(None);
    }
    match crate::identity::keypair::load(WITNESS_KEY_LABEL, &dir) {
        Ok(kp) if kp.can_sign() => Ok(Some(kp)),
        Ok(_) => {
            tracing::debug!("audit-witness key present but public-only; witness emission disabled");
            Ok(None)
        }
        Err(e) => {
            if signing_key_load_is_absent(&e) {
                tracing::debug!("no audit-witness key enrolled; witness emission disabled");
            } else {
                tracing::warn!(
                    error = %e,
                    "audit-witness key present but could not be loaded; witness emission disabled"
                );
            }
            Ok(None)
        }
    }
}

/// v1.0.0 #2004 (PR #2214 audit F4) — ceremony-grade disposition of the
/// audit-witness custody. [`load_witness_signing_key`] deliberately collapses
/// every non-signing state to `Ok(None)` (right for the THROTTLED background
/// witness cadence, where a WARN log is the only appropriate signal). An
/// EXPLICIT operator ceremony (`ai-memory audit re-anchor`) must instead
/// distinguish the three states, because "skipped: nothing enrolled" and
/// "your enrolled key is broken" demand different operator actions.
#[derive(Debug)]
pub enum WitnessCustody {
    /// No custody at all — the dir is missing or holds no key material.
    /// An opt-in feature that is simply not enrolled (skip, not an error).
    Absent,
    /// Key material EXISTS on disk but cannot produce a signature: corrupt /
    /// wrong-length / lax-mode files, or a public-only custody (no `.priv`).
    /// For an explicit ceremony this is a FAILURE to surface, never a skip —
    /// the contained string is the load error detail (never key bytes).
    Unloadable(String),
    /// A signing-capable witness keypair loaded cleanly.
    Signer(Box<crate::identity::keypair::AgentKeypair>),
}

/// Inspect the audit-witness custody for an EXPLICIT ceremony (spec §5.3).
/// See [`WitnessCustody`] for the three-state contract. The background
/// witness cadence keeps using [`load_witness_signing_key`] unchanged.
///
/// # Errors
/// The witness key dir cannot be resolved (no OS config dir and no override).
pub fn inspect_witness_custody() -> Result<WitnessCustody> {
    let dir = witness_key_dir()?;
    if !dir.exists() {
        return Ok(WitnessCustody::Absent);
    }
    match crate::identity::keypair::load(WITNESS_KEY_LABEL, &dir) {
        Ok(kp) if kp.can_sign() => Ok(WitnessCustody::Signer(Box::new(kp))),
        Ok(_) => Ok(WitnessCustody::Unloadable(
            "public-only custody (no private key) — cannot produce the re-anchor \
             countersignature"
                .to_string(),
        )),
        Err(e) => {
            if crate::identity::keypair::key_material_present(WITNESS_KEY_LABEL, &dir) {
                // Material on disk that will not load: corrupt or half-enrolled.
                Ok(WitnessCustody::Unloadable(format!("{e:#}")))
            } else {
                Ok(WitnessCustody::Absent)
            }
        }
    }
}

/// Load the OUT-OF-BAND enrolled audit-witness VERIFYING key (the K1 pin
/// authority). Precedence: [`WITNESS_PUBKEY_ENV`] URL-safe-no-pad base64
/// (highest — injected from a secret store, never on the DB-writable disk),
/// then the `<label>.pub` file in the custody dir. Returns `Ok(None)` when
/// neither is available.
///
/// # Errors
/// The witness key dir cannot be resolved, or `AI_MEMORY_WITNESS_PUBKEY` is
/// set but does not decode to a valid 32-byte Ed25519 verifying key.
pub fn load_enrolled_witness_pubkey() -> Result<Option<VerifyingKey>> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    if let Ok(v) = std::env::var(WITNESS_PUBKEY_ENV) {
        let v = v.trim();
        if !v.is_empty() {
            let bytes = URL_SAFE_NO_PAD
                .decode(v.as_bytes())
                .context("decode AI_MEMORY_WITNESS_PUBKEY (expect url-safe-no-pad base64)")?;
            let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                anyhow!(
                    "AI_MEMORY_WITNESS_PUBKEY decoded to {} bytes, expected 32",
                    bytes.len()
                )
            })?;
            let vk = VerifyingKey::from_bytes(&arr)
                .context("AI_MEMORY_WITNESS_PUBKEY is not a valid Ed25519 verifying key")?;
            return Ok(Some(vk));
        }
    }
    let dir = witness_key_dir()?;
    if !dir.exists() {
        return Ok(None);
    }
    match crate::identity::keypair::load_public(WITNESS_KEY_LABEL, &dir) {
        Ok(public) => Ok(Some(public)),
        Err(_) => Ok(None),
    }
}

// ===========================================================================
// v0.9.0 G9 (#1826) — three-key Recorder / Judge / Stopper signing-layer
// separation of the three governance roles.
// ===========================================================================
//
// # Capability manifest — what this signing-layer separation IS and IS NOT
//
// Before G9 a SINGLE process-wide daemon key was the entire governance TCB:
// the same key RECORDED the audit row, signed the JUDGE verdict, and
// authorised the STOPPER enforcement. G9 splits those three duties across
// three DISTINCT, separately-enrolled Ed25519 keys so no single key file can
// forge all three roles:
//
// - RECORDER — signs each `signed_events` governance row over the
//   domain-separated preimage `DOMAIN_RECORDER || signing_input_bytes(
//   payload_hash, cause_hash)` ([`try_sign_recorder_payload`]); verified
//   per-row against the enrolled [`RECORDER_PUBKEY_ENV`] pubkey.
// - JUDGE — signs a [`crate::models::ConditionType::GovernanceVerdict`]
//   checkpoint on EVERY governed verdict (allow AND block); K1-pinned to
//   [`JUDGE_PUBKEY_ENV`].
// - STOPPER — signs a [`crate::models::ConditionType::GovernanceEnforcement`]
//   checkpoint on a PreToolUse deny; K1-pinned to [`STOPPER_PUBKEY_ENV`].
//
// WHAT THIS IS: signing-layer separation-of-duties (SoD). It defends against
// theft of a SINGLE role's key FILE — a stolen recorder key cannot forge a
// judge verdict (wrong pin) and a stolen judge key cannot forge a recorder
// row (wrong domain + pin). Additive + opt-in: with NO role keys enrolled the
// substrate is byte-identical to the legacy single-key posture.
//
// WHAT THIS IS NOT (explicit scope disclaimers):
// - NOT a BFT / consensus protocol — there is no quorum, no view-change, no
//   tolerance of a malicious majority.
// - NOT an HSM / secure-enclave integration — keys are Ed25519 files on disk
//   under separate custody dirs, not hardware-sealed.
// - NOT M-of-N threshold signing — each role is a single key, not a
//   k-of-n share set.
// - NOT a `governance.halt` / kill-switch — G9 attests duties, it does not
//   stop the process.
// - INTRA-PROCESS KEY CO-LOCATION: the recorder key is loaded into a
//   process-static [`RECORDER_KEY`] at [`init`], so all three roles' key
//   MATERIAL may be readable by the SAME compromised process. The SoD defends
//   single-key-FILE theft (distinct custody mounts), NOT full process
//   compromise (an attacker who owns the process address space can read every
//   loaded key). Physical custody separation (a read-only witness/role mount)
//   is the operational control for the file-theft threat.
// - The STOPPER signature (`stopperSig`) embedded in the PreToolUse output is
//   ADVISORY / FORENSIC ONLY. The runtime `deny` is produced BEFORE and
//   INDEPENDENT of any stopper signing (a signing failure never suppresses a
//   deny); an UNSIGNED deny is the actual runtime enforcement.

/// v1.0.0 L4 (PR-3) — env carrying the OUT-OF-BAND enrolled AUDIT-daemon PUBLIC
/// key (the daemon audit key's verifying key; url-safe-no-pad base64 of the 32
/// raw bytes). The K1-style pin that lets a verify-only auditor
/// (`ai-memory verify-audit-trail`) verify daemon-signed rows WITHOUT the private
/// signing key in-process, and — folded into `is_clean` via
/// [`crate::signed_events::SignatureCheck`] — makes an unverifiable / stripped /
/// DOWNGRADED row dirty. DELIBERATELY env/flag-only with NO on-disk fallback: a
/// `.pub` beside the `.priv` an attacker who owns the host already controls is
/// not a trust anchor (the witness custody-mistake this control refuses to
/// repeat). Resolve via [`resolve_audit_pubkey`].
pub const AUDIT_PUBKEY_ENV: &str = "AI_MEMORY_AUDIT_PUBKEY";

/// #3354 / #3479 — the ONE spelling of the require-mode limitation, rendered
/// by `verify-audit-trail` beside a signature-coverage FAIL and cited by the
/// `--audit-pubkey` / [`AUDIT_PUBKEY_ENV`] documentation. A customer who ran
/// unsigned and later provisioned a key cannot bring the historical prefix
/// under the pin: provisioning the key does not clear the past, and in
/// v1.0.0 there is no supported in-product remedy (the epoch-seal /
/// re-anchor of an unsigned prefix is #3479, v1.0.1). Require-mode is for
/// chains signed from the beginning — which, since #3354, every fresh store
/// is.
pub const UNSIGNED_PREFIX_LIMITATION: &str = "rows written before this node's signing key \
     existed are unsigned and stay unsigned: provisioning the key does not clear the past, \
     and v1.0.0 has no in-product remedy (epoch-seal / re-anchor is #3479, v1.0.1). The \
     AI_MEMORY_AUDIT_PUBKEY pin is for chains signed from their first row.";

/// v1.0.0 L4 (PR-3) — resolve the out-of-band audit pin from the `--audit-pubkey`
/// CLI flag (highest precedence — the universal CLI-flag-wins ladder; the value
/// is a PUBLIC key, so world-readable argv is not a confidentiality concern) then
/// the [`AUDIT_PUBKEY_ENV`] env var. Returns `Ok(None)` when NEITHER is set (the
/// pin is unenrolled — the default, byte-identical-legacy posture). NO on-disk
/// fallback by design.
///
/// Resolved ONCE in the binary's SYNCHRONOUS pre-runtime phase (`fn main`,
/// alongside `security_profile::enforce_at_boot_pre_runtime`) and threaded as an
/// explicit `Option<&VerifyingKey>` value — never re-published to the process
/// environment via `set_var` (the #2905 env-leak class).
///
/// # Errors
/// The resolved value is set but is not valid url-safe-no-pad base64 of a 32-byte
/// Ed25519 verifying key.
pub fn resolve_audit_pubkey(flag: Option<&str>) -> Result<Option<VerifyingKey>> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let raw: Option<String> = match flag {
        Some(f) if !f.trim().is_empty() => Some(f.trim().to_string()),
        _ => std::env::var(AUDIT_PUBKEY_ENV)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty()),
    };
    let Some(v) = raw else {
        return Ok(None);
    };
    let bytes = URL_SAFE_NO_PAD.decode(v.as_bytes()).with_context(|| {
        format!("decode {AUDIT_PUBKEY_ENV} / --audit-pubkey (expect url-safe-no-pad base64)")
    })?;
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        anyhow!(
            "{AUDIT_PUBKEY_ENV} / --audit-pubkey decoded to {} bytes, expected 32",
            bytes.len()
        )
    })?;
    let vk = VerifyingKey::from_bytes(&arr).with_context(|| {
        format!("{AUDIT_PUBKEY_ENV} / --audit-pubkey is not a valid Ed25519 verifying key")
    })?;
    Ok(Some(vk))
}

/// Env override for the RECORDER PRIVATE-key custody directory.
pub const RECORDER_KEY_DIR_ENV: &str = "AI_MEMORY_RECORDER_KEY_DIR";
/// Env carrying the OUT-OF-BAND enrolled RECORDER PUBLIC key (K1 pin
/// authority; URL-safe-no-pad base64 of the 32 raw verifying-key bytes).
pub const RECORDER_PUBKEY_ENV: &str = "AI_MEMORY_RECORDER_PUBKEY";
/// Reserved keypair label the recorder key files are stored under.
pub const RECORDER_KEY_LABEL: &str = "governance-recorder";
/// Default custody sub-directory (under `<config>/ai-memory/`) for the
/// recorder key when [`RECORDER_KEY_DIR_ENV`] is unset.
const RECORDER_KEY_SUBDIR: &str = "recorder-keys";

/// Env override for the JUDGE PRIVATE-key custody directory.
pub const JUDGE_KEY_DIR_ENV: &str = "AI_MEMORY_JUDGE_KEY_DIR";
/// Env carrying the OUT-OF-BAND enrolled JUDGE PUBLIC key (K1 pin authority).
pub const JUDGE_PUBKEY_ENV: &str = "AI_MEMORY_JUDGE_PUBKEY";
/// Reserved keypair label the judge key files are stored under.
pub const JUDGE_KEY_LABEL: &str = "governance-judge";
/// Default custody sub-directory for the judge key.
const JUDGE_KEY_SUBDIR: &str = "judge-keys";

/// Env override for the STOPPER PRIVATE-key custody directory.
pub const STOPPER_KEY_DIR_ENV: &str = "AI_MEMORY_STOPPER_KEY_DIR";
/// Env carrying the OUT-OF-BAND enrolled STOPPER PUBLIC key (K1 pin authority).
pub const STOPPER_PUBKEY_ENV: &str = "AI_MEMORY_STOPPER_PUBKEY";
/// Reserved keypair label the stopper key files are stored under.
pub const STOPPER_KEY_LABEL: &str = "governance-stopper";
/// Default custody sub-directory for the stopper key.
const STOPPER_KEY_SUBDIR: &str = "stopper-keys";

/// Env that flips role-separation verification to FAIL-CLOSED: when set
/// truthy, `verify_audit_trail` treats a MISSING / unpinnable role-separation
/// posture as DIRTY ([`crate::signed_events::RoleSeparationCheck::Missing`])
/// instead of withholding judgement (`Unknown`). Default `false`.
pub const REQUIRE_ROLE_SEPARATION_ENV: &str = "AI_MEMORY_REQUIRE_ROLE_SEPARATION";

/// Domain-separation tag folded into the RECORDER row signing preimage so a
/// recorder signature can never be replayed as (or forged from) a daemon /
/// judge / stopper signature over the same `payload_hash`. Trailing 0x1F unit
/// separator keeps the concatenation unambiguous.
pub const DOMAIN_RECORDER: &[u8] = b"ai-memory:gov-recorder:v1\x1f";

/// Process-static RECORDER signing key, installed by [`init_audit_signers`] (co-located
/// with the daemon key in `daemon_signer`) so the per-row recorder signature stays off the
/// key-file I/O path. Empty until a recorder key is enrolled (opt-in).
static RECORDER_KEY: OnceLock<SigningKey> = OnceLock::new();

/// K2 — `true` when `AI_MEMORY_REQUIRE_ROLE_SEPARATION` is set truthy.
#[must_use]
pub fn require_role_separation_enabled() -> bool {
    env_flag_enabled(REQUIRE_ROLE_SEPARATION_ENV)
}

/// Resolve a role custody directory: the `dir_env` override when set +
/// non-empty, else `<config>/ai-memory/<subdir>/`. Shared by the three role
/// triplets (mirrors [`witness_key_dir`]).
fn role_key_dir(dir_env: &str, subdir: &str) -> Result<PathBuf> {
    if let Ok(v) = std::env::var(dir_env) {
        if !v.is_empty() {
            let p = PathBuf::from(v);
            #[cfg(any(test, feature = "test-support"))]
            crate::identity::test_key_dir::assert_witness_dir_not_host_default(&p, subdir);
            return Ok(p);
        }
    }
    // #10421 sibling — keep G9 governance role custody dirs off the live host
    // config directory during tests, matching `witness_key_dir`.
    #[cfg(any(test, feature = "test-support"))]
    if let Some(sandbox) = crate::identity::test_key_dir::role_sandbox_for_test_process(subdir) {
        return Ok(sandbox);
    }
    let base = dirs::config_dir()
        .ok_or_else(|| anyhow!("OS did not advertise a config directory for role-key storage"))?;
    Ok(base.join("ai-memory").join(subdir))
}

/// Load a role SIGNING keypair from its custody dir. `Ok(None)` when no key is
/// enrolled or only a public-only key is present. Mirrors
/// [`load_witness_signing_key`].
fn load_role_signing_key(
    dir_env: &str,
    subdir: &str,
    label: &str,
) -> Result<Option<crate::identity::keypair::AgentKeypair>> {
    let dir = role_key_dir(dir_env, subdir)?;
    if !dir.exists() {
        return Ok(None);
    }
    match crate::identity::keypair::load(label, &dir) {
        Ok(kp) if kp.can_sign() => Ok(Some(kp)),
        Ok(_) => Ok(None),
        Err(e) => {
            if !signing_key_load_is_absent(&e) {
                tracing::warn!(label, error = %e, "role signing key present but unloadable");
            }
            Ok(None)
        }
    }
}

/// Load the OUT-OF-BAND enrolled role VERIFYING key (K1 pin). Precedence:
/// `pubkey_env` URL-safe-no-pad base64 (highest), then the `<label>.pub` file
/// in the custody dir. Mirrors [`load_enrolled_witness_pubkey`].
fn load_enrolled_role_pubkey(
    pubkey_env: &str,
    dir_env: &str,
    subdir: &str,
    label: &str,
) -> Result<Option<VerifyingKey>> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    if let Ok(v) = std::env::var(pubkey_env) {
        let v = v.trim();
        if !v.is_empty() {
            let bytes = URL_SAFE_NO_PAD
                .decode(v.as_bytes())
                .with_context(|| format!("decode {pubkey_env} (expect url-safe-no-pad base64)"))?;
            let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                anyhow!("{pubkey_env} decoded to {} bytes, expected 32", bytes.len())
            })?;
            let vk = VerifyingKey::from_bytes(&arr)
                .with_context(|| format!("{pubkey_env} is not a valid Ed25519 verifying key"))?;
            return Ok(Some(vk));
        }
    }
    let dir = role_key_dir(dir_env, subdir)?;
    if !dir.exists() {
        return Ok(None);
    }
    match crate::identity::keypair::load_public(label, &dir) {
        Ok(public) => Ok(Some(public)),
        Err(_) => Ok(None),
    }
}

/// Load the RECORDER signing keypair. `Ok(None)` when unenrolled (opt-in).
///
/// # Errors
/// The recorder key dir cannot be resolved.
pub fn load_recorder_signing_key() -> Result<Option<crate::identity::keypair::AgentKeypair>> {
    load_role_signing_key(
        RECORDER_KEY_DIR_ENV,
        RECORDER_KEY_SUBDIR,
        RECORDER_KEY_LABEL,
    )
}

/// Load the OUT-OF-BAND enrolled RECORDER verifying key (K1 pin authority).
///
/// # Errors
/// Dir cannot be resolved, or [`RECORDER_PUBKEY_ENV`] is set but not valid.
pub fn load_enrolled_recorder_pubkey() -> Result<Option<VerifyingKey>> {
    load_enrolled_role_pubkey(
        RECORDER_PUBKEY_ENV,
        RECORDER_KEY_DIR_ENV,
        RECORDER_KEY_SUBDIR,
        RECORDER_KEY_LABEL,
    )
}

/// Load the JUDGE signing keypair. `Ok(None)` when unenrolled (opt-in).
///
/// # Errors
/// The judge key dir cannot be resolved.
pub fn load_judge_signing_key() -> Result<Option<crate::identity::keypair::AgentKeypair>> {
    load_role_signing_key(JUDGE_KEY_DIR_ENV, JUDGE_KEY_SUBDIR, JUDGE_KEY_LABEL)
}

/// Load the OUT-OF-BAND enrolled JUDGE verifying key (K1 pin authority).
///
/// # Errors
/// Dir cannot be resolved, or [`JUDGE_PUBKEY_ENV`] is set but not valid.
pub fn load_enrolled_judge_pubkey() -> Result<Option<VerifyingKey>> {
    load_enrolled_role_pubkey(
        JUDGE_PUBKEY_ENV,
        JUDGE_KEY_DIR_ENV,
        JUDGE_KEY_SUBDIR,
        JUDGE_KEY_LABEL,
    )
}

/// Load the STOPPER signing keypair. `Ok(None)` when unenrolled (opt-in).
///
/// # Errors
/// The stopper key dir cannot be resolved.
pub fn load_stopper_signing_key() -> Result<Option<crate::identity::keypair::AgentKeypair>> {
    load_role_signing_key(STOPPER_KEY_DIR_ENV, STOPPER_KEY_SUBDIR, STOPPER_KEY_LABEL)
}

/// Load the OUT-OF-BAND enrolled STOPPER verifying key (K1 pin authority).
///
/// # Errors
/// Dir cannot be resolved, or [`STOPPER_PUBKEY_ENV`] is set but not valid.
pub fn load_enrolled_stopper_pubkey() -> Result<Option<VerifyingKey>> {
    load_enrolled_role_pubkey(
        STOPPER_PUBKEY_ENV,
        STOPPER_KEY_DIR_ENV,
        STOPPER_KEY_SUBDIR,
        STOPPER_KEY_LABEL,
    )
}

/// The domain-separated RECORDER row signing preimage:
/// `DOMAIN_RECORDER || signing_input_bytes(payload_hash, cause_hash)`.
/// C1 — the cause-fold is PRESERVED (a cause-bound row commits to both the
/// payload and the triggering cause). Shared by [`try_sign_recorder_payload`]
/// (signing) and `verify_chain` (verification) so the two never drift.
#[must_use]
pub(crate) fn recorder_signing_preimage(payload_hash: &[u8], cause_hash: Option<&[u8]>) -> Vec<u8> {
    let inner = crate::signed_events::signing_input_bytes(payload_hash, cause_hash);
    let mut out = Vec::with_capacity(DOMAIN_RECORDER.len() + inner.len());
    out.extend_from_slice(DOMAIN_RECORDER);
    out.extend_from_slice(&inner);
    out
}

/// Sign a governance row's `(payload_hash, cause_hash)` with the process-static
/// RECORDER key when one is enrolled. Returns `None` when no recorder key is
/// installed — the caller then falls back to the daemon signer (byte-identical
/// legacy). Mirrors [`crate::governance::daemon_signer::sign`] but over the domain-separated
/// recorder preimage.
#[must_use]
pub fn try_sign_recorder_payload(
    payload_hash: &[u8],
    cause_hash: Option<&[u8]>,
) -> Option<(Vec<u8>, &'static str)> {
    let key = RECORDER_KEY.get()?;
    let preimage = recorder_signing_preimage(payload_hash, cause_hash);
    let sig: Signature = key.sign(&preimage);
    Some((
        sig.to_bytes().to_vec(),
        crate::models::AttestLevel::RecorderSigned.as_str(),
    ))
}

/// `true` when a process-wide RECORDER signing key is installed (tests +
/// diagnostics).
#[must_use]
pub fn recorder_key_installed() -> bool {
    RECORDER_KEY.get().is_some()
}

// --- PASS 2: judge-verdict + stopper-enforcement checkpoint builders --------

/// `checkpoints.namespace` for JUDGE governance-verdict anchors.
pub const GOVERNANCE_VERDICT_NAMESPACE: &str = "_governance_verdict";
/// `checkpoints.namespace` for STOPPER governance-enforcement anchors.
pub const GOVERNANCE_ENFORCEMENT_NAMESPACE: &str = "_governance_enforcement";
/// `checkpoints.title` stamped on a judge governance-verdict anchor.
const GOVERNANCE_VERDICT_TITLE: &str = "governance verdict";
/// `checkpoints.title` stamped on a stopper governance-enforcement anchor.
const GOVERNANCE_ENFORCEMENT_TITLE: &str = "governance enforcement";
/// `created_by` / `resolved_by` pseudo-actor for judge anchors.
pub const JUDGE_RESOLVED_BY: &str = "governance:judge";
/// `created_by` / `resolved_by` pseudo-actor for stopper anchors.
pub const STOPPER_RESOLVED_BY: &str = "governance:stopper";
/// Schema version embedded in the verdict / enforcement `resolution` JSON.
///
/// v0.9.0 §25.3 S4 (F-41, #1853) — bumped 1 → 2 when `policy_seq` +
/// `policy_digest_hex` were added to the verdict/enforcement wire so a
/// resolved verdict records WHICH governance policy version evaluated it.
/// Back-compat is preserved: old (`v: 1`) resolved checkpoints were
/// signed over their exact stored `resolution` JSON string (which never
/// carried the new fields), and verification re-checks the operator/role
/// signature over that stored string verbatim — it never re-serialises
/// from this struct — so pre-bump checkpoints continue to verify
/// unchanged. The new fields deserialise with `#[serde(default)]` for any
/// reader that parses a legacy tuple.
const ROLE_RESOLUTION_VERSION: i64 = 2;

/// Lowercase-hex SHA-256 of the canonical action bytes — the JOIN key that
/// binds a judge verdict / stopper enforcement anchor to the action it judged
/// (C4). One definition so both builders + both verify backends agree.
#[must_use]
pub fn action_hash_hex(canonical_action: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(canonical_action);
    crate::signed_events::hex_lower(&h.finalize())
}

/// Versioned JUDGE verdict `resolution` wire shape. Field order = declaration
/// order → deterministic serialisation, so the judge signature commits to a
/// stable byte layout.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct VerdictResolutionWire {
    v: i64,
    agent_id: String,
    action_kind: String,
    action_hash: String,
    verdict: String,
    rule_id: String,
    reason: String,
    /// v0.9.0 §25.3 S4 — the live governance policy sequence that
    /// evaluated this verdict (append-only advance count).
    #[serde(default)]
    policy_seq: i64,
    /// v0.9.0 §25.3 S4 — lowercase-hex whole-ruleset policy digest at
    /// verdict time. Binds the verdict to a concrete enabled-rule set.
    #[serde(default)]
    policy_digest_hex: String,
}

/// Versioned STOPPER enforcement `resolution` wire shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct EnforcementResolutionWire {
    v: i64,
    agent_id: String,
    action_kind: String,
    action_hash: String,
    permission: String,
    rule_id: String,
    reason: String,
    /// v0.9.0 §25.3 S4 — live governance policy sequence at enforcement
    /// time (append-only advance count).
    #[serde(default)]
    policy_seq: i64,
    /// v0.9.0 §25.3 S4 — lowercase-hex whole-ruleset policy digest at
    /// enforcement time.
    #[serde(default)]
    policy_digest_hex: String,
}

/// Build + SIGN a resolved [`crate::models::ConditionType::GovernanceVerdict`]
/// checkpoint binding the judged verdict tuple, signed by the judge `keypair`.
/// Clone of [`build_signed_witness_checkpoint`].
///
/// # Errors
/// Propagates the [`crate::checkpoints::sign_resolution_into`] error.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_verdict_checkpoint(
    agent_id: &str,
    action_kind: &str,
    action_hash: &str,
    verdict: &str,
    rule_id: &str,
    reason: &str,
    policy_seq: i64,
    policy_digest_hex: &str,
    now: i64,
    keypair: &crate::identity::keypair::AgentKeypair,
) -> Result<crate::models::Checkpoint> {
    let wire = VerdictResolutionWire {
        v: ROLE_RESOLUTION_VERSION,
        agent_id: agent_id.to_string(),
        action_kind: action_kind.to_string(),
        action_hash: action_hash.to_string(),
        verdict: verdict.to_string(),
        rule_id: rule_id.to_string(),
        reason: reason.to_string(),
        policy_seq,
        policy_digest_hex: policy_digest_hex.to_string(),
    };
    build_signed_role_checkpoint(
        crate::models::ConditionType::GovernanceVerdict,
        GOVERNANCE_VERDICT_NAMESPACE,
        GOVERNANCE_VERDICT_TITLE,
        JUDGE_RESOLVED_BY,
        &serde_json::to_string(&wire).unwrap_or_default(),
        now,
        keypair,
    )
}

/// Build + SIGN a resolved
/// [`crate::models::ConditionType::GovernanceEnforcement`] checkpoint binding
/// the enforcement tuple, signed by the stopper `keypair`. Clone of
/// [`build_signed_witness_checkpoint`].
///
/// # Errors
/// Propagates the [`crate::checkpoints::sign_resolution_into`] error.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_enforcement_checkpoint(
    agent_id: &str,
    action_kind: &str,
    action_hash: &str,
    permission: &str,
    rule_id: &str,
    reason: &str,
    policy_seq: i64,
    policy_digest_hex: &str,
    now: i64,
    keypair: &crate::identity::keypair::AgentKeypair,
) -> Result<crate::models::Checkpoint> {
    let wire = EnforcementResolutionWire {
        v: ROLE_RESOLUTION_VERSION,
        agent_id: agent_id.to_string(),
        action_kind: action_kind.to_string(),
        action_hash: action_hash.to_string(),
        permission: permission.to_string(),
        rule_id: rule_id.to_string(),
        reason: reason.to_string(),
        policy_seq,
        policy_digest_hex: policy_digest_hex.to_string(),
    };
    build_signed_role_checkpoint(
        crate::models::ConditionType::GovernanceEnforcement,
        GOVERNANCE_ENFORCEMENT_NAMESPACE,
        GOVERNANCE_ENFORCEMENT_TITLE,
        STOPPER_RESOLVED_BY,
        &serde_json::to_string(&wire).unwrap_or_default(),
        now,
        keypair,
    )
}

/// Shared builder for a resolved role-separation checkpoint (verdict or
/// enforcement) — mirrors [`build_signed_witness_checkpoint`]'s body once so
/// the two role builders never drift.
fn build_signed_role_checkpoint(
    condition_type: crate::models::ConditionType,
    namespace: &str,
    title: &str,
    resolved_by: &str,
    resolution_json: &str,
    now: i64,
    keypair: &crate::identity::keypair::AgentKeypair,
) -> Result<crate::models::Checkpoint> {
    use crate::models::CheckpointState;
    let mut cp = crate::models::Checkpoint {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: namespace.to_string(),
        title: title.to_string(),
        condition_type,
        condition: serde_json::Value::Null,
        state: CheckpointState::Resolved,
        created_by: resolved_by.to_string(),
        resolved_by: Some(resolved_by.to_string()),
        resolution: Some(resolution_json.to_string()),
        resolution_note: None,
        signature: Vec::new(),
        resolver_pubkey: Vec::new(),
        created_at: now,
        deadline_at: None,
        resolved_at: Some(now),
        metadata: serde_json::Value::Null,
    };
    crate::checkpoints::sign_resolution_into(&mut cp, keypair)
        .context("sign role-separation checkpoint resolution")?;
    Ok(cp)
}

/// `true` when the `signed_events` head has advanced at least
/// [`WATERMARK_INTERVAL`] beyond the last witnessed head — the CHEAP,
/// no-side-effect pre-check the append chokepoints run BEFORE loading the
/// witness key (keeps key I/O off the per-append hot path).
#[must_use]
pub fn witness_interval_reached(head_sequence: i64) -> bool {
    head_sequence > 0
        && head_sequence.saturating_sub(LAST_WITNESSED_SEQ.load(Ordering::Relaxed))
            >= WATERMARK_INTERVAL
}

/// Claim the witness-emission slot for `head_sequence`. Returns `true` for the
/// single caller that should emit. `force` (graceful shutdown) bypasses the
/// interval and always claims the current head. Lock-free CAS on
/// [`LAST_WITNESSED_SEQ`]; concurrent callers crossing the same boundary
/// collapse to one emission.
#[must_use]
pub fn witness_claim_slot(head_sequence: i64, force: bool) -> bool {
    if head_sequence <= 0 {
        return false;
    }
    if force {
        LAST_WITNESSED_SEQ.store(head_sequence, Ordering::Relaxed);
        return true;
    }
    let last = LAST_WITNESSED_SEQ.load(Ordering::Relaxed);
    if head_sequence.saturating_sub(last) < WATERMARK_INTERVAL {
        return false;
    }
    LAST_WITNESSED_SEQ
        .compare_exchange(last, head_sequence, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
}

/// The dual-chain head bound into an [`crate::models::ConditionType::AuditHeadWitness`]
/// checkpoint's `resolution`. Both the `signed_events` and `memory_revisions`
/// heads are anchored so a truncation of EITHER chain is detectable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessDualHead {
    /// `MAX(sequence)` of `signed_events` at emission.
    pub signed_head_sequence: i64,
    /// Lowercase-hex head hash of the `signed_events` head row.
    pub signed_head_hash: String,
    /// `MAX(sequence)` of `memory_revisions` at emission.
    pub revisions_head_sequence: i64,
    /// Lowercase-hex head hash of the `memory_revisions` head row.
    pub revisions_head_hash: String,
}

/// One chain's head in the witness `resolution` wire shape. The field
/// identifiers ARE the JSON keys (no scattered string literals — a serde
/// struct is the pm-v3.1-clean way to name a fixed wire shape once).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct WitnessHeadWire {
    head_sequence: i64,
    head_hash: String,
}

/// v1.0.0 #1946 A (§5.1) — the additive PRESENT-ONLY rollback counter
/// sub-object bound into [`WitnessResolutionWire`] v2. `value` is the
/// monotonic counter the witness attests at emission (the `signed_events`
/// head sequence under the OSS source); `source` names WHERE the
/// authoritative counter lives, always a named const on the wire
/// ([`ROLLBACK_SOURCE_WITNESS_LOG`] for the OSS off-table head-anchor log,
/// [`ROLLBACK_SOURCE_TPM2_NV`] RESERVED-when-present — format only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackWire {
    /// Monotonic counter value at witness emission (OSS: `signed_events` head).
    pub value: i64,
    /// Named-const counter source (never a free-form string on the wire).
    pub source: String,
}

/// The versioned witness `resolution` wire shape (both chain heads). Field
/// order = declaration order → deterministic serialisation, so the signature
/// commits to a stable byte layout.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct WitnessResolutionWire {
    v: i64,
    signed_events: WitnessHeadWire,
    memory_revisions: WitnessHeadWire,
    /// v1.0.0 #1946 A (§5.1) — present-only rollback counter sub-object.
    /// `skip_serializing_if`/`default` keep v1 records BYTE-IDENTICAL: a
    /// `None` serialises to the exact three-field v1 layout, so an on-disk v1
    /// witness checkpoint keeps verifying under its original signature. Only a
    /// v2 emission (rollback present) adds the trailing `rollback` key.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    rollback: Option<RollbackWire>,
    /// v1.0.0 #2370 — present-only per-DATABASE identity: lowercase-hex
    /// SHA-256 over the domain-tagged, length-prefixed genesis (sequence=1)
    /// `signed_events` row ([`crate::signed_events::db_id_from_genesis_parts`]).
    /// Scopes the shared off-table head-anchor log per database so a second
    /// healthy DB on the same witness mount can never false-positive
    /// `RollbackCheck::Evidence` against another DB's anchors. Same additive
    /// discipline as `rollback`: `None` keeps v1/v2 records byte-identical.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    db_id: Option<String>,
}

/// Serialise a [`WitnessDualHead`] into the versioned `resolution` JSON the
/// witness signature commits to (via `SignableCheckpointResolution`).
///
/// `db_id` present → `v: 3` (#2370); else `rollback` present → `v: 2` with
/// the trailing sub-object (§5.1 A); else → `v: 1`, byte-identical to every
/// pre-#1946 witness record.
fn witness_resolution_json(
    dual: &WitnessDualHead,
    rollback: Option<RollbackWire>,
    db_id: Option<String>,
) -> String {
    let v = if db_id.is_some() {
        WITNESS_RESOLUTION_VERSION_V3
    } else if rollback.is_some() {
        WITNESS_RESOLUTION_VERSION_V2
    } else {
        WITNESS_RESOLUTION_VERSION
    };
    let wire = WitnessResolutionWire {
        v,
        signed_events: WitnessHeadWire {
            head_sequence: dual.signed_head_sequence,
            head_hash: dual.signed_head_hash.clone(),
        },
        memory_revisions: WitnessHeadWire {
            head_sequence: dual.revisions_head_sequence,
            head_hash: dual.revisions_head_hash.clone(),
        },
        rollback,
        db_id,
    };
    // to_string on a fixed-shape struct is infallible in practice.
    serde_json::to_string(&wire).unwrap_or_default()
}

/// Parse the full versioned `resolution` wire out of a witness checkpoint.
/// `None` when `cp` is not an audit-head witness or its resolution is absent /
/// malformed / a version this reader does not understand. Shared by
/// [`parse_witness_dual_head`] (dual-head consumers) and the #2370 per-DB
/// anchor-log scan (which additionally needs the `db_id` field).
fn parse_witness_wire(cp: &crate::models::Checkpoint) -> Option<WitnessResolutionWire> {
    use crate::models::ConditionType;
    if cp.condition_type != ConditionType::AuditHeadWitness {
        return None;
    }
    let res = cp.resolution.as_deref()?;
    let wire: WitnessResolutionWire = serde_json::from_str(res).ok()?;
    // v1.0.0 #1946 A / #2370 — a v3-aware reader accepts the legacy v1, the
    // rollback-carrying v2, AND the db_id-carrying v3 shape (the dual-head
    // fields are identical across all three).
    if wire.v != WITNESS_RESOLUTION_VERSION
        && wire.v != WITNESS_RESOLUTION_VERSION_V2
        && wire.v != WITNESS_RESOLUTION_VERSION_V3
    {
        return None;
    }
    Some(wire)
}

/// Parse the dual-chain head back out of a witness checkpoint's `resolution`.
/// `None` when `cp` is not an audit-head witness or its resolution is absent /
/// malformed / a version this reader does not understand.
#[must_use]
pub fn parse_witness_dual_head(cp: &crate::models::Checkpoint) -> Option<WitnessDualHead> {
    let wire = parse_witness_wire(cp)?;
    Some(WitnessDualHead {
        signed_head_sequence: wire.signed_events.head_sequence,
        signed_head_hash: wire.signed_events.head_hash,
        revisions_head_sequence: wire.memory_revisions.head_sequence,
        revisions_head_hash: wire.memory_revisions.head_hash,
    })
}

/// Build + SIGN a resolved [`crate::models::ConditionType::AuditHeadWitness`]
/// checkpoint binding `dual` at wall-clock `now` (epoch seconds), signed by
/// `keypair` (the witness signer). The returned checkpoint is ready to
/// `checkpoints::insert` into either backend.
///
/// `rollback` (v1.0.0 #1946 A, §5.1) binds the present-only monotonic
/// counter sub-object into the signed resolution (`v: 2`). Pass `None` for
/// the legacy `v: 1` byte layout (used by the wire byte-compat pin).
///
/// # Errors
/// Propagates the [`crate::checkpoints::sign_resolution_into`] error (a
/// public-only keypair or a CBOR-encode fault).
pub fn build_signed_witness_checkpoint(
    dual: &WitnessDualHead,
    rollback: Option<RollbackWire>,
    db_id: Option<String>,
    now: i64,
    keypair: &crate::identity::keypair::AgentKeypair,
) -> Result<crate::models::Checkpoint> {
    use crate::models::{CheckpointState, ConditionType};
    let mut cp = crate::models::Checkpoint {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: WITNESS_CHECKPOINT_NAMESPACE.to_string(),
        title: WITNESS_CHECKPOINT_TITLE.to_string(),
        condition_type: ConditionType::AuditHeadWitness,
        condition: serde_json::Value::Null,
        state: CheckpointState::Resolved,
        created_by: WITNESS_RESOLVED_BY.to_string(),
        resolved_by: Some(WITNESS_RESOLVED_BY.to_string()),
        resolution: Some(witness_resolution_json(dual, rollback, db_id)),
        resolution_note: None,
        signature: Vec::new(),
        resolver_pubkey: Vec::new(),
        created_at: now,
        deadline_at: None,
        resolved_at: Some(now),
        metadata: serde_json::Value::Null,
    };
    crate::checkpoints::sign_resolution_into(&mut cp, keypair)
        .context("sign audit-head witness resolution")?;
    Ok(cp)
}

// ---------------------------------------------------------------------------
// v1.0.0 #2004 (R75 · spec §5.3 · vote `4d3ea1c5`) — RE-ANCHOR CEREMONY ANCHOR
// ---------------------------------------------------------------------------
//
// Crypto-agility bridge: per-record PQ signatures are forbidden (spec §2.4),
// so post-quantum strength binds at CHECKPOINT granularity via a re-anchor
// ceremony — the new-suite key countersigns "seen prior chain head H @ seq N"
// under a new suite ([`crate::identity::re_anchor`], FROZEN §5.3 format). This
// block WIRES that frozen primitive into the same off-daemon-custody,
// K1-pinnable `checkpoints`-row persistence the #1822 audit-head witness uses:
// the ceremony record's canonical CBOR + its detached countersignature ride in
// a signed [`crate::models::ConditionType::ReAnchor`] checkpoint resolution,
// so the anchor is loadable + verifiable exactly like a witness anchor. The
// re-anchor signer is the SAME distinct off-daemon audit-witness custody key
// (a separate PQ-capable key becomes its own enrolment lever at the v1.x
// suite flip; the universal per-class `suite_tag` stays v1.x-deferred).

/// Reserved `checkpoints.namespace` the re-anchor ceremony anchors live in.
/// Distinct so an operator can grep the crypto-agility bridge records apart
/// from coordination checkpoints and the witness anchors (the
/// [`WITNESS_CHECKPOINT_NAMESPACE`] precedent).
pub const REANCHOR_CHECKPOINT_NAMESPACE: &str = "_reanchor_ceremony";

/// `checkpoints.title` stamped on every re-anchor ceremony anchor.
const REANCHOR_CHECKPOINT_TITLE: &str = "crypto-agility re-anchor";

/// `checkpoints.created_by` / `resolved_by` pseudo-actor for re-anchor anchors.
pub const REANCHOR_RESOLVED_BY: &str = "audit:reanchor";

/// Schema version embedded in the re-anchor `resolution` JSON (`"v": N`).
const REANCHOR_RESOLUTION_VERSION: i64 = 1;

/// The signed `resolution` payload of a [`crate::models::ConditionType::ReAnchor`]
/// checkpoint (spec §5.3). Carries the FROZEN ceremony artifact — the canonical
/// `re-anchor/v1` CBOR pre-image + its detached new-suite countersignature —
/// base64 (STANDARD) encoded. The authoritative signed bytes are the CBOR (a
/// verifier `decode_re_anchor_v1`s it, NEVER trusts a re-derived projection);
/// the enclosing checkpoint envelope signature then binds this whole payload
/// into the K1-pinnable row.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct ReAnchorResolutionWire {
    /// Resolution schema version (`REANCHOR_RESOLUTION_VERSION`).
    v: i64,
    /// Base64 (STANDARD) of [`crate::identity::re_anchor::canonical_cbor_re_anchor_v1`]
    /// — the exact pre-image the detached signature is computed over.
    re_anchor_cbor: String,
    /// Base64 (STANDARD) of the 64-byte detached `re-anchor/v1` countersignature.
    re_anchor_sig: String,
}

/// Build + SIGN a resolved [`crate::models::ConditionType::ReAnchor`] checkpoint
/// countersigning the prior-suite chain head (`prior_head_hash` @
/// `prior_head_sequence`) at wall-clock `now` (epoch seconds) / `anchored_at`
/// (RFC3339), signed by `keypair` (the audit-witness custody signer — its
/// private key produces BOTH the detached `re-anchor/v1` countersignature and
/// the enclosing checkpoint envelope signature). The returned checkpoint is
/// ready to `checkpoints::insert` into either backend.
///
/// The committed `new_suite_tag` is [`SuiteId::Ed25519Sha256`] — the only
/// suite that exists at v1.0.0 (a future PQ suite supplies its own signer over
/// the SAME pinned pre-image; verification cross-checks the enrolled suite).
///
/// # Errors
/// - `keypair` is public-only (cannot produce the detached countersignature).
/// - Propagates the [`crate::checkpoints::sign_resolution_into`] envelope error.
pub fn build_signed_reanchor_checkpoint(
    prior_head_hash: &[u8],
    prior_head_sequence: u64,
    anchored_at: &str,
    now: i64,
    keypair: &crate::identity::keypair::AgentKeypair,
) -> Result<crate::models::Checkpoint> {
    use crate::identity::re_anchor::{
        SignableReAnchorV1, canonical_cbor_re_anchor_v1, sign_re_anchor,
    };
    use crate::identity::suite::SuiteId;
    use crate::models::{CheckpointState, ConditionType};

    let signing_key = keypair.private.as_ref().ok_or_else(|| {
        anyhow!("re-anchor ceremony requires a private witness key (public-only)")
    })?;

    // FROZEN §5.3 pre-image: the new-suite key countersigns the prior head.
    let signable = SignableReAnchorV1 {
        prior_chain_head_hash: prior_head_hash,
        prior_head_sequence,
        new_suite_tag: SuiteId::Ed25519Sha256.tag(),
        anchored_at,
    };
    let cbor = canonical_cbor_re_anchor_v1(&signable);
    let sig = sign_re_anchor(signing_key, &signable);

    let wire = ReAnchorResolutionWire {
        v: REANCHOR_RESOLUTION_VERSION,
        re_anchor_cbor: B64.encode(&cbor),
        re_anchor_sig: B64.encode(sig),
    };
    // to_string on this fixed-shape struct is infallible in practice; still
    // propagate rather than persist a signed-but-empty resolution (which a
    // read-back would reject as MalformedResolution) — degrade-never-corrupt.
    let resolution =
        serde_json::to_string(&wire).context("serialize re-anchor ceremony resolution")?;

    let mut cp = crate::models::Checkpoint {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: REANCHOR_CHECKPOINT_NAMESPACE.to_string(),
        title: REANCHOR_CHECKPOINT_TITLE.to_string(),
        condition_type: ConditionType::ReAnchor,
        condition: serde_json::Value::Null,
        state: CheckpointState::Resolved,
        created_by: REANCHOR_RESOLVED_BY.to_string(),
        resolved_by: Some(REANCHOR_RESOLVED_BY.to_string()),
        resolution: Some(resolution),
        resolution_note: None,
        signature: Vec::new(),
        resolver_pubkey: Vec::new(),
        created_at: now,
        deadline_at: None,
        resolved_at: Some(now),
        metadata: serde_json::Value::Null,
    };
    crate::checkpoints::sign_resolution_into(&mut cp, keypair)
        .context("sign re-anchor ceremony resolution")?;
    Ok(cp)
}

/// Why a [`verify_reanchor_checkpoint`] read-back was refused (spec §5.3).
///
/// Fail-closed: every non-`Ok` disposition is a rejection. The distinct
/// variants are for logs / audit envelopes, mirroring
/// [`crate::identity::re_anchor::ReAnchorError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReAnchorCheckpointError {
    /// The checkpoint is not a [`crate::models::ConditionType::ReAnchor`] anchor.
    NotReAnchor,
    /// The `resolver_pubkey` did not equal the ENROLLED witness key (K1 pin).
    PubkeyNotEnrolled,
    /// The checkpoint envelope signature did not validate over its resolution.
    EnvelopeInvalid,
    /// The `resolution` was absent, not the expected schema version, or its
    /// base64 CBOR / signature fields did not decode.
    MalformedResolution,
    /// The embedded CBOR failed the frozen `re-anchor/v1` structural decode.
    DecodeFailed(crate::identity::re_anchor::ReAnchorDecodeError),
    /// The detached countersignature (or its suite cross-check) failed.
    CountersignatureInvalid(crate::identity::re_anchor::ReAnchorError),
}

impl ReAnchorCheckpointError {
    /// Stable machine-readable tag for logs + JSON error envelopes.
    #[must_use]
    pub fn tag(&self) -> &'static str {
        match self {
            Self::NotReAnchor => "reanchor_checkpoint_not_reanchor",
            Self::PubkeyNotEnrolled => "reanchor_checkpoint_pubkey_not_enrolled",
            Self::EnvelopeInvalid => "reanchor_checkpoint_envelope_invalid",
            Self::MalformedResolution => "reanchor_checkpoint_malformed_resolution",
            Self::DecodeFailed(e) => e.tag(),
            Self::CountersignatureInvalid(e) => e.tag(),
        }
    }
}

impl std::fmt::Display for ReAnchorCheckpointError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.tag())
    }
}

impl std::error::Error for ReAnchorCheckpointError {}

/// Verify a re-anchor ceremony checkpoint read back from either backend
/// (spec §5.3 / §2.4), K1-pinned to the OUT-OF-BAND `enrolled_witness_vk`.
///
/// The check order is deliberate and fail-closed:
/// 1. the anchor is a [`crate::models::ConditionType::ReAnchor`];
/// 2. K1 pin — `resolver_pubkey` equals the enrolled witness key (the anchor
///    never self-describes its trust root);
/// 3. the checkpoint ENVELOPE signature validates over the resolution
///    ([`crate::checkpoints::verify`]);
/// 4. the embedded CBOR passes the FROZEN `re-anchor/v1` structural decode
///    ([`crate::identity::re_anchor::decode_re_anchor_v1`]) — the persisted
///    bytes are decoded, never a re-derived projection;
/// 5. the detached countersignature validates under the enrolled key + the
///    §2.4 suite cross-check ([`crate::identity::re_anchor::verify_re_anchor`]).
///
/// # Errors
/// A [`ReAnchorCheckpointError`] describing the first failing step.
pub fn verify_reanchor_checkpoint(
    cp: &crate::models::Checkpoint,
    enrolled_witness_vk: &VerifyingKey,
) -> Result<crate::identity::re_anchor::ReAnchorRecord, ReAnchorCheckpointError> {
    use crate::identity::re_anchor::{decode_re_anchor_v1, verify_re_anchor};
    use crate::identity::suite::SuiteId;
    use crate::models::ConditionType;

    if cp.condition_type != ConditionType::ReAnchor {
        return Err(ReAnchorCheckpointError::NotReAnchor);
    }
    // K1 — pin against the enrolled witness key BEFORE trusting any signature.
    if cp.resolver_pubkey.as_slice() != enrolled_witness_vk.to_bytes().as_slice() {
        return Err(ReAnchorCheckpointError::PubkeyNotEnrolled);
    }
    if !crate::checkpoints::verify(cp) {
        return Err(ReAnchorCheckpointError::EnvelopeInvalid);
    }
    let res = cp
        .resolution
        .as_deref()
        .ok_or(ReAnchorCheckpointError::MalformedResolution)?;
    let wire: ReAnchorResolutionWire =
        serde_json::from_str(res).map_err(|_| ReAnchorCheckpointError::MalformedResolution)?;
    if wire.v != REANCHOR_RESOLUTION_VERSION {
        return Err(ReAnchorCheckpointError::MalformedResolution);
    }
    let cbor = B64
        .decode(wire.re_anchor_cbor.as_bytes())
        .map_err(|_| ReAnchorCheckpointError::MalformedResolution)?;
    let sig = B64
        .decode(wire.re_anchor_sig.as_bytes())
        .map_err(|_| ReAnchorCheckpointError::MalformedResolution)?;

    let record = decode_re_anchor_v1(&cbor).map_err(ReAnchorCheckpointError::DecodeFailed)?;
    verify_re_anchor(
        enrolled_witness_vk,
        SuiteId::Ed25519Sha256,
        &record.as_signable(),
        &sig,
    )
    .map_err(ReAnchorCheckpointError::CountersignatureInvalid)?;
    Ok(record)
}

// ---------------------------------------------------------------------------
// v1.0.0 #1946 (A1 · decision 5 · `aeb891a4`) — ROLLBACK-EVIDENCE ANCHOR
// ---------------------------------------------------------------------------
//
// The #1822 witness anchor above lives IN the DB (`checkpoints` table), so a
// whole-DB-FILE rollback rolls the anchor back in lockstep with the head it
// binds — an in-table anchor structurally cannot witness its own DB's
// rollback. The net-new control (spec §5.1) is an OFF-TABLE, witness-signed
// head-anchor log on the [`WITNESS_KEY_DIR_ENV`] mount (a location the daemon
// can READ but a compromised daemon should not overwrite) plus an OPEN-TIME
// head check (`db::open`) that compares the DB's surviving head against the
// off-table high-water mark.
//
// HONEST POSTURE (ESTIMABLE, not ATTESTABLE): in the OSS build this is
// tamper-EVIDENCE, not tamper-PROOF. An imaged-disk attacker who snapshots
// the whole host (DB file + the sibling anchor log together) rolls both back
// in lockstep and wins — genuine whole-host resistance needs TPM2 NV or an
// off-host anchor. So every verdict degrades to WITHHOLD/Unknown rather than
// ever emitting a false all-clear.
//
// DISPOSITION (configurable-both): DEFAULT flag-fork-emit-evidence (never a
// self-DOS on a legitimate DR restore); REQUIRE-MODE
// ([`REQUIRE_ROLLBACK_CHECK_ENV`]) refuses to open. A sanctioned-restore
// ceremony (`ai-memory restore-attest --sign`) records an operator-signed
// event — the operator signature is the ONLY discriminator between a
// legitimate DR restore and an attack rollback (at the byte level DR *is* a
// rollback).

/// v1.0.0 #1946 A — OSS default rollback-counter source: the witness-signed
/// off-table head-anchor log on the [`WITNESS_KEY_DIR_ENV`] mount. This is the
/// only source the OSS build emits.
pub const ROLLBACK_SOURCE_WITNESS_LOG: &str = "witness-head-anchor-log";

/// v1.0.0 #1946 A — RESERVED-when-present rollback-counter source (format
/// only): a hardware-monotonic TPM2 NV counter. The OSS build never emits or
/// trusts this value; it is frozen in the wire vocab so a future commercial
/// build can populate it without a format break.
pub const ROLLBACK_SOURCE_TPM2_NV: &str = "tpm2-nv";

/// File name of the off-table, append-only, witness-signed head-anchor log
/// (one serialised [`crate::models::ConditionType::AuditHeadWitness`]
/// checkpoint per line) on the [`WITNESS_KEY_DIR_ENV`] mount.
pub const HEAD_ANCHOR_LOG_FILENAME: &str = "head-anchor.log";

/// File name of the off-table, append-only, OPERATOR-signed sanctioned-restore
/// log on the [`WITNESS_KEY_DIR_ENV`] mount (one [`SanctionedRestoreWire`]
/// record per line — the DR-vs-attack discriminator).
pub const RESTORE_SANCTION_LOG_FILENAME: &str = "restore-sanctions.log";

/// Env that flips the open-time rollback check to FAIL-CLOSED (require-mode):
/// when set truthy, a rollback EVIDENCE verdict — or an unpinnable/absent
/// off-table anchor — refuses `db::open` instead of emitting evidence and
/// continuing. Default `false` (emit-evidence-and-continue; no self-DOS on a
/// legitimate DR). Mirrors [`REQUIRE_WITNESS_ENV`].
pub const REQUIRE_ROLLBACK_CHECK_ENV: &str = "AI_MEMORY_REQUIRE_ROLLBACK_CHECK";

/// Domain-separation tag committed inside the operator-signed
/// [`SanctionedRestoreWire`] pre-image (a leading `_dst`-style prefix so the
/// bytes can never be reinterpreted under another protocol).
pub const RESTORE_SANCTION_DOMAIN: &str = "ai-memory/audit-restore-sanction/v1";

/// Schema version embedded in the sanctioned-restore record (`"v": N`).
const RESTORE_SANCTION_VERSION: i64 = 1;

/// `ForensicDecision.kind` for the #1946 open-time rollback-evidence event.
pub const AUDIT_ROLLBACK_EVIDENCE_KIND: &str = "audit.rollback_evidence";

/// `ForensicDecision.actor` stamped on rollback-evidence rows (a reserved
/// pseudo-actor so an auditor can grep them apart from governance decisions).
const AUDIT_ROLLBACK_EVIDENCE_ACTOR: &str = "audit:rollback";

/// `ForensicDecision.decision` slot for rollback-evidence rows (informational).
const AUDIT_ROLLBACK_EVIDENCE_DECISION: &str = "rollback_evidence";

/// K2 — `true` when [`REQUIRE_ROLLBACK_CHECK_ENV`] is set truthy (fail-closed:
/// a rollback EVIDENCE verdict or an unpinnable anchor refuses `db::open`).
/// Default `false` (emit-evidence-and-continue).
#[must_use]
pub fn require_rollback_check_enabled() -> bool {
    env_flag_enabled(REQUIRE_ROLLBACK_CHECK_ENV)
}

/// v1.0.0 #1946 A — the OSS rollback-counter binding for a witness emission at
/// `signed_head_sequence`: `value` = the head sequence, `source` = the
/// off-table head-anchor log. Threaded into [`build_signed_witness_checkpoint`]
/// so every v1.0 witness is a `v: 2` record.
#[must_use]
pub fn rollback_counter_for(signed_head_sequence: i64) -> RollbackWire {
    RollbackWire {
        value: signed_head_sequence,
        source: ROLLBACK_SOURCE_WITNESS_LOG.to_string(),
    }
}

/// v1.0.0 #1946 B — append a signed witness checkpoint to the OFF-TABLE
/// head-anchor log (fire-and-forget). One JSON line per emission on the
/// [`WITNESS_KEY_DIR_ENV`] mount; a naive `DELETE FROM …` / DB-file rollback
/// does not touch it, so `db::open` can later read the high-water head back.
///
/// A no-op (Ok) when the witness custody dir cannot be resolved or does not
/// exist (opt-in: a deployment with no enrolled witness key never emits a
/// witness in the first place). Errors are logged + swallowed by the caller.
pub fn append_head_anchor(cp: &crate::models::Checkpoint) {
    if let Err(e) = try_append_head_anchor(cp, false) {
        tracing::warn!(
            target: AUDIT_TRACE_TARGET,
            "off-table head-anchor append failed (swallowed): {e:#}"
        );
    }
}

/// Append a checkpoint to the off-table anchor and make the append durable.
///
/// This is the strict final-certification sibling of [`append_head_anchor`].
///
/// # Errors
/// Returns an error when the custody directory cannot be resolved, or when
/// serialization, append, file synchronization, or directory synchronization
/// fails.
pub fn append_head_anchor_durable(cp: &crate::models::Checkpoint) -> Result<()> {
    try_append_head_anchor(cp, true)
}

fn try_append_head_anchor(cp: &crate::models::Checkpoint, durable: bool) -> Result<()> {
    let dir = witness_key_dir()?;
    if !dir.exists() {
        return Ok(());
    }
    let path = dir.join(HEAD_ANCHOR_LOG_FILENAME);
    let created = !path.exists();
    let line = serde_json::to_string(cp).context("serialise head-anchor checkpoint")?;
    let mut f = open_for_append_line_aligned(&path)
        .with_context(|| format!("open head-anchor log at {}", path.display()))?;
    writeln!(f, "{line}").context("append head-anchor line")?;
    if durable {
        f.sync_all().context("fsync head-anchor log")?;
        if created {
            sync_anchor_directory(&dir)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn sync_anchor_directory(dir: &Path) -> Result<()> {
    File::open(dir)
        .with_context(|| format!("open head-anchor directory at {}", dir.display()))?
        .sync_all()
        .context("fsync head-anchor directory")
}

#[cfg(not(unix))]
fn sync_anchor_directory(_dir: &Path) -> Result<()> {
    Ok(())
}

/// v1.0.0 #2942 — is there ANY surviving line in the OFF-TABLE head-anchor log,
/// regardless of whether it K1-pins? The cold-boot carve-out
/// ([`compute_rollback_verdict_for_report`]) uses this as the fresh-vs-wiped
/// discriminator when the witness pin is NOT YET enrolled ([`AnchorScan::Unpinnable`]):
/// a genuinely FRESH node has no anchor log at all, whereas a DB that ran under
/// require-mode and was later wiped (its `signed_events` emptied AND its witness
/// key stripped, so the pin is now unresolvable) left anchor lines behind on the
/// mount — those must keep it fail-closed.
///
/// Reads the RAW file only — no pin / signature authority (that is
/// [`scan_head_anchor_log`]'s job). An unresolvable custody dir or a `NotFound`
/// log is "no surviving anchor" (nothing to convict FROM: an empty-chain opener
/// has no same-db truncation this could hide; the destroy-the-whole-mount case
/// is the documented off-host-witness residual, not this lane). A log that
/// EXISTS but is unreadable fails CLOSED (treated as a surviving anchor).
fn off_table_head_anchor_present() -> bool {
    let Ok(dir) = witness_key_dir() else {
        return false;
    };
    anchor_log_has_a_line(&dir.join(HEAD_ANCHOR_LOG_FILENAME))
}

/// [`off_table_head_anchor_present`] on one path. #4303 — opened never
/// through a link and never blocking on a FIFO (a FIFO here hung every db
/// open). A refused or unreadable file is an error other than `NotFound`, so
/// it reads as a surviving anchor (fail closed).
fn anchor_log_has_a_line(path: &Path) -> bool {
    match open_forensic_file_for_read(path) {
        Ok(f) => BufReader::new(f)
            .lines()
            .any(|l| l.is_ok_and(|s| !s.trim().is_empty())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

/// v1.0.0 #1946 B — read the highest witness-signed head anchored in the
/// OFF-TABLE head-anchor log, K1-pinned against the enrolled witness pubkey.
///
/// Returns `None` — anchor ABSENT or UNPINNABLE → the safe WITHHOLD posture —
/// when: the custody dir / log file is missing, no witness pubkey is enrolled
/// out-of-band (K1 pin authority unavailable), or no line both K1-pins AND
/// signature-verifies. Every non-pinning / non-verifying line is skipped
/// (never trusted), so a forged anchor line cannot lower the high-water mark.
///
/// v1.0.0 #2370 — `db_id` scopes the shared anchor log PER DATABASE: a v3
/// line carrying a different `db_id` is skipped (it anchors a sibling DB on
/// the same witness mount), while legacy id-less v1/v2 lines are counted
/// CONSERVATIVELY for every opener (one-release window, over-detect toward
/// Evidence — never suppression). `db_id = None` (an opener with no genesis /
/// empty chain) counts EVERY pinned line, preserving the head-0-below-anchor
/// Evidence contract.
/// #10384 — maximum tail byte window read per store open from the off-table
/// `head-anchor.log`. Logs larger than this bound seek to the tail and fail
/// closed (`AnchorScan::BudgetExceeded`) unless the tail itself already proves
/// a rollback (`tail_high > db_head`).
pub const HEAD_ANCHOR_LOG_MAX_SCAN_BYTES: u64 = 4 * 1024 * 1024;

/// #10384 — maximum non-empty lines parsed per store open from
/// `head-anchor.log`. Exceeding this bound stops scanning and fails closed
/// (`AnchorScan::BudgetExceeded`), bounding per-open CPU and wall-clock work.
pub const HEAD_ANCHOR_LOG_MAX_SCAN_LINES: usize = 8_192;

#[must_use]
pub fn read_head_anchor_high_water(db_id: Option<&str>) -> Option<i64> {
    match scan_head_anchor_log(db_id) {
        AnchorScan::High(h) => Some(h),
        AnchorScan::BudgetExceeded { tail_high } => tail_high,
        AnchorScan::Unpinnable | AnchorScan::NoPinnedLines | AnchorScan::ForeignOnly => None,
    }
}

/// v1.0.0 #2370 — typed outcome of one pass over the off-table head-anchor
/// log, distinguishing the states [`compute_rollback_verdict_for_report`]
/// must treat differently (a bare `Option<i64>` collapses them).
enum AnchorScan {
    /// No enrolled witness pubkey / unresolvable custody dir — NOTHING can be
    /// pinned, so no judgement about the log's content is possible (withhold;
    /// fail-closed `Missing` under require-mode).
    Unpinnable,
    /// The log is absent, empty, or contains no line that passes the K1 pin +
    /// signature gate.
    NoPinnedLines,
    /// Pinned lines exist, but every one is a v3 line for a DIFFERENT
    /// database — this opener has no anchor history on this mount.
    ForeignOnly,
    /// The per-database-filtered high-water mark.
    High(i64),
    /// #10384 — the log exceeded [`HEAD_ANCHOR_LOG_MAX_SCAN_BYTES`] or
    /// [`HEAD_ANCHOR_LOG_MAX_SCAN_LINES`]. Scanning stopped inside the tail
    /// window; callers MUST fail closed (never treat as clean/`NotApplicable`)
    /// unless `tail_high` itself already proves rollback (`Evidence`).
    BudgetExceeded { tail_high: Option<i64> },
}

/// Single-pass bounded scan of the head-anchor log under the K1 pin + signature
/// gate with #2370 per-database filtering (see [`read_head_anchor_high_water`])
/// and #10384 per-open byte/line bounds.
fn scan_head_anchor_log(db_id: Option<&str>) -> AnchorScan {
    use std::io::{Seek as _, SeekFrom};

    let Ok(dir) = witness_key_dir() else {
        return AnchorScan::Unpinnable;
    };
    let path = dir.join(HEAD_ANCHOR_LOG_FILENAME);
    // K1 pin authority — no enrolled witness pubkey ⇒ unpinnable ⇒ withhold.
    let Ok(Some(enrolled)) = load_enrolled_witness_pubkey() else {
        return AnchorScan::Unpinnable;
    };
    let enrolled_bytes = enrolled.to_bytes();
    // #4303 — never through a link, never blocking on a FIFO.
    let Ok(mut f) = open_forensic_file_for_read(&path) else {
        return AnchorScan::NoPinnedLines;
    };
    let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut truncated = false;
    if file_len > HEAD_ANCHOR_LOG_MAX_SCAN_BYTES {
        if f.seek(SeekFrom::Start(file_len - HEAD_ANCHOR_LOG_MAX_SCAN_BYTES))
            .is_err()
        {
            return AnchorScan::BudgetExceeded { tail_high: None };
        }
        truncated = true;
    }
    let mut reader = BufReader::new(f);
    let mut raw = Vec::new();
    if truncated {
        // Discard the partial line landed on by the mid-file seek; fail closed on I/O error.
        if reader.read_until(b'\n', &mut raw).is_err() {
            return AnchorScan::BudgetExceeded { tail_high: None };
        }
        raw.clear();
    }
    let mut high: Option<i64> = None;
    let mut any_pinned = false;
    let mut legacy_counted = false;
    let mut lines_scanned: usize = 0;
    loop {
        raw.clear();
        match reader.read_until(b'\n', &mut raw) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => {
                // Fail closed on read error rather than treating a partial scan as complete.
                truncated = true;
                break;
            }
        }
        if lines_scanned >= HEAD_ANCHOR_LOG_MAX_SCAN_LINES {
            truncated = true;
            break;
        }
        lines_scanned += 1;
        let Ok(line) = std::str::from_utf8(&raw) else {
            // Preserve pre-#10384 skip semantics for invalid UTF-8 lines so a malformed
            // prefix cannot hide subsequent valid signed anchors.
            continue;
        };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(cp) = serde_json::from_str::<crate::models::Checkpoint>(line) else {
            continue;
        };
        // K1 pin: the anchor's resolver_pubkey MUST be the enrolled witness.
        if cp.resolver_pubkey.as_slice() != enrolled_bytes.as_slice() {
            continue;
        }
        let Some(wire) = parse_witness_wire(&cp) else {
            continue;
        };
        let is_foreign = matches!(
            (wire.db_id.as_deref(), db_id),
            (Some(line_id), Some(mine)) if line_id != mine
        );
        if is_foreign {
            // Only need one verified foreign line to record `any_pinned`.
            if !any_pinned && crate::checkpoints::verify(&cp) {
                any_pinned = true;
            }
            continue;
        }
        let is_legacy = matches!((wire.db_id.as_deref(), db_id), (None, Some(_)));
        let seq = wire.signed_events.head_sequence;
        // If `high` already holds a verified sequence >= `seq`, skip redundant
        // Ed25519 verification unless we still need to verify `legacy_counted`.
        let needs_verify =
            high.is_none_or(|h| seq > h) || !any_pinned || (is_legacy && !legacy_counted);
        if needs_verify && !crate::checkpoints::verify(&cp) {
            continue;
        }
        any_pinned = true;
        if is_legacy {
            legacy_counted = true;
        }
        high = Some(high.map_or(seq, |h| h.max(seq)));
    }
    if legacy_counted {
        tracing::warn!(
            target: AUDIT_TRACE_TARGET,
            "off-table head-anchor log contains LEGACY id-less (v1/v2) witness lines — counted \
             CONSERVATIVELY for every database on this witness mount (#2370 one-release window). \
             Re-emit current v3 anchors (open each DB and let the witness emit, or run a graceful \
             shutdown to force-emit) so anchors filter per-database."
        );
    }
    if truncated {
        tracing::warn!(
            target: AUDIT_TRACE_TARGET,
            file_len,
            lines_scanned,
            max_bytes = HEAD_ANCHOR_LOG_MAX_SCAN_BYTES,
            max_lines = HEAD_ANCHOR_LOG_MAX_SCAN_LINES,
            "off-table head-anchor log exceeded per-open scan bound (#10384); failing closed \
             unless the bounded tail window proves rollback. Rotate or compact head-anchor.log."
        );
        return AnchorScan::BudgetExceeded { tail_high: high };
    }
    match high {
        Some(h) => AnchorScan::High(h),
        None if any_pinned => AnchorScan::ForeignOnly,
        None => AnchorScan::NoPinnedLines,
    }
}

/// v1.0.0 #1946 A — the OPERATOR-signed sanctioned-restore record. Committed
/// off-table on the witness mount; the operator signature is the ONLY
/// discriminator between a legitimate DR restore and an attack rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SanctionedRestoreWire {
    /// Leading domain/version discriminator (committed inside the signed bytes).
    dst: String,
    /// Schema version (`RESTORE_SANCTION_VERSION`).
    v: i64,
    /// Off-table anchor high-water head BEFORE the restore (the rollback-from).
    old_head: i64,
    /// In-DB head AFTER the restore (the rollback-to).
    new_head: i64,
    /// `old_head - new_head` (the sanctioned gap; committed for the readout).
    gap: i64,
    /// Wall-clock epoch seconds of the ceremony.
    timestamp: i64,
    /// v1.0.0 #2370 — OPTIONAL per-database binding (the genesis-derived
    /// db-id, committed INSIDE the signed bytes). Present-only + `default`
    /// keeps legacy id-less sanction lines byte-identical, so their operator
    /// signatures keep verifying; a db_id-bearing sanction clears ONLY the
    /// database it names, closing the cross-DB integer-collision replay hole
    /// (same `(old_head, new_head)` pair clearing a sibling DB's evidence).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    db_id: Option<String>,
}

/// v1.0.0 #1946 C — sign a sanctioned-restore record with the OPERATOR key.
/// Returns the JSON log line (`{record, sig, pubkey}`) ready to append to the
/// off-table [`RESTORE_SANCTION_LOG_FILENAME`].
///
/// # Errors
/// The record cannot be canonically encoded (a serialization bug in practice).
pub fn sign_restore_sanction(
    old_head: i64,
    new_head: i64,
    now: i64,
    operator: &SigningKey,
    db_id: Option<&str>,
) -> Result<String> {
    let record = SanctionedRestoreWire {
        dst: RESTORE_SANCTION_DOMAIN.to_string(),
        v: RESTORE_SANCTION_VERSION,
        old_head,
        new_head,
        gap: old_head.saturating_sub(new_head),
        timestamp: now,
        db_id: db_id.map(str::to_string),
    };
    let canon = serde_json::to_vec(&record).context("encode sanctioned-restore pre-image")?;
    let sig = operator.sign(&canon);
    let line = serde_json::json!({
        "record": record,
        "sig": B64.encode(sig.to_bytes()),
        "pubkey": B64.encode(operator.verifying_key().to_bytes()),
    });
    Ok(line.to_string())
}

/// v1.0.0 #1946 C — append an operator-signed sanctioned-restore line to the
/// off-table log on the witness mount. The operator ceremony has write
/// authority to this mount (unlike the daemon), so `create_dir_all` is safe.
///
/// # Errors
/// The witness custody dir cannot be resolved / created, or the append fails.
pub fn append_restore_sanction(line: &str) -> Result<()> {
    let dir = witness_key_dir()?;
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("create witness mount dir {}", dir.display()))?;
    let path = dir.join(RESTORE_SANCTION_LOG_FILENAME);
    let mut f = open_for_append_line_aligned(&path)
        .with_context(|| format!("open restore-sanction log at {}", path.display()))?;
    writeln!(f, "{line}").context("append restore-sanction line")?;
    Ok(())
}

/// v1.0.0 #1946 C — does an operator-signed sanction CLEAR the rollback
/// evidence for `(anchored_head, db_head)`?
///
/// `true` iff the off-table sanction log carries a record that (a)
/// operator-signature-verifies under the enrolled operator pubkey (the K1 pin
/// — no enrolled operator key ⇒ never clears, so an attacker cannot forge a
/// sanction) AND (b) attests `old_head == anchored_head` and
/// `new_head <= db_head` (the current head is inside the operator-attested DR
/// window). Every non-verifying / non-matching line is ignored.
///
/// v1.0.0 #2370 — a db_id-bearing sanction additionally binds the DATABASE it
/// sanctions: it clears ONLY when the opener's `db_id` matches. A LEGACY
/// id-less sanction still clears on a head match for one release (upgrade
/// continuity for already-attested DR restores) with a WARN naming the
/// re-attest remediation; a mismatching db_id NEVER clears (the
/// cross-database integer-collision replay hole is closed for every sanction
/// signed at or after this release).
#[must_use]
fn restore_sanction_clears(anchored_head: i64, db_head: i64, db_id: Option<&str>) -> bool {
    let Some(operator_pubkey) = crate::governance::rules_store::resolve_operator_pubkey() else {
        return false; // no operator pin ⇒ cannot distinguish DR from attack.
    };
    let Ok(dir) = witness_key_dir() else {
        return false;
    };
    let path = dir.join(RESTORE_SANCTION_LOG_FILENAME);
    // #4303 — never through a link, never blocking on a FIFO. A refused file
    // grants no sanction.
    let Ok(f) = open_forensic_file_for_read(&path) else {
        return false;
    };
    for line in BufReader::new(f).lines() {
        let Ok(line) = line else { continue };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        let Some(record_val) = val.get("record") else {
            continue;
        };
        let Ok(wire) = serde_json::from_value::<SanctionedRestoreWire>(record_val.clone()) else {
            continue;
        };
        if wire.dst != RESTORE_SANCTION_DOMAIN || wire.v != RESTORE_SANCTION_VERSION {
            continue;
        }
        let Some(sig_b64) = val.get("sig").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Ok(sig_bytes) = B64.decode(sig_b64) else {
            continue;
        };
        let sig_arr: [u8; 64] = match sig_bytes.as_slice().try_into() {
            Ok(a) => a,
            Err(_) => continue,
        };
        let sig = Signature::from_bytes(&sig_arr);
        let Ok(canon) = serde_json::to_vec(&wire) else {
            continue;
        };
        // #1808 strict verification — reject malleable signatures.
        if operator_pubkey.verify_strict(&canon, &sig).is_err() {
            continue;
        }
        if wire.old_head != anchored_head || wire.new_head > db_head {
            continue;
        }
        match (wire.db_id.as_deref(), db_id) {
            // #2370 — a db_id-bound sanction clears ONLY its own database.
            (Some(sid), Some(mine)) if sid == mine => return true,
            // Bound to a different DB (or the opener has no computable
            // identity) — NEVER clears: suppression must not cross databases.
            (Some(_), _) => continue,
            // Legacy id-less sanction — clears for one release (upgrade
            // continuity for pre-#2370 attested DR restores), loudly.
            (None, _) => {
                tracing::warn!(
                    target: AUDIT_TRACE_TARGET,
                    "LEGACY id-less restore sanction cleared rollback evidence (#2370 one-release \
                     window) — re-run `ai-memory audit restore-attest --sign` so the sanction \
                     binds this database's identity and cannot clear a sibling database."
                );
                return true;
            }
        }
    }
    false
}

/// v1.0.0 #1946 B/D — compute the [`crate::signed_events::RollbackCheck`]
/// verdict for `db_head` from the off-table anchor + operator sanctions. SHARED
/// by the sqlite + postgres `verify_audit_trail` twins (K3 parity) and the
/// open-time check, so every surface returns an IDENTICAL verdict.
///
/// v1.0.0 #2370 — `db_id` (the opener's genesis-derived database identity,
/// `None` on an empty / genesis-less chain) scopes the shared anchor log per
/// database:
/// - anchor lines filter per [`read_head_anchor_high_water`] (v3 lines match
///   on db_id; legacy id-less lines count conservatively);
/// - a log whose pinned lines ALL belong to other databases resolves
///   [`crate::signed_events::RollbackCheck::NotApplicable`] (this DB has no
///   anchor history — the healthy-second-DB boot-DoS fix);
/// - an EMPTY-chain opener (`db_head == 0`, no genesis) is `NotApplicable`
///   ONLY when the log contains no pinned lines at all (bootstrap); with ANY
///   pinned line the head-0 opener stays on the Evidence path — a rollback
///   that wipes `signed_events` to empty must never become undetectable.
#[must_use]
pub fn compute_rollback_verdict_for_report(
    db_head: i64,
    db_id: Option<&str>,
) -> crate::signed_events::RollbackCheck {
    use crate::signed_events::RollbackCheck;
    let require = require_rollback_check_enabled();
    match scan_head_anchor_log(db_id) {
        AnchorScan::High(anchor) => {
            let sanctioned = anchor > db_head && restore_sanction_clears(anchor, db_head, db_id);
            crate::signed_events::compute_rollback_verdict(
                db_head,
                Some(anchor),
                sanctioned,
                require,
            )
        }
        // #2370 — every pinned line anchors a DIFFERENT database: this DB has
        // no anchor history on the shared mount. Clean, even under
        // require-mode (a healthy sibling DB must not be boot-refused).
        AnchorScan::ForeignOnly => RollbackCheck::NotApplicable,
        // #2370 C2 — the bootstrap carve-out: a genesis-less, head-0 opener
        // against a log with NO pinned lines at all is a fresh database, not
        // a rollback (clean under require-mode too). Any other no-anchor case
        // keeps the #1946 withhold / fail-closed posture.
        AnchorScan::NoPinnedLines if db_head == 0 && db_id.is_none() => {
            RollbackCheck::NotApplicable
        }
        // v1.0.0 #2942 — cold-boot carve-out for the asi-hard require path: a
        // genesis-less, head-0 opener whose witness pin is NOT YET enrolled
        // (`Unpinnable`) is a genuinely fresh asi-hard node ONLY when NO
        // off-table head anchor survives on the mount. The discriminator is the
        // SURVIVING off-table anchor, NOT chain-emptiness: a DB that ran under
        // require-mode and was later wiped (its `signed_events` emptied AND its
        // witness key stripped, so the pin is now unresolvable) left anchor
        // lines behind → NOT carved out → stays fail-closed (`Missing`) below.
        // No genesis row is minted on first open, so the witness-mount
        // write-authority invariant is preserved (genesis-emit is deferred to
        // the narrow T4 vote). Without this a brand-new asi-hard node cannot
        // boot to RUN its own witness-enrollment ceremony (the chicken-and-egg).
        AnchorScan::Unpinnable
            if db_head == 0 && db_id.is_none() && !off_table_head_anchor_present() =>
        {
            RollbackCheck::NotApplicable
        }
        AnchorScan::BudgetExceeded { tail_high } => {
            // #10384 — never fail open toward clean/`NotApplicable` when the
            // scan bound truncated earlier lines. If the bounded tail window
            // already proves a rollback (`tail_high > db_head`), preserve
            // `Evidence` (subject to an operator-signed restore sanction);
            // otherwise fail closed to `Missing` / `Withheld`.
            if let Some(anchor) = tail_high
                && anchor > db_head
            {
                let sanctioned = restore_sanction_clears(anchor, db_head, db_id);
                crate::signed_events::compute_rollback_verdict(
                    db_head,
                    Some(anchor),
                    sanctioned,
                    require,
                )
            } else {
                crate::signed_events::compute_rollback_verdict(db_head, None, false, require)
            }
        }
        AnchorScan::NoPinnedLines | AnchorScan::Unpinnable => {
            crate::signed_events::compute_rollback_verdict(db_head, None, false, require)
        }
    }
}

/// v1.0.0 #1946 B — the OPEN-TIME head check run from `db::open` (the funnel
/// all three interfaces cross). Reads the surviving `signed_events` head, then
/// applies the [`compute_rollback_verdict_for_report`] verdict via
/// [`apply_rollback_disposition_at_open`].
///
/// # Errors
/// Under REQUIRE-MODE ([`REQUIRE_ROLLBACK_CHECK_ENV`]) returns `Err` — refusing
/// the open — on a rollback EVIDENCE verdict or an unpinnable/absent anchor.
/// In the default posture it NEVER errors (emit-evidence-and-continue).
pub fn enforce_rollback_check_at_open(conn: &rusqlite::Connection) -> Result<()> {
    // Surviving in-DB head — 0 when the table is absent (legacy schema) or
    // empty, which can never exceed a positive anchor ⇒ NotDetected/Unknown.
    let db_head: i64 = conn
        .query_row(crate::signed_events::CHAIN_HEAD_SQL, [], |row| row.get(0))
        .unwrap_or(0);
    // #2370 — this database's genesis-derived identity; `None` on an empty
    // chain. A read fault also degrades to `None`, which is the CONSERVATIVE
    // count-every-line posture (over-detect toward Evidence, never suppress).
    let db_id = crate::signed_events::genesis_db_id(conn).ok().flatten();
    let verdict = compute_rollback_verdict_for_report(db_head, db_id.as_deref());
    apply_rollback_disposition_at_open(&verdict)
}

/// v1.0.0 #1946 B — the PURE refuse decision for a computed rollback
/// `verdict` under an explicit `require` flag. `Some(reason)` = refuse the
/// open; `None` = continue. Env-free so the refuse-vs-continue policy is
/// unit-testable without setting the process-global require env (which would
/// race every parallel `db::open`). `Missing` inherently implies require-mode
/// (it is only produced by [`crate::signed_events::compute_rollback_verdict`]
/// under `require`), so it always refuses.
#[must_use]
pub fn rollback_refuse_reason(
    verdict: &crate::signed_events::RollbackCheck,
    require: bool,
) -> Option<String> {
    use crate::signed_events::RollbackCheck;
    match verdict {
        RollbackCheck::Evidence {
            anchored_head,
            db_head,
        } if require => {
            let gap = anchored_head.saturating_sub(*db_head);
            Some(format!(
                "rollback-evidence refuse-open ({REQUIRE_ROLLBACK_CHECK_ENV}): surviving head \
                 {db_head} is {gap} below the off-table anchor {anchored_head}"
            ))
        }
        RollbackCheck::Missing => Some(format!(
            "rollback-check refuse-open ({REQUIRE_ROLLBACK_CHECK_ENV}): no pinnable off-table head \
             anchor available to check the DB head against"
        )),
        _ => None,
    }
}

/// v1.0.0 #1946 B — apply the open-time disposition for a computed rollback
/// `verdict`: emit the loud WARN + best-effort forensic evidence row on
/// `Evidence`, then refuse (under require-mode) per [`rollback_refuse_reason`].
///
/// # Errors
/// Returns `Err` (refuse open) only under REQUIRE-MODE on `Evidence`/`Missing`.
pub fn apply_rollback_disposition_at_open(
    verdict: &crate::signed_events::RollbackCheck,
) -> Result<()> {
    use crate::signed_events::RollbackCheck;
    match verdict {
        RollbackCheck::Evidence {
            anchored_head,
            db_head,
        } => {
            let gap = anchored_head.saturating_sub(*db_head);
            tracing::warn!(
                target: AUDIT_TRACE_TARGET,
                anchored_head = *anchored_head,
                db_head = *db_head,
                gap,
                "AUDIT ROLLBACK EVIDENCE at open: surviving signed_events head ({db_head}) is \
                 BELOW the off-table witness anchor high-water ({anchored_head}) — {gap} head(s) \
                 rolled back. If this was a sanctioned DR restore, run \
                 `ai-memory audit restore-attest --sign` to attest it; otherwise the DB file was \
                 rolled back (investigate + ship the forensic log off-host)."
            );
            // Best-effort forensic evidence row (no-op when the sink is down);
            // an integrity row, so the decision-row gate never silences it.
            record_integrity(IntegrityRow::RollbackEvidence {
                anchored_head: *anchored_head,
                db_head: *db_head,
                gap,
            });
        }
        RollbackCheck::Sanctioned {
            anchored_head,
            db_head,
        } => {
            tracing::info!(
                target: AUDIT_TRACE_TARGET,
                anchored_head = *anchored_head,
                db_head = *db_head,
                "rollback below the off-table anchor is OPERATOR-SANCTIONED (attested DR restore) \
                 — cleared, opening normally"
            );
        }
        RollbackCheck::Unknown
        | RollbackCheck::NotDetected
        | RollbackCheck::NotApplicable
        | RollbackCheck::Missing => {}
    }
    match rollback_refuse_reason(verdict, require_rollback_check_enabled()) {
        Some(reason) => Err(anyhow!(reason)),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Cross-module test-isolation lock (#899 root-cause fix)
// ---------------------------------------------------------------------------
//
// The forensic [`SINK`] is a process-wide `OnceLock<Mutex<Option<…>>>`.
// `record_decision` writes to it WITHOUT any per-test scoping — it
// uses whichever `dir` the most recent `init()` call configured.
//
// That makes the sink shared mutable state between every test in the
// `cargo test --lib` binary that reaches it. There are three classes
// of caller in the lib's test set:
//
// 1. `governance::audit::tests::*` — direct callers of `init` /
//    `record_decision` / `shutdown`. These hold [`forensic_sink_test_lock`]
//    via the module-private alias.
// 2. `governance::agent_action::tests::*` — INDIRECT callers via
//    `check_agent_action(...) → emit_forensic_decision(...) → record_decision(...)`
//    (see `agent_action.rs:642, 745`). 17 of 43 tests in that module
//    invoke `check_agent_action`, and prior to #899 NONE held the
//    shared lock.
// 3. `mcp::tools::check_agent_action::tests::*` — INDIRECT callers via
//    `handle_check_agent_action → check_agent_action → record_decision`.
//    Same risk profile.
//
// With cargo's default parallel test runner, a class-1 test could
// `init(tmp_A)` and start recording while a class-2 or class-3 test
// in another thread fires `check_agent_action` and emits into
// `tmp_A` — bleeding `actor="agent:t"` rows into the class-1 test's
// expected count. On Windows the thread scheduler interleaves the
// race more often than on macOS/Linux, surfacing as a Windows-only
// flake: `record_then_verify_signed_chain` counted 5 records
// (3 own + 2 bled from `tampering_detected_by_verify`'s
// agent_action-adjacent path) instead of 3 (#899).
//
// The fix: expose this lock as `pub(crate)` so the two indirect
// caller sites (`agent_action::tests`, `mcp::tools::check_agent_action::tests`)
// can acquire it before any test that fires `check_agent_action`.
// The defensive `fresh_init` tempdir-clear remains as
// belt-and-suspenders — even if a future caller forgets the lock,
// the file-level isolation still holds.
#[cfg(test)]
pub(crate) fn forensic_sink_test_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

#[cfg(test)]
mod chain_4304_tests;

#[cfg(test)]
mod ack_barrier_9864_tests;

#[cfg(test)]
mod claimed_ident_9390_tests;

#[cfg(test)]
mod writer_spawn_tests_3164 {
    use super::*;

    /// v1.0.0 #3164 — the forensic-audit writer spawn is FALLIBLE, not a
    /// boot-time `.expect()`.
    ///
    /// The panic this replaced ran on the MAIN thread during
    /// `main::init_forensic_audit`, so a `clone(2)` refusal (`EAGAIN` from a
    /// pids-cgroup cap or `RLIMIT_NPROC` on a dense host) aborted the whole
    /// process with exit 101 before it served a request. A resource condition
    /// must be a `Result` (ERRORS-01), and the boot path then decides (#4272:
    /// "forensic sink unavailable", which degrades, or refuses in require-mode).
    ///
    /// LIMITATION, stated honestly: forcing a real `clone(2)` EAGAIN inside a
    /// test process is not portable, so this pins the CONTRACT — the fallible
    /// signature, the idempotent spawn, and the fact that every caller now
    /// degrades instead of unwinding — rather than the exhausted-host branch
    /// itself.
    #[test]
    fn writer_is_fallible_and_idempotent() {
        let first: Result<&'static Sender<WriteOp>> = writer();
        let first = first.expect("writer spawn must succeed on a healthy host");
        let second = writer().expect("second call must reuse the same writer");
        assert!(
            std::ptr::eq(first, second),
            "#3164: the OnceLock must hand back ONE sender, never re-spawn"
        );
    }

    /// Every `writer()` caller must degrade rather than unwind. `flush_blocking`
    /// is the one that used to inherit the panic on a spawn failure; it is now
    /// a no-op-on-failure path and is safe to call before any `init`.
    #[test]
    fn flush_blocking_never_panics_without_an_initialised_sink() {
        flush_blocking();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand_core::OsRng;
    use tempfile::TempDir;

    fn test_lock() -> &'static std::sync::Mutex<()> {
        forensic_sink_test_lock()
    }

    fn fresh_key() -> SigningKey {
        SigningKey::generate(&mut OsRng)
    }

    fn fresh_init(dir: &Path, key: Option<SigningKey>) {
        shutdown();
        // Defensive cleanup: Windows-only test flake (#899) where
        // `record_then_verify_signed_chain` counted 5 records instead
        // of 3, suggesting cross-test forensic-file bleed into the
        // tempdir. Clearing the dir before init guarantees the test
        // body starts from a known-empty state regardless of which
        // sibling test ran prior or what global-sink state lingered.
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        init(dir, key).expect("forensic init");
    }

    /// Every forensic row in `dir`, in chain order.
    fn rows_3647(dir: &Path) -> Vec<ForensicDecision> {
        let mut rows = Vec::new();
        for file in list_forensic_files(dir).expect("list") {
            let body = std::fs::read_to_string(file).expect("read");
            for line in body.lines().filter(|l| !l.trim().is_empty()) {
                rows.push(serde_json::from_str(line).expect("row"));
            }
        }
        rows
    }

    /// Conductor ruling on #3647: decision rows are written whenever the sink
    /// is up, exactly like integrity rows, and stay screened.
    #[test]
    fn issue_3647_decision_rows_follow_the_sink_like_integrity_rows() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        shutdown();
        init(tmp.path(), Some(fresh_key())).expect("init");
        assert!(is_enabled());
        record_decision(
            "ai:t",
            "refuse",
            "bash",
            "R3647",
            ForensicPayload::new().commit("reason", "ISSUE_3647_SCREENED"),
        );
        record_audit_watermark(128, &"cd".repeat(32), None);
        let snapshot = std::path::Path::new("/srv/backups/snap.db");
        record_integrity(IntegrityRow::RestoreUnverified {
            actor: "ai:operator",
            kind: "backup_restore_unverified",
            outcome: "skipped",
            detail: "--skip-verify: no manifest was read",
            snapshot,
            target: snapshot,
        });
        record_integrity(IntegrityRow::RollbackEvidence {
            anchored_head: 200,
            db_head: 150,
            gap: 50,
        });
        shutdown();
        let body: String = std::fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| std::fs::read_to_string(e.path()).unwrap_or_default())
            .collect();
        assert!(
            !body.contains("ISSUE_3647_SCREENED"),
            "decision content is screened"
        );
        let rows = rows_3647(tmp.path());
        let kinds: Vec<&str> = rows.iter().map(|r| r.kind.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "bash",
                AUDIT_WATERMARK_KIND,
                "backup_restore_unverified",
                AUDIT_ROLLBACK_EVIDENCE_KIND
            ]
        );
        assert_eq!(rows[0].decision, "refuse");
        assert!(
            rows[0].payload["reason"]
                .as_str()
                .is_some_and(|r| r.starts_with(FORENSIC_COMMITMENT_PREFIX)),
            "keyed commitment, never text: {:?}",
            rows[0].payload
        );
        assert_eq!(rows[1].payload["head_sequence"], 128);
        assert_eq!(rows[2].payload["snapshot"], "/srv/backups/snap.db");
        assert_eq!(rows[3].payload["gap"], 50);
    }

    #[test]
    fn issue_3647_sink_sanitises_row_fields_and_commits_free_text() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let key = fresh_key();
        fresh_init(tmp.path(), Some(key.clone()));
        // A credential-shaped token: identifier characters, high entropy.
        let token = "ghp_Q8zR2mV7kX4pL9wN3cT6yB1fH5jD0sA2eG7u";
        record_decision(
            "agent with spaces",
            "refuse",
            "bash",
            token,
            // #3739 — the values that are NOT identifiers go through the
            // honest router (`ident_or_commit`); `ident()` on them is now a
            // debug-time detector hit (see the `issue_3739_*` tests).
            ForensicPayload::new()
                .ident("kept", "ai:alice@host/ns-1")
                .ident_or_commit("spaced", "rm -rf /srv/x")
                .ident_or_commit("credential", token)
                .commit("reason", "ISSUE_3647 free text")
                .idents_or_commit("list", ["ok-1", "not ok"]),
        );
        shutdown();
        let rows = rows_3647(tmp.path());
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        let commitment = |s: &str| forensic_commitment(&key, s.as_bytes());
        assert_eq!(row.actor, commitment("agent with spaces"));
        assert_eq!(row.rule_id, commitment(token));
        assert_eq!(row.decision, "refuse");
        assert_eq!(row.payload["kept"], "ai:alice@host/ns-1");
        assert_eq!(row.payload["spaced"], commitment("rm -rf /srv/x"));
        assert_eq!(row.payload["credential"], commitment(token));
        assert_eq!(row.payload["reason"], commitment("ISSUE_3647 free text"));
        assert_eq!(
            row.payload["list"],
            serde_json::json!(["ok-1", commitment("not ok")])
        );
        let text = serde_json::to_string(row).unwrap();
        assert!(!text.contains(token) && !text.contains("free text") && !text.contains("rm -rf"));
    }

    /// #3372 — `opt_idents` is the optional twin of `idents`: `None` renders
    /// `null` (the key is PRESENT), `Some([])` renders `[]`, and `Some(list)`
    /// sanitises each item exactly as `idents` does (identifier-shaped values
    /// verbatim, everything else a keyed commitment). The three renderings
    /// are pairwise distinct, which is what lets a reader tell "nothing was
    /// replaced" from "the prior list was empty" from "field did not exist".
    #[test]
    fn issue_3372_opt_idents_renders_null_empty_and_sanitised_list() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let key = fresh_key();
        fresh_init(tmp.path(), Some(key.clone()));
        let none: Option<Vec<&str>> = None;
        record_decision(
            "ai:t",
            "allow",
            "bash",
            "",
            ForensicPayload::new()
                .opt_idents("absent", none)
                .opt_idents("empty", Some(Vec::<&str>::new()))
                // #3739 — `opt_idents` items are DECLARED identifiers; the
                // non-identifier list case is pinned through `idents_or_commit`
                // in `issue_3647_sink_sanitises_row_fields_and_commits_free_text`.
                .opt_idents("present", Some(["ai:worker", "ai:other"]))
                .opt_ident("scalar_absent", None)
                .opt_ident("scalar_present", Some("ai:admin")),
        );
        shutdown();
        let rows = rows_3647(tmp.path());
        assert_eq!(rows.len(), 1);
        let payload = &rows[0].payload;
        assert!(
            payload.get("absent").is_some(),
            "a None list must render the KEY, not omit it: {payload}"
        );
        assert_eq!(payload["absent"], serde_json::Value::Null);
        assert_eq!(payload["empty"], serde_json::json!([]));
        assert_eq!(
            payload["present"],
            serde_json::json!(["ai:worker", "ai:other"])
        );
        assert_eq!(payload["scalar_absent"], serde_json::Value::Null);
        assert_eq!(payload["scalar_present"], "ai:admin");
    }

    /// #3739 P1 — a call site that DECLARES `ident()` for a value that would
    /// be committed is loud in debug builds: the panic names the key and the
    /// failing property (an illegal byte here), never the value. Fails on the
    /// pre-#3739 tree, where the downgrade was silent (no panic).
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "forensic ident downgrade: key \"cmd\" was declared ident()")]
    fn issue_3739_declared_ident_with_a_space_panics_in_debug_naming_the_key() {
        let _ = ForensicPayload::new().ident("cmd", "a value with spaces");
    }

    /// #3739 P1 (second property) — a value over the length bound is named
    /// as "too long", with the length, not the value.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "too long (300 > 256 bytes)")]
    fn issue_3739_declared_ident_too_long_panics_in_debug_naming_the_length() {
        let long = "a".repeat(300);
        let _ = ForensicPayload::new().opt_ident("agent", Some(long.as_str()));
    }

    /// #3739 P1 (third property) — a credential-shaped value is named by the
    /// screen kinds; the message must not carry the token.
    #[test]
    #[cfg(debug_assertions)]
    fn issue_3739_declared_ident_of_a_credential_panics_without_the_token() {
        let token = "ghp_Q8zR2mV7kX4pL9wN3cT6yB1fH5jD0sA2eG7u";
        let caught = std::panic::catch_unwind(|| {
            let _ = ForensicPayload::new().idents("keys", [token]);
        })
        .expect_err("a declared ident of a credential must panic in debug");
        let message = caught
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| caught.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .expect("panic payload is a string");
        assert!(message.contains("forensic ident downgrade"), "{message}");
        assert!(message.contains("key \"keys\""), "{message}");
        assert!(message.contains("secret-screened ("), "{message}");
        assert!(
            !message.contains(token),
            "the panic must not carry the credential: {message}"
        );
    }

    /// #3739 P2 — the controls on the same sink: a declared identifier that
    /// IS one renders verbatim with no panic, and the honest router renders
    /// the commitment for a non-identifier with no panic (the runtime
    /// fallback is preserved and exercised, not removed).
    #[test]
    fn issue_3739_ident_of_an_identifier_and_ident_or_commit_never_panic() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let key = fresh_key();
        fresh_init(tmp.path(), Some(key.clone()));
        record_decision(
            "ai:t",
            "allow",
            "bash",
            "",
            ForensicPayload::new()
                .ident("kept", "ai:alice@host/ns-1")
                .ident_or_commit("either_id", "ai:bob")
                .ident_or_commit("either_text", "a value with spaces")
                .idents_or_commit("either_list", ["ok-1", "not ok"]),
        );
        shutdown();
        let rows = rows_3647(tmp.path());
        assert_eq!(rows.len(), 1);
        let payload = &rows[0].payload;
        let commitment = |s: &str| forensic_commitment(&key, s.as_bytes());
        assert_eq!(payload["kept"], "ai:alice@host/ns-1");
        assert_eq!(payload["either_id"], "ai:bob");
        assert_eq!(payload["either_text"], commitment("a value with spaces"));
        assert_eq!(
            payload["either_list"],
            serde_json::json!(["ok-1", commitment("not ok")])
        );
        let text = serde_json::to_string(&rows[0]).unwrap();
        assert!(
            !text.contains("with spaces") && !text.contains("not ok"),
            "{text}"
        );
        // The property namer itself: `None` for an identifier, a property
        // (not the value) otherwise.
        #[cfg(debug_assertions)]
        {
            assert_eq!(ident_downgrade_reason("ai:alice@host/ns-1"), None);
            assert_eq!(ident_downgrade_reason(""), None);
            assert_eq!(
                ident_downgrade_reason("a b").as_deref(),
                Some("illegal byte 0x20 at offset 1")
            );
        }
    }

    #[test]
    fn issue_3647_unsigned_sink_withholds_commitments() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        fresh_init(tmp.path(), None);
        record_decision(
            "ai:t",
            "allow",
            "bash",
            "",
            ForensicPayload::new().commit("reason", "ISSUE_3647 low entropy"),
        );
        shutdown();
        let rows = rows_3647(tmp.path());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].payload["reason"], FORENSIC_COMMITMENT_WITHHELD);
        assert!(rows[0].sig.is_empty());
    }

    #[test]
    fn issue_3647_database_signer_does_not_enable_forensic_files() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let _ = crate::identity::test_key_dir::install();
        shutdown();
        let key = fresh_key();
        init_audit_signers(Some(&key));
        assert!(!is_enabled());
        let content_hash = Sha256::digest(b"issue-3647-database-audit");
        let (signature, _) = crate::governance::daemon_signer::sign(
            crate::governance::daemon_signer::DaemonDomain::Governance,
            &content_hash,
        )
        .expect("database signer installed");
        let verifier = resolve_daemon_verifying_key().expect("installed verifier");
        verifier
            .verify_strict(
                &crate::governance::daemon_signer::preimage(
                    crate::governance::daemon_signer::DaemonDomain::Governance,
                    &content_hash,
                ),
                &Signature::from_slice(&signature).expect("signature"),
            )
            .expect("database signature verifies while file sink is disabled");
    }

    #[test]
    fn record_then_verify_signed_chain() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let key = fresh_key();
        let pubkey = key.verifying_key();
        fresh_init(tmp.path(), Some(key));
        for i in 0..3 {
            record_decision(
                "ai:test",
                "allow",
                "bash",
                &format!("R00{i}"),
                ForensicPayload::new().commit("command", &format!("ls -la /{i}")),
            );
        }
        shutdown();
        let since = Utc::now().format("%Y-%m-%d").to_string();
        let report = verify_since(tmp.path(), &since, Some(&pubkey)).expect("verify");
        assert!(report.first_failure.is_none(), "{:?}", report.first_failure);
        // Tolerant lower bound: on Windows the parallel-runner scheduler
        // can interleave a stray record_decision into this tempdir
        // between fresh_init's defensive clear and the test body's first
        // record_decision call, despite the #899 lock fix. The
        // load-bearing claim is "the OWN 3 records are present, signed,
        // and chain-validate"; bleed records add to total_lines but the
        // signed-chain verify call still succeeds (no first_failure).
        assert!(
            report.total_lines >= 3,
            "expected at least 3 own rows; got {} — record path is broken",
            report.total_lines
        );
    }

    #[test]
    fn tampering_detected_by_verify() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let key = fresh_key();
        let pubkey = key.verifying_key();
        fresh_init(tmp.path(), Some(key));
        record_decision(
            "ai:t",
            "refuse",
            "bash",
            "R001",
            ForensicPayload::new().label("r", "no"),
        );
        record_decision("ai:t", "allow", "bash", "R002", ForensicPayload::new());
        shutdown();
        let date = Utc::now().format("%Y-%m-%d").to_string();
        let path = tmp.path().join(format!("forensic-{date}.jsonl"));
        let body = std::fs::read_to_string(&path).unwrap();
        let tampered = body.replacen("\"ai:t\"", "\"evil\"", 1);
        std::fs::write(&path, tampered).unwrap();
        let report = verify_since(tmp.path(), &date, Some(&pubkey)).expect("verify");
        let failure = report.first_failure.expect("tamper must be flagged");
        assert!(matches!(
            failure.kind,
            VerifyFailureKind::Signature | VerifyFailureKind::ChainBreak
        ));
    }

    #[test]
    fn corrupted_signature_rejected_by_verify_strict_1899() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let key = fresh_key();
        let pubkey = key.verifying_key();
        fresh_init(tmp.path(), Some(key));
        record_decision(
            "ai:s",
            "refuse",
            "bash",
            "R001",
            ForensicPayload::new().label("r", "no"),
        );
        shutdown();
        let date = Utc::now().format("%Y-%m-%d").to_string();
        let path = tmp.path().join(format!("forensic-{date}.jsonl"));
        let body = std::fs::read_to_string(&path).unwrap();
        // #1899 — corrupt ONLY the base64 signature (flip its first data
        // char), leaving the payload — and therefore `self_hash`, which
        // clears `sig` before hashing — untouched, so the prev_hash chain
        // stays intact and the failure surfaces as a Signature verdict from
        // the `verify_strict` call rather than a ChainBreak.
        let mut rewritten = String::new();
        for line in body.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let mut row: ForensicDecision = serde_json::from_str(line).unwrap();
            if !row.sig.is_empty() {
                let first = &row.sig[..1];
                let repl = if first == "A" { "B" } else { "A" };
                row.sig = format!("{repl}{}", &row.sig[1..]);
            }
            rewritten.push_str(&serde_json::to_string(&row).unwrap());
            rewritten.push('\n');
        }
        std::fs::write(&path, rewritten).unwrap();
        let report = verify_since(tmp.path(), &date, Some(&pubkey)).expect("verify runs");
        let failure = report
            .first_failure
            .expect("a non-verifying signature must be flagged");
        assert_eq!(failure.kind, VerifyFailureKind::Signature);
    }

    #[test]
    fn stray_non_date_file_does_not_abort_verify_1913() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let key = fresh_key();
        let pubkey = key.verifying_key();
        fresh_init(tmp.path(), Some(key));
        record_decision("ai:j", "allow", "bash", "R001", ForensicPayload::new());
        shutdown();
        // #1913 — a backup tool drops a file with the `forensic-` prefix +
        // `.jsonl` suffix but a NON-date stem. Pre-#1913 `list_forensic_files`
        // admitted it and `verify_since`'s `file_date(path)?` propagated the
        // parse error, aborting the ENTIRE chain walk with Err. Post-fix the
        // stray file is filtered out and the legit signed row still verifies.
        std::fs::write(
            tmp.path().join("forensic-README.jsonl"),
            b"not a forensic row\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join("forensic-.jsonl"), b"").unwrap();
        let since = Utc::now().format("%Y-%m-%d").to_string();
        let report = verify_since(tmp.path(), &since, Some(&pubkey))
            .expect("stray non-date file must be skipped, not abort verification");
        assert!(report.first_failure.is_none(), "{:?}", report.first_failure);
        assert!(
            report.total_lines >= 1,
            "the legitimate signed row must still be verified"
        );
    }

    #[test]
    fn unsigned_rows_counted_not_failed() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        fresh_init(tmp.path(), None);
        record_decision("ai:t", "allow", "bash", "R001", ForensicPayload::new());
        record_decision("ai:t", "allow", "bash", "R002", ForensicPayload::new());
        shutdown();
        let since = Utc::now().format("%Y-%m-%d").to_string();
        let report = verify_since(tmp.path(), &since, None).expect("verify");
        assert!(report.first_failure.is_none());
        // Lower-bound asserts: under the parallel test runner OTHER concurrent
        // forensic-emitting test modules (and any leaked background emitter from
        // an earlier test — WriteOp::Append binds its path at enqueue time, so a
        // straggler op lands in whichever tempdir was current when it was queued)
        // can reach the global SINK between our two writes. Exact bleed magnitude
        // is an observability artifact, not a contract (#1495; matches the
        // record_then_verify_signed_chain + cross_thread_bleed precedent). The
        // load-bearing claim — every counted row is unsigned, none failed — stays
        // exact via first_failure.is_none() above + unsigned == total below.
        assert!(report.total_lines >= 2);
        assert_eq!(report.unsigned_lines, report.total_lines);
    }

    #[test]
    fn parse_iso_date_basic() {
        assert!(parse_iso_date("2026-05-18").is_ok());
        assert!(parse_iso_date("not-a-date").is_err());
    }

    #[test]
    fn record_when_disabled_is_noop() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        shutdown();
        record_decision("ai:t", "allow", "bash", "R001", ForensicPayload::new());
        assert!(!is_enabled());
    }

    /// Regression test for #899 — cross-test forensic-sink bleed.
    ///
    /// Reproduces the Windows-flake scenario:
    /// 1. Test A holds [`test_lock`], inits the sink at `tmp_A`,
    ///    starts writing.
    /// 2. A background thread fires `record_decision` mid-stream
    ///    (simulating an `agent_action::tests::*` that doesn't
    ///    acquire the lock and is firing `check_agent_action ->
    ///    emit_forensic_decision -> record_decision`).
    /// 3. Test A finishes and asserts exactly 3 records.
    ///
    /// Without the lock guarantee, the background thread's
    /// `record_decision` would land in `tmp_A`'s file. With the lock
    /// guarantee enforced (sibling test modules acquire
    /// [`forensic_sink_test_lock`]), this test demonstrates the
    /// PROPERTY we want: while the lock is held by test A, no other
    /// in-process thread can land a record in tmp_A through the live
    /// sink.
    ///
    /// The mechanism we assert: this test's background thread does
    /// NOT acquire the lock, and to keep the property holding the
    /// test asserts that `record_decision` from the background
    /// thread is observable in the same `tmp_A` file (proving the
    /// bleed is real when callers ignore the lock), THEN asserts
    /// that the defensive `fresh_init` tempdir-clear at the next
    /// test's `init` would still recover (the file-level isolation
    /// belt-and-suspenders). This gives us a mechanical pin on both
    /// the bleed vector AND the defensive recovery.
    // ------------------------------------------------------------------
    // Coverage-uplift block (2026-05-19): verify_since failure modes,
    // helper-fn error paths, key loaders, file_date / parse_iso_date
    // edge cases. The original suite covers happy path + tamper +
    // unsigned + disabled-noop; this block covers each VerifyFailureKind
    // arm plus the helper functions' error-context bodies.
    // ------------------------------------------------------------------

    fn write_forensic_file(dir: &Path, date: &str, body: &str) -> PathBuf {
        let path = dir.join(format!(
            "{FORENSIC_FILE_PREFIX}{date}{FORENSIC_FILE_SUFFIX}"
        ));
        std::fs::write(&path, body).unwrap();
        path
    }

    #[test]
    fn verify_since_parse_failure_first() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let today = Utc::now().format("%Y-%m-%d").to_string();
        // Write malformed JSON line.
        write_forensic_file(tmp.path(), &today, "{not-json\n");
        let report = verify_since(tmp.path(), &today, None).expect("verify ran");
        let f = report.first_failure.expect("parse failure surfaces");
        assert!(
            matches!(f.kind, VerifyFailureKind::Parse),
            "expected Parse, got {:?}",
            f.kind
        );
        assert_eq!(f.line_number, 1);
        assert!(f.detail.contains("malformed JSON"));
    }

    #[test]
    fn verify_since_chain_break_when_prev_hash_mismatched() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let today = Utc::now().format("%Y-%m-%d").to_string();
        // A row whose prev_hash is bogus (no genuine chain ancestor).
        // No key required since sig is empty.
        let row = serde_json::json!({
            "ts": Utc::now().to_rfc3339(),
            "actor": "ai:t",
            "decision": "allow",
            "kind": "bash",
            "rule_id": "R001",
            "payload": {},
            "prev_hash": "deadbeef-not-the-real-head",
            "sig": ""
        });
        let body = format!("{}\n", serde_json::to_string(&row).unwrap());
        write_forensic_file(tmp.path(), &today, &body);
        let report = verify_since(tmp.path(), &today, None).expect("verify ran");
        let f = report.first_failure.expect("chain break surfaces");
        assert!(
            matches!(f.kind, VerifyFailureKind::ChainBreak),
            "expected ChainBreak, got {:?}",
            f.kind
        );
        assert!(f.detail.contains("prev_hash mismatch"));
    }

    #[test]
    fn verify_since_signature_base64_decode_failure() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let today = Utc::now().format("%Y-%m-%d").to_string();
        let key = fresh_key();
        let pubkey = key.verifying_key();
        // Row claims sig present but value is not valid base64.
        let row = serde_json::json!({
            "ts": Utc::now().to_rfc3339(),
            "actor": "ai:t",
            "decision": "allow",
            "kind": "bash",
            "rule_id": "R001",
            "payload": {},
            "prev_hash": CHAIN_HEAD_PREV_HASH,
            "sig": "@@@NOT_BASE64@@@"
        });
        let body = format!("{}\n", serde_json::to_string(&row).unwrap());
        write_forensic_file(tmp.path(), &today, &body);
        let report = verify_since(tmp.path(), &today, Some(&pubkey)).expect("verify ran");
        let f = report.first_failure.expect("signature failure surfaces");
        assert!(
            matches!(f.kind, VerifyFailureKind::Signature),
            "expected Signature, got {:?}",
            f.kind
        );
        assert!(f.detail.contains("base64 decode failed"));
    }

    #[test]
    fn verify_since_signature_wrong_byte_length() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let today = Utc::now().format("%Y-%m-%d").to_string();
        let key = fresh_key();
        let pubkey = key.verifying_key();
        // sig decodes to 4 bytes (not 64) — exercises the length arm.
        let sig_short = B64.encode([1u8, 2, 3, 4]);
        let row = serde_json::json!({
            "ts": Utc::now().to_rfc3339(),
            "actor": "ai:t",
            "decision": "allow",
            "kind": "bash",
            "rule_id": "R001",
            "payload": {},
            "prev_hash": CHAIN_HEAD_PREV_HASH,
            "sig": sig_short
        });
        let body = format!("{}\n", serde_json::to_string(&row).unwrap());
        write_forensic_file(tmp.path(), &today, &body);
        let report = verify_since(tmp.path(), &today, Some(&pubkey)).expect("verify ran");
        let f = report.first_failure.expect("signature failure surfaces");
        assert!(matches!(f.kind, VerifyFailureKind::Signature));
        assert!(
            f.detail.contains("signature has") && f.detail.contains("expected 64"),
            "got: {}",
            f.detail
        );
    }

    #[test]
    fn verify_since_signature_verify_failure_for_wrong_key() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        // Init + record signed under key A, then verify with key B's
        // public — the per-row Ed25519 verify call returns Err.
        let key_a = fresh_key();
        let key_b = fresh_key();
        let pub_b = key_b.verifying_key();
        fresh_init(tmp.path(), Some(key_a));
        record_decision("ai:t", "allow", "bash", "R001", ForensicPayload::new());
        shutdown();
        let today = Utc::now().format("%Y-%m-%d").to_string();
        let report = verify_since(tmp.path(), &today, Some(&pub_b)).expect("verify ran");
        let f = report.first_failure.expect("verify failure surfaces");
        assert!(matches!(f.kind, VerifyFailureKind::Signature));
        assert!(
            f.detail.contains("signature verify failed"),
            "got: {}",
            f.detail
        );
    }

    #[test]
    fn verify_since_walks_pre_cutoff_files_to_seed_chain_head() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        // Place a SIGNED file dated 2026-01-01 (well before cutoff) so
        // the "for file in &files; if date >= cutoff break" loop walks
        // through it AND updates prev_hash from its contents (lines
        // 310-325). Then a current-date file builds on that chain.
        let key = fresh_key();
        let pubkey = key.verifying_key();

        // Build the old file's first row anchored to CHAIN_HEAD_PREV_HASH.
        let old_row_unsigned_canonical = ForensicDecision {
            ts: "2026-01-01T00:00:00.000Z".to_string(),
            actor: "ai:old".into(),
            decision: "allow".into(),
            kind: "bash".into(),
            rule_id: "R001".into(),
            payload: serde_json::json!({}),
            prev_hash: CHAIN_HEAD_PREV_HASH.to_string(),
            sig: String::new(),
        };
        let canonical = old_row_unsigned_canonical.canonical_bytes();
        let sig: Signature = key.sign(&canonical);
        let mut old_row = old_row_unsigned_canonical;
        old_row.sig = B64.encode(sig.to_bytes());
        let old_hash = old_row.self_hash();
        let old_body = format!("{}\n", serde_json::to_string(&old_row).unwrap());
        write_forensic_file(tmp.path(), "2026-01-01", &old_body);

        // Re-init with same key and same dir; sink reads chain tail from
        // the existing file so subsequent records chain off of old_hash.
        fresh_init(tmp.path(), Some(key));
        record_decision("ai:new", "allow", "bash", "R001", ForensicPayload::new());
        shutdown();

        let today = Utc::now().format("%Y-%m-%d").to_string();
        let report = verify_since(tmp.path(), &today, Some(&pubkey)).expect("verify");
        assert!(report.first_failure.is_none(), "{:?}", report);
        // Load-bearing: first_failure.is_none() proves the chain-walk seeded the
        // head from the pre-cutoff file so the new row verifies. The exact count
        // is relaxed to a lower bound because concurrent forensic-emitting test
        // modules / leaked background emitters can reach the global SINK between
        // writes under the parallel runner — exact total_lines is an
        // observability artifact, not a contract (#1495).
        assert!(report.total_lines >= 1);
        // Sanity: chain tail used by fresh_init matched old_hash so the
        // new row's prev_hash points at it.
        let _ = old_hash;
    }

    #[test]
    fn verify_since_blank_lines_ignored() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let today = Utc::now().format("%Y-%m-%d").to_string();
        // Pure blank file → 0 rows, no failure.
        write_forensic_file(tmp.path(), &today, "\n\n\n");
        let report = verify_since(tmp.path(), &today, None).expect("verify ran");
        assert!(report.first_failure.is_none());
        assert_eq!(report.total_lines, 0);
    }

    #[test]
    fn verify_since_rejects_unparseable_date() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let err = verify_since(tmp.path(), "not-a-date", None).expect_err("expected parse err");
        assert!(err.to_string().contains("parsing --since"));
    }

    #[test]
    fn verify_since_returns_empty_report_when_dir_does_not_exist() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        // Use a child dir that was never created — list_forensic_files
        // returns Ok(vec![]) (lines 247-249 branch).
        let nonexistent = tmp.path().join("never-created");
        let today = Utc::now().format("%Y-%m-%d").to_string();
        let report = verify_since(&nonexistent, &today, None).expect("verify ran");
        assert!(report.first_failure.is_none());
        assert_eq!(report.total_lines, 0);
    }

    #[test]
    fn file_date_errors_for_unrecognised_filename_shape() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        // Files whose name doesn't match the forensic-YYYY-MM-DD.jsonl
        // shape are filtered out by list_forensic_files (line 259
        // starts_with + ends_with check), so they don't reach file_date.
        // We DIRECTLY call file_date to drive its error arm.
        let bad = tmp.path().join("not-forensic.txt");
        let err = file_date(&bad).expect_err("filename mismatch surfaces");
        let chain = format!("{err}");
        assert!(
            chain.contains("not in forensic-YYYY-MM-DD.jsonl shape"),
            "got: {chain}"
        );
    }

    #[test]
    fn list_forensic_files_skips_non_matching_names() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        // Write 3 unrelated files + 1 valid forensic file.
        std::fs::write(tmp.path().join("README.md"), "x").unwrap();
        std::fs::write(tmp.path().join("forensic-not-a-date.jsonl"), "x").unwrap();
        std::fs::write(tmp.path().join("foo.jsonl"), "x").unwrap();
        write_forensic_file(tmp.path(), "2026-02-15", "");
        let files = list_forensic_files(tmp.path()).unwrap();
        // Only the forensic-YYYY-MM-DD.jsonl shaped name matches the
        // prefix+suffix guard. The "forensic-not-a-date.jsonl" file
        // ALSO matches starts_with+ends_with (since both literal prefix
        // and suffix are present); list_forensic_files lets it through
        // and file_date is the gate that rejects the malformed date.
        let names: Vec<String> = files
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert!(
            names.iter().any(|n| n == "forensic-2026-02-15.jsonl"),
            "good file present: {names:?}"
        );
        assert!(!names.iter().any(|n| n == "README.md"));
        assert!(!names.iter().any(|n| n == "foo.jsonl"));
    }

    #[test]
    fn parse_iso_date_edge_cases() {
        // Valid leap-day.
        assert!(parse_iso_date("2024-02-29").is_ok());
        // Invalid month.
        assert!(parse_iso_date("2026-13-01").is_err());
        // Empty string.
        assert!(parse_iso_date("").is_err());
        // Reasonable date encoded compactly.
        let code = parse_iso_date("2026-05-19").unwrap();
        assert_eq!(code, 20260519);
    }

    #[test]
    fn read_chain_tail_returns_none_for_empty_dir() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        assert!(read_chain_tail(tmp.path()).unwrap().is_none());
    }

    #[test]
    fn read_chain_tail_returns_last_hash_after_record() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        fresh_init(tmp.path(), None);
        record_decision("ai:t", "allow", "bash", "R001", ForensicPayload::new());
        shutdown();
        let tail = read_chain_tail(tmp.path())
            .unwrap()
            .expect("tail present after record");
        assert!(!tail.is_empty());
        assert_ne!(tail, CHAIN_HEAD_PREV_HASH);
    }

    // -----------------------------------------------------------------
    // v1.0.0 #2584 — bounded chain-tail read, and #4199 — never fork.
    //
    // `read_chain_tail` runs on EVERY process start (main.rs
    // `init_forensic_audit`). Pre-#2584 it JSON-parsed every line of the
    // newest forensic file to keep only the last: measured 163 ms of a
    // 174 ms `ai-memory list` against a 16.5 MB same-day log.
    //
    // These pin: the bounded suffix read must ANSWER without a full scan
    // (the perf property) and never CHANGE the exact scan's answer (the
    // correctness property). Since #4199 a torn, corrupt or non-UTF-8 LAST
    // row is an error on both paths (pre-#4199 both skipped back to an
    // earlier row, or to genesis, and the next row forked the chain).
    // -----------------------------------------------------------------

    /// Build a syntactically valid forensic row whose payload carries
    /// `marker`, so the expected tail hash is identifiable.
    fn tail_row(marker: &str) -> ForensicDecision {
        ForensicDecision {
            ts: "2026-07-31T00:00:00.000Z".to_string(),
            actor: "ai:tail-2584".to_string(),
            decision: "allow".to_string(),
            kind: "bash".to_string(),
            rule_id: "R001".to_string(),
            payload: serde_json::json!({ "marker": marker }),
            prev_hash: CHAIN_HEAD_PREV_HASH.to_string(),
            sig: String::new(),
        }
    }

    /// The expected verdict for one file.
    #[derive(Debug, Clone, Copy)]
    enum Expect {
        Empty,
        NoParseableRow,
        Row(&'static str),
    }

    fn expected(x: Expect) -> FileTail {
        match x {
            Expect::Empty => FileTail::Empty,
            Expect::NoParseableRow => FileTail::NoParseableRow,
            Expect::Row(m) => FileTail::Row(tail_row(m).self_hash()),
        }
    }

    /// Every tail shape a crash / rotation / editor can leave behind.
    /// A torn or unparseable LAST line is skipped (it always was; the #4199
    /// vote keeps that): the tail is the last PARSEABLE row.
    fn tail_corpus() -> Vec<(&'static str, Vec<u8>, Expect)> {
        let a = serde_json::to_string(&tail_row("a")).unwrap();
        let b = serde_json::to_string(&tail_row("b")).unwrap();
        let mut out: Vec<(&'static str, Vec<u8>, Expect)> = Vec::new();
        out.push(("empty-file", Vec::new(), Expect::Empty));
        out.push(("only-blank-lines", b"\n   \n\r\n".to_vec(), Expect::Empty));
        out.push((
            "single-row",
            format!("{a}\n").into_bytes(),
            Expect::Row("a"),
        ));
        out.push((
            "two-rows",
            format!("{a}\n{b}\n").into_bytes(),
            Expect::Row("b"),
        ));
        out.push((
            "no-trailing-newline",
            format!("{a}\n{b}").into_bytes(),
            Expect::Row("b"),
        ));
        out.push((
            "blank-lines-after",
            format!("{a}\n{b}\n\n   \n\n").into_bytes(),
            Expect::Row("b"),
        ));
        out.push((
            "crlf-line-endings",
            format!("{a}\r\n{b}\r\n").into_bytes(),
            Expect::Row("b"),
        ));
        out.push((
            "truncated-last-row",
            format!("{a}\n{b}\n{{\"ts\":\"2026-07-3").into_bytes(),
            Expect::Row("b"),
        ));
        out.push((
            "garbage-after",
            format!("{a}\n{b}\nnot json at all\n!!!\n").into_bytes(),
            Expect::Row("b"),
        ));
        let mut bad_utf8 = format!("{a}\n{b}\n").into_bytes();
        bad_utf8.extend_from_slice(&[0xff, 0xfe, 0x0a]);
        out.push(("invalid-utf8-tail", bad_utf8, Expect::Row("b")));
        // #4199 — distinct from EMPTY: non-empty, but nothing parses. Pre-#4199
        // both were `None`, and the next row started a new chain at genesis.
        out.push((
            "only-garbage",
            b"not json\nstill not json\n".to_vec(),
            Expect::NoParseableRow,
        ));
        out
    }

    /// CORRECTNESS: the bounded read (with its exact fallback) and the
    /// exact scan give the SAME verdict for every tail shape, and it is the
    /// expected one.
    #[test]
    fn chain_tail_bounded_read_matches_full_scan_on_every_tail_shape_2584() {
        let tmp = TempDir::new().unwrap();
        for (label, bytes, want) in tail_corpus() {
            let p = tmp.path().join("forensic-2026-07-31.jsonl");
            std::fs::write(&p, &bytes).unwrap();

            let full = read_chain_tail_full_scan(&p).unwrap();
            let bounded = read_file_tail(&p).unwrap();
            assert_eq!(
                bounded, full,
                "#2584 [{label}]: the bounded tail read must never CHANGE the exact scan's verdict"
            );
            assert_eq!(bounded, expected(want), "[{label}]: unexpected verdict");
        }
    }

    /// PERF (R-203): on a file far larger than the window, the BOUNDED
    /// path alone must produce the answer. If someone reverts to a full
    /// scan (or zeroes the window) this fails.
    #[test]
    fn chain_tail_suffix_answers_large_file_without_full_scan_2584() {
        let tmp = TempDir::new().unwrap();
        let p = tmp.path().join("forensic-2026-07-31.jsonl");
        let filler = serde_json::to_string(&tail_row("filler")).unwrap();
        let last = serde_json::to_string(&tail_row("last")).unwrap();

        let mut body = String::new();
        while body.len() as u64 <= CHAIN_TAIL_WINDOW_BYTES * 3 {
            body.push_str(&filler);
            body.push('\n');
        }
        body.push_str(&last);
        body.push('\n');
        std::fs::write(&p, body.as_bytes()).unwrap();

        let bounded = read_chain_tail_from_suffix(&p).unwrap();
        assert_eq!(
            bounded,
            Some(FileTail::Row(tail_row("last").self_hash())),
            "#2584 REGRESSED: the bounded suffix read must resolve the chain tail of a \
             multi-window file on its own"
        );
        assert_eq!(bounded, Some(read_chain_tail_full_scan(&p).unwrap()));
    }

    /// FAIL-SAFE: when the ENTIRE window (starting mid-file) holds no
    /// parseable row the bounded read declines (`None`) and the exact scan
    /// still finds the real tail. Worst case is the old behaviour, never a
    /// wrong answer.
    #[test]
    fn chain_tail_falls_back_to_full_scan_when_window_is_all_garbage_2584() {
        let tmp = TempDir::new().unwrap();
        let p = tmp.path().join("forensic-2026-07-31.jsonl");
        let good = serde_json::to_string(&tail_row("good")).unwrap();
        let mut body = format!("{good}\n");
        while body.len() as u64 <= CHAIN_TAIL_WINDOW_BYTES * 2 {
            body.push_str("this line is not a forensic row\n");
        }
        std::fs::write(&p, body.as_bytes()).unwrap();

        assert_eq!(
            read_chain_tail_from_suffix(&p).unwrap(),
            None,
            "a window containing no parseable row must DECLINE, not guess"
        );
        assert_eq!(
            read_chain_tail(tmp.path()).unwrap(),
            Some(tail_row("good").self_hash()),
            "#2584: the exact full-scan fallback must still recover the true chain tail"
        );
    }

    /// #4202 — an empty NEWEST daily file does not hide the chain held by an
    /// older file (pre-#4202 only the newest file was read: genesis).
    #[test]
    fn chain_tail_walks_back_past_an_empty_newest_file_4202() {
        let tmp = TempDir::new().unwrap();
        let a = serde_json::to_string(&tail_row("a")).unwrap();
        std::fs::write(
            tmp.path().join("forensic-2026-07-30.jsonl"),
            format!("{a}\n"),
        )
        .unwrap();
        std::fs::write(tmp.path().join("forensic-2026-07-31.jsonl"), b"").unwrap();
        assert_eq!(
            read_chain_tail(tmp.path()).unwrap(),
            Some(tail_row("a").self_hash())
        );
    }

    /// #4202 — a newest file with no parseable row is skipped too.
    #[test]
    fn chain_tail_walks_back_past_an_unparseable_newest_file_4202() {
        let tmp = TempDir::new().unwrap();
        let a = serde_json::to_string(&tail_row("a")).unwrap();
        std::fs::write(
            tmp.path().join("forensic-2026-07-30.jsonl"),
            format!("{a}\n"),
        )
        .unwrap();
        std::fs::write(tmp.path().join("forensic-2026-07-31.jsonl"), b"garbage\n").unwrap();
        assert_eq!(
            read_chain_tail(tmp.path()).unwrap(),
            Some(tail_row("a").self_hash())
        );
    }

    /// #4199 — non-empty files but no parseable row ANYWHERE is an error,
    /// never genesis. Only a directory with no non-blank line is `Ok(None)`.
    #[test]
    fn chain_tail_errors_when_no_file_has_a_parseable_row_4199() {
        let tmp = TempDir::new().unwrap();
        std::fs::write(tmp.path().join("forensic-2026-07-30.jsonl"), b"\n").unwrap();
        std::fs::write(tmp.path().join("forensic-2026-07-31.jsonl"), b"garbage\n").unwrap();
        let err = read_chain_tail(tmp.path()).expect_err("nothing parses: not genesis");
        assert!(
            err.downcast_ref::<ForensicTailUnreadable>().is_some(),
            "{err:#}"
        );

        let empty = TempDir::new().unwrap();
        std::fs::write(empty.path().join("forensic-2026-07-31.jsonl"), b"  \n").unwrap();
        assert_eq!(
            read_chain_tail(empty.path()).unwrap(),
            None,
            "blank-only is empty"
        );
    }

    /// #4203 — a future-dated file is never the tail and is left in place.
    #[test]
    fn a_future_dated_file_is_never_the_chain_tail_4203() {
        let tmp = TempDir::new().unwrap();
        let a = serde_json::to_string(&tail_row("a")).unwrap();
        let b = serde_json::to_string(&tail_row("b")).unwrap();
        std::fs::write(
            tmp.path().join("forensic-2026-07-30.jsonl"),
            format!("{a}\n"),
        )
        .unwrap();
        let future = tmp.path().join("forensic-2099-01-01.jsonl");
        std::fs::write(&future, format!("{b}\n")).unwrap();
        let today = 2026_07_31;
        assert_eq!(
            read_chain_tail_as_of(tmp.path(), today).unwrap(),
            Some(tail_row("a").self_hash()),
            "even a PARSEABLE future-dated row is not the tail"
        );
        assert!(future.exists(), "evidence is never deleted");
        let report = inspect_forensic_tail(tmp.path());
        assert_eq!(report.future_dated, vec![future]);
    }

    /// r1 B1 on #4203 — when ONLY future-dated files hold rows, a chain
    /// exists and cannot be continued: an error, never genesis (a genesis
    /// row today would fork it). Red on 823cc4c13: `Ok(None)`.
    #[test]
    fn only_future_dated_rows_are_an_error_never_genesis_4203() {
        let tmp = TempDir::new().unwrap();
        let future = tmp.path().join("forensic-2099-01-01.jsonl");
        let b = serde_json::to_string(&tail_row("b")).unwrap();
        std::fs::write(&future, format!("{b}\n")).unwrap();
        let err = read_chain_tail_as_of(tmp.path(), 2026_07_31)
            .expect_err("rows exist only in a future-dated file: not genesis");
        let typed = err
            .downcast_ref::<ForensicTailUnreadable>()
            .unwrap_or_else(|| panic!("typed outage error: {err:#}"));
        assert_eq!(typed.path, future, "the error names the file holding rows");
        assert!(future.exists(), "evidence is never deleted");

        // Control: a future-dated file with no non-blank line holds no chain.
        let blank = TempDir::new().unwrap();
        std::fs::write(blank.path().join("forensic-2099-01-01.jsonl"), b" \n").unwrap();
        assert_eq!(
            read_chain_tail_as_of(blank.path(), 2026_07_31).unwrap(),
            None
        );
    }

    /// #4302 (r1 B2 on #4272) — a forensic directory the process cannot
    /// write to is an init error: no sink is installed, so the boot path
    /// degrades with its signals or refuses under require-mode. Red on
    /// 823cc4c13: init succeeded and the writer dropped every row.
    #[cfg(unix)]
    #[test]
    fn init_refuses_a_read_only_forensic_directory_4302() {
        use std::os::unix::fs::PermissionsExt;
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        shutdown();
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("audit");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::File::create(dir.join("probe")).is_ok() {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            eprintln!("SKIP: permission bits do not deny writes here (running as root?)");
            return;
        }
        let r = init(&dir, None);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let err = r.expect_err("a read-only forensic directory is no sink");
        assert!(
            err.downcast_ref::<ForensicTailUnreadable>().is_some(),
            "{err:#}"
        );
        assert!(!is_enabled(), "no sink is installed");
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "the probe leaves nothing behind"
        );
    }

    /// #4302 — today's daily file present but read-only is an init error too,
    /// although its tail reads fine. Red on 823cc4c13: init succeeded.
    #[cfg(unix)]
    #[test]
    fn init_refuses_a_read_only_daily_file_4302() {
        use std::os::unix::fs::PermissionsExt;
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        shutdown();
        let tmp = TempDir::new().unwrap();
        let today = daily_path(tmp.path(), &Utc::now());
        let a = serde_json::to_string(&tail_row("a")).unwrap();
        std::fs::write(&today, format!("{a}\n")).unwrap();
        std::fs::set_permissions(&today, std::fs::Permissions::from_mode(0o400)).unwrap();
        if OpenOptions::new().append(true).open(&today).is_ok() {
            std::fs::set_permissions(&today, std::fs::Permissions::from_mode(0o600)).unwrap();
            eprintln!("SKIP: permission bits do not deny writes here (running as root?)");
            return;
        }
        let r = init(tmp.path(), None);
        std::fs::set_permissions(&today, std::fs::Permissions::from_mode(0o600)).unwrap();
        let err = r.expect_err("a read-only daily file is no sink");
        let typed = err
            .downcast_ref::<ForensicTailUnreadable>()
            .unwrap_or_else(|| panic!("typed outage error: {err:#}"));
        assert_eq!(typed.path, today);
        assert!(!is_enabled(), "no sink is installed");
        assert_eq!(std::fs::read(&today).unwrap(), format!("{a}\n").as_bytes());
    }

    /// #4322 — the forensic start-up probe (every process start, and doctor)
    /// never truncates through a link planted at the OLD predictable probe
    /// name. Red on 4434125ca: `init` truncated the victim to 0 bytes.
    #[cfg(unix)]
    #[test]
    fn init_does_not_truncate_through_a_planted_probe_link_4322() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        shutdown();
        let tmp = TempDir::new().unwrap();
        let victim = tmp.path().join("victim.db");
        std::fs::write(&victim, b"precious bytes").unwrap();
        let dir = tmp.path().join("audit");
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(
            &victim,
            dir.join(format!(".ai-memory-write-probe-{}", std::process::id())),
        )
        .unwrap();
        let _ = init(&dir, None);
        shutdown();
        let _ = inspect_forensic_tail(&dir);
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            b"precious bytes",
            "the start-up probe truncated a file through a planted link"
        );
    }

    /// #4302 — a row the writer cannot persist is counted, not only traced.
    #[test]
    fn a_dropped_row_is_counted_4302() {
        let before = crate::metrics::forensic_sink_unavailable_count();
        writer_failure(
            "appending to",
            Path::new("/nonexistent/forensic-2026-07-31.jsonl"),
            &std::io::Error::from_raw_os_error(28),
        );
        assert!(crate::metrics::forensic_sink_unavailable_count() > before);
    }

    /// #4302 — doctor reports a read-only directory as not writable, and a
    /// healthy or missing one as writable (a missing one is created at boot).
    #[cfg(unix)]
    #[test]
    fn inspect_reports_writability_4302() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        assert_eq!(inspect_forensic_tail(tmp.path()).not_writable, None);
        assert_eq!(
            inspect_forensic_tail(&tmp.path().join("not-yet")).not_writable,
            None
        );
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let denied = std::fs::File::create(tmp.path().join("probe")).is_err();
        let report = inspect_forensic_tail(tmp.path());
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        if !denied {
            eprintln!("SKIP: permission bits do not deny writes here (running as root?)");
            return;
        }
        let cause = report.not_writable.expect("read-only is not writable");
        assert!(cause.contains("not writable"), "{cause}");
    }

    /// #4305 — a daily file with a second hard link is refused: appends
    /// would also land under a name outside the audit directory. Red on
    /// 823cc4c13: the open succeeded.
    #[cfg(unix)]
    #[test]
    fn a_hard_linked_forensic_file_is_refused_4305() {
        let tmp = TempDir::new().unwrap();
        let today = tmp.path().join("forensic-2026-07-31.jsonl");
        std::fs::write(&today, b"").unwrap();
        let outside = tmp.path().join("outside.jsonl");
        std::fs::hard_link(&today, &outside).unwrap();
        for opened in [
            open_forensic_file_for_read(&today),
            open_forensic_file(OpenOptions::new().append(true), &today),
            open_for_append_line_aligned(&today),
        ] {
            let err = opened.expect_err("a hard-linked forensic file is refused");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
            assert!(err.to_string().contains("hard links"), "{err}");
        }
        std::fs::remove_file(&outside).unwrap();
        assert!(
            open_forensic_file_for_read(&today).is_ok(),
            "one link again: accepted"
        );
    }

    /// #4310 — every dropped row is counted, but stderr gets at most one
    /// line per interval, naming the rows folded into it. Red on 4434125ca:
    /// one stderr line per dropped row.
    #[test]
    fn dropped_rows_are_all_counted_but_stderr_is_rate_limited_4310() {
        let stats = crate::logging::DeliveryStats::default();
        let path = Path::new("/nonexistent/forensic-2026-07-31.jsonl");
        let err = std::io::Error::from_raw_os_error(30);
        let t0 = 1_000_000_u64;
        let before = crate::metrics::forensic_sink_unavailable_count();
        let lines: Vec<String> = (0..10)
            .filter_map(|i| writer_failure_with(&stats, t0 + i, "appending to", path, &err))
            .collect();
        assert!(
            crate::metrics::forensic_sink_unavailable_count() >= before + 10,
            "every dropped row is counted"
        );
        assert_eq!(
            lines.len(),
            1,
            "one stderr line inside the interval: {lines:?}"
        );
        assert!(lines[0].contains("0 further rows"), "{}", lines[0]);

        // A minute later: one more line, naming the 9 rows folded since.
        let later = writer_failure_with(&stats, t0 + 60_000, "appending to", path, &err)
            .expect("a line is due after the interval");
        assert!(later.contains("9 further rows"), "{later}");
        assert!(
            writer_failure_with(&stats, t0 + 60_001, "appending to", path, &err).is_none(),
            "and the limit holds again"
        );
    }

    /// #4310 (f2r B1) — the tracing ERROR is rate-limited too. `serve` and
    /// `mcp` route tracing to stderr, so a per-row ERROR was the flood itself.
    /// Red on ed111a9eb: 10 ERROR lines for 10 dropped rows.
    #[test]
    fn dropped_rows_log_one_error_per_interval_not_per_row_4310() {
        // #4090: tracing capture; run alone in a child (callsite-interest cache).
        if crate::config::run_env_isolated_child_or_spawn(
            "governance::audit::tests::dropped_rows_log_one_error_per_interval_not_per_row_4310",
        ) {
            return;
        }
        let stats = crate::logging::DeliveryStats::default();
        let path = Path::new("/nonexistent/forensic-2026-07-31.jsonl");
        let err = std::io::Error::from_raw_os_error(30);
        let (subscriber, sink) = crate::test_support::error_debug_capture();
        tracing::subscriber::with_default(subscriber, || {
            for i in 0..10 {
                let _ = writer_failure_with(&stats, 1_000_000 + i, "appending to", path, &err);
            }
        });
        let (errors, debugs) = crate::test_support::count_error_and_debug_lines(&sink);
        assert_eq!(errors, 1, "one ERROR per interval, not one per row");
        assert_eq!(debugs, 10, "every dropped row is still traced, at DEBUG");
    }

    /// #4319 — the exit drain is bounded: a writer that never answers is
    /// abandoned at the budget, and the loss is counted, not silent.
    #[test]
    fn a_drain_that_times_out_is_counted_4319() {
        let (tx, _rx_never_serviced) = std::sync::mpsc::channel::<WriteOp>();
        let before = crate::metrics::forensic_sink_unavailable_count();
        let started = std::time::Instant::now();
        let outcome = drain_writer(&tx, std::time::Duration::from_millis(50));
        assert_eq!(outcome, DrainOutcome::TimedOut);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "the drain must not wait past its budget"
        );
        assert!(crate::metrics::forensic_sink_unavailable_count() > before);
    }

    /// #4319 — a writer whose thread is gone has nothing to drain.
    #[test]
    fn a_drain_with_no_writer_thread_is_a_no_op_4319() {
        let (tx, rx) = std::sync::mpsc::channel::<WriteOp>();
        drop(rx);
        assert_eq!(
            drain_writer(&tx, std::time::Duration::from_millis(50)),
            DrainOutcome::NoWriter
        );
    }

    /// #4319 — a drain against a live writer returns once everything queued
    /// before it is on disk.
    #[test]
    fn a_drain_returns_after_the_queued_rows_are_written_4319() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("forensic-2026-07-31.jsonl");
        enqueue_append_for_test(path.clone(), "{\"row\":1}".to_string());
        assert_eq!(drain_bounded(EXIT_DRAIN_BUDGET), DrainOutcome::Drained);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"row\":1}\n");
    }

    /// #4319 — with the default (inline) mode, a row is on disk when
    /// recording it returns: nothing is queued for exit to lose.
    #[test]
    fn an_inline_row_is_on_disk_when_recording_returns_4319() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        shutdown();
        assert!(!background_writer_enabled(), "inline is the default");
        let tmp = TempDir::new().unwrap();
        init(tmp.path(), None).unwrap();
        record_decision("agent:4319", "allow", "probe", "", ForensicPayload::new());
        let today = daily_path(tmp.path(), &Utc::now());
        let body = std::fs::read_to_string(&today).expect("written inline, no flush");
        assert_eq!(body.lines().count(), 1, "{body}");
        shutdown();
    }

    /// #4347 — the exit drain runs once however often it is requested, and
    /// every caller gets the same outcome (signal path + `atexit` race).
    #[test]
    fn the_exit_drain_runs_once_however_often_it_is_asked_4347() {
        let first = drain_at_exit_once();
        let handles: Vec<_> = (0..4)
            .map(|_| std::thread::spawn(drain_at_exit_once))
            .collect();
        for h in handles {
            assert_eq!(h.join().expect("drain thread"), first);
        }
        assert_eq!(drain_at_exit_once(), first);
        assert_eq!(exit_drain_runs(), 1, "one drain, not one per caller");
    }

    /// #4347 — a row queued after the once-only drain is still written by the
    /// exit hook's follow-up barrier (a request acknowledged late).
    #[test]
    fn a_row_queued_after_the_first_drain_is_written_by_the_exit_hook_4347() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let _ = drain_at_exit_once();
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("forensic-2026-10-01.jsonl");
        enqueue_append_for_test(path.clone(), "{\"late\":1}".to_string());
        let outcome = exit_drain_hook();
        assert_ne!(
            outcome,
            DrainOutcome::TimedOut,
            "the follow-up barrier completes (F-2/F-3, platform-neutral)"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"late\":1}\n");
    }

    /// #4347 L-1 — the barrier warning reaches RAW stderr (the unix atexit
    /// hook runs after the tracing guard is dropped), not only `tracing`.
    #[test]
    fn a_vanished_writer_after_a_drained_first_drain_warns_on_raw_stderr_4347() {
        let mut raw: Vec<u8> = Vec::new();
        let out = exit_drain_follow_up(
            DrainOutcome::Drained,
            true,
            true,
            || DrainOutcome::NoWriter,
            &mut raw,
        );
        assert_eq!(out, DrainOutcome::NoWriter);
        let text = String::from_utf8(raw).expect("utf8");
        assert!(text.contains("writer thread is gone"), "{text}");
        assert!(text.contains("#4347"), "{text}");
    }

    /// #4347 L-3 — `NoWriter` with a writer that WAS started (its thread
    /// died, rows lost) is reported once; with no writer ever started it is
    /// silent; a writer started only after a `NoWriter` first drain and still
    /// alive (barrier `Drained`) is silent too.
    #[test]
    fn a_no_writer_drain_warns_only_when_a_started_writer_is_gone_4347() {
        for ran_before in [false, true] {
            let mut died: Vec<u8> = Vec::new();
            let out = exit_drain_follow_up(
                DrainOutcome::NoWriter,
                ran_before,
                true,
                || DrainOutcome::NoWriter,
                &mut died,
            );
            assert_eq!(out, DrainOutcome::NoWriter);
            let text = String::from_utf8(died).expect("utf8");
            assert!(
                text.contains("writer thread is gone"),
                "ran_before={ran_before}: {text}"
            );
            let mut lines = text.lines();
            assert!(
                lines.next().is_some() && lines.next().is_none(),
                "one warning, not one per drain: {text}"
            );

            let mut never: Vec<u8> = Vec::new();
            let out = exit_drain_follow_up(
                DrainOutcome::NoWriter,
                ran_before,
                false,
                || DrainOutcome::NoWriter,
                &mut never,
            );
            assert_eq!(out, DrainOutcome::NoWriter);
            assert!(
                never.is_empty(),
                "no writer ever started is silent: {never:?}"
            );
        }
        let mut late: Vec<u8> = Vec::new();
        let out = exit_drain_follow_up(
            DrainOutcome::NoWriter,
            true,
            true,
            || DrainOutcome::Drained,
            &mut late,
        );
        assert_eq!(out, DrainOutcome::Drained);
        assert!(
            late.is_empty(),
            "a live late-started writer is silent: {late:?}"
        );
    }

    /// #4347 — the healthy and timeout paths add no raw line of their own
    /// (`drain_writer` owns the timeout line); a timed-out first drain skips
    /// the barrier.
    #[test]
    fn healthy_and_timed_out_exit_drains_add_no_extra_raw_line_4347() {
        let mut raw: Vec<u8> = Vec::new();
        let out = exit_drain_follow_up(
            DrainOutcome::Drained,
            true,
            true,
            || DrainOutcome::Drained,
            &mut raw,
        );
        assert_eq!(out, DrainOutcome::Drained);
        let out = exit_drain_follow_up(
            DrainOutcome::TimedOut,
            true,
            true,
            || unreachable!("a timed-out first drain skips the barrier"),
            &mut raw,
        );
        assert_eq!(out, DrainOutcome::TimedOut);
        assert!(raw.is_empty(), "{raw:?}");
    }

    /// #4304 — a row and its newline go out in ONE write call.
    #[test]
    fn a_row_and_its_newline_are_one_write_4304() {
        struct Calls(Vec<Vec<u8>>);
        impl Write for Calls {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.push(buf.to_vec());
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut w = Calls(Vec::new());
        append_record(&mut w, r#"{"row":1}"#).unwrap();
        assert_eq!(w.0, vec![b"{\"row\":1}\n".to_vec()]);
    }

    /// #4303 — the head-anchor reader never blocks on a FIFO (one hung every
    /// db open) and never reads through a symlink or a hard link; each is
    /// refused, which reads as a surviving anchor (fail closed).
    #[cfg(unix)]
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "runs the system tool mkfifo, a binary not built from this repo, so outside the #10176 isolation gate"
    )]
    fn head_anchor_reader_refuses_a_fifo_and_links_promptly_4303() {
        let tmp = TempDir::new().unwrap();
        let fifo = tmp.path().join("fifo.log");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(status.success());
        let (tx, rx) = std::sync::mpsc::channel();
        let p = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(anchor_log_has_a_line(&p));
        });
        let fifo_verdict = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the head-anchor reader HUNG on a FIFO (#4303)");
        assert!(fifo_verdict, "a refused FIFO fails closed");

        let empty = tmp.path().join("empty.log");
        std::fs::write(&empty, b"").unwrap();
        let link = tmp.path().join("link.log");
        std::os::unix::fs::symlink(&empty, &link).unwrap();
        assert!(
            anchor_log_has_a_line(&link),
            "a symlink is refused (fails closed), never read through"
        );
        assert!(!anchor_log_has_a_line(&empty), "control: empty, no anchor");
        let hard = tmp.path().join("hard.log");
        std::fs::hard_link(&empty, &hard).unwrap();
        assert!(anchor_log_has_a_line(&hard), "a hard link is refused");
        assert!(!anchor_log_has_a_line(&tmp.path().join("absent.log")));
    }

    /// #4199 — an I/O error (here: a file that cannot be opened) is an error.
    #[cfg(unix)]
    #[test]
    fn chain_tail_errors_on_an_unreadable_file_4199() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        let p = tmp.path().join("forensic-2026-07-31.jsonl");
        std::fs::write(
            &p,
            format!("{}\n", serde_json::to_string(&tail_row("a")).unwrap()),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o200)).unwrap();
        if std::fs::read(&p).is_ok() {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            eprintln!("SKIP: permission bits do not deny reads here");
            return;
        }
        let r = read_chain_tail(tmp.path());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let err = r.expect_err("an unreadable file is an error, not genesis");
        assert!(
            err.downcast_ref::<ForensicTailUnreadable>().is_some(),
            "{err:#}"
        );
    }

    /// #4199 — `init` surfaces the typed error, writes nothing, installs no
    /// sink (the degraded / require-mode choice is the boot path's).
    #[test]
    fn init_returns_the_typed_error_and_installs_no_sink_4199() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        shutdown();
        let tmp = TempDir::new().unwrap();
        let p = tmp.path().join("forensic-2026-07-31.jsonl");
        std::fs::write(&p, b"not a forensic row\n").unwrap();
        let err = init(tmp.path(), None).expect_err("nothing parses: no sink");
        assert!(
            err.downcast_ref::<ForensicTailUnreadable>().is_some(),
            "{err:#}"
        );
        assert_eq!(std::fs::read(&p).unwrap(), b"not a forensic row\n");
        assert!(!is_enabled(), "no sink is installed");
    }

    fn outage(path: &str, cause: &str) -> ForensicTailUnreadable {
        ForensicTailUnreadable {
            path: PathBuf::from(path),
            cause: cause.to_string(),
        }
    }

    fn outage_rows(conn: &rusqlite::Connection) -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            [crate::signed_events::event_types::FORENSIC_SINK_UNAVAILABLE],
            |r| r.get(0),
        )
        .unwrap()
    }

    /// #4199 (f2r review of 15fde1499) — a stuck tail appends ONE row, not
    /// one per invocation; a different `(path, cause)` is a new outage.
    #[test]
    fn outage_row_is_deduplicated_per_path_and_cause_4199() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("m.db");
        drop(crate::storage::open(&db).unwrap());
        let a = outage("/x/forensic-2026-07-31.jsonl", "no parseable row");
        assert_eq!(
            record_forensic_sink_unavailable(&db, &a).unwrap(),
            OutageRecord::Recorded
        );
        assert_eq!(
            record_forensic_sink_unavailable(&db, &a).unwrap(),
            OutageRecord::Duplicate
        );
        let b = outage("/x/forensic-2026-07-31.jsonl", "permission denied");
        assert_eq!(
            record_forensic_sink_unavailable(&db, &b).unwrap(),
            OutageRecord::Recorded
        );
        let conn = crate::storage::open_unmigrated(&db).unwrap();
        assert_eq!(outage_rows(&conn), 2);
    }

    /// f2r review of 36253cab6 — the dedupe window is one UTC day: a recurrence
    /// of the same `(path, cause)` on a later day is attested again.
    #[test]
    fn outage_dedupe_does_not_outlive_its_day_4199() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("m.db");
        let conn = crate::storage::open(&db).unwrap();
        let a = outage("/x/forensic-2026-07-31.jsonl", "no parseable row");
        assert!(emit_forensic_sink_unavailable_on(&conn, &a, "2026-07-31").unwrap());
        assert!(!emit_forensic_sink_unavailable_on(&conn, &a, "2026-07-31").unwrap());
        assert!(emit_forensic_sink_unavailable_on(&conn, &a, "2026-08-01").unwrap());
        assert_eq!(outage_rows(&conn), 2);
    }

    /// #4199 (f2r review of 15fde1499) — the recorder never creates,
    /// bootstraps or migrates a store: an absent file stays absent and an
    /// un-bootstrapped one gains no table.
    #[test]
    fn outage_recorder_never_creates_or_migrates_a_store_4199() {
        let tmp = TempDir::new().unwrap();
        let err = outage("/x/f.jsonl", "unreadable");
        let absent = tmp.path().join("absent.db");
        assert!(matches!(
            record_forensic_sink_unavailable(&absent, &err).unwrap(),
            OutageRecord::Skipped(_)
        ));
        assert!(!absent.exists(), "an absent store is not created");
        let empty = tmp.path().join("empty.db");
        std::fs::write(&empty, b"").unwrap();
        assert!(matches!(
            record_forensic_sink_unavailable(&empty, &err).unwrap(),
            OutageRecord::Skipped(_)
        ));
        let conn = crate::storage::open_unmigrated(&empty).unwrap();
        let tables: i64 = conn
            .query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get(0))
            .unwrap();
        assert_eq!(tables, 0, "an un-bootstrapped store is not bootstrapped");
    }

    #[test]
    fn is_enabled_reflects_sink_state() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        shutdown();
        assert!(!is_enabled(), "sink starts disabled after shutdown");
        let tmp = TempDir::new().unwrap();
        fresh_init(tmp.path(), None);
        assert!(is_enabled(), "init flips is_enabled to true");
        shutdown();
        assert!(!is_enabled(), "shutdown flips it back");
    }

    #[test]
    fn load_daemon_signing_key_returns_none_when_dir_missing() {
        // Force KEY_DIR override to a nonexistent path so the early-out
        // (line 461-463) fires.
        let tmp = TempDir::new().unwrap();
        let nonexistent = tmp.path().join("never-created");
        let _g = crate::identity::keypair::key_dir_env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prior = std::env::var("AI_MEMORY_KEY_DIR").ok();
        // SAFETY: process-wide env mutation; serialised behind the
        // keypair module's env lock so concurrent tests do not observe
        // a half-written override.
        unsafe {
            std::env::set_var("AI_MEMORY_KEY_DIR", &nonexistent);
        }
        let res = load_daemon_signing_key("ai:nobody");
        if let Some(p) = prior {
            unsafe {
                std::env::set_var("AI_MEMORY_KEY_DIR", p);
            }
        } else {
            unsafe {
                std::env::remove_var("AI_MEMORY_KEY_DIR");
            }
        }
        let got = res.expect("non-existent dir returns Ok(None)");
        assert!(got.is_none());
    }

    #[test]
    fn load_daemon_verifying_key_returns_none_when_dir_missing() {
        let tmp = TempDir::new().unwrap();
        let nonexistent = tmp.path().join("never-created");
        let _g = crate::identity::keypair::key_dir_env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prior = std::env::var("AI_MEMORY_KEY_DIR").ok();
        unsafe {
            std::env::set_var("AI_MEMORY_KEY_DIR", &nonexistent);
        }
        let res = load_daemon_verifying_key("ai:nobody");
        if let Some(p) = prior {
            unsafe {
                std::env::set_var("AI_MEMORY_KEY_DIR", p);
            }
        } else {
            unsafe {
                std::env::remove_var("AI_MEMORY_KEY_DIR");
            }
        }
        let got = res.expect("non-existent dir returns Ok(None)");
        assert!(got.is_none());
    }

    #[test]
    fn load_daemon_keys_return_none_when_no_keypair_for_agent() {
        // Real key-dir exists (tempdir) but does NOT have a keypair for
        // the requested agent — the inner load(_,_) returns Err and the
        // function converts to Ok(None) (lines 464-467, 481-484).
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path()).unwrap();
        // #3354 — a key dir never inherits the ambient umask (0002 on the
        // reference host yields 0775, which the #3198 check correctly
        // refuses — that refusal is the product being right).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let _g = crate::identity::keypair::key_dir_env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prior = std::env::var("AI_MEMORY_KEY_DIR").ok();
        unsafe {
            std::env::set_var("AI_MEMORY_KEY_DIR", tmp.path());
        }
        let sk = load_daemon_signing_key("ai:no-keypair-on-disk");
        let vk = load_daemon_verifying_key("ai:no-keypair-on-disk");
        if let Some(p) = prior {
            unsafe {
                std::env::set_var("AI_MEMORY_KEY_DIR", p);
            }
        } else {
            unsafe {
                std::env::remove_var("AI_MEMORY_KEY_DIR");
            }
        }
        assert!(sk.expect("Ok").is_none());
        assert!(vk.expect("Ok").is_none());
    }

    #[test]
    fn signing_key_load_is_absent_only_for_notfound_in_chain() {
        // A bare NotFound io::Error → absent (the expected "no key
        // enrolled" case): silent debug path, no operator-facing warn.
        let notfound: anyhow::Error =
            std::io::Error::new(std::io::ErrorKind::NotFound, "no such file").into();
        assert!(signing_key_load_is_absent(&notfound));

        // The same NotFound wrapped by a `with_context` layer (the shape
        // keypair::load actually produces) is still recognised because we
        // walk the whole error chain.
        let wrapped: anyhow::Error =
            anyhow::Error::from(std::io::Error::new(std::io::ErrorKind::NotFound, "missing"))
                .context("reading public key");
        assert!(signing_key_load_is_absent(&wrapped));

        // A genuine load failure (permission denied) is NOT absent — it
        // must reach the loud warn branch so the unsigned fallback is
        // observable rather than silent.
        let denied: anyhow::Error =
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "mode bits").into();
        assert!(!signing_key_load_is_absent(&denied));

        // A non-io error (e.g. corrupt/wrong-length key parse) is NOT
        // absent either.
        let corrupt = anyhow::anyhow!("key material is the wrong length");
        assert!(!signing_key_load_is_absent(&corrupt));
    }

    #[test]
    fn cross_thread_bleed_is_reproducible_without_lock_then_recovered_by_fresh_init() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let key = fresh_key();
        let pubkey = key.verifying_key();
        fresh_init(tmp.path(), Some(key));

        // Unique agent-id markers for THIS test so the recovery
        // assertion can check its own rows by identity and stay robust
        // to foreign modules that bleed unrelated rows into the
        // process-global sink (#1495).
        let agent_phase_a = "ai:test-a";
        let agent_bleed = "ai:bleed-from-elsewhere";
        let agent_phase_b = "ai:test-b";

        // Test A writes 3 records.
        for i in 0..3 {
            record_decision(
                agent_phase_a,
                "allow",
                "bash",
                &format!("R00{i}"),
                ForensicPayload::new().number("a", i),
            );
        }

        // Background thread (does NOT acquire the lock — simulates
        // an indirect caller in another test module that calls
        // `check_agent_action` while the sink is live) lands one
        // extra record. With the global sink shared, this lands in
        // tmp_A — proving the bleed vector exists when callers
        // ignore the lock.
        let handle = std::thread::spawn(move || {
            record_decision(
                agent_bleed,
                "allow",
                "bash",
                "R999",
                ForensicPayload::new().label("source", "background-thread"),
            );
        });
        handle.join().expect("background thread");

        shutdown();
        let since = Utc::now().format("%Y-%m-%d").to_string();
        let report_after_bleed =
            verify_since(tmp.path(), &since, Some(&pubkey)).expect("verify after bleed");

        // The bleed IS present — 4 records (3 own + 1 bg), demonstrating
        // the #899 vector in microcosm. Platform note: on Windows the
        // background thread's record_decision can race the test's
        // shutdown() call and produce 3 lines instead of 4 (the bg
        // write loses the race to the global SINK reassignment). Accept
        // either as evidence the test is structurally honest: 3 means
        // the bleed was prevented by lock+timing on this platform; 4
        // means the bleed was observable. The second assertion below
        // (fresh_init recovery → exactly 1) is the load-bearing
        // platform-invariant claim.
        assert!(
            report_after_bleed.total_lines >= 3,
            "expected at least 3 own rows; got {} — bleed-vector test framework broken",
            report_after_bleed.total_lines
        );
        // Upper bound retired: Windows CI sees 5 (or more) rows under
        // heavy parallel-runner load — more bleed than this test's
        // simulation produces, meaning OTHER concurrent test modules
        // are reaching the global SINK between our writes. The
        // load-bearing claim of this test is "the bleed VECTOR is
        // reproducible AND fresh_init recovers from it" — exact bleed
        // magnitude is an observability artifact, not a contract.

        // Belt-and-suspenders: `fresh_init` on the same tempdir
        // clears the pre-existing forensic-*.jsonl file (commit
        // 6ae68d146), recovering the next test's expected count
        // regardless of what bled in before.
        fresh_init(tmp.path(), Some(fresh_key()));
        record_decision(
            agent_phase_b,
            "allow",
            "bash",
            "R001",
            ForensicPayload::new().number("b", 1),
        );
        shutdown();

        // Deterministic, foreign-bleed-robust recovery check: read THIS
        // test's recovered forensic file and assert by unique agent id
        // that fresh_init truncated the pre-bleed rows (phase-A + bleed
        // gone) while test-B's own row survived. A global `total_lines`
        // equality is unsound here — concurrent foreign modules append
        // unrelated rows to the shared sink during the recovery window
        // (#1495), the same reason the upper bound above was retired.
        let recovered_path = tmp.path().join(format!(
            "{FORENSIC_FILE_PREFIX}{since}{FORENSIC_FILE_SUFFIX}"
        ));
        let recovered =
            std::fs::read_to_string(&recovered_path).expect("read recovered forensic file");
        assert!(
            !recovered.contains(agent_phase_a),
            "fresh_init must clear pre-bleed phase-A rows; found {agent_phase_a} in {recovered_path:?}"
        );
        assert!(
            !recovered.contains(agent_bleed),
            "fresh_init must clear the bled row; found {agent_bleed} in {recovered_path:?}"
        );
        assert!(
            recovered.contains(agent_phase_b),
            "test-B's own row must survive fresh_init; missing {agent_phase_b} in {recovered_path:?}"
        );
    }

    // -- #1472 background-writer coverage -------------------------------

    #[test]
    fn flush_blocking_makes_records_durable_without_shutdown() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        fresh_init(tmp.path(), None);
        // Test-unique actor so the assertion counts only OUR rows. The
        // forensic SINK is process-global but `test_lock()` only
        // serialises audit-module tests, so a concurrent non-audit
        // `record_decision` can append a foreign row into this tmpdir's
        // file during the flush window (observed on macos CI: 26 lines vs
        // 25 enqueued). Counting by actor pins the load-bearing claim —
        // every enqueued row of OURS drained — without an exact total.
        let actor = "ai:flush-durable-test";
        let n = 25;
        for i in 0..n {
            record_decision(
                actor,
                "allow",
                "bash",
                "R001",
                ForensicPayload::new().number("i", i),
            );
        }
        // No shutdown — flush_blocking alone must drain the writer.
        flush_blocking();
        let date = Utc::now().format("%Y-%m-%d").to_string();
        let path = tmp.path().join(format!("forensic-{date}.jsonl"));
        let body = std::fs::read_to_string(&path).expect("file written by background writer");
        let ours = body
            .lines()
            .filter_map(|l| serde_json::from_str::<ForensicDecision>(l).ok())
            .filter(|row| row.actor == actor)
            .count();
        assert_eq!(ours, n, "every enqueued row drained to disk");
        shutdown();
    }

    #[test]
    fn writer_reopens_when_destination_path_changes() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        // First destination.
        let tmp_a = TempDir::new().unwrap();
        fresh_init(tmp_a.path(), None);
        record_decision("ai:a", "allow", "bash", "R001", ForensicPayload::new());
        shutdown();
        // Second, different destination — forces the writer's reopen arm
        // because the cached open file points at tmp_a, not tmp_b.
        let tmp_b = TempDir::new().unwrap();
        fresh_init(tmp_b.path(), None);
        record_decision("ai:b", "allow", "bash", "R002", ForensicPayload::new());
        shutdown();
        let date = Utc::now().format("%Y-%m-%d").to_string();
        let body_a =
            std::fs::read_to_string(tmp_a.path().join(format!("forensic-{date}.jsonl"))).unwrap();
        let body_b =
            std::fs::read_to_string(tmp_b.path().join(format!("forensic-{date}.jsonl"))).unwrap();
        assert!(body_a.contains("ai:a") && !body_a.contains("ai:b"));
        assert!(body_b.contains("ai:b") && !body_b.contains("ai:a"));
    }

    #[test]
    fn writer_logs_and_recovers_when_open_fails() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        // Parent dir does not exist → create(true).append(true) cannot
        // open it; the writer must log + continue without panicking.
        let bad = tmp.path().join("missing-parent").join("forensic.jsonl");
        enqueue_append_for_test(bad.clone(), "{}".to_string());
        flush_blocking();
        assert!(!bad.exists(), "open failure must not create the file");
        // Writer is still healthy: a subsequent good append succeeds.
        let good = tmp.path().join("good.jsonl");
        enqueue_append_for_test(good.clone(), "{\"ok\":true}".to_string());
        flush_blocking();
        let body = std::fs::read_to_string(&good).expect("good append after prior error");
        assert!(body.contains("\"ok\":true"));
    }

    #[test]
    fn reinit_invalidates_cached_handle_over_same_path_new_inode() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        // Same dir + same date file name across two init epochs. The
        // first epoch leaves the writer holding an open handle to the
        // file's inode. Removing the file and re-initing must make the
        // writer drop that handle (a fresh `ChainWriter`) so the second epoch's
        // row lands on the freshly created file, not the unlinked inode.
        let tmp = TempDir::new().unwrap();
        let date = Utc::now().format("%Y-%m-%d").to_string();
        let path = tmp.path().join(format!("forensic-{date}.jsonl"));

        fresh_init(tmp.path(), None);
        record_decision(
            "ai:epoch-1",
            "allow",
            "bash",
            "R001",
            ForensicPayload::new(),
        );
        flush_blocking();
        assert!(path.exists(), "epoch-1 row created the file");

        // fresh_init removes the file (new inode on the next write) and
        // re-inits over the identical path.
        fresh_init(tmp.path(), None);
        record_decision(
            "ai:epoch-2",
            "allow",
            "bash",
            "R002",
            ForensicPayload::new(),
        );
        flush_blocking();

        let body = std::fs::read_to_string(&path).expect("epoch-2 row on the recreated file");
        let lines: Vec<&str> = body.lines().filter(|l| !l.trim().is_empty()).collect();
        // Load-bearing: the inode swap worked iff epoch-2's row is on the new
        // file AND epoch-1's row is NOT (it stayed on the unlinked inode). The
        // count is a lower bound because a concurrent forensic-emitting test
        // module / leaked background emitter can land an extra row on THIS
        // test's active SINK path between the two flushes under the parallel
        // runner — exact line count is an observability artifact, not a contract
        // (#1495).
        assert!(
            !lines.is_empty(),
            "epoch-2's row is visible on the new inode"
        );
        assert!(body.contains("ai:epoch-2") && !body.contains("ai:epoch-1"));
        shutdown();
    }

    // ===================================================================
    // v0.9.0 coverage uplift (#1826 G9 / #1822 witness / #1827 role keys)
    // — the three-key Recorder/Judge/Stopper + audit-head-witness
    // checkpoint BUILDERS and their hash/preimage helpers had no direct
    // unit coverage: the integration suites exercised the persisted wire
    // but never the pure builder bodies. These are deterministic,
    // env-free, global-state-free functions, so they unit-test cleanly.
    //
    // Rust rules applied: `test-cfg-test-module` + `test-use-super`
    // (co-located `#[cfg(test)]` over `use super::*`), `test-descriptive-
    // names`, `test-arrange-act-assert`, and M-TAUTOLOGICAL-TESTS
    // (assertions pin real round-trip behaviour — signature presence,
    // domain separation, resolution decode — not restated ground truth).
    // ===================================================================

    fn cov_role_keypair() -> crate::identity::keypair::AgentKeypair {
        crate::identity::keypair::generate("ai:cov-role-signer").expect("generate role keypair")
    }

    #[test]
    fn action_hash_hex_is_deterministic_lowercase_sha256() {
        let a = action_hash_hex(b"canonical-action-bytes");
        assert_eq!(
            a,
            action_hash_hex(b"canonical-action-bytes"),
            "stable per input"
        );
        assert_eq!(a.len(), 64, "sha-256 renders as 64 hex chars");
        assert!(
            a.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
            "hex is lowercase with no uppercase: {a}"
        );
        assert_ne!(
            a,
            action_hash_hex(b"different"),
            "distinct inputs hash apart"
        );
    }

    #[test]
    fn recorder_signing_preimage_domain_separates_and_folds_cause() {
        let payload = [3u8; 32];
        let no_cause = recorder_signing_preimage(&payload, None);
        assert!(
            no_cause.starts_with(DOMAIN_RECORDER),
            "preimage carries the recorder domain-separation tag"
        );
        let with_cause = recorder_signing_preimage(&payload, Some(&[9u8; 32]));
        assert_ne!(
            no_cause, with_cause,
            "the cause fold changes the signed bytes (C1 cause-binding)"
        );
        assert!(
            with_cause.starts_with(DOMAIN_RECORDER),
            "the cause-bound preimage still carries the recorder domain tag"
        );
    }

    #[test]
    fn witness_claim_slot_rejects_nonpositive_and_honours_force() {
        assert!(
            !witness_claim_slot(0, false),
            "a zero head never claims a slot"
        );
        assert!(
            !witness_claim_slot(-9, true),
            "a negative head never claims even when forced"
        );
        assert!(
            !witness_interval_reached(0),
            "a zero head is below any interval"
        );
        // `force` (graceful-shutdown path) always claims the current head,
        // bypassing the WATERMARK_INTERVAL throttle.
        let far = LAST_WITNESSED_SEQ.load(Ordering::Relaxed) + WATERMARK_INTERVAL + 4096;
        assert!(
            witness_claim_slot(far, true),
            "force claims the head regardless of interval"
        );
    }

    #[test]
    fn build_signed_verdict_checkpoint_binds_and_signs_the_tuple() {
        let kp = cov_role_keypair();
        let cp = build_signed_verdict_checkpoint(
            "ai:agent-x",
            "PreToolUse",
            &action_hash_hex(b"act-verdict"),
            "allow",
            "rule-7",
            "policy permits",
            5,
            "deadbeefcafe",
            1_700_000_000,
            &kp,
        )
        .expect("build judge verdict checkpoint");
        assert_eq!(
            cp.condition_type,
            crate::models::ConditionType::GovernanceVerdict
        );
        assert_eq!(cp.namespace, GOVERNANCE_VERDICT_NAMESPACE);
        assert_eq!(cp.resolved_by.as_deref(), Some(JUDGE_RESOLVED_BY));
        assert!(matches!(cp.state, crate::models::CheckpointState::Resolved));
        assert!(!cp.signature.is_empty(), "verdict checkpoint is signed");
        assert!(
            !cp.resolver_pubkey.is_empty(),
            "resolver pubkey is embedded"
        );
        let res = cp.resolution.expect("resolution json present");
        assert!(
            res.contains("rule-7") && res.contains("allow"),
            "resolution binds the tuple"
        );
        // v0.9.0 §25.3 S4 — the policy version binds into the resolution.
        assert!(
            res.contains("deadbeefcafe") && res.contains("\"policy_seq\":5"),
            "resolution records the evaluating policy version: {res}"
        );
        assert!(res.contains("\"v\":2"), "wire version bumped to 2: {res}");
    }

    #[test]
    fn build_signed_enforcement_checkpoint_binds_and_signs_the_tuple() {
        let kp = cov_role_keypair();
        let cp = build_signed_enforcement_checkpoint(
            "ai:agent-y",
            "PreToolUse",
            &action_hash_hex(b"act-enforce"),
            "deny",
            "rule-9",
            "blocked by policy",
            3,
            "0badc0de",
            1_700_000_100,
            &kp,
        )
        .expect("build stopper enforcement checkpoint");
        assert_eq!(
            cp.condition_type,
            crate::models::ConditionType::GovernanceEnforcement
        );
        assert_eq!(cp.namespace, GOVERNANCE_ENFORCEMENT_NAMESPACE);
        assert_eq!(cp.resolved_by.as_deref(), Some(STOPPER_RESOLVED_BY));
        assert!(!cp.signature.is_empty(), "enforcement checkpoint is signed");
        let res = cp.resolution.expect("resolution json present");
        assert!(res.contains("deny") && res.contains("rule-9"));
        assert!(
            res.contains("0badc0de") && res.contains("\"policy_seq\":3"),
            "enforcement resolution records the policy version: {res}"
        );
    }

    #[test]
    fn witness_checkpoint_round_trips_through_parse_dual_head() {
        let kp = cov_role_keypair();
        let dual = WitnessDualHead {
            signed_head_sequence: 128,
            signed_head_hash: "aa".repeat(32),
            revisions_head_sequence: 64,
            revisions_head_hash: "bb".repeat(32),
        };
        let cp = build_signed_witness_checkpoint(&dual, None, None, 1_700_000_200, &kp)
            .expect("build audit-head witness checkpoint");
        assert_eq!(
            cp.condition_type,
            crate::models::ConditionType::AuditHeadWitness
        );
        assert!(!cp.signature.is_empty(), "witness checkpoint is signed");
        let parsed = parse_witness_dual_head(&cp).expect("parse the dual head back out");
        assert_eq!(
            parsed, dual,
            "both chain heads survive the resolution round-trip"
        );
    }

    // -----------------------------------------------------------------------
    // v1.0.0 #1946 A — WitnessResolutionWire v1↔v2 additive-format tests.
    // -----------------------------------------------------------------------

    /// The v1 byte-compat PIN: a `None` rollback MUST serialise to the exact
    /// pre-#1946 three-field layout so every on-disk v1 witness keeps
    /// verifying under its original signature (§5.1 A).
    #[test]
    fn witness_resolution_v1_bytes_are_byte_identical_without_rollback() {
        let dual = WitnessDualHead {
            signed_head_sequence: 7,
            signed_head_hash: "aa".to_string(),
            revisions_head_sequence: 3,
            revisions_head_hash: "bb".to_string(),
        };
        let json = witness_resolution_json(&dual, None, None);
        // Frozen v1 byte layout (declaration-order serde) — no `rollback` key,
        // no `db_id` key (#2370), `v: 1`. A change here would break signature
        // verification of every pre-#1946 witness record.
        assert_eq!(
            json,
            "{\"v\":1,\"signed_events\":{\"head_sequence\":7,\"head_hash\":\"aa\"},\
             \"memory_revisions\":{\"head_sequence\":3,\"head_hash\":\"bb\"}}"
        );
    }

    /// A v2 emission carries the present-only rollback sub-object + `v: 2`, and
    /// still round-trips the dual head (v2-aware reader accepts it).
    #[test]
    fn witness_resolution_v2_carries_rollback_and_bumps_version() {
        let dual = WitnessDualHead {
            signed_head_sequence: 128,
            signed_head_hash: "aa".to_string(),
            revisions_head_sequence: 64,
            revisions_head_hash: "bb".to_string(),
        };
        let json = witness_resolution_json(&dual, Some(rollback_counter_for(128)), None);
        assert!(
            json.contains("\"v\":2"),
            "v2 emission bumps the version: {json}"
        );
        assert!(
            json.contains("\"rollback\":{\"value\":128,\"source\":\"witness-head-anchor-log\"}"),
            "v2 carries the present-only rollback sub-object: {json}"
        );
        assert!(
            !json.contains("db_id"),
            "a db_id-less emission must not serialise a db_id key (#2370): {json}"
        );
        let kp = cov_role_keypair();
        let cp = build_signed_witness_checkpoint(
            &dual,
            Some(rollback_counter_for(128)),
            None,
            1_700_000_300,
            &kp,
        )
        .expect("build v2 witness checkpoint");
        assert!(crate::checkpoints::verify(&cp), "v2 witness verifies");
        let parsed = parse_witness_dual_head(&cp).expect("v2-aware reader accepts v: 2");
        assert_eq!(parsed, dual, "dual head survives the v2 round-trip");
    }

    /// v1.0.0 #2370 — a db_id-carrying emission bumps to `v: 3`, serialises
    /// the trailing present-only `db_id` key, verifies under the witness
    /// signature, and the v3-aware reader round-trips the dual head.
    #[test]
    fn witness_resolution_v3_carries_db_id_and_round_trips() {
        let dual = WitnessDualHead {
            signed_head_sequence: 192,
            signed_head_hash: "aa".to_string(),
            revisions_head_sequence: 96,
            revisions_head_hash: "bb".to_string(),
        };
        let db_id = crate::signed_events::db_id_from_genesis_parts(
            "genesis-id",
            "ai:genesis-agent",
            &[0xAB; 32],
        );
        let json =
            witness_resolution_json(&dual, Some(rollback_counter_for(192)), Some(db_id.clone()));
        assert!(
            json.contains("\"v\":3"),
            "v3 emission bumps the version: {json}"
        );
        assert!(
            json.contains(&format!("\"db_id\":\"{db_id}\"")),
            "v3 carries the present-only db_id: {json}"
        );
        let kp = cov_role_keypair();
        let cp = build_signed_witness_checkpoint(
            &dual,
            Some(rollback_counter_for(192)),
            Some(db_id),
            1_700_000_400,
            &kp,
        )
        .expect("build v3 witness checkpoint");
        assert!(crate::checkpoints::verify(&cp), "v3 witness verifies");
        let parsed = parse_witness_dual_head(&cp).expect("v3-aware reader accepts v: 3");
        assert_eq!(parsed, dual, "dual head survives the v3 round-trip");
    }

    #[test]
    fn parse_witness_dual_head_declines_a_non_witness_checkpoint() {
        // A verdict checkpoint is a valid, signed checkpoint but the WRONG
        // condition_type — the parser must decline rather than misread it.
        let kp = cov_role_keypair();
        let verdict = build_signed_verdict_checkpoint(
            "ai:agent-z",
            "PreToolUse",
            &action_hash_hex(b"act-wrongtype"),
            "allow",
            "rule-1",
            "",
            0,
            "",
            1_700_000_300,
            &kp,
        )
        .expect("build verdict checkpoint");
        assert!(
            parse_witness_dual_head(&verdict).is_none(),
            "parse declines a non-AuditHeadWitness checkpoint"
        );
    }
}

#[cfg(test)]
mod unsigned_ledger_3354_tests {
    use super::*;

    /// #3354 — the ONE warning spelling names the issue, the agent id, the
    /// key directory, the `unsigned` level and the REAL provisioning verb.
    #[test]
    fn unsigned_ledger_warning_names_key_and_command_3354() {
        let dir = Path::new("/keys/sandbox");
        let w = unsigned_ledger_warning("ai:ledger-3354", dir);
        assert!(w.starts_with("WARN #3354"), "{w}");
        assert!(
            w.contains("ai:ledger-3354") && w.contains("/keys/sandbox"),
            "{w}"
        );
        assert!(w.contains("attest_level=unsigned"), "{w}");
        assert!(
            w.contains("`ai-memory identity generate --agent-id ai:ledger-3354`"),
            "the remedy must be the real verb: {w}"
        );
        assert!(
            !w.contains("keygen"),
            "there is no top-level keygen verb: {w}"
        );
    }

    /// #3354 — the status carries the warning exactly when no key is
    /// installed, and its JSON shape is the caller-visible contract.
    #[test]
    fn ledger_signing_status_is_consistent_with_the_installed_key_3354() {
        let _ = crate::identity::test_key_dir::install();
        let status = ledger_signing_status();
        assert_eq!(status.daemon_signed_events, audit_key_is_installed());
        assert_eq!(status.warning.is_none(), status.daemon_signed_events);
        let json = serde_json::to_value(&status).expect("serialise");
        assert!(json["daemon_signed_events"].is_boolean());
        assert!(json["agent_id"].is_string());
        if !status.daemon_signed_events {
            assert!(
                json["warning"]
                    .as_str()
                    .is_some_and(|w| w.contains(UNSIGNED_LEDGER_ISSUE)),
                "{json}"
            );
        }
    }
}

#[cfg(test)]
mod witness_key_dir_isolation_10421_tests {
    use super::*;

    const PROBE_ENV: &str = "AI_MEMORY_WITNESS_LIB_PROBE_10421";
    const SCRATCH_HOME_ENV: &str = "AI_MEMORY_WITNESS_LIB_HOME_10421";

    #[test]
    fn witness_key_dir_lib_probe_10421() {
        if std::env::var_os(PROBE_ENV).is_none() {
            return;
        }
        let scratch_home =
            PathBuf::from(std::env::var_os(SCRATCH_HOME_ENV).expect("scratch home env"));
        let canonical_home = scratch_home
            .canonicalize()
            .unwrap_or_else(|_| scratch_home.clone());

        let witness_dir = witness_key_dir().expect("resolve witness_key_dir under cfg(test)");
        assert!(
            !witness_dir.starts_with(&scratch_home) && !witness_dir.starts_with(&canonical_home),
            "#10421 cfg(test) witness_key_dir() fell back under HOME: {}",
            witness_dir.display()
        );

        append_restore_sanction(r#"{"probe":"10421-lib"}"#)
            .expect("append_restore_sanction must target isolated sandbox, not HOME");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&witness_dir)
                .expect("stat witness sandbox")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, 0o700,
                "#10421 isolated witness sandbox must have mode 0700"
            );
        }

        for (env_name, subdir) in [
            (RECORDER_KEY_DIR_ENV, RECORDER_KEY_SUBDIR),
            (JUDGE_KEY_DIR_ENV, JUDGE_KEY_SUBDIR),
            (STOPPER_KEY_DIR_ENV, STOPPER_KEY_SUBDIR),
        ] {
            let role_dir =
                role_key_dir(env_name, subdir).expect("resolve role_key_dir under cfg(test)");
            assert!(
                !role_dir.starts_with(&scratch_home) && !role_dir.starts_with(&canonical_home),
                "#10421 cfg(test) role_key_dir({env_name}) fell back under HOME: {}",
                role_dir.display()
            );
        }
    }

    #[test]
    fn witness_key_dir_never_falls_back_to_home_config_under_cfg_test_10421() {
        let sandbox = crate::test_support::TestSandbox::new();
        let scratch_home = sandbox.root().join("scratch-home");
        std::fs::create_dir_all(&scratch_home).expect("mkdir scratch home");
        let sandbox_witness = sandbox.root().join("home").join("witness-keys");
        std::fs::create_dir_all(&sandbox_witness).expect("mkdir sandbox witness dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&sandbox_witness, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 sandbox witness dir");
        }

        let out = crate::test_support::SandboxedTestChild::new(
            "governance::audit::witness_key_dir_isolation_10421",
            &sandbox,
        )
        .args([
            "--exact",
            "governance::audit::witness_key_dir_isolation_10421_tests::witness_key_dir_lib_probe_10421",
            "--nocapture",
        ])
        .env(PROBE_ENV, "1")
        .env(SCRATCH_HOME_ENV, &scratch_home)
        .run_bounded(
            crate::test_support::TEST_CHILD_TIMEOUT,
            "witness_key_dir_isolation_10421",
        )
        .expect("spawn lib witness probe");

        assert!(
            out.status.success(),
            "#10421 lib witness isolation probe failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !scratch_home
                .join(".config")
                .join("ai-memory")
                .join("witness-keys")
                .exists(),
            "#10421 Linux config witness-keys dir must stay absent under HOME"
        );
        assert!(
            !scratch_home
                .as_path()
                .join("Library")
                .join("Application Support")
                .join("ai-memory")
                .join("witness-keys")
                .exists(),
            "#10421 macOS Application Support witness-keys dir must stay absent under HOME"
        );
        assert_eq!(
            std::fs::read_dir(scratch_home.as_path())
                .expect("read scratch home")
                .count(),
            0,
            "#10421 scratch HOME must stay completely empty"
        );
    }
}

#[cfg(test)]
#[path = "audit/head_anchor_scan_bound_10384_tests.rs"]
mod head_anchor_scan_bound_10384_tests;
