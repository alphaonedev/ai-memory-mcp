// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Background single-writer thread, exit drain hook, and bounded flush.

#![allow(unsafe_code)]
use std::io::Write;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::mpsc::{Receiver, Sender};

use anyhow::Context;

use super::ack_barrier;
use super::chain::{PendingRow, RowOutcome, append_to_chain, chain_writer};
use super::constants::AUDIT_TRACE_TARGET;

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
pub(super) enum WriteOp {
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
pub(super) fn writer() -> anyhow::Result<&'static Sender<WriteOp>> {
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
pub(super) fn write_batch(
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
pub(super) fn sync_chain() -> std::io::Result<()> {
    let mut guard = chain_writer()
        .lock()
        .map_err(|_| std::io::Error::other("forensic chain mutex poisoned"))?;
    match guard.as_mut() {
        Some(w) => w.sync_written(),
        None => Ok(()),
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

pub(super) fn background_writer_enabled() -> bool {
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
pub(super) fn drain_writer(tx: &Sender<WriteOp>, budget: std::time::Duration) -> DrainOutcome {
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
            let rc = unsafe { super::forensic_io::register_atexit(drain_forensic_writer_at_exit) };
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
pub(super) fn exit_drain_follow_up<W: Write>(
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
    if let Ok(mut f) =
        super::forensic_io::open_for_append_line_aligned(&dir.join(TEST_FORENSIC_WRITER_HELD_FILE))
    {
        let _ = std::io::Write::write_all(&mut f, b"held\n");
    }
    while hold.exists() {
        std::thread::sleep(TEST_HOLD_POLL);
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

/// Test-only: enqueue a raw append directly to the background writer,
/// bypassing the sink + hash chain. Lets tests drive the writer's
/// open/append branches (including the error arm) with arbitrary paths.
#[cfg(test)]
pub(crate) fn enqueue_append_for_test(path: PathBuf, line: String) {
    if let Ok(w) = writer() {
        let _ = w.send(WriteOp::Append { path, line });
    }
}

#[cfg(test)]
use super::forensic_io::{append_record, open_for_append_line_aligned, writer_failure};
#[cfg(test)]
use std::fs::File;

#[cfg(test)]
mod writer_spawn_tests_3164 {
    use super::*;
    use anyhow::Result;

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
