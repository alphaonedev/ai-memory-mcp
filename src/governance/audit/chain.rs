// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Cross-process forensic chain lock and serialized append writer.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey};

use super::constants::{AUDIT_TRACE_TARGET, CHAIN_HEAD_PREV_HASH, FORENSIC_LOCK_FILE};
use super::forensic_io::{
    append_record, daily_path, date_code, open_for_append_line_aligned, open_forensic_file,
    writer_failure,
};
use super::payload::ForensicDecision;
use super::tail::read_chain_tail_as_of;

/// #9864 — whether a row reached its file.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RowOutcome {
    Written,
    NotWritten,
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

/// A row's fields, rendered on the recording thread. `prev_hash` and `sig`
/// are added under the forensic lock by [`append_to_chain`].
pub(super) struct PendingRow {
    pub(super) now: DateTime<Utc>,
    pub(super) actor: String,
    pub(super) decision: String,
    pub(super) kind: &'static str,
    pub(super) rule_id: String,
    pub(super) payload: serde_json::Value,
}

/// What a daily file looked like right after this process last wrote it.
/// Any other appender (or a rewrite) changes at least one field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FileMark {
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
pub(super) struct ChainCursor {
    pub(super) last_hash: String,
    /// `None` = unknown: the next append re-reads the tail.
    pub(super) at: Option<FileMark>,
}

/// The process's appender: owns the chain head, the signing key and the
/// cached daily-file handle. One per process, behind [`chain_writer`].
pub(super) struct ChainWriter {
    pub(super) dir: PathBuf,
    pub(super) signing_key: Option<SigningKey>,
    pub(super) cursor: ChainCursor,
    pub(super) file: Option<(PathBuf, File)>,
    /// #4353 — set when the lock could not be taken; until then an append
    /// waits only [`LOCK_BREAKER_WAIT`] for it, so a holder that never lets go
    /// costs each row that, not the full [`FORENSIC_LOCK_BUDGET`]. Any
    /// successful lock clears it.
    pub(super) lock_contended_until: Option<std::time::Instant>,
    /// #9864 — the background writer syncs after each batch: then a written
    /// row is tracked until [`Self::sync_written`]. Inline mode (CLI) never
    /// syncs, so it tracks nothing and holds no retired handle.
    pub(super) sync_tracked: bool,
    /// A row was written to `file` since its last sync.
    pub(super) unsynced: bool,
    /// Handles replaced (rotation, rewrite) while they held unsynced rows.
    pub(super) retired: Vec<File>,
}

static CHAIN: OnceLock<Mutex<Option<ChainWriter>>> = OnceLock::new();

pub(super) fn chain_writer() -> &'static Mutex<Option<ChainWriter>> {
    CHAIN.get_or_init(|| Mutex::new(None))
}

/// The exclusive lock on [`FORENSIC_LOCK_FILE`], released on drop.
pub(super) struct DirLock(File);

/// #4304 (f2r) — how long one append waits for [`FORENSIC_LOCK_FILE`]. A
/// legitimate holder keeps it for one tail check and one write (milliseconds),
/// but `flock` needs only read access, so a process that can open the file
/// could hold it forever and stall every audited write (the #4332 class). At
/// the bound the append goes ahead unlocked, counted.
pub const FORENSIC_LOCK_BUDGET: std::time::Duration = std::time::Duration::from_secs(1);

/// #4353 — after the lock could not be taken, for this long an append waits
/// only [`LOCK_BREAKER_WAIT`] (the 30 s cool-down of the LLM circuit breaker,
/// `src/llm.rs`). Each further failure extends it; a successful lock ends it.
pub(super) const LOCK_BREAKER_WINDOW: std::time::Duration = std::time::Duration::from_secs(30);

/// #4353 — the wait inside the breaker window: long enough for a legitimate
/// holder (one tail check and one write) to finish.
pub(super) const LOCK_BREAKER_WAIT: std::time::Duration = std::time::Duration::from_millis(50);

/// The first and the largest pause between two `try_lock` attempts.
const LOCK_RETRY_FIRST: std::time::Duration = std::time::Duration::from_millis(1);
const LOCK_RETRY_MAX: std::time::Duration = std::time::Duration::from_millis(50);

impl DirLock {
    /// `None` when the lock cannot be taken within [`FORENSIC_LOCK_BUDGET`].
    /// The caller then re-reads the tail on every append: still correct for
    /// this process, but two unlocked appenders can interleave, so it is
    /// WARNed (once) and counted.
    pub(super) fn acquire_within(dir: &Path, budget: std::time::Duration) -> Option<Self> {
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
pub(super) fn append_to_chain(row: PendingRow) -> Result<RowOutcome> {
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
    pub(super) fn sync_written(&mut self) -> std::io::Result<()> {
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

    pub(super) fn append(&mut self, row: PendingRow) -> Result<RowOutcome> {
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
