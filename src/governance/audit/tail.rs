// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Forensic tail reading, future-dated file screening, and outage deferral.

use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};

use super::constants::AUDIT_TRACE_TARGET;
use super::forensic_io::{
    daily_path, is_future_dated, list_forensic_files, open_forensic_file,
    open_forensic_file_for_read, today_code,
};
use super::payload::ForensicDecision;

/// v1.0.0 #2584 — how far back from EOF [`read_chain_tail`] reads while
/// hunting the last parseable forensic row.
///
/// The chain tail is ONE line, so a bounded suffix is all that is needed
/// in the healthy case. The window is generous enough to skip past a
/// long run of damaged / truncated trailing lines (a real possibility
/// after a SIGKILL mid-append) before the exact full-scan fallback
/// engages, and small enough that reading it is a single-digit-
/// microsecond operation on any corpus.
pub(super) const CHAIN_TAIL_WINDOW_BYTES: u64 = 256 * 1024;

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

pub(super) fn tail_unreadable(path: &Path, cause: impl Into<String>) -> anyhow::Error {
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
pub(super) fn emit_forensic_sink_unavailable_on(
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
pub(super) enum FileTail {
    /// No non-blank line.
    Empty,
    /// Non-blank lines, none of them a complete forensic row.
    NoParseableRow,
    /// The `self_hash` of its last PARSEABLE row.
    Row(String),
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
pub(super) fn read_chain_tail(dir: &Path) -> Result<Option<String>> {
    read_chain_tail_as_of(dir, today_code())
}

pub(super) fn read_chain_tail_as_of(dir: &Path, today: i64) -> Result<Option<String>> {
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
pub(super) fn read_file_tail(path: &Path) -> Result<FileTail> {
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
pub(super) fn read_chain_tail_from_suffix(path: &Path) -> Result<Option<FileTail>> {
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
pub(super) fn read_chain_tail_full_scan(path: &Path) -> Result<FileTail> {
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

/// #4302 — prove the forensic sink can append: the directory accepts a new
/// file (a probe file, removed again; never a `forensic-*` name, so the tail
/// walk never sees it) and today's daily file, when it already exists, opens
/// for append. Nothing is written to a forensic file.
pub(super) fn probe_forensic_writable(dir: &Path, now: &DateTime<Utc>) -> Result<()> {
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
