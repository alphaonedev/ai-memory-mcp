// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory logs` — operator-facing CLI for the file logging facility
//! (PR-5 of issue #487). Tail, archive, purge, filter.
//!
//! The subcommand operates on the directory configured by
//! `[logging] path = ...` in `config.toml`. When logging is disabled
//! the commands still work against the empty default directory and
//! exit 0 — the CLI is a no-op rather than a hard error so a fresh
//! install isn't surprised.

mod filter;
mod types;

pub use types::{LogsAction, LogsArgs, PurgeArgs, TailArgs};

use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use chrono::Utc;

use crate::cli::CliOutput;
use crate::config::{AppConfig, LoggingConfig};
use crate::log_paths;
use crate::logging::resolve_log_dir_with_override;
use filter::{
    emit_line, enumerate_log_files, line_matches, list_log_candidates, mtime_to_datetime, run_cat,
    run_purge, zstd_compress,
};
use types::{Filters, args_filters};

pub fn run(args: LogsArgs, app_config: &AppConfig, out: &mut CliOutput<'_>) -> Result<()> {
    let logging_cfg = app_config.effective_logging();
    let resolved = resolve_log_dir_with_override(args.log_dir.as_deref(), &logging_cfg)
        .with_context(|| "resolving operational log directory")?;
    let dir = resolved.path.clone();
    let _source: log_paths::PathSource = resolved.source;
    let filters = args_filters(&args);
    match args.action {
        LogsAction::Tail(t) => run_tail(&dir, &filters, &t, out),
        LogsAction::Cat => run_cat(&dir, &filters, out),
        LogsAction::Archive => run_archive(&dir, &logging_cfg, out),
        LogsAction::Purge(p) => run_purge(&dir, &p, app_config, out),
    }
}

/// Followed-file cursor: the path being followed, the byte offset up to which
/// every line has been printed, and (unix) the inode seen at that offset, so a
/// rename-and-recreate of the same path is told apart from plain growth.
struct FollowState {
    path: PathBuf,
    offset: u64,
    id: Option<u64>,
    /// Open handle on the followed inode (kept so a renamed file can be drained).
    file: fs::File,
    /// Up to [`FOLLOW_FINGERPRINT_LEN`] bytes that ended at `offset` when it was
    /// last advanced; empty means unknown. A same-inode truncate that regrows
    /// past `offset` between two polls leaves the length looking like growth,
    /// but these bytes no longer match (#7965).
    fingerprint: Vec<u8>,
    /// Path that could not be opened (newer log file or the followed path
    /// itself): reported once per episode, retried on every poll while the
    /// open handle keeps being followed, and cleared by a successful open
    /// that shows no replacement (#8005, #8108). Only `note_cannot_open` sets it.
    unreadable: Option<PathBuf>,
    /// The same latch for the newest newer-sorting candidate that failed to
    /// open, kept apart from `unreadable` so two failing sources report once
    /// each; cleared when no candidate fails or one is adopted (#8220).
    candidate_unreadable: Option<PathBuf>,
    /// (device, inode, birth time) of every log followed in this session,
    /// oldest first and capped at [`FOLLOW_SEEN_IDENTITIES_MAX`]: a symlink
    /// that points at an earlier log is an alias, never a newer file. The birth
    /// time keeps a new log that inherited a deleted log's inode from being
    /// taken for that log (#8220).
    seen: VecDeque<FileIdentity>,
}

/// How many followed-file identities are remembered; the oldest is dropped
/// first, so a long session stays bounded.
const FOLLOW_SEEN_IDENTITIES_MAX: usize = 64;

/// How many bytes before the cursor are kept to tell a truncate-then-regrow
/// from plain growth. A log line is longer than this in practice, so a
/// rewritten file differs inside the window.
const FOLLOW_FINGERPRINT_LEN: u64 = 64;

impl FollowState {
    /// Cursor at `offset` of the open handle `file`, with the fingerprint of
    /// the bytes just before the cursor.
    fn new(path: PathBuf, offset: u64, id: Option<u64>, file: fs::File) -> Self {
        let fingerprint = read_fingerprint(&file, offset);
        let mut seen = VecDeque::new();
        remember_identity(&mut seen, &file);
        Self {
            path,
            offset,
            id,
            file,
            fingerprint,
            unreadable: None,
            candidate_unreadable: None,
            seen,
        }
    }

    /// True while the bytes before the cursor are the ones last seen there.
    fn fingerprint_holds(&self) -> bool {
        self.fingerprint.is_empty() || read_fingerprint(&self.file, self.offset) == self.fingerprint
    }
}

/// The up-to-[`FOLLOW_FINGERPRINT_LEN`] bytes of `file` that end at `offset`;
/// empty when the cursor is at the start or the read fails (a short read then
/// compares unequal to a stored fingerprint, which reads as truncation).
fn read_fingerprint(file: &fs::File, offset: u64) -> Vec<u8> {
    use std::io::Read as _;
    use std::io::Seek as _;
    use std::io::SeekFrom;
    let len = offset.min(FOLLOW_FINGERPRINT_LEN);
    let mut buf = Vec::new();
    if len == 0 {
        return buf;
    }
    let mut handle = file;
    if handle
        .seek(SeekFrom::Start(offset.saturating_sub(len)))
        .is_err()
    {
        return buf;
    }
    if (&mut handle).take(len).read_to_end(&mut buf).is_err() {
        buf.clear();
    }
    buf
}

/// What one open attempt of the followed path showed.
enum PathProbe {
    /// The path still holds the followed file (or no evidence says otherwise);
    /// carries the length of the file that was opened.
    Same(u64),
    /// The path holds another file; the fresh handle is ready to be adopted.
    Replaced(fs::File),
    /// The path could not be opened; no evidence about its identity.
    Unopenable,
}

/// Note tail when an open failed: a failed open proves neither a rename nor
/// a replacement, so the note only says the open handle keeps being followed.
const NOTE_KEEPING_HANDLE: &str = "still following the open file";
/// Note text written when the cursor moves to the start of a file.
const NOTE_ROTATED: &str = "was rotated or truncated; following from the start";

/// Write the rotation note for `path`.
fn write_rotation_note(out: &mut CliOutput<'_>, path: &Path) -> Result<()> {
    writeln!(out.stderr, "logs: {} {NOTE_ROTATED}", path.display())?;
    Ok(())
}

/// Which source a cannot-open note is about; each has its own latch.
#[derive(Clone, Copy)]
enum NoteSource {
    /// The followed path itself (`state.unreadable`).
    Followed,
    /// A newer-sorting candidate (`state.candidate_unreadable`).
    Candidate,
}

/// Write the cannot-open note once per episode and source (the #8005 shape);
/// a later successful open of the source clears its latch.
///
/// decision: one latch per source over one shared slot, because a failing
/// newer entry and a failing followed file overwrote each other's latch and
/// both notes came back on every poll (#8220).
fn note_cannot_open(
    state: &mut FollowState,
    out: &mut CliOutput<'_>,
    source: NoteSource,
    path: &Path,
    err: &anyhow::Error,
    tail: &str,
) -> Result<()> {
    let slot = match source {
        NoteSource::Followed => &mut state.unreadable,
        NoteSource::Candidate => &mut state.candidate_unreadable,
    };
    if slot.as_deref() != Some(path) {
        writeln!(
            out.stderr,
            "logs: cannot open {}: {err:#}; {tail}",
            path.display()
        )?;
        *slot = Some(path.to_path_buf());
    }
    Ok(())
}

/// True when `err` is a missing path (renamed away or removed).
fn is_not_found(err: &anyhow::Error) -> bool {
    err.downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

/// Open `state.path` ONCE and classify it from the OPENED handle: its
/// identity (inode) and length come from `fstat` on that handle, never from a
/// stat of the path taken before the open. With inodes the inode decides;
/// without, the bytes before the cursor in the handle are compared with the
/// ones last seen (#8027).
///
/// decision: a failed open is never evidence of replacement, one open per
/// poll, and identity plus fingerprint come from the opened handle over a
/// path stat before the open, because a stat followed by an open of the same
/// path only narrows the swap window and can describe a different file than
/// the one adopted (#8117, #8109, #8140, #8141); a successful identical open
/// clears the latch (#8108, #8118). A missing path is quiet: the held handle
/// keeps draining. The failed-open note never claims a rename, since an open
/// error shows none (#8148).
fn probe_path(state: &mut FollowState, out: &mut CliOutput<'_>) -> Result<PathProbe> {
    let path = state.path.clone();
    let opened = open_followed(&path).and_then(|file| {
        let meta = file
            .metadata()
            .with_context(|| crate::errors::msg::opening(path.display()))?;
        Ok((file, meta))
    });
    let (file, meta) = match opened {
        Ok(pair) => pair,
        Err(err) => {
            if !is_not_found(&err) {
                note_cannot_open(
                    state,
                    out,
                    NoteSource::Followed,
                    &path,
                    &err,
                    NOTE_KEEPING_HANDLE,
                )?;
            }
            return Ok(PathProbe::Unopenable);
        }
    };
    let id = file_id(&meta);
    let replaced = if state.id.is_some() && id.is_some() {
        state.id != id
    } else {
        !state.fingerprint.is_empty()
            && state.fingerprint_holds()
            && read_fingerprint(&file, state.offset) != state.fingerprint
    };
    if replaced {
        return Ok(PathProbe::Replaced(file));
    }
    state.unreadable = None;
    if state.id.is_none() {
        state.id = id;
    }
    Ok(PathProbe::Same(meta.len()))
}

/// Stable identity of the file behind `meta`: the inode on unix, `None` where
/// the platform exposes none (size shrink still detects truncation there).
#[cfg(unix)]
fn file_id(meta: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt as _;
    #[cfg(test)]
    if NO_INODE_FOR_TEST.get() {
        return None;
    }
    Some(meta.ino())
}

/// True when the two open handles are the same file (device and inode), so a
/// symlink alias of the followed file is not mistaken for a newer log. Decided
/// on the opened handles, never on paths (#8220).
#[cfg(unix)]
fn same_file(a: &fs::File, b: &fs::File) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    match (a.metadata(), b.metadata()) {
        (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
        _ => false,
    }
}

#[cfg(not(unix))]
fn same_file(_a: &fs::File, _b: &fs::File) -> bool {
    false
}

/// (device, inode, birth time) of the open handle; `None` where the platform exposes none.
#[cfg(unix)]
fn file_identity(file: &fs::File) -> Option<FileIdentity> {
    use std::os::unix::fs::MetadataExt as _;
    file.metadata().ok().map(|m| FileIdentity {
        dev: m.dev(),
        ino: m.ino(),
        born: m.created().ok(),
    })
}

#[cfg(not(unix))]
fn file_identity(_file: &fs::File) -> Option<FileIdentity> {
    None
}

/// Identity of a followed log: device, inode and birth time. A filesystem
/// hands a deleted file's inode to the next file created, so the pair alone
/// cannot tell an old log from a new one; the birth time can. `born` is `None`
/// where the platform or filesystem reports none (#8220). Birth times differ
/// at clock-tick resolution, so two files created within one tick can share
/// one; the inode breaks ties between files alive at the same time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
struct FileIdentity {
    dev: u64,
    ino: u64,
    born: Option<std::time::SystemTime>,
}

/// True when `id` names a log followed earlier in this session. With a birth
/// time the whole identity must match. Without one a reused inode cannot be
/// told from the old file, so the set applies only when `is_symlink` says the
/// candidate is an alias; a plain file is never skipped on (device, inode)
/// alone (#8220). `is_symlink` is lazy: it runs only on the no-birth-time
/// path, so a filesystem that reports birth times pays no extra syscall.
fn seen_contains(
    seen: &VecDeque<FileIdentity>,
    id: &FileIdentity,
    is_symlink: impl FnOnce() -> bool,
) -> bool {
    if id.born.is_some() {
        return seen.contains(id);
    }
    is_symlink() && seen.iter().any(|s| s.dev == id.dev && s.ino == id.ino)
}

/// True when `path` itself (not its target) is a symlink. A missing or
/// unreadable path is not a symlink (false).
fn candidate_is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

/// Record the identity of `file` in `seen`, dropping the oldest entry beyond
/// [`FOLLOW_SEEN_IDENTITIES_MAX`]. A repeat is not stored twice.
fn remember_identity(seen: &mut VecDeque<FileIdentity>, file: &fs::File) {
    let Some(id) = file_identity(file) else {
        return;
    };
    if seen.contains(&id) {
        return;
    }
    if seen.len() >= FOLLOW_SEEN_IDENTITIES_MAX {
        seen.pop_front();
    }
    seen.push_back(id);
}

#[cfg(test)]
thread_local! {
    /// Test hook: make [`file_id`] report no identity on a unix host, to drive
    /// the path a host without inodes takes (#8092).
    static NO_INODE_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
thread_local! {
    /// Test hook: how many times [`open_followed`] ran on this thread (#8109).
    static OPEN_FOLLOWED_CALLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

#[cfg(not(unix))]
fn file_id(_meta: &fs::Metadata) -> Option<u64> {
    None
}

/// Strip one trailing `\n` and one preceding `\r`, the same framing
/// `BufRead::lines` applies.
fn strip_line_end(raw: &str) -> &str {
    let line = raw.strip_suffix('\n').unwrap_or(raw);
    line.strip_suffix('\r').unwrap_or(line)
}

/// Add `read` bytes to `offset` with a checked conversion (PERF-02, PERF-07).
fn advance_offset(offset: u64, read: usize) -> Result<u64> {
    u64::try_from(read)
        .ok()
        .and_then(|r| offset.checked_add(r))
        .ok_or_else(|| anyhow!("log offset overflow"))
}

/// Tail pass: read the last `n` matching lines of `path` and return them with
/// the byte offset the follow phase must start from. The offset is the number
/// of bytes this very read consumed (not a later `metadata` length), so every
/// byte after it is printed by the follow phase exactly once (#7945).
/// With `hold_tail` an unterminated final fragment is neither returned nor
/// counted in the offset: the follow phase reads it whole once its newline
/// arrives, so a line is never printed in two halves (#7963). Without it (a
/// plain tail, nothing follows) the fragment is returned as a line.
/// `after_read` runs after the read (a no-op in production; tests append there
/// to inject the race deterministically).
fn tail_then_offset_with(
    path: &Path,
    n: usize,
    filters: &Filters,
    hold_tail: bool,
    after_read: impl FnOnce(),
) -> Result<(Vec<String>, u64, Option<u64>, fs::File)> {
    let f = fs::File::open(path).with_context(|| crate::errors::msg::opening(path.display()))?;
    let id = f.metadata().ok().as_ref().and_then(file_id);
    let mut reader = BufReader::new(f);
    let mut keep: Vec<String> = Vec::with_capacity(n);
    let mut offset: u64 = 0;
    let mut raw: Vec<u8> = Vec::new();
    loop {
        raw.clear();
        let read = reader.read_until(b'\n', &mut raw)?;
        if read == 0 || (hold_tail && raw.last() != Some(&b'\n')) {
            break;
        }
        offset = advance_offset(offset, read)?;
        let decoded = String::from_utf8_lossy(&raw);
        let line = strip_line_end(&decoded);
        if !line_matches(line, filters) {
            continue;
        }
        keep.push(line.to_string());
        if keep.len() > n {
            keep.remove(0);
        }
    }
    after_read();
    Ok((keep, offset, id, reader.into_inner()))
}

/// Read the lines at or after `offset` from an open handle. A trailing
/// fragment without its newline is left for the next poll so no line is printed
/// in two halves, unless `flush_tail` is set (the file is being abandoned, so
/// no newline will ever follow). Each decoded line goes to `sink` as it is
/// read, so memory stays constant however much is unread (#8064); a sink error
/// ends the read and is returned. Returns the offset just past the last byte
/// consumed.
fn read_lines_from_handle(
    file: &mut fs::File,
    offset: u64,
    flush_tail: bool,
    sink: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<u64> {
    use std::io::Seek as _;
    use std::io::SeekFrom;
    file.seek(SeekFrom::Start(offset))?;
    let mut reader = BufReader::new(file);
    let mut end = offset;
    let mut raw: Vec<u8> = Vec::new();
    loop {
        raw.clear();
        let read = reader.read_until(b'\n', &mut raw)?;
        if read == 0 || (raw.last() != Some(&b'\n') && !flush_tail) {
            break;
        }
        end = advance_offset(end, read)?;
        // decision: lossy decode of a COMPLETE line over `read_line`, because
        // `read_line` validates UTF-8 before the held-fragment check and a
        // fragment ending inside a multi-byte character would abort the
        // command (#8006); bytes are decoded only once the newline is in.
        sink(strip_line_end(&String::from_utf8_lossy(&raw)))?;
    }
    Ok(end)
}

/// Open `path` as the followed handle: with `O_NONBLOCK`, and only a regular file.
///
/// decision: `O_NONBLOCK` plus `fstat` on the opened handle over a path stat
/// before a blocking open, because a FIFO at the name would otherwise hang the
/// poll loop in `open(2)` and a stat then an open of the same path leaves a
/// swap window; any non-regular file is the same unopenable posture as a
/// failed open (#8221, ERRORS-02).
fn open_followed(path: &Path) -> Result<fs::File> {
    #[cfg(test)]
    OPEN_FOLLOWED_CALLS.set(OPEN_FOLLOWED_CALLS.get() + 1);
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .with_context(|| crate::errors::msg::opening(path.display()))?;
    let is_regular = file
        .metadata()
        .with_context(|| crate::errors::msg::opening(path.display()))?
        .file_type()
        .is_file();
    if !is_regular {
        return Err(anyhow!("not a regular file"))
            .with_context(|| crate::errors::msg::opening(path.display()));
    }
    Ok(file)
}

/// Print every line the followed file gained since `state.offset`, reading the
/// OPEN handle (it stays valid after the path is renamed away, #7950). With
/// `flush_tail` an unterminated final fragment is printed too.
fn drain_followed(
    state: &mut FollowState,
    filters: &Filters,
    out: &mut CliOutput<'_>,
    flush_tail: bool,
) -> Result<()> {
    let Ok(meta) = state.file.metadata() else {
        return Ok(());
    };
    if meta.len() <= state.offset {
        return Ok(());
    }
    let end = read_lines_from_handle(&mut state.file, state.offset, flush_tail, &mut |line| {
        if line_matches(line, filters) {
            emit_line(line, filters, out)?;
        }
        Ok(())
    })?;
    state.offset = end;
    state.fingerprint = read_fingerprint(&state.file, end);
    Ok(())
}

/// Switch the cursor to `path` at offset 0 with the handle `file` the caller
/// already opened.
fn switch_to(state: &mut FollowState, path: PathBuf, file: fs::File) {
    state.id = file.metadata().ok().as_ref().and_then(file_id);
    remember_identity(&mut state.seen, &file);
    state.file = file;
    state.path = path;
    state.offset = 0;
    state.fingerprint.clear();
    state.unreadable = None;
}

/// One poll of `logs tail --follow`: handle rotation (a newer-named file, a
/// new inode under the same name, or a shrunk file), then print new lines. The
/// old handle is always read to EOF before the cursor moves to a new file.
fn follow_poll(
    dir: &Path,
    state: &mut FollowState,
    filters: &Filters,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    // decision: compare each candidate against the followed path with the
    // module's own ordering (`list_log_candidates` sorts by path, the rolling
    // appender's date suffix) over keeping a set of seen paths, because `>`
    // needs no extra state and an older file can never win once the followed
    // newest file is renamed away or removed (#7964).
    let newer: Vec<PathBuf> = list_log_candidates(dir)?
        .into_iter()
        .filter(|p| *p > state.path)
        .collect();
    let mut switched = false;
    if !newer.is_empty() {
        // Rotation by name: finish the old file, then follow the new one from 0.
        // decision: open the newer file BEFORE leaving the old one over
        // switching blind, because an unreadable newer file would otherwise
        // blind the follower for good (a larger name never moves back); walk
        // the candidates from the newest down and adopt the first that opens
        // as a regular file, because one non-regular entry sorting above the
        // real rotated log (a directory, a FIFO) would otherwise shadow it on
        // every poll (#8222). The highest failure is reported once and the old
        // file keeps being followed while no candidate opens (#8005, ERRORS-02).
        let mut skipped: Option<(PathBuf, anyhow::Error)> = None;
        let mut adopted: Option<(PathBuf, fs::File)> = None;
        for candidate in newer.into_iter().rev() {
            match open_followed(&candidate) {
                // An alias of the followed file, or of any log followed earlier
                // in this session (a symlink to it), is not newer.
                // decision: bounded set of followed identities over a path
                // blacklist because identities survive renames and the probe
                // is identity-based; the birth time is part of the identity
                // because a deleted log's inode is reused (#8220).
                Ok(file)
                    if same_file(&state.file, &file)
                        || file_identity(&file).is_some_and(|id| {
                            seen_contains(&state.seen, &id, || candidate_is_symlink(&candidate))
                        }) => {}
                Ok(file) => {
                    adopted = Some((candidate, file));
                    break;
                }
                Err(err) => {
                    skipped.get_or_insert((candidate, err));
                }
            }
        }
        if let Some((path, file)) = adopted {
            drain_followed(state, filters, out, true)?;
            switch_to(state, path, file);
            switched = true;
        }
        // decision: write the skip note after the adoption, naming the file
        // actually followed, over before it with the old name, and keep the
        // candidate latch across a switch, because the skipped entry still
        // sorts above the new file and would otherwise be re-reported on
        // every later poll under a stale "still following" name (#8220).
        if let Some((path, err)) = skipped {
            let verb = if switched {
                "following"
            } else {
                "still following"
            };
            let tail = format!("{verb} {}", state.path.display());
            note_cannot_open(state, out, NoteSource::Candidate, &path, &err, &tail)?;
        } else {
            state.candidate_unreadable = None;
        }
    } else {
        state.candidate_unreadable = None;
    }
    if !switched {
        // decision: run the followed file's checks whenever no newer candidate
        // was adopted over only when none exists, because a candidate that
        // fails to open (a dangling symlink, an unreadable file) would
        // otherwise skip the truncation and replacement checks on every
        // poll and the drain would resume at a stale offset (#8220).
        // Rename-and-recreate: the writer may still have appended to the
        // renamed file, which only the old handle can reach.
        // decision: open the path BEFORE leaving the old handle (#8062,
        // #8063, ERRORS-02) and read identity and length from that handle.
        match probe_path(state, out)? {
            PathProbe::Replaced(file) => {
                let path = state.path.clone();
                drain_followed(state, filters, out, true)?;
                write_rotation_note(out, &path)?;
                switch_to(state, path, file);
            }
            PathProbe::Unopenable => {}
            PathProbe::Same(len) => {
                if len < state.offset || !state.fingerprint_holds() {
                    // decision: a short prefix fingerprint of the bytes before
                    // the cursor over mtime+len or a content hash, because it
                    // costs one 64-byte read per poll, needs no clock, and
                    // sees a same-inode truncate that regrows past the old
                    // offset within one poll (#7965). It misses only a
                    // rewrite whose last 64 bytes before the cursor are
                    // byte-identical to the old ones.
                    write_rotation_note(out, &state.path)?;
                    state.offset = 0;
                    state.fingerprint.clear();
                }
            }
        }
    }
    drain_followed(state, filters, out, false)
}

/// Poll loop of `logs tail --follow`, resuming at `state.offset`.
fn follow_from(
    dir: &Path,
    state: &mut FollowState,
    filters: &Filters,
    args: &TailArgs,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let mut polls: u64 = 0;
    loop {
        std::thread::sleep(Duration::from_millis(args.follow_interval_ms));
        polls += 1;
        follow_poll(dir, state, filters, out)?;
        if args.max_polls > 0 && polls >= args.max_polls {
            return Ok(());
        }
    }
}

fn run_tail(dir: &Path, filters: &Filters, args: &TailArgs, out: &mut CliOutput<'_>) -> Result<()> {
    run_tail_with(dir, filters, args, out, || {})
}

/// `run_tail` with a hook that runs right after the tail pass read the file
/// (a no-op in production; tests append there to inject the #7945 race through
/// the whole hand-off, not just the seam).
fn run_tail_with(
    dir: &Path,
    filters: &Filters,
    args: &TailArgs,
    out: &mut CliOutput<'_>,
    after_read: impl FnOnce(),
) -> Result<()> {
    let files = enumerate_log_files(dir)?;
    let Some(latest) = files.last().cloned() else {
        return Ok(());
    };
    let (initial, offset, id, file) =
        tail_then_offset_with(&latest, args.lines, filters, args.follow, after_read)?;
    for line in &initial {
        emit_line(line, filters, out)?;
    }
    if !args.follow {
        return Ok(());
    }
    let mut state = FollowState::new(latest, offset, id, file);
    follow_from(dir, &mut state, filters, args, out)
}

fn run_archive(dir: &Path, cfg: &LoggingConfig, out: &mut CliOutput<'_>) -> Result<()> {
    let retention_days = i64::from(cfg.retention_days.unwrap_or(90));
    let cutoff = Utc::now() - chrono::Duration::days(retention_days);
    let mut compressed: u64 = 0;
    let mut total_in: u64 = 0;
    let mut total_out: u64 = 0;

    for f in enumerate_log_files(dir)? {
        let mtime = fs::metadata(&f)
            .and_then(|m| m.modified())
            .ok()
            .and_then(mtime_to_datetime);
        let Some(mtime) = mtime else {
            continue;
        };
        if mtime >= cutoff {
            continue;
        }
        let in_bytes = fs::read(&f).with_context(|| crate::errors::msg::reading(f.display()))?;
        let in_size = in_bytes.len() as u64;
        let out_path = f.with_extension(format!(
            "{}.zst",
            f.extension().and_then(|e| e.to_str()).unwrap_or("log")
        ));
        let compressed_bytes = zstd_compress(&in_bytes)?;
        let out_size = compressed_bytes.len() as u64;
        fs::write(&out_path, &compressed_bytes)
            .with_context(|| crate::errors::msg::writing(out_path.display()))?;
        fs::remove_file(&f).with_context(|| format!("removing {}", f.display()))?;
        compressed += 1;
        total_in += in_size;
        total_out += out_size;
    }
    writeln!(
        out.stdout,
        "archived {compressed} log file(s): {total_in} bytes -> {total_out} bytes"
    )?;
    Ok(())
}

#[cfg(test)]
mod test_helpers {
    /// Make a FIFO at `path` (no shell, no subprocess).
    #[cfg(unix)]
    pub(super) fn make_fifo(path: &std::path::Path) {
        use std::os::unix::ffi::OsStrExt as _;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path that outlives the call.
        let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o644) };
        assert_eq!(rc, 0, "mkfifo failed");
    }
}

#[cfg(test)]
#[path = "logs/archive_purge_tests.rs"]
mod archive_purge_tests;
#[cfg(test)]
#[path = "logs/follow_edge_tests.rs"]
mod follow_edge_tests;
#[cfg(test)]
#[path = "logs/tail_tests.rs"]
mod tail_tests;
