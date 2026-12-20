// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure durability outcome types for no-follow staged file publication (#10214).
//!
//! Lifted to L0 (`models`) so L1 (`identity`) and L3 (`store`, `storage`) share
//! one definition without upward edges. Zero `rusqlite`, `sqlx`, `libc`, or
//! process-global statics (test seams remain in `crate::storage::snapshot_file`).

use std::path::{Path, PathBuf};

use anyhow::Result;

/// #10329 — the head of the stderr note [`NotDurableReport::fail_on`]
/// prints when a command fails with files written but not confirmed durable.
pub(crate) const KEPT_ON_DISK_NOTE: &str =
    "note: the command failed, and its files are kept on disk:";

/// #10310 — the head of the context [`NotDurableReport::context_on`] puts on
/// a later error: the files it names are on disk, not confirmed durable.
pub(crate) const WRITTEN_BEFORE_THE_ERROR: &str =
    "files written before this error are kept on disk";

/// Outcome of a publish whose new file IS in place at its final name (#10214).
#[must_use = "a NotDurable outcome must be reported: the file is written but not confirmed durable"]
#[derive(Debug)]
pub(crate) enum Durability {
    /// The new file and its directory entry are fsynced.
    Durable,
    /// The new file is in place; its directory fsync failed.
    NotDurable(NotDurable),
}

/// "Written, not confirmed durable": the complete new file is at `dest`, the
/// fsync of `dir` failed with `source` (#10214).
#[derive(Debug)]
pub(crate) struct NotDurable {
    what: String,
    dest: PathBuf,
    dir: PathBuf,
    source: std::io::Error,
}

impl NotDurable {
    /// `what` at `dest` is written; the fsync of `dir` failed with `source`.
    pub(crate) fn new(what: &str, dest: &Path, dir: &Path, source: std::io::Error) -> Self {
        Self {
            what: what.to_owned(),
            dest: dest.to_path_buf(),
            dir: dir.to_path_buf(),
            source,
        }
    }

    /// The written file.
    #[cfg(test)]
    pub(crate) fn dest(&self) -> &Path {
        &self.dest
    }

    /// The OS error code of the failed directory fsync, when it has one.
    #[cfg(test)]
    pub(crate) fn raw_os_error(&self) -> Option<i32> {
        self.source.raw_os_error()
    }
}

impl std::fmt::Display for NotDurable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} is written but not confirmed durable: the fsync of its directory {} failed \
             ({}), so it may not survive a crash (#10214)",
            self.what,
            self.dest.display(),
            self.dir.display(),
            self.source
        )
    }
}

impl std::error::Error for NotDurable {}

impl From<NotDurable> for std::io::Error {
    fn from(not_durable: NotDurable) -> Self {
        Self::new(not_durable.source.kind(), not_durable)
    }
}

/// Turn a single publish outcome into the caller's result: `Ok` when durable,
/// else the [`NotDurable`] report as the error (the file stays).
///
/// # Errors
///
/// The file is written but not confirmed durable.
pub(crate) fn require_durable(durability: Durability) -> Result<()> {
    match durability {
        Durability::Durable => Ok(()),
        Durability::NotDurable(not_durable) => Err(anyhow::Error::new(not_durable)),
    }
}

/// #10214 — the not-durable outcomes of a multi-file sequence, collected
/// while the sequence runs to its end and reported once at the end, so a
/// failed directory fsync never stops a later file from being written.
#[must_use = "finish() the report: a NotDurable outcome must reach the caller"]
#[derive(Debug, Default)]
pub(crate) struct NotDurableReport(Vec<NotDurable>);

impl NotDurableReport {
    /// An empty report.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Record one publish outcome.
    pub(crate) fn note(&mut self, durability: Durability) {
        match durability {
            Durability::Durable => {}
            Durability::NotDurable(not_durable) => self.0.push(not_durable),
        }
    }

    /// Whether every file noted so far is durable (#10291).
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `Ok` when every file is durable; otherwise the report as the error
    /// (every file named is written).
    ///
    /// # Errors
    /// At least one file is not confirmed durable.
    pub(crate) fn finish(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(anyhow::Error::new(self))
        }
    }

    /// #10310 — keep this report on a LATER error of the same sequence.
    pub(crate) fn context_on(self, err: anyhow::Error) -> anyhow::Error {
        if self.0.is_empty() {
            err
        } else {
            err.context(format!("{WRITTEN_BEFORE_THE_ERROR}: {self}"))
        }
    }

    /// #10309 — move every outcome of `other` (a sub-sequence) into this report.
    pub(crate) fn absorb(&mut self, other: Self) {
        self.0.extend(other.0);
    }

    /// #10329 — the CLI end of a sequence, called before any stdout.
    ///
    /// # Errors
    /// At least one file is not confirmed durable (the typed report).
    pub(crate) fn fail_on(self, stderr: &mut dyn std::io::Write) -> Result<()> {
        if self.0.is_empty() {
            return Ok(());
        }
        // Best effort (#10343): the report below is the outcome either way.
        let _note_write_ignored = writeln!(stderr, "{KEPT_ON_DISK_NOTE} {self}");
        Err(anyhow::Error::new(self))
    }
}

impl std::fmt::Display for NotDurableReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0.as_slice() {
            [] => f.write_str("every file is written and durable"),
            [one] => one.fmt(f),
            many => {
                write!(
                    f,
                    "{} files are written but not confirmed durable: ",
                    many.len()
                )?;
                for (i, not_durable) in many.iter().enumerate() {
                    if i > 0 {
                        f.write_str("; ")?;
                    }
                    not_durable.fmt(f)?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for NotDurableReport {}
