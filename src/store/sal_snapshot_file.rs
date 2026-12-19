// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure durability outcome types for no-follow staged file publication
//! (#10214, `ai-memory-sal` L3 leaf).
//!
//! Zero `rusqlite`/`sqlx` dependencies and zero process-global statics (test
//! seams remain in `crate::storage::snapshot_file`). Re-exported from
//! `crate::storage::snapshot_file` so existing callers compile unchanged.

use std::path::{Path, PathBuf};

use anyhow::Result;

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
