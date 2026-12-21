// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8679 - file-mode discipline for the pre-migration snapshot.
//!
//! `VACUUM INTO` creates its target with the process umask, so a snapshot of an
//! owner-only (0600) database could land world-readable. The snapshot is a
//! full copy of the durable tier and must be exactly as private as its source.
//! [`vacuum_into_private`] therefore fills an owner-only file staged in a
//! private (0700) directory ([`stage_beside`]), settles the source's permission
//! bits through the staged HANDLE, and publishes it by a no-replace link. Any
//! failure removes the staged file and surfaces as an error so the migration
//! does not proceed without a private snapshot (fail closed).
//!
//! #8950 - the same module is the ONE no-follow write path for a file the
//! product creates at a predictable name ([`stage_beside`] then
//! [`NoFollowStage::publish`]): nothing that sits at the destination name, a
//! symlink above all, is ever followed, chmod-ed or replaced. Nothing here
//! writes or chmods a final name BY NAME.

use anyhow::{Context, Result};
use std::path::Path;

/// Owner read/write only: the mode of a snapshot whose source mode is unknown.
#[cfg(unix)]
const OWNER_ONLY_MODE: u32 = 0o600;
/// Permission bits copied from the source (no setuid/setgid/sticky).
#[cfg(unix)]
const PERMISSION_BITS: u32 = 0o777;

/// The `what` of the pre-migration snapshot in every refusal.
const PRE_MIGRATION_WHAT: &str = "pre-migration snapshot";

/// `VACUUM INTO` the database behind `conn` as a NEW snapshot at `dest`
/// (#8679 mode, #8950 no-follow): staged privately beside `dest`, filled by
/// name only inside the private staging directory, the staged name proven to
/// still be the staged file, the source's mode set through the handle,
/// fsynced, then published without replacing anything at `dest`.
///
/// # Errors
/// Something sits at `dest`, the stage, `VACUUM INTO`, mode, fsync or
/// identity check fails, or the publish is refused.
pub(super) fn vacuum_into_private(
    conn: &rusqlite::Connection,
    dest: &Path,
    source: &Path,
) -> Result<()> {
    let stage = stage_beside(dest, PRE_MIGRATION_WHAT)?;
    #[cfg(test)]
    seam::fire(seam::Point::Fill, dest);
    // Single-quote-escape the target for the SQL string literal (the path is
    // crate-derived, but doubling quotes is the correct hygiene).
    let staged = stage.path().to_string_lossy().replace('\'', "''");
    conn.execute(&format!("VACUUM INTO '{staged}'"), [])
        .with_context(|| format!("VACUUM INTO the staged {}", stage.path().display()))?;
    #[cfg(test)]
    seam::fire(seam::Point::Filled, dest);
    stage.verify_identity()?;
    settle_mode_to_source(stage.file(), source)?;
    stage.sync_file()?;
    let (file, durability) = stage.publish()?;
    drop(file);
    // #10214: a snapshot not confirmed durable is no safety net, so the
    // migration does not proceed (fail closed); the snapshot stays on disk.
    require_durable(durability)
}

pub(crate) use crate::models::fs_durability::{
    Durability, NoFollowStage, NotDurable, NotDurableReport, PublishAt, inspect_io_err,
    open_new_private_io, refuse_occupied, refuse_symlink, require_durable, stage_beside,
    stage_in_private_dir, symlink_refusal, sync_dir, sync_parent_dir,
};
#[cfg(test)]
pub(crate) use crate::models::fs_durability::{KEPT_ON_DISK_NOTE, SYMLINK_REFUSAL_TAIL};

/// Give the staged snapshot the source database's permission bits, through
/// its HANDLE (`fchmod`), never by name. An unreadable source mode yields
/// owner-only (the stricter answer). Non-unix: a no-op, the platform has no
/// permission bits to copy (the file keeps the mode its create gave it).
fn settle_mode_to_source(file: &std::fs::File, source: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(source).map_or(OWNER_ONLY_MODE, |meta| {
            meta.permissions().mode() & PERMISSION_BITS
        });
        file.set_permissions(std::fs::Permissions::from_mode(mode))
            .context("set pre-migration snapshot mode through its handle")?;
    }
    #[cfg(not(unix))]
    {
        let _ = (file, source);
    }
    Ok(())
}

/// Test-only seam (`cfg(test)`, absent from every non-test build): a hook a
/// test runs at a named point of a snapshot write, a `link(2)` errno to
/// inject, and the log of every link call. All three are per thread.
#[cfg(test)]
pub(crate) mod seam {
    use std::cell::{Cell, RefCell};
    use std::path::{Path, PathBuf};

    /// Where the hook runs: before the writer fills the snapshot, after, and
    /// (with the STAGING name as the path) right after a successful link.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Point {
        Fill,
        Filled,
        Linked,
    }

    /// #10214 — the steps of a durable replace a test can fail: the staged
    /// file's fsync, the rename over the destination, and the fsync of the
    /// destination's directory.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Step {
        FileSync,
        Rename,
        DirSync,
    }

    type Hook = Box<dyn FnMut(Point, &Path)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = RefCell::new(None);
        static LINK_ERRNO: Cell<Option<i32>> = const { Cell::new(None) };
        static LINK_CALLS: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
        static STEP_ERRNO: Cell<Option<(Step, i32)>> = const { Cell::new(None) };
        static DIR_SYNCS: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
        static STEP_AT: Cell<Option<(Step, i32, u32)>> = const { Cell::new(None) };
    }

    /// Test-seam errno constants shared with sibling unit-test modules (#10355).
    pub(crate) const ERRNO_EIO: i32 = libc::EIO;
    pub(crate) const ERRNO_ENOSPC: i32 = libc::ENOSPC;

    /// Fail every later `step` of this thread with `errno` (#10214).
    pub(crate) fn inject_step_errno(step: Step, errno: i32) {
        STEP_ERRNO.with(|e| e.set(Some((step, errno))));
    }

    /// Fail only the `nth` (1-based) later `step` of this thread with
    /// `errno`; every other one succeeds (#10253: a failure point inside a
    /// multi-file sequence).
    pub(crate) fn inject_step_errno_at(step: Step, errno: i32, nth: u32) {
        STEP_AT.with(|e| e.set(Some((step, errno, nth))));
    }

    /// The one-shot failure of [`inject_step_errno_at`], counted down.
    fn step_at(step: Step) -> Option<std::io::Error> {
        let (failing, errno, nth) = STEP_AT.with(Cell::get)?;
        if failing != step {
            return None;
        }
        if nth > 1 {
            STEP_AT.with(|e| e.set(Some((failing, errno, nth - 1))));
            return None;
        }
        STEP_AT.with(|e| e.set(None));
        Some(std::io::Error::from_raw_os_error(errno))
    }

    /// The directories fsynced so far on this thread (and forget them).
    pub(crate) fn take_dir_syncs() -> Vec<PathBuf> {
        DIR_SYNCS.with(|c| std::mem::take(&mut *c.borrow_mut()))
    }

    /// Record `step` at `path` and return the injected failure, if any.
    pub(crate) fn on_step(step: Step, path: &Path) -> Option<std::io::Error> {
        if step == Step::DirSync {
            DIR_SYNCS.with(|c| c.borrow_mut().push(path.to_path_buf()));
        }
        if let Some(injected) = step_at(step) {
            return Some(injected);
        }
        match STEP_ERRNO.with(Cell::get) {
            Some((failing, errno)) if failing == step => {
                Some(std::io::Error::from_raw_os_error(errno))
            }
            _ => None,
        }
    }

    /// Run `hook(point, dest)` at every [`fire`] of this thread.
    pub(crate) fn set_hook(hook: impl FnMut(Point, &Path) + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    /// Fail every later link call of this thread with `errno`.
    pub(crate) fn inject_link_errno(errno: Option<i32>) {
        LINK_ERRNO.with(|e| e.set(errno));
    }

    /// The destinations of the link calls so far (and forget them).
    pub(crate) fn take_link_calls() -> Vec<PathBuf> {
        LINK_CALLS.with(|c| std::mem::take(&mut *c.borrow_mut()))
    }

    /// Clear the hook, the injected errno and the call log.
    pub(crate) fn reset() {
        HOOK.with(|h| h.borrow_mut().take());
        inject_link_errno(None);
        drop(take_link_calls());
        STEP_ERRNO.with(|e| e.set(None));
        STEP_AT.with(|e| e.set(None));
        drop(take_dir_syncs());
    }

    pub(crate) fn fire(point: Point, dest: &Path) {
        let hook = HOOK.with(|h| h.borrow_mut().take());
        if let Some(mut hook) = hook {
            hook(point, dest);
            HOOK.with(|h| *h.borrow_mut() = Some(hook));
        }
    }

    pub(crate) fn on_link(dest: &Path) -> Option<std::io::Error> {
        LINK_CALLS.with(|c| c.borrow_mut().push(dest.to_path_buf()));
        LINK_ERRNO
            .with(Cell::get)
            .map(std::io::Error::from_raw_os_error)
    }
}

/// How many numbered names [`write_new_private_unique`] tries after `dest`.
pub(crate) const UNIQUE_NAME_ATTEMPTS: u32 = 1000;

/// `dest` with `.{n}` appended to its file name.
fn numbered(dest: &Path, n: u32) -> std::path::PathBuf {
    let mut name = dest.as_os_str().to_owned();
    name.push(format!(".{n}"));
    std::path::PathBuf::from(name)
}

/// A NEW owner-only fsynced file at the first FREE name of `dest`, `dest.1`,
/// `dest.2`, ...: two backups taken in the same clock tick keep both copies
/// instead of the second failing (or, before #8950, overwriting the first).
/// A symlink at any tried name is refused, never skipped. Returns the name
/// written and its [`Durability`] (#10214: a failed directory fsync is
/// [`Durability::NotDurable`] with the file in place, never an `Err`).
///
/// # Errors
/// Nothing is written: a symlink sits at a tried name, all
/// [`UNIQUE_NAME_ATTEMPTS`] numbered names are taken, or the stage, write,
/// fsync or publish fails.
pub(crate) fn write_new_private_unique(
    dest: &Path,
    what: &'static str,
    bytes: &[u8],
) -> Result<(std::path::PathBuf, Durability)> {
    let mut stage = stage_in_private_dir(dest, what)?;
    stage.write_all(bytes)?;
    stage.sync_file()?;
    for n in 0..=UNIQUE_NAME_ATTEMPTS {
        let candidate = if n == 0 {
            dest.to_path_buf()
        } else {
            numbered(dest, n)
        };
        match stage.publish_at(&candidate)? {
            PublishAt::Published(durability) => return Ok((candidate, durability)),
            PublishAt::Taken => {}
        }
    }
    anyhow::bail!(
        "refusing to write {what} {}: it and {UNIQUE_NAME_ATTEMPTS} numbered names beside it are taken",
        dest.display()
    )
}

/// Replace the product-owned file at `dest` with `bytes` (owner-only,
/// fsynced) by a rename, refusing a symlink at the name instead of following
/// or replacing it. A regular file there is replaced; an absent one created.
/// #10214: the rename is made durable by an fsync of `dest`'s directory.
///
/// `dest` holds exactly the before or the after bytes. An `Err` means NOT
/// written: a failure up to and including the rename leaves the old file (or
/// none) and removes the stage. After the rename the new file is in place and
/// the directory fsync's outcome is returned as [`Durability`]; a failure
/// there is [`Durability::NotDurable`], never swallowed and never an `Err`.
///
/// # Errors
/// Not written: a symlink sits at `dest`, or the stage, write, fsync or
/// rename fails.
pub(crate) fn write_replacing(dest: &Path, what: &'static str, bytes: &[u8]) -> Result<Durability> {
    refuse_symlink(dest)?;
    let mut stage = stage_in_private_dir(dest, what)?;
    stage.write_all(bytes)?;
    stage.sync_file()?;
    stage.verify_identity()?;
    refuse_symlink(dest)?;
    rename_replacing(&stage.name.path, dest)
        .with_context(|| format!("replacing {what} {} (#10214)", dest.display()))?;
    stage.name.armed = false;
    Ok(sync_parent_dir(dest, what))
}

/// [`write_replacing`] that preserves the existing regular file's Unix mode
/// bits when `dest` already exists (#10355). For a host-owned config file
/// (such as `~/.claude/settings.json`), the mode is settled through the
/// staged handle (`fchmod`, never by name) before fsync and atomic rename;
/// when `dest` does not exist yet, it lands owner-only (`0o600`). A symlink
/// at `dest` is refused, never followed.
///
/// # Errors
/// Not written: a symlink sits at `dest`, or inspecting `dest`, staging,
/// writing, setting permissions, fsyncing, or renaming fails.
pub(crate) fn write_replacing_preserving_mode(
    dest: &Path,
    what: &'static str,
    bytes: &[u8],
) -> Result<Durability> {
    #[cfg(not(unix))]
    refuse_symlink(dest)?;
    #[cfg(unix)]
    let existing_mode = {
        use std::os::unix::fs::PermissionsExt;
        match std::fs::symlink_metadata(dest) {
            Ok(meta) if meta.file_type().is_symlink() => anyhow::bail!(symlink_refusal(dest)),
            Ok(meta) => Some(meta.permissions().mode() & PERMISSION_BITS),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(inspect_io_err(e, dest));
            }
        }
    };
    let mut stage = stage_in_private_dir(dest, what)?;
    stage.write_all(bytes)?;
    #[cfg(unix)]
    if let Some(mode) = existing_mode {
        use std::os::unix::fs::PermissionsExt;
        stage
            .file()
            .set_permissions(std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("preserving mode {mode:o} for {what} {}", dest.display()))?;
    }
    stage.sync_file()?;
    stage.verify_identity()?;
    refuse_symlink(dest)?;
    rename_replacing(&stage.name.path, dest)
        .with_context(|| format!("replacing {what} {} (#10214)", dest.display()))?;
    stage.name.armed = false;
    Ok(sync_parent_dir(dest, what))
}

/// The ONE replacing `rename(2)` of the funnel (the test seam sees it).
fn rename_replacing(staged: &Path, dest: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if let Some(injected) = seam::on_step(seam::Step::Rename, dest) {
        return Err(injected);
    }
    std::fs::rename(staged, dest)
}
