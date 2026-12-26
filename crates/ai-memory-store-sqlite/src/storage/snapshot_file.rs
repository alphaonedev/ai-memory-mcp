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

/// Run `VACUUM INTO ?1` targeting a privately staged [`NoFollowStage`] handle
/// (`#8950` + `#10830` `ARCH-10`), keeping the single `VACUUM INTO` statement
/// in `snapshot_file.rs` so no caller can pass an unstaged path.
///
/// # Errors
/// Propagates SQLite `VACUUM INTO` failures.
pub fn vacuum_into_staged(
    conn: &rusqlite::Connection,
    stage: &NoFollowStage,
) -> rusqlite::Result<usize> {
    conn.execute(
        "VACUUM INTO ?1",
        rusqlite::params![stage.path().to_string_lossy()],
    )
}

/// `VACUUM INTO` the database behind `conn` as a NEW snapshot at `dest`
/// (#8679 mode, #8950 no-follow): staged privately beside `dest`, filled by
/// name only inside the private staging directory, the staged name proven to
/// still be the staged file, the source's mode set through the handle,
/// fsynced, then published without replacing anything at `dest`.
///
/// # Errors
/// Something sits at `dest`, the stage, `VACUUM INTO`, mode, fsync or
/// identity check fails, or the publish is refused.
pub fn vacuum_into_private(conn: &rusqlite::Connection, dest: &Path, source: &Path) -> Result<()> {
    let stage = stage_beside(dest, PRE_MIGRATION_WHAT)?;
    #[cfg(any(test, feature = "test-support"))]
    seam::fire(seam::Point::Fill, dest);
    vacuum_into_staged(conn, &stage)
        .with_context(|| format!("VACUUM INTO the staged {}", stage.path().display()))?;
    #[cfg(any(test, feature = "test-support"))]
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

pub use ai_memory_security::models::fs_durability::{
    Durability, NoFollowStage, NotDurable, NotDurableReport, PublishAt, inspect_io_err,
    open_new_private_io, refuse_occupied, refuse_symlink, require_durable, stage_beside,
    stage_in_private_dir, symlink_refusal, sync_parent_dir,
};
#[cfg(any(test, feature = "test-support"))]
pub use ai_memory_security::models::fs_durability::{
    KEPT_ON_DISK_NOTE, SYMLINK_REFUSAL_TAIL, sync_dir,
};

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

/// Test-only seam (`cfg(any(test, feature = "test-support"))`, absent from
/// shipped production builds): single SSOT re-export from
/// [`crate::durability::snapshot_fs::seam`] so `durability`, `identity`,
/// `models`, and `storage` share one thread-local hook/errno log.
#[cfg(any(test, feature = "test-support"))]
pub use crate::durability::snapshot_fs::seam;

/// How many numbered names [`write_new_private_unique`] tries after `dest`.
pub const UNIQUE_NAME_ATTEMPTS: u32 = 1000;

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
pub fn write_new_private_unique(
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
pub fn write_replacing(dest: &Path, what: &'static str, bytes: &[u8]) -> Result<Durability> {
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
pub fn write_replacing_preserving_mode(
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
    #[cfg(any(test, feature = "test-support"))]
    if let Some(injected) = seam::on_step(seam::Step::Rename, dest) {
        return Err(injected);
    }
    std::fs::rename(staged, dest)
}
