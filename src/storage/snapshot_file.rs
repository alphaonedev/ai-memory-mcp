// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8679 - file-mode discipline for the pre-migration snapshot.
//!
//! `VACUUM INTO` creates its target with the process umask, so a snapshot of an
//! owner-only (0600) database could land world-readable. The snapshot is a
//! full copy of the durable tier and must be exactly as private as its source.
//! [`vacuum_into_private`] therefore fills an owner-only file staged in a
//! private (0700) directory ([`stage_beside`]), settles the source's permission
//! bits through the staged HANDLE, and publishes it by a no-replace link.
//!
//! The pure OS/filesystem no-follow staging & directory-fsync primitives live in
//! L0 [`crate::durability::snapshot_file`] and are re-exported here so every
//! existing `crate::storage::snapshot_file::*` caller compiles unchanged.

use anyhow::{Context, Result};
use std::path::Path;

#[allow(unused_imports)]
pub(crate) use crate::durability::snapshot_file::*;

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
