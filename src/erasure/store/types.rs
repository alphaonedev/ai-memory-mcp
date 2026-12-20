// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Types, constants, path/validation helpers, and durability barriers for the
//! erasure bundle store.

use std::{
    fs::File,
    path::{Path, PathBuf},
};

use super::super::codec::{BundleManifest, ErasureError};

/// Manifest file name inside a bundle directory.
pub const MANIFEST_FILE: &str = "manifest.json";

/// Shard file name for slot `i` (three digits: `MAX_SHARDS_PER_KIND` caps
/// each kind at 256, so `k + m <= 512`).
pub(super) fn shard_file_name(i: usize) -> String {
    format!("shard-{i:03}.bin")
}

/// Tracing target for the erasure cold tier.
pub const ERASURE_TRACE_TARGET: &str = "erasure::cold_tier";

/// Prefix of the in-progress assembly directory a `put` swaps from. A crash
/// mid-swap can leave one behind; the gc-tick reconciliation reaps stale ones
/// (they embed nanos+pid, so a later `put` never reuses the exact name — the
/// #2064 F1 orphan-`.tmp` leak fix).
pub const TEMP_DIR_PREFIX: &str = ".tmp-";

/// Dot-led subdir holding the write-ahead purge-intent journal: one empty
/// marker file per id a purge funnel is ABOUT TO destroy, written + fsync'd
/// BEFORE the `DELETE` (#2064 F1). The reconciler HARD-deletes a rowless
/// bundle ONLY when its id is journaled here; a rowless bundle with NO marker
/// is treated as possible DB loss and QUARANTINED (never destroyed). Dot-led
/// so it is skipped by
/// [`crate::erasure::store::ErasureStore::reconcile_inventory`].
pub const PURGE_JOURNAL_DIR: &str = ".purge-intent";

/// Dot-led subdir a rowless-but-UN-journaled bundle is MOVED into instead of
/// being destroyed (#2064 F1): the DR-recovery holding pen. Invisible to
/// `get` / `reconcile_inventory` so a quarantined bundle can never be
/// resurrected via `archive restore` (the resurrection lane stays closed),
/// yet the bytes are PRESERVED on disk and recoverable
/// ([`crate::erasure::store::ErasureStore::recover_quarantined`]).
pub const QUARANTINE_DIR: &str = ".quarantine";
/// Derived committed-bundle inventory used to keep ordinary reconcile ticks
/// bounded. A malformed/missing cache is rebuilt from the store root.
pub(super) const BUNDLE_INVENTORY_FILE: &str = ".bundle-inventory.json";
pub(super) const COORDINATION_LOCK_FILE: &str = ".erasure-coordination.lock";
pub(super) const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
pub(super) const MAX_INVENTORY_BYTES: u64 = 8 * 1024 * 1024;
pub(super) const MAX_INVENTORY_ENTRIES: usize = 100_000;
pub(super) const LOCK_INSPECTION_CONTEXT: &str = "inspect erasure coordination lock";
pub(super) const MARKER_INSPECTION_CONTEXT: &str = "inspect purge-intent marker";

/// Exclusive per-store coordination guard. Dropping it releases the OS lock,
/// including after unwinding; process death releases it in the kernel.
pub(crate) struct CoordinationGuard {
    pub(super) file: File,
}

impl Drop for CoordinationGuard {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

/// A fully encoded and fsync'd bundle that is not visible until published.
pub(crate) struct PreparedBundle {
    pub(super) temp_dir: Option<PathBuf>,
    pub(super) final_dir: PathBuf,
}

impl Drop for PreparedBundle {
    fn drop(&mut self) {
        if let Some(path) = self.temp_dir.take() {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

/// fsync a single file so its bytes reach stable storage before the rename
/// that publishes the bundle (F3 — power-loss durability: a torn/empty shard
/// behind a surviving manifest is exactly what the sweep must never leave).
///
/// Handle discipline (#2230): on unix a read-only handle can be fsync'd —
/// `fsync(2)` accepts any valid descriptor. The per-file durability barrier
/// keeps the F3 crash-safety claim honest on Linux and macOS. (The
/// DIRECTORY-fsync step below is the durability partner for the rename.)
pub(super) fn fsync_file(path: &Path) -> Result<(), ErasureError> {
    // Unix / macOS: read-only open is sufficient to fsync the file.
    let opened = std::fs::File::open(path);
    let f = opened.map_err(|e| io_err("fsync open file", &e))?;
    f.sync_all().map_err(|e| io_err("fsync file", &e))
}

/// fsync a directory so a create/rename within it is durable. A no-op on
/// any non-unix platform where a directory cannot be opened as a file — the
/// per-file fsyncs still hold there.
#[cfg(unix)]
pub(super) fn fsync_dir(path: &Path) -> Result<(), ErasureError> {
    let f = std::fs::File::open(path).map_err(|e| io_err("fsync open dir", &e))?;
    f.sync_all().map_err(|e| io_err("fsync dir", &e))
}

#[cfg(not(unix))]
pub(super) fn fsync_dir(_path: &Path) -> Result<(), ErasureError> {
    Ok(())
}

/// A payload read back from the store.
#[derive(Debug)]
pub struct RecoveredBundle {
    /// The exact original payload bytes (hash-verified end-to-end).
    pub payload: Vec<u8>,
    /// The bundle's manifest (its `meta` carries the archived-row context).
    pub manifest: BundleManifest,
    /// `true` when the read had to reconstruct around missing/corrupt
    /// shards (a self-heal rewrite was attempted).
    pub was_degraded: bool,
}

/// Validate a bundle id before it becomes a path component. Archived-row
/// ids are UUIDs; anything outside this conservative charset (or dot-led)
/// is refused so a hostile id can never traverse outside the store dir.
///
/// # Errors
/// [`ErasureError::ManifestMalformed`] describing the rejected id.
pub fn validate_bundle_id(id: &str) -> Result<(), ErasureError> {
    let ok_len = !id.is_empty() && id.len() <= 128;
    let ok_chars = id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !ok_len || !ok_chars || id.starts_with('.') {
        return Err(ErasureError::ManifestMalformed {
            reason: format!("bundle id {id:?} is not a safe path component"),
        });
    }
    Ok(())
}

pub(super) fn io_err(context: &str, e: &std::io::Error) -> ErasureError {
    ErasureError::Io {
        context: context.to_string(),
        detail: e.to_string(),
    }
}
