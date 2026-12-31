// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 storage wiring for [`crate::loopback_key_bootstrap`] (#7251 / #8950 / #10749):
//! binds the `#8950` `snapshot_file::open_new_private_io` no-follow private file
//! opener so L1 `loopback_key_bootstrap` carries zero upward `storage` edge.

use std::io::Write;
use std::path::Path;

use anyhow::Result;

pub use crate::loopback_key_bootstrap::{LoopbackKeyOutcome, read_loopback_bootstrap_api_key};
use crate::loopback_key_bootstrap::{
    bootstrap_keyless_loopback_api_key_with, ensure_loopback_bootstrap_api_key_with,
};
use crate::storage::snapshot_file::open_new_private_io;

/// Atomically create `<key_dir>/loopback-api-key` with mode `0600` if absent,
/// or report [`LoopbackKeyOutcome::AlreadyPresent`] without reading the file.
///
/// # Errors
/// Propagates filesystem / symlink-refusal / key-directory posture errors from
/// [`ensure_loopback_bootstrap_api_key_with`].
pub fn ensure_loopback_bootstrap_api_key(key_dir: &Path) -> Result<LoopbackKeyOutcome> {
    ensure_loopback_bootstrap_api_key_with(key_dir, open_new_private_io)
}

/// First-boot keyless loopback UX (#7251): ensures the `0600` bootstrap API
/// key exists under `key_dir`, prints it ONCE to `out` on first mint only, and
/// emits a WARN announcing that v1.1.0 (#2046) flips API-key auth ON by default.
///
/// # Errors
/// Propagates filesystem / symlink-refusal errors and write errors on `out`.
pub fn bootstrap_keyless_loopback_api_key(
    key_dir: &Path,
    out: &mut dyn Write,
) -> Result<LoopbackKeyOutcome> {
    bootstrap_keyless_loopback_api_key_with(key_dir, out, open_new_private_io)
}
