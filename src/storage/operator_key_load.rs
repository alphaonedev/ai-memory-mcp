// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 operator Ed25519 signing-key loader lifted from `src/cli/rules.rs`
//! (`#10749` Wave 4C) so `storage::decontaminate` (L3) avoids importing
//! upward into `cli` (L5). `crate::cli::rules::load_operator_signing_key`
//! remains as a `pub use` shim.

use std::path::Path;

use anyhow::{Context, Result, bail};
use ed25519_dalek::SigningKey;

const ED25519_SEED_LEN: usize = ed25519_dalek::SECRET_KEY_LENGTH;

/// Load the operator signing key from `path` (32 raw bytes, mode
/// 0600 on Unix). This is the public helper exposed for tests and
/// the L1-6 sign-seed pipeline.
///
/// # Errors
///
/// - Returns a clear error mentioning `0600` when the file mode is
///   anything other than 0o600 on Unix.
/// - Returns an error when the file length is not exactly 32 bytes.
/// - On non-Unix targets the mode check is skipped (file ACL applies
///   instead; the OSS layer does not enforce hardware-backed storage —
///   see `src/identity/keypair.rs` "Hardware-backed key storage"
///   section).
pub fn load_operator_signing_key(path: &Path) -> Result<SigningKey> {
    // #1790 finding 2 — open the file ONCE and run the 0600 gate on THAT
    // handle (`f.metadata()` = fstat), then read the seed from the SAME
    // handle. The pre-fix form did `fs::metadata(path)` then
    // `fs::read(path)`: two path lookups, so a local attacker able to write
    // the directory could satisfy the 0600 gate with a decoy and have a
    // different file read as the OPERATOR SIGNING SEED in its place — the
    // key that authenticates every `governance_rules` row.
    let mut f = std::fs::File::open(path)
        .with_context(|| format!("load_operator_signing_key: read {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = f
            .metadata()
            .with_context(|| format!("load_operator_signing_key: stat {}", path.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            bail!(
                "load_operator_signing_key: {} has mode {mode:o}; permissions too open; \
                 chmod 0600 {} to restore",
                path.display(),
                path.display()
            );
        }
    }
    let mut bytes = Vec::new();
    {
        use std::io::Read as _;
        f.read_to_end(&mut bytes)
            .with_context(|| format!("load_operator_signing_key: read {}", path.display()))?;
    }
    if bytes.len() != ED25519_SEED_LEN {
        bail!(
            "load_operator_signing_key: {} has {} bytes, expected {ED25519_SEED_LEN}",
            path.display(),
            bytes.len()
        );
    }
    let mut seed = [0u8; ED25519_SEED_LEN];
    seed.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&seed))
}
