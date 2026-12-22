// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared store-scoped daemon audit signing key loader (`#10802`).
//!
//! Decouples `DAEMON_AUDIT_KEY` from per-bot `AI_MEMORY_AGENT_ID` in multi-bot
//! shared-SQLite deployments so every daemon sharing a store signs
//! `signed_events` rows with the same verifiable Ed25519 key.

use anyhow::{Result, anyhow};
use ed25519_dalek::SigningKey;
use std::path::Path;

/// Env override for the shared store-scoped daemon audit signing-key file
/// (#10802): raw 32-byte Ed25519 secret key, owner-only `0600` (`O_NOFOLLOW` +
/// `fstat` discipline matching `#9926`). Decouples `DAEMON_AUDIT_KEY` from
/// per-bot `AI_MEMORY_AGENT_ID` in multi-bot shared-SQLite deployments.
pub const AUDIT_SIGNING_KEY_FILE_ENV: &str = "AI_MEMORY_AUDIT_SIGNING_KEY_FILE";

/// Load the shared store-scoped daemon audit signing key named by
/// [`AUDIT_SIGNING_KEY_FILE_ENV`] (#10802).
///
/// - When unset: returns `Ok(None)` so single-bot callers keep their unchanged
///   per-agent `<agent_id>.priv` resolution.
/// - When set: **fail-closed** with zero fallback to `<agent_id>.priv` and
///   zero key bytes in logs or errors. Reuses the descriptor-bound `#9926`
///   `O_NOFOLLOW`/`fstat`/owner/`0600`/32-byte reader in
///   [`crate::identity::session_signer::read_raw_ed25519_key_file`].
///
/// # Errors
///
/// The variable is empty, non-UTF-8, or points at a missing, symlinked,
/// non-regular, wrong-owner, group/world-accessible, or wrong-length file.
pub fn load_shared_audit_signing_key() -> Result<Option<SigningKey>> {
    let raw = std::env::var_os(AUDIT_SIGNING_KEY_FILE_ENV);
    load_shared_audit_signing_key_from(raw.as_deref())
}

/// Pure core of [`load_shared_audit_signing_key`] so unit tests exercise every
/// custody arm without mutating process env.
pub(crate) fn load_shared_audit_signing_key_from(
    raw: Option<&std::ffi::OsStr>,
) -> Result<Option<SigningKey>> {
    use crate::identity::session_signer::{KeyFileError, read_raw_ed25519_key_file};

    let Some(raw) = raw else {
        return Ok(None);
    };
    let path_str = raw.to_str().ok_or_else(|| {
        anyhow!(
            "audit signing key (#10802): {AUDIT_SIGNING_KEY_FILE_ENV} is not valid Unicode; refusing to start"
        )
    })?;
    if path_str.is_empty() {
        anyhow::bail!(
            "audit signing key (#10802): {AUDIT_SIGNING_KEY_FILE_ENV} is set but empty; refusing to start"
        );
    }
    let key = read_raw_ed25519_key_file(Path::new(path_str)).map_err(|err| {
        let detail = match err {
            #[cfg(not(unix))]
            KeyFileError::UnsupportedPlatform => "signing key file custody checks require Unix",
            #[cfg(unix)]
            KeyFileError::Missing => "signing key file does not exist",
            #[cfg(unix)]
            KeyFileError::Symlink => "signing key file is a symbolic link",
            #[cfg(unix)]
            KeyFileError::Open => "signing key file could not be opened",
            #[cfg(unix)]
            KeyFileError::Read => "signing key file could not be read",
            #[cfg(unix)]
            KeyFileError::NotRegular => "signing key file is not a regular file",
            #[cfg(unix)]
            KeyFileError::Owner => "signing key file is not owned by the effective user",
            #[cfg(unix)]
            KeyFileError::Mode => {
                "signing key file is readable or writable by group or other (chmod 0600)"
            }
            #[cfg(unix)]
            KeyFileError::Length => "signing key file must hold exactly 32 raw secret-key bytes",
        };
        anyhow!("audit signing key (#10802): {detail}; refusing to start")
    })?;
    Ok(Some(key))
}

#[cfg(test)]
mod shared_audit_key_10802_tests {
    use super::*;

    #[cfg(unix)]
    fn write_key_file(path: &Path, bytes: &[u8], mode: u32) {
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;
        let mut file =
            crate::models::fs_durability::open_new_private_io(path).expect("create key file");
        file.write_all(bytes).expect("write key file");
        file.set_permissions(std::fs::Permissions::from_mode(mode))
            .expect("set key file mode");
    }

    #[test]
    fn unset_returns_none_and_empty_fails_closed() {
        assert!(
            load_shared_audit_signing_key_from(None)
                .expect("unset ok")
                .is_none()
        );
        let err = load_shared_audit_signing_key_from(Some(std::ffi::OsStr::new("")))
            .unwrap_err()
            .to_string();
        assert!(err.contains("set but empty"), "{err}");
    }

    #[test]
    #[cfg(unix)]
    fn rejects_invalid_utf8_missing_symlink_dir_lax_mode_and_wrong_length() {
        use std::os::unix::ffi::OsStrExt as _;

        let non_utf8 = std::ffi::OsStr::from_bytes(&[0xff, 0xfe]);
        assert!(
            load_shared_audit_signing_key_from(Some(non_utf8))
                .unwrap_err()
                .to_string()
                .contains("not valid Unicode")
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("absent.key");
        assert!(
            load_shared_audit_signing_key_from(Some(missing.as_os_str()))
                .unwrap_err()
                .to_string()
                .contains("does not exist")
        );

        let seed = [0x42u8; 32];
        let valid = dir.path().join("shared.key");
        write_key_file(&valid, &seed, 0o600);
        let link = dir.path().join("link.key");
        std::os::unix::fs::symlink(&valid, &link).expect("symlink");
        assert!(
            load_shared_audit_signing_key_from(Some(link.as_os_str()))
                .unwrap_err()
                .to_string()
                .contains("symbolic link")
        );

        assert!(
            load_shared_audit_signing_key_from(Some(dir.path().as_os_str()))
                .unwrap_err()
                .to_string()
                .contains("not a regular file")
        );

        let lax = dir.path().join("lax.key");
        write_key_file(&lax, &seed, 0o644);
        let lax_err = load_shared_audit_signing_key_from(Some(lax.as_os_str()))
            .unwrap_err()
            .to_string();
        assert!(lax_err.contains("chmod 0600"), "{lax_err}");
        assert!(
            !lax_err.contains("4242"),
            "error must never echo key bytes (len={})",
            lax_err.len()
        );

        let short = dir.path().join("short.key");
        write_key_file(&short, &[0x11u8; 31], 0o600);
        assert!(
            load_shared_audit_signing_key_from(Some(short.as_os_str()))
                .unwrap_err()
                .to_string()
                .contains("32 raw secret-key bytes")
        );
        let long = dir.path().join("long.key");
        write_key_file(&long, &[0x11u8; 33], 0o600);
        assert!(
            load_shared_audit_signing_key_from(Some(long.as_os_str()))
                .unwrap_err()
                .to_string()
                .contains("32 raw secret-key bytes")
        );
    }

    #[test]
    #[cfg(unix)]
    fn loads_valid_0600_ed25519_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let seed = [0x7au8; 32];
        let key_path = dir.path().join("shared.key");
        write_key_file(&key_path, &seed, 0o600);
        let loaded = load_shared_audit_signing_key_from(Some(key_path.as_os_str()))
            .expect("valid key ok")
            .expect("some key");
        assert_eq!(
            loaded.verifying_key(),
            SigningKey::from_bytes(&seed).verifying_key()
        );
    }
}
