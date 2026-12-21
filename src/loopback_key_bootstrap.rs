// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #7251 — First keyless loopback boot: auto-generate and print an API key
//! (prerequisite for #2046, which flips `AI_MEMORY_REQUIRE_API_KEY` on by
//! default in v1.1.0).
//!
//! On the FIRST keyless loopback boot of `ai-memory serve`, this module
//! atomically creates `<key_dir>/loopback-api-key` with mode `0600`
//! (`O_CREAT | O_EXCL | O_NOFOLLOW` on Unix — zero TOCTOU), prints the key
//! ONCE to the operator stream, and emits a WARN announcing the v1.1.0
//! default flip. Subsequent boots observe `AlreadyExists`, verify the target
//! is a regular file (refusing symlinks), and NEVER read, print, or log the
//! key value again.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use base64::Engine as _;
use rand_core::RngCore as _;
use zeroize::Zeroizing;

/// File name under `<key_dir>` holding the auto-generated first-boot loopback
/// API key (#7251).
pub const LOOPBACK_API_KEY_FILENAME: &str = "loopback-api-key";

/// 256 bits of CSPRNG entropy (matches `agent_api_key::MINTED_TOKEN_BYTES`).
const LOOPBACK_API_KEY_BYTES: usize = 32;

/// Owner-only permissions for the key file (`0600`) and key directory (`0700`).
#[cfg(all(unix, test))]
const MODE_PRIVATE: u32 = 0o600;
#[cfg(unix)]
const MODE_DIR: u32 = 0o700;

/// Outcome of [`ensure_loopback_bootstrap_api_key_with`] (CBC-02 / CBC-05).
///
/// `Debug` intentionally redacts `key` so no debug formatting can ever leak
/// key material into logs or panic payloads.
#[must_use = "the bootstrap outcome decides whether the key is printed once or suppressed"]
#[derive(PartialEq, Eq)]
pub enum LoopbackKeyOutcome {
    /// First keyless loopback boot: freshly generated and persisted with mode
    /// `0600`. Carries the one-time secret so the caller can print it ONCE.
    Minted {
        path: PathBuf,
        key: Zeroizing<String>,
    },
    /// Key file already existed on disk: never opened, never read, never
    /// printed or logged again.
    AlreadyPresent { path: PathBuf },
}

impl std::fmt::Debug for LoopbackKeyOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Minted { path, .. } => f
                .debug_struct("Minted")
                .field("path", path)
                .field("key", &crate::REDACTED_PLACEHOLDER)
                .finish(),
            Self::AlreadyPresent { path } => f
                .debug_struct("AlreadyPresent")
                .field("path", path)
                .finish(),
        }
    }
}

fn mint_loopback_key() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; LOOPBACK_API_KEY_BYTES]);
    rand_core::OsRng.fill_bytes(raw.as_mut());
    Zeroizing::new(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw.as_ref()))
}

fn ensure_owner_key_dir(key_dir: &Path) -> Result<()> {
    match fs::symlink_metadata(key_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                anyhow::bail!(
                    "refusing to write loopback bootstrap API key into symlink directory {}",
                    key_dir.display()
                );
            }
            if !meta.file_type().is_dir() {
                anyhow::bail!(
                    "key directory path {} is not a directory",
                    key_dir.display()
                );
            }
            crate::identity::keypair::enforce_key_dir_secure(key_dir)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(MODE_DIR);
            }
            builder
                .create(key_dir)
                .with_context(|| format!("creating key directory {}", key_dir.display()))?;
        }
        Err(e) => {
            return Err(e)
                .with_context(|| format!("inspecting key directory {}", key_dir.display()));
        }
    }
    Ok(())
}

/// Atomically create `<key_dir>/loopback-api-key` with mode `0600` if absent
/// using the injected no-follow private file opener (`open_new_private`), or
/// report [`LoopbackKeyOutcome::AlreadyPresent`] without reading the file.
///
/// Production callers use
/// [`crate::storage::loopback_key_bootstrap::ensure_loopback_bootstrap_api_key`],
/// which binds `snapshot_file::open_new_private_io` (`O_CREAT | O_EXCL |
/// O_NOFOLLOW | O_CLOEXEC`, mode `0600`) so there is zero TOCTOU race between
/// existence check and creation.
///
/// # Errors
///
/// Returns an error if `key_dir` is a symlink/non-directory or fails the
/// `#3198` key-directory posture gate, if the target path already exists as a
/// symlink, non-regular file, or group/world-accessible file, or if filesystem
/// I/O fails.
pub(crate) fn ensure_loopback_bootstrap_api_key_with(
    key_dir: &Path,
    open_new_private: impl FnOnce(&Path) -> io::Result<fs::File>,
) -> Result<LoopbackKeyOutcome> {
    ensure_owner_key_dir(key_dir)?;
    let path = key_dir.join(LOOPBACK_API_KEY_FILENAME);

    let key = mint_loopback_key();
    let mut file = match open_new_private(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(&path).with_context(|| {
                format!(
                    "inspecting existing loopback bootstrap key {}",
                    path.display()
                )
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                anyhow::bail!(
                    "refusing existing loopback bootstrap key path {}: must be a regular file, not a symlink or special file",
                    path.display()
                );
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = meta.permissions().mode() & 0o7777;
                if mode & 0o077 != 0 {
                    anyhow::bail!(
                        "refusing existing loopback bootstrap key {}: mode {:04o} is group- or \
                         world-accessible; restore owner-only permissions with: chmod 0600 {}",
                        path.display(),
                        mode,
                        path.display(),
                    );
                }
            }
            return Ok(LoopbackKeyOutcome::AlreadyPresent { path });
        }
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "creating loopback bootstrap API key file {}",
                    path.display()
                )
            });
        }
    };

    let write_res = (|| -> io::Result<()> {
        file.write_all(key.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(e) = write_res {
        let _ = fs::remove_file(&path);
        return Err(e).with_context(|| {
            format!("writing loopback bootstrap API key file {}", path.display())
        });
    }

    // Best-effort directory fsync for crash durability.
    if let Ok(dir_handle) = fs::File::open(key_dir) {
        let _ = dir_handle.sync_all();
    }

    Ok(LoopbackKeyOutcome::Minted { path, key })
}

/// First-boot keyless loopback UX (#7251): ensures the `0600` bootstrap API
/// key exists under `key_dir` via `open_new_private`, prints it ONCE to `out`
/// on first mint only, and emits a WARN announcing that v1.1.0 (#2046) flips
/// API-key auth ON by default.
///
/// # Errors
///
/// Propagates filesystem / symlink-refusal errors from
/// [`ensure_loopback_bootstrap_api_key_with`] and write errors on `out`.
pub(crate) fn bootstrap_keyless_loopback_api_key_with(
    key_dir: &Path,
    out: &mut dyn Write,
    open_new_private: impl FnOnce(&Path) -> io::Result<fs::File>,
) -> Result<LoopbackKeyOutcome> {
    let outcome = ensure_loopback_bootstrap_api_key_with(key_dir, open_new_private)?;
    match &outcome {
        LoopbackKeyOutcome::Minted { path, key } => {
            writeln!(
                out,
                "ai-memory (#7251): pre-generated first-boot loopback API key (mode 0600):\n  \
                 path: {}\n  \
                 key:  {}\n\
                 This key is pre-generated and NOT yet enforced in v1.0.x (loopback stays \
                 keyless unless adopted into config.toml).\n\
                 This key is printed ONCE and will NOT be logged on subsequent boots.",
                path.display(),
                key.as_str(),
            )
            .context("printing first-boot loopback API key")?;
            let _ = out.flush();
            tracing::warn!(
                path = %path.display(),
                "#7251: keyless loopback boot auto-generated an API key at {} (mode 0600, \
                 printed once). In v1.1.0 (#2046), API-key authentication flips ON by \
                 default even on loopback — copy this key into top-level `api_key` in \
                 config.toml (and optionally set AI_MEMORY_REQUIRE_API_KEY=1 to require it) \
                 before upgrading.",
                path.display(),
            );
        }
        LoopbackKeyOutcome::AlreadyPresent { path } => {
            tracing::warn!(
                path = %path.display(),
                "#7251: keyless loopback boot — bootstrap API key already present at {} \
                 (not re-logged). In v1.1.0 (#2046), API-key authentication flips ON by \
                 default even on loopback — copy this key into top-level `api_key` in \
                 config.toml (and optionally set AI_MEMORY_REQUIRE_API_KEY=1 to require it) \
                 before upgrading.",
                path.display(),
            );
        }
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::loopback_key_bootstrap::{
        bootstrap_keyless_loopback_api_key, ensure_loopback_bootstrap_api_key,
    };

    fn scratch_dir() -> tempfile::TempDir {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(".local-runs")
            .join("loopback-key-unit-7251");
        fs::create_dir_all(&root).expect("create scratch root");
        tempfile::tempdir_in(&root).expect("tempdir")
    }

    #[test]
    fn mint_once_0600_then_already_present_never_relogs() {
        let dir = scratch_dir();
        let key_dir = dir.path().join("keys");

        let mut first_out = Vec::new();
        let first = bootstrap_keyless_loopback_api_key(&key_dir, &mut first_out)
            .expect("first boot mints key");
        let (path, key) = match first {
            LoopbackKeyOutcome::Minted { path, key } => (path, key),
            LoopbackKeyOutcome::AlreadyPresent { .. } => panic!("expected Minted on first boot"),
        };
        assert_eq!(path, key_dir.join(LOOPBACK_API_KEY_FILENAME));
        assert!(key.len() >= 32, "expected >= 256-bit encoded key");
        let first_text = String::from_utf8(first_out).expect("utf8");
        assert!(
            first_text.contains(key.as_str()),
            "first print must contain minted key"
        );
        assert!(
            first_text.contains("NOT yet enforced in v1.0.x"),
            "first print must state the pre-generated key is not yet enforced in v1.0.x; got:\n{first_text}"
        );
        let debug_repr = format!(
            "{:?}",
            LoopbackKeyOutcome::Minted {
                path: path.clone(),
                key: key.clone(),
            }
        );
        assert!(
            !debug_repr.contains(key.as_str()),
            "Debug must redact minted key"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dir_mode = fs::symlink_metadata(&key_dir)
                .expect("stat key_dir")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, MODE_DIR, "fresh key_dir must be mode 0700");
            let mode = fs::symlink_metadata(&path)
                .expect("stat")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, MODE_PRIVATE, "key file must be mode 0600");
        }

        let mut second_out = Vec::new();
        let second = bootstrap_keyless_loopback_api_key(&key_dir, &mut second_out)
            .expect("second boot succeeds");
        assert_eq!(
            second,
            LoopbackKeyOutcome::AlreadyPresent { path: path.clone() }
        );
        assert!(
            second_out.is_empty(),
            "second boot must not print the key again"
        );
        let on_disk = fs::read_to_string(&path).expect("read persisted key");
        assert_eq!(on_disk.trim(), key.as_str());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_at_key_path_or_key_dir() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = scratch_dir();
        let real_target = dir.path().join("decoy");
        fs::write(&real_target, "decoy").expect("write decoy");

        // Symlink at key file path -> refused.
        let key_dir = dir.path().join("keys");
        fs::create_dir_all(&key_dir).expect("mkdir keys");
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(MODE_DIR))
            .expect("chmod 0700 keys");
        let key_link = key_dir.join(LOOPBACK_API_KEY_FILENAME);
        std::os::unix::fs::symlink(&real_target, &key_link).expect("symlink file");
        let err = ensure_loopback_bootstrap_api_key(&key_dir)
            .expect_err("symlink at key file must be refused");
        assert!(
            err.to_string().contains("not a symlink"),
            "unexpected err: {err}"
        );

        // Symlink at key_dir -> refused.
        let dir_link = dir.path().join("keys-link");
        std::os::unix::fs::symlink(&key_dir, &dir_link).expect("symlink dir");
        let err = ensure_loopback_bootstrap_api_key(&dir_link)
            .expect_err("symlink key_dir must be refused");
        assert!(
            err.to_string().contains("symlink directory"),
            "unexpected err: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_lax_existing_key_file_and_insecure_key_dir() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = scratch_dir();

        // 1. Existing `0644` loopback-api-key file -> refused with actionable `chmod 0600`.
        let key_dir = dir.path().join("keys-lax-file");
        fs::create_dir_all(&key_dir).expect("mkdir keys");
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(MODE_DIR))
            .expect("chmod 0700 keys");
        let key_path = key_dir.join(LOOPBACK_API_KEY_FILENAME);
        fs::write(&key_path, "preexisting-secret-key\n").expect("write key");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644 key");
        let err = ensure_loopback_bootstrap_api_key(&key_dir)
            .expect_err("0644 existing key file must be refused");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("chmod 0600") && msg.contains("0644"),
            "expected actionable chmod 0600 refusal naming mode 0644, got: {msg}"
        );

        // 2. Existing group/world-writable `key_dir` (`0775` / `0777`) -> refused by
        // `enforce_key_dir_secure` (#3198, which rejects `KEY_DIR_FORBIDDEN_BITS = 0o022`).
        for bad_mode in [0o775_u32, 0o777] {
            let bad_dir = dir.path().join(format!("keys-{bad_mode:o}"));
            fs::create_dir_all(&bad_dir).expect("mkdir bad_dir");
            fs::set_permissions(&bad_dir, fs::Permissions::from_mode(bad_mode))
                .expect("chmod bad_dir");
            let err = ensure_loopback_bootstrap_api_key(&bad_dir)
                .expect_err("group/world-writable key_dir must be refused");
            let msg = format!("{err:#}");
            assert!(
                msg.contains("chmod 0700"),
                "expected enforce_key_dir_secure chmod 0700 refusal for mode {bad_mode:o}, got: {msg}"
            );
            fs::set_permissions(&bad_dir, fs::Permissions::from_mode(MODE_DIR))
                .expect("restore bad_dir perms for cleanup");
        }
    }
}
