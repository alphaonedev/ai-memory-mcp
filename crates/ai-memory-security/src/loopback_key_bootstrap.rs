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

/// Owner-only permissions for the key directory (`0700`).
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
pub fn ensure_loopback_bootstrap_api_key_with(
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

/// `#2046` — Read and validate an existing `<key_dir>/loopback-api-key` file
/// for live adoption into `ApiKeyState`. Re-checks that the path is a regular
/// non-symlink file with owner-only (`0600`) permissions on Unix and contains
/// a non-blank key.
///
/// # Errors
/// Fails closed if the file is missing, a symlink, group/world-accessible,
/// unreadable, or blank.
pub fn read_loopback_bootstrap_api_key(path: &Path) -> Result<Zeroizing<String>> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting loopback bootstrap key {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        anyhow::bail!(
            "refusing loopback bootstrap key {}: must be a regular non-symlink file",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o7777;
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "refusing loopback bootstrap key {}: mode {:04o} is group- or world-accessible (chmod 0600 required)",
                path.display(),
                mode
            );
        }
    }
    let raw = Zeroizing::new(
        fs::read_to_string(path)
            .with_context(|| format!("reading loopback bootstrap key {}", path.display()))?,
    );
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("refusing blank loopback bootstrap key {}", path.display());
    }
    Ok(Zeroizing::new(trimmed.to_string()))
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
pub fn bootstrap_keyless_loopback_api_key_with(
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
