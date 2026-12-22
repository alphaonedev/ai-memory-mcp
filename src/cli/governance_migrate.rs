// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 K11 — `ai-memory governance migrate-to-permissions` CLI.
//!
//! Backward-compatibility shim during the v0.6 → v0.7 transition.
//! Operators with mature `[governance]` rulesets in `config.toml` get an
//! automated path to the K9 `[[permissions.rules]]` schema. The
//! translator is intentionally a thin TOML-to-TOML mapper: it does NOT
//! interact with the runtime `db::enforce_governance` gate, never
//! touches the SQLite database, and never mutates the loaded
//! `AppConfig`. Operators stay in control of when (or whether) the
//! emitted rules get pasted into their live config.
//!
//! ## Field mapping (`[governance.policy]` → `[[permissions.rules]]`)
//!
//! ```text
//!   policy.scope     → rule.namespace_pattern
//!   policy.action    → rule.op
//!   policy.role      → rule.agent_pattern   (preferred)
//!   policy.agent_id  → rule.agent_pattern   (fallback when role absent)
//!   policy.decision  → rule.decision
//! ```
//!
//! Unknown fields on a policy are dropped silently — the migrator's
//! contract is "translate the documented K11 mapping, nothing more". A
//! follow-up release can extend the field set without breaking existing
//! `[governance]` files because TOML deserialization is forgiving.
//!
//! ## Modes
//!
//! - **Dry-run (default).** Render the proposed `[[permissions.rules]]`
//!   block to stdout as TOML text. Nothing on disk is modified. Safe to
//!   pipe into `diff` against an existing `[permissions]` block.
//! - **`--config-out PATH`.** Write the rendered TOML to `PATH`. When
//!   `PATH` matches the loaded config file, the migrator does an
//!   in-place merge: every non-`[governance]` section of the original
//!   file is preserved verbatim, and the new `[[permissions.rules]]`
//!   array is appended (existing `[[permissions.rules]]` entries are
//!   preserved as well — this is an additive append, NOT a replace).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Args;

use crate::cli::CliOutput;

mod translate;

pub use self::translate::{
    LegacyGovernance, LegacyGovernancePolicy, PermissionRule, PermissionsBlock, merge_in_place,
    parse_legacy_governance, render_permissions_block, translate, translate_policy,
};

/// Object label passed to `snapshot_file::write_replacing` for config writes (#10257).
const CONFIG_WRITE_WHAT: &str = "config";
/// Object label passed to `snapshot_file::write_new_private_unique` for pre-replace backups (#10257).
const CONFIG_BACKUP_WHAT: &str = "config backup";
/// UTC timestamp format matching `config migrate` backup naming (`<file>.bak.<UTC %Y%m%d-%H%M%S>`).
const BACKUP_TIMESTAMP_FMT: &str = "%Y%m%d-%H%M%S";

// ---------------------------------------------------------------------------
// CLI arg surface
// ---------------------------------------------------------------------------

/// `ai-memory governance migrate-to-permissions` arguments.
#[derive(Args, Debug, Clone)]
pub struct MigrateToPermissionsArgs {
    /// Print the rendered `[[permissions.rules]]` block to stdout
    /// without writing anywhere. This is the default behaviour when
    /// `--config-out` is omitted; passing `--dry-run` explicitly is
    /// supported for callers who want the intent to be obvious.
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,

    /// Write the rendered `[[permissions.rules]]` block to this path.
    /// When the path matches the loaded config file, the migrator
    /// performs an in-place merge that preserves every other section.
    /// When the path is different, the rendered block is written
    /// standalone (overwriting any existing file at that path).
    #[arg(long, value_name = "PATH")]
    pub config_out: Option<PathBuf>,

    /// Override the loaded config file path. Defaults to
    /// `~/.config/ai-memory/config.toml` (the path
    /// [`crate::config::AppConfig::config_path`] returns).
    #[arg(long, value_name = "PATH")]
    pub config_in: Option<PathBuf>,
}

/// Build `<dest>.bak.<UTC %Y%m%d-%H%M%S>` preserving any existing suffix (#10257).
fn backup_path_for(dest: &Path) -> PathBuf {
    let timestamp = chrono::Utc::now().format(BACKUP_TIMESTAMP_FMT).to_string();
    let mut name = dest.as_os_str().to_os_string();
    name.push(format!(".bak.{timestamp}"));
    PathBuf::from(name)
}

/// Write a durable owner-only pre-replace backup of `original_bytes` beside
/// `dest` via `snapshot_file::write_new_private_unique` (#10257, per
/// ERRORS-02 / CBC-04 / CBC-05). A backup `Err` or `Durability::NotDurable`
/// refuses the replace and leaves `dest` untouched.
fn write_backup_before_replace(dest: &Path, original_bytes: &[u8]) -> Result<PathBuf> {
    let wanted = backup_path_for(dest);
    let (written, durability) = crate::storage::snapshot_file::write_new_private_unique(
        &wanted,
        CONFIG_BACKUP_WHAT,
        original_bytes,
    )
    .with_context(|| format!("could not write backup {}", wanted.display()))?;
    crate::storage::snapshot_file::require_durable(durability)?;
    Ok(written)
}

/// Snapshot of an existing destination file opened without following symlinks,
/// tying the backed-up bytes to the exact inode inspected before `write_replacing`
/// (#10257, per ERRORS-09 / CBC-03).
struct ExistingFileSnapshot {
    #[cfg(unix)]
    dev_ino: (u64, u64),
    bytes: Vec<u8>,
}

impl ExistingFileSnapshot {
    fn matches(&self, other: &Self) -> bool {
        #[cfg(unix)]
        if self.dev_ino != other.dev_ino {
            return false;
        }
        self.bytes == other.bytes
    }
}

fn read_existing_err(path: &Path, err: std::io::Error) -> anyhow::Error {
    anyhow::Error::new(err).context(format!(
        "read existing output {} before backup",
        path.display()
    ))
}

/// Open `path` directly with `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` (no separate
/// check-then-use symlink window, never blocks on a planted FIFO) and read its
/// bytes + inode identity. Returns `Ok(None)` when `path` does not exist, and
/// `Err(snapshot_file::symlink_refusal(path))` when a symlink (dangling or
/// live) sits at `path`. Refuses any non-regular file (directory, FIFO, socket,
/// device) before reading.
fn open_nofollow_read_opt(path: &Path) -> Result<Option<std::fs::File>> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
        match opts.open(path) {
            Ok(f) => f,
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                anyhow::bail!(crate::storage::snapshot_file::symlink_refusal(path));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(read_existing_err(path, e)),
        }
    };

    #[cfg(not(unix))]
    let file = {
        crate::storage::snapshot_file::refuse_symlink(path)?;
        match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(read_existing_err(path, e)),
        }
    };

    Ok(Some(file))
}

/// Open `path` read-only with `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` (Unix) and
/// verify via `fstat` on the same descriptor that it is a regular file.
///
/// # Errors
///
/// Returns an error if `path` is missing, unreadable, a symlink, or not a
/// regular file.
pub(crate) fn open_regular_nofollow(path: &Path, flag: &str) -> Result<std::fs::File> {
    let Some(file) = open_nofollow_read_opt(path).map_err(|e| {
        if e.to_string().contains("symlink") {
            anyhow::anyhow!("{flag}: refusing to follow symlink at {}", path.display())
        } else {
            e.context(format!("open {flag} {}", path.display()))
        }
    })?
    else {
        anyhow::bail!("open {flag} {}: file not found", path.display());
    };
    let meta = file
        .metadata()
        .with_context(|| format!("stat {flag} {}", path.display()))?;
    if !meta.is_file() {
        anyhow::bail!("{flag}: {} is not a regular file", path.display());
    }
    Ok(file)
}

fn read_existing_nofollow(path: &Path) -> Result<Option<ExistingFileSnapshot>> {
    use std::io::Read as _;

    let Some(mut file) = open_nofollow_read_opt(path)? else {
        return Ok(None);
    };

    let meta = file
        .metadata()
        .with_context(|| format!("stat opened output {}", path.display()))?;
    if !meta.file_type().is_file() {
        anyhow::bail!(
            "refusing to read non-regular file at {} before replacing",
            path.display()
        );
    }

    #[cfg(unix)]
    let dev_ino = {
        use std::os::unix::fs::MetadataExt as _;
        (meta.dev(), meta.ino())
    };

    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| read_existing_err(path, e))?;
    Ok(Some(ExistingFileSnapshot {
        #[cfg(unix)]
        dev_ino,
        bytes,
    }))
}

/// Replace or create `out_path` through `snapshot_file::write_replacing`
/// (#10257, per ERRORS-02 / ERRORS-09 / CBC-03 / CBC-04 / CBC-05):
///
/// 1. Open `out_path` directly with `O_NOFOLLOW | O_CLOEXEC` to refuse symlinks
///    without a check-then-use window and capture the exact bytes + inode to
///    back up (#8950).
/// 2. Back up those exact bytes before replacing when writing in place
///    (`in_place_original = Some(bytes)`) or when `--config-out` already exists.
/// 3. Re-verify via `O_NOFOLLOW` that `out_path` did not change or appear
///    concurrently after the backup was taken, refusing rather than silently
///    clobbering a concurrent edit.
/// 4. Stage, fsync file, atomically rename, and fsync parent directory via
///    `snapshot_file::write_replacing` + `require_durable`.
fn write_config_safely(
    out_path: &Path,
    new_bytes: &[u8],
    in_place_original: Option<&[u8]>,
) -> Result<()> {
    #[cfg(test)]
    write_hook_seam::fire_before_backup_read();
    let before = read_existing_nofollow(out_path)?;
    if let Some(original) = in_place_original {
        match &before {
            Some(snap) if snap.bytes == original => {
                let _backup_path = write_backup_before_replace(out_path, &snap.bytes)?;
            }
            _ => {
                anyhow::bail!(
                    "refusing to replace {}: file changed concurrently before backup",
                    out_path.display()
                );
            }
        }
    } else if let Some(snap) = &before {
        let _backup_path = write_backup_before_replace(out_path, &snap.bytes)?;
    }
    #[cfg(test)]
    write_hook_seam::fire_before_replace();
    let after_backup = read_existing_nofollow(out_path)?;
    match (&before, &after_backup) {
        (Some(orig), Some(cur)) if orig.matches(cur) => {}
        (None, None) => {}
        (None, Some(_)) => {
            anyhow::bail!(
                "refusing to replace {}: file appeared concurrently before write",
                out_path.display()
            );
        }
        (Some(_), _) => {
            anyhow::bail!(
                "refusing to replace {}: file changed concurrently after backup",
                out_path.display()
            );
        }
    }
    let durability =
        crate::storage::snapshot_file::write_replacing(out_path, CONFIG_WRITE_WHAT, new_bytes)?;
    crate::storage::snapshot_file::require_durable(durability)
}

// ---------------------------------------------------------------------------
// Driver
// ---------------------------------------------------------------------------

/// `ai-memory governance migrate-to-permissions` entry point.
///
/// Returns `Ok(())` after a successful dry-run / write. Errors propagate
/// for missing input files, parse failures, and IO write failures — the
/// caller exits non-zero in the standard way.
pub fn run(args: MigrateToPermissionsArgs, out: &mut CliOutput<'_>) -> Result<()> {
    let in_path = match args.config_in.clone() {
        Some(p) => p,
        None => crate::config::AppConfig::config_path()
            .context("no HOME — cannot resolve default config path; pass --config-in")?,
    };
    let raw = std::fs::read_to_string(&in_path)
        .with_context(|| format!("read config from {}", in_path.display()))?;
    let legacy = parse_legacy_governance(&raw)?;
    let block = translate(&legacy);
    let rendered = render_permissions_block(&block);

    // Dry-run is the default. We treat "no --config-out AND no
    // --dry-run" as dry-run too, matching the K11 spec.
    let Some(out_path) = (!args.dry_run)
        .then_some(args.config_out.as_deref())
        .flatten()
    else {
        // Print to stdout. The rendered block already ends in a
        // newline, so no extra `\n` here.
        write!(out.stdout, "{rendered}")?;
        return Ok(());
    };

    // Write path. Either standalone (different file) or in-place merge
    // (same file as the input). Compare canonical paths so a relative
    // and absolute reference to the same file still take the merge
    // branch.
    let same_file = same_path(&in_path, out_path);
    if same_file {
        let merged = merge_in_place(&raw, &rendered);
        write_config_safely(out_path, merged.as_bytes(), Some(raw.as_bytes()))?;
        writeln!(
            out.stdout,
            "merged {} migrated rule(s) into {}",
            block.rules.len(),
            out_path.display()
        )?;
    } else {
        write_config_safely(out_path, rendered.as_bytes(), None)?;
        writeln!(
            out.stdout,
            "wrote {} migrated rule(s) to {}",
            block.rules.len(),
            out_path.display()
        )?;
    }

    if block.rules.is_empty() {
        // Surface the no-op as a non-fatal warning so operators don't
        // mistakenly assume the migration ran successfully when their
        // legacy config never had a `[governance]` block to begin with.
        writeln!(
            out.stderr,
            "warning: no [governance] policies found in {} — nothing migrated",
            in_path.display()
        )?;
    }

    Ok(())
}

/// Compare two paths for equality after canonicalization, falling back
/// to a literal-component compare when canonicalization fails (e.g. the
/// output file does not exist yet — that's still "same path" if the
/// strings agree).
fn same_path(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == b,
    }
}

/// Internal helper exposed for the integration tests so they can drive
/// the migrator with an explicit `--config-out` path without round-
/// tripping through clap. Returns the rendered block as a string for
/// post-write asserts.
#[doc(hidden)]
#[allow(dead_code)]
pub fn run_with_paths(
    in_path: &Path,
    config_out: Option<&Path>,
    dry_run: bool,
    out: &mut CliOutput<'_>,
) -> Result<String> {
    let raw = std::fs::read_to_string(in_path)
        .with_context(|| format!("read config from {}", in_path.display()))?;
    let legacy = parse_legacy_governance(&raw)?;
    let block = translate(&legacy);
    let rendered = render_permissions_block(&block);

    let Some(out_path) = (!dry_run).then_some(config_out).flatten() else {
        write!(out.stdout, "{rendered}")?;
        return Ok(rendered);
    };

    if same_path(in_path, out_path) {
        let merged = merge_in_place(&raw, &rendered);
        write_config_safely(out_path, merged.as_bytes(), Some(raw.as_bytes()))?;
    } else {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create parent of {}", out_path.display()))?;
        }
        write_config_safely(out_path, rendered.as_bytes(), None)?;
    }
    writeln!(
        out.stdout,
        "wrote {} migrated rule(s) to {}",
        block.rules.len(),
        out_path.display()
    )?;
    Ok(rendered)
}

#[cfg(test)]
mod write_hook_seam {
    use std::cell::RefCell;
    use std::path::PathBuf;

    /// Concrete hook actions for `write_hook_seam` (avoids `dyn FnOnce` in a
    /// `thread_local!`, keeping `store_url_env_guard_8168` statically resolvable).
    pub(super) enum WriteHookAction {
        WriteBytes {
            path: PathBuf,
            bytes: Vec<u8>,
        },
        RemoveFile(PathBuf),
        #[cfg(unix)]
        SwapInode {
            src: PathBuf,
            dst: PathBuf,
            bytes: Vec<u8>,
        },
        #[cfg(unix)]
        ReplaceWithSymlink {
            target: PathBuf,
            link: PathBuf,
        },
    }

    thread_local! {
        static BEFORE_BACKUP_READ: RefCell<Option<WriteHookAction>> = const { RefCell::new(None) };
        static BEFORE_REPLACE: RefCell<Option<WriteHookAction>> = const { RefCell::new(None) };
    }

    pub(super) fn set_before_backup_read(action: WriteHookAction) {
        BEFORE_BACKUP_READ.with(|slot| *slot.borrow_mut() = Some(action));
    }

    pub(super) fn set_before_replace(action: WriteHookAction) {
        BEFORE_REPLACE.with(|slot| *slot.borrow_mut() = Some(action));
    }

    pub(super) fn fire_before_backup_read() {
        let action = BEFORE_BACKUP_READ.with(|slot| slot.borrow_mut().take());
        if let Some(a) = action {
            a.run();
        }
    }

    pub(super) fn fire_before_replace() {
        let action = BEFORE_REPLACE.with(|slot| slot.borrow_mut().take());
        if let Some(a) = action {
            a.run();
        }
    }

    pub(super) fn reset() {
        BEFORE_BACKUP_READ.with(|slot| *slot.borrow_mut() = None);
        BEFORE_REPLACE.with(|slot| *slot.borrow_mut() = None);
    }
}

#[cfg(test)]
#[path = "governance_migrate_10257_tests.rs"]
mod governance_migrate_10257_tests;

#[cfg(test)]
mod tests;
