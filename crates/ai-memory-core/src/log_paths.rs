// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! User-configurable log directory resolution (PR-5 addendum, issue #487).
//!
//! End users can set both `[logging] path` and `[audit] path` at every
//! layer; the highest-priority value wins:
//!
//! 1. **CLI flag** (`--log-dir`, `--audit-dir`) — explicit override on
//!    the `ai-memory logs` / `ai-memory audit` subcommands.
//! 2. **Environment variable** (`AI_MEMORY_LOG_DIR`,
//!    `AI_MEMORY_AUDIT_DIR`) — useful for `systemd` units, Docker
//!    `-e`, and Kubernetes env injection.
//! 3. **`config.toml`** (`[logging] path`, `[audit] path`) — the
//!    long-lived per-host setting maintainers write once.
//! 4. **Platform default** — picked per-OS so a fresh install works
//!    out of the box without any configuration.
//!
//! Platform defaults:
//!
//! | OS | Logs | Audit |
//! |---|---|---|
//! | Linux | `${XDG_STATE_HOME:-$HOME/.local/state}/ai-memory/logs/` | `…/audit/` |
//! | macOS | `~/Library/Logs/ai-memory/` | `~/Library/Logs/ai-memory/audit/` |
//! | systemd-managed daemon | `/var/log/ai-memory/` (if writable) | `…/audit/` |
//!
//! ## systemd detection
//!
//! When `INVOCATION_ID` is present in the environment (set by `systemd`
//! for unit-managed processes) and `/var/log/ai-memory/` is writable,
//! the resolver picks the system-wide path. Otherwise it falls through
//! to the per-user XDG path.
//!
//! ## Security guard
//!
//! The resolved directory must not be world-writable. If a 0777 path is
//! configured (or selected by default on a malformed system), the
//! resolver returns an error pointing at the resolution chain that
//! landed there. Created parent directories use mode `0700` on Unix.
//!
//! See `docs/security/audit-trail.md` §"Log directory resolution" for
//! the operator guide.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};

/// Environment variable consulted for the operational log directory
/// override. Read with `std::env::var_os` so non-UTF-8 paths pass
/// through unchanged.
pub const LOG_DIR_ENV: &str = "AI_MEMORY_LOG_DIR";

/// Environment variable consulted for the audit log directory override.
pub const AUDIT_DIR_ENV: &str = "AI_MEMORY_AUDIT_DIR";

/// Source layer that produced the resolved path. Returned alongside
/// the [`PathBuf`] so error messages can name the precedence step that
/// landed the user at a bad directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathSource {
    /// Explicit `--log-dir` / `--audit-dir` flag.
    CliFlag,
    /// `AI_MEMORY_LOG_DIR` / `AI_MEMORY_AUDIT_DIR` environment variable.
    EnvVar,
    /// `[logging] path` / `[audit] path` in `config.toml`.
    ConfigToml,
    /// Platform default selected by the OS detection logic.
    PlatformDefault,
    /// systemd-managed daemon path (`/var/log/ai-memory/...`).
    SystemdLogsDir,
}

impl PathSource {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CliFlag => "CLI flag (--log-dir / --audit-dir)",
            Self::EnvVar => "environment variable (AI_MEMORY_LOG_DIR / AI_MEMORY_AUDIT_DIR)",
            Self::ConfigToml => "[logging]/[audit] path in config.toml",
            Self::PlatformDefault => "platform default",
            Self::SystemdLogsDir => "systemd LogsDirectory (/var/log/ai-memory/)",
        }
    }
}

/// Result of a directory-resolution call. The path itself plus the
/// layer that produced it (used for error messages).
#[derive(Debug, Clone)]
pub struct ResolvedDir {
    pub path: PathBuf,
    pub source: PathSource,
}

/// What kind of log directory we're resolving — dictates the platform
/// default suffix (`logs/` vs `audit/`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirKind {
    Log,
    Audit,
}

impl DirKind {
    #[doc(hidden)]
    #[must_use]
    pub fn suffix(self) -> &'static str {
        match self {
            Self::Log => "logs",
            Self::Audit => "audit",
        }
    }
}

/// Resolve the operational log directory honouring the precedence
/// ladder: CLI > env var > config > platform default.
///
/// `cli_override` — the parsed `--log-dir <PATH>` argument if any.
/// `config_path` — the `[logging] path` value if any.
///
/// # Errors
/// - The resolved directory exists but is world-writable.
pub fn resolve_log_dir(
    cli_override: Option<&Path>,
    config_path: Option<&str>,
) -> Result<ResolvedDir> {
    resolve_dir(DirKind::Log, cli_override, LOG_DIR_ENV, config_path)
}

/// Resolve the audit log directory honouring the precedence ladder.
/// Mirror of [`resolve_log_dir`] for the audit subsystem.
///
/// # Errors
/// - The resolved directory exists but is world-writable.
pub fn resolve_audit_dir(
    cli_override: Option<&Path>,
    config_path: Option<&str>,
) -> Result<ResolvedDir> {
    resolve_dir(DirKind::Audit, cli_override, AUDIT_DIR_ENV, config_path)
}

fn resolve_dir(
    kind: DirKind,
    cli_override: Option<&Path>,
    env_var: &str,
    config_path: Option<&str>,
) -> Result<ResolvedDir> {
    let resolved = if let Some(p) = cli_override {
        ResolvedDir {
            path: PathBuf::from(p),
            source: PathSource::CliFlag,
        }
    } else if let Some(env_val) = std::env::var_os(env_var) {
        if env_val.is_empty() {
            // Treat an empty env var as "unset" so a misconfigured
            // launcher doesn't silently route logs to the CWD.
            fall_through_to_config_or_default(kind, config_path)?
        } else {
            ResolvedDir {
                path: PathBuf::from(env_val),
                source: PathSource::EnvVar,
            }
        }
    } else {
        fall_through_to_config_or_default(kind, config_path)?
    };

    enforce_not_world_writable(&resolved)?;
    Ok(resolved)
}

fn fall_through_to_config_or_default(
    kind: DirKind,
    config_path: Option<&str>,
) -> Result<ResolvedDir> {
    if let Some(raw) = config_path
        && !raw.is_empty()
    {
        return Ok(ResolvedDir {
            path: PathBuf::from(expand_tilde(raw)),
            source: PathSource::ConfigToml,
        });
    }
    Ok(platform_default(kind))
}

/// Compute the platform default for `kind`. Pure — no filesystem touch
/// other than reading `INVOCATION_ID` / `XDG_STATE_HOME` / `HOME` /
/// `LOCALAPPDATA` env vars.
#[must_use]
pub fn platform_default(kind: DirKind) -> ResolvedDir {
    // systemd-managed daemon: prefer /var/log/ai-memory if writable.
    // Skip in tests so the resolver test suite is deterministic.
    // COVERAGE: SystemdLogsDir branch unreachable on macOS dev host
    //           (/var/log/ai-memory parent not writable to the test
    //           user); exercised by Linux systemd integration tests
    //           in the production CI matrix.
    if std::env::var_os("INVOCATION_ID").is_some() {
        let p = PathBuf::from("/var/log/ai-memory").join(kind.suffix());
        if is_writable_dir(p.parent().unwrap_or(&p)) {
            return ResolvedDir {
                path: p,
                source: PathSource::SystemdLogsDir,
            };
        }
    }

    // COVERAGE: target_os="linux" (non-macOS) branch unreachable on
    //           macOS dev host; exercised by GitHub Actions matrix CI.
    let p = if cfg!(target_os = "macos") {
        macos_default(kind)
    } else {
        // Linux + every other Unix (BSD, illumos, etc.) — XDG.
        linux_xdg_default(kind)
    };
    ResolvedDir {
        path: p,
        source: PathSource::PlatformDefault,
    }
}

#[doc(hidden)]
#[must_use]
pub fn linux_xdg_default(kind: DirKind) -> PathBuf {
    let base = std::env::var_os("XDG_STATE_HOME")
        .filter(|s| !s.is_empty())
        .map_or_else(
            || {
                let home = home_dir_or_dot();
                home.join(".local").join("state")
            },
            PathBuf::from,
        );
    base.join("ai-memory").join(kind.suffix())
}

#[doc(hidden)]
#[must_use]
pub fn macos_default(kind: DirKind) -> PathBuf {
    let home = home_dir_or_dot();
    let base = home.join("Library").join("Logs").join("ai-memory");
    match kind {
        DirKind::Log => base,
        DirKind::Audit => base.join("audit"),
    }
}

#[doc(hidden)]
#[must_use]
pub fn home_dir_or_dot() -> PathBuf {
    if let Some(h) = std::env::var_os("HOME").filter(|s| !s.is_empty()) {
        return PathBuf::from(h);
    }
    if let Some(h) = std::env::var_os("USERPROFILE").filter(|s| !s.is_empty()) {
        return PathBuf::from(h);
    }
    PathBuf::from(".")
}

#[doc(hidden)]
#[must_use]
pub fn is_writable_dir(p: &Path) -> bool {
    if !p.exists() || !p.is_dir() {
        return false;
    }
    probe_dir_writable(p).is_ok()
}

/// Prove a directory accepts new files: create a unique probe file in it and
/// remove it again (exclusively, never through a link: #4322). The kernel is the source of truth (a 0555 directory, a
/// read-only mount, a full quota), so this asks it rather than reading mode
/// bits. The error is the kernel's. Shared with the forensic sink's start-up
/// check (#4302), which must not boot a sink that cannot write.
///
/// # Errors
/// The directory refuses the probe file (the OS error).
pub fn probe_dir_writable(p: &Path) -> std::io::Result<()> {
    // #4322 — the name is unpredictable (a v4 uuid, not the pid), so nobody
    // can plant something at it ahead of time.
    let name = format!(
        ".ai-memory-write-probe-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    );
    probe_dir_writable_at(&p.join(name))
}

/// [`probe_dir_writable`] at a given probe path. #4322 — the probe is created
/// EXCLUSIVELY (`create_new` = O_CREAT|O_EXCL, which fails on ANY existing
/// path, a symlink included) and never through a link (O_NOFOLLOW). The old
/// `File::create` was O_CREAT|O_TRUNC and followed a planted symlink, so a
/// link at the predictable name truncated whatever it pointed at (the
/// database, a key). Only the file this call created is removed: its
/// identity (device + inode, from the open handle) must still be what the
/// name points at, so a name swapped in between is left alone.
///
/// # Errors
/// The directory refuses the probe file (the OS error).
#[doc(hidden)]
pub fn probe_dir_writable_at(probe: &Path) -> std::io::Result<()> {
    probe_dir_writable_at_with(probe, |_| {})
}

/// [`probe_dir_writable_at`] with a hook run between the create and the
/// removal (a test seam for the swapped-name case; production passes a no-op).
///
/// # Errors
/// The directory refuses the probe file (the OS error).
#[doc(hidden)]
pub fn probe_dir_writable_at_with(
    probe: &Path,
    between: impl FnOnce(&Path),
) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let created = options.open(probe)?;
    let ours = created.metadata()?;
    between(probe);
    // `symlink_metadata` never follows a link; `remove_file` unlinks the NAME.
    // `created` stays OPEN until after both: an open descriptor pins our inode,
    // so its number cannot be handed to a file swapped in at the name. Closed
    // first, ext4 reuses the freed number at once, the identity check matches
    // the newcomer, and it would be deleted (r1 on de4a3bd82, OWNERSHIP-24).
    if std::fs::symlink_metadata(probe).is_ok_and(|now| same_file(&ours, &now)) {
        let _ = std::fs::remove_file(probe);
    }
    drop(created);
    Ok(())
}

/// The same file: device and inode on unix. Elsewhere there is no inode to
/// compare, so a regular file of the same length is taken as ours.
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        b.is_file() && a.len() == b.len()
    }
}

/// Open `dir` read-only with `O_DIRECTORY` (refusing any non-directory) so
/// callers can `fsync` the directory descriptor (#10214).
#[cfg(unix)]
pub(crate) fn open_dir_readonly(dir: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(dir)
}

/// Atomically write `data` to `dest` via a fresh sibling stage file
/// (`create_new(true)`, `O_NOFOLLOW | O_CLOEXEC`, `sync_all`, atomic `rename`),
/// refusing to follow or overwrite a symlink at `dest` (M-3 export symlink
/// containment + `#10257` no-truncating-write durability).
///
/// # Errors
/// Returns an I/O error if `dest` is a symlink, lacks a parent directory, or
/// if staging, writing, syncing, or renaming fails.
pub fn write_file_replacing_nofollow(dest: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;

    if let Ok(meta) = std::fs::symlink_metadata(dest)
        && meta.file_type().is_symlink()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to overwrite symlink {}", dest.display()),
        ));
    }
    let parent = dest.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("destination has no parent directory: {}", dest.display()),
        )
    })?;
    let leaf = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("export");
    let pid = std::process::id();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut created: Option<(PathBuf, std::fs::File)> = None;
    for attempt in 0u32..64 {
        let candidate = parent.join(format!(".{leaf}.stage.{pid}.{stamp}.{attempt}"));
        match opts.open(&candidate) {
            Ok(file) => {
                created = Some((candidate, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    let (stage, mut file) = created.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("exhausted unique stage names beside {}", dest.display()),
        )
    })?;
    let write_res = file.write_all(data).and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&stage);
        return Err(e);
    }
    if let Ok(meta) = std::fs::symlink_metadata(dest)
        && meta.file_type().is_symlink()
    {
        let _ = std::fs::remove_file(&stage);
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to overwrite symlink {}", dest.display()),
        ));
    }
    if let Err(e) = std::fs::rename(&stage, dest) {
        let _ = std::fs::remove_file(&stage);
        return Err(e);
    }
    Ok(())
}

/// Test-seam errno constants shared with unit-test modules (#10355).
#[cfg(all(unix, any(test, feature = "test-support")))]
pub const ERRNO_EIO: i32 = libc::EIO;
/// Test-seam errno constant shared with unit-test modules (#10355) (non-Unix fallback).
#[cfg(all(not(unix), any(test, feature = "test-support")))]
pub const ERRNO_EIO: i32 = 5;
/// Test-seam errno constant shared with unit-test modules (#10355).
#[cfg(all(unix, any(test, feature = "test-support")))]
pub const ERRNO_ENOSPC: i32 = libc::ENOSPC;
/// Test-seam errno constant shared with unit-test modules (#10355) (non-Unix fallback).
#[cfg(all(not(unix), any(test, feature = "test-support")))]
pub const ERRNO_ENOSPC: i32 = 28;

/// Reject symlinked, group-writable, or world-writable directories (`#8906`).
/// Returns `Ok(())` if the path doesn't exist yet (we'll create it secure) or
/// if it is a real directory with safe permissions (`mode & 0o022 == 0`).
///
/// # Errors
/// - The path is a symlink or non-directory, or `mode & 0o022 != 0` on Unix.
pub fn enforce_not_world_writable(rd: &ResolvedDir) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let md = match std::fs::symlink_metadata(&rd.path) {
            Ok(m) => m,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(());
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "lstat {} (resolved via {})",
                        rd.path.display(),
                        rd.source.as_str()
                    )
                });
            }
        };
        if md.file_type().is_symlink() {
            return Err(anyhow!(
                "log directory {} is a symlink; refusing for security. \
                 Resolved via: {}. Pick a real directory and re-run.",
                rd.path.display(),
                rd.source.as_str()
            ));
        }
        if !md.file_type().is_dir() {
            // Non-symlink regular files (explicit `[audit] path = ".../audit.log"`
            // or a blocker file where a directory is expected) pass through so
            // `resolve_log_dir` / `resolve_audit_path` do not silently fall back
            // to `platform_default`; directory consumers (`ensure_dir_secure`,
            // forensic sink) fail closed on the configured path directly.
            return Ok(());
        }
        let mode = md.permissions().mode();
        if mode & 0o002 != 0 {
            return Err(anyhow!(
                "log directory {} is world-writable (mode {:#o}); refusing for security. \
                 Resolved via: {}. Pick a non-world-writable directory and re-run.",
                rd.path.display(),
                mode & 0o7777,
                rd.source.as_str()
            ));
        }
        if mode & 0o020 != 0 {
            return Err(anyhow!(
                "log directory {} is group-writable (mode {:#o}); refusing for security. \
                 Resolved via: {}. Restrict permissions (e.g. chmod 0700) and re-run.",
                rd.path.display(),
                mode & 0o7777,
                rd.source.as_str()
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = rd;
    }
    Ok(())
}

/// Create `dir` (and missing parents) with mode `0700` on Unix WITHOUT
/// mutating permissions on an already-existing directory (`#8906`).
///
/// If `dir` already exists, verifies via `symlink_metadata` that it is a real
/// directory (never following symlinks) and leaves its permissions untouched
/// (callers enforce safe mode via [`enforce_not_world_writable`]).
///
/// # Errors
/// - `dir` already exists as a symlink or non-directory.
/// - The directory cannot be created.
pub fn ensure_dir_secure(dir: &Path) -> Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                return Err(anyhow!(
                    "refusing symlinked log directory {}",
                    dir.display()
                ));
            }
            if !md.file_type().is_dir() {
                return Err(anyhow!(
                    "log directory path {} exists and is not a directory",
                    dir.display()
                ));
            }
            return Ok(());
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) => {}
        Err(e) => {
            return Err(e).with_context(|| format!("inspecting log directory {}", dir.display()));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("creating log directory {}", dir.display()))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("creating log directory {}", dir.display()))?;
    }
    Ok(())
}

/// Tilde-expand a config string. Mirrors [`crate::audit::expand_tilde`]
/// so this module stays self-contained for resolver-level tests.
#[must_use]
pub fn expand_tilde(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        let mut buf = home;
        buf.push("/");
        buf.push(rest);
        return buf.to_string_lossy().into_owned();
    }
    raw.to_string()
}

#[cfg(all(test, unix))]
mod tests_8906 {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn scratch_root(prefix: &str) -> tempfile::TempDir {
        let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(".local-runs")
            .join("log-paths-8906");
        let _ = std::fs::create_dir_all(&base);
        tempfile::Builder::new()
            .prefix(prefix)
            .tempdir_in(&base)
            .expect("scratch tempdir")
    }

    #[test]
    fn ensure_dir_secure_preserves_existing_dir_mode_and_refuses_symlink_8906() {
        let root = scratch_root("log-paths-");
        let existing = root.path().join("existing-750");
        std::fs::create_dir(&existing).expect("mkdir");
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o750))
            .expect("chmod 0750");

        ensure_dir_secure(&existing).expect("existing safe dir succeeds");
        let mode_after = std::fs::symlink_metadata(&existing)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode_after, 0o750,
            "#8906: ensure_dir_secure must NEVER chmod an existing directory"
        );

        let link = root.path().join("link-to-dir");
        std::os::unix::fs::symlink(&existing, &link).expect("symlink");
        let err = ensure_dir_secure(&link).expect_err("symlink dir must be refused");
        assert!(
            err.to_string().contains("symlink"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn enforce_not_world_writable_refuses_group_writable_and_symlink_8906() {
        let root = scratch_root("log-paths-");
        let gw = root.path().join("group-writable");
        std::fs::create_dir(&gw).expect("mkdir");
        std::fs::set_permissions(&gw, std::fs::Permissions::from_mode(0o770)).expect("chmod 0770");

        let rd = ResolvedDir {
            path: gw.clone(),
            source: PathSource::CliFlag,
        };
        let err = enforce_not_world_writable(&rd).expect_err("0770 must be refused");
        assert!(
            err.to_string().contains("group-writable"),
            "unexpected error: {err}"
        );

        let safe = root.path().join("safe-700");
        std::fs::create_dir(&safe).expect("mkdir");
        std::fs::set_permissions(&safe, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
        let link = root.path().join("symlink-700");
        std::os::unix::fs::symlink(&safe, &link).expect("symlink");
        let rd_link = ResolvedDir {
            path: link,
            source: PathSource::EnvVar,
        };
        let err = enforce_not_world_writable(&rd_link).expect_err("symlink must be refused");
        assert!(
            err.to_string().contains("symlink"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn write_file_replacing_nofollow_error_branches_cov() {
        let root = scratch_root("log-paths-wf-");

        // 1. Happy path creates a regular file atomically.
        let target = root.path().join("target.txt");
        write_file_replacing_nofollow(&target, b"hello").expect("write regular file");
        assert_eq!(std::fs::read(&target).expect("read"), b"hello");

        // 2. Destination is a symlink -> refused before staging.
        let link = root.path().join("dest-link");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let sym_err = write_file_replacing_nofollow(&link, b"nope")
            .expect_err("symlink destination must be refused");
        assert_eq!(sym_err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(sym_err.to_string().contains("symlink"));

        // 3. Destination has no parent directory -> refused.
        let no_parent_err = write_file_replacing_nofollow(Path::new("/"), b"nope")
            .expect_err("root path has no parent");
        assert_eq!(no_parent_err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(no_parent_err.to_string().contains("no parent directory"));

        // 4. Parent directory does not exist -> staging open fails.
        let missing_parent = root.path().join("missing-dir").join("file.txt");
        let open_err = write_file_replacing_nofollow(&missing_parent, b"nope")
            .expect_err("missing parent must fail staging open");
        assert_eq!(open_err.kind(), std::io::ErrorKind::NotFound);

        // 5. Destination is an existing directory -> rename fails and cleans stage.
        let dest_dir = root.path().join("existing-dir");
        std::fs::create_dir(&dest_dir).expect("mkdir dest_dir");
        let rename_err = write_file_replacing_nofollow(&dest_dir, b"nope")
            .expect_err("renaming file over directory must fail");
        assert!(!rename_err.to_string().is_empty());
    }

    #[test]
    fn enforce_and_ensure_dir_secure_io_error_branches_cov() {
        let root = scratch_root("log-paths-err-");

        // 1. NUL byte triggers InvalidInput (not NotFound/NotADirectory) in both
        //    `enforce_not_world_writable` and `ensure_dir_secure`, regardless of UID.
        let nul_path = PathBuf::from("invalid\0log-dir");
        let rd_nul = ResolvedDir {
            path: nul_path.clone(),
            source: PathSource::ConfigToml,
        };
        let enforce_err =
            enforce_not_world_writable(&rd_nul).expect_err("NUL path must fail lstat with context");
        assert!(
            enforce_err.to_string().contains("lstat"),
            "got: {enforce_err}"
        );

        let ensure_nul_err =
            ensure_dir_secure(&nul_path).expect_err("NUL path must fail inspecting log directory");
        assert!(
            ensure_nul_err
                .to_string()
                .contains("inspecting log directory"),
            "got: {ensure_nul_err}"
        );

        // 2. Child beneath a regular file: symlink_metadata returns NotADirectory
        //    (handled), then DirBuilder::create fails with creating-log-directory context.
        let blocker = root.path().join("blocker-file");
        write_file_replacing_nofollow(&blocker, b"x").expect("create blocker file");
        let under_file = blocker.join("nested");
        let create_err = ensure_dir_secure(&under_file)
            .expect_err("creating dir beneath a regular file must fail");
        assert!(
            create_err.to_string().contains("creating log directory"),
            "got: {create_err}"
        );
    }
}
