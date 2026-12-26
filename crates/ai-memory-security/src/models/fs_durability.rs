// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 (`ai-memory-core`) filesystem durability outcomes, directory fsync,
//! and `#8950` no-follow private-staging primitives lifted from
//! `src/store/sal_snapshot_file.rs` and `src/storage/snapshot_file.rs`.
//!
//! Zero `rusqlite`/`sqlx` dependencies and zero process-global statics (test
//! seams live in `crate::durability::snapshot_fs::seam`, referenced only under
//! `#[cfg(any(test, feature = "test-support"))]`). Both `src/store/sal_snapshot_file.rs` and
//! `src/storage/snapshot_file.rs` re-export these items so existing callers
//! compile unchanged.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// `#10830` (`DR-P2-1`) — upper bound (16 MiB) on backup/restore metadata and
/// manifest reads across both PostgreSQL and SQLite DR paths.
pub const BACKUP_METADATA_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// `#10830` (`DR-P2-1`) — open `path` read-only without following symlinks
/// (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` on Unix) and verify via `fstat` on
/// the open descriptor that it is a regular file (refusing symlinks, FIFOs,
/// sockets, devices, and directories).
///
/// # Errors
///
/// Returns `io::Error` when the path does not exist, is a symlink (`ELOOP`),
/// is not a regular file (`InvalidInput`), or cannot be opened/stat'ed.
pub fn open_regular_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(not(unix))]
    {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing non-regular or symlink file {}", path.display()),
            ));
        }
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing non-regular file {}", path.display()),
        ));
    }
    Ok(file)
}

/// `#10830` (`DR-P2-1`) — UTF-8 string twin of [`read_regular_nofollow_capped`].
///
/// # Errors
///
/// Propagates [`read_regular_nofollow_capped`] errors or returns `InvalidData`
/// if the bytes are not valid UTF-8.
pub fn read_regular_nofollow_string_capped(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    let bytes = read_regular_nofollow_capped(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Owner read/write only: the mode of a snapshot whose source mode is unknown.
#[cfg(unix)]
pub(crate) const OWNER_ONLY_MODE: u32 = 0o600;
/// Owner-only directory mode for the private staging directory.
#[cfg(unix)]
const OWNER_ONLY_DIR_MODE: u32 = 0o700;

/// Outcome of a publish whose new file IS in place at its final name (#10214).
#[must_use = "a NotDurable outcome must be reported: the file is written but not confirmed durable"]
#[derive(Debug)]
pub enum Durability {
    /// The new file and its directory entry are fsynced.
    Durable,
    /// The new file is in place; its directory fsync failed.
    NotDurable(NotDurable),
}

/// "Written, not confirmed durable": the complete new file is at `dest`, the
/// fsync of `dir` failed with `source` (#10214).
#[derive(Debug)]
pub struct NotDurable {
    what: String,
    dest: PathBuf,
    dir: PathBuf,
    source: std::io::Error,
}

impl NotDurable {
    /// `what` at `dest` is written; the fsync of `dir` failed with `source`.
    pub fn new(what: &str, dest: &Path, dir: &Path, source: std::io::Error) -> Self {
        Self {
            what: what.to_owned(),
            dest: dest.to_path_buf(),
            dir: dir.to_path_buf(),
            source,
        }
    }

    /// The written file.
    #[cfg(any(test, feature = "test-support"))]
    pub fn dest(&self) -> &Path {
        &self.dest
    }

    /// The OS error code of the failed directory fsync, when it has one.
    #[cfg(any(test, feature = "test-support"))]
    pub fn raw_os_error(&self) -> Option<i32> {
        self.source.raw_os_error()
    }
}

impl std::fmt::Display for NotDurable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} is written but not confirmed durable: the fsync of its directory {} failed \
             ({}), so it may not survive a crash (#10214)",
            self.what,
            self.dest.display(),
            self.dir.display(),
            self.source
        )
    }
}

impl std::error::Error for NotDurable {}

impl From<NotDurable> for std::io::Error {
    fn from(not_durable: NotDurable) -> Self {
        Self::new(not_durable.source.kind(), not_durable)
    }
}

/// Turn a single publish outcome into the caller's result: `Ok` when durable,
/// else the [`NotDurable`] report as the error (the file stays).
///
/// # Errors
///
/// The file is written but not confirmed durable.
pub fn require_durable(durability: Durability) -> Result<()> {
    match durability {
        Durability::Durable => Ok(()),
        Durability::NotDurable(not_durable) => Err(anyhow::Error::new(not_durable)),
    }
}

/// #10214 — the not-durable outcomes of a multi-file sequence, collected
/// while the sequence runs to its end and reported once at the end, so a
/// failed directory fsync never stops a later file from being written.
#[must_use = "finish() the report: a NotDurable outcome must reach the caller"]
#[derive(Debug, Default)]
pub struct NotDurableReport(Vec<NotDurable>);

impl NotDurableReport {
    /// An empty report.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one publish outcome.
    pub fn note(&mut self, durability: Durability) {
        match durability {
            Durability::Durable => {}
            Durability::NotDurable(not_durable) => self.0.push(not_durable),
        }
    }

    /// Whether every file noted so far is durable (#10291).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `Ok` when every file is durable; otherwise the report as the error
    /// (every file named is written).
    ///
    /// # Errors
    /// At least one file is not confirmed durable.
    pub(crate) fn finish(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(anyhow::Error::new(self))
        }
    }

    /// #10310 — keep this report on a LATER error of the same sequence:
    /// `err` unchanged when every file noted so far is durable, otherwise
    /// `err` with the report as text context (precedent: the records of
    /// `scope::store` written before a failed audit line). The context is a
    /// `String`, never this type, so the combined error never downcasts to a
    /// [`NotDurableReport`] and is never read as "complete but not durable".
    pub fn context_on(self, err: anyhow::Error) -> anyhow::Error {
        if self.0.is_empty() {
            err
        } else {
            err.context(format!("{WRITTEN_BEFORE_THE_ERROR}: {self}"))
        }
    }

    /// #10309 — move every outcome of `other` (a sub-sequence) into this
    /// report.
    pub(crate) fn absorb(&mut self, other: Self) {
        self.0.extend(other.0);
    }

    /// #10329 — the CLI end of a sequence, called before any stdout: `Ok`
    /// with nothing written when every file is durable. Otherwise one
    /// best-effort [`KEPT_ON_DISK_NOTE`] line on `stderr` (never stdout,
    /// which callers parse) names the files kept on disk, and the report
    /// itself is the error, so the command exits non-zero (fail closed, the
    /// posture of #10214).
    ///
    /// #10343 — a failed write of that note is ignored: it never replaces
    /// the report as the error, and a durable run writes nothing to fail.
    ///
    /// # Errors
    /// At least one file is not confirmed durable (the typed report).
    pub fn fail_on(self, stderr: &mut dyn std::io::Write) -> Result<()> {
        if self.0.is_empty() {
            return Ok(());
        }
        // Best effort (#10343): the report below is the outcome either way.
        let _note_write_ignored = writeln!(stderr, "{KEPT_ON_DISK_NOTE} {self}");
        Err(anyhow::Error::new(self))
    }
}

/// #10329 — the head of the stderr note [`NotDurableReport::fail_on`]
/// prints when a command fails with files written but not confirmed durable.
pub const KEPT_ON_DISK_NOTE: &str = "note: the command failed, and its files are kept on disk:";

/// #10310 — the head of the context [`NotDurableReport::context_on`] puts on
/// a later error: the files it names are on disk, not confirmed durable.
pub(crate) const WRITTEN_BEFORE_THE_ERROR: &str =
    "files written before this error are kept on disk";

impl std::fmt::Display for NotDurableReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0.as_slice() {
            [] => f.write_str("every file is written and durable"),
            [one] => one.fmt(f),
            many => {
                write!(
                    f,
                    "{} files are written but not confirmed durable: ",
                    many.len()
                )?;
                for (i, not_durable) in many.iter().enumerate() {
                    if i > 0 {
                        f.write_str("; ")?;
                    }
                    not_durable.fmt(f)?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for NotDurableReport {}

// ---------------------------------------------------------------------------
// v1.0.0 #8950 — no-follow write staging & directory fsync primitives
// ---------------------------------------------------------------------------

/// The tail of every refusal of a symlink planted at a destination.
pub const SYMLINK_REFUSAL_TAIL: &str = "a symlink sits at that path and would be followed (#8950)";

/// The exact refusal for a symlink at `dest`.
pub fn symlink_refusal(dest: &Path) -> String {
    format!(
        "refusing to write {}: {SYMLINK_REFUSAL_TAIL}",
        dest.display()
    )
}

pub fn inspect_io_err(e: std::io::Error, path: &Path) -> anyhow::Error {
    anyhow::Error::new(e).context(format!("inspecting {}", path.display()))
}

/// Refuse `dest` when ANY entry sits at its final component, inspected with
/// `symlink_metadata` (never follows): a symlink — dangling, to a file or to a
/// directory — gets [`symlink_refusal`]; anything else gets
/// `refusing to overwrite existing <what> <dest>`. A symlinked PARENT is
/// followed: the class covers the final component only.
///
/// # Errors
/// Something sits at `dest`, or it cannot be inspected.
pub fn refuse_occupied(dest: &Path, what: &str) -> Result<()> {
    match std::fs::symlink_metadata(dest) {
        Ok(meta) if meta.file_type().is_symlink() => anyhow::bail!(symlink_refusal(dest)),
        Ok(_) => anyhow::bail!("refusing to overwrite existing {what} {}", dest.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(inspect_io_err(e, dest)),
    }
}

/// Refuse `dest` when a symlink (dangling or not) sits at its final
/// component; an absent name or any other entry passes.
///
/// # Errors
/// A symlink sits at `dest`, or it cannot be inspected.
pub fn refuse_symlink(dest: &Path) -> Result<()> {
    match std::fs::symlink_metadata(dest) {
        Ok(meta) if meta.file_type().is_symlink() => anyhow::bail!(symlink_refusal(dest)),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(inspect_io_err(e, dest)),
    }
}

/// Open a NEW owner-only file for read and write: `create_new` (`O_EXCL`,
/// which also refuses a symlink, dangling or not) plus `O_NOFOLLOW | O_CLOEXEC`.
///
/// Returns the raw [`std::io::Result`] so callers that need to distinguish
/// `ErrorKind::AlreadyExists` (such as `#7251` loopback key bootstrap) can
/// match directly while sharing the single no-follow creation primitive.
pub fn open_new_private_io(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(OWNER_ONLY_MODE)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    options.open(path)
}

/// `#10830` (`STD2-NHI-P1-7`) — open `path` read-only with `O_NOFOLLOW |
/// O_CLOEXEC` (refusing symlinks on Unix), verify it is a regular file, and
/// read up to `max_bytes` bytes (returning `ErrorKind::InvalidData` if the
/// file exceeds `max_bytes` or is not a regular file).
///
/// # Errors
/// Propagates `NotFound` / I/O errors from `open`/`read`, or returns
/// `ErrorKind::InvalidData` on non-regular files or size-cap exceedance.
pub fn read_regular_nofollow_capped(path: &Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;

    let file = open_regular_nofollow(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    let len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    if len > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} exceeds maximum size {max_bytes} bytes", path.display()),
        ));
    }
    Ok(buf)
}

/// Open a NEW owner-only file for read and write: `create_new` (`O_EXCL`,
/// which also refuses a symlink, dangling or not) plus `O_NOFOLLOW`.
fn open_new_private(path: &Path) -> Result<std::fs::File> {
    open_new_private_io(path).with_context(|| format!("creating {}", path.display()))
}

/// Open an owner-only (`0600`) regular lock file at `lock` under `anchor`
/// after creating missing parent directories (`0700`) and verifying every
/// directory up to `anchor` with [`crate::identity::keypair::enforce_key_path_chain_secure`]
/// (`#10193`, `#10205`, `#10830`). Uses `O_NOFOLLOW | O_CLOEXEC` on Unix so a
/// planted symlink is always refused.
///
/// # Errors
///
/// Missing parent directory, insecure directory ownership/permissions in the
/// chain up to `anchor`, symlink or non-regular file at `lock`, or open error.
pub fn open_private_lock_file(anchor: &Path, lock: &Path, what: &str) -> Result<std::fs::File> {
    let dir = lock
        .parent()
        .context("a lock path always has a parent directory")?;
    crate::identity::keypair::ensure_parent(lock)
        .with_context(|| format!("securing the {what} directory {}", dir.display()))?;
    crate::identity::keypair::enforce_key_path_chain_secure(anchor, lock).with_context(|| {
        format!(
            "checking the key directories of the {what} lock {}",
            lock.display()
        )
    })?;
    let mut options = std::fs::OpenOptions::new();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options
            .mode(OWNER_ONLY_MODE)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options
        .open(lock)
        .with_context(|| format!("opening the {what} lock {}", lock.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("reading the {what} lock {}", lock.display()))?;
    if !meta.file_type().is_file() {
        anyhow::bail!("the {what} lock {} is not a regular file", lock.display());
    }
    Ok(file)
}

/// Open `lock` via [`open_private_lock_file`] and acquire an exclusive
/// advisory `flock` on it (`#10193`, `#10830`). Holding the returned
/// [`std::fs::File`] holds the lock until it is dropped.
///
/// # Errors
///
/// Propagates [`open_private_lock_file`] or exclusive `flock` failures.
pub fn acquire_private_lock(anchor: &Path, lock: &Path, what: &str) -> Result<std::fs::File> {
    let file = open_private_lock_file(anchor, lock, what)?;
    file.lock()
        .with_context(|| format!("locking the {what} lock {} exclusively", lock.display()))?;
    Ok(file)
}

/// The ONE `link(2)` call of the publish (the test seam sees every call).
fn link_no_replace(staged: &Path, dest: &Path) -> std::io::Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(injected) = crate::durability::snapshot_fs::seam::on_link(dest) {
        return Err(injected);
    }
    std::fs::hard_link(staged, dest)
}

/// The "name taken" answer of a publish: a symlink there is refused with
/// [`symlink_refusal`], anything else means try the next name.
fn name_taken(dest: &Path) -> Result<PublishAt> {
    refuse_symlink(dest)?;
    Ok(PublishAt::Taken)
}

/// The answer of one [`NoFollowStage::publish_at`] that did not fail.
pub enum PublishAt {
    /// The staged file is at the name; its directory fsync gave this.
    Published(Durability),
    /// Something already holds the name; nothing was replaced.
    Taken,
}

/// A `link(2)` failure that means the filesystem has no hard links, the only
/// one that may fall back (to [`rename_no_replace`]). Non-unix: none does.
fn no_hard_links(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(
            err.raw_os_error(),
            Some(libc::EPERM | libc::EOPNOTSUPP | libc::ENOSYS)
        )
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

/// Rename `staged` to `dest` ATOMICALLY refusing an existing `dest` (`EEXIST`):
/// Linux `renameat2(RENAME_NOREPLACE)`, macOS `renamex_np(RENAME_EXCL)`. Any
/// other platform has no such call and refuses (`Unsupported`).
fn rename_no_replace(staged: &Path, dest: &Path) -> std::io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::unix::ffi::OsStrExt;
        let c_path = |p: &Path| {
            std::ffi::CString::new(p.as_os_str().as_bytes())
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))
        };
        let (from, to) = (c_path(staged)?, c_path(dest)?);
        // SAFETY: `from` and `to` are NUL-terminated C strings that outlive
        // the call; the call reads them and touches no Rust memory.
        #[cfg(target_os = "linux")]
        #[allow(unsafe_code)]
        let rc = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                from.as_ptr(),
                libc::AT_FDCWD,
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        // SAFETY: as above.
        #[cfg(target_os = "macos")]
        #[allow(unsafe_code)]
        let rc = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (staged, dest);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "no atomic no-replace rename on this platform",
        ))
    }
}

/// Create a NEW owner-only directory (`mkdir(2)` fails on any existing entry,
/// a symlink included, and never follows it).
fn create_private_dir(path: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(OWNER_ONLY_DIR_MODE);
    }
    builder
        .create(path)
        .with_context(|| format!("creating the staging directory {}", path.display()))
}

/// The private staging directory and the staged file inside it; both are
/// removed on drop (the file only while the publish has not taken it over).
pub struct StagedName {
    pub(crate) dir: PathBuf,
    pub path: PathBuf,
    pub armed: bool,
}

impl Drop for StagedName {
    fn drop(&mut self) {
        if self.armed {
            // Removing by name removes only a link if one was swapped in.
            let _ = std::fs::remove_file(&self.path);
        }
        // Empty by now; a non-empty directory (an entry planted by the
        // owner) is left in place rather than walked.
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// A private file staged beside its destination, published without ever
/// following or replacing what sits at the destination name.
pub struct NoFollowStage {
    pub name: StagedName,
    dest: PathBuf,
    what: &'static str,
    file: std::fs::File,
}

/// The directory that holds `dest` (`.` for a bare file name).
fn parent_dir(dest: &Path) -> &Path {
    match dest.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// #10214 — the ONE directory fsync of the product: a rename or link is
/// durable only once the directory that holds the new name is synced. Unix
/// opens the directory read-only (`O_DIRECTORY`, so a non-directory is
/// refused) and `fsync`s it. Every error is returned, `EINVAL` from a
/// filesystem that cannot sync a directory included (fail closed: a rename
/// lost to a crash is lost data). Non-unix has no directory handle to sync
/// and returns `Ok(())`, as `erasure::store::fsync_dir` does.
///
/// # Errors
/// The directory cannot be opened or its fsync fails.
pub fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let handle = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(dir)?;
        fsync_dir_handle(&handle, dir)
    }
    #[cfg(not(unix))]
    {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(injected) = crate::durability::snapshot_fs::seam::on_step(
            crate::durability::snapshot_fs::seam::Step::DirSync,
            dir,
        ) {
            return Err(injected);
        }
        let _ = dir;
        Ok(())
    }
}

/// The directory `fsync(2)` itself. The test seam stands in for this one
/// syscall (the open before it is real), so an injected errno, `EINVAL`
/// included, takes exactly the path a real one takes (#10265).
#[cfg(unix)]
fn fsync_dir_handle(handle: &std::fs::File, dir: &Path) -> std::io::Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(injected) = crate::durability::snapshot_fs::seam::on_step(
        crate::durability::snapshot_fs::seam::Step::DirSync,
        dir,
    ) {
        return Err(injected);
    }
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = dir;
    handle.sync_all()
}

/// Fsync the directory of the just-published `dest` ([`sync_dir`]). The new
/// file is in place whatever the answer: a failure is
/// [`Durability::NotDurable`] ("written, not confirmed durable"), and the
/// caller must not remove the file.
pub fn sync_parent_dir(dest: &Path, what: &str) -> Durability {
    let dir = parent_dir(dest);
    match sync_dir(dir) {
        Ok(()) => Durability::Durable,
        Err(source) => Durability::NotDurable(NotDurable::new(what, dest, dir, source)),
    }
}

/// Stage a new owner-only file beside `dest`: inside a freshly created
/// owner-only (0700) directory in `dest`'s directory, so no other account can
/// plant anything at the staged name while a writer that opens BY NAME
/// (`VACUUM INTO`, which takes no `O_NOFOLLOW`) fills it. The directory sits
/// on `dest`'s filesystem, so the publish is a link, not a copy.
///
/// # Errors
/// Something already sits at `dest` ([`refuse_occupied`]), `dest` has no file
/// name, or the staging directory or file cannot be created.
pub fn stage_beside(dest: &Path, what: &'static str) -> Result<NoFollowStage> {
    refuse_occupied(dest, what)?;
    stage_in_private_dir(dest, what)
}

/// The staging step shared by [`stage_beside`] and `write_replacing`.
pub fn stage_in_private_dir(dest: &Path, what: &'static str) -> Result<NoFollowStage> {
    let name = dest
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{} has no file name", dest.display()))?;
    let dir = parent_dir(dest);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let stage_dir = dir.join(format!(
        ".{}.stage-{}-{nonce}",
        name.to_string_lossy(),
        std::process::id()
    ));
    create_private_dir(&stage_dir)?;
    let mut staged_name = StagedName {
        path: stage_dir.join(name),
        dir: stage_dir,
        armed: false,
    };
    let file = open_new_private(&staged_name.path)?;
    staged_name.armed = true;
    Ok(NoFollowStage {
        name: staged_name,
        dest: dest.to_path_buf(),
        what,
        file,
    })
}

impl NoFollowStage {
    /// The private staging path (what `VACUUM INTO` is pointed at).
    pub fn path(&self) -> &Path {
        &self.name.path
    }

    /// The destination the publish creates.
    pub fn dest(&self) -> &Path {
        &self.dest
    }

    /// The staged file's handle: hash, size and fsync come from HERE, never
    /// from a name.
    pub fn file(&self) -> &std::fs::File {
        &self.file
    }

    /// Fsync the staged file through its handle (#10214: the one file-sync
    /// step of the funnel, seen by the test seam).
    ///
    /// # Errors
    /// The fsync fails.
    pub fn sync_file(&self) -> Result<()> {
        let res = {
            #[cfg(any(test, feature = "test-support"))]
            {
                if let Some(injected) = crate::durability::snapshot_fs::seam::on_step(
                    crate::durability::snapshot_fs::seam::Step::FileSync,
                    &self.name.path,
                ) {
                    Err(injected)
                } else {
                    self.file.sync_all()
                }
            }
            #[cfg(not(any(test, feature = "test-support")))]
            {
                self.file.sync_all()
            }
        };
        res.with_context(|| {
            format!(
                "fsync the staged {} for {} (#10214)",
                self.what,
                self.dest.display()
            )
        })
    }

    /// Write `bytes` through the handle.
    ///
    /// # Errors
    /// The write fails.
    pub fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
        use std::io::Write;
        self.file
            .write_all(bytes)
            .with_context(|| format!("staging {} {}", self.what, self.name.path.display()))
    }

    /// Prove the staging NAME still names the staged handle's file. `VACUUM
    /// INTO` writes by name, so a name swapped for a symlink (or another file)
    /// after the create must not be published. Unix compares the
    /// (device, inode) pair of the name and the handle. Non-unix has no inode
    /// to compare: it checks only that the name is a regular file (not a
    /// symlink), so a swapped regular file there is not detected.
    ///
    /// # Errors
    /// The name is gone, is a symlink, or names a different file.
    pub fn verify_identity(&self) -> Result<()> {
        let path = &self.name.path;
        let by_name = std::fs::symlink_metadata(path)
            .with_context(|| format!("inspecting the staged file {}", path.display()))?;
        if by_name.file_type().is_symlink() {
            anyhow::bail!(symlink_refusal(path));
        }
        #[cfg(unix)]
        let same = {
            use std::os::unix::fs::MetadataExt;
            let by_handle = self
                .file
                .metadata()
                .with_context(|| format!("fstat of {}", path.display()))?;
            (by_name.dev(), by_name.ino()) == (by_handle.dev(), by_handle.ino())
        };
        #[cfg(not(unix))]
        let same = by_name.file_type().is_file();
        if !same {
            anyhow::bail!(
                "refusing to publish {}: the staged file {} was replaced while it was written (#8950)",
                self.dest.display(),
                path.display()
            );
        }
        Ok(())
    }

    /// Publish the staged file at the destination WITHOUT replacing anything
    /// there: a hard link (`link(2)` fails on any existing entry, a dangling
    /// symlink included, and never follows it), then the staging name is
    /// dropped (best effort). Only a link failure that means "no hard links
    /// here" (`EPERM`, `EOPNOTSUPP`, `ENOSYS`) falls back, and only to an
    /// atomic no-replace rename ([`rename_no_replace`]); a platform without
    /// one, and every other errno, is refused. #10214: the publish then
    /// fsyncs the destination's directory ([`sync_parent_dir`]). Returns the
    /// handle and that fsync's [`Durability`].
    ///
    /// # Errors
    /// Not published: the identity check fails, something sits at the
    /// destination, or the link (or its no-replace fallback) fails; the
    /// staging name is removed. A failed directory fsync is not an `Err`: it
    /// is [`Durability::NotDurable`] with the complete new file in place.
    pub fn publish(mut self) -> Result<(std::fs::File, Durability)> {
        let dest = self.dest.clone();
        match self.publish_at(&dest)? {
            PublishAt::Published(durability) => Ok((self.file, durability)),
            PublishAt::Taken => anyhow::bail!(
                "refusing to overwrite existing {} {}",
                self.what,
                dest.display()
            ),
        }
    }

    /// ONE no-follow, create-new `link(2)` at `dest`. I-2: nothing that
    /// exists at `dest` is replaced, for any errno. A publish fsyncs `dest`'s
    /// directory and carries the outcome (#10214).
    pub fn publish_at(&mut self, dest: &Path) -> Result<PublishAt> {
        self.verify_identity()?;
        match link_no_replace(&self.name.path, dest) {
            Ok(()) => {
                // X-5: the file is published; a staging name that will not go
                // away now is retried by Drop and never fails the publish.
                #[cfg(any(test, feature = "test-support"))]
                crate::durability::snapshot_fs::seam::fire(
                    crate::durability::snapshot_fs::seam::Point::Linked,
                    &self.name.path,
                );
                if std::fs::remove_file(&self.name.path).is_ok() {
                    self.name.armed = false;
                }
                Ok(PublishAt::Published(sync_parent_dir(dest, self.what)))
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => name_taken(dest),
            Err(e) if no_hard_links(&e) => match rename_no_replace(&self.name.path, dest) {
                Ok(()) => {
                    self.name.armed = false;
                    Ok(PublishAt::Published(sync_parent_dir(dest, self.what)))
                }
                Err(r) if r.kind() == std::io::ErrorKind::AlreadyExists => name_taken(dest),
                Err(r) => Err(anyhow::Error::new(r).context(format!(
                    "refusing to publish {} {}: no hard links here (the link failed: {e}) \
                     and the no-replace rename failed (#8950)",
                    self.what,
                    dest.display()
                ))),
            },
            Err(e) => Err(anyhow::Error::new(e).context(format!(
                "refusing to publish {} {}: the link failed and no fallback applies (#8950)",
                self.what,
                dest.display()
            ))),
        }
    }
}
