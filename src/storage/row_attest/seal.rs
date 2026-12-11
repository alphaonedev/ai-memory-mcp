//! The anchored seal (#10087, #10088): the highest `row_attestations` id and
//! the highest table sequence of every attested table that a signing session
//! or a clean verify has seen for one database file, kept beside the trust
//! anchor and outside the database.
//!
//! A direct writer of the database file holds no signing key and cannot
//! write the anchor's key directory (the threat model of #10040). Every
//! element it could remove, replay or roll back inside the file (the
//! `sqlite_sequence` counter, the newest attestations, a superseded
//! attestation, the signature of a cutover) is then compared with marks it
//! cannot lower. The seal also records that the file was armed, so an
//! unsigned cutover in a sealed file is a removed signature and never a
//! pristine watermark to sign (nothing unsigned decides what must be signed).
//!
//! One file per database, named by the SHA-256 of the database's canonical
//! path, under [`SEAL_DIR`] in the anchor directory. The anchor loader skips
//! dot-prefixed names, so the seals are never read as keys.

use super::Attestation;
use super::anchor::AnchorLoad;
use anyhow::{Context as _, Result};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Directory of the seals inside the anchor directory.
pub const SEAL_DIR: &str = ".row-attest-seals";
/// First line of every seal file.
const SEAL_HEADER: &str = "ai-memory row-attest seal v1";
/// Key of the id high-water line.
const HIGH_WATER_KEY: &str = "high_water";
/// Key of a per-table head line.
const HEAD_KEY: &str = "head";
/// Upper bound on a seal file read (a seal is a few hundred bytes).
const SEAL_MAX_BYTES: u64 = 64 * 1024;
/// Unreadable-seal reason when the seal path is not a regular file.
const SEAL_NOT_REGULAR_FILE: &str = "not a regular file";

/// The marks one seal records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SealRecord {
    /// Highest `row_attestations` id seen.
    pub high_water: i64,
    /// Highest table sequence seen, per attested table.
    pub heads: BTreeMap<String, i64>,
}

impl SealRecord {
    /// The marks of `attestations`.
    #[must_use]
    pub fn of(attestations: &[Attestation]) -> Self {
        let mut rec = Self::default();
        for a in attestations {
            rec.add(a);
        }
        rec
    }

    /// Fold one attestation into the marks (#10116: the one fold [`of`] and
    /// every streamed read share, so a streamed seal equals the slice form).
    ///
    /// [`of`]: Self::of
    pub fn add(&mut self, a: &Attestation) {
        self.high_water = self.high_water.max(a.id);
        match self.heads.get_mut(&a.table) {
            Some(head) => *head = (*head).max(a.table_seq),
            None => {
                self.heads.insert(a.table.clone(), a.table_seq);
            }
        }
    }

    /// The field-wise maximum of `self` and `other` (a seal never moves back).
    #[must_use]
    pub fn merged(mut self, other: &Self) -> Self {
        self.high_water = self.high_water.max(other.high_water);
        for (t, s) in &other.heads {
            let head = self.heads.entry(t.clone()).or_insert(*s);
            *head = (*head).max(*s);
        }
        self
    }

    fn render(&self) -> String {
        use std::fmt::Write as _;
        let mut out = format!("{SEAL_HEADER}\n{HIGH_WATER_KEY} {}\n", self.high_water);
        for (t, s) in &self.heads {
            let _ = writeln!(out, "{HEAD_KEY} {t} {s}");
        }
        out
    }

    fn parse(text: &str) -> Result<Self, String> {
        let mut lines = text.lines();
        if lines.next() != Some(SEAL_HEADER) {
            return Err("the header line is not the seal header".to_string());
        }
        let mut high_water = None;
        let mut heads = BTreeMap::new();
        for line in lines {
            let parts: Vec<&str> = line.split(' ').collect();
            match parts.as_slice() {
                [HIGH_WATER_KEY, n] if high_water.is_none() => {
                    high_water = Some(n.parse::<i64>().map_err(|e| format!("{line:?}: {e}"))?);
                }
                [HEAD_KEY, t, n] if !t.is_empty() && !heads.contains_key(*t) => {
                    let n = n.parse::<i64>().map_err(|e| format!("{line:?}: {e}"))?;
                    heads.insert((*t).to_string(), n);
                }
                _ => return Err(format!("unexpected line {line:?}")),
            }
        }
        let high_water = high_water.ok_or_else(|| "no high_water line".to_string())?;
        Ok(Self { high_water, heads })
    }
}

/// What the anchor holds for one database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealState {
    /// No seal: no signing session or clean verify has seen this file, or
    /// the run is unanchored (and so never clean).
    NotSealed,
    /// The recorded marks.
    Sealed(SealRecord),
    /// A seal exists and cannot be read; a defect, never `NotSealed`.
    Unreadable {
        /// The seal file.
        path: PathBuf,
        /// Why it cannot be read.
        why: String,
    },
}

/// The canonical form of a database path: the file itself when it exists,
/// else its canonical parent joined with its name, else the path as given.
fn canonical_db(db: &Path) -> PathBuf {
    if let Ok(p) = db.canonicalize() {
        return p;
    }
    match (db.parent(), db.file_name()) {
        (Some(parent), Some(name)) => {
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            parent
                .canonicalize()
                .map_or_else(|_| db.to_path_buf(), |p| p.join(name))
        }
        _ => db.to_path_buf(),
    }
}

/// The seal file of `db` under the anchor directory `anchor_dir`.
#[must_use]
pub fn seal_path(anchor_dir: &Path, db: &Path) -> PathBuf {
    let digest = Sha256::digest(canonical_db(db).as_os_str().as_encoded_bytes());
    anchor_dir.join(SEAL_DIR).join(hex::encode(digest))
}

/// The seal file of `db` when `anchor` is anchored and `db` names a file
/// (`None` for an unanchored run or an in-memory database).
#[must_use]
pub fn path_for(anchor: &AnchorLoad, db: Option<&Path>) -> Option<PathBuf> {
    let AnchorLoad::Anchored(anchor) = anchor else {
        return None;
    };
    let db = db.filter(|p| !p.as_os_str().is_empty())?;
    Some(seal_path(anchor.source(), db))
}

/// The database file behind `conn` (`None` for an in-memory or temporary one).
#[must_use]
pub fn db_of(conn: &rusqlite::Connection) -> Option<PathBuf> {
    conn.path().filter(|p| !p.is_empty()).map(PathBuf::from)
}

/// Read the seal at `path`.
#[must_use]
pub fn read(path: &Path) -> SealState {
    let unreadable = |why: String| SealState::Unreadable {
        path: path.to_path_buf(),
        why,
    };
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return SealState::NotSealed,
        Err(e) => return unreadable(e.to_string()),
        Ok(m) if !m.file_type().is_file() => {
            return unreadable(SEAL_NOT_REGULAR_FILE.to_string());
        }
        Ok(m) if m.len() > SEAL_MAX_BYTES => {
            return unreadable(format!("{} bytes, over {SEAL_MAX_BYTES}", m.len()));
        }
        Ok(_) => {}
    }
    match std::fs::read_to_string(path) {
        Ok(text) => SealRecord::parse(&text).map_or_else(unreadable, SealState::Sealed),
        Err(e) => unreadable(e.to_string()),
    }
}

/// The seal of `db` under `anchor` ([`SealState::NotSealed`] when
/// [`path_for`] is `None`).
#[must_use]
pub fn state_for(anchor: &AnchorLoad, db: Option<&Path>) -> SealState {
    path_for(anchor, db).map_or(SealState::NotSealed, |p| read(&p))
}

/// Suffix of the lock file beside each seal (#10193).
const SEAL_LOCK_SUFFIX: &str = ".lock";
/// Mode of a seal lock file (owner only, like the seal itself).
#[cfg(unix)]
const SEAL_LOCK_MODE: u32 = 0o600;

/// The exclusive lock on one seal (#10193): an advisory `flock` on the
/// sibling file `<seal>.lock`, held for the whole read-merge-write of an
/// advance or the write of a replace. Every seal write takes a
/// `&SealLock`, and [`SealLock::acquire`] is its only constructor, so a seal
/// write without the lock does not compile. The lock is released when the
/// guard drops (the file closes). `flock` locks an open file description,
/// so two opens in one process exclude each other as two processes do.
#[derive(Debug)]
pub struct SealLock {
    /// The open lock file; holding it holds the lock.
    _file: std::fs::File,
    /// The seal this lock guards.
    seal: PathBuf,
}

impl SealLock {
    /// Take the exclusive lock on the seal at `seal`, waiting for any other
    /// holder. Precedent: the scope-key store lock
    /// (`encryption::scope::store`, `open_lock_file` and `lock`).
    ///
    /// # Errors
    ///
    /// The seal directory cannot be created, it or any directory up to the
    /// anchor directory is group- or world-writable or owned by another user
    /// (#10205, the key-directory checks of #3198), the lock file cannot be
    /// opened (a symlink, a directory or any other open failure), it is not a
    /// regular file, or the lock cannot be taken. Each refuses the write: a
    /// seal is never written unlocked, and a failed check repairs nothing.
    ///
    /// The wait for another holder has no time limit, as in the scope-key
    /// store lock; only the same user or root can hold the lock, because the
    /// lock file is 0600 in a directory this check proves owner-only.
    pub fn acquire(seal: &Path) -> Result<Self> {
        let dir = seal
            .parent()
            .context("a seal path always has a parent directory")?;
        // The seal lives at `<anchor dir>/.row-attest-seals/<name>`, so the
        // anchor directory is the base of the chain check (#10205).
        let anchor = dir.parent().unwrap_or(dir);
        let lock = lock_path(seal);
        // #10205: the scope-store precedent (`open_lock_file`): create every
        // missing directory 0700 and check it, then check every directory
        // from the lock's up to the anchor directory, before the open.
        crate::identity::keypair::ensure_parent(&lock)
            .with_context(|| format!("securing the {SEAL_WHAT} directory {}", dir.display()))?;
        crate::identity::keypair::enforce_key_path_chain_secure(anchor, &lock).with_context(
            || {
                format!(
                    "checking the key directories of the {SEAL_WHAT} lock {}",
                    lock.display()
                )
            },
        )?;
        let mut options = std::fs::OpenOptions::new();
        options.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(SEAL_LOCK_MODE);
            options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let file = options
            .open(&lock)
            .with_context(|| format!("opening the {SEAL_WHAT} lock {}", lock.display()))?;
        let meta = file
            .metadata()
            .with_context(|| format!("reading the {SEAL_WHAT} lock {}", lock.display()))?;
        if !meta.file_type().is_file() {
            anyhow::bail!(
                "the {SEAL_WHAT} lock {} is not a regular file",
                lock.display()
            );
        }
        lock_exclusive(&file).with_context(|| {
            format!(
                "locking the {SEAL_WHAT} lock {} exclusively",
                lock.display()
            )
        })?;
        Ok(Self {
            _file: file,
            seal: seal.to_path_buf(),
        })
    }
}

/// The lock file of the seal at `seal`: `<seal>.lock`.
fn lock_path(seal: &Path) -> PathBuf {
    let mut name = seal.as_os_str().to_os_string();
    name.push(SEAL_LOCK_SUFFIX);
    PathBuf::from(name)
}

#[cfg(test)]
thread_local! {
    /// Test seam (#10193): make the lock step fail on this thread.
    static REFUSE_SEAL_LOCK_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Take the exclusive `flock` on `file`.
fn lock_exclusive(file: &std::fs::File) -> std::io::Result<()> {
    #[cfg(test)]
    if REFUSE_SEAL_LOCK_FOR_TEST.with(std::cell::Cell::get) {
        return Err(std::io::Error::other("refused by the test seam"));
    }
    file.lock()
}

fn write_atomic(lock: &SealLock, rec: &SealRecord) -> Result<()> {
    super::stream::tick(super::stream::Count::SealWrite);
    // #8950: stage in a private directory and rename, refusing a symlink at
    // the seal name (never a by-name write that could follow one). The
    // caller holds the seal lock (#10193).
    // #10214, #10266: after the rename the new seal is in place; a failed
    // directory fsync is "written, not confirmed durable" and is returned as
    // the error (never swallowed, never "not advanced").
    crate::storage::snapshot_file::require_durable(crate::storage::snapshot_file::write_replacing(
        &lock.seal,
        SEAL_WHAT,
        rec.render().as_bytes(),
    )?)
}

/// The warning for a best-effort advance that returned `err` (#10263): a
/// seal written but not confirmed durable WAS advanced, every other error
/// left it where it was. The words come from the error's state.
pub(crate) fn advance_failure_warning(err: &anyhow::Error) -> String {
    if err
        .downcast_ref::<crate::storage::snapshot_file::NotDurable>()
        .is_some()
    {
        format!("row attestation seal (#10087) advanced but not confirmed durable: {err:#}")
    } else {
        format!("row attestation seal (#10087) not advanced: {err:#}")
    }
}

/// What a seal write names in its errors.
const SEAL_WHAT: &str = "row-attestation seal";

/// What an advance did to the seal on disk (#10206).
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealAdvance {
    /// The merged seal equals the seal on disk: nothing was written and
    /// nothing was synced.
    Unchanged,
    /// A new seal was written (there was none, or it moved up).
    Written,
}

/// Move the seal at `path` up to `rec` (field-wise maximum with what it
/// holds; it never moves back). The read and the write run under one
/// [`SealLock`], so a concurrent advance never writes a seal built from a
/// stale read (#10193). The same as [`advance_reporting`], without the
/// report.
///
/// #10116: when the merged marks equal the readable stored seal, nothing is
/// written (the file keeps its bytes, inode and mtime). Only a seal that
/// was read and parsed can be equal; a missing seal is written and an
/// unreadable one is refused.
///
/// # Errors
///
/// The seal lock cannot be taken, an unreadable seal (it is never
/// overwritten) or a write failure.
pub fn advance(path: &Path, rec: &SealRecord) -> Result<()> {
    advance_reporting(path, rec).map(|_: SealAdvance| ())
}

/// [`advance`], reporting whether it wrote. The read, the compare and the
/// write all run under one [`SealLock`]: when the merged seal equals the
/// seal on disk nothing is written and nothing is synced (#10206), and a
/// concurrent real advance is never lost, because the compare reads the
/// seal the lock protects.
///
/// # Errors
///
/// As [`advance`].
pub fn advance_reporting(path: &Path, rec: &SealRecord) -> Result<SealAdvance> {
    let lock = SealLock::acquire(path)?;
    let next = match read(&lock.seal) {
        SealState::NotSealed => rec.clone(),
        SealState::Sealed(old) => {
            let next = old.clone().merged(rec);
            if next == old {
                return Ok(SealAdvance::Unchanged);
            }
            next
        }
        SealState::Unreadable { path, why } => {
            anyhow::bail!("the anchored seal {} cannot be read: {why}", path.display())
        }
    };
    write_atomic(&lock, &next)?;
    Ok(SealAdvance::Written)
}

/// Replace the seal at `path` with `rec` (a verified restore publishes an
/// older, verified store at this path: an explicit order). It holds the
/// [`SealLock`], so no advance interleaves with it (#10193).
///
/// # Errors
///
/// The seal lock cannot be taken, or a write failure.
pub fn replace(path: &Path, rec: &SealRecord) -> Result<()> {
    let lock = SealLock::acquire(path)?;
    write_atomic(&lock, rec)
}

#[cfg(test)]
#[path = "seal_tests.rs"]
mod tests;
