// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Durable spool-backed crash journal for deferred audit refusals.

use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};

use crate::signed_events::payload_hash;

use super::spool_fs::{
    SpoolLockGuard, SpoolUsage, create_new_private_file, create_or_validate_spool_dir,
    create_private_marker, is_publication_probe, journal_frame, journal_spool_dir, open_frame_file,
    open_or_create_private_file, parse_complete_journal_frame, parse_pending_admission_sequence,
    parse_spool_event_name, read_journal_frame_bounded, replay_legacy_stream, scan_spool_usage,
    sync_directory, validate_atomic_publication, verify_spool_identity,
};
use super::types::{
    DeferredAuditEvent, JOURNAL_MAX_FRAME_BYTES, JOURNAL_MAX_PAYLOAD_BYTES,
    JOURNAL_OVERFLOW_MARKER_LIMIT, JOURNAL_OVERFLOW_PREFIX, JOURNAL_OVERFLOW_SATURATED,
    JOURNAL_SPOOL_MAX_BYTES, JOURNAL_SPOOL_MAX_ENTRIES, shown,
};

pub struct DeferredAuditJournal {
    path: PathBuf,
    pub(super) file: Mutex<File>,
    pub(super) spool_dir: PathBuf,
    pub(super) spool_usage: Mutex<SpoolUsage>,
    pub(super) spool_lock: File,
    pub(super) lock_path: PathBuf,
    spool_identity: same_file::Handle,
    lock_identity: same_file::Handle,
    // On Windows, these root-to-parent handles deliberately omit
    // FILE_SHARE_DELETE so no lexical ancestor can be replaced or retargeted
    // while path-based journal operations are in flight.
    _spool_ancestor_guards: Vec<File>,
}

pub(super) const JOURNAL_MUTEX_POISONED: &str = "deferred-audit journal mutex poisoned";

impl DeferredAuditJournal {
    /// Open (creating if absent) the journal at `path` with private storage.
    /// Existing Unix paths must already have the daemon's effective UID, exact
    /// private modes and trusted ancestors. On macOS, ancestors may contain
    /// only deny entries; every deferred-audit artifact must have no extended
    /// ACL. The
    /// opener rejects unsafe state rather than repairing it.
    ///
    /// Opened `read + write` (NOT append-mode): on Windows an append-only
    /// handle grants `FILE_APPEND_DATA` but not the general write access
    /// `set_len`/`SetEndOfFile` (used by [`Self::truncate`]) requires, so
    /// truncate would fail with `os error 5`. [`Self::append`] seeks to
    /// end before each write — single-process daemon writes serialized by
    /// the `Mutex` make this equivalent to append without the Windows
    /// truncate hazard.
    ///
    /// # Errors
    /// Propagates storage IO errors and rejects unsafe path type, identity,
    /// ownership, permissions, ACL, or ancestor state.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let spool_dir = journal_spool_dir(&path);
        let (_spool_created, spool_directory, spool_ancestor_guards) =
            create_or_validate_spool_dir(&spool_dir)?;
        let spool_metadata = std::fs::symlink_metadata(&spool_dir)
            .context("inspect deferred-audit spool directory")?;
        if !spool_metadata.is_dir() || spool_metadata.file_type().is_symlink() {
            anyhow::bail!("deferred-audit spool path is not a trusted directory");
        }
        let file = open_or_create_private_file(&path, "deferred-audit journal")?;
        let lock_path = spool_dir.join(".lock");
        let spool_lock = open_or_create_private_file(&lock_path, "deferred-audit spool lock")?;
        let spool_identity = same_file::Handle::from_file(spool_directory)
            .context("capture deferred-audit spool directory identity")?;
        let lock_identity = same_file::Handle::from_file(spool_lock.try_clone()?)
            .context("capture deferred-audit spool lock identity")?;
        fs2::FileExt::lock_exclusive(&spool_lock)
            .context("lock deferred-audit spool during open")?;
        verify_spool_identity(&spool_identity, &lock_identity, &spool_dir, &lock_path)?;
        let mut usage = SpoolUsage::default();
        let mut overflow_markers = 0_usize;
        for entry in std::fs::read_dir(&spool_dir).context("scan deferred-audit spool")? {
            let entry = entry.context("read deferred-audit spool entry")?;
            let entry_path = entry.path();
            if is_publication_probe(&entry_path) {
                open_frame_file(&entry_path)
                    .context("validate abandoned deferred-audit publication probe")?;
                std::fs::remove_file(&entry_path)
                    .context("remove abandoned deferred-audit publication probe")?;
                continue;
            }
            if entry_path.extension().is_some_and(|ext| ext == "pending") {
                let pending_file = open_frame_file(&entry_path)
                    .context("validate deferred-audit pending frame")?;
                let entry_type = entry
                    .file_type()
                    .context("inspect deferred-audit pending frame type")?;
                let entry_len = pending_file
                    .metadata()
                    .context("stat deferred-audit pending frame")?
                    .len();
                if !entry_type.is_file() || entry_len > JOURNAL_MAX_FRAME_BYTES {
                    std::fs::remove_file(&entry_path)
                        .context("remove invalid deferred-audit pending artifact")?;
                    continue;
                }
                let frame = read_journal_frame_bounded(&entry_path)
                    .context("read deferred-audit pending frame")?;
                let expected_len = frame.get(..4).and_then(|prefix| {
                    let payload_len = usize::try_from(u32::from_le_bytes([
                        prefix[0], prefix[1], prefix[2], prefix[3],
                    ]))
                    .ok()?;
                    (payload_len <= JOURNAL_MAX_PAYLOAD_BYTES)
                        .then_some(4_usize)
                        .and_then(|prefix_len| prefix_len.checked_add(payload_len))
                        .and_then(|framed_len| framed_len.checked_add(32))
                });
                if expected_len != Some(frame.len()) {
                    std::fs::remove_file(&entry_path)
                        .context("remove torn deferred-audit pending frame")?;
                    continue;
                }
                let event = parse_complete_journal_frame(&frame)
                    .context("validate complete deferred-audit pending frame")?;
                let occurrence_id = event
                    .occurrence_id
                    .as_deref()
                    .context("pending deferred-audit frame lacks occurrence ID")?;
                let occurrence_hash = hex::encode(payload_hash(occurrence_id.as_bytes()));
                let published = parse_pending_admission_sequence(&entry_path)?.map_or_else(
                    || spool_dir.join(format!("{occurrence_hash}.event")),
                    |sequence| spool_dir.join(format!("{sequence:020}-{occurrence_hash}.event")),
                );
                match std::fs::hard_link(&entry_path, &published) {
                    Ok(()) => sync_directory(&spool_dir)?,
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        if read_journal_frame_bounded(&published)? != frame {
                            anyhow::bail!("pending deferred-audit occurrence collision");
                        }
                    }
                    Err(error) => {
                        return Err(error).context("publish pending deferred-audit frame");
                    }
                }
                std::fs::remove_file(&entry_path)
                    .context("remove reconciled deferred-audit pending frame")?;
                sync_directory(&spool_dir)?;
                continue;
            }
            if entry_path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(JOURNAL_OVERFLOW_PREFIX))
            {
                open_frame_file(&entry_path).context("validate deferred-audit overflow marker")?;
                overflow_markers += 1;
            }
            if entry_path.extension().is_some_and(|ext| ext == "event") {
                parse_spool_event_name(&entry_path)
                    .context("validate deferred-audit spool event filename")?;
                if !entry
                    .file_type()
                    .context("inspect deferred-audit spool entry type")?
                    .is_file()
                {
                    anyhow::bail!("deferred-audit spool event is not a regular file");
                }
                let entry_file = open_frame_file(&entry_path)
                    .context("open deferred-audit spool entry safely")?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    entry_file
                        .set_permissions(std::fs::Permissions::from_mode(0o600))
                        .context("tighten deferred-audit spool entry permissions")?;
                }
                usage.entries = usage.entries.saturating_add(1);
                usage.bytes = usage.bytes.saturating_add(entry_file.metadata()?.len());
            }
        }
        if overflow_markers > 0 {
            tracing::error!(overflow_markers, path = %shown(&spool_dir), "deferred-audit spool contains durable overflow evidence; prior refusals were blocked because audit admission was unavailable");
        }
        sync_directory(&spool_dir).context("fsync reconciled deferred-audit spool")?;
        validate_atomic_publication(&spool_dir)?;
        usage = scan_spool_usage(&spool_dir)?;
        if usage.entries > JOURNAL_SPOOL_MAX_ENTRIES || usage.bytes > JOURNAL_SPOOL_MAX_BYTES {
            anyhow::bail!("deferred-audit spool exceeds configured safety bounds");
        }
        verify_spool_identity(&spool_identity, &lock_identity, &spool_dir, &lock_path)?;
        fs2::FileExt::unlock(&spool_lock).context("unlock deferred-audit spool after open")?;
        Ok(Self {
            path,
            file: Mutex::new(file),
            spool_dir,
            spool_usage: Mutex::new(usage),
            spool_lock,
            lock_path,
            spool_identity,
            lock_identity,
            _spool_ancestor_guards: spool_ancestor_guards,
        })
    }

    /// Durably append one event (`write_all` + `sync_all`). This is the
    /// crash-durability point — the fsync returns only once the frame is
    /// on stable storage.
    ///
    /// # Errors
    /// Returns an error if serialization or durable admission fails, including
    /// spool validation, locking, quota/collision checks, publication, writes,
    /// or file and directory synchronization.
    pub fn append(&self, event: &DeferredAuditEvent) -> Result<()> {
        let payload = event
            .canonical_bytes()
            .context("journal append: canonical_bytes")?;
        let frame = journal_frame(&payload)?;

        if let Some(occurrence_id) = &event.occurrence_id {
            let mut usage = self.spool_usage.lock().expect(JOURNAL_MUTEX_POISONED);
            let _spool_guard = self.lock_spool()?;
            *usage = scan_spool_usage(&self.spool_dir)?;
            if let Some(spool_path) = self.find_spool_path(occurrence_id)? {
                let existing = read_journal_frame_bounded(&spool_path)
                    .context("journal spool append: read existing occurrence")?;
                if existing == frame {
                    self.verify_lock_identity()?;
                    return Ok(());
                }
                anyhow::bail!(
                    "journal spool occurrence-id collision at {}",
                    shown(&spool_path)
                );
            }
            let frame_len = u64::try_from(frame.len()).context("journal spool frame length")?;
            if usage.entries >= JOURNAL_SPOOL_MAX_ENTRIES
                || usage.bytes.saturating_add(frame_len) > JOURNAL_SPOOL_MAX_BYTES
            {
                self.record_overflow(event, &payload)?;
                self.verify_lock_identity()?;
                anyhow::bail!("deferred-audit spool quota exhausted; refusing unjournaled event");
            }
            let admission_sequence = self.next_spool_sequence()?;
            let spool_path = self.spool_path(occurrence_id, admission_sequence);
            let staging_path = self.spool_dir.join(format!(
                ".{admission_sequence:020}-{}.pending",
                uuid::Uuid::new_v4()
            ));
            let mut staging =
                create_new_private_file(&staging_path, "deferred-audit spool staging frame")
                    .context("journal spool append: create staging")?;
            let staged = (|| -> Result<()> {
                staging
                    .write_all(&frame)
                    .context("journal spool append: write staging")?;
                staging
                    .sync_all()
                    .context("journal spool append: fsync staging")?;
                std::fs::hard_link(&staging_path, &spool_path)
                    .context("journal spool append: publish occurrence")?;
                usage.entries += 1;
                usage.bytes += frame_len;
                self.sync_spool_dir()?;
                match std::fs::remove_file(&staging_path) {
                    Ok(()) => self.sync_spool_dir(),
                    Err(error) => {
                        usage.entries += 1;
                        usage.bytes += frame_len;
                        tracing::error!(%error, path = %shown(&staging_path), "deferred-audit staging cleanup failed; artifact remains quota-accounted");
                        Ok(())
                    }
                }
            })();
            if staged.is_err() {
                let _ = std::fs::remove_file(&staging_path);
            }
            staged?;
            self.verify_lock_identity()?;
            return Ok(());
        }

        // Legacy records without occurrence IDs retain the v1 frame stream.
        // Use the same cross-process lock order as recovery (spool → file) so
        // no second journal handle can append between snapshot and truncate.
        let _spool_guard = self.lock_spool()?;
        let mut f = self.file.lock().expect(JOURNAL_MUTEX_POISONED);
        // Seek to end before writing — the handle is read+write (not
        // append-mode, for Windows truncate compatibility), and the Mutex
        // serializes all writers in this single-process daemon.
        f.seek(SeekFrom::End(0))
            .context("journal append: seek-to-end")?;
        f.write_all(&frame).context("journal append: write_all")?;
        f.sync_all().context("journal append: fsync")?;
        Ok(())
    }

    /// Replay every intact record in order. Only a physically incomplete
    /// trailing frame in the legacy stream is ignored because it was never
    /// fully fsync'd. A complete corrupt, oversized, or undecodable legacy
    /// frame and every invalid spool frame fail closed; evidence is preserved.
    ///
    /// # Errors
    /// Returns an error for seek/read/lock/identity failures, replay limits,
    /// invalid complete legacy frames, or invalid spool artifacts.
    pub fn replay(&self) -> Result<Vec<DeferredAuditEvent>> {
        let _spool_guard = self.lock_spool()?;
        self.replay_locked()
    }

    pub(super) fn replay_locked(&self) -> Result<Vec<DeferredAuditEvent>> {
        let mut f = self.file.lock().expect(JOURNAL_MUTEX_POISONED);
        f.seek(SeekFrom::Start(0)).context("journal replay: seek")?;
        let mut out = replay_legacy_stream(&mut f)?;
        drop(f);

        let mut spool_entries = Vec::new();
        let mut sequences = std::collections::HashSet::new();
        let mut occurrence_hashes = std::collections::HashSet::new();
        for entry in std::fs::read_dir(&self.spool_dir)
            .with_context(|| format!("journal replay: read spool {}", shown(&self.spool_dir)))?
        {
            let path = entry.context("journal replay: read spool entry")?.path();
            if path.extension().is_some_and(|ext| ext == "event") {
                let name = parse_spool_event_name(&path)?;
                if !occurrence_hashes.insert(name.occurrence_hash.to_string()) {
                    anyhow::bail!("duplicate deferred-audit occurrence hash in spool");
                }
                if name
                    .admission_sequence
                    .is_some_and(|sequence| !sequences.insert(sequence))
                {
                    anyhow::bail!("duplicate deferred-audit admission sequence in spool");
                }
                let admission_sequence = name.admission_sequence;
                let occurrence_hash = name.occurrence_hash.to_string();
                spool_entries.push((path, admission_sequence, occurrence_hash));
            }
        }
        spool_entries.sort_by(|left, right| {
            (left.1.is_some(), left.1.unwrap_or(0), &left.2).cmp(&(
                right.1.is_some(),
                right.1.unwrap_or(0),
                &right.2,
            ))
        });
        for (path, _, occurrence_hash) in spool_entries {
            let frame = read_journal_frame_bounded(&path)
                .with_context(|| format!("journal replay: read {}", shown(&path)))?;
            let event = parse_complete_journal_frame(&frame)
                .with_context(|| format!("journal replay: corrupt spool frame {}", shown(&path)))?;
            let occurrence_id = event
                .occurrence_id
                .as_deref()
                .context("spool event lacks occurrence ID")?;
            if hex::encode(payload_hash(occurrence_id.as_bytes())) != occurrence_hash {
                anyhow::bail!("spool filename does not match event occurrence ID");
            }
            out.push(event);
        }
        self.verify_lock_identity()?;
        Ok(out)
    }

    /// Remove the crash-spool record for an occurrence after it is durably
    /// represented in either `signed_events` or `signed_events_dlq`.
    ///
    /// # Errors
    ///
    /// Returns an error on canonicalization, identity mismatch, removal, or
    /// directory-fsync failure. Missing records are accepted because the live
    /// path may be running without a successfully journaled occurrence.
    pub fn acknowledge(&self, event: &DeferredAuditEvent) -> Result<()> {
        let Some(occurrence_id) = &event.occurrence_id else {
            return Ok(());
        };
        let mut usage = self.spool_usage.lock().expect(JOURNAL_MUTEX_POISONED);
        let _spool_guard = self.lock_spool()?;
        self.acknowledge_locked(event, occurrence_id, &mut usage)
    }

    pub(super) fn acknowledge_locked(
        &self,
        event: &DeferredAuditEvent,
        occurrence_id: &str,
        usage: &mut SpoolUsage,
    ) -> Result<()> {
        let Some(spool_path) = self.find_spool_path(occurrence_id)? else {
            // A preceding acknowledgement may have unlinked the entry and
            // then failed its directory fsync. Repeat the durability barrier
            // before treating the missing path as acknowledged.
            self.sync_spool_dir()?;
            self.verify_lock_identity()?;
            return Ok(());
        };
        let existing = match read_journal_frame_bounded(&spool_path) {
            Ok(bytes) => bytes,
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io_error| io_error.kind() == std::io::ErrorKind::NotFound) =>
            {
                self.sync_spool_dir()?;
                self.verify_lock_identity()?;
                return Ok(());
            }
            Err(error) => return Err(error).context("journal acknowledge: read occurrence"),
        };
        let expected = journal_frame(&event.canonical_bytes()?)?;
        if existing != expected {
            anyhow::bail!(
                "journal acknowledge occurrence-id/payload collision at {}",
                shown(&spool_path)
            );
        }
        std::fs::remove_file(&spool_path).context("journal acknowledge: remove occurrence")?;
        self.sync_spool_dir()?;
        *usage = scan_spool_usage(&self.spool_dir)?;
        self.verify_lock_identity()?;
        Ok(())
    }

    pub(super) fn spool_path(&self, occurrence_id: &str, admission_sequence: u64) -> PathBuf {
        let name = format!(
            "{admission_sequence:020}-{}.event",
            hex::encode(payload_hash(occurrence_id.as_bytes()))
        );
        self.spool_dir.join(name)
    }

    pub(super) fn find_spool_path(&self, occurrence_id: &str) -> Result<Option<PathBuf>> {
        let hash = hex::encode(payload_hash(occurrence_id.as_bytes()));
        let mut found = None;
        for entry in std::fs::read_dir(&self.spool_dir)
            .with_context(|| format!("scan deferred-audit spool {}", shown(&self.spool_dir)))?
        {
            let path = entry.context("scan deferred-audit spool entry")?.path();
            if !path
                .extension()
                .is_some_and(|extension| extension == "event")
            {
                continue;
            }
            let name = parse_spool_event_name(&path)?;
            if name.occurrence_hash == hash && found.replace(path).is_some() {
                anyhow::bail!("duplicate deferred-audit occurrence spool artifact");
            }
        }
        Ok(found)
    }

    fn next_spool_sequence(&self) -> Result<u64> {
        let mut maximum = 0_u64;
        let mut sequences = std::collections::HashSet::new();
        let mut occurrence_hashes = std::collections::HashSet::new();
        for entry in std::fs::read_dir(&self.spool_dir)
            .with_context(|| format!("scan deferred-audit spool {}", shown(&self.spool_dir)))?
        {
            let path = entry.context("scan deferred-audit spool entry")?.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "event")
            {
                let name = parse_spool_event_name(&path)?;
                if !occurrence_hashes.insert(name.occurrence_hash.to_string()) {
                    anyhow::bail!("duplicate deferred-audit occurrence hash in spool");
                }
                if let Some(sequence) = name.admission_sequence {
                    if !sequences.insert(sequence) {
                        anyhow::bail!("duplicate deferred-audit admission sequence in spool");
                    }
                    maximum = maximum.max(sequence);
                }
            } else if path
                .extension()
                .is_some_and(|extension| extension == "pending")
            {
                if let Some(sequence) = parse_pending_admission_sequence(&path)? {
                    maximum = maximum.max(sequence);
                }
            }
        }
        maximum
            .checked_add(1)
            .context("deferred-audit spool admission sequence exhausted")
    }

    pub(super) fn sync_spool_dir(&self) -> Result<()> {
        sync_directory(&self.spool_dir).context("journal spool: fsync directory")
    }

    pub(super) fn lock_spool(&self) -> Result<SpoolLockGuard<'_>> {
        fs2::FileExt::lock_exclusive(&self.spool_lock).context("lock deferred-audit spool")?;
        let guard = SpoolLockGuard(&self.spool_lock);
        self.verify_lock_identity()?;
        Ok(guard)
    }

    fn verify_lock_identity(&self) -> Result<()> {
        verify_spool_identity(
            &self.spool_identity,
            &self.lock_identity,
            &self.spool_dir,
            &self.lock_path,
        )
    }

    fn record_overflow(&self, event: &DeferredAuditEvent, payload: &[u8]) -> Result<()> {
        let evidence = format!(
            "timestamp={} occurrence_id={} payload_hash={}\n",
            chrono::Utc::now().to_rfc3339(),
            event.occurrence_id.as_deref().unwrap_or("legacy"),
            hex::encode(payload_hash(payload))
        );
        for index in 0..JOURNAL_OVERFLOW_MARKER_LIMIT {
            let marker = self
                .spool_dir
                .join(format!("{JOURNAL_OVERFLOW_PREFIX}{index:03}"));
            if create_private_marker(&marker, evidence.as_bytes())? {
                return self.sync_spool_dir();
            }
        }
        let saturated = self.spool_dir.join(JOURNAL_OVERFLOW_SATURATED);
        if create_private_marker(&saturated, b"overflow evidence saturated\n")? {
            self.sync_spool_dir()?;
        }
        Ok(())
    }

    /// Truncate the journal to empty + fsync after a successful boot replay.
    ///
    /// # Errors
    /// Propagates the spool lock, identity check, or truncate / fsync IO error.
    pub fn truncate(&self) -> Result<()> {
        // #10830 (DATA-P1-5): lock spool before `self.file` (CONCURRENCY-04).
        let _spool_guard = self.lock_spool()?;
        let mut f = self.file.lock().expect(JOURNAL_MUTEX_POISONED);
        f.set_len(0).context("journal truncate: set_len(0)")?;
        f.seek(SeekFrom::Start(0))
            .context("journal truncate: seek")?;
        f.sync_all().context("journal truncate: fsync")?;
        self.verify_lock_identity()?;
        Ok(())
    }

    /// The on-disk path (diagnostics).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}
