// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Crash-safe spool directory, private-file, and framed-record helpers.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::signed_events::payload_hash;

#[cfg(target_os = "macos")]
use super::types::SPOOL_ANCESTOR_LABEL;
use super::types::{
    DeferredAuditEvent, JOURNAL_LEGACY_REPLAY_MAX_BYTES, JOURNAL_MAX_FRAME_BYTES,
    JOURNAL_MAX_PAYLOAD_BYTES, JOURNAL_OVERFLOW_MARKER_LABEL, JOURNAL_PENDING_NAME_INVALID,
    JOURNAL_SPOOL_SUFFIX, shown,
};

#[derive(Default)]
pub(super) struct SpoolUsage {
    pub(super) entries: usize,
    pub(super) bytes: u64,
}

pub(super) fn journal_spool_dir(journal_path: &Path) -> PathBuf {
    let mut spool_os = journal_path.as_os_str().to_os_string();
    spool_os.push(JOURNAL_SPOOL_SUFFIX);
    PathBuf::from(spool_os)
}

pub(super) fn create_or_validate_spool_dir(spool_dir: &Path) -> Result<(bool, File, Vec<File>)> {
    #[cfg(unix)]
    validate_spool_ancestor_chain(spool_dir)?;
    let created = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(spool_dir) {
                Ok(()) => true,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("create deferred-audit spool {}", shown(&spool_dir))
                    });
                }
            }
        }
        #[cfg(not(unix))]
        {
            match std::fs::create_dir(spool_dir) {
                Ok(()) => true,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("create deferred-audit spool {}", shown(&spool_dir))
                    });
                }
            }
        }
    };

    let metadata =
        std::fs::symlink_metadata(spool_dir).context("inspect deferred-audit spool directory")?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        anyhow::bail!("deferred-audit spool path is not a trusted directory");
    }
    #[cfg(unix)]
    let directory = {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let directory = open_directory_handle(spool_dir)?;
        let metadata = directory
            .metadata()
            .context("inspect deferred-audit spool directory handle")?;
        // SAFETY: geteuid has no preconditions and only reads process credentials.
        let effective_uid = unsafe { libc::geteuid() };
        if metadata.uid() != effective_uid {
            anyhow::bail!("deferred-audit spool directory is not owned by the daemon uid");
        }
        if metadata.permissions().mode() & 0o777 != 0o700 {
            anyhow::bail!("deferred-audit spool directory is not private to the daemon uid");
        }
        #[cfg(target_os = "macos")]
        validate_macos_trivial_acl(&directory, "deferred-audit spool directory")?;
        directory
    };
    if created && let Some(parent) = spool_dir.parent() {
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        sync_directory(parent).context("fsync deferred-audit spool parent")?;
    }
    #[cfg(unix)]
    return Ok((created, directory, Vec::new()));
    #[cfg(not(unix))]
    {
        let directory = File::open(spool_dir)?;
        Ok((created, directory, Vec::new()))
    }
}

#[cfg(unix)]
pub(super) fn validate_spool_ancestor_chain(spool_dir: &Path) -> Result<()> {
    let parent = spool_dir
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let absolute_parent = if parent.is_absolute() {
        parent.to_path_buf()
    } else {
        std::env::current_dir()
            .context("resolve deferred-audit spool parent")?
            .join(parent)
    };
    validate_spool_ancestors_at(&absolute_parent)?;
    let resolved_parent = std::fs::canonicalize(&absolute_parent)
        .context("resolve deferred-audit spool parent symlinks")?;
    validate_spool_ancestors_at(&resolved_parent)
}

#[cfg(unix)]
fn validate_spool_ancestors_at(path: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    for ancestor in path.ancestors() {
        let link_metadata = std::fs::symlink_metadata(ancestor).with_context(|| {
            format!(
                "inspect deferred-audit spool ancestor link {}",
                shown(&ancestor)
            )
        })?;
        if link_metadata.file_type().is_symlink() {
            anyhow::bail!(
                "deferred-audit spool ancestor is a symlink: {}",
                shown(&ancestor)
            );
        }
        let directory = open_directory_handle(ancestor).with_context(|| {
            format!(
                "open deferred-audit spool ancestor safely {}",
                shown(&ancestor)
            )
        })?;
        let metadata = directory.metadata().with_context(|| {
            format!("inspect deferred-audit spool ancestor {}", shown(&ancestor))
        })?;
        let mode = metadata.permissions().mode();
        // SAFETY: geteuid has no preconditions and only reads credentials.
        let effective_uid = unsafe { libc::geteuid() };
        if !spool_ancestor_permissions_trusted(metadata.uid(), mode, effective_uid) {
            anyhow::bail!(
                "deferred-audit spool ancestor permits untrusted rename: {}",
                shown(&ancestor)
            );
        }
        if !metadata.is_dir() {
            anyhow::bail!(
                "deferred-audit spool ancestor is not a directory: {}",
                shown(&ancestor)
            );
        }
        #[cfg(target_os = "macos")]
        validate_macos_deny_only_acl(&directory, SPOOL_ANCESTOR_LABEL)?;
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn spool_ancestor_permissions_trusted(
    owner_uid: u32,
    mode: u32,
    effective_uid: u32,
) -> bool {
    // An untrusted owner can chmod later even when owner-write is currently
    // absent, so every ancestor must be controlled by root or this daemon.
    if owner_uid != 0 && owner_uid != effective_uid {
        return false;
    }
    if mode & 0o022 != 0 {
        // Sticky containment prevents unrelated users from renaming an entry
        // they do not own when the directory owner is root or the daemon.
        return mode & u32::from(libc::S_ISVTX) != 0
            && (owner_uid == 0 || owner_uid == effective_uid);
    }
    true
}

pub(super) struct SpoolLockGuard<'a>(pub(super) &'a File);

impl Drop for SpoolLockGuard<'_> {
    fn drop(&mut self) {
        if let Err(error) = fs2::FileExt::unlock(self.0) {
            tracing::error!(%error, "failed to unlock deferred-audit spool");
        }
    }
}

pub(super) fn scan_spool_usage(spool_dir: &Path) -> Result<SpoolUsage> {
    let mut usage = SpoolUsage::default();
    for entry in std::fs::read_dir(spool_dir).context("scan deferred-audit spool usage")? {
        let entry = entry.context("read deferred-audit spool usage entry")?;
        let path = entry.path();
        if path.extension().is_some_and(|ext| ext == "event")
            || path.extension().is_some_and(|ext| ext == "pending")
        {
            usage.entries = usage.entries.saturating_add(1);
            usage.bytes = usage.bytes.saturating_add(entry.metadata()?.len());
        }
    }
    Ok(usage)
}

pub(super) fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()?;
        return Ok(());
    }
    #[cfg(not(unix))]
    anyhow::bail!("directory durability is unsupported on this platform");
}

pub(super) fn validate_atomic_publication(spool_dir: &Path) -> Result<()> {
    let probe_id = uuid::Uuid::new_v4();
    let staging = spool_dir.join(format!(".{probe_id}.pending"));
    let published = spool_dir.join(format!(".{probe_id}.probe"));
    let result = (|| -> Result<()> {
        create_new_private_file(&staging, "deferred-audit publication probe")?.sync_all()?;
        std::fs::hard_link(&staging, &published)
            .context("deferred-audit spool lacks atomic no-replace publication")?;
        open_frame_file(&published).context("validate deferred-audit publication probe")?;
        std::fs::remove_file(&published)?;
        std::fs::remove_file(&staging)?;
        sync_directory(spool_dir)
    })();
    let _ = std::fs::remove_file(&published);
    let _ = std::fs::remove_file(&staging);
    result
}

pub(super) fn is_publication_probe(path: &Path) -> bool {
    if !path
        .extension()
        .is_some_and(|extension| extension == "probe")
    {
        return false;
    }
    path.file_stem()
        .and_then(|stem| stem.to_str())
        .and_then(|stem| stem.strip_prefix('.'))
        .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok())
}

pub(super) fn create_private_marker(path: &Path, content: &[u8]) -> Result<bool> {
    match create_new_private_file(path, JOURNAL_OVERFLOW_MARKER_LABEL) {
        Ok(mut file) => {
            file.write_all(content)?;
            file.sync_all()?;
            Ok(true)
        }
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::AlreadyExists) =>
        {
            open_frame_file(path).context("validate existing deferred-audit overflow marker")?;
            Ok(false)
        }
        Err(error) => Err(error).context("create deferred-audit overflow marker"),
    }
}

pub(super) fn journal_frame(payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > JOURNAL_MAX_PAYLOAD_BYTES {
        anyhow::bail!("journal payload exceeds {JOURNAL_MAX_PAYLOAD_BYTES} bytes");
    }
    let len = u32::try_from(payload.len()).context("journal frame: payload too large")?;
    let hash = payload_hash(payload);
    let mut frame = Vec::with_capacity(4 + payload.len() + hash.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(payload);
    frame.extend_from_slice(&hash);
    Ok(frame)
}

pub(super) struct SpoolEventName<'a> {
    pub(super) admission_sequence: Option<u64>,
    pub(super) occurrence_hash: &'a str,
}

pub(super) fn parse_spool_event_name(path: &Path) -> Result<SpoolEventName<'_>> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("deferred-audit spool event filename is not UTF-8")?;
    let stem = name
        .strip_suffix(".event")
        .context("deferred-audit spool event has invalid extension")?;
    let (admission_sequence, occurrence_hash) = if stem.len() == 64 {
        (None, stem)
    } else if stem.len() == 85 && stem.as_bytes()[20] == b'-' {
        let sequence = &stem[..20];
        if !sequence.bytes().all(|byte| byte.is_ascii_digit()) {
            anyhow::bail!("deferred-audit spool sequence is not canonical decimal");
        }
        let parsed = sequence
            .parse::<u64>()
            .context("deferred-audit spool sequence exceeds u64")?;
        if parsed == 0 {
            anyhow::bail!("deferred-audit spool sequence must be positive");
        }
        (Some(parsed), &stem[21..])
    } else {
        anyhow::bail!("deferred-audit spool event filename is not canonical");
    };
    if !occurrence_hash
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        anyhow::bail!("deferred-audit spool occurrence hash is not canonical lowercase hex");
    }
    Ok(SpoolEventName {
        admission_sequence,
        occurrence_hash,
    })
}

pub(super) fn parse_pending_admission_sequence(path: &Path) -> Result<Option<u64>> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("deferred-audit pending filename is not UTF-8")?;
    let stem = name
        .strip_prefix('.')
        .and_then(|name| name.strip_suffix(".pending"))
        .context(JOURNAL_PENDING_NAME_INVALID)?;
    if uuid::Uuid::parse_str(stem).is_ok() {
        return Ok(None);
    }
    let (sequence, identifier) = stem.split_once('-').context(JOURNAL_PENDING_NAME_INVALID)?;
    if sequence.len() != 20
        || !sequence.bytes().all(|byte| byte.is_ascii_digit())
        || uuid::Uuid::parse_str(identifier).is_err()
    {
        anyhow::bail!(JOURNAL_PENDING_NAME_INVALID);
    }
    let parsed = sequence
        .parse()
        .context("deferred-audit pending sequence exceeds u64")?;
    if parsed == 0 {
        anyhow::bail!("deferred-audit pending sequence must be positive");
    }
    Ok(Some(parsed))
}

pub(super) fn replay_legacy_stream(file: &mut File) -> Result<Vec<DeferredAuditEvent>> {
    let mut out = Vec::new();
    let mut frame_index = 0_u64;
    let mut aggregate_bytes = 0_u64;
    loop {
        let mut len_bytes = [0_u8; 4];
        let first = file
            .read(&mut len_bytes[..1])
            .context("journal replay: read length prefix")?;
        if first == 0 {
            break;
        }
        if !read_exact_or_torn(file, &mut len_bytes[1..])? {
            break;
        }
        let len = u32::from_le_bytes(len_bytes) as usize;
        if len > JOURNAL_MAX_PAYLOAD_BYTES {
            anyhow::bail!("journal replay: frame {frame_index} length {len} exceeds limit");
        }
        aggregate_bytes = aggregate_bytes
            .saturating_add(u64::try_from(len).unwrap_or(u64::MAX).saturating_add(36));
        if aggregate_bytes > JOURNAL_LEGACY_REPLAY_MAX_BYTES {
            anyhow::bail!("journal replay: legacy aggregate exceeds safety limit");
        }
        let mut payload = vec![0_u8; len];
        if !read_exact_or_torn(file, &mut payload)? {
            break;
        }
        let mut stored_hash = [0_u8; 32];
        if !read_exact_or_torn(file, &mut stored_hash)? {
            break;
        }
        if payload_hash(&payload).as_slice() != stored_hash {
            anyhow::bail!("journal replay: hash mismatch at frame {frame_index}");
        }
        out.push(
            DeferredAuditEvent::from_canonical_bytes(&payload)
                .with_context(|| format!("journal replay: decode frame {frame_index}"))?,
        );
        frame_index += 1;
    }
    Ok(out)
}

fn read_exact_or_torn(reader: &mut File, buf: &mut [u8]) -> Result<bool> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e).context("journal replay: read frame"),
    }
}

pub(super) fn parse_complete_journal_frame(frame: &[u8]) -> Result<DeferredAuditEvent> {
    if frame.len() < 36 {
        anyhow::bail!("journal frame is truncated");
    }
    let len = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if len > JOURNAL_MAX_PAYLOAD_BYTES {
        anyhow::bail!("journal frame payload exceeds limit");
    }
    let expected_len = 4_usize
        .checked_add(len)
        .and_then(|n| n.checked_add(32))
        .context("journal frame length overflow")?;
    if frame.len() != expected_len {
        anyhow::bail!("journal frame length mismatch");
    }
    let payload = &frame[4..4 + len];
    if payload_hash(payload).as_slice() != &frame[4 + len..] {
        anyhow::bail!("journal frame hash mismatch");
    }
    DeferredAuditEvent::from_canonical_bytes(payload).context("journal frame decode")
}

pub(super) fn read_journal_frame_bounded(path: &Path) -> Result<Vec<u8>> {
    let file = open_frame_file(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        anyhow::bail!("journal frame is not a regular file");
    }
    if metadata.len() > JOURNAL_MAX_FRAME_BYTES {
        anyhow::bail!("journal frame exceeds maximum size");
    }
    let capacity = usize::try_from(metadata.len()).context("journal frame size conversion")?;
    let mut frame = Vec::with_capacity(capacity);
    file.take(JOURNAL_MAX_FRAME_BYTES.saturating_add(1))
        .read_to_end(&mut frame)?;
    if frame.len() > JOURNAL_MAX_PAYLOAD_BYTES + 36 {
        anyhow::bail!("journal frame grew beyond maximum size while reading");
    }
    Ok(frame)
}

pub(super) fn open_frame_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    apply_no_follow(&mut options);
    let file = options.open(path)?;
    ensure_regular_file(&file, "journal frame")?;
    #[cfg(unix)]
    validate_unix_private_file(&file, "journal frame")?;
    Ok(file)
}

fn ensure_regular_file(file: &File, label: &str) -> Result<()> {
    if !file.metadata()?.is_file() {
        anyhow::bail!("{label} is not a regular file");
    }
    Ok(())
}

pub(super) fn open_or_create_private_file(path: &Path, label: &str) -> Result<File> {
    let open = |create_new: bool| -> std::io::Result<File> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(create_new);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        apply_no_follow(&mut options);
        options.open(path)
    };
    let file = match open(true) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            open(false).with_context(|| format!("open existing {label} {}", shown(&path)))?
        }
        Err(error) => {
            return Err(error).with_context(|| format!("create {label} {}", shown(&path)));
        }
    };
    ensure_regular_file(&file, label)?;
    #[cfg(unix)]
    validate_unix_private_file(&file, label)?;
    Ok(file)
}

pub(super) fn create_new_private_file(path: &Path, label: &str) -> Result<File> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    apply_no_follow(&mut options);
    let file = options
        .open(path)
        .with_context(|| format!("create private {label} {}", shown(&path)))?;
    ensure_regular_file(&file, label)?;
    #[cfg(unix)]
    validate_unix_private_file(&file, label)?;
    Ok(file)
}

#[cfg(unix)]
fn validate_unix_private_file(file: &File, label: &str) -> Result<()> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let metadata = file
        .metadata()
        .with_context(|| format!("inspect {label}"))?;
    // SAFETY: geteuid has no preconditions and only reads process credentials.
    let effective_uid = unsafe { libc::geteuid() };
    if metadata.uid() != effective_uid || metadata.permissions().mode() & 0o777 != 0o600 {
        anyhow::bail!("{label} is not private to the daemon uid");
    }
    #[cfg(target_os = "macos")]
    validate_macos_trivial_acl(file, label)?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn validate_macos_trivial_acl(file: &File, label: &str) -> Result<()> {
    use std::ffi::c_void;
    use std::os::fd::AsRawFd as _;

    type Acl = *mut c_void;
    type AclEntry = *mut c_void;
    const ACL_TYPE_EXTENDED: libc::c_int = 0x0000_0100;
    const ACL_FIRST_ENTRY: libc::c_int = 0;
    unsafe extern "C" {
        fn acl_get_fd_np(fd: libc::c_int, acl_type: libc::c_int) -> Acl;
        fn acl_get_entry(acl: Acl, entry_id: libc::c_int, entry: *mut AclEntry) -> libc::c_int;
        fn acl_free(value: *mut c_void) -> libc::c_int;
    }
    struct AclGuard(Acl);
    impl Drop for AclGuard {
        fn drop(&mut self) {
            // SAFETY: acl_get_fd_np returned this owned ACL allocation.
            unsafe {
                acl_free(self.0);
            }
        }
    }

    // SAFETY: the descriptor is live and ACL_TYPE_EXTENDED is the Darwin
    // extended-ACL selector accepted by acl_get_fd_np.
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(error).with_context(|| format!("read {label} macOS extended ACL"));
    }
    let _acl_guard = AclGuard(acl);
    let mut entry: AclEntry = std::ptr::null_mut();
    // SAFETY: acl is live and entry points to writable storage. Darwin returns
    // zero when it yields an entry and minus one when no first entry exists or
    // an error occurs.
    let status = unsafe { acl_get_entry(acl, ACL_FIRST_ENTRY, &raw mut entry) };
    if status == 0 {
        anyhow::bail!("{label} has a nontrivial macOS extended ACL");
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() != Some(libc::EINVAL) {
        return Err(error).with_context(|| format!("inspect {label} macOS extended ACL"));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn validate_macos_deny_only_acl(file: &File, label: &str) -> Result<()> {
    use std::ffi::c_void;
    use std::os::fd::AsRawFd as _;

    type Acl = *mut c_void;
    type AclEntry = *mut c_void;
    type AclTag = libc::c_int;
    const ACL_TYPE_EXTENDED: libc::c_int = 0x0000_0100;
    const ACL_FIRST_ENTRY: libc::c_int = 0;
    const ACL_NEXT_ENTRY: libc::c_int = 1;
    // Darwin's public <sys/acl.h> defines ACL_EXTENDED_DENY as 2.
    const ACL_EXTENDED_DENY: AclTag = 2;
    unsafe extern "C" {
        fn acl_get_fd_np(fd: libc::c_int, acl_type: libc::c_int) -> Acl;
        fn acl_get_entry(acl: Acl, entry_id: libc::c_int, entry: *mut AclEntry) -> libc::c_int;
        fn acl_get_tag_type(entry: AclEntry, tag: *mut AclTag) -> libc::c_int;
        fn acl_free(value: *mut c_void) -> libc::c_int;
    }
    struct AclGuard(Acl);
    impl Drop for AclGuard {
        fn drop(&mut self) {
            // SAFETY: acl_get_fd_np returned this owned ACL allocation.
            unsafe {
                acl_free(self.0);
            }
        }
    }

    // SAFETY: the descriptor is live and ACL_TYPE_EXTENDED is the Darwin
    // extended-ACL selector accepted by acl_get_fd_np.
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(error).with_context(|| format!("read {label} macOS extended ACL"));
    }
    let _acl_guard = AclGuard(acl);
    let mut entry: AclEntry = std::ptr::null_mut();
    let mut entry_id = ACL_FIRST_ENTRY;
    loop {
        // Darwin uses EINVAL to report clean end-of-list. Clear errno first so
        // an iterator failure cannot be mistaken for a stale terminal value.
        // SAFETY: __error returns writable thread-local errno storage.
        unsafe {
            *libc::__error() = 0;
        }
        // SAFETY: acl is live and entry points to writable storage.
        let status = unsafe { acl_get_entry(acl, entry_id, &raw mut entry) };
        if status == -1 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINVAL) {
                return Ok(());
            }
            return Err(error).with_context(|| format!("iterate {label} macOS extended ACL"));
        }
        if status != 0 || entry.is_null() {
            anyhow::bail!("{label} macOS extended ACL iteration was malformed");
        }

        let mut tag: AclTag = 0;
        // SAFETY: acl_get_entry yielded this live entry and tag is writable.
        if unsafe { acl_get_tag_type(entry, &raw mut tag) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("classify {label} macOS extended ACL entry"));
        }
        if tag != ACL_EXTENDED_DENY {
            anyhow::bail!("{label} macOS extended ACL contains an authority-granting entry");
        }
        entry_id = ACL_NEXT_ENTRY;
    }
}

pub(super) fn verify_spool_identity(
    expected_spool: &same_file::Handle,
    expected_lock: &same_file::Handle,
    spool_dir: &Path,
    lock_path: &Path,
) -> Result<()> {
    let spool_metadata =
        std::fs::symlink_metadata(spool_dir).context("inspect deferred-audit spool identity")?;
    if !spool_metadata.is_dir() || spool_metadata.file_type().is_symlink() {
        anyhow::bail!("deferred-audit spool directory identity changed");
    }
    let current_spool = same_file::Handle::from_path(spool_dir)
        .context("reopen deferred-audit spool for identity check")?;
    if &current_spool != expected_spool {
        anyhow::bail!("deferred-audit spool directory identity changed");
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    apply_no_follow(&mut options);
    let current = options
        .open(lock_path)
        .context("reopen deferred-audit spool lock for identity check")?;
    ensure_regular_file(&current, "deferred-audit spool lock")?;
    let current_lock = same_file::Handle::from_file(current)
        .context("capture current deferred-audit spool lock identity")?;
    if &current_lock != expected_lock {
        anyhow::bail!("deferred-audit spool lock identity changed");
    }
    Ok(())
}

#[cfg(unix)]
fn open_directory_handle(path: &Path) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    options
        .open(path)
        .context("open deferred-audit spool directory safely")
}

fn apply_no_follow(options: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
}

#[cfg(all(test, unix))]
pub(super) fn current_euid_for_test() -> u32 {
    // SAFETY: geteuid has no preconditions and only reads credentials.
    unsafe { libc::geteuid() }
}

#[cfg(all(test, unix))]
pub(super) fn set_umask_for_test(mask: libc::mode_t) -> libc::mode_t {
    // SAFETY: umask accepts every mode value and returns the prior mask.
    unsafe { libc::umask(mask) }
}

#[cfg(test)]
pub(super) mod test_os_helpers {
    #[cfg(any(unix, target_os = "macos"))]
    use std::path::Path;

    #[cfg(unix)]
    #[expect(
        clippy::disallowed_methods,
        reason = "runs the system tool mkfifo, a binary not built from this repo, so outside the #10176 isolation gate"
    )]
    pub(in crate::governance::deferred_audit) fn make_fifo_for_test(
        path: &Path,
    ) -> std::process::ExitStatus {
        std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .expect("run mkfifo")
    }

    #[cfg(target_os = "macos")]
    #[expect(
        clippy::disallowed_methods,
        reason = "runs the system tool chmod, a binary not built from this repo, so outside the #10176 isolation gate"
    )]
    pub(in crate::governance::deferred_audit) fn run_chmod_for_test(
        args: &[&str],
        path: &Path,
    ) -> std::io::Result<std::process::ExitStatus> {
        std::process::Command::new("chmod")
            .args(args)
            .arg(path)
            .status()
    }
}

/// v1.0.0 #3140 — reap a spawned test child under a deadline.
///
/// A bare `child.wait()` is unbounded: if the child wedges (a lock it can
/// never take, a marker it never sees) the parent blocks forever and the
/// hang is charged to the CI job cap rather than to this test. The
/// parent-side barriers in this module are already deadline-guarded (see
/// [`wait_for_test_path`]); this closes the reap that was not.
///
/// The budget is deliberately generous — these children re-exec the whole
/// test binary and are expected to take seconds, not milliseconds — so it
/// can only fire on a genuine wedge, never on a slow runner.
#[cfg(test)]
pub(super) fn wait_for_test_child(
    mut child: crate::test_support::SpawnedTestChild<'_>,
    what: &str,
) -> std::process::ExitStatus {
    child
        .wait_bounded(TEST_CHILD_REAP_BUDGET, what)
        .unwrap_or_else(|e| panic!("{e} (#3140)"))
}

/// v1.0.0 #3140 — wall-clock ceiling for [`wait_for_test_child`].
#[cfg(test)]
const TEST_CHILD_REAP_BUDGET: std::time::Duration = std::time::Duration::from_mins(1);
