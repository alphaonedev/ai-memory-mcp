// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Low-level key-directory permission enforcement, durable atomic writes,
//! and rotation-archive helpers for [`crate::identity::keypair`].

#![allow(unsafe_code)]
use super::{Durability, NotDurable};
use anyhow::{Context, Result, anyhow, bail};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Suffix for the public-key file (`<agent_id>.pub`).
pub const PUB_SUFFIX: &str = ".pub";
/// Suffix for the private-key file (`<agent_id>.priv`).
pub(super) const PRIV_SUFFIX: &str = ".priv";

/// `tracing` target for every operator-facing keystore line (#3146/#3147, and
/// the pm-v3.1 hardcoded-literal gate). One named spelling so a log filter set
/// to this target catches ALL of them and a rename cannot silence half.
pub(super) const KEYPAIR_TRACE_TARGET: &str = "identity::keypair";

/// The `what` of a private key file in a not-durable report (#10214).
pub(super) const PRIVATE_KEY_WHAT: &str = "private key";
/// The `what` of a public key file in a not-durable report (#10214).
pub(super) const PUBLIC_KEY_WHAT: &str = "public key";
/// The `what` of a rotation archive in a not-durable report (#10214).
pub(super) const ARCHIVE_WHAT: &str = "public key archive";
/// The `what` of a file written through the public [`write_with_mode`].
pub(super) const KEY_FILE_WHAT: &str = "key file";

/// Path of `agent_id`'s public-key file under `dir`. Single home for the
/// `<agent_id>.pub` shape so the literal is not scattered (pm-v3.1 lint).
pub fn agent_pub_path(dir: &Path, agent_id: &str) -> PathBuf {
    dir.join(format!("{agent_id}{PUB_SUFFIX}"))
}

/// `<dir>/<agent_id>.priv` — the private half. #3147 made this a named helper
/// because the existence GATE must consult both halves, not just the public
/// one; it was previously formatted inline in [`load`] only.
pub fn agent_priv_path(dir: &Path, agent_id: &str) -> PathBuf {
    dir.join(format!("{agent_id}{PRIV_SUFFIX}"))
}

/// v1.0.0 #2004 (PR #2214 audit F4) — does ANY key material exist for
/// `agent_id` under `dir` (`.pub` OR `.priv`)? Distinguishes "custody is
/// genuinely absent" (both files missing → an opt-in feature is simply not
/// enrolled) from "custody is present but unloadable" (a [`load`] failure
/// with material on disk → corrupt / truncated / half-enrolled key files
/// that an EXPLICIT operation must surface, never silently skip).
#[must_use]
pub fn key_material_present(agent_id: &str, dir: &Path) -> bool {
    agent_pub_path(dir, agent_id).exists() || dir.join(format!("{agent_id}{PRIV_SUFFIX}")).exists()
}

/// Create the parent directory of `path` (recursive `mkdir`).
///
/// #1514 — a SPIFFE-style slashed `agent_id` (`campaign/region/host`)
/// produces a key path nested several directories below `dir`; we must
/// create the parent of the FILE, not just `dir`, or the subsequent
/// write fails with `ENOENT`. For a plain (slash-free) `agent_id` the
/// file parent IS `dir`, so this is behaviourally identical to the old
/// `create_dir_all(dir)`.
/// #3198 — every directory this function CREATES is created `0o700`, and the
/// resulting parent is then re-checked by [`enforce_key_dir_secure`]. Directories
/// that already existed keep their mode and are only checked, so an operator's
/// pre-existing `0o755` key dir is not silently rewritten.
pub fn ensure_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        create_dir_all_secure(parent)
            .with_context(|| format!("creating key directory {}", parent.display()))?;
        enforce_key_dir_secure(parent)?;
    }
    Ok(())
}

/// Mode every key directory this crate CREATES is born with (#3198). `0o700` is
/// unaffected by any umask that only clears group/other bits, so the fresh tree
/// is owner-only even under the `umask 0002` this fleet runs.
#[cfg(unix)]
const KEY_DIR_MODE: u32 = 0o700;

/// One rendering of the "writing public key" context (pm-v3.1 literal
/// ratchet: the three write sites share it instead of repeating the text).
pub(super) fn writing_public_key_context(pub_path: &std::path::Path) -> String {
    format!("writing public key {}", pub_path.display())
}

/// The group/other WRITE bits (#3198). A key directory carrying either of them
/// lets a second local UID unlink and replace `<agent>.priv`/`<agent>.pub`, so
/// every downstream file-level control — the `0o600` mode check, the
/// private-derives-public cross-check, the #1790 single-open fstat — is defeated
/// before it runs: the attacker plants a MATCHED pair and the daemon signs with
/// it, producing forged `signed_events` that VERIFY.
///
/// Deliberately the WRITE bits only, not `0o077`. Refusing on a merely
/// group/other-READABLE `0o755` directory would brick every deployment created
/// under the default `umask 022` — a silent tightening of a shipped default,
/// which this fix must not do. Read access to a directory does not enable the
/// swap; write access does. The remediation text still recommends `0o700`.
#[cfg(unix)]
const KEY_DIR_FORBIDDEN_BITS: u32 = 0o022;

/// `create_dir_all` that gives every directory it CREATES mode
/// [`KEY_DIR_MODE`] (#3198).
///
/// `DirBuilder::mode` applies at `mkdir(2)` time, so the window in which a
/// freshly-created key directory is group-writable does not exist — unlike a
/// `create_dir_all` followed by a `chmod`. Pre-existing directories are left
/// exactly as they are (checked, never rewritten).
pub(super) fn create_dir_all_secure(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(KEY_DIR_MODE);
    }
    builder.create(dir)
}

/// #3198 — refuse to read or write key material under a directory another local
/// UID can write to.
///
/// The identity keystore had NO directory-posture gate at all, while the log and
/// audit trees have had one since v0.7
/// ([`crate::log_paths::enforce_not_world_writable`] +
/// `log_paths::ensure_dir_secure`'s explicit `0o700`) — so on a `umask 0002`
/// host the signing identity was strictly less protected than the log material
/// describing it.
///
/// A missing directory passes (there is nothing to attack yet, and `save`
/// creates it `0o700`), matching the `log_paths` precedent. On non-Unix this is
/// a no-op: there are no POSIX mode bits to enforce.
///
/// # Errors
///
/// The directory exists and is group- or world-WRITABLE, is owned by
/// neither this process nor root, or it cannot be `stat`ed. The message
/// names the path, the offending mode, and the exact `chmod`/`chown`
/// that fixes it.
pub fn enforce_key_dir_secure(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if !dir.exists() {
            return Ok(());
        }
        let md =
            fs::metadata(dir).with_context(|| format!("stat key directory {}", dir.display()))?;
        let mode = md.permissions().mode() & 0o7777;
        if mode & KEY_DIR_FORBIDDEN_BITS != 0 {
            bail!(
                "key directory {} is group- or world-writable (mode {mode:o}); refusing to \
                 use it. Another local user can replace {}/<agent>.priv and <agent>.pub with \
                 a keypair they control — the per-file 0600 check and the private-derives-\
                 public cross-check both PASS on a planted matched pair, so this daemon \
                 would sign with an attacker's identity and the forged signatures would \
                 verify. Restore with: chmod 0700 {} (#3198)",
                dir.display(),
                dir.display(),
                dir.display(),
            );
        }
        // OpenSSH `secure_filename` precedent: mode bits alone are not enough
        // when another uid owns a 0755 directory — that owner can swap the
        // pair without needing group/other WRITE. Root-owned is accepted
        // (the daemon is then a guest of a root-provisioned tree).
        // SAFETY: `geteuid` has no preconditions and only reads process
        // credentials (UNSAFE-01).
        let euid = unsafe { libc::geteuid() };
        if !key_dir_owner_ok(md.uid(), euid) {
            bail!(
                "key directory {} is owned by uid {}, not this process (euid {euid}) or \
                 root; refusing to use it. The owner of a 0755 directory can replace \
                 {}/<agent>.priv and <agent>.pub even without group/other write bits. \
                 Restore with: chown {euid} {} && chmod 0700 {} (#3198)",
                dir.display(),
                md.uid(),
                dir.display(),
                dir.display(),
                dir.display(),
            );
        }
    }
    #[cfg(not(unix))]
    {
        // No POSIX mode bits on non-Unix targets; the directory ACL governs.
        let _ = dir;
    }
    Ok(())
}

/// #3198 — a key directory is trustworthy only when owned by this process
/// or by root. Pure so the gate and its tests cannot disagree (ERRORS-09).
#[cfg(unix)]
#[must_use]
pub fn key_dir_owner_ok(dir_uid: u32, euid: u32) -> bool {
    dir_uid == euid || dir_uid == 0
}

/// Effective UID of the current process (`#10830` `SEC-P2-1`), isolated in
/// this `#![allow(unsafe_code)]` module so callers like `.caproot` checks do
/// not require additional `unsafe` blocks.
#[cfg(unix)]
#[must_use]
pub(crate) fn current_euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and only reads process credentials (UNSAFE-01).
    unsafe { libc::geteuid() }
}

/// `#10830` (`SEC-P2-6`) — upper bound on raw key-file reads (8 KiB).
pub(crate) const MAX_KEY_FILE_BYTES: u64 = 8 * 1024;

/// #3198 — apply [`enforce_key_dir_secure`] to the directory `file` lives in
/// AND to every ancestor up to and including `base`, the caller-supplied key
/// directory.
///
/// For a plain (slash-free) `agent_id` the file's parent IS `base`, so this is
/// one check. For a #1514 SPIFFE-style slashed id (`campaign/region/host`) the
/// key files sit several directories below `base`, and write access to ANY link
/// in that chain is enough to replace the subtree holding the key — checking
/// only the leaf would leave the nested layout half-guarded.
///
/// The walk STOPS at `base`. Ancestors above the caller-supplied key directory
/// (`~/.config`, `$HOME`, sticky `/tmp` parents) are out of contract: a sticky
/// world-writable parent of `base` is a host-layout concern, and refusing it
/// would brick `/tmp`-style deployments. Write access to a link *inside* the
/// keystore tree is enough to replace the subtree; write access *above* `base`
/// is not this gate's job.
///
/// Owned [`PathBuf`] walk via [`PathBuf::pop`], not a `&Path` reborrow of
/// `.parent()`, so the loop cannot trip a 1.96 borrow-checker stall on
/// `cur = parent` (OWNERSHIP-10 / rustc 1.96 NLL).
pub fn enforce_key_path_chain_secure(base: &Path, file: &Path) -> Result<()> {
    let mut cur = key_file_dir(file)?;
    loop {
        enforce_key_dir_secure(&cur)?;
        if cur.as_path() == base {
            return Ok(());
        }
        if !cur.starts_with(base) {
            break;
        }
        if !cur.pop() {
            break;
        }
    }
    enforce_key_dir_secure(base)
}

/// #3146 — how many `-N` suffixes [`archive_public_key_at`] will try before
/// refusing, when the un-suffixed archive name for this second is taken.
/// Bounded on purpose: a rotation loop hot enough to exhaust this is a bug,
/// and silently minting unbounded archive files would hide it.
pub(super) const ARCHIVE_SUFFIX_ATTEMPTS: u32 = 64;

/// Resolve the directory a key file lives in, for staging + `fsync`.
pub(super) fn key_file_dir(path: &Path) -> io::Result<PathBuf> {
    match path.parent() {
        // A bare relative filename (`"daemon.pub"`) has an EMPTY parent, which
        // is not an openable directory — normalise it to the CWD.
        Some(p) if p.as_os_str().is_empty() => Ok(PathBuf::from(".")),
        Some(p) => Ok(p.to_path_buf()),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("key path {} has no parent directory", path.display()),
        )),
    }
}

/// A private, unique sibling of `path` in the SAME directory (so the later
/// `rename` is a same-filesystem, atomic replace). Leading `.` keeps it out of
/// casual `ls`; the name deliberately does NOT end in `.pub`/`.priv`, so a
/// concurrent [`list`] never sees a half-written key.
pub(super) fn staging_sibling(path: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let stem = path.file_name().map_or_else(
        || std::ffi::OsString::from("key"),
        std::ffi::OsStr::to_os_string,
    );
    let mut name = std::ffi::OsString::from(".");
    name.push(&stem);
    name.push(format!(".staged.{}.{seq}", std::process::id()));
    path.with_file_name(name)
}

/// #3146 — turn a bare `EPERM`/`EACCES` on the key directory into something an
/// operator can act on. The staging file is created in the SAME directory as
/// the key, so a read-only, wrong-owner, or (Linux) IMMUTABLE key directory now
/// names itself and the check that finds it, instead of surfacing a naked
/// "Permission denied (os error 1)" that reads like a problem with the key file.
#[cfg(unix)]
pub(super) fn annotate_staging_error(e: &io::Error, dir: &Path, path: &Path) -> io::Error {
    if !matches!(e.kind(), io::ErrorKind::PermissionDenied) {
        return io::Error::new(e.kind(), e.to_string());
    }
    io::Error::new(
        e.kind(),
        format!(
            "cannot create a staging file in the key directory {} while writing {}: {e}. \
             The key directory must be writable by this process: check its owner and mode \
             (`ls -ld {}`), and on Linux check for an immutable flag (`lsattr -d {}` -> clear \
             with `chattr -i {}`).",
            dir.display(),
            path.display(),
            dir.display(),
            dir.display(),
            dir.display(),
        ),
    )
}

/// `fsync` the DIRECTORY so a completed `rename` or `link` survives a power
/// cut, through the one funnel ([`crate::durability::snapshot_fs::sync_dir`]).
/// #10214: the outcome is returned, never swallowed (it used to be
/// best-effort), because a key rename lost to a crash brings back the old key
/// or none. Every caller runs it AFTER the new file `path` is complete at its
/// final name, so a failure is [`Durability::NotDurable`] ("written, not
/// confirmed durable"), never an `Err` that reads as "not written", and the
/// file is never removed on it.
pub(super) fn sync_dir(dir: &Path, path: &Path, what: &str) -> Durability {
    match crate::durability::snapshot_fs::sync_dir(dir) {
        Ok(()) => Durability::Durable,
        Err(source) => Durability::NotDurable(NotDurable::new(what, path, dir, source)),
    }
}

/// Fsync the parent directory of `dest`, returning typed [`Durability`] (#10214).
pub fn sync_parent_dir(dest: &Path, what: &str) -> Durability {
    sync_dir(crate::durability::snapshot_fs::parent_dir(dest), dest, what)
}

/// Durably write `bytes` to `path` with an explicit Unix mode, replacing any
/// existing file ATOMICALLY.
///
/// # v1.0.0 #3146 — this used to be remove-then-create
///
/// The prior body was `let _ = fs::remove_file(path);` followed by an
/// `OpenOptions::create_new` on the FINAL path: the old file was destroyed
/// BEFORE a single new byte existed. A crash, `ENOSPC`, `EIO`, or an OOM kill
/// anywhere in that window left the key file absent or truncated — and for
/// `<agent>.priv` that is the destruction of a SOLE private key, which no
/// backup-free deployment can recover (regenerating mints a DIFFERENT identity,
/// making every prior signature unverifiable).
///
/// The sequence is now the standard durable-replace dance, every step of which
/// leaves the ORIGINAL file byte-for-byte intact until the last one:
///
/// 1. create a private, uniquely-named staging file in the SAME directory
///    (same filesystem, so the rename below cannot be a cross-device copy),
///    with the requested mode applied at creation — the key material is never
///    momentarily world-readable;
/// 2. write the bytes and `fsync` the staging FILE (bytes are on the platter);
/// 3. `rename` staging -> `path`, which POSIX guarantees is atomic: a
///    concurrent reader observes either the complete old file or the complete
///    new one, never a partial or absent one, and no unlink window exists;
/// 4. `fsync` the DIRECTORY so the rename itself survives a power cut.
///
/// Any failure before step 3 removes the staging file and returns the error
/// with `path` untouched. A failure at step 3 does the same. A failure at
/// step 4 (#10214) leaves the complete new file at `path` and is an `Err`
/// whose payload is the [`NotDurable`] report ("written, not confirmed
/// durable"); crate callers use [`write_with_mode_durable`], which returns it
/// as [`Durability::NotDurable`] instead.
///
/// # Errors
///
/// Surfaces the underlying `io::Error`; a failed directory fsync is an `Err`
/// with the new file in place (see above). A `PermissionDenied` while staging is
/// re-rendered with the key DIRECTORY named plus the `ls -ld` / `lsattr` /
/// `chattr -i` checks, because a read-only or immutable key directory is the
/// common cause and the bare errno points at the wrong file.
pub fn write_with_mode(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    match write_with_mode_durable(path, bytes, mode, KEY_FILE_WHAT)? {
        Durability::Durable => Ok(()),
        Durability::NotDurable(not_durable) => Err(not_durable.into()),
    }
}

/// [`write_with_mode`] with the directory fsync's outcome typed (#10214): an
/// `Err` means NOT written (`path` holds its old bytes or nothing); after the
/// rename the outcome is [`Durability`], and `what` names the file in a
/// [`NotDurable`] report.
///
/// # Errors
/// Not written: the staging, write, file fsync or rename fails.
#[cfg(unix)]
pub fn write_with_mode_durable(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    what: &str,
) -> io::Result<Durability> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let dir = key_file_dir(path)?;
    let staged = staging_sibling(path);

    // Step 1 — stage. `create_new` on a unique name never clobbers anything;
    // `.mode(mode)` applies the permission bits AT CREATION so a 0600 private
    // key is never briefly readable by anyone else.
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&staged)
        .map_err(|e| annotate_staging_error(&e, &dir, path))?;

    // Steps 2-4. From here every failure must unlink the staging file and
    // leave `path` exactly as it was.
    let commit = || -> io::Result<()> {
        file.write_all(bytes)?;
        #[cfg(any(test, feature = "test-support"))]
        if let Some(injected) = crate::durability::snapshot_fs::seam::on_step(
            crate::durability::snapshot_fs::seam::Step::FileSync,
            &staged,
        ) {
            return Err(injected);
        }
        file.sync_all()?;
        drop(file);
        #[cfg(any(test, feature = "test-support"))]
        if let Some(injected) = crate::durability::snapshot_fs::seam::on_step(
            crate::durability::snapshot_fs::seam::Step::Rename,
            path,
        ) {
            return Err(injected);
        }
        fs::rename(&staged, path)
    };
    if let Err(e) = commit() {
        let _ = fs::remove_file(&staged);
        return Err(e);
    }
    // #10214: after the rename `path` holds the complete new file; a failed
    // directory fsync is NotDurable and leaves it in place.
    Ok(sync_dir(&dir, path, what))
}

/// #3146 — create `path` with `bytes` and `mode`, REFUSING if it already
/// exists. Used for rotation archives, where overwriting an existing archive
/// would destroy the only retained trace of a prior identity. Unlike
/// [`write_with_mode`] there is no staging file: `create_new` on the final
/// name IS the atomic claim, and a lost race is reported as `AlreadyExists`
/// so the caller can pick another name rather than clobber.
#[cfg(unix)]
pub(super) fn create_new_with_mode(path: &Path, bytes: &[u8], mode: u32) -> io::Result<Durability> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let dir = key_file_dir(path)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    let commit = || -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        Ok(())
    };
    if let Err(e) = commit() {
        // The name was ours to claim, so removing the partial file is safe
        // and keeps a failed archive attempt from blocking a retry.
        let _ = fs::remove_file(path);
        return Err(e);
    }
    // #10214: the archive is complete; a failed directory fsync is
    // NotDurable and NEVER removes it (that would destroy the retained anchor).
    Ok(sync_dir(&dir, path, ARCHIVE_WHAT))
}

#[cfg(not(unix))]
pub(super) fn create_new_with_mode(
    path: &Path,
    bytes: &[u8],
    _mode: u32,
) -> io::Result<Durability> {
    use std::io::Write;
    let dir = key_file_dir(path)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    let commit = || -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        Ok(())
    };
    if let Err(e) = commit() {
        let _ = fs::remove_file(path);
        return Err(e);
    }
    Ok(sync_dir(&dir, path, ARCHIVE_WHAT))
}

/// #3772 — atomically CLAIM `path` for `bytes` at `mode`, FIRST-WRITER-WINS,
/// exposing the final name only ever as a COMPLETE file.
///
/// This is the concurrent-safe key-generation primitive. Its two siblings are
/// each wrong for that job on their own:
///
/// * [`write_with_mode`] stages then `rename`s, and a `rename` CLOBBERS — two
///   concurrent generators writing DIFFERENT keys can interleave their
///   `.priv`/`.pub` writes into a torn pair (`.priv` from one, `.pub` from the
///   other), which [`load`]'s private-derives-public cross-check then rejects
///   (the #3772 macOS boot refusal);
/// * [`create_new_with_mode`] makes the FINAL name visible at `create_new` time
///   — i.e. as a ZERO-BYTE file, BEFORE the bytes are written — so a concurrent
///   reader (a sibling's `load`/self-heal) can observe a truncated key.
///
/// The claim here stages the fully-written, `fsync`'d bytes under a unique
/// sibling and then `hard_link`s that inode onto `path`. The link is atomic and
/// fails with [`io::ErrorKind::AlreadyExists`] when another caller already
/// claimed the name, so only the FIRST caller wins and the final file is never
/// observed incomplete. The staging sibling is always unlinked (the winning
/// link keeps the inode alive through `path`).
#[cfg(unix)]
pub(super) fn claim_new_with_mode(path: &Path, bytes: &[u8], mode: u32) -> io::Result<Durability> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let dir = key_file_dir(path)?;
    let staged = staging_sibling(path);

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&staged)
        .map_err(|e| annotate_staging_error(&e, &dir, path))?;

    let commit = || -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        // Atomic exclusive-create of the FINAL name pointing at the complete
        // inode: `hard_link` fails with `AlreadyExists` if the name is taken.
        // #10333: a test can fail this claim through the link seam.
        #[cfg(test)]
        if let Some(e) = crate::durability::snapshot_fs::seam::on_link(path) {
            return Err(e);
        }
        fs::hard_link(&staged, path)
    };
    let result = commit();
    // The staging sibling is ours to remove on every path: on success the hard
    // link keeps the key inode alive through `path`; on failure it is a partial
    // temp that must not linger.
    let _ = fs::remove_file(&staged);
    result?;
    // #10214: `path` is the complete claimed key; a failed directory fsync is
    // NotDurable and leaves it in place.
    Ok(sync_dir(&dir, path, PRIVATE_KEY_WHAT))
}

/// #3772 — non-Unix twin of [`claim_new_with_mode`]. `hard_link` is
/// cross-platform, so the same stage-then-link atomic claim holds; the Unix
/// mode bits do not apply.
#[cfg(not(unix))]
pub(super) fn claim_new_with_mode(path: &Path, bytes: &[u8], _mode: u32) -> io::Result<Durability> {
    use std::io::Write;

    let dir = key_file_dir(path)?;
    let staged = staging_sibling(path);

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged)?;

    let commit = || -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        // #10333: the same link seam as the Unix claim.
        #[cfg(test)]
        if let Some(e) = crate::durability::snapshot_fs::seam::on_link(path) {
            return Err(e);
        }
        fs::hard_link(&staged, path)
    };
    let result = commit();
    let _ = fs::remove_file(&staged);
    result?;
    Ok(sync_dir(&dir, path, PRIVATE_KEY_WHAT))
}

/// #3146 — archive `pub_bytes` as a timestamped, PUBLIC-ONLY sibling of
/// `<agent_id>.pub`, NEVER overwriting an existing archive.
///
/// `rotate` used to name the archive `<agent_id>.pub.<unix_seconds>` and write
/// it with a remove-then-create primitive, so two rotations inside the SAME
/// SECOND silently overwrote the first archive — destroying the only retained
/// verification anchor for the identity that rotation retired. The name is now
/// claimed with `create_new`; on collision the helper appends `-1`, `-2`, … and
/// on exhaustion REFUSES rather than overwriting.
///
/// `ts` is a parameter (not read from the clock here) so the collision
/// behaviour is deterministically testable.
///
/// # Errors
///
/// - the archive directory cannot be created or written;
/// - every candidate name for `ts` is taken ([`ARCHIVE_SUFFIX_ATTEMPTS`]).
///
/// #10214: the archive written is returned with its [`Durability`]; one not
/// confirmed durable is still the archive, and the caller reports it.
pub(super) fn archive_public_key_at(
    dir: &Path,
    agent_id: &str,
    pub_bytes: &[u8],
    ts: i64,
) -> Result<(PathBuf, Durability)> {
    for attempt in 0..=ARCHIVE_SUFFIX_ATTEMPTS {
        let candidate = if attempt == 0 {
            dir.join(format!("{agent_id}{PUB_SUFFIX}.{ts}"))
        } else {
            dir.join(format!("{agent_id}{PUB_SUFFIX}.{ts}-{attempt}"))
        };
        ensure_parent(&candidate)?;
        match create_new_with_mode(&candidate, pub_bytes, 0o644) {
            Ok(durability) => return Ok((candidate, durability)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(anyhow!(e)).with_context(|| {
                    format!("archiving prior public key to {}", candidate.display())
                });
            }
        }
    }
    bail!(
        "refusing to rotate {agent_id}: every archive name for timestamp {ts} under {} is \
         already taken ({ARCHIVE_SUFFIX_ATTEMPTS} suffixes tried). Overwriting one would \
         destroy the only retained verification anchor for a prior identity — move the \
         existing archives aside and retry.",
        dir.display()
    )
}

/// #10112 (C-F5 / R-6) — find an existing `#3146` archive for `(agent_id, ts)`
/// under `dir` whose exact bytes match `pub_bytes` (searching the same
/// `0..=ARCHIVE_SUFFIX_ATTEMPTS` window as [`archive_public_key_at`]).
///
/// # Errors
///
/// Propagates any unexpected I/O failure (other than `NotFound`).
pub fn find_existing_archived_public_key_at(
    dir: &Path,
    agent_id: &str,
    pub_bytes: &[u8],
    ts: i64,
) -> Result<Option<PathBuf>> {
    for attempt in 0..=ARCHIVE_SUFFIX_ATTEMPTS {
        let candidate = if attempt == 0 {
            dir.join(format!("{agent_id}{PUB_SUFFIX}.{ts}"))
        } else {
            dir.join(format!("{agent_id}{PUB_SUFFIX}.{ts}-{attempt}"))
        };
        match fs::read(&candidate) {
            Ok(bytes) if bytes == pub_bytes => return Ok(Some(candidate)),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(anyhow!(e)).with_context(|| {
                    format!(
                        "reading archived public key candidate {}",
                        candidate.display()
                    )
                });
            }
        }
    }
    Ok(None)
}

/// #10112 (C-F5 / R-6) — idempotent wrapper around [`archive_public_key_at`]:
/// returns an existing archive for `(agent_id, ts)` when its bytes already
/// match `pub_bytes`, otherwise delegates to the single `#3146`
/// `create_new_with_mode` no-overwrite helper (zero exists-then-rename window).
///
/// # Errors
///
/// Propagates [`find_existing_archived_public_key_at`] or
/// [`archive_public_key_at`] failures.
pub fn archive_public_key_idempotent_at(
    dir: &Path,
    agent_id: &str,
    pub_bytes: &[u8],
    ts: i64,
) -> Result<PathBuf> {
    if let Some(existing) = find_existing_archived_public_key_at(dir, agent_id, pub_bytes, ts)? {
        return Ok(existing);
    }
    let (path, durability) = archive_public_key_at(dir, agent_id, pub_bytes, ts)?;
    crate::models::snapshot_durability::require_durable(durability)?;
    Ok(path)
}

#[cfg(not(unix))]
pub fn write_with_mode_durable(
    path: &Path,
    bytes: &[u8],
    _mode: u32,
    what: &str,
) -> io::Result<Durability> {
    // Non-Unix: mode bits don't apply. The file inherits the parent
    // directory ACL. (Linux and macOS, the supported platforms, take the
    // unix path above; this branch is a defensive fallback only.)
    //
    // v0.7.0 de-silencing: the requested restrictive `mode` cannot be
    // honored here, so the private key lands with whatever the parent
    // directory's ACL grants. Emit a once-per-process operator-visible
    // warn so this weaker-than-Unix posture is observable rather than
    // silent.
    static NON_UNIX_KEY_PERM_WARN_ONCE: std::sync::Once = std::sync::Once::new();
    NON_UNIX_KEY_PERM_WARN_ONCE.call_once(|| {
        tracing::warn!(
            target: KEYPAIR_TRACE_TARGET,
            "writing key material on a non-Unix platform: restrictive file-mode \
             bits are not applied, so the key file inherits the parent directory \
             ACL. Restrict the key directory's ACL manually, or use hardware-backed \
             key storage, to protect private keys."
        );
    });
    // #3146 — same durable-replace discipline as the Unix branch: stage a
    // unique sibling, fsync it, atomically rename over `path`, fsync the
    // directory. `fs::write` truncated the target in place, so a crash left a
    // ZERO-length or partial key file where a complete one had been.
    use std::io::Write;
    let dir = key_file_dir(path)?;
    let staged = staging_sibling(path);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged)?;
    let commit = || -> io::Result<()> {
        file.write_all(bytes)?;
        #[cfg(any(test, feature = "test-support"))]
        if let Some(injected) = crate::durability::snapshot_fs::seam::on_step(
            crate::durability::snapshot_fs::seam::Step::FileSync,
            &staged,
        ) {
            return Err(injected);
        }
        file.sync_all()?;
        drop(file);
        #[cfg(any(test, feature = "test-support"))]
        if let Some(injected) = crate::durability::snapshot_fs::seam::on_step(
            crate::durability::snapshot_fs::seam::Step::Rename,
            path,
        ) {
            return Err(injected);
        }
        fs::rename(&staged, path)
    };
    if let Err(e) = commit() {
        let _ = fs::remove_file(&staged);
        return Err(e);
    }
    // #10214: after the rename `path` holds the complete new file; a failed
    // directory fsync is NotDurable and leaves it in place.
    Ok(sync_dir(&dir, path, what))
}

/// Env var that relocates the key storage directory (see
/// [`default_key_dir`]). One declaration site so every consumer —
/// the default-dir resolver and the `rules keygen` override detection
/// (#1610) — reads the same name.
pub const KEY_DIR_ENV: &str = "AI_MEMORY_KEY_DIR";

/// Returns the explicit `AI_MEMORY_KEY_DIR` env override when set and
/// non-empty, else `None`. Split out of [`default_key_dir`] so callers
/// that must distinguish "operator explicitly relocated the key store"
/// from "platform default" (the #1610 `rules keygen` write-path fix)
/// share the same set-and-non-empty semantics.
#[must_use]
pub fn key_dir_env_override() -> Option<PathBuf> {
    match std::env::var(KEY_DIR_ENV) {
        Ok(v) if !v.is_empty() => Some(PathBuf::from(v)),
        _ => None,
    }
}

/// Returns the default key storage directory:
/// `dirs::config_dir().join("ai-memory/keys/")`.
///
/// Errors when the OS does not advertise a config dir (extremely rare;
/// every supported target — Linux, macOS — returns one).
///
/// `AI_MEMORY_KEY_DIR` env-var override: when set and non-empty, that
/// path is returned verbatim. This mirrors the env-override pattern
/// other paths in `ai-memory` use (`AI_MEMORY_DB`,
/// `AI_MEMORY_AGENT_ID`) and lets H4's `memory_verify` integration
/// tests stand up an isolated key dir per test without shelling out to
/// the operator's real `~/.config/ai-memory/keys/`. Operators who want
/// to relocate the key store in production can use the same override.
pub fn default_key_dir() -> Result<PathBuf> {
    let resolved = resolved_default_key_dir_path()?;
    #[cfg(any(test, feature = "test-support"))]
    crate::identity::test_key_dir::assert_isolated(&resolved);
    // #3198 — refuse at RESOLUTION, so a group-writable key store is named once
    // at boot rather than surfacing later as a confusing per-operation failure.
    // A path that does not exist yet passes; `ensure_parent` creates it `0700`.
    // Mirrors `log_paths::resolve_dir`'s `enforce_not_world_writable` call.
    enforce_key_dir_secure(&resolved)?;
    Ok(resolved)
}

/// Path of the default key directory, WITHOUT the #3198 posture gate.
///
/// [`default_key_dir`] is the production funnel and always gates; this is
/// the shape-only half so `ai-memory doctor` (and tests) can NAME a refused
/// directory instead of being unable to resolve it. This fleet's `umask 0002`
/// leaves live `~/.config/ai-memory/keys` at `0o775` — the defect #3198
/// exists to refuse.
pub fn resolved_default_key_dir_path() -> Result<PathBuf> {
    if let Some(p) = key_dir_env_override() {
        #[cfg(any(test, feature = "test-support"))]
        crate::identity::test_key_dir::assert_isolated(&p);
        return Ok(p);
    }
    // Integration tests and their CLI children link a non-cfg(test) rlib; the
    // self dev-dependency enables the same explicit test-support override
    // there, including env-cleared child processes (#3355). #3516 — the
    // sandbox is handed out only to a process that ARMED the guard, because
    // that dev-dependency also unifies `test-support` into the `ai-memory`
    // BIN, which operators and CI steps then run as a plain binary; an
    // unarmed process falls through to the production resolution below.
    #[cfg(any(test, feature = "test-support"))]
    if let Some(sandbox) = crate::identity::test_key_dir::armed_sandbox() {
        return Ok(sandbox.to_path_buf());
    }
    // COVERAGE: ok_or_else closure reachable only on hosts where
    //           dirs::config_dir() returns None — i.e. exotic
    //           platforms with no HOME env var. Not deterministic to
    //           trigger in tests because removing HOME breaks tempfile.
    let base = dirs::config_dir()
        .ok_or_else(|| anyhow!("OS did not advertise a config directory for key storage"))?;
    let path = base.join("ai-memory").join("keys");
    Ok(path)
}
