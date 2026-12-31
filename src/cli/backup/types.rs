// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Types, constants, and leaf filesystem/confirmation helpers for `ai-memory backup` and `restore`.

use crate::cli::CliOutput;
use anyhow::{Context, Result};
use clap::Args;
use std::path::{Path, PathBuf};

/// True in a build that carries the PostgreSQL-native `backup` / `restore`
/// leg (#10021). The one place the feature is read as a value.
pub(crate) const PG_NATIVE_BACKUP_BUILD: bool = cfg!(feature = "sal-postgres");

/// `<stem>.manifest.json` — sidecar manifest name for a snapshot stem
/// (#1558 batch 6).
pub(super) fn manifest_file_name(stem: &str) -> String {
    format!("{stem}.manifest.json")
}

/// Timestamp format used for snapshot filenames. RFC3339-compatible but
/// filesystem-safe: no colons, no slashes.
pub(super) const BACKUP_TS_FMT: &str = "%Y-%m-%dT%H%M%SZ";

/// Verb name threaded into the #2444 store-guard diagnostics so the refusal
/// names the command the operator actually typed.
pub(super) const VERB_BACKUP: &str = "backup";
/// See [`VERB_BACKUP`].
pub(super) const VERB_RESTORE: &str = "restore";

/// Backend tag stamped into [`BackupManifest::backend`]. `backup` snapshots a
/// local SQLite file via `VACUUM INTO` and refuses every other store (#2444),
/// so this is the only value it ever writes; the field exists so a restore can
/// refuse a snapshot whose backend disagrees with the resolved target.
pub(super) const BACKEND_SQLITE: &str = "sqlite";

/// SQLite sidecar suffixes. A restore that publishes a new `<db>` while the
/// PREVIOUS database's `-wal` / `-shm` still sit beside it lets SQLite replay
/// stale frames INTO the restored file (#2444 — silent corruption of the
/// restored corpus); a leftover hot `-journal` is rolled back into it the same
/// way. v1.0.0 #3550 adds `-journal` to the set.
pub(super) const SQLITE_SIDECAR_SUFFIXES: [&str; 3] = ["-wal", SQLITE_SHM_SUFFIX, "-journal"];

/// The WAL-index sidecar: rebuilt by SQLite from the `-wal`, so it is never
/// part of a rollback copy (a copy of it can only be stale).
pub(super) const SQLITE_SHM_SUFFIX: &str = "-shm";

/// Append a byte suffix to a path without going through `to_string_lossy`,
/// so a non-UTF-8 database path keeps its exact bytes.
pub(super) fn sidecar_path(base: &Path, suffix: &str) -> PathBuf {
    let mut raw = base.as_os_str().to_os_string();
    raw.push(suffix);
    PathBuf::from(raw)
}

/// Is anything — file, directory, dangling symlink — present at `path`?
/// `Path::exists` follows symlinks and answers `false` for a dangling one,
/// which would let a planted link survive beside the published database.
pub(super) fn path_present(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// v1.0.0 #3550 — the publish steps a restore passes through, in order.
///
/// `PublishIo::at` is told each one as it is reached; the crash-injection
/// tests stop the restore at every step and check what is left on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PublishStep {
    /// The replacement is staged, fsynced and verified; nothing live touched.
    Staged,
    /// The old database is exclusively locked, checkpointed and fsynced.
    Locked,
    /// The old database is copied aside and the staged file is locked too.
    AsideCopied,
    /// The live sidecars are gone; the old database is still at the target.
    SidecarsCleared,
    /// The directory holding the unlinks + staged entry is fsynced; next is
    /// the rename.
    PrePublishSynced,
    /// The rename landed: the verified replacement is at the target.
    Published,
    /// The directory entry of the rename is fsynced (or reported not to be).
    PostPublishSynced,
}

/// v1.0.0 #3550 — the message for a database that appeared at an empty
/// target while the restore was publishing into it.
pub(super) const TARGET_APPEARED: &str = "a database appeared there during the restore — nothing was \
     replaced and it is untouched. Stop whatever created it (an auto-started MCP server?) \
     and re-run: the restore will then lock it and take a rollback copy first";

/// v1.0.0 #3550 — with NO database at the target, move any leftover SQLite
/// sidecar into the rollback set (`<aside>-wal` …) instead of deleting it
/// (5-agent vote, Q2).
///
/// A `-wal` beside a missing database is either debris or the only copy of
/// committed frames whose main file was lost, and nothing here can tell
/// which — there is no database to checkpoint it into. It cannot stay (it
/// would be replayed into the restore), so it is kept under a name nothing
/// opens. The target is re-checked before each move, so a database created
/// meanwhile stops the restore instead of losing its WAL.
///
/// # Errors
/// A database appeared at the target, a move fails, or something is still
/// there afterwards.
pub(super) fn move_orphan_sidecars_aside(
    target_db: &Path,
    aside: &Path,
    out: &mut CliOutput<'_>,
    json_out: bool,
) -> Result<()> {
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let orphan = sidecar_path(target_db, suffix);
        if !path_present(&orphan) {
            continue;
        }
        if path_present(target_db) {
            anyhow::bail!("{}: {TARGET_APPEARED} (#3550)", target_db.display());
        }
        let kept = sidecar_path(aside, suffix);
        if path_present(&kept) {
            anyhow::bail!(
                "{} already exists — refusing to move the orphaned sidecar {} over it; \
                 nothing was published (#3550)",
                kept.display(),
                orphan.display()
            );
        }
        std::fs::rename(&orphan, &kept).with_context(|| {
            format!(
                "moving the orphaned SQLite sidecar {} to {} — refusing to publish a \
                 restore beside it; nothing was published (#3550)",
                orphan.display(),
                kept.display()
            )
        })?;
        if path_present(&orphan) {
            anyhow::bail!(
                "the SQLite sidecar {} is still present after it was moved — refusing to \
                 publish the restore; nothing was published (#3550)",
                orphan.display()
            );
        }
        out.human_line(
            json_out,
            format_args!(
                "Moved the orphaned SQLite sidecar {} to {}: there was no database at {}, \
                 so it may hold the only copy of committed frames (#3550).",
                orphan.display(),
                kept.display(),
                target_db.display()
            ),
        )?;
    }
    Ok(())
}

/// #10830 (`DR-P1-2`) — RAII rollback guard for moved-aside deferred-audit
/// artifacts (`.deferred-audit.journal` and `.deferred-audit.journal.spool`).
///
/// While armed, dropping the guard restores every moved artifact in reverse
/// order (`dst -> src`) so partial-pair failures and any publish failure before
/// `PublishStep::Published` leave the live database's deferred-audit artifacts
/// intact beside `target_db`. Disarmed immediately after `PublishStep::Published`.
pub(super) struct DeferredAuditAsideGuard {
    moved: Vec<(PathBuf, PathBuf)>,
    armed: bool,
}

impl DeferredAuditAsideGuard {
    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for DeferredAuditAsideGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        for (src, dst) in self.moved.iter().rev() {
            // Deliberate best-effort restore on error unwind: the caller is
            // already returning the publish failure.
            let _ = std::fs::rename(dst, src);
        }
    }
}

/// #10830 (`DR-P1-2`) — move `<db>.deferred-audit.journal` and its `.spool/`
/// directory aside into the pre-restore rollback set (`<aside>.deferred-audit.journal`
/// and `<aside>.deferred-audit.journal.spool`) BEFORE `PublishStep::PrePublishSynced`
/// so dead-timeline governance refusals from the replaced database never replay
/// into the restored database on next boot.
///
/// Returns an armed [`DeferredAuditAsideGuard`] that restores all moved
/// artifacts if a subsequent step fails before `PublishStep::Published`.
/// Fails closed if `!replacing && path_present(target_db)`, or if either
/// artifact cannot be moved or remains present beside `target_db`.
///
/// # Errors
/// Target appeared while not replacing, destination already exists, rename
/// fails, or source remains present.
pub(super) fn move_deferred_audit_artifacts_aside(
    target_db: &Path,
    aside: &Path,
    replacing: bool,
    out: &mut CliOutput<'_>,
    json_out: bool,
) -> Result<DeferredAuditAsideGuard> {
    let mut guard = DeferredAuditAsideGuard {
        moved: Vec::new(),
        armed: true,
    };
    let pairs = [
        (
            "deferred-audit journal",
            crate::governance::deferred_audit::deferred_audit_journal_path(target_db),
            crate::governance::deferred_audit::deferred_audit_journal_path(aside),
        ),
        (
            "deferred-audit spool directory",
            crate::governance::deferred_audit::deferred_audit_spool_path(target_db),
            crate::governance::deferred_audit::deferred_audit_spool_path(aside),
        ),
    ];
    for (label, src, dst) in pairs {
        if !path_present(&src) {
            continue;
        }
        if !replacing && path_present(target_db) {
            anyhow::bail!(
                "{}: {TARGET_APPEARED} (#10830 DR-P1-2)",
                target_db.display()
            );
        }
        if path_present(&dst) {
            anyhow::bail!(
                "{} already exists — refusing to move {label} {} over it; \
                 nothing was published (#10830 DR-P1-2)",
                dst.display(),
                src.display()
            );
        }
        std::fs::rename(&src, &dst).with_context(|| {
            format!(
                "moving {label} {} aside to {} — refusing to publish a restore beside \
                 a dead-timeline deferred-audit artifact; nothing was published (#10830 DR-P1-2)",
                src.display(),
                dst.display()
            )
        })?;
        guard.moved.push((src.clone(), dst.clone()));
        if path_present(&src) {
            anyhow::bail!(
                "the {label} {} is still present after it was moved — refusing to publish \
                 the restore; nothing was published (#10830 DR-P1-2)",
                src.display()
            );
        }
        out.human_line(
            json_out,
            format_args!(
                "Moved {label} {} aside to {} (DR-P1-2).",
                src.display(),
                dst.display()
            ),
        )?;
    }
    Ok(guard)
}

/// v1.0.0 #3550 — restore the database a symlinked `--db` points at, not
/// the link. SQLite resolves the link itself (its sidecars sit beside the
/// real file), so a rename over the LINK published the restore somewhere no
/// daemon reads while the real database kept its old contents.
///
/// # Errors
/// The link is dangling or cannot be resolved.
pub(super) fn resolve_restore_target(
    target_db: PathBuf,
    out: &mut CliOutput<'_>,
    json_out: bool,
) -> Result<PathBuf> {
    let is_link = std::fs::symlink_metadata(&target_db).is_ok_and(|m| m.file_type().is_symlink());
    if !is_link {
        return Ok(target_db);
    }
    let real = std::fs::canonicalize(&target_db).with_context(|| {
        format!(
            "{} is a symlink restore cannot resolve — refusing to replace the link \
             instead of the database it names (#3550)",
            target_db.display()
        )
    })?;
    out.human_line(
        json_out,
        format_args!(
            "{} is a symlink; restoring the database it points at, {} (#3550).",
            target_db.display(),
            real.display()
        ),
    )?;
    Ok(real)
}

/// v1.0.0 #3131 — filename infix of the pre-restore rollback copy
/// (`<db>.pre-restore-<ts>.db`). Named so the operator can find it, and
/// so the rollback line printed by `restore` and the `--json`
/// `rollback` field are single-sourced.
pub(super) const PRE_RESTORE_INFIX: &str = "pre-restore";

/// v1.0.0 #3131 — filename infix of the same-directory staging file the
/// verified replacement is written to before the atomic rename.
pub(super) const RESTORE_TMP_INFIX: &str = "restore-tmp";

/// v1.0.0 #3131 — `restore --json` cannot prompt: an interactive question
/// on the JSON path would corrupt the envelope the caller is parsing.
pub const RESTORE_JSON_REQUIRES_YES: &str = "restore: --json requires --yes (restore REPLACES the live database; \
     a confirmation prompt would corrupt the JSON envelope)";

/// v1.0.0 #3131 — nobody is there to answer a prompt when stdin is not a
/// terminal (cron, CI, a pipe), and a destructive verb must not proceed on
/// silence.
pub const RESTORE_NON_INTERACTIVE_REQUIRES_YES: &str = "restore: --yes is required when stdin is not a terminal (restore \
     REPLACES the live database and there is nobody to confirm)";

/// v1.0.0 #3131 — does this invocation still need operator confirmation?
///
/// Pulled out as a predicate (the shape `cli::forget` already uses for its
/// `--confirm-global` safety rail) so the contract is testable without
/// driving stdin.
#[must_use]
pub fn restore_requires_confirmation(args: &RestoreArgs) -> bool {
    !args.yes
}

/// v1.0.0 #3550 — the one way through every refusal that stands between a
/// damaged live database and its restore. A database restore cannot lock or
/// checkpoint is not REPLACED by it (that needs a lock it can hold and a WAL
/// it can fold); the operator moves the whole set out of the way and
/// restores into an empty target, which `restore` publishes without
/// replacing anything.
pub(super) const MOVE_ASIDE_REMEDY: &str = "if the database is damaged and nothing is using it, move \
     it together with its -wal, -shm and -journal files out of the way (they may hold \
     committed data, so keep them), then re-run: a restore into an empty target replaces \
     nothing and needs no lock on the old file";

/// Why [`lock_exclusive`] did not return a held lock (each carries the
/// underlying error's message).
pub(super) enum LockError {
    /// The file could not be opened read-write at all.
    Open(String),
    /// Another connection holds the database — a POSITIVE liveness signal.
    Busy(String),
    /// The lock could not be taken for any other reason (not a database,
    /// wrong key, unreadable WAL).
    Probe(String),
}

/// v1.0.0 #3550 — fold every committed frame of the old database's WAL into
/// the main file, under the exclusive lock, before its `-wal` is removed.
/// Anything short of a complete checkpoint is a refusal: removing a `-wal`
/// that still carries frames the main file lacks would lose them.
///
/// # Errors
/// The checkpoint fails or reports frames it could not move.
pub(super) fn checkpoint_before_sidecar_removal(
    conn: &rusqlite::Connection,
    target_db: &Path,
) -> Result<()> {
    let (busy, log, checkpointed): (i64, i64, i64) =
        crate::storage::cli_queries::wal_checkpoint_truncate_full(conn).with_context(|| {
            format!(
                "checkpointing {} before the restore replaces it — refusing to \
                 remove a WAL that may hold frames the database file lacks (#3550)",
                target_db.display()
            )
        })?;
    if busy != 0 || log != checkpointed {
        anyhow::bail!(
            "could not fully checkpoint {} (busy={busy}, wal frames={log}, \
             checkpointed={checkpointed}) — refusing to restore: removing its WAL \
             would lose committed frames. The live database is untouched (#3550)",
            target_db.display()
        );
    }
    Ok(())
}

/// Is this rusqlite error a POSITIVE "someone else holds the lock" signal
/// (as opposed to corruption / permissions / anything else)?
pub(super) fn is_busy(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(err, _)
            if err.code == rusqlite::ErrorCode::DatabaseBusy
                || err.code == rusqlite::ErrorCode::DatabaseLocked
    )
}

/// v1.0.0 #3550 — fsync the directory `dir`, so a rename / unlink inside it
/// survives a power cut, and SAY whether it worked.
///
/// This used to be a deliberately infallible `let _ = handle.sync_all()`. A
/// lost directory fsync after power loss brings the OLD directory entry back
/// — the replaced database reappears in place of the verified restore — so
/// the result is reported (`durable_publish` in `--json`) and, under
/// `asi-hard`, enforced. On a platform where a directory cannot be opened as
/// a file the answer is an honest `Unsupported`, never a silent pass (the
/// `governance::deferred_audit::sync_directory` precedent).
///
/// # Errors
/// The directory cannot be opened, the fsync fails, or the platform has no
/// directory fsync.
pub(super) fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "directory fsync is unsupported on this platform",
        ))
    }
}

/// The directory a restore publishes into: the target's parent, or `.` for
/// a bare relative file name (`Path::parent` answers `""` there).
pub(super) fn publish_dir(target_db: &Path) -> &Path {
    match target_db.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// Size of the SQLite database file header.
#[cfg(unix)]
pub(super) const SQLITE_HEADER_BYTES: usize = 100;

/// v1.0.0 #3550 — make the orphaned OLD database inode unusable after the
/// rename has replaced it, so a process that opened the target path during
/// the restore (and was held off by the exclusive lock) fails loudly with
/// "file is not a database" once the lock is released, instead of carrying
/// on against the orphan and creating `<target>-wal` BY NAME beside the
/// restored database — a WAL SQLite would then replay into the restore,
/// silently reverting it. (Measured on SQLite 3.53: without this, a reader of
/// the restored file afterwards sees the OLD rows plus the stray write.)
///
/// Only an inode with ZERO remaining links is touched: `old` was opened on
/// the target path before the rename, the rename unlinked it, and the aside
/// copy is a separate file. If anything else still links the inode (an
/// operator's hard link), it is a live database somewhere and is left alone.
/// Returns whether the header was overwritten.
///
/// # Errors
/// The fstat, the write, or its fsync fails.
#[cfg(unix)]
pub(super) fn poison_orphaned_inode(old: &std::fs::File) -> std::io::Result<bool> {
    use std::os::unix::fs::{FileExt, MetadataExt};
    if old.metadata()?.nlink() != 0 {
        return Ok(false);
    }
    // The whole 100-byte database header: the magic ("SQLite format 3\0", or
    // a SQLCipher file's salt) so a cold opener fails, AND the file change
    // counter at bytes 24..28, so a connection holding a warm page cache sees
    // the file changed and re-reads page 1 instead of trusting its cache.
    old.write_all_at(&[0u8; SQLITE_HEADER_BYTES], 0)?;
    old.sync_all()?;
    Ok(true)
}

/// Owner-only mode for a file restore creates before it knows better (the
/// staged replacement, a rollback copy of a target that had no mode to copy).
#[cfg(unix)]
pub(super) const PRIVATE_FILE_MODE: u32 = 0o600;

/// The permission bits of an open file (`0` where the platform has none).
///
/// # Errors
/// The fstat fails.
pub(super) fn file_mode(file: &std::fs::File) -> std::io::Result<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Ok(file.metadata()?.permissions().mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        file.metadata().map(|_| 0)
    }
}

/// Set an open file's permission bits THROUGH ITS HANDLE (`fchmod`), never
/// by name: a name can be swapped for a symlink, a handle cannot. No-op
/// where the platform has no mode bits.
///
/// # Errors
/// The fchmod fails.
pub(super) fn set_file_mode(file: &std::fs::File, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (file, mode);
        Ok(())
    }
}

/// v1.0.0 #3131 — the interactive `[y/N]` gate. Mirrors
/// `cli::governance_install_defaults::confirm_proceed` so every destructive
/// verb asks the same question the same way.
pub(super) fn confirm_restore(out: &mut CliOutput<'_>) -> Result<bool> {
    write!(out.stdout, "Proceed? [y/N]: ")?;
    // Deliberate discard: a failed flush on the prompt is not a reason to
    // refuse — the read below is what decides.
    let _ = out.stdout.flush();
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .context("restore: read stdin")?;
    let trimmed = answer.trim().to_ascii_lowercase();
    Ok(matches!(trimmed.as_str(), "y" | "yes"))
}

#[derive(Args)]
pub struct BackupArgs {
    /// Directory where the snapshot and manifest are written. Created if
    /// missing.
    #[arg(long, default_value = "./backups")]
    pub to: PathBuf,
    /// Retention: after writing a new snapshot, delete the oldest backups
    /// so that at most this many remain. 0 disables rotation. Only backups
    /// whose signed manifest verifies are counted, ordered by their SIGNED
    /// creation time; a file that cannot be verified is never deleted
    /// (#3604). A backup that is not durable rotates nothing (#3605).
    #[arg(long, default_value_t = 48)]
    pub keep: usize,
    /// Store URL this deployment serves, in the same grammar `serve` /
    /// `curator` accept (`sqlite:///path` or `postgres://…`). Declaring it
    /// makes `backup` REFUSE a store it cannot capture instead of snapshotting
    /// an unrelated local file (#2444). Also read, without this flag, from
    /// `AI_MEMORY_STORE_URL_FILE` / `AI_MEMORY_STORE_URL`.
    #[arg(long, value_name = "URL")]
    pub store_url: Option<String>,
}

#[derive(Args)]
pub struct RestoreArgs {
    /// Path to a snapshot file OR a backup directory. A directory needs
    /// `--snapshot` (name the backup) or `--latest` (the newest backup whose
    /// SIGNED manifest verifies).
    #[arg(long)]
    pub from: PathBuf,
    /// v1.0.0 #3550 — the snapshot to restore from a `--from` DIRECTORY:
    /// its file name (`ai-memory-<ts>.db`), its id (`ai-memory-<ts>`, the
    /// name without the extension, shared with its manifest), or its
    /// manifest's file name (`ai-memory-<ts>.manifest.json`). A plain name,
    /// never a path.
    #[arg(long, value_name = "NAME", conflicts_with = "latest")]
    pub snapshot: Option<String>,
    /// v1.0.0 #3199 — with a `--from` DIRECTORY, restore the backup whose
    /// operator-signed manifest records the newest creation time. Only
    /// manifests that verify are considered; one whose signature fails
    /// makes the command refuse, naming it. File modification times are
    /// never consulted.
    #[arg(long)]
    pub latest: bool,
    /// Restore without reading a manifest at all (the only way to restore a
    /// manifest-less `.bak` / `.pre-restore` / `.pre-repair` file). Nothing
    /// vouches for the bytes: WARNs, records an audit event, and is REFUSED
    /// under the `asi-hard` posture (#3199).
    #[arg(long)]
    pub skip_verify: bool,
    /// v1.0.0 #3199 — accept a manifest that is not signed by the operator
    /// key (a pre-#3199 backup, or one taken on a host without the key). The
    /// sha256, backend, schema and integrity checks still run. WARNs, records
    /// an audit event, and is REFUSED under the `asi-hard` posture. A
    /// signature that is present but invalid is refused even with this flag.
    #[arg(long)]
    pub allow_unsigned_manifest: bool,
    /// Store URL this deployment serves — see `backup --store-url`. Restoring
    /// a SQLite snapshot onto a Postgres-backed deployment would report
    /// success while leaving the real corpus untouched, so it is REFUSED
    /// (#2444).
    #[arg(long, value_name = "URL")]
    pub store_url: Option<String>,
    /// v1.0.0 #3131 — skip the interactive confirmation. `restore` REPLACES
    /// the live database, so without this it asks `Proceed? [y/N]` first;
    /// it is REQUIRED with `--json` and whenever stdin is not a terminal.
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct BackupManifest {
    pub snapshot: String,
    pub sha256: String,
    /// `#10521` Phase 2 — lowercase hex SHA-384 digest (96 hex chars, CNSA 2.0)
    /// of the snapshot bytes. `#[serde(default, skip_serializing_if = "Option::is_none")]`
    /// preserves full read/restore compatibility for legacy SHA-256-only manifests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha384: Option<String>,
    pub bytes: u64,
    pub source_db: String,
    pub version: String,
    pub created_at: String,
    /// #2444 — which backend produced this snapshot ([`BACKEND_SQLITE`]).
    /// `#[serde(default)]` so a pre-#2444 manifest still deserialises; a
    /// `None` here means "written before the field existed", NOT "unknown
    /// backend", and is therefore accepted by restore.
    #[serde(default)]
    pub backend: Option<String>,
    /// #2444 — the applied migration-ladder version of the captured database,
    /// so a restore can refuse a snapshot from a NEWER binary whose extra
    /// columns this build would silently drop on the next write.
    #[serde(default)]
    pub schema_version: Option<i64>,
    /// #2444 — live `memories` row count at capture time. Recorded (not
    /// enforced) so an operator reading the manifest can see at a glance that
    /// a snapshot captured nothing.
    #[serde(default)]
    pub memory_count: Option<i64>,
    /// v1.0.0 #3199 — `2` on a signed manifest; absent on a legacy one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_version: Option<i64>,
    /// v1.0.0 #3199 — base64 of the exact JSON bytes the operator key signed
    /// (`manifest::SignedPayload`). `restore` decides from THESE bytes once
    /// they verify, never from the plain fields above.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_payload: Option<String>,
    /// v1.0.0 #3199 — base64 Ed25519 signature over `signed_payload`'s bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// v1.0.0 #3199 — fingerprint of the signing key, for diagnostics only;
    /// `restore` verifies against the operator key it resolves itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
}

/// #2444 — resolve the local SQLite file a `backup` / `restore` invocation is
/// allowed to act on, or REFUSE.
///
/// This SQLite leg of `ai-memory backup` snapshots via SQLite's
/// `VACUUM INTO` (a `sal-postgres` build routes a Postgres `--store-url` to
/// the PostgreSQL-native leg before this runs, #10021). Before #2444 it took the `--db` path unconditionally, and
/// [`crate::db::open`] CREATES a missing file (running the full bootstrap +
/// migration ladder on it), so on a Postgres-backed deployment the command
/// manufactured an empty SQLite database, VACUUMed it into a timestamped
/// snapshot, wrote a VALID sha256 manifest, rotated `--keep`, and exited 0.
/// Every signal the operator had said the backup succeeded; the DR restore
/// returned nothing. This resolves the CONFIGURED store first and refuses
/// anything it cannot capture.
///
/// Resolution mirrors the daemon exactly — [`crate::daemon_runtime::resolve_store_url`]
/// (`AI_MEMORY_STORE_URL_FILE` > `AI_MEMORY_STORE_URL` > the `--store-url`
/// argument, #1927) — so `backup` reads the store from the same channels
/// `serve` does rather than re-deriving its own notion of it.
/// v1.0.0 #2490 — what [`resolve_sqlite_store`] does when a `sqlite://`
/// store URL names a DIFFERENT file than `--db`.
///
/// The #2444 disposition (kept for `backup` / `export`) is to
/// act on the CONFIGURED store and say so loudly, because the store URL is
/// authoritative for `serve`. That is right for a READ: the worst case is
/// snapshotting the wrong file, which costs time.
///
/// It is NOT right for a WRITE (`import` #2490, `restore` #10830 DR-P0-2). `docs/postgres-age-guide.md` and
/// `docs/production-deployment.md` both instruct operators to `export
/// AI_MEMORY_STORE_URL` at shell/cron scope, so an ambient sqlite store URL
/// would silently redirect `ai-memory --db ./scratch.db import < bundle.json`
/// into the deployment's REAL database — turning a scratch import into a
/// production write behind a one-line `note:`. A write verb REFUSES the
/// disagreement instead (5-agent vote 4d3ea1c5, falsification-lens F5, the
/// single biggest risk identified in the review).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoreDisagreement {
    /// READ verbs: act on the configured store, note it on stderr (#2444).
    RedirectWithNote,
    /// WRITE verbs: refuse rather than write to a file the operator did not
    /// name on the command line.
    Refuse,
}

/// v1.0.0 #10021 — the configured store URL, with an argv/env disagreement
/// REFUSED. Shared by the SQLite gate below and the PostgreSQL leg of
/// `backup` / `restore`, so both apply the one ambiguity rule.
///
/// # Errors
/// An argv/env store-URL disagreement, or an unreadable env channel.
pub(super) fn unambiguous_store_url(
    store_url_arg: Option<&str>,
    verb: &str,
) -> Result<Option<String>> {
    use crate::daemon_runtime::resolve_store_url;
    use crate::url_display::store_url_display;
    // Ambiguity is REFUSED, never silently resolved. `resolve_store_url` gives
    // the env channels precedence over the argv flag (#1927), so an explicit
    // `--store-url` that DISAGREES with an exported AI_MEMORY_STORE_URL would
    // otherwise capture a store the operator did not name — on a durability
    // command "which store did I actually snapshot?" must never be a guess.
    if let Some(arg) = store_url_arg
        && let Some(env_url) = resolve_store_url(None)?
        && env_url.trim() != arg.trim()
    {
        anyhow::bail!(
            "ambiguous store: --store-url names {} but the environment \
                     (AI_MEMORY_STORE_URL / AI_MEMORY_STORE_URL_FILE) names {}. \
                     Refusing to guess which store `{verb}` should act on — \
                     unset one of them (#2444).",
            store_url_display(arg),
            store_url_display(&env_url),
        );
    }
    resolve_store_url(store_url_arg)
}

/// v1.0.0 #3199 — the posture and keys `backup` works with, resolved once by
/// [`run_backup`] and injected by tests (which must never read the operator's
/// real key directory).
pub(super) struct BackupPolicy {
    /// `AI_MEMORY_SECURITY_PROFILE=asi-hard`: a backup this host could not
    /// later verify is refused before anything is written.
    pub(super) asi_hard: bool,
    /// The operator key that signs the manifest, or why none could be loaded.
    pub(super) signer: std::result::Result<ed25519_dalek::SigningKey, String>,
    /// The operator public key `restore` verifies against on this host.
    pub(super) anchor: Option<ed25519_dalek::VerifyingKey>,
    /// v1.0.0 #3605 — directory fsync ([`sync_dir`] in production; tests
    /// inject a failure).
    pub(super) sync_dir: fn(&Path) -> std::io::Result<()>,
    /// v1.0.0 #3604 — rotation's unlink (`std::fs::remove_file` in
    /// production; tests inject a failure).
    pub(super) remove_file: fn(&Path) -> std::io::Result<()>,
}

/// v1.0.0 #3604 — what rotation did.
#[derive(Debug, Default, serde::Serialize)]
pub(super) struct RotationReport {
    /// Snapshot file names removed (with their manifests).
    pub(super) removed: Vec<String>,
    /// Snapshot file names kept because their manifest does not verify:
    /// rotation never deletes a backup it cannot prove is one.
    pub(super) kept_unverified: Vec<String>,
    /// `<name>: <error>` for every file rotation could not remove.
    pub(super) remove_failures: Vec<String>,
}

/// v1.0.0 #3550 — what a restore holds on the old and the new database
/// file while it publishes.
///
/// FIELD ORDER IS RELEASE ORDER (Rust drops fields in declaration order), on
/// the success path AND on every early return or unwind, and each step of it
/// is load-bearing:
///
/// 1. `old_lock` first. Its close neither checkpoints nor deletes a sidecar
///    by name (`lock_exclusive` sets `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE`), so
///    it cannot write into the invalidated orphan or touch a `-wal` beside
///    the restored database.
/// 2. `old_file` after the connection: closing ANY descriptor on a file
///    drops every POSIX lock the process holds on it, so closing this one
///    first would release the old lock early.
/// 3. `new_lock` last, so the restored database stays held until the old
///    inode is released.
pub(super) struct HeldLocks {
    pub(super) old_lock: Option<rusqlite::Connection>,
    pub(super) old_file: Option<std::fs::File>,
    pub(super) new_lock: Option<rusqlite::Connection>,
}

/// v1.0.0 #3550 — the staged replacement, removed on every path that does
/// not publish it (an error, a refusal, an unwind). Disarmed by the publish.
///
/// The handle stays open from creation to the end of the restore: the
/// sha256 is read through it and its mode is set through it, and
/// [`StagedFile::ensure_unswapped`] proves the NAME still points at it before
/// anything is published. It is declared before [`HeldLocks`] in
/// `run_restore_with`, so it is closed only after the lock on the same inode
/// is released — closing a descriptor drops every POSIX lock the process
/// holds on that file.
pub(super) struct StagedFile {
    pub(super) path: PathBuf,
    pub(super) armed: bool,
    pub(super) file: std::fs::File,
}

impl StagedFile {
    pub(super) fn new(path: PathBuf, file: std::fs::File) -> Self {
        Self {
            path,
            armed: true,
            file,
        }
    }

    /// Refuse if the staged NAME no longer refers to the file this restore
    /// staged and verified (someone with write access to the directory
    /// swapped it between the verification and the publish).
    ///
    /// # Errors
    /// Either stat fails, or the two identities differ.
    pub(super) fn ensure_unswapped(&self) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let held = self
                .file
                .metadata()
                .with_context(|| format!("reading {}", self.path.display()))?;
            let named = std::fs::symlink_metadata(&self.path)
                .with_context(|| format!("reading {}", self.path.display()))?;
            if (held.dev(), held.ino()) != (named.dev(), named.ino()) {
                anyhow::bail!(
                    "{} is no longer the file this restore staged and verified — \
                     refusing to publish it; the live database is untouched (#3550)",
                    self.path.display()
                );
            }
        }
        Ok(())
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if self.armed {
            // Never panic in Drop; a leftover temp file is a disk-space
            // nuisance, not a correctness problem, and carries the restore
            // infix so the operator can find it.
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Best-effort removal of sidecars SQLite may leave beside the STAGED
/// file's name (a verification open of a WAL-mode snapshot). They are named
/// after the temp file, never after the target, so they cannot be replayed
/// into the restored database; this only keeps the directory tidy.
pub(super) fn remove_staged_sidecars(staged: &Path) {
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let _ = std::fs::remove_file(sidecar_path(staged, suffix));
    }
}

/// SHA-256 of an open file, read from its start, lowercase hex.
pub(super) fn sha256_hex(mut f: &std::fs::File) -> Result<String> {
    use sha2::Digest;
    use std::io::{Read, Seek};
    let mut hasher = sha2::Sha256::new();
    f.rewind()?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// `#10521` Phase 2 — SHA-384 of an open file, read from its start, lowercase
/// hex (96 hex chars, CNSA 2.0 digest).
pub(super) fn sha384_hex(mut f: &std::fs::File) -> Result<String> {
    use sha2::Digest;
    use std::io::{Read, Seek};
    let mut hasher = sha2::Sha384::new();
    f.rewind()?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// v1.0.0 #3550 — how the snapshot being restored was chosen, reported as
/// `selected_by` under `--json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SnapshotSelection {
    /// `--from` named the snapshot file, or `--snapshot` named it inside the
    /// `--from` directory.
    Explicit,
    /// v1.0.0 #3199 — `--latest`: the newest backup by the creation time its
    /// operator-signed manifest records. (#3550's `mtime` pick is gone:
    /// anyone who can write the directory controls a modification time.)
    Latest,
}

impl SnapshotSelection {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::Latest => "latest",
        }
    }
}

/// The snapshot a restore will read, its manifest, and how it was chosen.
pub(super) struct SelectedSnapshot {
    pub(super) snapshot: PathBuf,
    pub(super) manifest: PathBuf,
    pub(super) selected_by: SnapshotSelection,
}

/// v1.0.0 #3550 — the posture inputs `restore` enforces, resolved once by
/// [`run_restore`] and passed down so tests can drive both postures without
/// mutating the process environment.
#[derive(Debug, Clone, Copy)]
pub(super) struct RestorePolicy {
    /// `AI_MEMORY_SECURITY_PROFILE=asi-hard`: a directory fsync that fails
    /// is a refusal (before the publish) or a non-zero exit (after it), and
    /// `--skip-verify` / `--allow-unsigned-manifest` are refused (#3199).
    pub(super) asi_hard: bool,
    /// v1.0.0 #3199 — the operator public key a signed manifest must verify
    /// under, resolved out of band; never a key the manifest carries.
    pub(super) anchor: Option<ed25519_dalek::VerifyingKey>,
}

/// v1.0.0 #3199 — how much the manifest vouched for the restored bytes,
/// reported as `manifest_verification` under `--json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ManifestVerification {
    /// The manifest's signature verified under the operator key.
    Signed,
    /// `--allow-unsigned-manifest`: an unverified manifest was accepted.
    UnsignedAllowed,
    /// `--skip-verify`: no manifest was read.
    Skipped,
}

impl ManifestVerification {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Signed => "signed",
            Self::UnsignedAllowed => "unsigned_allowed",
            Self::Skipped => "skipped",
        }
    }
}

/// v1.0.0 #3199 — the manifest values the restore checks run on. For a
/// signed manifest they come ONLY from the verified payload.
pub(super) struct ManifestFacts {
    pub(super) sha256: String,
    pub(super) sha384: Option<String>,
    pub(super) backend: Option<String>,
    pub(super) schema_version: Option<i64>,
}

pub(super) fn resolve_sqlite_store_inner(
    db_path: &Path,
    store_url_arg: Option<&str>,
    verb: &str,
    disagreement: StoreDisagreement,
    pg_alternative: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<PathBuf> {
    use crate::daemon_runtime::{SQLITE_URL_SCHEME, is_postgres_url};
    use crate::url_display::store_url_display;

    let Some(url) = unambiguous_store_url(store_url_arg, verb)? else {
        // No store URL on any channel: the configured store IS the local
        // sqlite `--db` path. Unchanged pre-#2444 behaviour.
        return Ok(db_path.to_path_buf());
    };

    if is_postgres_url(&url) {
        if let Some(alt) = pg_alternative {
            anyhow::bail!(
                "`ai-memory {verb}` operates on a local SQLite database only, but this \
                 deployment's configured store is Postgres ({}). Refusing — {alt} (#2572).",
                store_url_display(&url)
            );
        }
        anyhow::bail!(
            "`ai-memory {verb}` acts on a local SQLite database only, but this \
             deployment's configured store is Postgres ({}). Refusing — a SQLite \
             artifact would NOT contain the corpus, and a restore from it would \
             silently return nothing. Use `pg_dump` (or `pg_basebackup` + WAL \
             archiving) instead; see docs/production-deployment.md (#2444, #2490).",
            store_url_display(&url)
        );
    }

    if let Some(path) = url.strip_prefix(SQLITE_URL_SCHEME) {
        // `sqlite:///abs` → `/abs`; `sqlite://./rel` → `./rel`. Same
        // normalisation `migrate::open_store` applies, so the two agree on
        // which file a given URL names.
        let clean = path
            .strip_prefix('/')
            .map_or(path, |p| if p.starts_with('/') { p } else { path });
        if clean.is_empty() {
            anyhow::bail!(
                "store URL {SQLITE_URL_SCHEME} names no path — refusing to guess \
                 which database `{verb}` should act on (#2444)"
            );
        }
        let resolved = PathBuf::from(clean);
        if resolved != db_path {
            match disagreement {
                StoreDisagreement::RedirectWithNote => {
                    // The store URL is authoritative for `serve`
                    // (`build_store_handle` takes it over `--db`), so it is
                    // authoritative here too. Say so loudly rather than
                    // silently capturing a different file.
                    writeln!(
                        out.stderr,
                        "note: acting on the configured store {} (the --db path {} is not the store)",
                        resolved.display(),
                        db_path.display()
                    )?;
                }
                StoreDisagreement::Refuse => {
                    // #2490 — `{verb}` WRITES. Redirecting a write to a file
                    // the operator did not name is worse than refusing it.
                    anyhow::bail!(
                        "ambiguous target: the configured store is {} but --db names {}. \
                         Refusing — `ai-memory {verb}` WRITES, and an ambient \
                         AI_MEMORY_STORE_URL (the documented cron/shell posture) would \
                         otherwise redirect this write into a database you did not name \
                         on the command line. Point --db at the configured store, or \
                         unset the store URL for this invocation (#2490).",
                        resolved.display(),
                        db_path.display()
                    );
                }
            }
        }
        return Ok(resolved);
    }

    anyhow::bail!(
        "unrecognised store URL: {} (expected sqlite:///path or postgres://...). \
         Refusing to fall back to the local --db file, because that would produce \
         a snapshot of a database this deployment does not serve (#2444).",
        store_url_display(&url)
    )
}
