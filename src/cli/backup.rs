// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `cmd_backup` and `cmd_restore` migrations. See `cli::store` for the
//! design pattern.

mod manifest;
#[cfg(feature = "sal-postgres")]
mod pg_native;
mod restore_checks;
mod selection;
mod types;

pub use selection::signing_posture;
#[allow(unused_imports)]
pub(crate) use types::PG_NATIVE_BACKUP_BUILD;
pub(crate) use types::StoreDisagreement;
pub use types::{
    BackupArgs, BackupManifest, RESTORE_JSON_REQUIRES_YES, RESTORE_NON_INTERACTIVE_REQUIRES_YES,
    RestoreArgs, restore_requires_confirmation,
};

use crate::cli::CliOutput;
use crate::db;
use crate::storage::snapshot_file;
use anyhow::{Context, Result};
use selection::{
    backup_signing_key, local_signing_key, prune_old_snapshots, report_integrity_coverage,
    restore_seal_warning, select_snapshot, write_backup_pair_durably,
};
use std::path::{Path, PathBuf};
use types::{
    BACKEND_SQLITE, BACKUP_TS_FMT, BackupPolicy, HeldLocks, LockError, MOVE_ASIDE_REMEDY,
    ManifestVerification, PRE_RESTORE_INFIX, PRIVATE_FILE_MODE, PublishStep, RESTORE_TMP_INFIX,
    RestorePolicy, SQLITE_SHM_SUFFIX, SQLITE_SIDECAR_SUFFIXES, SelectedSnapshot, StagedFile,
    TARGET_APPEARED, VERB_BACKUP, VERB_RESTORE, checkpoint_before_sidecar_removal, file_mode,
    is_busy, manifest_file_name, move_orphan_sidecars_aside, path_present, publish_dir,
    remove_staged_sidecars, resolve_restore_target, set_file_mode, sha256_hex, sidecar_path,
    sync_dir,
};

/// v1.0.0 #3550 — the filesystem operations whose failure changes what the
/// restore does, behind a seam so tests can inject each failure. Production
/// uses [`RealPublishIo`], which is exactly the std call.
trait PublishIo {
    /// Unlink one live sidecar before the publish.
    fn remove_sidecar(&mut self, path: &Path) -> std::io::Result<()> {
        std::fs::remove_file(path)
    }
    /// Fsync the directory `dir`.
    fn sync_dir(&mut self, dir: &Path) -> std::io::Result<()> {
        sync_dir(dir)
    }
    /// Take and hold the exclusive lock on the staged replacement.
    fn lock_staged(
        &mut self,
        staged: &Path,
    ) -> std::result::Result<rusqlite::Connection, LockError> {
        lock_exclusive(staged)
    }
    /// Fold the old database's WAL into its main file under the held lock.
    fn checkpoint(&mut self, conn: &rusqlite::Connection, target: &Path) -> Result<()> {
        checkpoint_before_sidecar_removal(conn, target)
    }
    /// Publish into an empty target without replacing anything.
    fn hard_link(&mut self, staged: &Path, target: &Path) -> std::io::Result<()> {
        std::fs::hard_link(staged, target)
    }
    /// Observation point: `step` has just been reached.
    fn at(&mut self, _step: PublishStep, _target: &Path) {}
}

/// The production [`PublishIo`]: no hooks, real syscalls.
struct RealPublishIo;

impl PublishIo for RealPublishIo {}

/// v1.0.0 #3550 — remove the live `-wal` / `-shm` / `-journal` BEFORE the
/// replacement is published, and REFUSE the publish if any of them cannot be
/// removed.
///
/// Before #3550 this ran after the rename and only warned on failure, so for
/// the whole window between the two a daemon starting on the new file would
/// replay the old database's WAL into it — and on an unlink failure it did so
/// indefinitely. Nothing is lost by removing them first: the caller has
/// already checkpointed the old database under its exclusive lock (so the
/// `-wal` holds no frames the main file lacks) and copied the whole set
/// aside, and the `-shm` is a rebuildable index.
///
/// # Errors
/// A sidecar could not be removed, or something is still there afterwards.
fn clear_live_sidecars(target_db: &Path, io: &mut dyn PublishIo) -> Result<()> {
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let live_sidecar = sidecar_path(target_db, suffix);
        if !path_present(&live_sidecar) {
            continue;
        }
        io.remove_sidecar(&live_sidecar).with_context(|| {
            format!(
                "could not remove the SQLite sidecar {} — refusing to publish the \
                 restore: a leftover sidecar beside the restored database would replay \
                 the old database's frames into it. Nothing was published: the \
                 previous database is still in place (its rollback copy was taken \
                 first). Remove the sidecar and re-run (#3550)",
                live_sidecar.display()
            )
        })?;
        if path_present(&live_sidecar) {
            anyhow::bail!(
                "the SQLite sidecar {} is still present after it was removed — refusing \
                 to publish the restore; nothing was published (#3550)",
                live_sidecar.display()
            );
        }
    }
    Ok(())
}

/// v1.0.0 #3550 — publish into an EMPTY target without being able to
/// replace anything (5-agent vote, Q2): a hard link fails with
/// `AlreadyExists` instead of clobbering a database that something created
/// after the restore looked. The staged file is already locked, so the
/// published file is held the instant it appears; the staging name is then
/// removed. There is deliberately no fallback to `rename`.
///
/// # Errors
/// A database appeared at the target, or the link cannot be made.
fn publish_without_replacing(
    staged: &Path,
    target_db: &Path,
    snapshot: &Path,
    io: &mut dyn PublishIo,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    match io.hard_link(staged, target_db) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            anyhow::bail!("{}: {TARGET_APPEARED} (#3550)", target_db.display())
        }
        Err(e) => anyhow::bail!(
            "could not publish the restore into {} without replacing anything ({e}); \
             restore does not fall back to a rename there, because a database created \
             meanwhile would be silently replaced. If this filesystem has no hard links, \
             stop every daemon/MCP server on this database and copy the verified snapshot \
             into place yourself: cp {} {} (#3550)",
            target_db.display(),
            snapshot.display(),
            target_db.display()
        ),
    }
    if let Err(e) = std::fs::remove_file(staged) {
        writeln!(
            out.stderr,
            "warning: published {} but could not remove the staging name {} ({e}); it is a \
             second name for the restored database — delete it before starting a daemon \
             (#3550)",
            target_db.display(),
            staged.display()
        )?;
    }
    Ok(())
}

/// v1.0.0 #3131 — refuse the restore while anything still holds the target
/// database open.
///
/// This deployment model has no daemon pidfile or lockfile — `cli::doctor`
/// says so in as many words ("the CLI process is *not* the running daemon")
/// — so the authoritative liveness signal is SQLite's own locking. Opening
/// the target read-write (never CREATE) under `locking_mode = EXCLUSIVE`
/// and starting a transaction takes the exclusive database/shm lock, which
/// answers `SQLITE_BUSY` / `SQLITE_LOCKED` while ANY other connection —
/// daemon, MCP server, curator, a second CLI — has the file open. The
/// transaction is rolled back, so the probe writes nothing of its own.
///
/// v1.0.0 #3550 — on success the probe's connection is RETURNED instead of
/// dropped: it keeps holding the exclusive lock, and the caller holds it
/// through the aside copy and the publish, so a writer that starts
/// mid-restore is refused by SQLite instead of writing into the file being
/// copied and replaced. `None` means there is no database at the target.
///
/// v1.0.0 #3550 — a lock that cannot be taken for ANY reason now refuses
/// (5-agent vote, Q3). The #3131 contract warned and proceeded when the
/// target could not be opened read-write or the probe was inconclusive, on
/// the reasoning that nothing can be using a file nothing can open. Both
/// halves of that are false: a SQLCipher database opened without its key
/// reads as "not a database" while a daemon holding the key writes to it,
/// and a file owned by a service user cannot be opened read-write by an
/// operator who can still unlink its `-wal` and rename over it. The
/// disaster-recovery path is [`MOVE_ASIDE_REMEDY`].
///
/// # Errors
/// The target is open in another connection, or its lock cannot be taken.
fn refuse_if_target_in_use(target_db: &Path) -> Result<Option<rusqlite::Connection>> {
    if !path_present(target_db) {
        return Ok(None);
    }
    match lock_exclusive(target_db) {
        Ok(conn) => {
            // #2445 — this raw open is off `db::open` on purpose (a
            // liveness probe must not run the bootstrap/ladder against
            // the live file). Guard the schema-downgrade check immediately
            // after the exclusive lock is held so the bypass is not a
            // silent #2488.
            crate::storage::assert_schema_not_ahead(&conn, &target_db.display().to_string())?;
            Ok(Some(conn))
        }
        Err(LockError::Busy(e)) => anyhow::bail!(
            "{} is open in another process — refusing to restore over a live \
             database (a daemon / MCP server writing into the file being replaced \
             produces mixed pages plus an orphaned WAL). Stop it and re-run. \
             (#3131: {e})",
            target_db.display()
        ),
        Err(LockError::Open(e)) => anyhow::bail!(
            "cannot open {} read-write to lock it ({e}) — refusing to restore: without \
             the lock restore cannot tell a database nobody can use from one another \
             user's daemon is writing. Run restore as the database's owner, or, {MOVE_ASIDE_REMEDY} \
             (#3550)",
            target_db.display()
        ),
        Err(LockError::Probe(e)) => anyhow::bail!(
            "cannot take SQLite's lock on {} ({e}) — refusing to restore: an unreadable \
             file may be a damaged database or one opened without its encryption key \
             while a daemon holding the key writes to it. Supply the passphrase if it is \
             encrypted, or, {MOVE_ASIDE_REMEDY} (#3550)",
            target_db.display()
        ),
    }
}

/// Open `path` read-write (never CREATE), and take and KEEP SQLite's
/// exclusive lock on it: `locking_mode = EXCLUSIVE` before the first access,
/// then `BEGIN EXCLUSIVE; ROLLBACK;`. The transaction writes nothing, and in
/// exclusive locking mode the lock is retained until the connection closes,
/// so the returned connection IS the lock. Any other opener meanwhile gets
/// `SQLITE_BUSY` before it can read a page or create a sidecar.
///
/// This is the one raw (off-`db::open`) connection site in this module; the
/// target probe and the staged-file lock both go through it.
fn lock_exclusive(path: &Path) -> std::result::Result<rusqlite::Connection, LockError> {
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
        | rusqlite::OpenFlags::SQLITE_OPEN_URI
        | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = rusqlite::Connection::open_with_flags(path, flags)
        .map_err(|e| LockError::Open(e.to_string()))?;
    // Answer immediately rather than queueing behind a live writer. A
    // failure to set it only means the probe below may wait; it is not a
    // reason to stop.
    let _ = conn.busy_timeout(std::time::Duration::from_millis(0));
    // v1.0.0 #3550 — a SQLCipher database must be keyed before its pages can
    // be read, or the lock below could never be taken and held (the probe
    // would read as inconclusive on every encrypted deployment).
    crate::storage::connection::apply_sqlcipher_key(&conn)
        .map_err(|e| LockError::Probe(format!("{e:#}")))?;
    // A lock connection writes nothing, so its close has nothing to
    // checkpoint — and a close-time checkpoint plus the by-name `-wal` delete
    // that follows it are exactly what must not happen here: into the
    // orphaned old inode (undoing `poison_orphaned_inode`), or to a `-wal`
    // that by then belongs to another connection. SQLite already skips both
    // once the path points at a different inode (`databaseIsUnmoved`); this
    // makes the guarantee unconditional instead of platform-dependent.
    conn.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
        true,
    )
    .map_err(|e| LockError::Probe(e.to_string()))?;
    conn.pragma_update(None, "locking_mode", "exclusive")
        .and_then(|()| conn.execute_batch("BEGIN EXCLUSIVE; ROLLBACK;"))
        .map_err(|e| {
            if is_busy(&e) {
                LockError::Busy(e.to_string())
            } else {
                LockError::Probe(e.to_string())
            }
        })?;
    Ok(conn)
}

/// Test helper: [`stage_snapshot`] then [`verify_staged_integrity`] — the
/// production sequence runs the manifest and schema checks between the two.
#[cfg(test)]
fn stage_and_verify(
    snapshot: &Path,
    staged: &Path,
    out: &mut CliOutput<'_>,
    json_out: bool,
) -> Result<()> {
    stage_snapshot(snapshot, staged)?;
    verify_staged_integrity(staged, out, json_out)
}

/// v1.0.0 #3550 — copy `src` into a file that did NOT exist at `dest`, then
/// fsync it through the same handle, and hand that handle back.
///
/// `create_new` (O_CREAT|O_EXCL) refuses a pre-existing file AND a symlink
/// planted at the predictable name — `std::fs::copy` would truncate the
/// first and write through the second. The file starts owner-only and is
/// widened to `mode`, if given, through the handle before the fsync.
///
/// # Errors
/// `dest` exists, or the copy, the chmod or the fsync fails.
fn copy_into_new_file(
    src: &mut impl std::io::Read,
    dest: &Path,
    mode: Option<u32>,
) -> Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, PRIVATE_FILE_MODE);
    let mut file = options
        .open(dest)
        .with_context(|| format!("creating {}", dest.display()))?;
    let written = std::io::copy(src, &mut file)
        .with_context(|| format!("writing {}", dest.display()))
        .and_then(|_| match mode {
            Some(mode) => set_file_mode(&file, mode)
                .with_context(|| format!("setting the permissions of {}", dest.display())),
            None => Ok(()),
        })
        .and_then(|()| {
            file.sync_all()
                .with_context(|| format!("fsyncing {}", dest.display()))
        });
    match written {
        Ok(()) => Ok(file),
        Err(e) => {
            // This call created the file, so a partial one is ours to remove.
            drop(file);
            let _ = std::fs::remove_file(dest);
            Err(e)
        }
    }
}

/// v1.0.0 #3131/#3550 — copy the snapshot to the staging path beside the
/// target and make it durable. Durability BEFORE verification: a check that
/// passes on page-cached bytes proves nothing about what survives a power
/// cut. Returns the staged file's handle, which the caller keeps open so the
/// file it verifies is provably the file it publishes.
///
/// # Errors
/// The snapshot cannot be read, the staged file cannot be created
/// (including because something already sits at its name), written or
/// fsynced, or a SQLite sidecar already sits beside its name — a planted
/// `-wal` or `-journal` there would be read into the verification (or rolled
/// into the file by the lock) without being part of what is published.
fn stage_snapshot(snapshot: &Path, staged: &Path) -> Result<std::fs::File> {
    let mut src = std::fs::File::open(snapshot)
        .with_context(|| format!("opening snapshot {}", snapshot.display()))?;
    let file = copy_into_new_file(&mut src, staged, None).with_context(|| {
        format!(
            "staging the restore at {} (the live database is untouched)",
            staged.display()
        )
    })?;
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let planted = sidecar_path(staged, suffix);
        if path_present(&planted) {
            drop(file);
            let _ = std::fs::remove_file(staged);
            anyhow::bail!(
                "{} already exists beside the staged restore — refusing to verify or \
                 publish through a sidecar restore did not create. The live database is \
                 untouched (#3550)",
                planted.display()
            );
        }
    }
    Ok(file)
}

/// v1.0.0 #3131 — REFUSE the staged replacement unless the whole file
/// verifies.
///
/// `staged` lives in the same directory as the target, so the caller's
/// `rename` is an atomic, same-filesystem swap. A partial copy (ENOSPC, an
/// interrupt) or a structurally damaged snapshot therefore fails HERE, while
/// the operator's original is still the file at the target path — the live
/// corpus is never the thing left truncated.
///
/// v1.0.0 #3508/#3510 — the verdict comes from
/// [`crate::storage::sqlite_integrity::check`], the ONE implementation of the
/// whole-database check: `PRAGMA integrity_check` answering `ok` stopped
/// meaning "every page was examined" the moment a root-less schema object
/// (the v98 `inbox_namespace_aliases` VIEW, `memories_fts`) could head the
/// schema hash, and the shared helper re-asserts the page accounting SQLite
/// then skips. Which control carried the verdict is PRINTED rather than
/// logged: the #3508 residual was a `tracing::warn!` no CLI surface could
/// see, and a disaster-recovery gate that cannot say what it checked is not
/// a gate an operator can rely on.
///
/// # Errors
/// The staged file cannot be opened, it fails the integrity verdict, or this
/// build cannot COMPLETE the check (no `dbstat`, an unreadable auto-vacuum
/// geometry) — in which case it refuses rather than publishing a replacement
/// it could not verify.
fn verify_staged_integrity(staged: &Path, out: &mut CliOutput<'_>, json_out: bool) -> Result<()> {
    let probe = db::open_read_only(staged).with_context(|| {
        format!(
            "the staged restore {} is not a readable SQLite database — refusing to \
             publish it over the live corpus (#3131)",
            staged.display()
        )
    })?;
    let soundness = crate::storage::sqlite_integrity::check(&probe).with_context(|| {
        format!(
            "running the whole-database integrity check (PRAGMA integrity_check \
             plus the #3508 page accounting) on the staged restore {} — refusing \
             to publish a replacement this build cannot verify (#3131/#3510)",
            staged.display()
        )
    })?;
    match soundness {
        crate::storage::sqlite_integrity::Soundness::Unsound(reason) => anyhow::bail!(
            "the staged restore {} {reason} — refusing to publish it; the live \
             database is untouched (#3131)",
            staged.display()
        ),
        crate::storage::sqlite_integrity::Soundness::Sound(coverage) => {
            report_integrity_coverage(staged, coverage, out, json_out)
        }
    }
}

/// `backup` / `restore` entry point — the #2444 read-verb disposition.
fn resolve_sqlite_source(
    db_path: &Path,
    store_url_arg: Option<&str>,
    verb: &str,
    out: &mut CliOutput<'_>,
) -> Result<PathBuf> {
    resolve_sqlite_store(
        db_path,
        store_url_arg,
        verb,
        StoreDisagreement::RedirectWithNote,
        None,
        out,
    )
}

/// v1.0.0 #2572 — HTTP-daemon remedy hint threaded into the Postgres refusal
/// for the class-(a) CLI write/read verbs (see [`refuse_pg_store`]).
pub(crate) const PG_CLI_ALTERNATIVE: &str = "the local SQLite CLI cannot reach a \
    Postgres store — a write would land in a throwaway SQLite file the Postgres \
    deployment never reads (reported as success while the data is silently LOST), \
    and a read would return an empty conjured database. Route this operation \
    through the HTTP daemon (`ai-memory serve`) or MCP-over-HTTP instead; see \
    docs/production-deployment.md";

/// v1.0.0 #2572 — the shared Postgres-refusal funnel for the class-(a) CLI
/// verbs (`store` / `link` / `update` / `promote` / `forget` / `delete` / `gc`
/// / `archive` / `consolidate` / `namespace` / `reown` / `share` / `offload` /
/// `reflect` / `atomise` / `reembed` / `mine` / `sync` / `calibrate confidence`).
///
/// Each of those verbs opens the local SQLite `--db` directly; on a
/// Postgres-served deployment (`AI_MEMORY_STORE_URL=postgres://…`, the #1927
/// non-argv channel, or `--store-url`) that write phantom-lands in a throwaway
/// SQLite file the served store never reads — reporting success while the data
/// is LOST (the exact #2490 class PR #2568 closed for the durability verbs).
/// This gate resolves the configured store BEFORE `db::open` and REFUSES a
/// Postgres URL (5-agent vote `4d3ea1c5`, UNANIMOUS REFUSE). The Route-through-
/// SAL capability is deferred to #2772.
///
/// Returns the resolved local SQLite path (byte-identical to `db_path` in every
/// `Ok` case) so the caller opens exactly what it would have, or the typed
/// Postgres / ambiguous-store refusal. `store_url_arg` is `None` because no
/// class-(a) verb carries a `--store-url` flag; the env channels
/// (`AI_MEMORY_STORE_URL_FILE` > `AI_MEMORY_STORE_URL`) are still consulted.
///
/// # Errors
///
/// Refuses on a Postgres store URL, an unrecognised scheme, an argv/env
/// store-URL disagreement, an empty `sqlite://` path, or a `sqlite://` path that
/// disagrees with `--db` (WRITE disposition — never a silent redirect).
pub(crate) fn refuse_pg_store(
    db_path: &Path,
    verb: &str,
    out: &mut CliOutput<'_>,
) -> Result<PathBuf> {
    resolve_sqlite_store(
        db_path,
        None,
        verb,
        StoreDisagreement::Refuse,
        Some(PG_CLI_ALTERNATIVE),
        out,
    )
}

/// v1.0.0 #2490 — the shared store-resolution gate, reused verbatim by
/// `export` / `export --full` / `import` so the refusal SET cannot drift
/// between the durability verbs.
///
/// # Errors
///
/// Refuses (never falls back to `--db`) on: a Postgres store URL, an
/// unrecognised scheme, an argv/env store-URL disagreement, an empty
/// `sqlite://` path, and — under [`StoreDisagreement::Refuse`] — a
/// `sqlite://` path that disagrees with `--db`.
///
/// v1.0.0 #2572 — `pg_alternative` names the store-appropriate remedy in the
/// Postgres-refusal message. `None` (backup / restore / export / import) keeps
/// the #2444/#2490 pg-native-dump guidance verbatim; `Some(hint)` (the class-(a)
/// CLI write/read verbs) points the operator at the HTTP daemon instead, since a
/// local-SQLite write cannot reach a Postgres store.
pub(crate) fn resolve_sqlite_store(
    db_path: &Path,
    store_url_arg: Option<&str>,
    verb: &str,
    disagreement: StoreDisagreement,
    pg_alternative: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<PathBuf> {
    types::resolve_sqlite_store_inner(
        db_path,
        store_url_arg,
        verb,
        disagreement,
        pg_alternative,
        out,
    )
}

/// `backup` handler.
pub fn run_backup(
    db_path: &Path,
    args: &BackupArgs,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let policy = BackupPolicy {
        asi_hard: crate::security_profile::is_asi_hard(),
        signer: local_signing_key(),
        anchor: crate::governance::rules_store::resolve_operator_pubkey(),
        sync_dir,
        remove_file: |path| std::fs::remove_file(path),
    };
    run_backup_with(db_path, args, json_out, out, &policy)
}

/// [`run_backup`] with the posture and keys injected.
fn run_backup_with(
    db_path: &Path,
    args: &BackupArgs,
    json_out: bool,
    out: &mut CliOutput<'_>,
    policy: &BackupPolicy,
) -> Result<()> {
    // v1.0.0 #10021 — a Postgres store gets the PostgreSQL-native backup
    // (3-agent vote 71472661 option 2); the SQLite refusal below stays for
    // `export` / `import`.
    #[cfg(feature = "sal-postgres")]
    {
        if let Some(url) = pg_native::configured_pg_url(args.store_url.as_deref(), VERB_BACKUP)? {
            return pg_native::run_pg_backup(&url, args, json_out, out, policy);
        }
    }
    // #2444 — resolve (and where necessary REFUSE) the configured store BEFORE
    // anything is created on disk. A backup that cannot capture the configured
    // store must ERROR, never produce an artifact.
    let source_db = resolve_sqlite_source(db_path, args.store_url.as_deref(), VERB_BACKUP, out)?;
    // #2444 — `db::open` CREATES the file when absent (src/storage/connection.rs)
    // and then runs the bootstrap schema + the whole migration ladder on it, so
    // the created file is NOT distinguishable from a real database by any
    // schema probe. The only honest discriminator is that it did not exist, so
    // check that before the open can bring it into being.
    if !source_db.exists() {
        anyhow::bail!(
            "no SQLite database at {} — refusing to create one and snapshot it. \
             A backup of a database that does not exist would produce an empty \
             artifact carrying a VALID checksum, and the DR restore from it \
             would silently return nothing (#2444).",
            source_db.display()
        );
    }
    // v1.0.0 #3199 — decided before anything is created, so an asi-hard
    // refusal leaves no artifact behind.
    let signing_key = backup_signing_key(policy, out)?;
    std::fs::create_dir_all(&args.to)
        .with_context(|| format!("creating backup dir {}", args.to.display()))?;
    // SQLite VACUUM INTO is hot-backup-safe and produces a defragmented
    // file. Equivalent to `sqlite3 source '.backup dest'` in effect but
    // runs in-process via our existing connection.
    // v1.0.0 #4207 — a backup only COPIES data out and must never change the
    // database it copies, so the source is ALWAYS opened through the unmigrated
    // egress funnel (#2445): no bootstrap DDL, no migration ladder, no
    // pre-migration snapshot, no lineage-watermark write, no rollback-evidence
    // append. Through the migrating `db::open` the hourly `ai-memory-backup`
    // timer — which runs whatever binary is on disk — would upgrade a live
    // primary under a still-running OLDER daemon, the exact schema-ahead state
    // the downgrade guard exists to refuse. This funnel is also the path the
    // schema-ahead (#2445) and zeroed-stamp (#2564) refusals of `db::open`
    // needed as a fallback: `VACUUM INTO` copies bytes it does not have to
    // understand, so one opener now serves every posture. The manifest below
    // still records the OBSERVED schema version. `open_read_only` cannot serve
    // this path — `PRAGMA query_only = ON` refuses `VACUUM INTO` (verified).
    let conn =
        db::open_unmigrated(&source_db).context("opening source DB for backup (unmigrated)")?;
    // #2444 — provenance recorded INTO the manifest so the artifact is
    // self-describing: which backend produced it, which migration ladder it is
    // on, and how many memories it actually contains.
    let memory_count: i64 = conn
        .query_row(
            crate::storage::index_coverage::SQL_TOTAL_MEMORIES,
            [],
            |r| r.get(0),
        )
        .context("counting memories in the source DB")?;
    // v1.0.0 #4323 — read the stamp through the tri-state probe, never a bare
    // `SELECT … FROM schema_version`. A populated store whose relation was
    // DROPPED (not merely emptied) is exactly the #2564 incident whose refusal
    // tells the operator to back up first; the bare query failed with
    // `no such table` there and produced no snapshot. The manifest records the
    // DIAGNOSTIC reading (`version()`): an absent or destroyed stamp lands as
    // an explicit 0 (or its raw negative value), the same value the
    // `DELETE FROM schema_version` shape always recorded.
    let schema_version: i64 = crate::storage::probe_schema_stamp(&conn)
        .context("reading the source DB schema version")?
        .version();
    let ts = chrono::Utc::now().format(BACKUP_TS_FMT).to_string();
    let snapshot_name = format!("ai-memory-{ts}.db");
    let snapshot_path = args.to.join(&snapshot_name);
    let manifest_path = args.to.join(manifest_file_name(&format!("ai-memory-{ts}")));
    // v1.0.0 #8950 — nothing at either name is followed or replaced: an
    // `exists()` check is false for a DANGLING symlink, which `VACUUM INTO`
    // then wrote through, and the manifest rename replaced a planted link.
    // Both names are refused up front (`symlink_metadata`), the snapshot is
    // written into a private staging directory and published by a link that
    // fails on any entry; size, hash and fsync come from the staged handle.
    snapshot_file::refuse_occupied(&manifest_path, "manifest")?;
    let stage = snapshot_file::stage_beside(&snapshot_path, "snapshot")?;
    conn.execute(
        "VACUUM INTO ?1",
        rusqlite::params![stage.path().to_string_lossy()],
    )
    .context("VACUUM INTO failed")?;
    drop(conn);
    stage.verify_identity()?;

    let bytes = stage.file().metadata()?.len();
    let sha = sha256_hex(stage.file())?;

    let created_at = chrono::Utc::now().to_rfc3339();
    let mut manifest = BackupManifest {
        snapshot: snapshot_name.clone(),
        sha256: sha.clone(),
        bytes,
        source_db: source_db.to_string_lossy().into_owned(),
        version: crate::PKG_VERSION.to_string(),
        created_at: created_at.clone(),
        backend: Some(BACKEND_SQLITE.to_string()),
        schema_version: Some(schema_version),
        memory_count: Some(memory_count),
        manifest_version: None,
        signed_payload: None,
        signature: None,
        signer: None,
    };
    // v1.0.0 #3199 — sign every field restore decides on, the file name
    // included. The plain fields above stay for readers and old tools; a
    // restore of a signed manifest never consults them.
    if let Some(key) = signing_key {
        let payload = manifest::SignedPayload {
            dst: manifest::MANIFEST_DOMAIN.to_string(),
            v: manifest::PAYLOAD_VERSION,
            snapshot: snapshot_name.clone(),
            sha256: sha.clone(),
            bytes,
            source_db: manifest.source_db.clone(),
            version: manifest.version.clone(),
            created_at,
            backend: BACKEND_SQLITE.to_string(),
            schema_version,
            memory_count,
        };
        manifest::sign_into(&mut manifest, &payload, key)?;
    }
    // v1.0.0 #3605 — the new pair has to be durable before anything older is
    // rotated away. Each fsync that fails is reported (`durable: false`),
    // rotation is then skipped, and under asi-hard the command exits non-zero
    // once the output is written.
    let manifest_text = serde_json::to_string_pretty(&manifest)?;
    let durability_failures =
        write_backup_pair_durably(stage, &manifest_path, &manifest_text, policy.sync_dir)?;
    let durable = durability_failures.is_empty();
    if !durable {
        writeln!(
            out.stderr,
            "WARNING: the backup was written but is NOT durable ({}); after a power loss it \
             may be missing or incomplete. Older backups were NOT rotated (#3605)",
            durability_failures.join("; ")
        )?;
    }

    // v1.0.0 #3604 — rotation by the SIGNED creation time, only after a
    // durable pair, never deleting a backup it cannot verify.
    let rotation = if durable && args.keep > 0 {
        Some(prune_old_snapshots(
            &args.to,
            args.keep,
            policy.anchor.as_ref(),
            policy.remove_file,
            out,
        )?)
    } else {
        None
    };

    restore_checks::emit_backup_report(
        out,
        json_out,
        &source_db,
        &snapshot_path,
        &manifest_path,
        &manifest,
        &sha,
        bytes,
        memory_count,
        durable,
        rotation.as_ref(),
        policy.asi_hard,
    )
}

/// v1.0.0 #3199 — the forensic-audit `kind` of a restore that no verified
/// manifest vouched for (`--skip-verify`, `--allow-unsigned-manifest`).
const RESTORE_UNVERIFIED_AUDIT_KIND: &str = "backup_restore_unverified";

/// v1.0.0 #3199 — WARN on stderr and record a forensic audit row for a
/// restore that no verified manifest vouches for. The audit row goes to the
/// off-database forensic JSONL, which survives the file swap; when that sink
/// is not configured the `--json` envelope says so.
fn note_unverified_restore(
    out: &mut CliOutput<'_>,
    snapshot: &Path,
    target: &Path,
    outcome: ManifestVerification,
    detail: &'static str,
) -> Result<()> {
    writeln!(
        out.stderr,
        "WARNING: restoring {} over {} WITHOUT a verified manifest ({detail}). Nothing \
         vouches for these bytes beyond the structural and integrity checks (#3199)",
        snapshot.display(),
        target.display()
    )?;
    let caller = crate::identity::resolve_agent_id(None, None)
        .unwrap_or_else(|_| crate::identity::sentinels::ANONYMOUS_INVALID.to_string());
    // #3647 — restore evidence is an integrity row: written whenever the
    // forensic sink is up, independent of the governance decision-row gate.
    crate::governance::audit::record_integrity(
        crate::governance::audit::IntegrityRow::RestoreUnverified {
            actor: &caller,
            kind: RESTORE_UNVERIFIED_AUDIT_KIND,
            outcome: outcome.as_str(),
            detail,
            snapshot,
            target,
        },
    );
    Ok(())
}

/// `restore` handler.
pub fn run_restore(
    db_path: &Path,
    args: &RestoreArgs,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let policy = RestorePolicy {
        asi_hard: crate::security_profile::is_asi_hard(),
        anchor: crate::governance::rules_store::resolve_operator_pubkey(),
    };
    run_restore_with(db_path, args, json_out, out, policy, &mut RealPublishIo)
}

/// [`run_restore`] with the posture and the publish I/O injected.
#[allow(clippy::too_many_lines)]
fn run_restore_with(
    db_path: &Path,
    args: &RestoreArgs,
    json_out: bool,
    out: &mut CliOutput<'_>,
    policy: RestorePolicy,
    io: &mut dyn PublishIo,
) -> Result<()> {
    restore_checks::enforce_asi_hard_restore_policy(policy, args)?;
    // v1.0.0 #10021 — a Postgres store is restored from a PostgreSQL-native
    // backup only: signature and digests verified first, an empty target, one
    // transaction.
    #[cfg(feature = "sal-postgres")]
    {
        if let Some(url) = pg_native::configured_pg_url(args.store_url.as_deref(), VERB_RESTORE)? {
            return pg_native::run_pg_restore(&url, args, json_out, out, policy);
        }
    }
    // #2444 — a restore onto a Postgres-backed deployment would copy a SQLite
    // snapshot to a placeholder path, print "Restored", and exit 0 while the
    // real corpus was never touched. That is the false-assurance half of the
    // same defect, and it lands at the exact moment it cannot be fixed.
    let target_db = resolve_sqlite_source(db_path, args.store_url.as_deref(), VERB_RESTORE, out)?;
    let target_db = resolve_restore_target(target_db, out, json_out)?;
    let SelectedSnapshot {
        snapshot: snapshot_path,
        manifest: manifest_path,
        selected_by,
    } = select_snapshot(
        &args.from,
        args.snapshot.as_deref(),
        args.latest,
        policy,
        out,
    )?;

    if !snapshot_path.exists() {
        anyhow::bail!("snapshot {} does not exist", snapshot_path.display());
    }

    // v1.0.0 #3199 — what the manifest proves, decided before any byte is
    // copied. A signed manifest is verified against the operator key and the
    // checks below then read ONLY its verified payload.
    //
    // Manifest pre-checks that need no bytes: cross-backend and
    // forward-schema. The sha256 itself is checked on the STAGED copy below.
    let (manifest, verification) = if args.skip_verify {
        note_unverified_restore(
            out,
            &snapshot_path,
            &target_db,
            ManifestVerification::Skipped,
            "--skip-verify: no manifest was read",
        )?;
        (None, ManifestVerification::Skipped)
    } else {
        let (manifest, verification, unverified_detail) = restore_checks::read_and_verify_manifest(
            &manifest_path,
            &snapshot_path,
            policy.anchor.as_ref(),
            args.allow_unsigned_manifest,
        )?;
        if let Some(detail) = unverified_detail {
            note_unverified_restore(
                out,
                &snapshot_path,
                &target_db,
                ManifestVerification::UnsignedAllowed,
                detail,
            )?;
        }
        restore_checks::validate_manifest_metadata(&manifest, &snapshot_path)?;
        (Some(manifest), verification)
    };

    let needs_confirmation = restore_checks::preflight_restore_confirmation(args, json_out)?;

    // v1.0.0 #3131 — STAGE, then VERIFY WHAT WILL BE PUBLISHED. The
    // replacement is copied to a new file in the SAME directory (so the
    // publish is an atomic, same-filesystem rename) and fsynced.
    //
    // v1.0.0 #3550 — every check below reads the STAGED copy, not the
    // snapshot. Before, the sha256 and the structural probes read the
    // snapshot, and the bytes were copied later — after a confirmation prompt
    // that can wait indefinitely — so a snapshot swapped in that window was
    // published unverified.
    let ts = chrono::Utc::now().format(BACKUP_TS_FMT).to_string();
    let staged_path = sidecar_path(&target_db, &format!(".{RESTORE_TMP_INFIX}-{ts}"));
    let staged_file = stage_snapshot(&snapshot_path, &staged_path)?;
    let mut staged = StagedFile::new(staged_path.clone(), staged_file);

    if let Some(manifest) = manifest.as_ref() {
        let observed = sha256_hex(&staged.file)
            .with_context(|| format!("hashing the staged restore {}", staged_path.display()))?;
        if observed != manifest.sha256 {
            anyhow::bail!(
                "sha256 mismatch — manifest says {}, snapshot is {}",
                manifest.sha256,
                observed
            );
        }
    }

    // #2444 — STRUCTURAL validation before the live database is touched. The
    // sha256 above proves only that the bytes match the manifest WE wrote over
    // whatever `VACUUM INTO` produced (and `--skip-verify` proves nothing at
    // all), so a truncated / foreign / non-SQLite file passes it. Probe the
    // staged copy read-only: if it is not an ai-memory database this query
    // fails, and we refuse BEFORE the operator's live corpus is touched.
    //
    // v1.0.0 #3553 — two refusal arms, both fail-closed. The read-only funnel
    // mirrors the resolved `PRAGMA synchronous`, and SQLite reads the schema
    // to apply it, so a file that is not SQLite AT ALL is refused by the open
    // itself (`not a readable SQLite database`); a SQLite file with no
    // `memories` table is refused by the query (`not an ai-memory database`).
    let attest_verdict =
        restore_checks::probe_staged_snapshot(&staged_path, &snapshot_path, &target_db)?;

    // #3508/#3510 — the whole-database integrity verdict (PRAGMA
    // integrity_check plus the page census that pragma skips on this schema).
    verify_staged_integrity(&staged_path, out, json_out)?;
    remove_staged_sidecars(&staged_path);
    // The checks above opened the staged file BY NAME; prove the name still
    // points at the file that was hashed.
    staged.ensure_unswapped()?;
    io.at(PublishStep::Staged, &target_db);

    if needs_confirmation
        && !restore_checks::prompt_restore_confirmation(out, &target_db, &snapshot_path)?
    {
        return Ok(());
    }

    // v1.0.0 #3131 — LIVENESS. The probe opens the target READ_WRITE (it may
    // roll back a hot journal), so it runs ONLY after consent. A daemon / MCP
    // server holding the database open is refused.
    //
    // v1.0.0 #3550 — and the lock it takes is now HELD, through the aside
    // copy and the publish, so a writer that starts mid-restore is refused by
    // SQLite instead of writing into the file being copied and replaced.
    // Closing ANY descriptor on a file drops every POSIX lock this process
    // holds on it, so from here until the lock is released the old database
    // is read only through `old_file`, and `old_lock` is dropped before it.
    let mut held = HeldLocks {
        old_lock: refuse_if_target_in_use(&target_db)?,
        old_file: None,
        new_lock: None,
    };
    // Whether this restore REPLACES a database (held, checkpointed, copied
    // aside, renamed over) or publishes into an empty target (nothing to
    // lock; published without replacing anything). Fixed here, before the
    // non-unix branch releases the locks.
    let replacing = held.old_lock.is_some();
    if let Some(conn) = held.old_lock.as_ref() {
        // Read-write so the orphan can be invalidated after the publish; a
        // read-only database file still gets its rollback copy.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&target_db)
            .or_else(|_| std::fs::File::open(&target_db))
            .with_context(|| {
                format!(
                    "opening {} to copy it aside — refusing to restore without a \
                     rollback copy (#3131)",
                    target_db.display()
                )
            })?;
        // v1.0.0 #3550 — a WAL that cannot be fully folded into the main file
        // under our lock is a REFUSAL (5-agent vote, Q1): its `-wal` then holds
        // committed frames the main file lacks, and nothing that runs only on
        // an error path (a copy-back) can put it back after a kill or a power
        // cut. The live database and its sidecars are untouched here.
        io.checkpoint(conn, &target_db)
            .map_err(|e| anyhow::anyhow!("{e:#} — {MOVE_ASIDE_REMEDY} (#3550)"))?;
        // The checkpointed pages must be durable BEFORE the `-wal` that also
        // holds them is removed below.
        file.sync_all().with_context(|| {
            format!(
                "fsyncing {} after its checkpoint — refusing to remove a WAL whose \
                 frames may not be durable in the database file (#3550)",
                target_db.display()
            )
        })?;
        held.old_file = Some(file);
    }
    io.at(PublishStep::Locked, &target_db);

    // v1.0.0 #3131 — REVERSIBILITY FIRST. The pre-restore safety copy is taken
    // by COPY, not by renaming the live file out of the way: a rename leaves NO
    // database at the target path for the whole window of the copy, so an
    // interrupt / ENOSPC there left the operator with a vanished corpus.
    //
    // #2444 — the `-wal` (and a `-journal`) are copied WITH it so the aside set
    // is a self-consistent database. v1.0.0 #3550 — the `-shm` is not: it is
    // an index of the `-wal` that SQLite rebuilds, and a copy can only be
    // stale.
    let aside = target_db.with_extension(format!("{PRE_RESTORE_INFIX}-{ts}.db"));
    let old_mode = match held.old_file.as_ref() {
        Some(file) => Some(
            file_mode(file)
                .with_context(|| format!("reading the permissions of {}", target_db.display()))?,
        ),
        None => None,
    };
    let rollback = if let Some(mut file) = held.old_file.as_ref() {
        std::io::Seek::rewind(&mut file)
            .with_context(|| format!("rewinding {}", target_db.display()))?;
        copy_into_new_file(&mut file, &aside, old_mode)
            .with_context(|| format!("copying the current DB aside to {}", aside.display()))?;
        for suffix in SQLITE_SIDECAR_SUFFIXES {
            if suffix == SQLITE_SHM_SUFFIX {
                continue;
            }
            let live_sidecar = sidecar_path(&target_db, suffix);
            if !path_present(&live_sidecar) {
                continue;
            }
            let mut src = std::fs::File::open(&live_sidecar).with_context(|| {
                format!(
                    "copying SQLite sidecar {} aside — the rollback copy has to be a \
                     self-consistent database (#2444)",
                    live_sidecar.display()
                )
            })?;
            copy_into_new_file(&mut src, &sidecar_path(&aside, suffix), None).with_context(
                || {
                    format!(
                        "copying SQLite sidecar {} aside — the rollback copy has to be a \
                     self-consistent database (#2444)",
                        live_sidecar.display()
                    )
                },
            )?;
        }
        if !json_out {
            writeln!(out.stdout, "Previous DB copied to {}", aside.display())?;
        }
        Some(aside.clone())
    } else {
        None
    };

    // The replacement takes the permissions of the database it replaces (the
    // staged copy was created owner-only); with no database there it stays
    // owner-only. `std::fs::copy` used to carry the SNAPSHOT's mode over, so a
    // world-writable snapshot published a world-writable corpus. Set through
    // the staged file's own handle, never by name.
    if let Some(mode) = old_mode {
        set_file_mode(&staged.file, mode)
            .with_context(|| format!("setting the permissions of {}", staged_path.display()))?;
    }

    // v1.0.0 #3550 — lock the replacement too, so the instant the rename lands
    // the new file is already held and nothing can open it mid-publish. A
    // lock that cannot be taken is a REFUSAL (5-agent vote, Q4 5/5): without
    // it, a daemon could start on the restored file before the publish ends,
    // and a `-wal` appearing beside it could no longer be told apart from a
    // stale one. Nothing destructive has happened yet — the live sidecars
    // are still in place. On non-unix the locks are released instead —
    // Windows refuses to unlink or rename over a file that is open, which
    // itself refuses a racing opener.
    #[cfg(unix)]
    {
        held.new_lock = match io.lock_staged(&staged_path) {
            Ok(conn) => Some(conn),
            Err(LockError::Open(e) | LockError::Busy(e) | LockError::Probe(e)) => anyhow::bail!(
                "could not lock the staged restore {} ({e}) — refusing to publish a \
                 replacement that another process could open mid-publish. Nothing was \
                 published: the previous database and its sidecars are untouched at {}{} \
                 (#3550)",
                staged_path.display(),
                target_db.display(),
                rollback
                    .as_ref()
                    .map(|p| format!(", and a rollback copy was taken at {}", p.display()))
                    .unwrap_or_default()
            ),
        };
    }
    #[cfg(not(unix))]
    {
        // Field order: the connection before the descriptor.
        held.old_lock = None;
        held.old_file = None;
    }
    io.at(PublishStep::AsideCopied, &target_db);

    // v1.0.0 #3550 — the old database's sidecars go BEFORE the publish, and a
    // failure to remove one is a refusal (the #3131 behaviour warned and kept
    // going, AFTER the rename). With no database at the target there is no
    // checkpoint to vouch for a leftover `-wal`, which may be the only copy
    // of committed frames: it is moved into the rollback set, never deleted.
    if replacing {
        clear_live_sidecars(&target_db, io)?;
    } else {
        move_orphan_sidecars_aside(&target_db, &aside, out, json_out)?;
    }
    io.at(PublishStep::SidecarsCleared, &target_db);

    // v1.0.0 #9082 — the restored file keeps the snapshot's bytes (#3131), so
    // its sync_seq epoch is reset at the next open: a puller's stored cursor
    // against this node must not survive a rewind of its history. Armed before
    // the publish (a refusal from here on leaves one spurious reset, never a
    // restored database under its old epoch); the directory fsync below covers
    // the sidecar's entry.
    crate::storage::sync_seq::arm_epoch_reset(&target_db).with_context(|| {
        format!(
            "arming the sync_seq epoch reset beside {} — refusing to publish a restore \
             that pullers would keep walking under the old epoch (#9082)",
            target_db.display()
        )
    })?;

    // v1.0.0 #3550 — make the unlinks and the staged directory entry durable
    // before the rename, then the rename itself after it. A lost directory
    // fsync after a power cut can bring the replaced database back, so the
    // outcome is reported (`durable_publish`) and, under asi-hard, enforced.
    let dir = publish_dir(&target_db);
    let pre_sync = io.sync_dir(dir);
    if let Err(e) = pre_sync.as_ref() {
        if policy.asi_hard {
            let left = if replacing {
                format!(
                    "the previous database is still at {}{}",
                    target_db.display(),
                    rollback
                        .as_ref()
                        .map(|p| format!(", and its rollback copy is {}", p.display()))
                        .unwrap_or_default()
                )
            } else {
                format!("there is still no database at {}", target_db.display())
            };
            anyhow::bail!(
                "could not fsync {} before publishing the restore ({e}); the asi-hard \
                 posture refuses a publish it cannot make durable. Nothing was \
                 published: {left} (#3550)",
                dir.display(),
            );
        }
        writeln!(
            out.stderr,
            "warning: could not fsync {} before publishing ({e}); continuing, but the \
             restore will be reported as not durable (#3550)",
            dir.display()
        )?;
    }
    io.at(PublishStep::PrePublishSynced, &target_db);

    staged.ensure_unswapped()?;
    if replacing {
        std::fs::rename(&staged_path, &target_db).with_context(|| {
            format!(
                "publishing the verified restore over {}",
                target_db.display()
            )
        })?;
    } else {
        publish_without_replacing(&staged_path, &target_db, &snapshot_path, io, out)?;
    }
    staged.armed = false;
    io.at(PublishStep::Published, &target_db);

    // #10087: the anchor's seal of the target becomes the verified
    // snapshot's marks (an older store restored by explicit order). On a
    // failure the old, higher seal stays and verify reports the rollback, so
    // the restore is re-run rather than trusted.
    if let Some(crate::storage::row_attest::sqlite::SnapshotVerdict::Verified(rec)) =
        attest_verdict.as_ref()
        && let Err(e) = crate::storage::row_attest::sqlite::seal_restored(&target_db, rec)
    {
        writeln!(out.stderr, "{}", restore_seal_warning(&target_db, &e))?;
    }

    let post_sync = io.sync_dir(dir);
    if let Err(e) = post_sync.as_ref() {
        writeln!(
            out.stderr,
            "warning: restored {} but could not fsync {} ({e}); after a power loss the \
             previous database may reappear in its place (#3550)",
            target_db.display(),
            dir.display()
        )?;
    }
    io.at(PublishStep::PostPublishSynced, &target_db);

    // Defence in depth: with the old sidecars removed and the new file
    // locked, nothing can have created one. If something did, say so rather
    // than hand a daemon a WAL to replay.
    let reappeared: Vec<PathBuf> = SQLITE_SIDECAR_SUFFIXES
        .iter()
        .map(|suffix| sidecar_path(&target_db, suffix))
        .filter(|p| path_present(p))
        .collect();

    // v1.0.0 #3550 — poison the orphaned old inode (see
    // `poison_orphaned_inode`) whenever the directory fsync BEFORE the rename
    // succeeded (5-agent vote, Q5). That fsync made the rollback copy's entry
    // durable, so if the rename's own entry is lost to a power cut and the
    // poisoned inode comes back at the target, the old database is still whole
    // in the rollback copy: a loud "file is not a database" is recoverable.
    // Not poisoning would let an opener queued on the old inode create
    // `<target>-wal` beside the restore and have it replayed into it — silent
    // wrong data. Only when BOTH fsyncs failed is the orphan left alone,
    // because then it may be the only surviving copy of the old database.
    #[cfg(unix)]
    if let Some(file) = held.old_file.as_ref() {
        restore_checks::poison_or_warn_replaced(out, file, &target_db, pre_sync.is_ok())?;
    }

    drop(held);
    remove_staged_sidecars(&staged_path);

    let durable_publish = pre_sync.is_ok() && post_sync.is_ok();
    restore_checks::emit_restore_report(
        out,
        json_out,
        &snapshot_path,
        &target_db,
        rollback.as_ref(),
        durable_publish,
        selected_by,
        verification,
        &reappeared,
        policy,
    )
}

#[cfg(test)]
#[path = "backup/tests/cov_refusal_3521_tests.rs"]
mod cov_backup_refusal_arms_3521;

#[cfg(test)]
mod tests {
    pub(super) use super::manifest;
    pub(super) use super::selection::*;
    pub(super) use super::types::*;
    pub(super) use super::*;
    pub(self) use crate::cli::test_utils::{TestEnv, seed_memory};

    mod core_tests;
    mod restore_tests;
    pub(self) use core_tests::{
        backup_policy, run_backup, run_restore, test_backup_policy, test_operator_key,
        test_restore_policy,
    };
    pub(self) use restore_tests::{
        find_pre_restore_copy, manifest_path_for, raw_connection, resign_manifest, snapshot_count,
        take_backup,
    };

    // Existing focused test suites under `src/cli/backup/tests/`:
    mod cov_l_tests;
    mod pair_dir_sync_10253;
    mod publish_3550;
    mod signed_manifest_3199;
    mod symlink_follow_8950;
}
