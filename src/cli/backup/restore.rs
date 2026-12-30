// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Restore workflow and publish seam extracted from `cli::backup`.

#[cfg(feature = "sal-postgres")]
use super::pg_native;
use super::selection::{restore_seal_warning, select_snapshot};
use super::types::{
    BACKUP_TS_FMT, HeldLocks, LockError, MOVE_ASIDE_REMEDY, ManifestVerification,
    PRE_RESTORE_INFIX, PublishStep, RESTORE_TMP_INFIX, RestorePolicy, SQLITE_SHM_SUFFIX,
    SQLITE_SIDECAR_SUFFIXES, SelectedSnapshot, StagedFile, TARGET_APPEARED, VERB_RESTORE,
    checkpoint_before_sidecar_removal, file_mode, move_deferred_audit_artifacts_aside,
    move_orphan_sidecars_aside, path_present, publish_dir, remove_staged_sidecars,
    resolve_restore_target, set_file_mode, sha256_hex, sha384_hex, sidecar_path, sync_dir,
};
use super::{
    RestoreArgs, StoreDisagreement, copy_into_new_file, lock_exclusive, note_unverified_restore,
    open_target_for_rollback_copy, refuse_if_target_in_use, resolve_sqlite_store, restore_checks,
    stage_snapshot, verify_staged_integrity,
};
use crate::cli::CliOutput;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// v1.0.0 #3550 — the filesystem operations whose failure changes what the
/// restore does, behind a seam so tests can inject each failure. Production
/// uses [`RealPublishIo`], which is exactly the std call.
pub(super) trait PublishIo {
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
pub(super) struct RealPublishIo;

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
pub(super) fn clear_live_sidecars(target_db: &Path, io: &mut dyn PublishIo) -> Result<()> {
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
pub(super) fn publish_without_replacing(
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
pub(super) fn run_restore_with(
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
    // #2444 / #10830 DR-P0-2 — a restore onto a Postgres-backed deployment
    // would copy a SQLite snapshot to a placeholder path, print "Restored",
    // and exit 0 while the real corpus was never touched. And `restore` is a
    // destructive WRITE verb, so a `--db` vs `sqlite://` store-URL
    // disagreement MUST refuse (`StoreDisagreement::Refuse`, parity with
    // `import` #2490) rather than silently redirecting a scratch DR drill onto
    // production.
    let target_db = resolve_sqlite_store(
        db_path,
        args.store_url.as_deref(),
        VERB_RESTORE,
        StoreDisagreement::Refuse,
        None,
        out,
    )?;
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
        // #10521 Phase 2 — when the manifest carries a SHA-384 digest, verify
        // it fail-closed (legacy SHA-256-only manifests without `sha384` remain
        // backward-compatible).
        if let Some(expected_sha384) = manifest.sha384.as_deref() {
            let observed_sha384 = sha384_hex(&staged.file).with_context(|| {
                format!(
                    "hashing (sha384) the staged restore {}",
                    staged_path.display()
                )
            })?;
            if observed_sha384 != expected_sha384 {
                anyhow::bail!(
                    "sha384 mismatch — manifest says {expected_sha384}, snapshot is {observed_sha384}"
                );
            }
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
    // SRE-P0-1 (#10830) — evict any in-process HTTP WAL ReadPool entries
    // holding open FDs against `target_db` before acquiring the exclusive
    // restore lock and replacing the file.
    crate::handlers::read_pool::evict_pools_for_path(&target_db);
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
        let file = open_target_for_rollback_copy(&target_db)?;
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
            let mut src =
                ai_memory_security::models::fs_durability::open_regular_nofollow(&live_sidecar)
                    .with_context(|| {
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
    // #10830 (DR-P1-2) — move `<db>.deferred-audit.journal` and its `.spool/`
    // directory into the rollback set BEFORE `PrePublishSynced` under an armed
    // RAII guard so dead-timeline refusals never replay into the restored DB
    // while any pre-publish failure restores them beside `target_db`.
    let mut deferred_aside_guard =
        move_deferred_audit_artifacts_aside(&target_db, &aside, replacing, out, json_out)?;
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
    deferred_aside_guard.disarm();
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
