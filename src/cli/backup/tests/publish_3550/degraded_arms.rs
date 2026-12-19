// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Degraded-arm refusal tests (5-agent vote 4d3ea1c5, memory 64694e75):
//! Q1 checkpoint failure, Q2 empty target, Q3 unlockable target,
//! Q4 unlockable staged file, symlink target, and staging guards.

use super::*;

// ======================================================================
// v1.0.0 #3550 follow-up — the degraded arms (5-agent vote 4d3ea1c5,
// memory 64694e75): Q1 checkpoint failure, Q2 empty target, Q3 an
// unlockable target, Q4 an unlockable staged file.
// ======================================================================

/// Q1 — a WAL restore cannot fully fold into the main file under its lock
/// is a refusal in BOTH postures, before anything destructive: the live
/// database and its `-wal` (which holds the only copy of a committed row)
/// are byte-for-byte untouched and no rollback copy or staged file is left.
/// The named way through — move the set aside, restore into an empty
/// target — then works.
#[test]
fn restore_refuses_a_wal_it_cannot_checkpoint_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    for policy in [standard(), asi_hard()] {
        let mut env = TestEnv::fresh();
        let (db, snap) = two_row_live_one_row_snapshot(&mut env, "ckpt");
        let dir = db.parent().unwrap().to_path_buf();
        let wal = sidecar_path(&db, "-wal");
        let (db_sha, wal_sha) = (file_sha256(&db), file_sha256(&wal));
        let mut io = FaultIo {
            fail_checkpoint: true,
            ..FaultIo::default()
        };
        let err = {
            let mut out = env.output();
            run_restore_with(
                &db,
                &restore_args_3550(snap.clone()),
                false,
                &mut out,
                policy,
                &mut io,
            )
            .expect_err("an uncheckpointable WAL must refuse the restore")
        };
        let msg = format!("{err:#}");
        assert!(
            msg.contains("out of the way"),
            "must name the way through: {msg}"
        );
        assert_eq!(
            io.steps,
            vec![PublishStep::Staged],
            "nothing past the lock ran"
        );
        assert_eq!(file_sha256(&db), db_sha, "the live database is untouched");
        assert_eq!(file_sha256(&wal), wal_sha, "its -wal is untouched");
        assert!(
            names_containing(&dir, PRE_RESTORE_INFIX).is_empty(),
            "no rollback copy"
        );
        assert_eq!(restore_tmp_leftovers(&dir), 0);
        assert_eq!(memory_rows(&db), 2, "the WAL row is still readable");

        // The way through the refusal.
        move_database_set_aside(&db, &dir.join("damaged"));
        {
            let mut out = env.output();
            run_restore_with(
                &db,
                &restore_args_3550(snap),
                false,
                &mut out,
                policy,
                &mut FaultIo::default(),
            )
            .expect("a restore into the emptied target succeeds");
        }
        assert_eq!(memory_rows(&db), 1);
        assert_eq!(
            memory_rows(&dir.join("damaged").join(db.file_name().unwrap())),
            2
        );
    }
}

/// Q4 — a staged file that cannot be locked refuses before the rename and
/// before any sidecar is removed.
#[cfg(unix)]
#[test]
fn restore_refuses_when_the_staged_file_cannot_be_locked_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    for policy in [standard(), asi_hard()] {
        let mut env = TestEnv::fresh();
        let (db, snap) = two_row_live_one_row_snapshot(&mut env, "staged-lock");
        let mut io = FaultIo {
            fail_lock_staged: true,
            ..FaultIo::default()
        };
        let err = {
            let mut out = env.output();
            run_restore_with(
                &db,
                &restore_args_3550(snap),
                false,
                &mut out,
                policy,
                &mut io,
            )
            .expect_err("an unlockable staged file must refuse the restore")
        };
        assert!(
            format!("{err:#}").contains("could not lock the staged restore"),
            "{err:#}"
        );
        assert!(
            !io.steps.contains(&PublishStep::SidecarsCleared),
            "no sidecar may be removed"
        );
        assert_eq!(io.remove_calls, 0);
        assert_eq!(memory_rows(&db), 2, "the live corpus is the old one");
        assert_eq!(restore_tmp_leftovers(db.parent().unwrap()), 0);
    }
}

/// Q3 — a target restore cannot lock (here: not a database at all, the
/// shape a damaged or wrong-key file takes) is refused end to end and left
/// byte-for-byte as it was; the named way through works.
#[test]
fn restore_over_an_unlockable_target_refuses_and_the_escape_works_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let (db, snap) = two_row_live_one_row_snapshot(&mut env, "unlockable");
    let dir = db.parent().unwrap().to_path_buf();
    move_database_set_aside(&db, &dir.join("good-old"));
    let garbage = b"not a database, and not something to restore over blindly\n";
    std::fs::write(&db, garbage).expect("plant");
    let err = {
        let mut out = env.output();
        run_restore_with(
            &db,
            &restore_args_3550(snap.clone()),
            false,
            &mut out,
            standard(),
            &mut FaultIo::default(),
        )
        .expect_err("an unlockable target must refuse the restore")
    };
    assert!(format!("{err:#}").contains("out of the way"), "{err:#}");
    assert_eq!(std::fs::read(&db).expect("read"), garbage, "left as it was");
    assert_eq!(restore_tmp_leftovers(&dir), 0);

    move_database_set_aside(&db, &dir.join("garbage"));
    {
        let mut out = env.output();
        run_restore_with(
            &db,
            &restore_args_3550(snap),
            false,
            &mut out,
            standard(),
            &mut FaultIo::default(),
        )
        .expect("restore into the emptied target");
    }
    assert_eq!(memory_rows(&db), 1);
}

/// Q2 — with no database at the target the restore is published without
/// replacing anything: the target is the snapshot, the staging name is
/// gone, and there is no rollback copy to report.
#[test]
fn restore_into_an_empty_target_publishes_without_replacing_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let (db, snap) = two_row_live_one_row_snapshot(&mut env, "empty");
    let dir = db.parent().unwrap().to_path_buf();
    move_database_set_aside(&db, &dir.join("old"));
    {
        let mut out = env.output();
        run_restore_with(
            &db,
            &restore_args_3550(snap.clone()),
            true,
            &mut out,
            standard(),
            &mut FaultIo::default(),
        )
        .expect("restore into an empty target");
    }
    let v = json_envelope(&env);
    assert!(v["rollback"].is_null(), "no rollback copy: {v}");
    assert_eq!(std::fs::read(&db).unwrap(), std::fs::read(&snap).unwrap());
    assert_eq!(
        restore_tmp_leftovers(&dir),
        0,
        "the staging name is removed"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            std::fs::metadata(&db).unwrap().nlink(),
            1,
            "one name, not two"
        );
    }
}

/// Q2 — a database that appears at the empty target while the restore
/// publishes (an MCP server auto-started on it) is never replaced: the
/// publish is refused and the new database keeps its row.
#[test]
fn a_database_appearing_at_an_empty_target_is_never_replaced_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let (db, snap) = two_row_live_one_row_snapshot(&mut env, "appears");
    let dir = db.parent().unwrap().to_path_buf();
    move_database_set_aside(&db, &dir.join("old"));
    let mut io = FaultIo {
        observe: Some(Box::new(|step, target| {
            if step == PublishStep::PrePublishSynced {
                seed_memory(target, "ns", "written-by-a-daemon", "keep me");
            }
        })),
        ..FaultIo::default()
    };
    let err = {
        let mut out = env.output();
        run_restore_with(
            &db,
            &restore_args_3550(snap),
            false,
            &mut out,
            standard(),
            &mut io,
        )
        .expect_err("a database that appeared must not be replaced")
    };
    assert!(format!("{err:#}").contains("appeared"), "{err:#}");
    assert!(!io.steps.contains(&PublishStep::Published));
    assert_eq!(
        memory_rows(&db),
        1,
        "the database that appeared keeps its row"
    );
    let conn = db::open_read_only(&db).expect("open");
    let title: String = conn
        .query_row("SELECT title FROM memories", [], |r| r.get(0))
        .expect("row");
    assert_eq!(title, "written-by-a-daemon");
    drop(conn);
    assert_eq!(restore_tmp_leftovers(&dir), 0);
}

/// Q2 — a `-wal` beside a MISSING database may be the only copy of
/// committed frames: it is moved into the rollback set, byte-for-byte,
/// never deleted, and nothing is left beside the restore.
#[test]
fn orphan_sidecars_beside_a_missing_database_are_kept_not_deleted_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let (db, snap) = two_row_live_one_row_snapshot(&mut env, "orphans");
    let dir = db.parent().unwrap().to_path_buf();
    // Lose the main file only: the -wal (holding a committed row) and the
    // -shm stay behind.
    let wal_bytes = std::fs::read(sidecar_path(&db, "-wal")).expect("wal");
    std::fs::rename(&db, dir.join("lost-main-file.db")).expect("lose the main file");
    {
        let mut out = env.output();
        run_restore_with(
            &db,
            &restore_args_3550(snap.clone()),
            false,
            &mut out,
            standard(),
            &mut FaultIo::default(),
        )
        .expect("restore beside orphans");
    }
    assert_eq!(std::fs::read(&db).unwrap(), std::fs::read(&snap).unwrap());
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        assert!(
            !path_present(&sidecar_path(&db, suffix)),
            "no {suffix} may stay beside the restore"
        );
    }
    let kept: Vec<String> = names_containing(&dir, PRE_RESTORE_INFIX)
        .into_iter()
        .filter(|n| n.ends_with("-wal"))
        .collect();
    assert_eq!(kept.len(), 1, "the orphaned -wal is kept: {kept:?}");
    assert_eq!(
        std::fs::read(dir.join(&kept[0])).unwrap(),
        wal_bytes,
        "byte-for-byte"
    );
    assert!(
        env.stdout_str().contains("orphaned SQLite sidecar"),
        "{}",
        env.stdout_str()
    );
    assert_eq!(memory_rows(&db), 1);
}

/// Q2 — on a filesystem that cannot hard-link, the empty-target publish
/// refuses (never a replacing rename) and says how to finish by hand.
#[test]
fn an_empty_target_publish_that_cannot_link_refuses_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let (db, snap) = two_row_live_one_row_snapshot(&mut env, "no-link");
    let dir = db.parent().unwrap().to_path_buf();
    move_database_set_aside(&db, &dir.join("old"));
    let mut io = FaultIo {
        link_error: Some(std::io::ErrorKind::Unsupported),
        ..FaultIo::default()
    };
    let err = {
        let mut out = env.output();
        run_restore_with(
            &db,
            &restore_args_3550(snap),
            false,
            &mut out,
            standard(),
            &mut io,
        )
        .expect_err("no hard links: refuse")
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("without replacing anything") && msg.contains("cp "),
        "{msg}"
    );
    assert!(!path_present(&db), "nothing was published");
    assert_eq!(restore_tmp_leftovers(&dir), 0);
}

/// A symlinked `--db` restores the database it points at, which is where
/// SQLite (and so every daemon) reads it — not the link.
#[cfg(unix)]
#[test]
fn a_symlinked_target_restores_the_real_database_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let (db, snap) = two_row_live_one_row_snapshot(&mut env, "symlink");
    let link = db.parent().unwrap().join("link-to-the-db.db");
    std::os::unix::fs::symlink(&db, &link).expect("symlink");
    {
        let mut out = env.output();
        run_restore_with(
            &link,
            &restore_args_3550(snap.clone()),
            false,
            &mut out,
            standard(),
            &mut FaultIo::default(),
        )
        .expect("restore through the link");
    }
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "the link is still a link"
    );
    assert_eq!(std::fs::read(&db).unwrap(), std::fs::read(&snap).unwrap());
    assert_eq!(memory_rows(&link), 1);
}

/// A `-wal` or `-journal` planted beside the staging name is refused before
/// anything opens the staged file: SQLite would read it into the
/// verification (or roll it into the file) without it being published.
#[test]
fn stage_snapshot_refuses_a_planted_sidecar_3550() {
    let mut env = TestEnv::fresh();
    let (_db, snap) = two_row_live_one_row_snapshot(&mut env, "planted");
    let staged = snap.parent().unwrap().join("staged-here.db");
    std::fs::write(sidecar_path(&staged, "-wal"), b"planted").expect("plant");
    let err = stage_snapshot(&snap, &staged).expect_err("a planted sidecar must refuse");
    assert!(format!("{err:#}").contains("already exists beside the staged restore"));
    assert!(!path_present(&staged), "the staged file is removed");
}

/// The staged NAME must still be the file that was hashed and verified.
#[cfg(unix)]
#[test]
fn a_swapped_staged_file_is_refused_3550() {
    let env = TestEnv::fresh();
    let dir = env.db_path.parent().unwrap().to_path_buf();
    let path = dir.join("staged-swap.db");
    let file = copy_into_new_file(&mut &b"verified"[..], &path, None).expect("stage");
    let staged = StagedFile::new(path.clone(), file);
    staged.ensure_unswapped().expect("unswapped at first");
    let other = dir.join("swapped-in.db");
    std::fs::write(&other, b"not what was verified").expect("write");
    std::fs::rename(&other, &path).expect("swap");
    let err = staged
        .ensure_unswapped()
        .expect_err("a swapped file must refuse");
    assert!(format!("{err:#}").contains("no longer the file"), "{err:#}");
}
