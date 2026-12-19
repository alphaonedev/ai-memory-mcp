// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Sidecar clearing, publish ordering, ghost-connection isolation,
//! crash-unwind atomicity, and fsync durability tests for #3550.

use super::*;

// ==================================================================
// v1.0.0 #3550 — sidecars before the publish (fail closed), durable
// publish reported, `--snapshot` selection, lock held through publish.
// ==================================================================

/// v1.0.0 #3550 — REPLACES the #3131 pin
/// `remove_stale_sidecars_warns_when_unlink_fails_and_does_not_err_3131`,
/// which asserted that an unlink failure only WARNED. A sidecar that
/// cannot be removed now refuses the publish.
#[test]
fn clear_live_sidecars_refuses_when_a_sidecar_cannot_be_removed_3550() {
    let env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    let wal = sidecar_path(&db, "-wal");
    std::fs::create_dir(&wal).expect("plant a directory as the -wal sidecar");
    let err = clear_live_sidecars(&db, &mut RealPublishIo)
        .expect_err("an unremovable sidecar must refuse the publish");
    let msg = format!("{err:#}");
    assert!(msg.contains("refusing to publish"), "got: {msg}");
    assert!(msg.contains("#3550"), "got: {msg}");
    assert!(wal.is_dir(), "the planted directory must still be there");
    let _ = std::fs::remove_dir(&wal);
}

/// Every sidecar kind goes, including a DANGLING symlink (which
/// `Path::exists` reports as absent).
#[test]
fn clear_live_sidecars_removes_every_sidecar_kind_3550() {
    let env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    for suffix in ["-wal", "-shm"] {
        std::fs::write(sidecar_path(&db, suffix), b"stale").expect("plant sidecar");
    }
    let journal = sidecar_path(&db, "-journal");
    #[cfg(unix)]
    std::os::unix::fs::symlink(db.with_extension("gone"), &journal)
        .expect("plant a dangling -journal symlink");
    #[cfg(not(unix))]
    std::fs::write(&journal, b"stale").expect("plant sidecar");
    clear_live_sidecars(&db, &mut RealPublishIo).expect("regular sidecars must unlink");
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        assert!(
            !path_present(&sidecar_path(&db, suffix)),
            "{suffix} must be gone"
        );
    }
}

/// Acceptance: an unlink failure is a NON-ZERO exit (an `Err` out of the
/// handler), nothing is published, and the live corpus is still the old
/// one.
#[test]
fn restore_refuses_to_publish_when_a_sidecar_unlink_fails_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let (db, snap) = two_row_live_one_row_snapshot(&mut env, "unlink");
    // Guarantee a sidecar exists at unlink time whatever the journal mode.
    std::fs::write(sidecar_path(&db, "-journal"), b"").expect("plant -journal");
    let mut io = FaultIo {
        fail_remove: true,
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
        .expect_err("an unlink failure must refuse the restore")
    };
    let msg = format!("{err:#}");
    assert!(msg.contains("refusing to publish"), "got: {msg}");
    assert!(
        io.remove_calls >= 1,
        "the unlink must actually have been attempted"
    );
    assert!(
        !io.steps.contains(&PublishStep::Published),
        "nothing may be published after a failed unlink"
    );
    assert_eq!(memory_rows(&db), 2, "the live corpus must be the old one");
    assert_eq!(restore_tmp_leftovers(db.parent().unwrap()), 0);
}

/// Acceptance: at the instant the replacement is at `target_db`, no
/// `-wal` / `-shm` / `-journal` exists beside it — and the unlink
/// happened while the OLD database was still the target.
#[test]
fn no_sidecar_exists_at_the_instant_the_restore_is_published_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let (db, snap) = two_row_live_one_row_snapshot(&mut env, "ordering");
    std::fs::write(sidecar_path(&db, "-journal"), b"").expect("plant -journal");
    let snapshot_len = std::fs::metadata(&snap).expect("snapshot").len();
    let old_len = std::fs::metadata(&db).expect("live db").len();
    let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let seen_in = std::rc::Rc::clone(&seen);
    let mut io = FaultIo {
        observe: Some(Box::new(move |step, target| {
            let present: Vec<&str> = SQLITE_SIDECAR_SUFFIXES
                .into_iter()
                .filter(|s| path_present(&sidecar_path(target, s)))
                .collect();
            // `metadata` is a stat: it opens no descriptor, so it cannot
            // drop the restore's POSIX locks.
            let len = std::fs::metadata(target).map(|m| m.len()).unwrap_or(0);
            seen_in.borrow_mut().push((step, present.join(","), len));
        })),
        ..FaultIo::default()
    };
    {
        let mut out = env.output();
        run_restore_with(
            &db,
            &restore_args_3550(snap.clone()),
            false,
            &mut out,
            standard(),
            &mut io,
        )
        .expect("restore must succeed");
    }
    let seen = seen.borrow();
    let at = |step: PublishStep| {
        seen.iter()
            .find(|(s, _, _)| *s == step)
            .cloned()
            .unwrap_or_else(|| panic!("step {step:?} never reached: {seen:?}"))
    };
    let (_, cleared_sidecars, cleared_len) = at(PublishStep::SidecarsCleared);
    assert_eq!(
        cleared_sidecars, "",
        "sidecars must be gone before the rename"
    );
    assert_eq!(
        cleared_len, old_len,
        "the OLD database must still be the target then"
    );
    let (_, published_sidecars, published_len) = at(PublishStep::Published);
    assert_eq!(
        published_sidecars, "",
        "no sidecar may exist at the instant the new file is at target_db"
    );
    assert_eq!(
        published_len, snapshot_len,
        "the replacement must be the target"
    );
    assert_eq!(
        std::fs::read(&db).expect("read restored db"),
        std::fs::read(&snap).expect("read snapshot"),
        "the published database must be byte-identical to the snapshot"
    );
}

/// A process that opened the target DURING the restore (held off by the
/// lock) must not carry on against the replaced, orphaned inode — where
/// it would create `<target>-wal` by name beside the restored database
/// and have SQLite replay it into the restore. It fails loudly instead.
#[cfg(unix)]
#[test]
fn a_connection_opened_mid_restore_cannot_use_the_replaced_file_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let (db, snap) = two_row_live_one_row_snapshot(&mut env, "ghost");
    let ghost = std::rc::Rc::new(std::cell::RefCell::new(None));
    let ghost_in = std::rc::Rc::clone(&ghost);
    let mut io = FaultIo {
        observe: Some(Box::new(move |step, target| {
            if step == PublishStep::PrePublishSynced {
                *ghost_in.borrow_mut() =
                    Some(raw_connection(target, rusqlite::OpenFlags::default()));
            }
        })),
        ..FaultIo::default()
    };
    {
        let mut out = env.output();
        run_restore_with(
            &db,
            &restore_args_3550(snap),
            false,
            &mut out,
            standard(),
            &mut io,
        )
        .expect("restore must succeed");
    }
    assert_ghost_is_refused(&ghost, &db);
}

/// The write a connection that opened the target mid-restore attempts must
/// fail with "file is not a database" (the orphan's header was
/// invalidated), leave no sidecar beside the restored file, and not change
/// the restored corpus.
#[cfg(unix)]
fn assert_ghost_is_refused(
    ghost: &std::rc::Rc<std::cell::RefCell<Option<rusqlite::Connection>>>,
    db: &Path,
) {
    let ghost = ghost.borrow_mut().take().expect("ghost opened");
    let write = ghost.execute_batch(
        "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at) \
         VALUES ('ghost', 'long', 'ns', 'ghost', 'ghost', 'x', 'x')",
    );
    assert!(
        matches!(
            &write,
            Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::NotADatabase
        ),
        "the orphaned inode must refuse the write as not-a-database, got {write:?}"
    );
    drop(ghost);
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        assert!(
            !path_present(&sidecar_path(db, suffix)),
            "no {suffix} may appear beside the restored database"
        );
    }
    assert_eq!(memory_rows(db), 1, "the restored corpus must be untouched");
}

/// v1.0.0 #3550 (vote Q5) — the orphan is invalidated even when the
/// directory fsync AFTER the rename fails, because the one before it made
/// the rollback copy durable. Before, a failed post-rename fsync skipped the
/// invalidation silently, and a connection queued on the old inode then
/// wrote on — the path that creates `<target>-wal` beside the restore.
#[cfg(unix)]
#[test]
fn a_ghost_cannot_write_when_the_post_publish_fsync_fails_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let (db, snap) = two_row_live_one_row_snapshot(&mut env, "ghost-fsync");
    let ghost = std::rc::Rc::new(std::cell::RefCell::new(None));
    let ghost_in = std::rc::Rc::clone(&ghost);
    let mut io = FaultIo {
        fail_sync_after_publish: true,
        observe: Some(Box::new(move |step, target| {
            if step == PublishStep::PrePublishSynced {
                *ghost_in.borrow_mut() =
                    Some(raw_connection(target, rusqlite::OpenFlags::default()));
            }
        })),
        ..FaultIo::default()
    };
    {
        let mut out = env.output();
        run_restore_with(
            &db,
            &restore_args_3550(snap),
            true,
            &mut out,
            standard(),
            &mut io,
        )
        .expect("Standard publishes and reports the missing fsync");
    }
    assert_eq!(json_envelope(&env)["durable_publish"], false);
    assert_ghost_is_refused(&ghost, &db);
}

/// When BOTH directory fsyncs fail the orphan is left alone (it may be the
/// only copy a power cut brings back) and the operator is told what that
/// leaves open.
#[cfg(unix)]
#[test]
fn both_fsyncs_failing_leaves_the_orphan_and_says_so_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let (db, snap) = two_row_live_one_row_snapshot(&mut env, "both-fsync");
    let mut io = FaultIo {
        fail_sync_before_publish: true,
        fail_sync_after_publish: true,
        ..FaultIo::default()
    };
    {
        let mut out = env.output();
        run_restore_with(
            &db,
            &restore_args_3550(snap),
            true,
            &mut out,
            standard(),
            &mut io,
        )
        .expect("Standard publishes and reports the missing fsyncs");
    }
    assert_eq!(json_envelope(&env)["durable_publish"], false);
    assert!(
        env.stderr_str().contains("neither directory fsync"),
        "the operator must be told the orphan was kept; stderr: {}",
        env.stderr_str()
    );
    assert_eq!(memory_rows(&db), 1, "the restore landed");
}

/// Crash injection at EVERY publish step: whatever the step, the target
/// is a whole, verified database — the old one before the rename, the
/// snapshot after it — with no sidecar that could replay foreign frames
/// into it, and the rollback copy is intact once it has been taken.
/// (This is the SQLite file-publish leg; the PostgreSQL leg of #10021 loads
/// rows in one transaction and publishes no file.)
#[test]
fn a_crash_at_any_publish_step_leaves_old_or_new_never_a_mix_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    for crash_at in ALL_STEPS {
        let mut env = TestEnv::fresh();
        let (db, snap) = two_row_live_one_row_snapshot(&mut env, "crash");
        let snapshot_bytes = std::fs::read(&snap).expect("read snapshot");
        let mut io = FaultIo {
            crash_at: Some(crash_at),
            ..FaultIo::default()
        };
        let unwound = {
            let mut out = env.output();
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_restore_with(
                    &db,
                    &restore_args_3550(snap.clone()),
                    false,
                    &mut out,
                    standard(),
                    &mut io,
                )
            }))
        };
        assert!(
            unwound.is_err(),
            "the injected crash at {crash_at:?} must fire"
        );
        let published = matches!(
            crash_at,
            PublishStep::Published | PublishStep::PostPublishSynced
        );
        if published {
            assert_eq!(
                std::fs::read(&db).expect("read target"),
                snapshot_bytes,
                "after the rename the target is exactly the snapshot ({crash_at:?})"
            );
            assert_eq!(memory_rows(&db), 1, "{crash_at:?}");
        } else {
            assert_eq!(
                memory_rows(&db),
                2,
                "before the rename the old DB stays ({crash_at:?})"
            );
        }
        let probe = db::open_read_only(&db).expect("target opens");
        assert!(
            matches!(
                crate::storage::sqlite_integrity::check(&probe).expect("integrity runs"),
                crate::storage::sqlite_integrity::Soundness::Sound(_)
            ),
            "the target must be sound after a crash at {crash_at:?}"
        );
        drop(probe);
        if !matches!(crash_at, PublishStep::Staged | PublishStep::Locked) {
            let aside = find_pre_restore_copy(db.parent().unwrap());
            assert_eq!(
                memory_rows(&aside),
                2,
                "rollback copy intact ({crash_at:?})"
            );
        }
    }
}

/// Standard posture: a failed directory fsync (before or after the
/// rename) still publishes, and `durable_publish: false` says so.
#[test]
fn standard_reports_a_failed_directory_fsync_as_not_durable_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    for (before, after) in [(true, false), (false, true)] {
        let mut env = TestEnv::fresh();
        let (db, snap) = two_row_live_one_row_snapshot(&mut env, "fsync-std");
        let mut io = FaultIo {
            fail_sync_before_publish: before,
            fail_sync_after_publish: after,
            ..FaultIo::default()
        };
        {
            let mut out = env.output();
            run_restore_with(
                &db,
                &restore_args_3550(snap),
                true,
                &mut out,
                standard(),
                &mut io,
            )
            .expect("Standard publishes despite a failed directory fsync");
        }
        let v = json_envelope(&env);
        assert_eq!(
            v["durable_publish"],
            serde_json::json!(false),
            "{before}/{after}"
        );
        assert!(
            env.stderr_str().contains("fsync"),
            "must warn: {}",
            env.stderr_str()
        );
        assert_eq!(memory_rows(&db), 1, "published ({before}/{after})");
    }
}

/// A clean run reports `durable_publish: true` and `selected_by`. (Unix
/// only: a directory cannot be fsynced on Windows, so no publish there is
/// ever reported durable.)
#[cfg(unix)]
#[test]
fn restore_json_reports_a_durable_explicit_publish_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let (db, snap) = two_row_live_one_row_snapshot(&mut env, "durable");
    {
        let mut out = env.output();
        run_restore_with(
            &db,
            &restore_args_3550(snap),
            true,
            &mut out,
            standard(),
            &mut FaultIo::default(),
        )
        .expect("restore must succeed");
    }
    let v = json_envelope(&env);
    assert_eq!(v["durable_publish"], serde_json::json!(true));
    assert_eq!(v["selected_by"], serde_json::json!("explicit"));
}

/// asi-hard: a directory fsync that fails BEFORE the rename refuses with
/// nothing published; one that fails AFTER it is a non-zero exit with the
/// envelope still saying `durable_publish: false`.
#[test]
fn asi_hard_enforces_a_durable_publish_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    // Before the rename: refused, the old corpus stays.
    let mut env = TestEnv::fresh();
    let (db, snap) = two_row_live_one_row_snapshot(&mut env, "fsync-hard-pre");
    let mut io = FaultIo {
        fail_sync_before_publish: true,
        ..FaultIo::default()
    };
    let err = {
        let mut out = env.output();
        run_restore_with(
            &db,
            &restore_args_3550(snap),
            true,
            &mut out,
            asi_hard(),
            &mut io,
        )
        .expect_err("asi-hard must refuse a publish it cannot make durable")
    };
    assert!(format!("{err:#}").contains("asi-hard"), "got: {err:#}");
    assert!(!io.steps.contains(&PublishStep::Published));
    assert_eq!(memory_rows(&db), 2, "nothing published");
    assert_eq!(restore_tmp_leftovers(db.parent().unwrap()), 0);

    // After the rename: published, reported, non-zero.
    let mut env = TestEnv::fresh();
    let (db, snap) = two_row_live_one_row_snapshot(&mut env, "fsync-hard-post");
    let mut io = FaultIo {
        fail_sync_after_publish: true,
        ..FaultIo::default()
    };
    let err = {
        let mut out = env.output();
        run_restore_with(
            &db,
            &restore_args_3550(snap),
            true,
            &mut out,
            asi_hard(),
            &mut io,
        )
        .expect_err("asi-hard must exit non-zero on a non-durable publish")
    };
    assert!(format!("{err:#}").contains("durable"), "got: {err:#}");
    assert_eq!(
        json_envelope(&env)["durable_publish"],
        serde_json::json!(false)
    );
    assert_eq!(memory_rows(&db), 1, "the restore itself was published");
}

/// Defence in depth: a sidecar that appears beside the restored database
/// during the publish is reported as a failure, not handed to a daemon.
#[test]
fn a_sidecar_appearing_during_the_publish_is_reported_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let (db, snap) = two_row_live_one_row_snapshot(&mut env, "reappear");
    let mut io = FaultIo {
        observe: Some(Box::new(|step, target| {
            if step == PublishStep::Published {
                std::fs::write(sidecar_path(target, "-journal"), b"x").expect("plant");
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
        .expect_err("a sidecar that appeared must fail the restore")
    };
    let msg = format!("{err:#}");
    assert!(msg.contains("appeared"), "got: {msg}");
    assert!(
        msg.contains("do NOT delete") && msg.contains(PRE_RESTORE_INFIX),
        "the refusal must not tell the operator to delete what may be a live WAL, and \
         must name the rollback copy; got: {msg}"
    );
    let _ = std::fs::remove_file(sidecar_path(&db, "-journal"));
}
