// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Snapshot selection (`--snapshot`, `--latest`, misleading mtime) and
//! target metadata (permissions, hard links) tests for #3550.

use super::*;

/// Cert battery: "misleading mtimes". The older snapshot is given the
/// newest mtime. With `--snapshot` the named one is restored whatever the
/// mtimes say.
///
/// v1.0.0 #3199 (rule (e), old-contract pin changed): the #3550 half that
/// asserted the mtime FALLBACK picked the older snapshot is replaced. A bare
/// directory is now refused, and `--latest` follows the SIGNED `created_at`
/// (the newer snapshot) — the misleading mtime is ignored.
#[test]
fn snapshot_flag_beats_a_misleading_mtime_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "live", "l");
    let dir = db.parent().unwrap().join("backups-3550-mtime");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let old = plant_snapshot(&mut env, &dir, "ai-memory-2026-01-01T000000Z", 3);
    let newer = plant_snapshot(&mut env, &dir, "ai-memory-2026-06-01T000000Z", 1);
    let future = std::time::SystemTime::now()
        + std::time::Duration::from_secs(
            u64::try_from(crate::SECS_PER_HOUR).expect("positive const"),
        );
    std::fs::File::options()
        .write(true)
        .open(&old)
        .and_then(|f| f.set_modified(future))
        .expect("give the OLD snapshot the newest mtime");

    // #3199 — a bare directory is refused; nothing is chosen by mtime.
    let live_before = file_sha256(&db);
    let mut args = restore_args_3550(dir.clone());
    let err = {
        let mut out = env.output();
        run_restore_with(
            &db,
            &args,
            true,
            &mut out,
            standard(),
            &mut FaultIo::default(),
        )
        .expect_err("a bare --from directory is refused (#3199)")
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("--snapshot") && msg.contains("--latest"),
        "got: {msg}"
    );
    assert_eq!(
        file_sha256(&db),
        live_before,
        "the live database is untouched"
    );

    // #3199 — `--latest` follows the SIGNED created_at: the June snapshot,
    // although the January one carries the newest mtime.
    args.latest = true;
    {
        let mut out = env.output();
        run_restore_with(
            &db,
            &args,
            true,
            &mut out,
            standard(),
            &mut FaultIo::default(),
        )
        .expect("--latest restore");
    }
    assert_eq!(
        json_envelope(&env)["selected_by"],
        serde_json::json!("latest")
    );
    assert_eq!(
        json_envelope(&env)["manifest_verification"],
        serde_json::json!("signed")
    );
    assert_eq!(
        file_sha256(&db),
        file_sha256(&newer),
        "--latest restores the newest SIGNED backup, not the newest mtime"
    );
    args.latest = false;

    // Every accepted spelling of the id restores the named snapshot.
    for name in [
        "ai-memory-2026-06-01T000000Z",
        "ai-memory-2026-06-01T000000Z.db",
        "ai-memory-2026-06-01T000000Z.manifest.json",
    ] {
        env.stdout.clear();
        env.stderr.clear();
        // Each restore leaves a rollback copy; distinct timestamps are not
        // guaranteed within one second, so clear the previous one.
        for e in std::fs::read_dir(db.parent().unwrap())
            .expect("dir")
            .flatten()
        {
            if e.file_name().to_string_lossy().contains(PRE_RESTORE_INFIX) {
                let _ = std::fs::remove_file(e.path());
            }
        }
        args.snapshot = Some(name.to_owned());
        {
            let mut out = env.output();
            run_restore_with(
                &db,
                &args,
                true,
                &mut out,
                standard(),
                &mut FaultIo::default(),
            )
            .unwrap_or_else(|e| panic!("--snapshot {name}: {e:#}"));
        }
        assert_eq!(
            json_envelope(&env)["selected_by"],
            serde_json::json!("explicit")
        );
        assert!(!env.stderr_str().contains("MODIFICATION TIME"), "{name}");
        assert_eq!(
            memory_rows(&db),
            1,
            "--snapshot {name} restores the named snapshot"
        );
    }
}

/// asi-hard refuses the mtime pick outright and lists the candidates.
/// (v1.0.0 #3199: the bare-directory refusal now holds under EVERY posture;
/// this stays as the asi-hard witness.)
#[test]
fn asi_hard_refuses_the_mtime_pick_and_lists_candidates_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "live", "l");
    let dir = db.parent().unwrap().join("backups-3550-hard-mtime");
    std::fs::create_dir_all(&dir).expect("mkdir");
    plant_snapshot(&mut env, &dir, "ai-memory-2026-01-01T000000Z", 1);
    let before = std::fs::read(&db).expect("read live db");
    let err = {
        let mut out = env.output();
        run_restore_with(
            &db,
            &restore_args_3550(dir),
            false,
            &mut out,
            asi_hard(),
            &mut FaultIo::default(),
        )
        .expect_err("asi-hard must refuse the mtime pick")
    };
    let msg = format!("{err:#}");
    assert!(msg.contains("--snapshot"), "got: {msg}");
    assert!(
        msg.contains("ai-memory-2026-01-01T000000Z"),
        "candidates listed: {msg}"
    );
    assert_eq!(
        std::fs::read(&db).expect("read live db"),
        before,
        "untouched"
    );
}

#[test]
fn snapshot_id_accepts_names_and_refuses_paths_3550() {
    for (name, want) in [
        ("ai-memory-x", Some("ai-memory-x")),
        ("ai-memory-x.db", Some("ai-memory-x")),
        ("ai-memory-x.DB", Some("ai-memory-x")),
        ("ai-memory-x.manifest.json", Some("ai-memory-x")),
        ("", None),
        (".", None),
        ("..", None),
        ("../ai-memory-x", None),
        ("dir/ai-memory-x", None),
        ("/abs/ai-memory-x", None),
        ("..\\ai-memory-x", None),
        (".manifest.json", None),
    ] {
        assert_eq!(snapshot_id(name), want, "{name:?}");
    }
}

/// `--snapshot` refuses a path, a `--from` that is a file, and a
/// snapshot that is a symlink.
#[test]
fn snapshot_flag_refusals_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "live", "l");
    let dir = db.parent().unwrap().join("backups-3550-refusals");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let snap = plant_snapshot(&mut env, &dir, "ai-memory-2026-01-01T000000Z", 1);
    let before = std::fs::read(&db).expect("read live db");
    let mut cases: Vec<(PathBuf, String, &str)> = vec![
        (dir.clone(), "../escape".into(), "not a snapshot name"),
        (
            snap.clone(),
            "ai-memory-2026-01-01T000000Z".into(),
            "not a directory",
        ),
        (dir.clone(), "ai-memory-missing".into(), "no snapshot"),
    ];
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&snap, dir.join("ai-memory-link.db")).expect("symlink");
        cases.push((dir.clone(), "ai-memory-link".into(), "not a regular file"));
    }
    for (from, name, want) in cases {
        let mut args = restore_args_3550(from);
        args.snapshot = Some(name.clone());
        let err = {
            let mut out = env.output();
            run_restore_with(
                &db,
                &args,
                false,
                &mut out,
                standard(),
                &mut FaultIo::default(),
            )
            .expect_err("must refuse")
        };
        let msg = format!("{err:#}");
        assert!(
            msg.contains(want),
            "--snapshot {name}: want {want:?}, got: {msg}"
        );
    }
    assert_eq!(
        std::fs::read(&db).expect("read live db"),
        before,
        "untouched"
    );
}

/// The restored database keeps the permissions of the one it replaced,
/// never the snapshot's — a world-writable snapshot used to publish a
/// world-writable corpus.
#[cfg(unix)]
#[test]
fn restore_keeps_the_replaced_databases_permissions_3550() {
    use std::os::unix::fs::PermissionsExt;
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let (db, snap) = two_row_live_one_row_snapshot(&mut env, "mode");
    std::fs::set_permissions(&snap, std::fs::Permissions::from_mode(0o666)).expect("chmod");
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o640)).expect("chmod");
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
        .expect("restore must succeed");
    }
    let mode = std::fs::metadata(&db).expect("stat").permissions().mode() & 0o7777;
    assert_eq!(mode, 0o640, "the replaced database's mode is kept");
}

/// A hard link keeps the old database alive under another name: it must
/// NOT be invalidated, and the operator is told it is still the old one.
#[cfg(unix)]
#[test]
fn a_hard_linked_old_database_is_left_intact_3550() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let (db, snap) = two_row_live_one_row_snapshot(&mut env, "hardlink");
    let link = db.with_extension("hardlink.db");
    std::fs::hard_link(&db, &link).expect("hard link");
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
        .expect("restore must succeed");
    }
    assert_eq!(
        memory_rows(&link),
        2,
        "the linked old database must still open"
    );
    assert!(
        env.stderr_str().contains("hard"),
        "must warn: {}",
        env.stderr_str()
    );
    assert_eq!(memory_rows(&db), 1);
}
