// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Restore, integrity-check, and forward-schema refusal unit tests for `cli::backup`.

use super::*;
use crate::cli::test_utils::{TestEnv, seed_memory};

/// A snapshot from a NEWER binary opens cleanly (the ladder only migrates
/// forward) and then silently drops the newer columns on the next write.
/// Refuse instead.
#[test]
fn restore_refuses_a_forward_schema_snapshot_2444() {
    // #2970 — serialize the process-global store-url env read (resolve_store_url).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    let backup_dir = db.parent().unwrap().join("backups-2444-forward");
    let manifest = take_backup(&mut env, &db, &backup_dir);
    let manifest_path = manifest_path_for(&backup_dir, &manifest.snapshot);
    // #3199 — declared in the SIGNED payload (see the cross-backend test).
    resign_manifest(&manifest_path, |p| {
        p.schema_version = crate::storage::migrations::current_schema_version() + 1;
    });
    let snap = backup_dir.join(&manifest.snapshot);

    let args = RestoreArgs {
        from: snap,
        snapshot: None,
        skip_verify: false,
        latest: false,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: true,
    };
    let mut out = env.output();
    let err = run_restore(&db, &args, false, &mut out)
        .expect_err("a forward-schema snapshot must be refused")
        .to_string();
    assert!(err.contains("understands v"), "got: {err}");
}

/// A pre-#2444 manifest carries none of the new keys; it must still
/// restore (`#[serde(default)]`), because refusing every artifact an
/// operator already holds would be its own data-loss event.
///
/// v1.0.0 #3199 (rule (e), old-contract pin changed): a legacy manifest
/// is also UNSIGNED, so it is now refused by default and restores only
/// with `--allow-unsigned-manifest` (standard posture). The artifact is
/// still restorable; it just no longer restores silently.
#[test]
fn restore_accepts_a_legacy_manifest_without_the_new_fields_2444() {
    // #2970 — serialize the process-global store-url env read (resolve_store_url).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    let backup_dir = db.parent().unwrap().join("backups-2444-legacy");
    let manifest = take_backup(&mut env, &db, &backup_dir);
    let manifest_path = manifest_path_for(&backup_dir, &manifest.snapshot);
    // Re-serialise WITHOUT the #2444 keys, exactly as v0.9 would have.
    let legacy = serde_json::json!({
        "snapshot": manifest.snapshot,
        "sha256": manifest.sha256,
        "bytes": manifest.bytes,
        "source_db": manifest.source_db,
        "version": manifest.version,
        "created_at": manifest.created_at,
    });
    std::fs::write(&manifest_path, serde_json::to_string(&legacy).unwrap()).unwrap();

    let mut args = RestoreArgs {
        from: backup_dir.join(&manifest.snapshot),
        snapshot: None,
        skip_verify: false,
        latest: false,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: true,
    };
    {
        let mut out = env.output();
        let err = run_restore(&db, &args, false, &mut out)
            .expect_err("an unsigned legacy manifest is refused by default (#3199)");
        assert!(
            format!("{err:#}").contains("--allow-unsigned-manifest"),
            "the refusal names the way through: {err:#}"
        );
    }
    args.allow_unsigned_manifest = true;
    let mut out = env.output();
    run_restore(&db, &args, false, &mut out)
        .expect("a legacy manifest must still restore with --allow-unsigned-manifest");
}

/// The sha256 only proves the bytes match a manifest WE wrote over
/// whatever was produced — and `--skip-verify` proves nothing at all. A
/// foreign / truncated file must be refused BEFORE the live corpus is
/// moved aside.
#[test]
fn restore_refuses_a_snapshot_that_is_not_an_ai_memory_database_2444() {
    // #2970 — serialize the process-global store-url env read (resolve_store_url).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "survivor", "must not be clobbered");
    let backup_dir = db.parent().unwrap().join("backups-2444-foreign");
    std::fs::create_dir_all(&backup_dir).unwrap();
    let bogus = backup_dir.join("ai-memory-2026-01-01T000000Z.db");
    // A VALID SQLite database that is not an ai-memory one — the arm this
    // test names. (Until #3553 the fixture was raw garbage bytes, which
    // the lazy read-only open let through to the `memories` probe; the
    // #3553 funnel reads the schema at open, so garbage is now refused
    // one arm earlier — pinned by the `_not_sqlite_at_all_3553` sibling.)
    {
        let foreign = rusqlite::Connection::open(&bogus).unwrap();
        foreign
            .execute_batch(
                "CREATE TABLE not_ai_memory (x INTEGER); \
                 INSERT INTO not_ai_memory (x) VALUES (1);",
            )
            .unwrap();
    }

    let live_before = std::fs::metadata(&db).unwrap().len();
    let args = RestoreArgs {
        from: bogus,
        snapshot: None,
        skip_verify: true,
        latest: false,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: true,
    };
    {
        let mut out = env.output();
        let err = run_restore(&db, &args, false, &mut out)
            .expect_err("a non-ai-memory snapshot must be refused")
            .to_string();
        assert!(
            err.contains("not an ai-memory database"),
            "refusal must say it will not clobber the live corpus; got: {err}"
        );
    }
    assert_eq!(
        std::fs::metadata(&db).unwrap().len(),
        live_before,
        "a refused restore must not touch the live database"
    );
}

/// v1.0.0 #3553 — the arm BEFORE the `memories` probe: a file that is not
/// SQLite at all. The read-only funnel mirrors the resolved
/// `PRAGMA synchronous`, which makes SQLite read the schema at open, so
/// the refusal fires from the open itself. Same disposition as the #2444
/// sibling (refused before the live corpus is touched), more precise
/// message.
#[test]
fn restore_refuses_a_snapshot_that_is_not_sqlite_at_all_3553() {
    // #2970 — serialize the process-global store-url env read (resolve_store_url).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "survivor", "must not be clobbered");
    let backup_dir = db.parent().unwrap().join("backups-3553-garbage");
    std::fs::create_dir_all(&backup_dir).unwrap();
    let bogus = backup_dir.join("ai-memory-2026-01-01T000000Z.db");
    std::fs::write(&bogus, b"this is not a sqlite database at all").unwrap();

    let live_before = std::fs::metadata(&db).unwrap().len();
    let args = RestoreArgs {
        from: bogus,
        snapshot: None,
        latest: false,
        skip_verify: true,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: true,
    };
    {
        let mut out = env.output();
        let err = run_restore(&db, &args, false, &mut out)
            .expect_err("a non-SQLite snapshot must be refused")
            .to_string();
        assert!(
            err.contains("not a readable SQLite database"),
            "refusal must name the non-SQLite file; got: {err}"
        );
        assert!(
            err.contains("refusing to restore"),
            "refusal must say it will not clobber the live corpus; got: {err}"
        );
    }
    assert_eq!(
        std::fs::metadata(&db).unwrap().len(),
        live_before,
        "a refused restore must not touch the live database"
    );
}

/// Renaming `<db>` aside without its `-wal` / `-shm` left the PREVIOUS
/// database's write-ahead log beside the freshly copied snapshot, where
/// SQLite can replay stale frames INTO the restored corpus.
///
/// v1.0.0 #3131 restated the second half of this contract, and made it
/// STRONGER. The old assertion counted two `pre-restore-*-wal` /
/// `-shm` files beside the safety copy — i.e. it proved stale sidecar
/// BYTES were preserved. With the #3131 liveness probe SQLite now opens
/// and cleanly closes the target first, which checkpoints and removes
/// those sidecars, so what the safety copy has to be is a
/// self-consistent database that needs no sidecars at all. This test
/// therefore asserts the property the file-count was a proxy for: the
/// live sidecars do not survive beside the restored corpus, and the
/// rollback copy OPENS and still holds the pre-restore row.
#[test]
fn restore_moves_the_wal_and_shm_sidecars_aside_2444() {
    // #2970 — serialize the process-global store-url env read (resolve_store_url).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    let backup_dir = db.parent().unwrap().join("backups-2444-wal");
    let manifest = take_backup(&mut env, &db, &backup_dir);

    // Plant sidecars that must not survive next to the restored file.
    let live_wal = sidecar_path(&db, "-wal");
    let live_shm = sidecar_path(&db, "-shm");
    std::fs::write(&live_wal, b"stale wal frames").unwrap();
    std::fs::write(&live_shm, b"stale shm").unwrap();

    let args = RestoreArgs {
        from: backup_dir.join(&manifest.snapshot),
        snapshot: None,
        skip_verify: false,
        latest: false,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: true,
    };
    {
        let mut out = env.output();
        run_restore(&db, &args, false, &mut out).unwrap();
    }
    assert!(
        !live_wal.exists(),
        "a stale -wal beside the restored DB can be replayed into it"
    );
    assert!(!live_shm.exists(), "a stale -shm must not survive either");

    // v1.0.0 #3131 — and the safety copy is RECOVERABLE, not just
    // present: it opens as an ai-memory database and still holds the
    // row that was there before the restore.
    let aside = find_pre_restore_copy(db.parent().unwrap());
    let conn = db::open_read_only(&aside).expect("the rollback copy must open");
    let rows: i64 = conn
        .query_row(
            crate::storage::index_coverage::SQL_TOTAL_MEMORIES,
            [],
            |r| r.get(0),
        )
        .expect("the rollback copy must be queryable");
    assert_eq!(
        rows, 1,
        "the rollback copy must hold the pre-restore corpus"
    );
}

// ==================================================================
// v1.0.0 #3131 — `restore` publishes safely: liveness-gated, staged,
// integrity-verified, atomically swapped, reversible.
// ==================================================================

/// A daemon / MCP server holding the target open is the failure mode
/// that turned `fs::copy` onto a live database into corruption: the
/// holder keeps writing into the file being overwritten. Refuse — and
/// leave the target byte-for-byte as it was.
#[test]
fn restore_refuses_a_locked_target_and_leaves_it_intact_3131() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "live-row", "must survive");
    let backup_dir = db.parent().unwrap().join("backups-3131-locked");
    let manifest = take_backup(&mut env, &db, &backup_dir);

    // Stand in for the running daemon: a second connection holding the
    // exclusive lock, exactly what the liveness probe tests for.
    let holder = db::open(&db).expect("holder connection");
    holder
        .execute_batch("PRAGMA locking_mode = exclusive; BEGIN EXCLUSIVE;")
        .expect("hold the exclusive lock");

    let before = std::fs::read(&db).expect("read live db");
    let args = RestoreArgs {
        from: backup_dir.join(&manifest.snapshot),
        snapshot: None,
        skip_verify: false,
        latest: false,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: true,
    };
    {
        let mut out = env.output();
        let err =
            run_restore(&db, &args, false, &mut out).expect_err("a live target must be refused");
        let msg = err.to_string();
        assert!(msg.contains("open in another process"), "got: {msg}");
        assert!(msg.contains("#3131"), "got: {msg}");
    }
    assert_eq!(
        std::fs::read(&db).expect("read live db"),
        before,
        "a refused restore must not touch a single byte of the live database"
    );
    assert!(
        !db.parent()
            .unwrap()
            .join(format!("{}", db.file_name().unwrap().to_string_lossy()))
            .with_extension(format!("{PRE_RESTORE_INFIX}-x.db"))
            .exists(),
        "a refused restore must not leave artefacts"
    );
    drop(holder);
}

/// The staging + `PRAGMA integrity_check` gate stands between a damaged
/// replacement and the operator's corpus. The snapshot below passes the
/// #2444 structural probe and the #2445 schema stamp (its schema reads
/// fine) but carries unreferenced pages, which `integrity_check`
/// catches — and the live database must still be the original.
#[test]
fn restore_refuses_an_integrity_check_failure_and_leaves_the_original_intact_3131() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "live-row", "must survive");
    let backup_dir = db.parent().unwrap().join("backups-3131-integrity");
    let manifest = take_backup(&mut env, &db, &backup_dir);
    let snap = backup_dir.join(&manifest.snapshot);
    damage_page_accounting(&snap);

    let before = std::fs::read(&db).expect("read live db");
    let args = RestoreArgs {
        from: snap,
        snapshot: None,
        // The bytes no longer match the manifest sha; this test is about
        // the integrity gate, so skip the checksum and let the structural
        // probe + integrity_check do the refusing.
        skip_verify: true,
        latest: false,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: true,
    };
    {
        let mut out = env.output();
        let err = run_restore(&db, &args, false, &mut out)
            .expect_err("a snapshot that fails integrity_check must be refused");
        let msg = err.to_string();
        assert!(msg.contains("integrity_check"), "got: {msg}");
    }
    assert_eq!(
        std::fs::read(&db).expect("read live db"),
        before,
        "the live database must be untouched when the replacement fails verification"
    );
    let leftovers = std::fs::read_dir(db.parent().unwrap())
        .expect("read dir")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(RESTORE_TMP_INFIX))
        .count();
    assert_eq!(
        leftovers, 0,
        "the staged file must be cleaned up on refusal"
    );
}

/// Success path: the target ends up byte-identical to the snapshot, the
/// pre-restore rollback copy exists and still holds what was replaced,
/// and the rollback path is printed (and surfaced in `--json`).
#[test]
fn restore_publishes_identical_bytes_and_leaves_a_rollback_copy_3131() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "in-the-snapshot", "a");
    let backup_dir = db.parent().unwrap().join("backups-3131-ok");
    let manifest = take_backup(&mut env, &db, &backup_dir);
    // Diverge the live corpus from the snapshot so the rollback copy is
    // distinguishable from the restored file.
    seed_memory(&db, "ns", "added-after-the-backup", "b");
    let snap = backup_dir.join(&manifest.snapshot);
    let snapshot_bytes = std::fs::read(&snap).expect("read snapshot");

    let args = RestoreArgs {
        from: snap,
        snapshot: None,
        skip_verify: false,
        latest: false,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: true,
    };
    {
        let mut out = env.output();
        run_restore(&db, &args, false, &mut out).expect("restore must succeed");
    }
    assert_eq!(
        std::fs::read(&db).expect("read restored db"),
        snapshot_bytes,
        "the published database must be byte-identical to the snapshot"
    );
    // #9082 — the epoch reset is armed beside it, for the next open.
    assert!(
        crate::storage::sync_seq::epoch_reset_marker_path(&db).exists(),
        "restore must arm the sync_seq epoch reset (#9082)"
    );
    assert!(
        env.stdout_str().contains(PRE_RESTORE_INFIX),
        "the rollback path must be printed; stdout was: {}",
        env.stdout_str()
    );

    let aside = find_pre_restore_copy(db.parent().unwrap());
    let conn = db::open_read_only(&aside).expect("the rollback copy must open");
    let rows: i64 = conn
        .query_row(
            crate::storage::index_coverage::SQL_TOTAL_MEMORIES,
            [],
            |r| r.get(0),
        )
        .expect("query the rollback copy");
    assert_eq!(
        rows, 2,
        "the rollback copy must hold the corpus as it was BEFORE the restore"
    );
}

/// `--json` carries the rollback path so an automated caller never has
/// to guess the filename.
#[test]
fn restore_json_reports_the_rollback_path_3131() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    let backup_dir = db.parent().unwrap().join("backups-3131-json");
    let manifest = take_backup(&mut env, &db, &backup_dir);
    let args = RestoreArgs {
        from: backup_dir.join(&manifest.snapshot),
        snapshot: None,
        skip_verify: false,
        latest: false,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: true,
    };
    {
        let mut out = env.output();
        run_restore(&db, &args, true, &mut out).expect("restore must succeed");
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).expect("json");
    assert_eq!(v["status"].as_str(), Some("restored"));
    let rollback = v["rollback"].as_str().expect("rollback path in --json");
    assert!(rollback.contains(PRE_RESTORE_INFIX), "got: {rollback}");
    assert!(
        Path::new(rollback).exists(),
        "the reported rollback path must exist: {rollback}"
    );
}

/// A destructive verb must not proceed on silence. `--json` cannot
/// prompt (it would corrupt the envelope), so it REQUIRES `--yes`.
#[test]
fn restore_json_without_yes_is_refused_3131() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    let backup_dir = db.parent().unwrap().join("backups-3131-noyes");
    let manifest = take_backup(&mut env, &db, &backup_dir);
    let before = std::fs::read(&db).expect("read live db");
    let args = RestoreArgs {
        from: backup_dir.join(&manifest.snapshot),
        snapshot: None,
        skip_verify: false,
        latest: false,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: false,
    };
    {
        let mut out = env.output();
        let err = run_restore(&db, &args, true, &mut out)
            .expect_err("--json without --yes must be refused");
        assert_eq!(err.to_string(), RESTORE_JSON_REQUIRES_YES);
    }
    assert_eq!(
        std::fs::read(&db).expect("read live db"),
        before,
        "a refused restore must not touch the live database"
    );
}

/// The confirmation predicate itself — asserted directly so the
/// contract is pinned without driving stdin (the shape
/// `cli::forget::requires_global_confirmation` established).
#[test]
fn restore_confirmation_predicate_is_lifted_only_by_yes_3131() {
    let base = RestoreArgs {
        from: PathBuf::from("/nonexistent"),
        snapshot: None,
        skip_verify: false,
        latest: false,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: false,
    };
    assert!(restore_requires_confirmation(&base));
    let confirmed = RestoreArgs {
        yes: true,
        ..RestoreArgs {
            from: PathBuf::from("/nonexistent"),
            snapshot: None,
            skip_verify: false,
            latest: false,
            allow_unsigned_manifest: false,
            store_url: None,
            yes: false,
        }
    };
    assert!(!restore_requires_confirmation(&confirmed));
}

/// The exclusive liveness probe is a production raw open (#2445). On an
/// idle current-schema database it must succeed AND run
/// `assert_schema_not_ahead` (the Ok arm added with the funnel
/// allowlist). A schema-ahead target would refuse here rather than
/// proceeding to rewrite the live file.
#[test]
fn refuse_if_target_in_use_missing_path_is_ok_3131() {
    let env = TestEnv::fresh();
    let missing = env
        .db_path
        .parent()
        .unwrap()
        .join("no-such-restore-target.db");
    let lock = refuse_if_target_in_use(&missing)
        .expect("a missing target is the empty-corpus restore case");
    assert!(
        lock.is_none(),
        "there is nothing to lock at a missing target"
    );
}

#[test]
fn refuse_if_target_in_use_idle_current_schema_is_ok_3131() {
    let env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "idle", "row");
    let lock = refuse_if_target_in_use(&db)
        .expect("an idle current-schema database must pass the liveness probe");
    assert!(lock.is_some(), "the probe's lock must be returned, held");
}

/// `--json` without `--yes` is refused BEFORE the RW probe, so it must
/// not leave a restore-tmp artefact (consent-first, Fable gate).
#[test]
fn restore_json_without_yes_leaves_no_restore_tmp_3131() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    let backup_dir = db.parent().unwrap().join("backups-3131-noyes-tmp");
    let manifest = take_backup(&mut env, &db, &backup_dir);
    let args = RestoreArgs {
        from: backup_dir.join(&manifest.snapshot),
        snapshot: None,
        skip_verify: false,
        latest: false,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: false,
    };
    {
        let mut out = env.output();
        let _ = run_restore(&db, &args, true, &mut out);
    }
    let leftovers = std::fs::read_dir(db.parent().unwrap())
        .expect("read dir")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(RESTORE_TMP_INFIX))
        .count();
    assert_eq!(leftovers, 0, "consent refusal must not leave restore-tmp");
}

/// `stage_and_verify` never touches the target: that is the whole point
/// of staging. Pinned directly so a future refactor cannot quietly move
/// the verification after the swap.
#[test]
fn stage_and_verify_refuses_a_damaged_file_without_publishing_it_3131() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    let backup_dir = db.parent().unwrap().join("backups-3131-stage");
    let manifest = take_backup(&mut env, &db, &backup_dir);
    let snap = backup_dir.join(&manifest.snapshot);
    damage_page_accounting(&snap);

    let before = std::fs::read(&db).expect("read live db");
    let staged = sidecar_path(&db, ".stage-probe-3131");
    let err = {
        let mut out = env.output();
        stage_and_verify(&snap, &staged, &mut out, false).expect_err("damaged file must be refused")
    };
    assert!(err.to_string().contains("integrity_check"), "got: {err}");
    assert_eq!(
        std::fs::read(&db).expect("read live db"),
        before,
        "staging must never write to the target"
    );
    let _ = std::fs::remove_file(&staged);
}

/// v1.0.0 #3508 — the control that stands where `PRAGMA integrity_check`
/// stopped standing.
///
/// From schema v98 (#3401) the `inbox_namespace_aliases` VIEW heads the
/// schema hash with root page 0, which makes SQLite run
/// `integrity_check` as a PARTIAL check: it skips the freelist scan and
/// the "every page in the file is referenced" pass, and answers `ok` on a
/// snapshot carrying unaccounted pages. Before this control `run_restore`
/// PUBLISHED such a snapshot over the live corpus. The test asserts on
/// the OBSERVED verdict rather than hard-coding SQLite's behaviour, so a
/// future SQLite (or a schema shuffle) that restores the full pass makes
/// the primary gate fire instead — and the file is refused either way.
#[test]
fn stage_and_verify_refuses_pages_integrity_check_no_longer_reports_3508() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    let backup_dir = db.parent().unwrap().join("backups-3508-accounting");
    let manifest = take_backup(&mut env, &db, &backup_dir);
    let snap = backup_dir.join(&manifest.snapshot);

    // A sound snapshot must PASS both gates: this control may never
    // refuse a restore the operator is entitled to.
    let clean_staged = sidecar_path(&db, ".stage-clean-3508");
    {
        let mut out = env.output();
        stage_and_verify(&snap, &clean_staged, &mut out, false)
            .expect("a sound snapshot must verify");
    }
    let _ = std::fs::remove_file(&clean_staged);

    damage_page_accounting(&snap);
    let verdict: String = {
        let probe = db::open_read_only(&snap).expect("open damaged snapshot");
        probe
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .expect("integrity_check answers")
    };
    let staged = sidecar_path(&db, ".stage-accounting-3508");
    let err = {
        let mut out = env.output();
        stage_and_verify(&snap, &staged, &mut out, false)
            .expect_err("a snapshot with unaccounted pages must be refused")
    };
    let msg = err.to_string();
    if verdict == crate::storage::sqlite_integrity::SQLITE_INTEGRITY_OK {
        assert!(
            msg.contains("are accounted for") && msg.contains("#3508"),
            "integrity_check answered `ok` on a damaged file, so the #3508 \
             page-accounting control must be the one refusing; got: {msg}"
        );
    } else {
        assert!(msg.contains("FAILED PRAGMA integrity_check"), "got: {msg}");
    }
    let _ = std::fs::remove_file(&staged);
}

// -- helpers -------------------------------------------------------

/// v1.0.0 #3131 — make a real SQLite file fail `PRAGMA integrity_check`
/// while still opening and answering schema/count queries.
///
/// Appends five unreferenced pages and raises the header's page-count
/// field (offset 28), stamping the "version-valid-for" counter
/// (offset 92) to match the change counter (offset 24) so SQLite trusts
/// the declared size. `integrity_check` then reports the orphaned pages
/// ("Page N is never used"), which is deterministic — unlike flipping
/// bytes in a page whose role depends on the layout of the day.
pub(super) fn damage_page_accounting(path: &Path) {
    let mut bytes = std::fs::read(path).expect("read db file");
    let page_size = match u16::from_be_bytes([bytes[16], bytes[17]]) {
        1 => 65_536_usize,
        n => n as usize,
    };
    let pages = u32::from_be_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
    bytes.extend(std::iter::repeat_n(0u8, page_size * 5));
    bytes[28..32].copy_from_slice(&(pages + 5).to_be_bytes());
    // Make the declared size authoritative: version-valid-for == change counter.
    let change_counter = [bytes[24], bytes[25], bytes[26], bytes[27]];
    bytes[92..96].copy_from_slice(&change_counter);
    std::fs::write(path, &bytes).expect("write damaged db file");
}

pub(super) fn snapshot_count(dir: &Path) -> usize {
    std::fs::read_dir(dir).map_or(0, |entries| {
        entries
            .flatten()
            .filter(|e| {
                let n = e.file_name();
                let n = n.to_string_lossy();
                n.starts_with("ai-memory-") && n.ends_with(".db")
            })
            .count()
    })
}

/// v1.0.0 #3131 — locate the single `<db>.pre-restore-<ts>.db` rollback
/// copy `restore` leaves beside the target.
/// A raw connection on `path`, for tests that play ANOTHER opener (a
/// writer, a daemon) against a restore. Defined here, behind the
/// `mod tests` boundary the #2445 funnel scanner honours, so the child
/// test file (`tests/publish_3550.rs`) never reads as a production
/// raw open.
pub(super) fn raw_connection(path: &Path, flags: rusqlite::OpenFlags) -> rusqlite::Connection {
    rusqlite::Connection::open_with_flags(path, flags).expect("raw open")
}

pub(super) fn find_pre_restore_copy(dir: &Path) -> PathBuf {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let name = p.file_name().unwrap_or_default().to_string_lossy();
            name.contains(PRE_RESTORE_INFIX) && name.ends_with(".db")
        })
        .collect();
    assert_eq!(
        found.len(),
        1,
        "restore must leave exactly one rollback copy; found {found:?}"
    );
    found.remove(0)
}

/// v1.0.0 #3199 — rewrite the SIGNED payload of the manifest at `path`
/// with `edit` and re-sign it with [`test_operator_key`]: a manifest the
/// operator really signed that says something different.
pub(super) fn resign_manifest(path: &Path, edit: impl FnOnce(&mut manifest::SignedPayload)) {
    use base64::Engine;
    let text = std::fs::read_to_string(path).expect("read manifest");
    let mut m: BackupManifest = serde_json::from_str(&text).expect("manifest json");
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(m.signed_payload.as_deref().expect("a signed manifest"))
        .expect("payload base64");
    let mut payload: manifest::SignedPayload =
        serde_json::from_slice(&bytes).expect("payload json");
    edit(&mut payload);
    manifest::sign_into(&mut m, &payload, &test_operator_key()).expect("re-sign");
    std::fs::write(path, serde_json::to_string(&m).expect("json")).expect("write manifest");
}

pub(super) fn manifest_path_for(dir: &Path, snapshot: &str) -> PathBuf {
    let stem = Path::new(snapshot).file_stem().unwrap().to_string_lossy();
    dir.join(manifest_file_name(&stem))
}

/// Take a real backup and return the parsed manifest, clearing the
/// captured buffers so the caller's assertions see only their own output.
pub(super) fn take_backup(env: &mut TestEnv, db: &Path, backup_dir: &Path) -> BackupManifest {
    let args = BackupArgs {
        to: backup_dir.to_path_buf(),
        keep: 48,
        store_url: None,
    };
    // A caller's earlier command may have left output in the buffers.
    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run_backup(db, &args, true, &mut out).unwrap();
    }
    let manifest: BackupManifest = serde_json::from_str(env.stdout_str().trim()).unwrap();
    env.stdout.clear();
    env.stderr.clear();
    manifest
}

#[test]
fn restore_covers_missing_snapshot_pre_sync_post_sync_and_publish_errors() {
    use super::restore_checks::probe_staged_snapshot;

    struct SyncFailIo {
        fail_pre: bool,
        fail_post: bool,
        fail_link: bool,
        syncs: usize,
    }
    impl PublishIo for SyncFailIo {
        fn sync_dir(&mut self, _dir: &Path) -> std::io::Result<()> {
            self.syncs += 1;
            if (self.fail_pre && self.syncs == 1) || (self.fail_post && self.syncs == 2) {
                return Err(std::io::Error::other("injected sync failure"));
            }
            Ok(())
        }
        fn hard_link(&mut self, _staged: &Path, _target: &Path) -> std::io::Result<()> {
            if self.fail_link {
                return Err(std::io::Error::other("cross-device link"));
            }
            std::fs::hard_link(_staged, _target)
        }
    }

    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let base = db.parent().unwrap().to_path_buf();
    seed_memory(&db, "ns", "t", "c");
    let backup_dir = base.join("backups-cov-topup-h");
    let manifest = take_backup(&mut env, &db, &backup_dir);
    let snap = backup_dir.join(&manifest.snapshot);

    // Missing snapshot refusal (backup.rs:820).
    let missing_args = RestoreArgs {
        from: base.join("missing-snap.db"),
        snapshot: None,
        skip_verify: true,
        latest: false,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: true,
    };
    {
        let mut out = env.output();
        let mut io = RealPublishIo;
        assert!(
            run_restore_with(
                &db,
                &missing_args,
                false,
                &mut out,
                test_restore_policy(false),
                &mut io,
            )
            .is_err()
        );
    }

    // pre_sync failure under standard posture (continues) + post_sync failure warning.
    let args = RestoreArgs {
        from: snap.clone(),
        snapshot: None,
        skip_verify: false,
        latest: false,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: true,
    };
    let empty_tgt = base.join("empty-target-sync.db");
    {
        let mut out = env.output();
        let mut io = SyncFailIo {
            fail_pre: true,
            fail_post: true,
            fail_link: false,
            syncs: 0,
        };
        run_restore_with(
            &empty_tgt,
            &args,
            false,
            &mut out,
            test_restore_policy(false),
            &mut io,
        )
        .expect("standard posture warns on sync failure");
    }

    // pre_sync failure under asi_hard refuses on empty target (backup.rs:1115).
    let empty_tgt2 = base.join("empty-target-hard.db");
    {
        let mut out = env.output();
        let mut io = SyncFailIo {
            fail_pre: true,
            fail_post: false,
            fail_link: false,
            syncs: 0,
        };
        assert!(
            run_restore_with(
                &empty_tgt2,
                &args,
                false,
                &mut out,
                test_restore_policy(true),
                &mut io,
            )
            .is_err()
        );
    }

    // publish_without_replacing non-AlreadyExists error.
    {
        let mut out = env.output();
        let mut io = SyncFailIo {
            fail_pre: false,
            fail_post: false,
            fail_link: true,
            syncs: 0,
        };
        assert!(publish_without_replacing(&snap, &empty_tgt2, &snap, &mut io, &mut out).is_err());
    }

    // probe_staged_snapshot on a schema without schema_version table.
    let no_sv = base.join("no-sv.db");
    {
        let c = raw_connection(
            &no_sv,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_CREATE,
        );
        c.execute_batch("CREATE TABLE memories (id TEXT PRIMARY KEY);")
            .unwrap();
    }
    let _ = probe_staged_snapshot(&no_sv, &no_sv, &db);

    // StagedFile::ensure_unswapped detects inode replacement (types.rs:703-705).
    #[cfg(unix)]
    {
        let staged_p = base.join("swapped-staged.db");
        let sf_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&staged_p)
            .unwrap();
        let staged = StagedFile::new(staged_p.clone(), sf_file);
        staged.ensure_unswapped().unwrap();
        std::fs::remove_file(&staged_p).unwrap();
        std::fs::write(&staged_p, b"replacement").unwrap();
        assert!(staged.ensure_unswapped().is_err());
        drop(staged);
    }

    // clear_live_sidecars: remove_sidecar returns Err (backup.rs).
    struct RemoveFailIo;
    impl PublishIo for RemoveFailIo {
        fn remove_sidecar(&mut self, _path: &Path) -> std::io::Result<()> {
            Err(std::io::Error::other("cannot unlink"))
        }
    }
    let sc_base = base.join("sc-fail.db");
    std::fs::write(sidecar_path(&sc_base, "-wal"), b"w").unwrap();
    assert!(clear_live_sidecars(&sc_base, &mut RemoveFailIo).is_err());

    // clear_live_sidecars: remove_sidecar lies (Ok without unlinking).
    struct RemoveNoopIo;
    impl PublishIo for RemoveNoopIo {
        fn remove_sidecar(&mut self, _path: &Path) -> std::io::Result<()> {
            Ok(())
        }
    }
    assert!(clear_live_sidecars(&sc_base, &mut RemoveNoopIo).is_err());

    // select_snapshot --latest: renamed signed manifest & invalid RFC3339 created_at.
    let ren_dir = base.join("latest-renamed");
    let m_ren = take_backup(&mut env, &db, &ren_dir);
    let m_ren_path = manifest_path_for(&ren_dir, &m_ren.snapshot);
    resign_manifest(&m_ren_path, |p| p.snapshot = "other-name.db".into());
    {
        let mut out = env.output();
        assert!(
            select_snapshot(&ren_dir, None, true, test_restore_policy(false), &mut out).is_err()
        );
    }
    resign_manifest(&m_ren_path, |p| {
        p.snapshot = m_ren.snapshot.clone();
        p.created_at = "not-a-timestamp".into();
    });
    {
        let mut out = env.output();
        assert!(
            select_snapshot(&ren_dir, None, true, test_restore_policy(false), &mut out).is_err()
        );
    }

    // select_snapshot --latest: no manifest skips file and errors with none usable.
    let nom_dir = base.join("latest-nomani");
    std::fs::create_dir_all(&nom_dir).unwrap();
    std::fs::write(nom_dir.join("ai-memory-2026-01-01T000000Z.db"), b"x").unwrap();
    {
        let mut out = env.output();
        assert!(
            select_snapshot(&nom_dir, None, true, test_restore_policy(false), &mut out).is_err()
        );
    }
    // Also cover missing-dir refusal in select_snapshot.
    {
        let mut out = env.output();
        assert!(
            select_snapshot(
                &base.join("no-such-backup-dir"),
                None,
                true,
                test_restore_policy(false),
                &mut out,
            )
            .is_err()
        );
    }

    // cover backup.rs:1045 lock_staged failure under PublishIo (Unix-only callsite).
    #[cfg(unix)]
    {
        struct LockFailIo;
        impl PublishIo for LockFailIo {
            fn lock_staged(
                &mut self,
                _staged: &Path,
            ) -> std::result::Result<rusqlite::Connection, LockError> {
                Err(LockError::Busy("busy".into()))
            }
        }
        let lf_tgt = base.join("lock-fail-tgt.db");
        let mut out = env.output();
        assert!(
            run_restore_with(
                &lf_tgt,
                &args,
                false,
                &mut out,
                test_restore_policy(false),
                &mut LockFailIo,
            )
            .is_err()
        );
    }

    // cover backup.rs:956 checkpoint failure under PublishIo.
    struct CkFailIo;
    impl PublishIo for CkFailIo {
        fn checkpoint(&mut self, _conn: &rusqlite::Connection, _target: &Path) -> Result<()> {
            anyhow::bail!("ckpt injected failure")
        }
    }
    let ck_tgt = base.join("ck-fail-tgt.db");
    seed_memory(&ck_tgt, "ns", "old", "body");
    {
        let mut out = env.output();
        assert!(
            run_restore_with(
                &ck_tgt,
                &args,
                false,
                &mut out,
                test_restore_policy(false),
                &mut CkFailIo,
            )
            .is_err()
        );
    }
}
