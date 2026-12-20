// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Focused coverage tests for `cli::backup`.

use super::*;
use std::io;

struct FailingWriter;

impl io::Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "injected stderr failure",
        ))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct OkHardLinkIo {
    fail_pre_sync: bool,
    fail_post_sync: bool,
    sync_calls: usize,
}

impl PublishIo for OkHardLinkIo {
    fn hard_link(&mut self, _staged: &Path, _target: &Path) -> io::Result<()> {
        Ok(())
    }
    fn sync_dir(&mut self, _dir: &Path) -> io::Result<()> {
        self.sync_calls += 1;
        if self.sync_calls == 1 && self.fail_pre_sync {
            return Err(io::Error::other("injected pre sync failure"));
        }
        if self.sync_calls >= 2 && self.fail_post_sync {
            return Err(io::Error::other("injected post sync failure"));
        }
        Ok(())
    }
}

fn failing_sync_dir(_dir: &Path) -> io::Result<()> {
    Err(io::Error::other("injected backup sync_dir failure"))
}

fn work_dir(env: &TestEnv) -> PathBuf {
    env.db_path
        .parent()
        .expect("db_path has parent directory")
        .to_path_buf()
}

#[test]
fn cov_l_publish_without_replacing_warns_when_staged_unlink_fails() {
    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir.path().join("target.db");
    let staged = dir.path().join("missing-staged.db");
    let snapshot = dir.path().join("snap.db");
    let mut io = OkHardLinkIo {
        fail_pre_sync: false,
        fail_post_sync: false,
        sync_calls: 0,
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    publish_without_replacing(&staged, &target, &snapshot, &mut io, &mut out)
        .expect("unlink failure after link warns instead of erroring");
    let err_text = String::from_utf8_lossy(&stderr);
    assert!(
        err_text.contains("could not remove the staging name"),
        "got: {err_text}"
    );
}

#[test]
fn cov_l_copy_into_new_file_and_stage_snapshot_refuse_existing_dest() {
    let dir = tempfile::tempdir().expect("tempdir");
    let snap = dir.path().join("snap.db");
    let staged = dir.path().join("staged.db");
    std::fs::write(&snap, b"source").expect("write snap");
    std::fs::write(&staged, b"already-here").expect("write staged");

    let err = stage_snapshot(&snap, &staged).expect_err("existing staged file must fail");
    let msg = format!("{err:#}");
    assert!(msg.contains("staging the restore at"), "got: {msg}");
}

#[test]
fn cov_l_run_backup_error_and_non_durable_arms() {
    let mut env = TestEnv::fresh();
    let work = work_dir(&env);
    let db_path = env.db_path.clone();
    seed_memory(&db_path, "test", "cov-l-seed", "body");

    // 1. Passing a regular file as `--to` fails create_dir_all.
    let file_as_dir = work.join("not-a-dir");
    std::fs::write(&file_as_dir, b"file").expect("write file");
    let bad_args = BackupArgs {
        to: file_as_dir,
        keep: 0,
        store_url: None,
    };
    let mut out = env.output();
    let err = run_backup(&db_path, &bad_args, false, &mut out)
        .expect_err("regular file backup dir must fail");
    assert!(format!("{err:#}").contains("creating backup dir"));

    // 2. Non-durable backup logs WARNING and skips rotation.
    let backup_dir = work.join("backups");
    let non_durable = BackupPolicy {
        asi_hard: false,
        signer: Ok(test_operator_key()),
        anchor: Some(test_operator_key().verifying_key()),
        sync_dir: failing_sync_dir,
        remove_file: |path| std::fs::remove_file(path),
    };
    let args = BackupArgs {
        to: backup_dir.clone(),
        keep: 1,
        store_url: None,
    };
    env.stderr.clear();
    let mut out = env.output();
    run_backup_with(&db_path, &args, false, &mut out, &non_durable)
        .expect("standard posture reports non-durable backup");
    assert!(
        env.stderr_str().contains("NOT durable"),
        "expected non-durable warning"
    );

    // 3. Call the real `super::super::run_backup` entry point (exercises default remove_file closure).
    let public_backup_dir = work.join("backups-public");
    let args_keep = BackupArgs {
        to: public_backup_dir,
        keep: 1,
        store_url: None,
    };
    let mut out = env.output();
    super::super::run_backup(&db_path, &args_keep, false, &mut out)
        .expect("public run_backup wrapper succeeds");
}

#[test]
fn cov_l_run_backup_schema_stamp_error_arm() {
    let mut env = TestEnv::fresh();
    let work = work_dir(&env);
    let db_path = env.db_path.clone();
    seed_memory(&db_path, "test", "seed", "body");
    let conn = db::open(&db_path).expect("open db");
    conn.execute_batch("DROP TABLE schema_version; CREATE TABLE schema_version (wrong_col TEXT);")
        .expect("break schema_version");
    drop(conn);

    let args = BackupArgs {
        to: work.join("backups"),
        keep: 0,
        store_url: None,
    };
    let mut out = env.output();
    let _ = run_backup(&db_path, &args, false, &mut out);
}

#[test]
fn cov_l_run_restore_arm_epoch_reset_failure() {
    let mut env = TestEnv::fresh();
    let work = work_dir(&env);
    let db_path = env.db_path.clone();
    seed_memory(&db_path, "test", "seed", "body");

    let backup_dir = work.join("backups");
    let snap = take_backup(&mut env, &db_path, &backup_dir);
    let target = work.join("restore-target.db");
    let marker = crate::storage::sync_seq::epoch_reset_marker_path(&target);
    std::fs::create_dir_all(&marker).expect("plant directory at epoch reset marker");

    let args = RestoreArgs {
        from: backup_dir,
        snapshot: Some(snap.snapshot),
        latest: false,
        yes: true,
        skip_verify: false,
        allow_unsigned_manifest: false,
        store_url: None,
    };
    let mut out = env.output();
    let err = run_restore(&target, &args, false, &mut out)
        .expect_err("directory at epoch reset marker must fail restore");
    assert!(
        format!("{err:#}").contains("arming the sync_seq epoch reset"),
        "got: {err:#}"
    );
}

#[test]
fn cov_l_run_restore_non_durable_and_unverified_stderr_error_arms() {
    let mut env = TestEnv::fresh();
    let work = work_dir(&env);
    let db_path = env.db_path.clone();
    seed_memory(&db_path, "test", "seed", "body");

    let backup_dir = work.join("backups");
    let snap = take_backup(&mut env, &db_path, &backup_dir);
    let target = work.join("restore-stderr.db");

    // Pre-sync warning write failure (`L1129`).
    let args = RestoreArgs {
        from: backup_dir.clone(),
        snapshot: Some(snap.snapshot.clone()),
        latest: false,
        yes: true,
        skip_verify: false,
        allow_unsigned_manifest: false,
        store_url: None,
    };
    let mut stdout = Vec::new();
    let mut failing = FailingWriter;
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut failing,
    };
    let mut io = OkHardLinkIo {
        fail_pre_sync: true,
        fail_post_sync: false,
        sync_calls: 0,
    };
    let _ = run_restore_with(
        &target,
        &args,
        false,
        &mut out,
        test_restore_policy(false),
        &mut io,
    );

    // `--skip-verify` warning write failure (`L749`, `L836`).
    let skip_args = RestoreArgs {
        from: backup_dir.clone(),
        snapshot: Some(snap.snapshot.clone()),
        latest: false,
        yes: true,
        skip_verify: true,
        allow_unsigned_manifest: false,
        store_url: None,
    };
    let mut stdout = Vec::new();
    let mut failing = FailingWriter;
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut failing,
    };
    let _ = run_restore(&target, &skip_args, false, &mut out);

    // Post-sync warning write failure (`L1166`).
    let mut stdout = Vec::new();
    let mut failing = FailingWriter;
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut failing,
    };
    let mut post_io = OkHardLinkIo {
        fail_pre_sync: false,
        fail_post_sync: true,
        sync_calls: 0,
    };
    let _ = run_restore_with(
        &work.join("restore-post-stderr.db"),
        &args,
        false,
        &mut out,
        test_restore_policy(false),
        &mut post_io,
    );

    // `publish_without_replacing` warning write failure (`L159`).
    let mut stdout = Vec::new();
    let mut failing = FailingWriter;
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut failing,
    };
    let mut ok_io = OkHardLinkIo {
        fail_pre_sync: false,
        fail_post_sync: false,
        sync_calls: 0,
    };
    let _ = publish_without_replacing(
        &work.join("no-such-staged.db"),
        &work.join("no-such-target.db"),
        &backup_dir.join(&snap.snapshot),
        &mut ok_io,
        &mut out,
    );

    // `run_backup_with` non-durable warning write failure (`L695`).
    let non_durable = BackupPolicy {
        asi_hard: false,
        signer: Ok(test_operator_key()),
        anchor: Some(test_operator_key().verifying_key()),
        sync_dir: failing_sync_dir,
        remove_file: |path| std::fs::remove_file(path),
    };
    let nd_args = BackupArgs {
        to: work.join("backups-nd-stderr"),
        keep: 0,
        store_url: None,
    };
    let mut stdout = Vec::new();
    let mut failing = FailingWriter;
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut failing,
    };
    let _ = run_backup_with(&db_path, &nd_args, false, &mut out, &non_durable);

    // Unsigned backup + `--allow-unsigned-manifest` warning write failure (`L852`).
    let unsigned_dir = work.join("backups-unsigned");
    let unsigned_policy = BackupPolicy {
        asi_hard: false,
        signer: Err("no key".to_string()),
        anchor: None,
        sync_dir,
        remove_file: |path| std::fs::remove_file(path),
    };
    let unsigned_args = BackupArgs {
        to: unsigned_dir.clone(),
        keep: 0,
        store_url: None,
    };
    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run_backup_with(&db_path, &unsigned_args, true, &mut out, &unsigned_policy)
            .expect("unsigned backup succeeds");
    }
    let unsigned_manifest: BackupManifest =
        serde_json::from_str(env.stdout_str().trim()).expect("parse unsigned manifest");
    let allow_unsigned = RestoreArgs {
        from: unsigned_dir,
        snapshot: Some(unsigned_manifest.snapshot),
        latest: false,
        yes: true,
        skip_verify: false,
        allow_unsigned_manifest: true,
        store_url: None,
    };
    let mut stdout = Vec::new();
    let mut failing = FailingWriter;
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut failing,
    };
    let _ = run_restore_with(
        &work.join("restore-unsigned-stderr.db"),
        &allow_unsigned,
        false,
        &mut out,
        RestorePolicy {
            asi_hard: false,
            anchor: None,
        },
        &mut RealPublishIo,
    );
}
