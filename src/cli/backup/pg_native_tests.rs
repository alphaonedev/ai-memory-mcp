// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `cli::backup::pg_native` covering path selection, file
//! creation/cleanup, `block_on`, `configured_pg_url`, and pre-connect backup /
//! restore refusal branches without requiring a live PostgreSQL instance.

use super::*;
use crate::cli::backup::types::sync_dir;
use ed25519_dalek::SigningKey;
use sha2::{Digest as _, Sha256};

fn test_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7_u8; 32])
}

fn make_backup_args(to: PathBuf) -> BackupArgs {
    BackupArgs {
        to,
        keep: 48,
        store_url: None,
    }
}

fn make_restore_args(from: PathBuf) -> RestoreArgs {
    RestoreArgs {
        from,
        snapshot: None,
        latest: false,
        skip_verify: false,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: false,
    }
}

fn write_valid_signed_pair(dir: &Path, stem: &str, key: &SigningKey) -> (PathBuf, PathBuf) {
    let (data_name, manifest_name) = pair_names(stem);
    let data_path = dir.join(data_name);
    let manifest_path = dir.join(manifest_name);
    let payload: &[u8] = b"";
    std::fs::write(&data_path, payload).expect("write empty pgdata");
    let data_sha256 = hex::encode(Sha256::digest(payload));
    let body = nb::NativeDumpBody {
        domain: nb::PG_BACKUP_DOMAIN.to_string(),
        backend: nb::PG_BACKUP_BACKEND.to_string(),
        layout_version: nb::PG_BACKUP_LAYOUT_VERSION,
        schema_version: 1,
        tables: Vec::new(),
        sequences: Vec::new(),
        exclusions: Vec::new(),
        data_len: 0,
        data_sha256,
        created_at: "2026-06-01T00:00:00Z".to_string(),
        embedding_dim: Some(384),
    };
    let signed = nb::sign_pg_manifest(&body, key).expect("sign pg manifest");
    std::fs::write(
        &manifest_path,
        signed.to_json_bytes().expect("manifest json"),
    )
    .expect("write pgmanifest");
    (data_path, manifest_path)
}

#[test]
fn pair_names_create_private_note_and_remove_created_helpers() {
    let (data_name, manifest_name) = pair_names("ai-memory-2026");
    assert_eq!(data_name, "ai-memory-2026.pgdata");
    assert_eq!(manifest_name, "ai-memory-2026.pgmanifest.json");

    let dir = tempfile::tempdir().expect("tempdir");
    let fpath = dir.path().join("artifact.pgdata");
    let staged = stage_private(&fpath).expect("stage_private new");
    // Unstaged destination stays absent until sync_and_publish (DR-P1-1).
    assert!(!fpath.exists());
    let _published = staged.sync_and_publish().expect("publish staged pgdata");
    assert!(fpath.exists());
    // Existing file must be refused.
    assert!(stage_private(&fpath).is_err());

    // note_created works on normal and poisoned mutexes.
    let created = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    note_created(&created, &fpath);
    assert_eq!(created.lock().expect("lock").len(), 1);
    let poisoned = std::sync::Arc::clone(&created);
    let _ = std::thread::spawn(move || {
        let _g = poisoned.lock().expect("lock");
        panic!("poison created mutex");
    })
    .join();
    note_created(&created, &dir.path().join("second.pgdata"));
    assert_eq!(
        created
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        2
    );

    // remove_created removes existing and tolerates already-missing paths.
    let missing = dir.path().join("absent.pgdata");
    remove_created(&[fpath.as_path(), missing.as_path()]);
    assert!(!fpath.exists());

    // emit_json writes one line to stdout.
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    emit_json(&mut out, &serde_json::json!({"ok": true})).expect("emit_json");
    assert!(
        String::from_utf8(stdout)
            .expect("utf8")
            .contains("\"ok\":true")
    );
}

#[test]
fn block_on_returns_value_and_converts_worker_panic_to_error() {
    let val = block_on(|| async { 42_u32 }).expect("block_on ok");
    assert_eq!(val, 42);

    let err = block_on(|| async {
        panic!("boom-in-worker");
    })
    .expect_err("panic must map to Err");
    assert!(err.to_string().contains("panicked"));
}

#[test]
fn configured_pg_url_filters_postgres_and_non_postgres_urls() {
    // Only test explicit argv URLs when env store URL is unset in this process.
    if std::env::var_os("AI_MEMORY_STORE_URL").is_none()
        && std::env::var_os("AI_MEMORY_STORE_URL_FILE").is_none()
    {
        let pg = configured_pg_url(
            Some("postgres://u:p@localhost:5432/db?sslmode=verify-full"),
            "backup",
        )
        .expect("pg url ok");
        assert!(pg.is_some());

        let sqlite =
            configured_pg_url(Some("sqlite:///var/lib/test.db"), "backup").expect("sqlite url ok");
        assert!(sqlite.is_none());

        let none = configured_pg_url(None, "backup").expect("none ok");
        assert!(none.is_none());
    }
}

#[test]
fn select_pg_pair_covers_directory_and_file_branches() {
    let dir = tempfile::tempdir().expect("tempdir");

    // Directory + --latest -> refused.
    let mut args = make_restore_args(dir.path().to_path_buf());
    args.latest = true;
    let err = select_pg_pair(&args).expect_err("dir + latest");
    assert!(err.to_string().contains(PG_RESTORE_NEEDS_SNAPSHOT));

    // Directory + no --snapshot -> refused.
    let args = make_restore_args(dir.path().to_path_buf());
    let err = select_pg_pair(&args).expect_err("dir + no snapshot");
    assert!(err.to_string().contains(PG_RESTORE_NEEDS_SNAPSHOT));

    // Directory + invalid --snapshot values -> refused.
    for bad in ["", "a/b", "a\\b", ".", ".."] {
        let mut args = make_restore_args(dir.path().to_path_buf());
        args.snapshot = Some(bad.to_string());
        assert!(
            select_pg_pair(&args).is_err(),
            "expected refusal for snapshot={bad:?}"
        );
    }

    // Directory + plain stem, .pgdata suffix, and .pgmanifest.json suffix.
    for snap in [
        "ai-memory-2026",
        "ai-memory-2026.pgdata",
        "ai-memory-2026.pgmanifest.json",
    ] {
        let mut args = make_restore_args(dir.path().to_path_buf());
        args.snapshot = Some(snap.to_string());
        let (data, manifest) = select_pg_pair(&args).expect("valid dir snapshot");
        assert_eq!(data, dir.path().join("ai-memory-2026.pgdata"));
        assert_eq!(manifest, dir.path().join("ai-memory-2026.pgmanifest.json"));
    }

    // Direct file paths: .pgdata, .pgmanifest.json, unsupported suffix, and root (no file_name).
    let data_file = dir.path().join("ai-memory-2026.pgdata");
    let manifest_file = dir.path().join("ai-memory-2026.pgmanifest.json");
    std::fs::write(&data_file, b"").expect("touch data");
    std::fs::write(&manifest_file, b"").expect("touch manifest");

    let (d1, m1) = select_pg_pair(&make_restore_args(data_file.clone())).expect("file pgdata");
    assert_eq!((d1, m1), (data_file.clone(), manifest_file.clone()));

    let (d2, m2) =
        select_pg_pair(&make_restore_args(manifest_file.clone())).expect("file pgmanifest");
    assert_eq!((d2, m2), (data_file, manifest_file));

    let sqlite_file = dir.path().join("ai-memory-2026.db");
    std::fs::write(&sqlite_file, b"").expect("touch db");
    let err = select_pg_pair(&make_restore_args(sqlite_file)).expect_err("wrong suffix");
    assert!(err.to_string().contains("not a PostgreSQL backup file"));
}

#[test]
fn run_pg_backup_refuses_missing_key_and_unreachable_store_without_partials() {
    let dir = tempfile::tempdir().expect("tempdir");
    let args = make_backup_args(dir.path().join("out"));
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();

    // 1. No signing key -> PG_BACKUP_NEEDS_SIGNING_KEY, directory never created.
    let no_key_policy = BackupPolicy {
        asi_hard: false,
        signer: Err("no operator key".to_string()),
        anchor: None,
        sync_dir,
        remove_file: |p| std::fs::remove_file(p),
    };
    {
        let mut out = CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        let err = run_pg_backup(
            "postgres://u:p@127.0.0.1:1/db?sslmode=verify-full",
            &args,
            false,
            &mut out,
            &no_key_policy,
        )
        .expect_err("missing key must fail");
        assert!(err.to_string().contains(PG_BACKUP_NEEDS_SIGNING_KEY));
    }
    assert!(!args.to.exists());

    // 2. Valid key + malformed/unreachable PG URL -> fails cleanly with no partial files.
    let key = test_signing_key();
    let ok_policy = BackupPolicy {
        asi_hard: false,
        signer: Ok(key.clone()),
        anchor: Some(key.verifying_key()),
        sync_dir,
        remove_file: |p| std::fs::remove_file(p),
    };
    {
        let mut out = CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        let err = run_pg_backup(
            "postgres://u:p@127.0.0.1:notaport/db?sslmode=verify-full",
            &args,
            true,
            &mut out,
            &ok_policy,
        )
        .expect_err("unreachable pg must fail");
        assert!(err.to_string().contains("no partial file was kept"));
    }
    assert!(!args.to.exists());
}

#[test]
fn run_pg_restore_refuses_unverified_missing_anchor_confirmation_and_unreachable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = test_signing_key();
    let anchor = key.verifying_key();
    let (data_path, _manifest_path) = write_valid_signed_pair(dir.path(), "ai-memory-unit", &key);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();

    let policy_with_anchor = RestorePolicy {
        asi_hard: false,
        anchor: Some(anchor),
    };

    // 1. --skip-verify and --allow-unsigned-manifest refused.
    for (skip_verify, allow_unsigned) in [(true, false), (false, true)] {
        let mut args = make_restore_args(data_path.clone());
        args.skip_verify = skip_verify;
        args.allow_unsigned_manifest = allow_unsigned;
        let mut out = CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        let err = run_pg_restore(
            "postgres://u:p@127.0.0.1:1/db?sslmode=verify-full",
            &args,
            false,
            &mut out,
            policy_with_anchor,
        )
        .expect_err("unverified flags refused");
        assert!(err.to_string().contains(PG_RESTORE_REFUSES_UNVERIFIED));
    }

    // 2. Missing anchor refused.
    {
        let args = make_restore_args(data_path.clone());
        let mut out = CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        let err = run_pg_restore(
            "postgres://u:p@127.0.0.1:1/db?sslmode=verify-full",
            &args,
            false,
            &mut out,
            RestorePolicy {
                asi_hard: false,
                anchor: None,
            },
        )
        .expect_err("missing anchor refused");
        assert!(err.to_string().contains(PG_RESTORE_NEEDS_ANCHOR));
    }

    // 3. Missing manifest / missing data refused.
    {
        let absent = dir.path().join("ai-memory-absent.pgdata");
        let args = make_restore_args(absent);
        let mut out = CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        assert!(
            run_pg_restore(
                "postgres://u:p@127.0.0.1:1/db?sslmode=verify-full",
                &args,
                false,
                &mut out,
                policy_with_anchor,
            )
            .is_err()
        );
    }

    // 4. Valid signed backup + yes=false + json_out=true -> RESTORE_JSON_REQUIRES_YES.
    {
        let args = make_restore_args(data_path.clone());
        let mut out = CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        let err = run_pg_restore(
            "postgres://u:p@127.0.0.1:1/db?sslmode=verify-full",
            &args,
            true,
            &mut out,
            policy_with_anchor,
        )
        .expect_err("json without --yes refused");
        assert!(err.to_string().contains(RESTORE_JSON_REQUIRES_YES));
    }

    // 5. Valid signed backup + yes=false + json_out=false (non-tty) -> RESTORE_NON_INTERACTIVE_REQUIRES_YES.
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        let args = make_restore_args(data_path.clone());
        let mut out = CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        let err = run_pg_restore(
            "postgres://u:p@127.0.0.1:1/db?sslmode=verify-full",
            &args,
            false,
            &mut out,
            policy_with_anchor,
        )
        .expect_err("non-tty without --yes refused");
        assert!(
            err.to_string()
                .contains(RESTORE_NON_INTERACTIVE_REQUIRES_YES)
        );
    }

    // 6. Valid signed backup + yes=true + unreachable PG URL -> hits connect_for_restore error path.
    {
        let mut args = make_restore_args(data_path);
        args.yes = true;
        let mut out = CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        assert!(
            run_pg_restore(
                "postgres://u:p@127.0.0.1:notaport/db?sslmode=verify-full",
                &args,
                true,
                &mut out,
                policy_with_anchor,
            )
            .is_err()
        );
    }
}

fn write_signed_pg_pair(dir: &Path, id: &str, created_at: &str, key: &SigningKey) {
    let (data_name, manifest_name) = pair_names(id);
    let payload = format!("pg-dump-bytes-{id}");
    std::fs::write(dir.join(&data_name), payload.as_bytes()).expect("write pgdata");
    let digest = hex::encode(Sha256::digest(payload.as_bytes()));
    let body = nb::NativeDumpBody {
        domain: nb::PG_BACKUP_DOMAIN.to_string(),
        backend: nb::PG_BACKUP_BACKEND.to_string(),
        layout_version: nb::PG_BACKUP_LAYOUT_VERSION,
        schema_version: 1,
        tables: Vec::new(),
        sequences: Vec::new(),
        exclusions: Vec::new(),
        data_len: u64::try_from(payload.len()).expect("len"),
        data_sha256: digest,
        created_at: created_at.to_string(),
        embedding_dim: None,
    };
    let signed = nb::sign_pg_manifest(&body, key).expect("sign pg manifest");
    let bytes = signed.to_json_bytes().expect("serialize manifest");
    std::fs::write(dir.join(&manifest_name), bytes).expect("write manifest");
}

#[test]
fn sre_p1_5_pg_backup_rotation_keeps_newest_and_preserves_unverified() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = SigningKey::from_bytes(&[0x5Au8; 32]);
    let anchor = key.verifying_key();

    write_signed_pg_pair(
        dir.path(),
        "ai-memory-2026-01-01T000000Z",
        "2026-01-01T00:00:00Z",
        &key,
    );
    write_signed_pg_pair(
        dir.path(),
        "ai-memory-2026-01-02T000000Z",
        "2026-01-02T00:00:00Z",
        &key,
    );
    write_signed_pg_pair(
        dir.path(),
        "ai-memory-2026-01-03T000000Z",
        "2026-01-03T00:00:00Z",
        &key,
    );
    write_signed_pg_pair(
        dir.path(),
        "ai-memory-2026-01-04T000000Z",
        "2026-01-04T00:00:00Z",
        &key,
    );
    // Unverified backup (no manifest) must NEVER be deleted by rotation.
    let unverified = dir.path().join("ai-memory-2026-01-05T000000Z.pgdata");
    std::fs::write(&unverified, b"unverified").expect("write unverified");

    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
    let report = prune_old_pg_backups(
        dir.path(),
        2,
        Some(&anchor),
        |p| std::fs::remove_file(p),
        &mut out,
    )
    .expect("prune_old_pg_backups");

    assert_eq!(
        report.removed.len(),
        2,
        "must remove 2 oldest verified backups: {report:?}"
    );
    assert!(
        report
            .removed
            .contains(&"ai-memory-2026-01-01T000000Z.pgdata".to_string())
    );
    assert!(
        report
            .removed
            .contains(&"ai-memory-2026-01-02T000000Z.pgdata".to_string())
    );
    assert_eq!(
        report.kept_unverified,
        vec!["ai-memory-2026-01-05T000000Z.pgdata".to_string()]
    );
    assert!(report.remove_failures.is_empty());

    // Oldest 2 pairs removed, newest 2 pairs kept, unverified kept.
    assert!(
        !dir.path()
            .join("ai-memory-2026-01-01T000000Z.pgdata")
            .exists()
    );
    assert!(
        !dir.path()
            .join("ai-memory-2026-01-01T000000Z.pgmanifest.json")
            .exists()
    );
    assert!(
        !dir.path()
            .join("ai-memory-2026-01-02T000000Z.pgdata")
            .exists()
    );
    assert!(
        !dir.path()
            .join("ai-memory-2026-01-02T000000Z.pgmanifest.json")
            .exists()
    );
    assert!(
        dir.path()
            .join("ai-memory-2026-01-03T000000Z.pgdata")
            .exists()
    );
    assert!(
        dir.path()
            .join("ai-memory-2026-01-04T000000Z.pgdata")
            .exists()
    );
    assert!(unverified.exists());
}

#[test]
fn sre_p1_5_manifest_replay_copies_cannot_evict_genuine_backups() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = SigningKey::from_bytes(&[0x5Bu8; 32]);
    let anchor = key.verifying_key();

    let id1 = "ai-memory-2026-01-01T000000Z";
    let id2 = "ai-memory-2026-01-02T000000Z";
    write_signed_pg_pair(dir.path(), id1, "2026-01-01T00:00:00Z", &key);
    write_signed_pg_pair(dir.path(), id2, "2026-01-02T00:00:00Z", &key);

    let src_manifest = dir.path().join(pair_names(id2).1);
    let src_data = dir.path().join(pair_names(id2).0);
    let src_len = std::fs::metadata(&src_data).expect("meta").len();

    // Replay 1: copied signed manifest paired with a 0-byte stub .pgdata.
    let empty_id = "ai-memory-zzzz-empty";
    std::fs::write(dir.path().join(pair_names(empty_id).0), b"").expect("0-byte stub");
    std::fs::copy(&src_manifest, dir.path().join(pair_names(empty_id).1)).expect("copy manifest 1");

    // Replay 2: copied signed manifest paired with same-length garbage sorting
    // BEFORE `2026-...` — MUST NOT hijack `verified` from genuine `id2`!
    let early_fake_id = "ai-memory-0000-samelen";
    let same_len_bytes = vec![b'X'; usize::try_from(src_len).expect("len")];
    std::fs::write(
        dir.path().join(pair_names(early_fake_id).0),
        &same_len_bytes,
    )
    .expect("early same-len stub");
    std::fs::copy(&src_manifest, dir.path().join(pair_names(early_fake_id).1))
        .expect("copy manifest 2");

    // Replay 3: same-length garbage sorting AFTER `2026-...`.
    let late_fake_id = "ai-memory-zzzz-samelen";
    std::fs::write(dir.path().join(pair_names(late_fake_id).0), &same_len_bytes)
        .expect("late same-len stub");
    std::fs::copy(&src_manifest, dir.path().join(pair_names(late_fake_id).1))
        .expect("copy manifest 3");

    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
    // keep = 2: BOTH genuine backups MUST survive; genuine `id2` must NOT be
    // misclassified as `kept_unverified` even though `0000-samelen` sorted first.
    let report = prune_old_pg_backups(
        dir.path(),
        2,
        Some(&anchor),
        |p| std::fs::remove_file(p),
        &mut out,
    )
    .expect("prune_old_pg_backups");

    assert!(
        report.removed.is_empty(),
        "replayed manifests must NEVER evict distinct genuine backups: {report:?}"
    );
    assert!(
        report.kept_unverified.contains(&pair_names(empty_id).0),
        "0-byte replay must be kept_unverified: {report:?}"
    );
    assert!(
        report
            .kept_unverified
            .contains(&pair_names(early_fake_id).0),
        "early-sorting same-len fake must be kept_unverified: {report:?}"
    );
    assert!(
        report.kept_unverified.contains(&pair_names(late_fake_id).0),
        "late-sorting same-len fake must be kept_unverified: {report:?}"
    );
    assert!(
        !report.kept_unverified.contains(&pair_names(id2).0),
        "genuine id2 must remain verified and NOT be hijacked into kept_unverified: {report:?}"
    );
    assert!(dir.path().join(pair_names(id1).0).exists());
    assert!(dir.path().join(pair_names(id2).0).exists());

    // Replay 4: exact manifest + data copy sorting BEFORE `2026-...`.
    // Both colliding copies must land in `kept_unverified` (neither deleted,
    // neither consumes extra keep slots, no hijack).
    let exact_copy_id = "ai-memory-0000-exactcopy";
    std::fs::copy(&src_data, dir.path().join(pair_names(exact_copy_id).0))
        .expect("copy exact data");
    std::fs::copy(&src_manifest, dir.path().join(pair_names(exact_copy_id).1))
        .expect("copy exact manifest");

    let mut out_buf2 = Vec::new();
    let mut err_buf2 = Vec::new();
    let mut out2 = CliOutput::from_std(&mut out_buf2, &mut err_buf2);
    let report2 = prune_old_pg_backups(
        dir.path(),
        1,
        Some(&anchor),
        |p| std::fs::remove_file(p),
        &mut out2,
    )
    .expect("prune_old_pg_backups exact copy");

    assert!(
        report2.removed.is_empty(),
        "exact copy collision must not evict distinct genuine id1: {report2:?}"
    );
    assert!(
        report2
            .kept_unverified
            .contains(&pair_names(exact_copy_id).0),
        "exact copy must be kept_unverified: {report2:?}"
    );
    assert!(
        report2.kept_unverified.contains(&pair_names(id2).0),
        "colliding duplicate pair must both be preserved in kept_unverified: {report2:?}"
    );
    assert!(dir.path().join(pair_names(id1).0).exists());
    assert!(dir.path().join(pair_names(id2).0).exists());
    assert!(dir.path().join(pair_names(exact_copy_id).0).exists());
}

#[cfg(unix)]
#[test]
fn sre_p1_5_symlinks_classified_unverified_and_never_followed_or_deleted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let external = tempfile::tempdir().expect("external dir");
    let key = SigningKey::from_bytes(&[0x5Cu8; 32]);
    let anchor = key.verifying_key();

    let id1 = "ai-memory-2026-01-01T000000Z";
    let id2 = "ai-memory-2026-01-02T000000Z";
    write_signed_pg_pair(dir.path(), id1, "2026-01-01T00:00:00Z", &key);
    write_signed_pg_pair(dir.path(), id2, "2026-01-02T00:00:00Z", &key);

    // Prepare a valid external pair and symlink data (pair A) + manifest (pair B).
    let ext_id = "ai-memory-2026-01-03T000000Z";
    write_signed_pg_pair(external.path(), ext_id, "2026-01-03T00:00:00Z", &key);
    let (ext_data_name, ext_mf_name) = pair_names(ext_id);

    let sym_data_id = "ai-memory-2026-01-03T000001Z";
    std::os::unix::fs::symlink(
        external.path().join(&ext_data_name),
        dir.path().join(pair_names(sym_data_id).0),
    )
    .expect("symlink pgdata");
    std::fs::copy(
        external.path().join(&ext_mf_name),
        dir.path().join(pair_names(sym_data_id).1),
    )
    .expect("copy manifest for sym data");

    let sym_mf_id = "ai-memory-2026-01-03T000002Z";
    std::fs::copy(
        external.path().join(&ext_data_name),
        dir.path().join(pair_names(sym_mf_id).0),
    )
    .expect("copy data for sym manifest");
    std::os::unix::fs::symlink(
        external.path().join(&ext_mf_name),
        dir.path().join(pair_names(sym_mf_id).1),
    )
    .expect("symlink pgmanifest");

    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
    let report = prune_old_pg_backups(
        dir.path(),
        2,
        Some(&anchor),
        |p| std::fs::remove_file(p),
        &mut out,
    )
    .expect("prune_old_pg_backups");

    assert!(
        report.removed.is_empty(),
        "symlinked backups must not consume keep slots or evict genuine backups: {report:?}"
    );
    assert!(
        report.kept_unverified.contains(&pair_names(sym_data_id).0),
        "symlinked .pgdata must be kept_unverified: {report:?}"
    );
    assert!(
        report.kept_unverified.contains(&pair_names(sym_mf_id).0),
        "symlinked .pgmanifest.json must be kept_unverified: {report:?}"
    );
    assert!(
        std::fs::symlink_metadata(dir.path().join(pair_names(sym_data_id).0)).is_ok(),
        "symlinked .pgdata must never be deleted"
    );
    assert!(
        std::fs::symlink_metadata(dir.path().join(pair_names(sym_mf_id).1)).is_ok(),
        "symlinked .pgmanifest.json must never be deleted"
    );
    assert!(external.path().join(&ext_data_name).exists());
    assert!(external.path().join(&ext_mf_name).exists());
}

#[test]
fn sre_p1_5_keep_zero_deletes_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = SigningKey::from_bytes(&[0x5Du8; 32]);
    let anchor = key.verifying_key();

    let id1 = "ai-memory-2026-01-01T000000Z";
    let id2 = "ai-memory-2026-01-02T000000Z";
    write_signed_pg_pair(dir.path(), id1, "2026-01-01T00:00:00Z", &key);
    write_signed_pg_pair(dir.path(), id2, "2026-01-02T00:00:00Z", &key);

    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
    let report = prune_old_pg_backups(
        dir.path(),
        0,
        Some(&anchor),
        |p| std::fs::remove_file(p),
        &mut out,
    )
    .expect("prune_old_pg_backups keep=0");

    assert!(report.removed.is_empty());
    assert!(report.kept_unverified.is_empty());
    assert!(report.remove_failures.is_empty());
    assert!(dir.path().join(pair_names(id1).0).exists());
    assert!(dir.path().join(pair_names(id2).0).exists());
}
