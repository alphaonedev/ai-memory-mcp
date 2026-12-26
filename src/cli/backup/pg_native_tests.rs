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
    let _file = create_private(&fpath).expect("create_private new");
    assert!(fpath.exists());
    // Existing file must be refused (create_new).
    assert!(create_private(&fpath).is_err());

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
