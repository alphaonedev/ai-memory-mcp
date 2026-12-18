// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Core backup, manifest, and store-guard unit tests for `cli::backup`.

use super::*;
use crate::cli::test_utils::{TestEnv, seed_memory};

/// v1.0.0 #3199 — the fixed operator key every test in this module signs
/// and verifies with. Tests never read the operator's real key directory.
pub(super) fn test_operator_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[0x31; 32])
}

/// v1.0.0 #3199 — standard posture, signing with and verifying against
/// [`test_operator_key`].
pub(super) fn test_backup_policy() -> BackupPolicy {
    backup_policy(
        false,
        Ok(test_operator_key()),
        Some(test_operator_key().verifying_key()),
    )
}

/// v1.0.0 #3199 — a backup policy with real filesystem hooks.
pub(super) fn backup_policy(
    asi_hard: bool,
    signer: std::result::Result<ed25519_dalek::SigningKey, String>,
    anchor: Option<ed25519_dalek::VerifyingKey>,
) -> BackupPolicy {
    BackupPolicy {
        asi_hard,
        signer,
        anchor,
        sync_dir,
        remove_file: |path| std::fs::remove_file(path),
    }
}

/// v1.0.0 #3199 — a restore policy that verifies against
/// [`test_operator_key`].
pub(super) fn test_restore_policy(asi_hard: bool) -> RestorePolicy {
    RestorePolicy {
        asi_hard,
        anchor: Some(test_operator_key().verifying_key()),
    }
}

/// v1.0.0 #3199 — the tests' `run_backup`: the production handler with
/// the posture and keys injected (this shadows the glob-imported
/// `super::run_backup`, whose only extra work is resolving them from the
/// environment).
pub(super) fn run_backup(
    db_path: &Path,
    args: &BackupArgs,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    run_backup_with(db_path, args, json_out, out, &test_backup_policy())
}

/// v1.0.0 #3199 — the tests' `run_restore`, shadowing `super::run_restore`
/// the same way [`run_backup`] does.
pub(super) fn run_restore(
    db_path: &Path,
    args: &RestoreArgs,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    run_restore_with(
        db_path,
        args,
        json_out,
        out,
        test_restore_policy(false),
        &mut RealPublishIo,
    )
}

/// v1.0.0 #2572 — the shared class-(a) funnel returns the typed Postgres
/// refusal (naming the HTTP-daemon remedy, DSN-redacted) on a `postgres://`
/// store URL, and is byte-transparent (returns the `--db` path unchanged)
/// when no store URL is configured. In-process env mutation is serialised
/// through the shared `StoreUrlEnvGuard` (#2146).
#[test]
fn refuse_pg_store_typed_refusal_on_postgres_url_2572() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    // SAFETY: env mutation is serialized by the `StoreUrlEnvGuard`; these keys
    // are read only by `resolve_store_url`, held for this whole test.
    unsafe {
        std::env::remove_var(crate::store_url::STORE_URL_ENV);
        std::env::remove_var(crate::store_url::STORE_URL_FILE_ENV);
    }

    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();

    // 1) No store URL → transparent pass-through of the --db path.
    {
        let mut out = env.output();
        let resolved =
            refuse_pg_store(&db, "store", &mut out).expect("no store URL → pass-through");
        assert_eq!(
            resolved, db,
            "with no store URL the guard must return the --db path unchanged (#2572)"
        );
    }

    // 2) postgres:// → typed refusal, HTTP-daemon remedy, password redacted.
    // SAFETY: see above.
    unsafe {
        std::env::set_var(
            crate::store_url::STORE_URL_ENV,
            "postgres://ai_memory:hunter2@127.0.0.1:5432/ai_memory",
        );
    }
    {
        let mut out = env.output();
        let err =
            refuse_pg_store(&db, "store", &mut out).expect_err("postgres:// must refuse (#2572)");
        let msg = err.to_string();
        assert!(msg.contains("#2572"), "refusal must cite #2572: {msg}");
        assert!(
            msg.contains("HTTP daemon"),
            "refusal must name the HTTP-daemon remedy, not pg_dump: {msg}"
        );
        assert!(
            !msg.contains("hunter2"),
            "refusal must redact the DSN password"
        );
    }
    // SAFETY: see above.
    unsafe {
        std::env::remove_var(crate::store_url::STORE_URL_ENV);
    }
}

#[test]
fn test_backup_happy_path_creates_snapshot_and_manifest() {
    // #2970 — serialize the process-global store-url env read (resolve_store_url).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    let backup_dir = db.parent().unwrap().join("backups-x1");
    let args = BackupArgs {
        to: backup_dir.clone(),
        keep: 48,
        store_url: None,
    };
    {
        let mut out = env.output();
        run_backup(&db, &args, false, &mut out).unwrap();
    }
    // At least one snapshot + manifest must exist.
    let mut snap_count = 0;
    let mut manifest_count = 0;
    for entry in std::fs::read_dir(&backup_dir).unwrap().flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if s.starts_with("ai-memory-") && s.ends_with(".db") {
            snap_count += 1;
        }
        if s.ends_with(".manifest.json") {
            manifest_count += 1;
        }
    }
    assert!(snap_count >= 1, "expected at least one snapshot");
    assert!(manifest_count >= 1, "expected at least one manifest");
    assert!(env.stdout_str().contains("Snapshot:"));
}

#[test]
fn test_backup_json_emits_manifest_with_sha256() {
    // #2970 — serialize the process-global store-url env read (resolve_store_url).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    let backup_dir = db.parent().unwrap().join("backups-x2");
    let args = BackupArgs {
        to: backup_dir,
        keep: 48,
        store_url: None,
    };
    {
        let mut out = env.output();
        run_backup(&db, &args, true, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert!(v["sha256"].is_string());
    let sha = v["sha256"].as_str().unwrap();
    assert_eq!(sha.len(), 64); // hex sha256
}

/// v1.0.0 #3199 (rule (e)): a bare directory is refused now, so this
/// pin moved to `--latest`, which picks by the SIGNED creation time.
#[test]
fn test_restore_from_directory_picks_newest() {
    // #2970 — serialize the process-global store-url env read (resolve_store_url).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "before-backup", "stuff");
    let backup_dir = db.parent().unwrap().join("backups-x3");
    let backup_args = BackupArgs {
        to: backup_dir.clone(),
        keep: 48,
        store_url: None,
    };
    {
        let mut out = env.output();
        run_backup(&db, &backup_args, false, &mut out).unwrap();
    }
    env.stdout.clear();
    env.stderr.clear();
    let restore_args = RestoreArgs {
        from: backup_dir,
        snapshot: None,
        skip_verify: false,
        latest: true,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: true,
    };
    {
        let mut out = env.output();
        run_restore(&db, &restore_args, false, &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("Restored"));
}

#[test]
fn test_restore_from_explicit_file_path() {
    // #2970 — serialize the process-global store-url env read (resolve_store_url).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    let backup_dir = db.parent().unwrap().join("backups-x4");
    let backup_args = BackupArgs {
        to: backup_dir.clone(),
        keep: 48,
        store_url: None,
    };
    {
        let mut out = env.output();
        run_backup(&db, &backup_args, true, &mut out).unwrap();
    }
    let manifest: BackupManifest = serde_json::from_str(env.stdout_str().trim()).unwrap();
    let snap_path = backup_dir.join(&manifest.snapshot);
    env.stdout.clear();
    env.stderr.clear();
    let restore_args = RestoreArgs {
        from: snap_path,
        snapshot: None,
        skip_verify: false,
        latest: false,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: true,
    };
    {
        let mut out = env.output();
        run_restore(&db, &restore_args, true, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["status"].as_str().unwrap(), "restored");
}

#[test]
fn test_restore_with_skip_verify_succeeds_without_manifest() {
    // #2970 — serialize the process-global store-url env read (resolve_store_url).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    let backup_dir = db.parent().unwrap().join("backups-x5");
    let backup_args = BackupArgs {
        to: backup_dir.clone(),
        keep: 48,
        store_url: None,
    };
    {
        let mut out = env.output();
        run_backup(&db, &backup_args, true, &mut out).unwrap();
    }
    let manifest: BackupManifest = serde_json::from_str(env.stdout_str().trim()).unwrap();
    let snap_path = backup_dir.join(&manifest.snapshot);
    // Delete manifest file so verification would fail; skip_verify = true should still pass.
    let manifest_path = backup_dir.join(format!(
        "{}.manifest.json",
        snap_path.file_stem().unwrap().to_string_lossy()
    ));
    std::fs::remove_file(&manifest_path).unwrap();
    env.stdout.clear();
    env.stderr.clear();
    let restore_args = RestoreArgs {
        from: snap_path,
        snapshot: None,
        skip_verify: true,
        latest: false,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: true,
    };
    {
        let mut out = env.output();
        run_restore(&db, &restore_args, false, &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("Restored"));
}

#[test]
fn test_restore_bad_sha256_errors() {
    // #2970 — serialize the process-global store-url env read (resolve_store_url).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    let backup_dir = db.parent().unwrap().join("backups-x6");
    let backup_args = BackupArgs {
        to: backup_dir.clone(),
        keep: 48,
        store_url: None,
    };
    {
        let mut out = env.output();
        run_backup(&db, &backup_args, true, &mut out).unwrap();
    }
    let manifest: BackupManifest = serde_json::from_str(env.stdout_str().trim()).unwrap();
    let manifest_path = backup_dir.join(format!(
        "{}.manifest.json",
        std::path::Path::new(&manifest.snapshot)
            .file_stem()
            .unwrap()
            .to_string_lossy()
    ));
    // Corrupt sha in manifest. v1.0.0 #3199 — in the SIGNED payload: a
    // signed restore never reads the plain `sha256` field.
    resign_manifest(&manifest_path, |p| p.sha256 = "0".repeat(64));
    let snap_path = backup_dir.join(&manifest.snapshot);
    let restore_args = RestoreArgs {
        from: snap_path,
        snapshot: None,
        skip_verify: false,
        latest: false,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: true,
    };
    let mut out = env.output();
    let res = run_restore(&db, &restore_args, false, &mut out);
    assert!(res.is_err());
    assert!(res.unwrap_err().to_string().contains("sha256 mismatch"));
}

#[test]
fn test_backup_retention_prunes_old_snapshots() {
    // #2970 — serialize the process-global store-url env read (resolve_store_url).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    let backup_dir = db.parent().unwrap().join("backups-x7");
    // Take a few backups in succession; with `keep=1` only the newest must remain.
    for _ in 0..3 {
        // Sleep 1 second to avoid filename collision (BACKUP_TS_FMT is per-second).
        std::thread::sleep(std::time::Duration::from_secs(1));
        let args = BackupArgs {
            to: backup_dir.clone(),
            keep: 1,
            store_url: None,
        };
        let mut out = env.output();
        run_backup(&db, &args, true, &mut out).unwrap();
        drop(out);
        env.stdout.clear();
        env.stderr.clear();
    }
    let snaps: Vec<_> = std::fs::read_dir(&backup_dir)
        .unwrap()
        .flatten()
        .filter(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            s.starts_with("ai-memory-") && s.ends_with(".db")
        })
        .collect();
    assert_eq!(snaps.len(), 1, "retention should keep exactly 1 snapshot");
}

// ------------------------------------------------------------------
// #2444 — fail-closed store guard + restore hardening.
//
// These complement `tests/backup_fail_closed_2444.rs`, which carries the
// R-203 before/after evidence by driving the real binary through the env
// channel. The unit tests below exercise the arms that are awkward to
// reach through a subprocess (a forward-schema manifest, a corrupt
// snapshot, WAL sidecar handling) and the `--store-url` ARGUMENT channel.
// ------------------------------------------------------------------

/// A postgres store declared on the flag is refused, and the message names
/// the supported path. The credential in the DSN is redacted.
#[test]
fn backup_refuses_a_postgres_store_url_argument_2444() {
    // #2970 — serialize the process-global store-url env read (resolve_store_url).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    let args = BackupArgs {
        to: db.parent().unwrap().join("backups-2444-pg"),
        keep: 48,
        // Port 1: nothing listens, so the PostgreSQL leg of a sal-postgres
        // build fails at connect and never reaches a real server (#10021).
        store_url: Some("postgres://ai_memory:hunter2@127.0.0.1:1/ai_memory".to_string()),
    };
    let mut out = env.output();
    let err = run_backup(&db, &args, false, &mut out)
        .expect_err("a postgres store must be refused")
        .to_string();
    // #10021 — a sal-postgres build takes the PostgreSQL-native backup,
    // which fails at connect here and writes nothing; any other build
    // keeps the #2444 refusal naming pg_dump.
    let want = if PG_NATIVE_BACKUP_BUILD {
        "PostgreSQL backup failed; no partial file was kept (#10021)"
    } else {
        "pg_dump"
    };
    assert!(err.contains(want), "got: {err}");
    assert!(!err.contains("hunter2"), "DSN password");
    assert!(
        !args.to.exists(),
        "a refused backup must not create its directory"
    );
}

/// `restore` refuses the same store — the false-assurance half of #2444.
#[test]
fn restore_refuses_a_postgres_store_url_argument_2444() {
    // #2970 — serialize the process-global store-url env read (resolve_store_url).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = RestoreArgs {
        from: db.parent().unwrap().join("backups-2444-pg-restore"),
        snapshot: None,
        skip_verify: false,
        latest: false,
        allow_unsigned_manifest: false,
        store_url: Some("postgresql://ai_memory:hunter2@127.0.0.1:1/ai".to_string()),
        yes: true,
    };
    let mut out = env.output();
    let err = run_restore(&db, &args, false, &mut out)
        .expect_err("restoring onto a postgres store must be refused")
        .to_string();
    // #10021 — a sal-postgres build reads only a PostgreSQL-native backup
    // and refuses this path before any connection.
    let want = if PG_NATIVE_BACKUP_BUILD {
        "is not a PostgreSQL backup file"
    } else {
        "pg_dump"
    };
    assert!(err.contains(want), "got: {err}");
    assert!(!err.contains("hunter2"), "DSN password");
}

/// An unrecognised scheme must NOT fall back to the local `--db` file —
/// that fallback is precisely how a snapshot of the wrong database gets a
/// valid manifest.
#[test]
fn backup_refuses_an_unrecognised_store_url_scheme_2444() {
    // #2970 — serialize the process-global store-url env read (resolve_store_url).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    let backup_dir = db.parent().unwrap().join("backups-2444-scheme");
    let args = BackupArgs {
        to: backup_dir.clone(),
        keep: 48,
        store_url: Some("mysql://localhost/ai_memory".to_string()),
    };
    {
        let mut out = env.output();
        let err = run_backup(&db, &args, false, &mut out)
            .expect_err("an unrecognised scheme must be refused")
            .to_string();
        assert!(err.contains("unrecognised store URL"), "got: {err}");
    }
    assert_eq!(
        snapshot_count(&backup_dir),
        0,
        "a refused backup must leave no snapshot"
    );
}

/// `backup` must not CREATE the database it claims to capture. `db::open`
/// would have created AND fully migrated it, so the resulting file is
/// indistinguishable from a real one by any schema probe — the existence
/// check has to happen first.
#[test]
fn backup_refuses_to_create_a_missing_source_database_2444() {
    // #2970 — serialize the process-global store-url env read (resolve_store_url).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let missing = db.parent().unwrap().join("never-created-2444.db");
    let backup_dir = db.parent().unwrap().join("backups-2444-missing");
    let args = BackupArgs {
        to: backup_dir.clone(),
        keep: 48,
        store_url: None,
    };
    {
        let mut out = env.output();
        let err = run_backup(&missing, &args, false, &mut out)
            .expect_err("a missing source DB must be refused")
            .to_string();
        assert!(err.contains("refusing to create"), "got: {err}");
    }
    assert!(!missing.exists(), "backup created the source database");
    assert_eq!(snapshot_count(&backup_dir), 0);
}

/// The manifest is self-describing: backend, applied schema version, and
/// the row count actually captured.
#[test]
fn backup_manifest_records_backend_schema_and_memory_count_2444() {
    // #2970 — serialize the process-global store-url env read (resolve_store_url).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    let args = BackupArgs {
        to: db.parent().unwrap().join("backups-2444-manifest"),
        keep: 48,
        store_url: None,
    };
    {
        let mut out = env.output();
        run_backup(&db, &args, true, &mut out).unwrap();
    }
    let manifest: BackupManifest = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(manifest.backend.as_deref(), Some(BACKEND_SQLITE));
    assert_eq!(
        manifest.schema_version,
        Some(crate::storage::migrations::current_schema_version())
    );
    assert_eq!(manifest.memory_count, Some(1));
}

/// A zero-memory snapshot is WARNed, never refused: a row count cannot
/// tell a legitimately fresh deployment from a wrong-store capture, and
/// refusing would strand the sqlite governance sidecar on a pg host.
#[test]
fn backup_warns_but_succeeds_on_an_empty_corpus_2444() {
    // #2970 — serialize the process-global store-url env read (resolve_store_url).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    // Bring the database into existence WITHOUT storing any memory.
    drop(db::open(&db).unwrap());
    let args = BackupArgs {
        to: db.parent().unwrap().join("backups-2444-empty"),
        keep: 48,
        store_url: None,
    };
    {
        let mut out = env.output();
        run_backup(&db, &args, false, &mut out).expect("an empty corpus still backs up");
    }
    assert!(
        env.stderr_str().contains("0 memories"),
        "an empty snapshot must be reported; stderr was: {}",
        env.stderr_str()
    );
}

/// A manifest that POSITIVELY declares a non-sqlite origin is refused
/// rather than copied onto a SQLite path.
#[test]
fn restore_refuses_a_cross_backend_manifest_2444() {
    // #2970 — serialize the process-global store-url env read (resolve_store_url).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "t", "c");
    let backup_dir = db.parent().unwrap().join("backups-2444-xbackend");
    let manifest = take_backup(&mut env, &db, &backup_dir);
    let manifest_path = manifest_path_for(&backup_dir, &manifest.snapshot);
    // #3199 — the declaration must come from the SIGNED payload (a
    // plain-field edit is ignored by a signed restore), so re-sign one
    // that really says postgres.
    resign_manifest(&manifest_path, |p| p.backend = "postgres".to_string());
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
        .expect_err("a cross-backend snapshot must be refused")
        .to_string();
    assert!(err.contains("cross-backend"), "got: {err}");
}
