// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Restore-attestation CLI tests (#1946).

#![allow(clippy::drop_non_drop)]
use super::types::*;
// #1946 CLI-verb coverage: every arm of `run_restore_attest`.
// Witness env vars are process-global → serialised on the crate's
// key-dir env lock (the `governance::audit` test convention) and
// restored to their prior values on drop.
use super::*;
use crate::cli::test_utils::TestEnv;
use crate::governance::audit as witness;

fn run_ra(
    a: &RestoreAttestArgs,
    db_path: &std::path::Path,
    out: &mut crate::cli::CliOutput<'_>,
) -> anyhow::Result<i32> {
    run_restore_attest(a, db_path, false, out)
}

fn args(sign: bool, json: bool, key_dir: Option<std::path::PathBuf>) -> RestoreAttestArgs {
    args_with_store_url(sign, json, key_dir, None)
}

fn args_with_store_url(
    sign: bool,
    json: bool,
    key_dir: Option<std::path::PathBuf>,
    store_url: Option<String>,
) -> RestoreAttestArgs {
    RestoreAttestArgs {
        sign,
        key_dir,
        store_url,
        json,
    }
}

use super::witness_isolation_10117::IsolatedWitnessCustody;

/// Seed the off-table anchor ABOVE the (empty) DB head by enrolling a
/// witness key, appending rows, forcing an anchor emission, then
/// re-opening a FRESH empty db path so `db_head < anchor`.
fn seed_anchor_above_head(env: &TestEnv, custody: &mut IsolatedWitnessCustody<'_>) {
    let witness_dir = custody.path().to_path_buf();
    let kp = crate::identity::keypair::generate(witness::WITNESS_KEY_LABEL).expect("gen");
    crate::identity::keypair::save(&kp, &witness_dir).expect("save");
    custody.set_key_dir(&witness_dir);
    custody.set_pubkey(&kp.public_base64());
    // Anchor from a THROWAWAY db that has rows; the TestEnv db stays empty.
    let anchor_db = witness_dir.join("anchor-seed.db");
    let conn = crate::db::open(&anchor_db).expect("open");
    for i in 0..3 {
        let ev = crate::signed_events::SignedEvent {
            id: uuid::Uuid::new_v4().to_string(),
            agent_id: "alice".to_string(),
            event_type: "memory_link.created".to_string(),
            payload_hash: crate::signed_events::payload_hash(format!("p-{i}").as_bytes()),
            signature: None,
            attest_level: "unsigned".to_string(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            ..crate::signed_events::SignedEvent::default()
        };
        crate::signed_events::append_signed_event(&conn, &ev).expect("append");
    }
    crate::signed_events::force_emit_audit_head_witness(&conn);
    let _ = env; // db_path deliberately untouched (head 0 < anchor)
}

#[test]
fn no_anchor_bails_with_enrolment_hint() {
    // #10117 / #10119 — the armed fixture owns `key_dir_env_lock()` and
    // hides the host default.
    let _custody = IsolatedWitnessCustody::arm();
    let mut env = TestEnv::fresh();
    crate::cli::test_utils::materialize_empty_schema(&env.db_path);
    let db_path = env.db_path.clone();
    let mut out = env.output();
    let err = run_ra(&args(false, false, None), &db_path, &mut out)
        .expect_err("must bail without an anchor");
    assert!(
        err.to_string()
            .contains("no pinnable off-table head anchor"),
        "got: {err:#}"
    );
}

#[test]
fn gap_zero_reports_no_rollback_and_exits_zero() {
    let mut custody = IsolatedWitnessCustody::arm();
    let mut env = TestEnv::fresh();
    // Anchor from the SAME db the CLI will read → head == anchor → gap 0.
    let witness_dir = custody.path().to_path_buf();
    let kp = crate::identity::keypair::generate(witness::WITNESS_KEY_LABEL).expect("gen");
    crate::identity::keypair::save(&kp, &witness_dir).expect("save");
    custody.set_key_dir(&witness_dir);
    custody.set_pubkey(&kp.public_base64());
    {
        let conn = crate::db::open(&env.db_path).expect("open");
        let ev = crate::signed_events::SignedEvent {
            id: uuid::Uuid::new_v4().to_string(),
            agent_id: "alice".to_string(),
            event_type: "memory_link.created".to_string(),
            payload_hash: crate::signed_events::payload_hash(b"p"),
            signature: None,
            attest_level: "unsigned".to_string(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            ..crate::signed_events::SignedEvent::default()
        };
        crate::signed_events::append_signed_event(&conn, &ev).expect("append");
        crate::signed_events::force_emit_audit_head_witness(&conn);
    }
    let db_path = env.db_path.clone();
    let mut out = env.output();
    let code = run_ra(&args(false, false, None), &db_path, &mut out).expect("ok");
    assert_eq!(code, 0);
    drop(out);
    assert!(
        env.stderr_str().contains("no rollback to sanction"),
        "got: {}",
        env.stderr_str()
    );
}

#[test]
fn dry_run_prints_gap_text_and_json_without_signing() {
    let mut custody = IsolatedWitnessCustody::arm();
    let mut env = TestEnv::fresh();
    crate::cli::test_utils::materialize_empty_schema(&env.db_path);
    seed_anchor_above_head(&env, &mut custody);
    let db_path = env.db_path.clone();
    {
        let mut out = env.output();
        let code = run_ra(&args(false, false, None), &db_path, &mut out).expect("ok");
        assert_eq!(code, 0);
    }
    assert!(
        env.stdout_str().contains("dry-run")
            && env.stdout_str().contains("gap=3")
            && env.stdout_str().contains(&db_path.display().to_string()),
        "got: {}",
        env.stdout_str()
    );
    env.stdout.clear();
    {
        let mut out = env.output();
        let code = run_ra(&args(false, true, None), &db_path, &mut out).expect("ok");
        assert_eq!(code, 0);
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).expect("json");
    assert_eq!(v["status"], "dry_run");
    assert_eq!(v["target"], db_path.display().to_string());
    assert_eq!(v["old_head"], 3);
    assert_eq!(v["new_head"], 0);
    assert_eq!(v["gap"], 3);
    // Dry-run must NOT create a sanction log.
    assert!(
        !custody.path().join("restore-sanctions.log").exists()
            || std::fs::read_to_string(custody.path().join("restore-sanctions.log"))
                .unwrap_or_default()
                .is_empty(),
        "dry-run must not append a sanction"
    );
}

#[test]
fn sign_missing_operator_key_errors() {
    let mut custody = IsolatedWitnessCustody::arm();
    let mut env = TestEnv::fresh();
    crate::cli::test_utils::materialize_empty_schema(&env.db_path);
    seed_anchor_above_head(&env, &mut custody);
    let db_path = env.db_path.clone();
    let empty_keys = crate::identity::test_key_dir::private_tempdir();
    let mut out = env.output();
    let err = run_ra(
        &args(true, false, Some(empty_keys.path().to_path_buf())),
        &db_path,
        &mut out,
    )
    .expect_err("must fail without operator key");
    assert!(err.to_string().contains("operator"), "got: {err:#}");
}

#[test]
fn sign_happy_path_appends_sanction_text_and_json() {
    let mut custody = IsolatedWitnessCustody::arm();
    let mut env = TestEnv::fresh();
    crate::cli::test_utils::materialize_empty_schema(&env.db_path);
    seed_anchor_above_head(&env, &mut custody);
    let op_dir = crate::identity::test_key_dir::private_tempdir();
    let op = crate::identity::keypair::generate(crate::cli::rules::OPERATOR_KEY_ID)
        .expect("gen operator");
    crate::identity::keypair::save(&op, op_dir.path()).expect("save operator");
    let db_path = env.db_path.clone();
    {
        let mut out = env.output();
        let code = run_ra(
            &args(true, false, Some(op_dir.path().to_path_buf())),
            &db_path,
            &mut out,
        )
        .expect("sign ok");
        assert_eq!(code, 0);
    }
    assert!(
        env.stdout_str().contains("restore-attest OK")
            && env.stdout_str().contains(&db_path.display().to_string()),
        "got: {}",
        env.stdout_str()
    );
    env.stdout.clear();
    {
        let mut out = env.output();
        let code = run_ra(
            &args(true, true, Some(op_dir.path().to_path_buf())),
            &db_path,
            &mut out,
        )
        .expect("sign ok json");
        assert_eq!(code, 0);
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).expect("json");
    assert_eq!(v["status"], "ok");
    assert_eq!(v["target"], db_path.display().to_string());
    assert_eq!(v["gap"], 3);
}

/// DR-P0-1 (#10830): `ai-memory audit restore-attest --sign` MUST succeed even
/// when `AI_MEMORY_REQUIRE_ROLLBACK_CHECK=1` blocks `db::open` (breaking the
/// chicken-and-egg lockout), and after signing the sanction `db::open` clears.
#[test]
fn restore_attest_succeeds_under_require_rollback_check_lockout_10830() {
    const CHILD_MARKER: &str = "AI_MEMORY_TEST_LOCKOUT_CHILD_10830";
    if std::env::var_os(CHILD_MARKER).is_some() {
        let mut custody = IsolatedWitnessCustody::arm();
        let env = TestEnv::fresh();
        let witness_dir = custody.path().to_path_buf();
        let kp =
            crate::identity::keypair::generate(witness::WITNESS_KEY_LABEL).expect("gen witness");
        crate::identity::keypair::save(&kp, &witness_dir).expect("save witness");
        custody.set_key_dir(&witness_dir);
        custody.set_pubkey(&kp.public_base64());

        // Save operator key into this sandboxed child's private `default_key_dir()`
        // so both signing and `resolve_operator_pubkey()` find it with zero env mutation.
        let op_dir = crate::identity::keypair::default_key_dir().expect("sandbox key dir");
        let op = crate::identity::keypair::generate(crate::cli::rules::OPERATOR_KEY_ID)
            .expect("gen operator");
        crate::identity::keypair::save(&op, &op_dir).expect("save operator");

        // Build a DB with 1 event, snapshot it as our "restored" DB, then append 2
        // more events and emit the witness anchor at head = 3.
        let db_path = env.db_path.clone();
        let snapshot_copy = witness_dir.join("pre-rollback.db");
        {
            let conn = crate::db::open(&db_path).expect("open initial");
            let ev1 = crate::signed_events::SignedEvent {
                id: "ev-1-10830".to_string(),
                agent_id: "alice".to_string(),
                event_type: "memory_link.created".to_string(),
                payload_hash: crate::signed_events::payload_hash(b"p-1"),
                signature: None,
                attest_level: "unsigned".to_string(),
                timestamp: chrono::Utc::now().to_rfc3339(),
                ..crate::signed_events::SignedEvent::default()
            };
            crate::signed_events::append_signed_event(&conn, &ev1).expect("append 1");
            conn.execute(
                "VACUUM INTO ?1",
                rusqlite::params![snapshot_copy.to_string_lossy()],
            )
            .expect("snapshot at head=1");
            for i in 2..=3 {
                let ev = crate::signed_events::SignedEvent {
                    id: format!("ev-{i}-10830"),
                    agent_id: "alice".to_string(),
                    event_type: "memory_link.created".to_string(),
                    payload_hash: crate::signed_events::payload_hash(format!("p-{i}").as_bytes()),
                    signature: None,
                    attest_level: "unsigned".to_string(),
                    timestamp: chrono::Utc::now().to_rfc3339(),
                    ..crate::signed_events::SignedEvent::default()
                };
                crate::signed_events::append_signed_event(&conn, &ev).expect("append");
            }
            crate::signed_events::force_emit_audit_head_witness(&conn);
        }

        // Simulate DR restore back to head = 1 (removing WAL/SHM sidecars first).
        for suffix in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", db_path.display()));
        }
        std::fs::copy(&snapshot_copy, &db_path).expect("restore snapshot");

        // Confirm `db::open` is locked out before sanctioning.
        let open_err = crate::db::open(&db_path).expect_err(
            "db::open must refuse rolled-back DB under AI_MEMORY_REQUIRE_ROLLBACK_CHECK=1",
        );
        assert!(
            format!("{open_err:#}").contains("rollback-evidence refuse-open"),
            "unexpected db::open error: {open_err:#}"
        );

        // `restore-attest --sign` MUST NOT be blocked by the same rollback check!
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = {
            let mut out = crate::cli::CliOutput::from_std(&mut stdout, &mut stderr);
            run_ra(&args(true, false, Some(op_dir)), &db_path, &mut out)
                .expect("restore-attest --sign must break the chicken-and-egg lockout")
        };
        assert_eq!(code, 0);
        let stdout_s = String::from_utf8(stdout).expect("utf8 stdout");
        assert!(
            stdout_s.contains("restore-attest OK"),
            "got stdout: {stdout_s}"
        );

        // Now `db::open` MUST succeed because the operator sanction cleared the DR window.
        crate::db::open(&db_path).expect("db::open must succeed after restore-attest --sign");
        return;
    }

    let sandbox = crate::test_support::TestSandbox::new();
    let out = crate::test_support::SandboxedTestChild::new(
        "restore_attest_lockout_10830",
        &sandbox,
    )
    .args([
        "--exact",
        "cli::audit::restore_attest_1946_tests::restore_attest_succeeds_under_require_rollback_check_lockout_10830",
        "--nocapture",
    ])
    .env(CHILD_MARKER, "1")
    .env(witness::REQUIRE_ROLLBACK_CHECK_ENV, "1")
    .run_bounded(
        crate::test_support::TEST_CHILD_TIMEOUT,
        "restore_attest_lockout_10830",
    )
    .expect("run lockout child");
    assert!(
        out.status.success(),
        "lockout child failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// DR-P0-1 (#10830): `restore-attest` opens SQLite via `open_existing_read_only`,
/// so a missing database path is refused without creating a throwaway file.
#[test]
fn restore_attest_refuses_missing_db_without_creating_file_10830() {
    let _custody = IsolatedWitnessCustody::arm();
    let mut env = TestEnv::fresh();
    let missing_db = env.db_path.clone();
    assert!(!missing_db.exists());
    let mut out = env.output();
    let err = run_ra(&args(false, false, None), &missing_db, &mut out)
        .expect_err("missing DB must be refused by open_existing_read_only");
    assert!(
        format!("{err:#}").contains(crate::storage::connection::MISSING_DATABASE_REFUSAL),
        "expected MISSING_DATABASE_REFUSAL, got: {err:#}"
    );
    assert!(
        !missing_db.exists(),
        "restore-attest must not create a missing database file"
    );
}

/// DR-P0-1 (#10830): `--store-url` handles `sqlite:///path`, refuses empty
/// `sqlite://`, refuses unrecognised schemes without leaking credentials,
/// refuses argv/env disagreement, and routes `postgres://` without leaking
/// credentials.
#[test]
fn restore_attest_store_url_routing_and_redaction_10830() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let mut custody = IsolatedWitnessCustody::arm();
    let mut env = TestEnv::fresh();
    let target_db = env.db_path.parent().unwrap().join("url-target-10830.db");
    crate::cli::test_utils::materialize_empty_schema(&target_db);
    seed_anchor_above_head(&env, &mut custody);

    let dummy_db = env.db_path.clone();
    // 1. `sqlite:///path` targets `target_db` (dry-run succeeds, gap=3).
    {
        let mut out = env.output();
        let code = run_ra(
            &args_with_store_url(
                false,
                true,
                None,
                Some(format!("sqlite://{}", target_db.display())),
            ),
            &dummy_db,
            &mut out,
        )
        .expect("sqlite:// store-url must resolve and run dry-run");
        assert_eq!(code, 0);
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).expect("json");
    assert_eq!(v["status"], "dry_run");
    assert_eq!(v["target"], target_db.display().to_string());
    assert_eq!(v["gap"], 3);

    // 2. Empty `sqlite://` refuses.
    {
        let mut out = env.output();
        let err = run_ra(
            &args_with_store_url(false, false, None, Some("sqlite://".to_string())),
            &dummy_db,
            &mut out,
        )
        .expect_err("empty sqlite:// must be refused");
        assert!(
            format!("{err:#}").contains("names no path"),
            "unexpected error: {err:#}"
        );
    }

    // 3. Unrecognised scheme refuses and redacts credentials.
    {
        let mut out = env.output();
        let canary = "mysql-secret-canary-10830";
        let err = run_ra(
            &args_with_store_url(
                false,
                false,
                None,
                Some(format!("mysql://admin:{canary}@127.0.0.1:3306/mem")),
            ),
            &dummy_db,
            &mut out,
        )
        .expect_err("unrecognised scheme must be refused");
        let msg = format!("{err:#}");
        assert!(msg.contains("unrecognised --store-url"), "got: {msg}");
        assert!(!msg.contains(canary), "secret leaked in error");
    }

    // 4. `postgres://` connects unmigrated (or refuses cleanly without feature)
    // and NEVER leaks credentials in the error message.
    {
        let mut out = env.output();
        let canary = "pg-secret-canary-10830";
        let err = run_ra(
            &args_with_store_url(
                false,
                false,
                None,
                Some(format!(
                    "postgres://admin:{canary}@127.0.0.1:1/mem?sslmode=verify-full"
                )),
            ),
            &dummy_db,
            &mut out,
        )
        .expect_err("unreachable postgres or missing sal-postgres feature must error");
        let msg = format!("{err:#}");
        assert!(!msg.contains(canary), "pg secret leaked in error");
    }

    // 5. Explicit `--db` (`db_explicit = true`) disagreeing with `--store-url`
    // (Postgres or a different SQLite path) MUST refuse fail-closed; matching
    // SQLite path succeeds.
    {
        let mut out = env.output();
        let canary = "explicit-db-pg-secret-10830";
        let err = run_restore_attest(
            &args_with_store_url(
                false,
                false,
                None,
                Some(format!(
                    "postgres://admin:{canary}@127.0.0.1:1/mem?sslmode=verify-full"
                )),
            ),
            &target_db,
            true,
            &mut out,
        )
        .expect_err("explicit --db + postgres store URL must refuse");
        let msg = format!("{err:#}");
        assert!(msg.contains("ambiguous target"), "got: {msg}");
        assert!(
            !msg.contains(canary),
            "secret leaked in explicit-db refusal"
        );
    }
    {
        let mut out = env.output();
        let err = run_restore_attest(
            &args_with_store_url(
                false,
                false,
                None,
                Some(format!("sqlite://{}", target_db.display())),
            ),
            &dummy_db,
            true,
            &mut out,
        )
        .expect_err("explicit --db disagreeing with sqlite:// store URL must refuse");
        let msg = format!("{err:#}");
        assert!(msg.contains("ambiguous target"), "got: {msg}");
    }
    {
        env.stdout.clear();
        let mut out = env.output();
        let code = run_restore_attest(
            &args_with_store_url(
                false,
                true,
                None,
                Some(format!("sqlite://{}", target_db.display())),
            ),
            &target_db,
            true,
            &mut out,
        )
        .expect("explicit --db matching sqlite:// store URL must succeed");
        assert_eq!(code, 0);
    }
}

/// DR-P0-1 (#10830): argv `--store-url` disagreeing with `AI_MEMORY_STORE_URL`
/// must refuse as ambiguous (redacting credentials), while `AI_MEMORY_STORE_URL_FILE`
/// alone routes `restore-attest` to that store.
#[test]
fn restore_attest_store_url_env_disagreement_refuses_10830() {
    const CHILD_MODE_ENV: &str = "AI_MEMORY_TEST_URL_MODE_10830";
    const ENV_CANARY: &str = "env-secret-canary-10830";
    const ARG_CANARY: &str = "arg-secret-canary-10830";

    if let Ok(mode) = std::env::var(CHILD_MODE_ENV) {
        let mut custody = IsolatedWitnessCustody::arm();
        let mut env = TestEnv::fresh();
        seed_anchor_above_head(&env, &mut custody);
        let dummy_db = env.db_path.clone();
        let mut out = env.output();
        if mode == "disagree" {
            let err = run_ra(
                &args_with_store_url(
                    false,
                    false,
                    None,
                    Some(format!(
                        "postgres://u:{ARG_CANARY}@127.0.0.1:1/argdb?sslmode=verify-full"
                    )),
                ),
                &dummy_db,
                &mut out,
            )
            .expect_err("argv vs env store URL disagreement must refuse");
            let msg = format!("{err:#}");
            assert!(
                msg.contains("name different stores (#4600)"),
                "expected StoreUrlConflict from store_url_writer::resolve, got: {msg}"
            );
            assert!(
                !msg.contains(ENV_CANARY),
                "env secret leaked in conflict error"
            );
            assert!(
                !msg.contains(ARG_CANARY),
                "arg secret leaked in conflict error"
            );
        } else if mode == "explicit_db_vs_env" {
            let err = run_restore_attest(&args(false, false, None), &dummy_db, true, &mut out)
                .expect_err("explicit --db vs ambient AI_MEMORY_STORE_URL must refuse");
            let msg = format!("{err:#}");
            assert!(msg.contains("ambiguous target"), "got: {msg}");
            assert!(
                !msg.contains(ENV_CANARY),
                "env secret leaked in explicit-db refusal"
            );
        } else {
            let code = run_ra(&args(false, true, None), &dummy_db, &mut out)
                .expect("env-file sqlite:// store URL must succeed");
            assert_eq!(code, 0);
            drop(out);
            let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).expect("json");
            assert_eq!(v["status"], "dry_run");
            assert_eq!(v["gap"], 3);
        }
        return;
    }

    let test_name = "cli::audit::restore_attest_1946_tests::restore_attest_store_url_env_disagreement_refuses_10830";

    // Case 1: argv vs env disagreement refuses and redacts credentials.
    let sandbox1 = crate::test_support::TestSandbox::new();
    let out1 = crate::test_support::SandboxedTestChild::new(
        "restore_attest_url_disagree_10830",
        &sandbox1,
    )
    .args(["--exact", test_name, "--nocapture"])
    .env(CHILD_MODE_ENV, "disagree")
    .env(
        "AI_MEMORY_STORE_URL",
        format!("postgres://u:{ENV_CANARY}@127.0.0.1:1/envdb?sslmode=verify-full"),
    )
    .run_bounded(
        crate::test_support::TEST_CHILD_TIMEOUT,
        "restore_attest_url_disagree_10830",
    )
    .expect("run disagree child");
    assert!(
        out1.status.success(),
        "disagree child failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );

    // Case 2: env-file `AI_MEMORY_STORE_URL_FILE` containing `sqlite:///...` routes to `env_db`.
    let sandbox2 = crate::test_support::TestSandbox::new();
    let env_db = sandbox2.root().join("env-store-10830.db");
    crate::cli::test_utils::materialize_empty_schema(&env_db);
    let url_file = sandbox2.root().join("store-url-10830.txt");
    std::fs::write(&url_file, format!("sqlite://{}\n", env_db.display())).expect("write url file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&url_file, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 url file");
    }
    let out2 = crate::test_support::SandboxedTestChild::new(
        "restore_attest_url_env_only_10830",
        &sandbox2,
    )
    .args(["--exact", test_name, "--nocapture"])
    .env(CHILD_MODE_ENV, "env_only")
    .env("AI_MEMORY_STORE_URL_FILE", &url_file)
    .run_bounded(
        crate::test_support::TEST_CHILD_TIMEOUT,
        "restore_attest_url_env_only_10830",
    )
    .expect("run env_only child");
    assert!(
        out2.status.success(),
        "env_only child failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );

    // Case 3: explicit `--db` vs ambient `AI_MEMORY_STORE_URL` refuses fail-closed.
    let sandbox3 = crate::test_support::TestSandbox::new();
    let out3 = crate::test_support::SandboxedTestChild::new(
        "restore_attest_explicit_db_vs_env_10830",
        &sandbox3,
    )
    .args(["--exact", test_name, "--nocapture"])
    .env(CHILD_MODE_ENV, "explicit_db_vs_env")
    .env(
        "AI_MEMORY_STORE_URL",
        format!("postgres://u:{ENV_CANARY}@127.0.0.1:1/envdb?sslmode=verify-full"),
    )
    .run_bounded(
        crate::test_support::TEST_CHILD_TIMEOUT,
        "restore_attest_explicit_db_vs_env_10830",
    )
    .expect("run explicit_db_vs_env child");
    assert!(
        out3.status.success(),
        "explicit_db_vs_env child failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&out3.stdout),
        String::from_utf8_lossy(&out3.stderr)
    );
}
