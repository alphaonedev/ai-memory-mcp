// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Restore-attestation CLI tests (#1946).

use super::types::*;
// #1946 CLI-verb coverage: every arm of `run_restore_attest`.
// Witness env vars are process-global → serialised on the crate's
// key-dir env lock (the `governance::audit` test convention) and
// restored to their prior values on drop.
use super::*;
use crate::cli::test_utils::TestEnv;
use crate::governance::audit as witness;

fn args(sign: bool, json: bool, key_dir: Option<std::path::PathBuf>) -> RestoreAttestArgs {
    RestoreAttestArgs {
        sign,
        key_dir,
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
    let db_path = env.db_path.clone();
    let mut out = env.output();
    let err = run_restore_attest(&args(false, false, None), &db_path, &mut out)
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
    let code = run_restore_attest(&args(false, false, None), &db_path, &mut out).expect("ok");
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
    seed_anchor_above_head(&env, &mut custody);
    let db_path = env.db_path.clone();
    {
        let mut out = env.output();
        let code = run_restore_attest(&args(false, false, None), &db_path, &mut out).expect("ok");
        assert_eq!(code, 0);
    }
    assert!(
        env.stdout_str().contains("dry-run") && env.stdout_str().contains("gap=3"),
        "got: {}",
        env.stdout_str()
    );
    env.stdout.clear();
    {
        let mut out = env.output();
        let code = run_restore_attest(&args(false, true, None), &db_path, &mut out).expect("ok");
        assert_eq!(code, 0);
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).expect("json");
    assert_eq!(v["status"], "dry_run");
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
    seed_anchor_above_head(&env, &mut custody);
    let db_path = env.db_path.clone();
    let empty_keys = crate::identity::test_key_dir::private_tempdir();
    let mut out = env.output();
    let err = run_restore_attest(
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
    seed_anchor_above_head(&env, &mut custody);
    let op_dir = crate::identity::test_key_dir::private_tempdir();
    let op = crate::identity::keypair::generate(crate::cli::rules::OPERATOR_KEY_ID)
        .expect("gen operator");
    crate::identity::keypair::save(&op, op_dir.path()).expect("save operator");
    let db_path = env.db_path.clone();
    {
        let mut out = env.output();
        let code = run_restore_attest(
            &args(true, false, Some(op_dir.path().to_path_buf())),
            &db_path,
            &mut out,
        )
        .expect("sign ok");
        assert_eq!(code, 0);
    }
    assert!(
        env.stdout_str().contains("restore-attest OK"),
        "got: {}",
        env.stdout_str()
    );
    env.stdout.clear();
    {
        let mut out = env.output();
        let code = run_restore_attest(
            &args(true, true, Some(op_dir.path().to_path_buf())),
            &db_path,
            &mut out,
        )
        .expect("sign ok json");
        assert_eq!(code, 0);
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).expect("json");
    assert_eq!(v["status"], "ok");
    assert_eq!(v["gap"], 3);
}
