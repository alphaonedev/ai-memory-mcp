// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Re-anchor ceremony CLI tests (#2004).

use super::types::*;
use super::*;
use crate::cli::test_utils::TestEnv;
use crate::governance::audit as witness;

use super::witness_isolation_10117::IsolatedWitnessCustody;

/// Append `n` unsigned `signed_events` rows to the TestEnv db so the
/// re-anchor ceremony has a non-empty chain head to countersign.
fn append_rows(db_path: &std::path::Path, n: usize) {
    let conn = crate::db::open(db_path).expect("open db");
    for i in 0..n {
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
}

/// Enrol a witness signing key in `custody` and set the custody-dir env;
/// the K1 pubkey env is set SEPARATELY by the caller (so the drift case
/// can pin a DIFFERENT key than the one that signs).
fn enrol_signing_key(
    custody: &mut IsolatedWitnessCustody<'_>,
) -> crate::identity::keypair::AgentKeypair {
    let witness_dir = custody.path().to_path_buf();
    let kp = crate::identity::keypair::generate(witness::WITNESS_KEY_LABEL).expect("gen");
    crate::identity::keypair::save(&kp, &witness_dir).expect("save");
    custody.set_key_dir(&witness_dir);
    kp
}

#[test]
fn re_anchor_readback_pass_exits_zero() {
    let mut custody = IsolatedWitnessCustody::arm();
    let mut env = TestEnv::fresh();
    append_rows(&env.db_path, 2);
    let kp = enrol_signing_key(&mut custody);
    // K1 pins the SAME key that signs → PASS.
    custody.set_pubkey(&kp.public_base64());
    let db_path = env.db_path.clone();
    let code = {
        let mut out = env.output();
        run_re_anchor(
            &ReAnchorArgs {
                store_url: None,
                suite: None,
                json: false,
            },
            &db_path,
            false,
            &mut out,
        )
        .expect("run")
    };
    assert_eq!(code, 0, "PASS read-back must exit 0: {}", env.stdout_str());
    assert!(
        env.stdout_str().contains("PASS"),
        "expected PASS line: {}",
        env.stdout_str()
    );
}

#[test]
fn re_anchor_enrolment_drift_fails_closed_nonzero() {
    let mut custody = IsolatedWitnessCustody::arm();
    let mut env = TestEnv::fresh();
    append_rows(&env.db_path, 2);
    let _signer = enrol_signing_key(&mut custody);
    // ENROLMENT DRIFT: pin a DIFFERENT key than the custody signer. The
    // persisted anchor's resolver_pubkey is the signer's, so the K1 pin
    // fails — the ceremony persisted but is NOT verifiable.
    let other = crate::identity::keypair::generate("someone-else").expect("gen");
    custody.set_pubkey(&other.public_base64());
    let db_path = env.db_path.clone();
    let code = {
        let mut out = env.output();
        run_re_anchor(
            &ReAnchorArgs {
                store_url: None,
                suite: None,
                json: true,
            },
            &db_path,
            false,
            &mut out,
        )
        .expect("run")
    };
    assert_eq!(
        code,
        1,
        "enrolment drift must fail closed (exit 1): {}",
        env.stdout_str()
    );
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).expect("json summary");
    assert_eq!(v["status"], "verify_failed");
    assert_eq!(v["verified"], false);
    assert_eq!(v["readback"], "fail");
    assert_eq!(v["error"], "reanchor_checkpoint_pubkey_not_enrolled");
}

/// Count of persisted re-anchor checkpoint rows in the TestEnv db —
/// the "nothing was persisted" pin for skip / failure dispositions.
fn reanchor_row_count(db_path: &std::path::Path) -> i64 {
    let conn = crate::db::open(db_path).expect("open db");
    conn.query_row(
        "SELECT COUNT(*) FROM checkpoints WHERE condition_type = ?1",
        [crate::models::ConditionType::ReAnchor.as_str()],
        |r| r.get(0),
    )
    .expect("count")
}

/// PR #2214 audit F4 — a PRESENT-but-broken custody (here: the `.pub`
/// removed while the `.priv` remains — key material exists but
/// `keypair::load` cannot load it) is a ceremony FAILURE, not a skip:
/// exit 1, JSON `status=error` with the distinct
/// `witness_key_unloadable` reason, stderr naming the custody lever,
/// and NOTHING persisted. Pre-F4 this collapsed into the exit-0
/// "skipped: enrol a key" path with guidance that was FALSE (a key IS
/// enrolled).
#[test]
fn re_anchor_unloadable_custody_fails_closed_nonzero() {
    let mut custody = IsolatedWitnessCustody::arm();
    let mut env = TestEnv::fresh();
    append_rows(&env.db_path, 2);
    let _signer = enrol_signing_key(&mut custody);
    std::fs::remove_file(
        custody
            .path()
            .join(format!("{}.pub", witness::WITNESS_KEY_LABEL)),
    )
    .expect("remove pub");
    let db_path = env.db_path.clone();
    let code = {
        let mut out = env.output();
        run_re_anchor(
            &ReAnchorArgs {
                store_url: None,
                suite: None,
                json: true,
            },
            &db_path,
            false,
            &mut out,
        )
        .expect("run")
    };
    assert_eq!(
        code,
        1,
        "unloadable enrolled custody must fail closed: {}",
        env.stdout_str()
    );
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).expect("json summary");
    assert_eq!(v["status"], "error");
    assert_eq!(v["reason"], "witness_key_unloadable");
    assert!(
        env.stderr_str().contains("AI_MEMORY_WITNESS_KEY_DIR"),
        "stderr must name the custody lever: {}",
        env.stderr_str()
    );
    assert_eq!(
        reanchor_row_count(&env.db_path),
        0,
        "no anchor may persist when the ceremony failed"
    );
}

/// Genuinely ABSENT custody (the dir does not exist — nothing enrolled)
/// is the opt-in no-op: exit 0, an explicit machine-readable `skipped`
/// JSON (never an empty stdout an automation would have to guess about),
/// stderr naming the enrolment lever, nothing persisted.
#[test]
fn re_anchor_absent_custody_is_explicit_skip_not_fail() {
    let mut custody = IsolatedWitnessCustody::arm();
    let mut env = TestEnv::fresh();
    append_rows(&env.db_path, 2);
    // Point custody at a dir that does NOT exist (hermetic — never the
    // host's real default custody dir).
    let absent_dir = custody.path().join("does-not-exist");
    custody.set_key_dir(&absent_dir);
    let db_path = env.db_path.clone();
    let code = {
        let mut out = env.output();
        run_re_anchor(
            &ReAnchorArgs {
                store_url: None,
                suite: None,
                json: true,
            },
            &db_path,
            false,
            &mut out,
        )
        .expect("run")
    };
    assert_eq!(
        code,
        0,
        "opt-in no-op is not a failure: {}",
        env.stdout_str()
    );
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).expect("json summary");
    assert_eq!(v["status"], "skipped");
    assert_eq!(v["reason"], "witness_custody_absent");
    assert!(
        env.stderr_str().contains("AI_MEMORY_WITNESS_KEY_DIR"),
        "stderr must name the enrolment lever: {}",
        env.stderr_str()
    );
    assert_eq!(
        reanchor_row_count(&env.db_path),
        0,
        "no anchor may persist when the ceremony skipped"
    );
}
