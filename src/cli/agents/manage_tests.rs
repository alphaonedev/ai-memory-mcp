// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Public-key binding and subkey-certificate enrollment tests for `cli::agents`.

#![allow(clippy::bool_assert_comparison)]
use super::*;
use crate::cli::test_utils::TestEnv;
use crate::db;
use crate::identity::pubkey_bind;
use crate::models::field_names;

/// Register `agent_id` then return a fresh valid base64 Ed25519
/// public key for it.
fn register_and_key(env: &mut TestEnv, db: &std::path::Path, agent_id: &str) -> String {
    let reg = AgentsArgs {
        action: Some(AgentsAction::Register {
            agent_id: agent_id.to_string(),
            agent_type: "ai:claude-opus-4.7".to_string(),
            capabilities: String::new(),
        }),
    };
    {
        let mut out = env.output();
        run_agents(db, reg, false, &mut out).expect("register");
    }
    env.stdout.clear();
    env.stderr.clear();
    crate::identity::keypair::generate(agent_id)
        .expect("generate keypair")
        .public_base64()
}

/// #3464 — register `agent_id` and return a FULL keypair (private half
/// included), so the test can prove possession the way a real operator
/// does.
fn register_and_keypair(
    env: &mut TestEnv,
    db: &std::path::Path,
    agent_id: &str,
) -> crate::identity::keypair::AgentKeypair {
    let reg = AgentsArgs {
        action: Some(AgentsAction::Register {
            agent_id: agent_id.to_string(),
            agent_type: "ai:claude-opus-4.7".to_string(),
            capabilities: String::new(),
        }),
    };
    {
        let mut out = env.output();
        run_agents(db, reg, false, &mut out).expect("register");
    }
    env.stdout.clear();
    env.stderr.clear();
    crate::identity::keypair::generate(agent_id).expect("generate keypair")
}

/// #3464 — write the offline proof JSON `bind-key --proof-file` consumes.
/// The signature is produced with the candidate key's PRIVATE half, which
/// is the whole point: a test that could not do this is a test binding a
/// key nobody holds.
fn write_proof_file(
    env: &TestEnv,
    name: &str,
    agent_id: &str,
    kp: &crate::identity::keypair::AgentKeypair,
) -> std::path::PathBuf {
    let conn = db::open(&env.db_path).expect("open proof DB");
    let challenge = db::issue_pubkey_bind_challenge(
        &conn,
        agent_id,
        &kp.public_base64(),
        crate::identity::sentinels::DAEMON_PRINCIPAL,
    )
    .expect("persist proof challenge");
    let signature = pubkey_bind::sign_bind_challenge(
        kp.private
            .as_ref()
            .expect("generated keypair has a private half"),
        &challenge,
    );
    write_cert_file(
        env,
        name,
        &serde_json::json!({
            "nonce": challenge.nonce_b64,
            (field_names::EXPIRES_AT): challenge.expires_at,
            (field_names::SIGNATURE_B64): signature,
        }),
    )
}

#[test]
fn test_agents_bind_challenge_is_durable() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let kp = register_and_keypair(&mut env, &db, "ai:bound-8443");
    let key = kp.public_base64();
    let args = AgentsArgs {
        action: Some(AgentsAction::BindChallenge {
            agent_id: "ai:bound-8443".to_string(),
            pubkey: key.clone(),
        }),
    };
    {
        let mut out = env.output();
        run_agents(&db, args, true, &mut out).expect("issue CLI challenge");
    }
    let response: serde_json::Value =
        serde_json::from_str(env.stdout_str().trim()).expect("challenge JSON");
    let nonce = response["nonce"].as_str().expect("nonce");
    let conn = db::open(&db).expect("open challenge DB");
    let stored: (String, String) = conn
        .query_row(
            "SELECT agent_id, pubkey_b64 FROM agent_pubkey_challenges WHERE nonce = ?1",
            [nonce],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("durable challenge row");
    assert_eq!(stored, ("ai:bound-8443".to_string(), key));
}

#[test]
fn test_agents_bind_key_happy_text() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let kp = register_and_keypair(&mut env, &db, "ai:bound-8443");
    let pk = kp.public_base64();
    let proof = write_proof_file(&env, "bind-proof-text.json", "ai:bound-8443", &kp);
    let args = AgentsArgs {
        action: Some(AgentsAction::BindKey {
            agent_id: "ai:bound-8443".to_string(),
            pubkey: pk.clone(),
            proof_file: Some(proof),
        }),
    };
    {
        let mut out = env.output();
        run_agents(&db, args, false, &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("bound pubkey for ai:bound-8443"));
    // The key is now retrievable via db::agent_pubkey.
    let conn = db::open(&db).unwrap();
    assert_eq!(db::agent_pubkey(&conn, "ai:bound-8443").unwrap(), Some(pk));
}

#[test]
fn test_agents_bind_key_happy_json() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let kp = register_and_keypair(&mut env, &db, "ai:bound-8443");
    let pk = kp.public_base64();
    let proof = write_proof_file(&env, "bind-proof-json.json", "ai:bound-8443", &kp);
    let args = AgentsArgs {
        action: Some(AgentsAction::BindKey {
            agent_id: "ai:bound-8443".to_string(),
            pubkey: pk.clone(),
            proof_file: Some(proof),
        }),
    };
    {
        let mut out = env.output();
        run_agents(&db, args, true, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["bound"].as_bool().unwrap(), true);
    assert_eq!(v["agent_id"].as_str().unwrap(), "ai:bound-8443");
    assert_eq!(v["agent_pubkey"].as_str().unwrap(), pk);
}

#[test]
fn test_agents_bind_key_refuses_admin_owned_candidate_hijack() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let victim = register_and_keypair(&mut env, &db, "ai:victim");
    let attacker = crate::identity::keypair::generate("ai:admin-attacker").unwrap();
    let victim_key = victim.public_base64();
    let attacker_key = attacker.public_base64();
    assert_ne!(victim_key, attacker_key);

    let victim_proof = write_proof_file(&env, "victim-bootstrap.json", "ai:victim", &victim);
    {
        let args = AgentsArgs {
            action: Some(AgentsAction::BindKey {
                agent_id: "ai:victim".to_string(),
                pubkey: victim_key.clone(),
                proof_file: Some(victim_proof),
            }),
        };
        let mut out = env.output();
        run_agents(&db, args, false, &mut out).unwrap();
    }

    let attacker_proof = write_proof_file(&env, "attacker-hijack.json", "ai:victim", &attacker);
    let args = AgentsArgs {
        action: Some(AgentsAction::BindKey {
            agent_id: "ai:victim".to_string(),
            pubkey: attacker_key,
            proof_file: Some(attacker_proof),
        }),
    };
    let mut out = env.output();
    let error = run_agents(&db, args, false, &mut out)
        .expect_err("candidate possession plus local admin access must not replace victim");
    assert!(
        format!("{error:#}").contains("current trust lineage"),
        "expected current trust lineage refusal, got: {error:#}"
    );

    let conn = db::open(&db).unwrap();
    assert_eq!(
        db::agent_pubkey(&conn, "ai:victim").unwrap(),
        Some(victim_key.clone())
    );
    let history = db::agent_pubkey_versions(&conn, "ai:victim").unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].pubkey_b64, victim_key);
    assert!(history[0].superseded_at.is_none());
}

#[test]
fn test_agents_bind_key_same_key_needs_fresh_challenge_and_stays_idempotent() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let kp = register_and_keypair(&mut env, &db, "ai:bound-8443");
    let key = kp.public_base64();

    let replayed = write_proof_file(&env, "single-use.json", "ai:bound-8443", &kp);
    for attempt in 0..2 {
        let args = AgentsArgs {
            action: Some(AgentsAction::BindKey {
                agent_id: "ai:bound-8443".to_string(),
                pubkey: key.clone(),
                proof_file: Some(replayed.clone()),
            }),
        };
        let mut out = env.output();
        let result = run_agents(&db, args, false, &mut out);
        if attempt == 0 {
            result.expect("first challenge answer must bootstrap");
        } else {
            assert_eq!(
                result
                    .expect_err("the same proof must be single-use")
                    .to_string(),
                crate::errors::msg::BIND_PROOF_REFUSED
            );
        }
    }

    let fresh = write_proof_file(&env, "fresh-reassert.json", "ai:bound-8443", &kp);
    let args = AgentsArgs {
        action: Some(AgentsAction::BindKey {
            agent_id: "ai:bound-8443".to_string(),
            pubkey: key.clone(),
            proof_file: Some(fresh),
        }),
    };
    let mut out = env.output();
    run_agents(&db, args, false, &mut out).expect("fresh same-key proof must reassert");

    let conn = db::open(&db).unwrap();
    let history = db::agent_pubkey_versions(&conn, "ai:bound-8443").unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].pubkey_b64, key);
}

#[test]
fn test_agents_bind_key_refuses_expired_durable_challenge() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let kp = register_and_keypair(&mut env, &db, "ai:bound-8443");
    let proof = write_proof_file(&env, "expired.json", "ai:bound-8443", &kp);
    let raw = std::fs::read_to_string(&proof).expect("read proof");
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("parse proof");
    let nonce = doc["nonce"].as_str().expect("proof nonce");
    let past = crate::validate::canonical_rfc3339(
        &(chrono::Utc::now() - chrono::Duration::seconds(1)).to_rfc3339(),
    );
    let conn = db::open(&db).expect("open challenge DB");
    conn.execute(
        "UPDATE agent_pubkey_challenges SET expires_at = ?1 WHERE nonce = ?2",
        rusqlite::params![past, nonce],
    )
    .expect("expire durable challenge");
    drop(conn);

    let args = AgentsArgs {
        action: Some(AgentsAction::BindKey {
            agent_id: "ai:bound-8443".to_string(),
            pubkey: kp.public_base64(),
            proof_file: Some(proof),
        }),
    };
    let mut out = env.output();
    let error =
        run_agents(&db, args, false, &mut out).expect_err("expired durable challenge must refuse");
    assert_eq!(error.to_string(), crate::errors::msg::BIND_PROOF_REFUSED);
    let conn = db::open(&db).expect("reopen DB");
    assert_eq!(db::agent_pubkey(&conn, "ai:bound-8443").unwrap(), None);
}

#[test]
fn test_agents_bind_key_unregistered_is_rejected() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let kp = crate::identity::keypair::generate("ai:ghost").unwrap();
    let proof = write_proof_file(&env, "ghost-proof.json", "ai:ghost", &kp);
    let args = AgentsArgs {
        action: Some(AgentsAction::BindKey {
            agent_id: "ai:ghost".to_string(),
            pubkey: kp.public_base64(),
            proof_file: Some(proof),
        }),
    };
    let mut out = env.output();
    let res = run_agents(&db, args, false, &mut out);
    assert!(res.is_err());
    assert!(res.unwrap_err().to_string().contains("not registered"));
}

#[test]
fn test_agents_bind_key_malformed_pubkey_is_rejected() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    register_and_key(&mut env, &db, "ai:bound-8443");
    let args = AgentsArgs {
        action: Some(AgentsAction::BindKey {
            agent_id: "ai:bound-8443".to_string(),
            pubkey: "not-a-valid-key".to_string(),
            proof_file: None,
        }),
    };
    let mut out = env.output();
    let res = run_agents(&db, args, false, &mut out);
    assert!(res.is_err());
}

#[test]
fn test_agents_revoke_key_happy_text() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let kp = register_and_keypair(&mut env, &db, "ai:bound-8443");
    // Bind then revoke.
    {
        let conn = db::open(&db).unwrap();
        db::bind_agent_pubkey_with_keypair(&conn, "ai:bound-8443", &kp).unwrap();
    }
    let args = AgentsArgs {
        action: Some(AgentsAction::RevokeKey {
            agent_id: "ai:bound-8443".to_string(),
        }),
    };
    {
        let mut out = env.output();
        run_agents(&db, args, false, &mut out).unwrap();
    }
    assert!(
        env.stdout_str()
            .contains("revoked pubkey for ai:bound-8443")
    );
    let conn = db::open(&db).unwrap();
    assert_eq!(db::agent_pubkey(&conn, "ai:bound-8443").unwrap(), None);
}

#[test]
fn test_agents_revoke_key_happy_json() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let kp = register_and_keypair(&mut env, &db, "ai:bound-8443");
    {
        let conn = db::open(&db).unwrap();
        db::bind_agent_pubkey_with_keypair(&conn, "ai:bound-8443", &kp).unwrap();
    }
    let args = AgentsArgs {
        action: Some(AgentsAction::RevokeKey {
            agent_id: "ai:bound-8443".to_string(),
        }),
    };
    {
        let mut out = env.output();
        run_agents(&db, args, true, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["revoked"].as_bool().unwrap(), true);
    assert_eq!(v["agent_id"].as_str().unwrap(), "ai:bound-8443");
}

#[test]
fn test_agents_revoke_key_idempotent_without_bound_key() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    register_and_key(&mut env, &db, "ai:bound-8443");
    // No key bound — revoke still succeeds.
    let args = AgentsArgs {
        action: Some(AgentsAction::RevokeKey {
            agent_id: "ai:bound-8443".to_string(),
        }),
    };
    {
        let mut out = env.output();
        run_agents(&db, args, false, &mut out).unwrap();
    }
    assert!(
        env.stdout_str()
            .contains("revoked pubkey for ai:bound-8443")
    );
}

#[test]
fn test_agents_revoke_key_unregistered_is_rejected() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = AgentsArgs {
        action: Some(AgentsAction::RevokeKey {
            agent_id: "ai:ghost".to_string(),
        }),
    };
    let mut out = env.output();
    let res = run_agents(&db, args, false, &mut out);
    assert!(res.is_err());
    assert!(res.unwrap_err().to_string().contains("not registered"));
}

// Local seed helper — duplicated from cli::test_utils so we can
// bind a specific id without changing the shared signature.
pub(super) fn seed_memory_local(
    db_path: &std::path::Path,
    ns: &str,
    title: &str,
    content: &str,
) -> String {
    crate::cli::test_utils::seed_memory(db_path, ns, title, content)
}

// ---- v1.0.0 crypto-core stage-3 (#1942): enroll-subkey-cert +
//      subkey-certs CLI verbs. Fixtures mint a REAL root keypair, a
//      sub-key, and a root-signed SubkeyCert via the crate's own
//      identity APIs, then exercise the CLI against the artifact. -----

/// Wide validity window — the enroll path (`verify_and_record_cert`)
/// signature-verifies the cert but does NOT check the window (that is a
/// write-time gate), so the exact bounds are immaterial for enrollment;
/// a wide window keeps the fixture unambiguously well-formed.
const CERT_NOT_BEFORE: &str = "2020-01-01T00:00:00Z";
const CERT_NOT_AFTER: &str = "2030-01-01T00:00:00Z";

/// Register `principal` then bind a freshly-generated Ed25519 root key,
/// returning the root **signing** key so a test can mint a root-signed
/// cert under it.
fn register_and_bind_root(
    env: &mut TestEnv,
    db: &std::path::Path,
    principal: &str,
) -> ed25519_dalek::SigningKey {
    let reg = AgentsArgs {
        action: Some(AgentsAction::Register {
            agent_id: principal.to_string(),
            agent_type: "ai:claude-opus-4.7".to_string(),
            capabilities: String::new(),
        }),
    };
    {
        let mut out = env.output();
        run_agents(db, reg, false, &mut out).expect("register");
    }
    env.stdout.clear();
    env.stderr.clear();
    let root_kp = crate::identity::keypair::generate(principal).expect("gen root");
    {
        let conn = db::open(db).unwrap();
        db::bind_agent_pubkey_with_keypair(&conn, principal, &root_kp).expect("bind");
    }
    root_kp
        .private
        .expect("generated keypair carries a private key")
}

/// Build a cert-envelope JSON `Value` (the shape the CLI file carries),
/// signed by `signer` over the frozen bound fields for `principal`.
fn build_cert_json(
    signer: &ed25519_dalek::SigningKey,
    principal: &str,
    not_before: &str,
    not_after: &str,
) -> serde_json::Value {
    use base64::Engine as _;
    use ed25519_dalek::SigningKey;
    let b64 = base64::engine::general_purpose::STANDARD;
    let sub = SigningKey::from_bytes(&[0x22u8; 32]);
    let instance_key_id = sub.verifying_key().to_bytes().to_vec();
    let model_version_ref = vec![0xabu8; 32];
    let cert = crate::identity::subkey_cert::SubkeyCert {
        principal,
        instance_key_id: &instance_key_id,
        model_version_ref: &model_version_ref,
        not_before,
        not_after,
    };
    let sig = crate::identity::subkey_cert::sign_subkey_cert(signer, &cert);
    serde_json::json!({
        "principal": principal,
        "instance_key_id": b64.encode(&instance_key_id),
        "model_version_ref": b64.encode(&model_version_ref),
        "not_before": not_before,
        "not_after": not_after,
        "cert_signature": b64.encode(sig),
    })
}

/// Persist a cert file next to the test DB (inside the fixture tempdir)
/// and return its path.
fn write_cert_file(env: &TestEnv, name: &str, json: &serde_json::Value) -> std::path::PathBuf {
    let path = env.db_path.parent().expect("db has parent dir").join(name);
    std::fs::write(
        &path,
        serde_json::to_string(json).expect("serialize cert json"),
    )
    .expect("write cert file");
    path
}

#[test]
fn test_enroll_subkey_cert_happy_text() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let root = register_and_bind_root(&mut env, &db, "ai:bound-8443");
    let json = build_cert_json(&root, "ai:bound-8443", CERT_NOT_BEFORE, CERT_NOT_AFTER);
    let file = write_cert_file(&env, "cert-happy.json", &json);
    let args = AgentsArgs {
        action: Some(AgentsAction::EnrollSubkeyCert { file }),
    };
    {
        let mut out = env.output();
        run_agents(&db, args, false, &mut out).unwrap();
    }
    assert!(
        env.stdout_str().contains("enrolled sub-key cert"),
        "expected enrolled line, got: {}",
        env.stdout_str()
    );
    assert!(env.stdout_str().contains("ai:bound-8443"));
    // Observable persistence: exactly one row for the principal.
    let conn = db::open(&db).unwrap();
    let certs = db::list_subkey_certs(&conn, Some("ai:bound-8443")).unwrap();
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0].principal, "ai:bound-8443");
    assert!(!certs[0].revoked);
}

#[test]
fn test_enroll_subkey_cert_happy_json() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let root = register_and_bind_root(&mut env, &db, "ai:bound-8443");
    let json = build_cert_json(&root, "ai:bound-8443", CERT_NOT_BEFORE, CERT_NOT_AFTER);
    let file = write_cert_file(&env, "cert-happy-json.json", &json);
    let args = AgentsArgs {
        action: Some(AgentsAction::EnrollSubkeyCert { file }),
    };
    {
        let mut out = env.output();
        run_agents(&db, args, true, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["enrolled"].as_bool().unwrap(), true);
    assert_eq!(v["principal"].as_str().unwrap(), "ai:bound-8443");
    assert!(v["id"].as_str().unwrap().starts_with("b3:"));
}

#[test]
fn test_enroll_subkey_cert_wrong_root_rejected_and_not_persisted() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    // Bind the real root, but sign the cert with an UNRELATED key.
    let _real_root = register_and_bind_root(&mut env, &db, "ai:bound-8443");
    let attacker = ed25519_dalek::SigningKey::from_bytes(&[0x99u8; 32]);
    let json = build_cert_json(&attacker, "ai:bound-8443", CERT_NOT_BEFORE, CERT_NOT_AFTER);
    let file = write_cert_file(&env, "cert-wrong-root.json", &json);
    let args = AgentsArgs {
        action: Some(AgentsAction::EnrollSubkeyCert { file }),
    };
    let res = {
        let mut out = env.output();
        run_agents(&db, args, false, &mut out)
    };
    let err = res.unwrap_err().to_string();
    assert!(
        err.contains("cert verification failed"),
        "expected verification failure, got: {err}"
    );
    // Nothing persisted on a rejected cert.
    let conn = db::open(&db).unwrap();
    assert!(db::list_subkey_certs(&conn, None).unwrap().is_empty());
}

#[test]
fn test_enroll_subkey_cert_missing_root_binding_rejected() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    // Principal is a valid id but has NO bound root key (never bound).
    let signer = ed25519_dalek::SigningKey::from_bytes(&[0x33u8; 32]);
    let json = build_cert_json(&signer, "ai:unbound", CERT_NOT_BEFORE, CERT_NOT_AFTER);
    let file = write_cert_file(&env, "cert-unbound.json", &json);
    let args = AgentsArgs {
        action: Some(AgentsAction::EnrollSubkeyCert { file }),
    };
    let res = {
        let mut out = env.output();
        run_agents(&db, args, false, &mut out)
    };
    let err = res.unwrap_err().to_string();
    assert!(
        err.contains("no bound root key"),
        "expected no-bound-root-key error, got: {err}"
    );
}

#[test]
fn test_enroll_subkey_cert_malformed_bound_root_rejected() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    // Register, then bind a base64 string that decodes to the WRONG
    // length (not a 32-byte Ed25519 key) directly via db — bypasses the
    // CLI's bind-key validation so we can drive the decode-failure arm.
    let signer = register_and_bind_root(&mut env, &db, "ai:bound-8443");
    {
        // #3464 — a 10-byte "key" cannot sign anything, so no possession
        // proof for it can exist and no bind funnel will take it. Corrupt
        // the stored binding DIRECTLY instead: this test drives the
        // decode-failure arm on a row that a legacy/hand-edited database
        // could still hold.
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let conn = db::open(&db).unwrap();
        conn.execute_batch(
            "DROP TRIGGER IF EXISTS agent_pubkey_history_projection_guard_insert;
             DROP TRIGGER IF EXISTS agent_pubkey_history_projection_guard_update;",
        )
        .expect("model a legacy/hand-edited database without v97 reconciliation");
        conn.execute(
            "UPDATE memories SET metadata = json_set(metadata, '$.agent_pubkey', ?2), \
             content = json_set(content, '$.agent_pubkey', ?2) \
             WHERE namespace = '_agents' AND title = ?1",
            rusqlite::params![
                crate::models::agent_registration_title("ai:bound-8443"),
                b64.encode([0u8; 10])
            ],
        )
        .unwrap();
    }
    let json = build_cert_json(&signer, "ai:bound-8443", CERT_NOT_BEFORE, CERT_NOT_AFTER);
    let file = write_cert_file(&env, "cert-malformed-root.json", &json);
    let args = AgentsArgs {
        action: Some(AgentsAction::EnrollSubkeyCert { file }),
    };
    let res = {
        let mut out = env.output();
        run_agents(&db, args, false, &mut out)
    };
    let err = res.unwrap_err().to_string();
    assert!(
        err.contains("is malformed"),
        "expected malformed-root-key error, got: {err}"
    );
}

#[test]
fn test_enroll_subkey_cert_invalid_principal_rejected() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    // A principal with a space fails `validate_agent_id` BEFORE any db
    // lookup, so no registration is needed.
    let signer = ed25519_dalek::SigningKey::from_bytes(&[0x44u8; 32]);
    let json = build_cert_json(&signer, "bad principal!", CERT_NOT_BEFORE, CERT_NOT_AFTER);
    let file = write_cert_file(&env, "cert-bad-principal.json", &json);
    let args = AgentsArgs {
        action: Some(AgentsAction::EnrollSubkeyCert { file }),
    };
    let res = {
        let mut out = env.output();
        run_agents(&db, args, false, &mut out)
    };
    assert!(res.is_err());
    // Nothing persisted.
    let conn = db::open(&db).unwrap();
    assert!(db::list_subkey_certs(&conn, None).unwrap().is_empty());
}

#[test]
fn test_enroll_subkey_cert_missing_file_rejected() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let missing = env.db_path.parent().unwrap().join("does-not-exist.json");
    let args = AgentsArgs {
        action: Some(AgentsAction::EnrollSubkeyCert { file: missing }),
    };
    let res = {
        let mut out = env.output();
        run_agents(&db, args, false, &mut out)
    };
    let err = res.unwrap_err().to_string();
    assert!(
        err.contains("read cert file"),
        "expected read-cert-file error, got: {err}"
    );
}

#[test]
fn test_enroll_subkey_cert_bad_json_rejected() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let path = env.db_path.parent().unwrap().join("cert-bad-json.json");
    std::fs::write(&path, "{ this is not valid json ").unwrap();
    let args = AgentsArgs {
        action: Some(AgentsAction::EnrollSubkeyCert { file: path }),
    };
    let res = {
        let mut out = env.output();
        run_agents(&db, args, false, &mut out)
    };
    let err = res.unwrap_err().to_string();
    assert!(
        err.contains("parse cert JSON"),
        "expected parse-json error, got: {err}"
    );
}

#[test]
fn test_enroll_subkey_cert_missing_field_rejected() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let root = register_and_bind_root(&mut env, &db, "ai:bound-8443");
    let mut json = build_cert_json(&root, "ai:bound-8443", CERT_NOT_BEFORE, CERT_NOT_AFTER);
    // Drop a required string field.
    json.as_object_mut().unwrap().remove("model_version_ref");
    let file = write_cert_file(&env, "cert-missing-field.json", &json);
    let args = AgentsArgs {
        action: Some(AgentsAction::EnrollSubkeyCert { file }),
    };
    let res = {
        let mut out = env.output();
        run_agents(&db, args, false, &mut out)
    };
    let err = res.unwrap_err().to_string();
    assert!(
        err.contains("missing string field") && err.contains("model_version_ref"),
        "expected missing-field error, got: {err}"
    );
}

#[test]
fn test_enroll_subkey_cert_field_not_base64_rejected() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let root = register_and_bind_root(&mut env, &db, "ai:bound-8443");
    let mut json = build_cert_json(&root, "ai:bound-8443", CERT_NOT_BEFORE, CERT_NOT_AFTER);
    // Replace a base64 field with a non-base64 string.
    json["instance_key_id"] = serde_json::Value::String("%%%%not-base64%%%%".to_string());
    let file = write_cert_file(&env, "cert-not-b64.json", &json);
    let args = AgentsArgs {
        action: Some(AgentsAction::EnrollSubkeyCert { file }),
    };
    let res = {
        let mut out = env.output();
        run_agents(&db, args, false, &mut out)
    };
    let err = res.unwrap_err().to_string();
    assert!(
        err.contains("not base64"),
        "expected not-base64 error, got: {err}"
    );
}

// ---- subkey-certs list/inspect verb --------------------------------

#[test]
fn test_subkey_certs_empty_text() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = AgentsArgs {
        action: Some(AgentsAction::SubkeyCerts { principal: None }),
    };
    {
        let mut out = env.output();
        run_agents(&db, args, false, &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("no sub-key certificates"));
}

#[test]
fn test_subkey_certs_empty_json() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = AgentsArgs {
        action: Some(AgentsAction::SubkeyCerts { principal: None }),
    };
    {
        let mut out = env.output();
        run_agents(&db, args, true, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["count"].as_u64().unwrap(), 0);
    assert!(v["subkey_certs"].as_array().unwrap().is_empty());
}

#[test]
fn test_subkey_certs_populated_text() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let root = register_and_bind_root(&mut env, &db, "ai:bound-8443");
    let json = build_cert_json(&root, "ai:bound-8443", CERT_NOT_BEFORE, CERT_NOT_AFTER);
    let file = write_cert_file(&env, "cert-list-text.json", &json);
    {
        let mut out = env.output();
        run_agents(
            &db,
            AgentsArgs {
                action: Some(AgentsAction::EnrollSubkeyCert { file }),
            },
            false,
            &mut out,
        )
        .unwrap();
    }
    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run_agents(
            &db,
            AgentsArgs {
                action: Some(AgentsAction::SubkeyCerts { principal: None }),
            },
            false,
            &mut out,
        )
        .unwrap();
    }
    let s = env.stdout_str();
    assert!(s.contains("principal=ai:bound-8443"), "got: {s}");
    assert!(s.contains("1 sub-key certificate(s)"), "got: {s}");
}

#[test]
fn test_subkey_certs_populated_json_filtered_by_principal() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let root = register_and_bind_root(&mut env, &db, "ai:bound-8443");
    let json = build_cert_json(&root, "ai:bound-8443", CERT_NOT_BEFORE, CERT_NOT_AFTER);
    let file = write_cert_file(&env, "cert-list-json.json", &json);
    {
        let mut out = env.output();
        run_agents(
            &db,
            AgentsArgs {
                action: Some(AgentsAction::EnrollSubkeyCert { file }),
            },
            false,
            &mut out,
        )
        .unwrap();
    }
    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run_agents(
            &db,
            AgentsArgs {
                action: Some(AgentsAction::SubkeyCerts {
                    principal: Some("ai:bound-8443".to_string()),
                }),
            },
            true,
            &mut out,
        )
        .unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["count"].as_u64().unwrap(), 1);
    let cert0 = &v["subkey_certs"][0];
    assert_eq!(cert0["principal"].as_str().unwrap(), "ai:bound-8443");
    assert_eq!(cert0["revoked"].as_bool().unwrap(), false);
    // The instance_key_id round-trips as a base64 string.
    assert!(cert0["instance_key_id"].as_str().is_some());
    assert!(cert0["id"].as_str().unwrap().starts_with("b3:"));
}
