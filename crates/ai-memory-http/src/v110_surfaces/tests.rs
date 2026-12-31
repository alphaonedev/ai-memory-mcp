// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit and negative security tests for hardened HTTP `v110_surfaces`.

use axum::http::StatusCode;
use ed25519_dalek::SigningKey;
use rusqlite::Connection;
use serde_json::json;

use ai_memory_core::models::sovereign_class::ClassificationLevel;
use ai_memory_core::models::verifier_kind::VerifierKind;
use ai_memory_sal::sal_v110::{
    ERR_ADMIN_REQUIRED, ERR_FORBIDDEN_OWNER, ERR_FROZEN_FORENSIC_ROW, ERR_INVALID_CBOR,
    ERR_INVALID_SIGNATURE, ERR_MISSING_EXPECTED_ROOT, ERR_MISSING_SIGNATURE, ERR_PAYLOAD_TOO_LARGE,
    ERR_SKILL_MISMATCH, ERR_UNENROLLED_PEER, ERR_UNENROLLED_VERIFIER, MAX_V110_PAYLOAD_BYTES,
    ServerV110TrustContext, server_now_epoch_secs,
};
use ai_memory_security::envelopes::d7_skill_outcome::{SkillOutcomeV1, sign_skill_outcome_v1};
use ai_memory_security::envelopes::d11_cross_org::{
    CrossOrgAgreementV1, sign_cross_org_agreement_v1,
};
use ai_memory_security::envelopes::d12_crypto_erase::{
    CryptoEraseReceiptV1, sign_crypto_erase_receipt_v1,
};
use ai_memory_security::identity::suite::SuiteId;

use super::{
    D11VerifyHttpRequest, D12VerifyHttpRequest, MemoryPayloadPutRequest, OperatorSignatureDto,
    SkillOutcomeHttpRequest, SkillRollbackHttpRequest, load_payload_sqlite, record_outcome_sqlite,
    rollback_skill_sqlite, store_payload_sqlite, verify_d11_agreement_json,
    verify_d12_receipt_json,
};

fn open_migrated_sqlite() -> (tempfile::TempDir, Connection) {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let conn = crate::storage::open_armed(&dir.path().join("http_v110_test.db"))
        .expect("open_armed sqlite");
    conn.execute_batch(ai_memory_store_sqlite::storage::migrations::schema::SCHEMA)
        .expect("schema");
    conn.execute("DELETE FROM schema_version", [])
        .expect("clear version");
    conn.execute("INSERT INTO schema_version (version) VALUES (0)", [])
        .expect("seed version");
    crate::storage::migrations::migrate(&conn).expect("migrate");
    (dir, conn)
}

fn seed_memory(conn: &Connection, id: &str, owner: &str, content: &str) {
    let meta = json!({ "agent_id": owner }).to_string();
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, metadata, created_at, updated_at, sovereign_class) \
         VALUES (?1, 'long', 'default', ?1, ?2, ?3, '2026-12-22T00:00:00Z', '2026-12-22T00:00:00Z', 'internal')",
        rusqlite::params![id, content, meta],
    )
    .expect("seed memory");
}

fn seed_skill(conn: &Connection, id: &str, name: &str, superseded_by: Option<&str>, signed: bool) {
    conn.execute(
        "INSERT INTO skills (id, namespace, name, description, body_blob, digest, created_at, \
             superseded_by, operator_signed) \
         VALUES (?1, 'default', ?2, 'desc', ?3, ?4, 1000, ?5, ?6)",
        rusqlite::params![
            id,
            name,
            b"body".as_slice(),
            &[0xaa_u8; 32][..],
            superseded_by,
            i64::from(signed)
        ],
    )
    .expect("seed skill");
}

fn seed_model_attestation(conn: &Connection, family: &str) {
    conn.execute(
        "INSERT INTO model_attestations (id, provider, model_ref, model_family, attest_level, agent_id, created_at) \
         VALUES (?1, 'prov', 'm-1', ?2, 'loader_observed', 'agent-a', '2026-12-22T00:00:00Z')",
        rusqlite::params![format!("att-{family}"), family],
    )
    .expect("seed model_attestations");
}

fn signed_outcome(
    outcome_id: &str,
    skill_id: &str,
    sk: &SigningKey,
    family: &str,
) -> SkillOutcomeHttpRequest {
    let created_at = "2026-12-22T00:00:00Z";
    let rec = SkillOutcomeV1 {
        skill_id,
        skill_version: 2,
        verifier_kind: VerifierKind::DistinctModelFamily,
        pass: false,
        metric_ref: "bench",
        score_delta_fixed: -500,
        model_generation: "gen-2",
        suite_tag: SuiteId::Ed25519Sha256.tag(),
        created_at,
    };
    let sig = sign_skill_outcome_v1(sk, &rec);
    SkillOutcomeHttpRequest {
        outcome_id: outcome_id.into(),
        skill_version: 2,
        verifier_kind: 4,
        pass: false,
        metric_ref: "bench".into(),
        score_delta_fixed: -500,
        model_family: Some(family.into()),
        verifier_pubkey_hex: hex::encode(sk.verifying_key().to_bytes()),
        model_generation: "gen-2".into(),
        suite_tag: i64::try_from(SuiteId::Ed25519Sha256.tag()).expect("tag"),
        created_at: created_at.into(),
        signature_hex: hex::encode(sig),
    }
}

#[test]
fn payload_owner_check_caps_cbor_and_roundtrip() {
    let (_dir, conn) = open_migrated_sqlite();
    seed_memory(&conn, "m-v110-1", "alice", "legacy");

    // Cross-owner IDOR refused with 403 on BOTH put and get.
    let idor_put = store_payload_sqlite(
        &conn,
        "m-v110-1",
        "mallory",
        false,
        &MemoryPayloadPutRequest {
            encoding: "utf8_text".into(),
            text: Some("pwn".into()),
            json: None,
            bytes_hex: None,
            sovereign_class: "internal".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
    )
    .unwrap_err();
    assert_eq!(idor_put.0, StatusCode::FORBIDDEN);
    assert_eq!(idor_put.1, ERR_FORBIDDEN_OWNER);

    let idor_get = load_payload_sqlite(&conn, "m-v110-1", "mallory", false).unwrap_err();
    assert_eq!(idor_get.0, StatusCode::FORBIDDEN);

    // Oversized hex rejected BEFORE hex::decode with 413.
    let too_big = store_payload_sqlite(
        &conn,
        "m-v110-1",
        "alice",
        false,
        &MemoryPayloadPutRequest {
            encoding: "binary_blob".into(),
            text: None,
            json: None,
            bytes_hex: Some("aa".repeat(MAX_V110_PAYLOAD_BYTES + 1)),
            sovereign_class: "internal".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
    )
    .unwrap_err();
    assert_eq!(too_big.0, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(too_big.1, ERR_PAYLOAD_TOO_LARGE);

    // Malformed / trailing StructuredCbor refused with 400.
    let bad_cbor = store_payload_sqlite(
        &conn,
        "m-v110-1",
        "alice",
        false,
        &MemoryPayloadPutRequest {
            encoding: "structured_cbor".into(),
            text: None,
            json: None,
            bytes_hex: Some("0102".into()), // two CBOR items -> trailing byte
            sovereign_class: "internal".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
    )
    .unwrap_err();
    assert_eq!(bad_cbor.0, StatusCode::BAD_REQUEST);
    assert_eq!(bad_cbor.1, ERR_INVALID_CBOR);

    // Owner happy path + admin read.
    let put = store_payload_sqlite(
        &conn,
        "m-v110-1",
        "alice",
        false,
        &MemoryPayloadPutRequest {
            encoding: "typed_json".into(),
            text: None,
            json: Some(json!({"k": "v"})),
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: Some(4),
            verifier_model_family: Some("claude-opus-4".into()),
        },
    )
    .expect("store typed_json");
    assert_eq!(put.content, "");
    assert_eq!(put.verifier_model_family.as_deref(), Some("claude"));

    let got = load_payload_sqlite(&conn, "m-v110-1", "admin", true).expect("admin read");
    assert_eq!(got.payload_blake3_digest_hex, put.payload_blake3_digest_hex);

    // Silent downgrade refused by trigger (409).
    let downgrade = store_payload_sqlite(
        &conn,
        "m-v110-1",
        "alice",
        false,
        &MemoryPayloadPutRequest {
            encoding: "utf8_text".into(),
            text: Some("down".into()),
            json: None,
            bytes_hex: None,
            sovereign_class: "internal".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
    )
    .unwrap_err();
    assert_eq!(downgrade.0, StatusCode::CONFLICT);
}

#[test]
fn skill_outcome_sig_server_attest_and_rollback_lineage_bind() {
    let (_dir, conn) = open_migrated_sqlite();
    seed_skill(&conn, "sk-2", "s-http", None, false);
    seed_skill(&conn, "sk-1", "s-http", Some("sk-2"), false);
    seed_skill(&conn, "sk-other", "other", None, false);

    let keys = [
        SigningKey::from_bytes(&[0x01; 32]),
        SigningKey::from_bytes(&[0x02; 32]),
        SigningKey::from_bytes(&[0x03; 32]),
    ];
    let fams = ["claude-opus-4", "gemini-2.5-pro", "gpt-5"];

    let trust = ServerV110TrustContext {
        is_asi_hard: true,
        is_federated: false,
        cooldown_secs: 3_600,
        clamp_abs_fixed: 10_000,
        enrolled_verifiers: keys
            .iter()
            .map(|k| k.verifying_key().to_bytes().to_vec())
            .collect(),
        ..ServerV110TrustContext::default()
    };

    // Unenrolled ephemeral verifier key MUST be refused with 403 (W3-R2-C1).
    let rogue = SigningKey::from_bytes(&[0x99; 32]);
    let e_rogue = record_outcome_sqlite(
        &conn,
        "sk-2",
        &signed_outcome("oc-rogue", "sk-2", &rogue, "claude-opus-4"),
        &trust,
    )
    .unwrap_err();
    assert_eq!(e_rogue.0, StatusCode::FORBIDDEN);
    assert_eq!(e_rogue.1, ERR_UNENROLLED_VERIFIER);

    // Missing signature -> 403.
    let mut missing_sig = signed_outcome("oc-miss", "sk-2", &keys[0], fams[0]);
    missing_sig.signature_hex = String::new();
    let e_miss = record_outcome_sqlite(&conn, "sk-2", &missing_sig, &trust).unwrap_err();
    assert_eq!(e_miss.0, StatusCode::FORBIDDEN);
    assert_eq!(e_miss.1, ERR_MISSING_SIGNATURE);

    // Forged signature -> 403.
    let mut forged = signed_outcome("oc-bad", "sk-2", &keys[0], fams[0]);
    forged.score_delta_fixed = -999;
    let e_bad = record_outcome_sqlite(&conn, "sk-2", &forged, &trust).unwrap_err();
    assert_eq!(e_bad.0, StatusCode::FORBIDDEN);
    assert_eq!(e_bad.1, ERR_INVALID_SIGNATURE);

    // Unattested family is persisted as family_attested == false (server lookup).
    let unatt = record_outcome_sqlite(
        &conn,
        "sk-2",
        &signed_outcome("oc-unatt", "sk-2", &keys[0], "claude-opus-4"),
        &trust,
    )
    .expect("record unattested");
    assert_eq!(unatt["family_attested"], false);

    // Now seed server-side model_attestations for all 3 canonical families.
    for canon in ["claude", "gemini", "gpt"] {
        seed_model_attestation(&conn, canon);
    }
    for (i, (sk, mf)) in keys.iter().zip(fams).enumerate() {
        let rec = record_outcome_sqlite(
            &conn,
            "sk-2",
            &signed_outcome(&format!("oc-{i}"), "sk-2", sk, mf),
            &trust,
        )
        .expect("record attested");
        assert_eq!(rec["family_attested"], true);
    }

    // Mismatched Path(id) vs (namespace, name) refused with 404.
    let mismatch = rollback_skill_sqlite(
        &conn,
        "sk-other",
        &SkillRollbackHttpRequest {
            namespace: "default".into(),
            name: "s-http".into(),
        },
        &trust,
    )
    .unwrap_err();
    assert_eq!(mismatch.0, StatusCode::NOT_FOUND);
    assert_eq!(mismatch.1, ERR_SKILL_MISMATCH);

    let (st, val) = rollback_skill_sqlite(
        &conn,
        "sk-2",
        &SkillRollbackHttpRequest {
            namespace: "default".into(),
            name: "s-http".into(),
        },
        &trust,
    )
    .expect("rollback ok");
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["status"], "rolled_back");
    assert_eq!(val["rollback_of"], "sk-1");

    // Re-running immediately hits server-clock cooldown (409).
    let (cd_st, cd_val) = rollback_skill_sqlite(
        &conn,
        "sk-2",
        &SkillRollbackHttpRequest {
            namespace: "default".into(),
            name: "s-http".into(),
        },
        &trust,
    )
    .expect("cooldown");
    assert_eq!(cd_st, StatusCode::CONFLICT);
    assert_eq!(cd_val["code"], "in_cooldown");

    // M-15 protected skill returns 403.
    let (_dir2, conn2) = open_migrated_sqlite();
    seed_skill(&conn2, "sk-p2", "s-http", None, true);
    seed_skill(&conn2, "sk-p1", "s-http", Some("sk-p2"), false);
    let (p_st, p_val) = rollback_skill_sqlite(
        &conn2,
        "sk-p2",
        &SkillRollbackHttpRequest {
            namespace: "default".into(),
            name: "s-http".into(),
        },
        &trust,
    )
    .expect("m15 refusal");
    assert_eq!(p_st, StatusCode::FORBIDDEN);
    assert_eq!(p_val["code"], "protected_constitutional");
}

#[test]
fn d11_and_d12_require_server_trust_registries() {
    let sk1 = SigningKey::from_bytes(&[0x11; 32]);
    let sk2 = SigningKey::from_bytes(&[0x22; 32]);
    let expires = server_now_epoch_secs() + 86_400;
    let agr = CrossOrgAgreementV1 {
        agreement_id: "agr-http-1",
        origin_domain: "org:alpha",
        recipient_domain: "org:beta",
        max_data_class: ClassificationLevel::Confidential,
        expires_at_epoch_secs: expires,
        suite_tag: SuiteId::Ed25519Sha256.tag(),
    };
    let d11_req = D11VerifyHttpRequest {
        agreement_id: "agr-http-1".into(),
        origin_domain: "org:alpha".into(),
        recipient_domain: "org:beta".into(),
        max_data_class: "confidential".into(),
        expires_at_epoch_secs: expires,
        suite_tag: SuiteId::Ed25519Sha256.tag(),
        op1: OperatorSignatureDto {
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            pubkey_hex: hex::encode(sk1.verifying_key().to_bytes()),
            signature_hex: hex::encode(sign_cross_org_agreement_v1(&sk1, &agr)),
        },
        op2: OperatorSignatureDto {
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            pubkey_hex: hex::encode(sk2.verifying_key().to_bytes()),
            signature_hex: hex::encode(sign_cross_org_agreement_v1(&sk2, &agr)),
        },
    };

    // Empty server registry fails closed (403).
    let empty_trust = ServerV110TrustContext::default();
    assert_eq!(
        verify_d11_agreement_json(&d11_req, &empty_trust)
            .unwrap_err()
            .0,
        StatusCode::FORBIDDEN
    );

    let root = [0x42u8; 32];
    let er = CryptoEraseReceiptV1 {
        receipt_id: "er-1",
        outbox_id: "ob-1",
        peer_id: "peer-x",
        erased_count: 5,
        cold_merkle_root: &root,
        key_destroyed: true,
        suite_tag: SuiteId::Ed25519Sha256.tag(),
        recorded_at: "2026-12-22T00:00:00Z",
    };
    let d12_req = D12VerifyHttpRequest {
        signature_hex: hex::encode(sign_crypto_erase_receipt_v1(&sk1, &er)),
        receipt_id: "er-1".into(),
        outbox_id: "ob-1".into(),
        peer_id: "peer-x".into(),
        erased_count: 5,
        cold_merkle_root_hex: hex::encode(root),
        key_destroyed: true,
        suite_tag: SuiteId::Ed25519Sha256.tag(),
        recorded_at: "2026-12-22T00:00:00Z".into(),
    };

    // Unenrolled peer fails closed (403).
    let e_peer = verify_d12_receipt_json(&d12_req, &empty_trust).unwrap_err();
    assert_eq!(e_peer.0, StatusCode::FORBIDDEN);
    assert_eq!(e_peer.1, ERR_UNENROLLED_PEER);

    // Enrolled peer but missing expected root fails closed (409).
    let mut trust = ServerV110TrustContext {
        enrolled_operators: vec![
            (
                SuiteId::Ed25519Sha256,
                sk1.verifying_key().to_bytes().to_vec(),
            ),
            (
                SuiteId::Ed25519Sha256,
                sk2.verifying_key().to_bytes().to_vec(),
            ),
        ],
        ..ServerV110TrustContext::default()
    };
    trust.enrolled_peers.insert(
        "peer-x".into(),
        (
            SuiteId::Ed25519Sha256,
            sk1.verifying_key().to_bytes().to_vec(),
        ),
    );
    let e_root = verify_d12_receipt_json(&d12_req, &trust).unwrap_err();
    assert_eq!(e_root.0, StatusCode::CONFLICT);
    assert_eq!(e_root.1, ERR_MISSING_EXPECTED_ROOT);

    // Fully enrolled server trust succeeds for both D11 & D12.
    trust.expected_merkle_roots.insert("ob-1".into(), root);
    assert_eq!(
        verify_d11_agreement_json(&d11_req, &trust).expect("d11 ok")["status"],
        "verified"
    );
    let (st, body) = verify_d12_receipt_json(&d12_req, &trust).expect("d12 ok");
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["status"], "verified");

    // Forged D12 signature returns 409 pending_unresolved.
    let mut bad_d12 = d12_req;
    bad_d12.signature_hex = hex::encode([0u8; 64]);
    let (st_bad, body_bad) = verify_d12_receipt_json(&bad_d12, &trust).expect("d12 forged");
    assert_eq!(st_bad, StatusCode::CONFLICT);
    assert_eq!(body_bad["status"], "pending_unresolved");
}

#[test]
fn w3_r2_text_json_caps_frozen_rows_and_record_stop_503() {
    let (_dir, conn) = open_migrated_sqlite();
    seed_memory(&conn, "m-cap", "alice", "ok");

    // Oversized Utf8Text -> 413.
    let big_text = store_payload_sqlite(
        &conn,
        "m-cap",
        "alice",
        false,
        &MemoryPayloadPutRequest {
            encoding: "utf8_text".into(),
            text: Some("x".repeat(MAX_V110_PAYLOAD_BYTES + 1)),
            json: None,
            bytes_hex: None,
            sovereign_class: "internal".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
    )
    .unwrap_err();
    assert_eq!(big_text.0, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(big_text.1, ERR_PAYLOAD_TOO_LARGE);

    // Oversized TypedJson -> 413.
    let big_json = store_payload_sqlite(
        &conn,
        "m-cap",
        "alice",
        false,
        &MemoryPayloadPutRequest {
            encoding: "typed_json".into(),
            text: None,
            json: Some(json!({ "blob": "y".repeat(MAX_V110_PAYLOAD_BYTES + 1) })),
            bytes_hex: None,
            sovereign_class: "internal".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
    )
    .unwrap_err();
    assert_eq!(big_json.0, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(big_json.1, ERR_PAYLOAD_TOO_LARGE);

    // Frozen forensic lifecycle_state rows refuse overwrite (409).
    for (idx, state) in ["tombstoned", "quarantined", "contaminated"]
        .into_iter()
        .enumerate()
    {
        let id = format!("m-frozen-{idx}");
        seed_memory(&conn, &id, "alice", "forensic");
        conn.execute(
            "UPDATE memories SET lifecycle_state = ?1 WHERE id = ?2",
            rusqlite::params![state, &id],
        )
        .expect("set lifecycle");
        let err = store_payload_sqlite(
            &conn,
            &id,
            "alice",
            true,
            &MemoryPayloadPutRequest {
                encoding: "utf8_text".into(),
                text: Some("overwrite".into()),
                json: None,
                bytes_hex: None,
                sovereign_class: "restricted".into(),
                verifier_kind: None,
                verifier_model_family: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT, "state={state}");
        assert_eq!(err.1, ERR_FROZEN_FORENSIC_ROW, "state={state}");
    }

    // RecordStopped maps to 503 RECORD_STOPPED (never 409/500).
    let stopped = anyhow::Error::new(crate::storage::StorageError::RecordStopped {
        issued_by: "op".into(),
        scope: "all".into(),
    });
    let mapped = super::map_sqlite_write_err(&stopped, StatusCode::CONFLICT, "fallback", "fb");
    assert_eq!(mapped.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(mapped.1, crate::errors::error_codes::RECORD_STOPPED);
}

#[tokio::test]
async fn w3_r2_async_http_handlers_reuse_memory_app_state_and_gate_rollback_admin() {
    use axum::extract::{Path, State};
    use axum::http::HeaderMap;
    use std::collections::HashMap;
    use std::sync::Arc;

    let db = crate::test_harness::test_state();
    {
        let lock = db.lock().await;
        seed_memory(&lock.0, "m-async", "alice", "legacy");
    }

    let mut key_map = HashMap::new();
    key_map.insert(
        crate::handlers::identity_binding::api_key_sha256_hex("tok-alice"),
        "alice".to_string(),
    );
    key_map.insert(
        crate::handlers::identity_binding::api_key_sha256_hex("tok-bob"),
        "bob".to_string(),
    );
    let mut app = crate::handlers::tests::test_app_state(db);
    app.admin_agent_ids = Arc::new(vec!["alice".to_string()]);
    app.enrolled_agent_keys =
        Arc::new(crate::handlers::identity_binding::EnrolledAgentKeys::from_map(key_map));

    let mut hm = HeaderMap::new();
    hm.insert("x-api-key", "tok-alice".parse().unwrap());
    hm.insert("x-agent-id", "alice".parse().unwrap());
    let headers = crate::handlers::identity_binding::IdentityHeaders::from(hm);

    // PUT + GET succeed directly against `:memory:` AppState without reopening.
    let put_resp = super::store_memory_payload_http(
        State(app.clone()),
        headers.clone(),
        Path("m-async".into()),
        crate::handlers::JsonOrBadRequest(MemoryPayloadPutRequest {
            encoding: "utf8_text".into(),
            text: Some("hello async".into()),
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        }),
    )
    .await;
    assert_eq!(put_resp.status(), StatusCode::OK);

    let get_resp =
        super::get_memory_payload_http(State(app.clone()), headers, Path("m-async".into())).await;
    assert_eq!(get_resp.status(), StatusCode::OK);

    // Non-admin caller (bob) MUST be refused with 403 Forbidden on rollback_skill_v3_http.
    let mut bob_hm = HeaderMap::new();
    bob_hm.insert("x-api-key", "tok-bob".parse().unwrap());
    bob_hm.insert("x-agent-id", "bob".parse().unwrap());
    let bob_headers = crate::handlers::identity_binding::IdentityHeaders::from(bob_hm);
    let rb_resp = super::rollback_skill_v3_http(
        State(app),
        bob_headers,
        Path("sk-1".into()),
        crate::handlers::JsonOrBadRequest(SkillRollbackHttpRequest {
            namespace: "default".into(),
            name: "s-http".into(),
        }),
    )
    .await;
    assert_eq!(rb_resp.status(), StatusCode::FORBIDDEN);
    let body = axum::body::to_bytes(rb_resp.into_body(), 4096)
        .await
        .expect("body");
    let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(v["code"], ERR_ADMIN_REQUIRED);
}

#[test]
fn payload_and_skills_validation_edges_cover_all_encodings_and_errors() {
    let (_dir, conn) = open_migrated_sqlite();
    seed_memory(&conn, "m-edge", "alice", "seed");

    // Invalid memory IDs on put and get.
    let bad_put = store_payload_sqlite(
        &conn,
        "bad id with space",
        "alice",
        false,
        &MemoryPayloadPutRequest {
            encoding: "utf8_text".into(),
            text: Some("x".into()),
            json: None,
            bytes_hex: None,
            sovereign_class: "internal".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
    )
    .unwrap_err();
    assert_eq!(bad_put.0, StatusCode::BAD_REQUEST);
    assert_eq!(
        load_payload_sqlite(&conn, "bad id with space", "alice", false)
            .unwrap_err()
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        load_payload_sqlite(&conn, "m-does-not-exist", "alice", false)
            .unwrap_err()
            .0,
        StatusCode::NOT_FOUND
    );

    // Invalid encoding, missing fields, invalid sovereign_class, invalid verifier_kind.
    let bad_cases = [
        MemoryPayloadPutRequest {
            encoding: "unknown_enc".into(),
            text: Some("x".into()),
            json: None,
            bytes_hex: None,
            sovereign_class: "internal".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "utf8_text".into(),
            text: None,
            json: None,
            bytes_hex: None,
            sovereign_class: "internal".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "typed_json".into(),
            text: None,
            json: None,
            bytes_hex: None,
            sovereign_class: "internal".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "structured_cbor".into(),
            text: None,
            json: None,
            bytes_hex: None,
            sovereign_class: "internal".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "binary_blob".into(),
            text: None,
            json: None,
            bytes_hex: None,
            sovereign_class: "internal".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "raw_f32_le".into(),
            text: None,
            json: None,
            bytes_hex: None,
            sovereign_class: "internal".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "raw_f32_le".into(),
            text: None,
            json: None,
            bytes_hex: Some("zz".into()),
            sovereign_class: "internal".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "raw_f32_le".into(),
            text: None,
            json: None,
            bytes_hex: Some("0102".into()), // misaligned f32 (not multiple of 4 bytes)
            sovereign_class: "internal".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "utf8_text".into(),
            text: Some("ok".into()),
            json: None,
            bytes_hex: None,
            sovereign_class: "not_a_class".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "utf8_text".into(),
            text: Some("ok".into()),
            json: None,
            bytes_hex: None,
            sovereign_class: "internal".into(),
            verifier_kind: Some(250),
            verifier_model_family: None,
        },
    ];
    for req in &bad_cases {
        let e = store_payload_sqlite(&conn, "m-edge", "alice", false, req).unwrap_err();
        assert_eq!(e.0, StatusCode::BAD_REQUEST, "encoding={}", req.encoding);
    }

    // Oversized utf8_text, structured_cbor, raw_f32_le all return 413.
    let big_str = "a".repeat(MAX_V110_PAYLOAD_BYTES + 1);
    assert_eq!(
        store_payload_sqlite(
            &conn,
            "m-edge",
            "alice",
            false,
            &MemoryPayloadPutRequest {
                encoding: "utf8_text".into(),
                text: Some(big_str),
                json: None,
                bytes_hex: None,
                sovereign_class: "internal".into(),
                verifier_kind: None,
                verifier_model_family: None,
            },
        )
        .unwrap_err()
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    for enc in ["structured_cbor", "raw_f32_le"] {
        assert_eq!(
            store_payload_sqlite(
                &conn,
                "m-edge",
                "alice",
                false,
                &MemoryPayloadPutRequest {
                    encoding: enc.into(),
                    text: None,
                    json: None,
                    bytes_hex: Some("aa".repeat(MAX_V110_PAYLOAD_BYTES + 1)),
                    sovereign_class: "internal".into(),
                    verifier_kind: None,
                    verifier_model_family: None,
                },
            )
            .unwrap_err()
            .0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    // Happy-path tensor (raw_f32_le, raw_i8_quant), binary_blob, structured_cbor roundtrips.
    for (mid, enc, hex_val) in [
        ("m-f32", "raw_f32_le", "0000803f00000040"),
        ("m-i8", "raw_i8_quant", "01020304"),
        ("m-bin", "binary_blob", "deadbeef"),
        ("m-cbor", "structured_cbor", "a1616101"),
    ] {
        seed_memory(&conn, mid, "alice", "seed");
        let r = store_payload_sqlite(
            &conn,
            mid,
            "alice",
            false,
            &MemoryPayloadPutRequest {
                encoding: enc.into(),
                text: None,
                json: None,
                bytes_hex: Some(hex_val.into()),
                sovereign_class: "internal".into(),
                verifier_kind: None,
                verifier_model_family: None,
            },
        )
        .expect("store ok");
        assert_eq!(r.payload_encoding, enc);
        let g = load_payload_sqlite(&conn, mid, "alice", false).expect("load ok");
        assert_eq!(g.payload_blake3_digest_hex, r.payload_blake3_digest_hex);
    }

    // Skill outcome & rollback input validation branches.
    let sk = SigningKey::from_bytes(&[0x44; 32]);
    let trust = ServerV110TrustContext {
        enrolled_verifiers: vec![sk.verifying_key().to_bytes().to_vec()],
        ..ServerV110TrustContext::default()
    };
    let valid_out = signed_outcome("out-valid", "sk-v", &sk, "claude");
    assert_eq!(
        record_outcome_sqlite(&conn, "bad skill id", &valid_out, &trust)
            .unwrap_err()
            .0,
        StatusCode::BAD_REQUEST
    );
    let mut bad_out = valid_out.clone();
    bad_out.skill_version = 0;
    assert_eq!(
        record_outcome_sqlite(&conn, "sk-v", &bad_out, &trust)
            .unwrap_err()
            .0,
        StatusCode::BAD_REQUEST
    );
    let mut bad_vk = valid_out.clone();
    bad_vk.verifier_kind = 99;
    assert_eq!(
        record_outcome_sqlite(&conn, "sk-v", &bad_vk, &trust)
            .unwrap_err()
            .0,
        StatusCode::BAD_REQUEST
    );
    let mut no_sig = valid_out.clone();
    no_sig.signature_hex.clear();
    assert_eq!(
        record_outcome_sqlite(&conn, "sk-v", &no_sig, &trust)
            .unwrap_err()
            .1,
        ERR_MISSING_SIGNATURE
    );
    let mut bad_pk = valid_out.clone();
    bad_pk.verifier_pubkey_hex = "not-hex".into();
    assert_eq!(
        record_outcome_sqlite(&conn, "sk-v", &bad_pk, &trust)
            .unwrap_err()
            .0,
        StatusCode::BAD_REQUEST
    );
    let mut empty_pk = valid_out.clone();
    empty_pk.verifier_pubkey_hex.clear();
    assert_eq!(
        record_outcome_sqlite(&conn, "sk-v", &empty_pk, &trust)
            .unwrap_err()
            .0,
        StatusCode::BAD_REQUEST
    );
    let mut bad_sig_hex = valid_out.clone();
    bad_sig_hex.signature_hex = "zz".into();
    assert_eq!(
        record_outcome_sqlite(&conn, "sk-v", &bad_sig_hex, &trust)
            .unwrap_err()
            .1,
        ERR_INVALID_SIGNATURE
    );
    let mut forged_sig = valid_out;
    forged_sig.signature_hex = "00".repeat(64);
    assert_eq!(
        record_outcome_sqlite(&conn, "sk-v", &forged_sig, &trust)
            .unwrap_err()
            .1,
        ERR_INVALID_SIGNATURE
    );

    // Rollback invalid ID & empty namespace/name.
    assert_eq!(
        rollback_skill_sqlite(
            &conn,
            "bad id",
            &SkillRollbackHttpRequest {
                namespace: "default".into(),
                name: "s".into(),
            },
            &trust,
        )
        .unwrap_err()
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        rollback_skill_sqlite(
            &conn,
            "sk-v",
            &SkillRollbackHttpRequest {
                namespace: " ".into(),
                name: "s".into(),
            },
            &trust,
        )
        .unwrap_err()
        .0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn async_http_skill_outcome_and_sovereign_verify_handlers() {
    use axum::extract::{Path, State};
    use axum::http::HeaderMap;
    use std::collections::HashMap;
    use std::sync::Arc;

    let db = crate::test_harness::test_state();
    {
        let lock = db.lock().await;
        seed_skill(&lock.0, "sk-async-2", "s-async", None, false);
        seed_skill(&lock.0, "sk-async-1", "s-async", Some("sk-async-2"), false);
        seed_model_attestation(&lock.0, "claude");
    }

    let sk = SigningKey::from_bytes(&[0x55; 32]);
    let mut key_map = HashMap::new();
    key_map.insert(
        crate::handlers::identity_binding::api_key_sha256_hex("tok-admin"),
        "admin".to_string(),
    );
    let mut app = crate::handlers::tests::test_app_state(db);
    app.admin_agent_ids = Arc::new(vec!["admin".to_string()]);
    app.enrolled_agent_keys =
        Arc::new(crate::handlers::identity_binding::EnrolledAgentKeys::from_map(key_map));

    let mut hm = HeaderMap::new();
    hm.insert("x-api-key", "tok-admin".parse().unwrap());
    hm.insert("x-agent-id", "admin".parse().unwrap());
    let headers = crate::handlers::identity_binding::IdentityHeaders::from(hm);

    // Unauthenticated call returns 401.
    let no_auth = crate::handlers::identity_binding::IdentityHeaders::from(HeaderMap::new());
    let unauth = super::record_skill_outcome_http(
        State(app.clone()),
        no_auth,
        Path("sk-async-2".into()),
        crate::handlers::JsonOrBadRequest(signed_outcome("o-unauth", "sk-async-2", &sk, "claude")),
    )
    .await;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Authenticated call with empty default verifier registry fails closed (403).
    let unenrolled = super::record_skill_outcome_http(
        State(app.clone()),
        headers.clone(),
        Path("sk-async-2".into()),
        crate::handlers::JsonOrBadRequest(signed_outcome("o-ok", "sk-async-2", &sk, "claude")),
    )
    .await;
    assert_eq!(unenrolled.status(), StatusCode::FORBIDDEN);

    // Admin rollback on non-quorum head exercises the async SQLite path (200 or 409).
    let rb = super::rollback_skill_v3_http(
        State(app.clone()),
        headers.clone(),
        Path("sk-async-2".into()),
        crate::handlers::JsonOrBadRequest(SkillRollbackHttpRequest {
            namespace: "default".into(),
            name: "s-async".into(),
        }),
    )
    .await;
    assert!(matches!(rb.status(), StatusCode::OK | StatusCode::CONFLICT));

    // Sovereign D11 & D12 async HTTP handlers refuse unenrolled signers cleanly.
    let d11 = super::verify_d11_agreement_http(
        State(app.clone()),
        headers.clone(),
        crate::handlers::JsonOrBadRequest(D11VerifyHttpRequest {
            agreement_id: "ag-http".into(),
            origin_domain: "org:alpha".into(),
            recipient_domain: "org:beta".into(),
            max_data_class: "internal".into(),
            expires_at_epoch_secs: server_now_epoch_secs() + 86_400,
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            op1: OperatorSignatureDto {
                suite_tag: SuiteId::Ed25519Sha256.tag(),
                pubkey_hex: "11".repeat(32),
                signature_hex: "22".repeat(64),
            },
            op2: OperatorSignatureDto {
                suite_tag: SuiteId::Ed25519Sha256.tag(),
                pubkey_hex: "33".repeat(32),
                signature_hex: "44".repeat(64),
            },
        }),
    )
    .await;
    assert_eq!(d11.status(), StatusCode::FORBIDDEN);

    let d12 = super::verify_d12_receipt_http(
        State(app),
        headers,
        crate::handlers::JsonOrBadRequest(D12VerifyHttpRequest {
            receipt_id: "rc-http".into(),
            outbox_id: "ob-http".into(),
            peer_id: "peer-http".into(),
            erased_count: 2,
            cold_merkle_root_hex: "42".repeat(32),
            key_destroyed: true,
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            recorded_at: "2026-12-22T00:00:00Z".into(),
            signature_hex: "22".repeat(64),
        }),
    )
    .await;
    assert_eq!(d12.status(), StatusCode::FORBIDDEN);
}
