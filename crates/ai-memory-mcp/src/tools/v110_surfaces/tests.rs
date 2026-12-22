// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit and negative security tests for hardened MCP `v110_surfaces`.

use ed25519_dalek::SigningKey;
use rusqlite::Connection;
use serde_json::json;

use ai_memory_core::models::sovereign_class::ClassificationLevel;
use ai_memory_core::models::verifier_kind::VerifierKind;
use ai_memory_sal::sal_v110::{
    ERR_FORBIDDEN_OWNER, ERR_FROZEN_FORENSIC_ROW, ERR_INVALID_CBOR, ERR_INVALID_ENCODING,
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
    McpOperatorSignature, MemoryPayloadGetParams, MemoryPayloadPutParams, SkillRecordOutcomeParams,
    SkillRollbackV3Params, SovereignD11VerifyParams, SovereignD12VerifyParams,
    handle_memory_payload_get, handle_memory_payload_put, handle_skill_record_outcome,
    handle_skill_rollback_v3, handle_sovereign_d11_verify, handle_sovereign_d12_verify,
};

fn open_migrated() -> (tempfile::TempDir, Connection) {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let conn = crate::storage::open_armed(&dir.path().join("mcp_v110_test.db"))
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

fn signed_mcp_outcome(
    outcome_id: &str,
    skill_id: &str,
    sk: &SigningKey,
    family: &str,
) -> SkillRecordOutcomeParams {
    let created_at = "2026-12-22T00:00:00Z";
    let rec = SkillOutcomeV1 {
        skill_id,
        skill_version: 2,
        verifier_kind: VerifierKind::DistinctModelFamily,
        pass: false,
        metric_ref: "bench",
        score_delta_fixed: -250,
        model_generation: "gen-2",
        suite_tag: SuiteId::Ed25519Sha256.tag(),
        created_at,
    };
    SkillRecordOutcomeParams {
        outcome_id: outcome_id.into(),
        skill_id: skill_id.into(),
        skill_version: 2,
        verifier_kind: 4,
        pass: false,
        metric_ref: "bench".into(),
        score_delta_fixed: -250,
        model_family: Some(family.into()),
        verifier_pubkey_hex: hex::encode(sk.verifying_key().to_bytes()),
        model_generation: "gen-2".into(),
        suite_tag: i64::try_from(SuiteId::Ed25519Sha256.tag()).expect("tag"),
        created_at: created_at.into(),
        signature_hex: hex::encode(sign_skill_outcome_v1(sk, &rec)),
    }
}

#[test]
fn mcp_payload_owner_caps_cbor_and_roundtrip() {
    let (_dir, conn) = open_migrated();
    let meta = json!({ "agent_id": "owner-1" }).to_string();
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, metadata, created_at, updated_at, sovereign_class) \
         VALUES ('mcp-m1', 'long', 'default', 'mcp-m1', 'old', ?1, '2026-12-22T00:00:00Z', '2026-12-22T00:00:00Z', 'internal')",
        rusqlite::params![meta],
    )
    .expect("seed mem");

    // Cross-owner refused on put and get.
    let idor_put = handle_memory_payload_put(
        &conn,
        "other-agent",
        false,
        &MemoryPayloadPutParams {
            memory_id: "mcp-m1".into(),
            encoding: "utf8_text".into(),
            text: Some("nope".into()),
            json: None,
            bytes_hex: None,
            sovereign_class: "internal".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
    );
    assert_eq!(idor_put["ok"], false);
    assert_eq!(idor_put["code"], ERR_FORBIDDEN_OWNER);

    let idor_get = handle_memory_payload_get(
        &conn,
        "other-agent",
        false,
        &MemoryPayloadGetParams {
            memory_id: "mcp-m1".into(),
        },
    );
    assert_eq!(idor_get["ok"], false);
    assert_eq!(idor_get["code"], ERR_FORBIDDEN_OWNER);

    // Oversized hex rejected before decode.
    let too_big = handle_memory_payload_put(
        &conn,
        "owner-1",
        false,
        &MemoryPayloadPutParams {
            memory_id: "mcp-m1".into(),
            encoding: "binary_blob".into(),
            text: None,
            json: None,
            bytes_hex: Some("bb".repeat(MAX_V110_PAYLOAD_BYTES + 1)),
            sovereign_class: "internal".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
    );
    assert_eq!(too_big["ok"], false);
    assert_eq!(too_big["code"], ERR_PAYLOAD_TOO_LARGE);

    // Invalid CBOR trailing bytes rejected.
    let bad_cbor = handle_memory_payload_put(
        &conn,
        "owner-1",
        false,
        &MemoryPayloadPutParams {
            memory_id: "mcp-m1".into(),
            encoding: "structured_cbor".into(),
            text: None,
            json: None,
            bytes_hex: Some("0102".into()),
            sovereign_class: "internal".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
    );
    assert_eq!(bad_cbor["ok"], false);
    assert_eq!(bad_cbor["code"], ERR_INVALID_CBOR);

    // Valid owner put & admin get.
    let put = handle_memory_payload_put(
        &conn,
        "owner-1",
        false,
        &MemoryPayloadPutParams {
            memory_id: "mcp-m1".into(),
            encoding: "binary_blob".into(),
            text: None,
            json: None,
            bytes_hex: Some("deadbeef".into()),
            sovereign_class: "confidential".into(),
            verifier_kind: Some(1),
            verifier_model_family: None,
        },
    );
    assert_eq!(put["ok"], true);
    assert_eq!(put["content"], "");

    let get = handle_memory_payload_get(
        &conn,
        "admin",
        true,
        &MemoryPayloadGetParams {
            memory_id: "mcp-m1".into(),
        },
    );
    assert_eq!(get["ok"], true);
    assert_eq!(get["bytes_hex"], "deadbeef");

    let bad_enc = handle_memory_payload_put(
        &conn,
        "owner-1",
        false,
        &MemoryPayloadPutParams {
            memory_id: "mcp-m1".into(),
            encoding: "unknown".into(),
            text: None,
            json: None,
            bytes_hex: None,
            sovereign_class: "confidential".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
    );
    assert_eq!(bad_enc["ok"], false);
    assert_eq!(bad_enc["code"], ERR_INVALID_ENCODING);
    // Oversized Utf8Text & TypedJson rejected (W3-R2-C2).
    let big_txt = handle_memory_payload_put(
        &conn,
        "owner-1",
        false,
        &MemoryPayloadPutParams {
            memory_id: "mcp-m1".into(),
            encoding: "utf8_text".into(),
            text: Some("t".repeat(MAX_V110_PAYLOAD_BYTES + 1)),
            json: None,
            bytes_hex: None,
            sovereign_class: "confidential".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
    );
    assert_eq!(big_txt["code"], ERR_PAYLOAD_TOO_LARGE);

    let big_js = handle_memory_payload_put(
        &conn,
        "owner-1",
        false,
        &MemoryPayloadPutParams {
            memory_id: "mcp-m1".into(),
            encoding: "typed_json".into(),
            text: None,
            json: Some(json!({ "blob": "j".repeat(MAX_V110_PAYLOAD_BYTES + 1) })),
            bytes_hex: None,
            sovereign_class: "confidential".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
    );
    assert_eq!(big_js["code"], ERR_PAYLOAD_TOO_LARGE);

    // Frozen forensic row refuses overwrite (W3-R2-C-M1).
    conn.execute(
        "UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = 'mcp-m1'",
        [],
    )
    .expect("freeze row");
    let frozen = handle_memory_payload_put(
        &conn,
        "owner-1",
        true,
        &MemoryPayloadPutParams {
            memory_id: "mcp-m1".into(),
            encoding: "utf8_text".into(),
            text: Some("blocked".into()),
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
    );
    assert_eq!(frozen["code"], ERR_FROZEN_FORENSIC_ROW);
}

#[test]
fn mcp_outcome_sig_rollback_lineage_and_d11_d12_server_trust() {
    let (_dir, conn) = open_migrated();
    conn.execute(
        "INSERT INTO skills (id, namespace, name, description, body_blob, digest, created_at, \
             superseded_by, operator_signed) \
         VALUES ('ms-2', 'default', 'mcp-skill', 'd', ?1, ?2, 1001, NULL, 0), \
                ('ms-1', 'default', 'mcp-skill', 'd', ?3, ?4, 1000, 'ms-2', 0), \
                ('ms-other', 'default', 'other-skill', 'd', ?3, ?4, 1000, NULL, 0)",
        rusqlite::params![
            b"b2".as_slice(),
            &[0xbb_u8; 32][..],
            b"b1".as_slice(),
            &[0xaa_u8; 32][..],
        ],
    )
    .expect("seed skills");
    for canon in ["claude", "gemini", "gpt"] {
        conn.execute(
            "INSERT INTO model_attestations (id, provider, model_ref, model_family, attest_level, agent_id, created_at) \
             VALUES (?1, 'prov', 'm-1', ?2, 'loader_observed', 'agent-a', '2026-12-22T00:00:00Z')",
            rusqlite::params![format!("att-{canon}"), canon],
        )
        .expect("seed attest");
    }

    let keys = [
        SigningKey::from_bytes(&[0x11; 32]),
        SigningKey::from_bytes(&[0x22; 32]),
        SigningKey::from_bytes(&[0x33; 32]),
    ];

    let mut trust = ServerV110TrustContext {
        is_asi_hard: true,
        cooldown_secs: 3_600,
        clamp_abs_fixed: 10_000,
        enrolled_verifiers: keys
            .iter()
            .map(|k| k.verifying_key().to_bytes().to_vec())
            .collect(),
        ..ServerV110TrustContext::default()
    };

    // Unenrolled ephemeral verifier key MUST be refused (W3-R2-C1).
    let rogue = SigningKey::from_bytes(&[0x88; 32]);
    assert_eq!(
        handle_skill_record_outcome(
            &conn,
            &signed_mcp_outcome("mo-rogue", "ms-2", &rogue, "claude-opus-4"),
            &trust,
        )["code"],
        ERR_UNENROLLED_VERIFIER
    );

    // Missing & forged signatures fail closed.
    let mut no_sig = signed_mcp_outcome("mo-nosig", "ms-2", &keys[0], "claude-opus-4");
    no_sig.signature_hex = String::new();
    assert_eq!(
        handle_skill_record_outcome(&conn, &no_sig, &trust)["code"],
        ERR_MISSING_SIGNATURE
    );

    let mut bad_sig = signed_mcp_outcome("mo-badsig", "ms-2", &keys[0], "claude-opus-4");
    bad_sig.score_delta_fixed = -1;
    assert_eq!(
        handle_skill_record_outcome(&conn, &bad_sig, &trust)["code"],
        ERR_INVALID_SIGNATURE
    );

    for (i, (sk, mf)) in keys
        .iter()
        .zip(["claude-opus-4", "gemini-2.5-pro", "gpt-5"])
        .enumerate()
    {
        let r = handle_skill_record_outcome(
            &conn,
            &signed_mcp_outcome(&format!("mo-{i}"), "ms-2", sk, mf),
            &trust,
        );
        assert_eq!(r["ok"], true);
        assert_eq!(r["family_attested"], true);
    }

    // Lineage mismatch refused.
    let bad_rb = handle_skill_rollback_v3(
        &conn,
        &SkillRollbackV3Params {
            skill_id: "ms-other".into(),
            namespace: "default".into(),
            name: "mcp-skill".into(),
        },
        &trust,
    );
    assert_eq!(bad_rb["ok"], false);
    assert_eq!(bad_rb["code"], ERR_SKILL_MISMATCH);

    let rb = handle_skill_rollback_v3(
        &conn,
        &SkillRollbackV3Params {
            skill_id: "ms-2".into(),
            namespace: "default".into(),
            name: "mcp-skill".into(),
        },
        &trust,
    );
    assert_eq!(rb["ok"], true);
    assert_eq!(rb["status"], "rolled_back");
    assert_eq!(rb["rollback_of"], "ms-1");

    // D11 & D12 fail closed with empty trust registries.
    let sk1 = SigningKey::from_bytes(&[0x31; 32]);
    let sk2 = SigningKey::from_bytes(&[0x32; 32]);
    let expires = server_now_epoch_secs() + 86_400;
    let agr = CrossOrgAgreementV1 {
        agreement_id: "agr-mcp-1",
        origin_domain: "org:a",
        recipient_domain: "org:b",
        max_data_class: ClassificationLevel::Restricted,
        expires_at_epoch_secs: expires,
        suite_tag: SuiteId::Ed25519Sha256.tag(),
    };
    let d11_params = SovereignD11VerifyParams {
        agreement_id: "agr-mcp-1".into(),
        origin_domain: "org:a".into(),
        recipient_domain: "org:b".into(),
        max_data_class: "restricted".into(),
        expires_at_epoch_secs: expires,
        suite_tag: SuiteId::Ed25519Sha256.tag(),
        op1: McpOperatorSignature {
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            pubkey_hex: hex::encode(sk1.verifying_key().to_bytes()),
            signature_hex: hex::encode(sign_cross_org_agreement_v1(&sk1, &agr)),
        },
        op2: McpOperatorSignature {
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            pubkey_hex: hex::encode(sk2.verifying_key().to_bytes()),
            signature_hex: hex::encode(sign_cross_org_agreement_v1(&sk2, &agr)),
        },
    };
    assert_eq!(
        handle_sovereign_d11_verify(&d11_params, &trust)["ok"],
        false
    );

    let root = [0x77u8; 32];
    let er = CryptoEraseReceiptV1 {
        receipt_id: "er-mcp-1",
        outbox_id: "ob-mcp-1",
        peer_id: "peer-m",
        erased_count: 3,
        cold_merkle_root: &root,
        key_destroyed: true,
        suite_tag: SuiteId::Ed25519Sha256.tag(),
        recorded_at: "2026-12-22T00:00:00Z",
    };
    let d12_params = SovereignD12VerifyParams {
        signature_hex: hex::encode(sign_crypto_erase_receipt_v1(&sk1, &er)),
        receipt_id: "er-mcp-1".into(),
        outbox_id: "ob-mcp-1".into(),
        peer_id: "peer-m".into(),
        erased_count: 3,
        cold_merkle_root_hex: hex::encode(root),
        key_destroyed: true,
        suite_tag: SuiteId::Ed25519Sha256.tag(),
        recorded_at: "2026-12-22T00:00:00Z".into(),
    };
    assert_eq!(
        handle_sovereign_d12_verify(&d12_params, &trust)["code"],
        ERR_UNENROLLED_PEER
    );

    trust.enrolled_operators = vec![
        (
            SuiteId::Ed25519Sha256,
            sk1.verifying_key().to_bytes().to_vec(),
        ),
        (
            SuiteId::Ed25519Sha256,
            sk2.verifying_key().to_bytes().to_vec(),
        ),
    ];
    trust.enrolled_peers.insert(
        "peer-m".into(),
        (
            SuiteId::Ed25519Sha256,
            sk1.verifying_key().to_bytes().to_vec(),
        ),
    );
    assert_eq!(
        handle_sovereign_d12_verify(&d12_params, &trust)["code"],
        ERR_MISSING_EXPECTED_ROOT
    );

    trust.expected_merkle_roots.insert("ob-mcp-1".into(), root);
    assert_eq!(handle_sovereign_d11_verify(&d11_params, &trust)["ok"], true);
    let d12_ok = handle_sovereign_d12_verify(&d12_params, &trust);
    assert_eq!(d12_ok["ok"], true);
    assert_eq!(d12_ok["status"], "verified");
}
