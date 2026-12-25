// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10521` (`PQC-P1-3`) — unit tests for `SuiteVerifier` plumbing across
//! `signed_events`, `agent_lineage`, `signed_quorum`, `re_anchor`/`reanchor`,
//! and the feature-flagged `aws-lc-rs` hybrid `X25519MLKEM768` TLS provider.

use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};

use crate::approvals::Decision;
use crate::approvals::signed::{
    QuorumError, SignedApproval, approval_signing_bytes, parse_presented_approvals,
    verify_quorum_with_verifier,
};
use crate::governance::audit::{
    build_signed_reanchor_checkpoint_for_suite, verify_reanchor_checkpoint_with_verifier,
};
use crate::identity::keypair::AgentKeypair;
use crate::identity::lineage::{
    LineageError, LineageRecord, verify_lineage_with_recovery_and_verifier,
};
use crate::identity::re_anchor::{
    ReAnchorError, SignableReAnchorV1, sign_re_anchor, verify_re_anchor_with_verifier,
};
use crate::identity::sign::sign_succession;
use crate::identity::suite::{
    ED25519_SUITE_VERIFIER, PUBKEY_B64_LEN_ED25519, PUBKEY_B64_LEN_HYBRID_ED25519_MLDSA65,
    PUBKEY_B64_LEN_MLDSA65, SUITE_TAG_ED25519_SHA256,
    SUITE_TAG_HYBRID_ED25519_MLDSA65_SHA256_RESERVED, SUITE_TAG_MLDSA65_SHA256_RESERVED,
    SuiteError, SuiteId, SuiteVerifyError, verifier_for_suite,
};
use crate::signed_events::{
    AuditKeyRing, LegacyCutoff, RowSignatureVerdict, SignatureFailure, SignedEvent,
    classify_row_signature_with_keyring, payload_hash,
};
use crate::tls::{
    TlsCryptoBackend, active_tls_crypto_backend, tls_crypto_provider, tls_hybrid_pq_kx_enabled,
};

#[test]
fn suite_id_constants_and_stored_conversion_pqc_p1_3() {
    assert_eq!(SuiteId::from_stored_i32(0), Ok(SuiteId::Ed25519Sha256));
    assert!(matches!(
        SuiteId::from_stored_i32(1),
        Err(SuiteError::UnknownTag { tag: 1 })
    ));
    assert!(matches!(
        SuiteId::from_stored_i32(-1),
        Err(SuiteError::UnknownTag { .. })
    ));
    assert!(SuiteId::is_reserved_pqc_tag(
        SUITE_TAG_MLDSA65_SHA256_RESERVED
    ));
    assert!(SuiteId::is_reserved_pqc_tag(
        SUITE_TAG_HYBRID_ED25519_MLDSA65_SHA256_RESERVED
    ));
    assert!(!SuiteId::is_reserved_pqc_tag(SUITE_TAG_ED25519_SHA256));
    assert_eq!(
        SuiteId::expected_pubkey_b64_len(SUITE_TAG_ED25519_SHA256),
        Some(PUBKEY_B64_LEN_ED25519)
    );
    assert_eq!(
        SuiteId::expected_pubkey_b64_len(SUITE_TAG_MLDSA65_SHA256_RESERVED),
        Some(PUBKEY_B64_LEN_MLDSA65)
    );
    assert_eq!(
        SuiteId::expected_pubkey_b64_len(SUITE_TAG_HYBRID_ED25519_MLDSA65_SHA256_RESERVED),
        Some(PUBKEY_B64_LEN_HYBRID_ED25519_MLDSA65)
    );
    assert_eq!(SuiteId::expected_pubkey_b64_len(99), None);
}

#[test]
fn ed25519_suite_verifier_checks_suite_key_sig_fail_closed_pqc_p1_3() {
    let sk = SigningKey::from_bytes(&[11u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let msg = b"pqc-p1-3-test-message";
    let sig = sk.sign(msg).to_bytes();

    let v = verifier_for_suite(SuiteId::Ed25519Sha256);
    v.verify(SUITE_TAG_ED25519_SHA256, &pk, msg, &sig)
        .expect("matching suite + valid Ed25519 sig passes");

    assert_eq!(
        v.verify(SUITE_TAG_MLDSA65_SHA256_RESERVED, &pk, msg, &sig),
        Err(SuiteVerifyError::Suite(SuiteError::UnknownTag { tag: 1 }))
    );
    assert_eq!(
        v.verify(SUITE_TAG_ED25519_SHA256, &[0u8; 16], msg, &sig),
        Err(SuiteVerifyError::MalformedPublicKey)
    );
    assert_eq!(
        v.verify(SUITE_TAG_ED25519_SHA256, &pk, msg, &[0u8; 10]),
        Err(SuiteVerifyError::MalformedSignature)
    );
    assert_eq!(
        v.verify(SUITE_TAG_ED25519_SHA256, &pk, b"other", &sig),
        Err(SuiteVerifyError::SignatureInvalid)
    );
}

#[test]
fn re_anchor_and_checkpoint_use_suite_verifier_pqc_p1_3() {
    let sk = SigningKey::from_bytes(&[21u8; 32]);
    let vk = sk.verifying_key();
    let kp = AgentKeypair {
        agent_id: "audit:reanchor".to_string(),
        private: Some(sk.clone()),
        public: vk,
    };
    let head_hash = [0x42u8; 32];
    let rec = SignableReAnchorV1 {
        prior_chain_head_hash: &head_hash,
        prior_head_sequence: 42,
        new_suite_tag: SUITE_TAG_ED25519_SHA256,
        anchored_at: "2026-12-25T00:00:00Z",
    };
    let sig = sign_re_anchor(&sk, &rec);
    verify_re_anchor_with_verifier(&vk.to_bytes(), &ED25519_SUITE_VERIFIER, &rec, &sig)
        .expect("re_anchor verifies via SuiteVerifier");

    let bad_suite = SignableReAnchorV1 {
        new_suite_tag: SUITE_TAG_MLDSA65_SHA256_RESERVED,
        ..rec
    };
    assert_eq!(
        verify_re_anchor_with_verifier(&vk.to_bytes(), &ED25519_SUITE_VERIFIER, &bad_suite, &sig),
        Err(ReAnchorError::Suite(SuiteError::UnknownTag { tag: 1 }))
    );

    let cp = build_signed_reanchor_checkpoint_for_suite(
        &head_hash,
        42,
        SuiteId::Ed25519Sha256,
        "2026-12-25T00:00:00Z",
        1_798_156_800,
        &kp,
    )
    .expect("build reanchor checkpoint");
    let decoded = verify_reanchor_checkpoint_with_verifier(&cp, &vk, &ED25519_SUITE_VERIFIER)
        .expect("verify reanchor checkpoint via SuiteVerifier");
    assert_eq!(decoded.prior_head_sequence, 42);
    assert_eq!(decoded.new_suite_tag, SUITE_TAG_ED25519_SHA256);
}

#[test]
fn signed_quorum_enforces_suite_id_via_suite_verifier_pqc_p1_3() {
    let sk = SigningKey::from_bytes(&[31u8; 32]);
    let pk_bytes = sk.verifying_key().to_bytes();
    let pk_b64 = base64::engine::general_purpose::STANDARD.encode(pk_bytes);
    let msg = approval_signing_bytes("pa-pqc", Decision::Approve);
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sk.sign(&msg).to_bytes());

    let ok_sa = SignedApproval::ed25519(pk_b64.clone(), sig_b64.clone());
    let met = verify_quorum_with_verifier(
        "pa-pqc",
        Decision::Approve,
        &[ok_sa],
        &[pk_bytes.to_vec()],
        &ED25519_SUITE_VERIFIER,
        1,
    )
    .expect("suite_id=0 approval verifies");
    assert_eq!(met.distinct_signers, 1);

    let pqc_sa = SignedApproval {
        signer_pubkey_b64: pk_b64.clone(),
        signature_b64: sig_b64.clone(),
        suite_id: SUITE_TAG_MLDSA65_SHA256_RESERVED,
    };
    assert_eq!(
        verify_quorum_with_verifier(
            "pa-pqc",
            Decision::Approve,
            &[pqc_sa],
            &[pk_bytes.to_vec()],
            &ED25519_SUITE_VERIFIER,
            1,
        )
        .unwrap_err(),
        QuorumError::UnsupportedSuite {
            suite_id: SUITE_TAG_MLDSA65_SHA256_RESERVED
        }
    );

    // parse_presented_approvals defaults omitted suite_id to 0 and preserves explicit suite_id.
    let parsed = parse_presented_approvals(&serde_json::json!([
        {"pubkey": pk_b64, "signature": sig_b64},
        {"pubkey": pk_b64, "signature": sig_b64, "suite_id": 2}
    ]));
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].suite_id, SUITE_TAG_ED25519_SHA256);
    assert_eq!(
        parsed[1].suite_id,
        SUITE_TAG_HYBRID_ED25519_MLDSA65_SHA256_RESERVED
    );
}

#[test]
fn agent_lineage_rejects_unsupported_suite_id_via_suite_verifier_pqc_p1_3() {
    let sk = SigningKey::from_bytes(&[41u8; 32]);
    let kp = AgentKeypair {
        agent_id: "ai:pqc-lin".to_string(),
        private: Some(sk),
        public: SigningKey::from_bytes(&[41u8; 32]).verifying_key(),
    };
    let pub_b64 = kp.public_base64();
    let mut genesis = LineageRecord::genesis("ai:pqc-lin", &pub_b64, None, "2026-12-25T00:00:00Z");
    let sig = sign_succession(&kp, &genesis.to_signable()).expect("sign genesis");
    let witness = genesis.witness_payload_hash().expect("witness");

    verify_lineage_with_recovery_and_verifier(
        &[(genesis.clone(), sig.clone())],
        std::slice::from_ref(&witness),
        Some(&pub_b64),
        None,
        &ED25519_SUITE_VERIFIER,
    )
    .expect("suite_id=0 genesis verifies");

    genesis.suite_id = SUITE_TAG_MLDSA65_SHA256_RESERVED;
    assert_eq!(
        verify_lineage_with_recovery_and_verifier(
            &[(genesis, sig)],
            &[witness],
            Some(&pub_b64),
            None,
            &ED25519_SUITE_VERIFIER,
        )
        .unwrap_err(),
        LineageError::UnsupportedSuite {
            epoch: 0,
            suite_id: SUITE_TAG_MLDSA65_SHA256_RESERVED,
        }
    );
}

#[test]
fn signed_events_row_signature_rejects_unsupported_suite_id_pqc_p1_3() {
    let sk = SigningKey::from_bytes(&[51u8; 32]);
    let vk = sk.verifying_key();
    let ring = AuditKeyRing::from_primaries(Some(&vk), Some(&vk), Some(&vk));
    let ph = payload_hash(b"pqc-event");
    let sig = sk.sign(&ph).to_bytes().to_vec();

    // Operator row with suite_id = 0 verifies; suite_id = 1 or -1 fails closed.
    let mut op_ev = SignedEvent {
        id: "ev-op".to_string(),
        agent_id: "operator".to_string(),
        event_type: "governance.rule_upsert".to_string(),
        payload_hash: ph.clone(),
        signature: Some(sig.clone()),
        attest_level: crate::governance::rules_store::OPERATOR_SIGNED_ATTEST_LEVEL.to_string(),
        timestamp: "2026-12-25T00:00:00Z".to_string(),
        sequence: 1,
        suite_id: 0,
        ..SignedEvent::default()
    };
    assert_eq!(
        classify_row_signature_with_keyring(&op_ev, &ring, &LegacyCutoff::none(), false),
        RowSignatureVerdict::Verified
    );
    op_ev.suite_id = 1;
    assert_eq!(
        classify_row_signature_with_keyring(&op_ev, &ring, &LegacyCutoff::none(), false),
        RowSignatureVerdict::Failed(SignatureFailure::OperatorVerification)
    );
    op_ev.suite_id = -1;
    assert_eq!(
        classify_row_signature_with_keyring(&op_ev, &ring, &LegacyCutoff::none(), false),
        RowSignatureVerdict::Failed(SignatureFailure::OperatorVerification)
    );

    // Recorder row with suite_id = 1 fails closed.
    let rec_pre = crate::governance::audit::recorder_signing_preimage(&ph, None);
    let rec_sig = sk.sign(&rec_pre).to_bytes().to_vec();
    let mut rec_ev = SignedEvent {
        id: "ev-rec".to_string(),
        agent_id: "recorder".to_string(),
        event_type: "governance.check".to_string(),
        payload_hash: ph,
        signature: Some(rec_sig),
        attest_level: crate::models::AttestLevel::RecorderSigned
            .as_str()
            .to_string(),
        timestamp: "2026-12-25T00:00:00Z".to_string(),
        sequence: 2,
        suite_id: 0,
        ..SignedEvent::default()
    };
    assert_eq!(
        classify_row_signature_with_keyring(&rec_ev, &ring, &LegacyCutoff::none(), false),
        RowSignatureVerdict::Verified
    );
    rec_ev.suite_id = 2;
    assert_eq!(
        classify_row_signature_with_keyring(&rec_ev, &ring, &LegacyCutoff::none(), false),
        RowSignatureVerdict::Failed(SignatureFailure::RecorderVerification)
    );
}

#[test]
fn tls_crypto_provider_feature_switch_pqc_p1_3() {
    let provider = tls_crypto_provider();
    assert!(!provider.kx_groups.is_empty());
    #[cfg(feature = "pqc-tls")]
    {
        assert_eq!(
            active_tls_crypto_backend(),
            TlsCryptoBackend::AwsLcRsHybridPq
        );
        assert!(
            tls_hybrid_pq_kx_enabled(),
            "pqc-tls feature must advertise X25519MLKEM768"
        );
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768,
            "prefer-post-quantum must place X25519MLKEM768 first in kx_groups"
        );
    }
    #[cfg(not(feature = "pqc-tls"))]
    {
        assert_eq!(active_tls_crypto_backend(), TlsCryptoBackend::Ring);
        assert!(!tls_hybrid_pq_kx_enabled());
    }
}

#[test]
fn lineage_succession_and_recovery_reject_unsupported_suite_id_b1() {
    use crate::identity::lineage::{
        CustodyClass, LineageReason, RecoveryAttestation, RecoveryPolicy, ZERO_PREV_HASH,
        encode_recovery_quorum, pubkey_b64, verify_lineage_with_recovery_and_verifier,
        verify_recovery_record, verify_succession,
    };

    let sk0 = SigningKey::from_bytes(&[41u8; 32]);
    let sk1 = SigningKey::from_bytes(&[42u8; 32]);
    let guard_sk = SigningKey::from_bytes(&[43u8; 32]);
    let pk0 = pubkey_b64(&sk0.verifying_key());
    let pk1 = pubkey_b64(&sk1.verifying_key());
    let guard_pk = pubkey_b64(&guard_sk.verifying_key());

    // 1. Direct verify_succession MUST reject suite_id != 0 even with a valid Ed25519 signature.
    let mut bad_genesis = LineageRecord {
        agent_id: "ai:b1-test".to_string(),
        epoch: 0,
        reason: LineageReason::Genesis,
        predecessor_pubkey_b64: pk0.clone(),
        successor_pubkey_b64: pk0.clone(),
        recovery_pubkey_b64: None,
        not_before: "2026-12-25T00:00:00Z".to_string(),
        prev_record_hash: ZERO_PREV_HASH.to_vec(),
        custody_class: CustodyClass::SoftwareFile,
        suspected_compromise_from_seq: None,
        guardian_set_id: None,
        recovery_threshold: None,
        suite_id: 1,
    };
    let bad_gen_sig = sk0
        .sign(&bad_genesis.signing_input().expect("signing_input"))
        .to_bytes()
        .to_vec();
    assert_eq!(
        verify_succession(&bad_genesis, &bad_gen_sig, &sk0.verifying_key()),
        Err(LineageError::UnsupportedSuite {
            epoch: 0,
            suite_id: 1,
        }),
        "verify_succession must fail closed on non-Ed25519 suite_id"
    );

    // 2. Valid genesis (suite_id = 0) followed by a Recovery record carrying suite_id = 1.
    bad_genesis.suite_id = 0;
    let good_gen_sig = sk0
        .sign(&bad_genesis.signing_input().expect("signing_input"))
        .to_bytes()
        .to_vec();
    let gen_witness = bad_genesis.witness_payload_hash().expect("gen witness");
    let gen_hash = bad_genesis.record_hash().expect("gen record_hash");

    let policy = RecoveryPolicy {
        guardians: vec![guard_sk.verifying_key()],
        threshold: Some(1),
    };
    let mut rec_recovery = LineageRecord {
        agent_id: "ai:b1-test".to_string(),
        epoch: 1,
        reason: LineageReason::Recovery,
        predecessor_pubkey_b64: pk0,
        successor_pubkey_b64: pk1.clone(),
        recovery_pubkey_b64: None,
        not_before: "2026-12-25T00:01:00Z".to_string(),
        prev_record_hash: gen_hash.to_vec(),
        custody_class: CustodyClass::SoftwareFile,
        suspected_compromise_from_seq: None,
        guardian_set_id: Some(policy.guardian_set_id().to_vec()),
        recovery_threshold: Some(1),
        suite_id: 1,
    };
    let rec_sig = guard_sk
        .sign(&rec_recovery.signing_input().expect("rec signing_input"))
        .to_bytes()
        .to_vec();
    let quorum_blob = encode_recovery_quorum(&[RecoveryAttestation {
        guardian_pubkey_b64: guard_pk,
        signature: rec_sig,
    }])
    .expect("encode quorum");

    assert_eq!(
        verify_recovery_record(&rec_recovery, &quorum_blob, &policy),
        Err(LineageError::UnsupportedSuite {
            epoch: 1,
            suite_id: 1,
        }),
        "verify_recovery_record must fail closed on suite_id != 0"
    );
    let rec_witness = rec_recovery.witness_payload_hash().expect("rec witness");
    let err = verify_lineage_with_recovery_and_verifier(
        &[
            (bad_genesis.clone(), good_gen_sig.clone()),
            (rec_recovery.clone(), quorum_blob),
        ],
        &[gen_witness.clone(), rec_witness],
        Some(&pk1),
        Some(&policy),
        &ED25519_SUITE_VERIFIER,
    )
    .expect_err("recovery record with unsupported suite_id must fail walk");
    assert_eq!(
        err,
        LineageError::UnsupportedSuite {
            epoch: 1,
            suite_id: 1,
        }
    );

    // Sanity: setting suite_id = 0 passes both verify_recovery_record and the full walk.
    rec_recovery.suite_id = 0;
    let ok_sig = guard_sk
        .sign(&rec_recovery.signing_input().expect("ok rec signing_input"))
        .to_bytes()
        .to_vec();
    let ok_blob = encode_recovery_quorum(&[RecoveryAttestation {
        guardian_pubkey_b64: pubkey_b64(&guard_sk.verifying_key()),
        signature: ok_sig,
    }])
    .expect("encode ok quorum");
    verify_recovery_record(&rec_recovery, &ok_blob, &policy).expect("suite 0 recovery verifies");
    let ok_witness = rec_recovery.witness_payload_hash().expect("ok witness");
    let verified = verify_lineage_with_recovery_and_verifier(
        &[(bad_genesis, good_gen_sig), (rec_recovery, ok_blob)],
        &[gen_witness, ok_witness],
        Some(&pk1),
        Some(&policy),
        &ED25519_SUITE_VERIFIER,
    )
    .expect("suite 0 recovery chain verifies");
    assert_eq!(verified.head_key, sk1.verifying_key());
}
