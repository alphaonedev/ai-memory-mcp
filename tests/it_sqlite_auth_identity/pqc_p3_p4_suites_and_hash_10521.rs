// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10521` Phases 3 & 4 — SQLite integration tests for:
//! 1. ML-DSA-87 & Hybrid Ed25519+ML-DSA-87 re-anchor ceremony runtime + anti-downgrade
//! 2. Algorithm-tagged hash versioning (`sha256:`, `sha384:`, `sha512:`) across
//!    audit chain links, webhook HMACs, and capability token MACs
//! 3. `Capabilities` / `CapabilitiesV3` `crypto_posture` telemetry

use crate::common;
use ai_memory::config::FeatureTier;
use ai_memory::governance::audit::{
    WITNESS_KEY_DIR_ENV, WITNESS_KEY_LABEL, WITNESS_MLDSA87_PUBKEY_ENV, WITNESS_PUBKEY_ENV,
    extract_reanchor_suite_id, verify_reanchor_checkpoint_with_pqc,
};
use ai_memory::governance::capability::{
    CapReject, CapRequest, CapabilityConfig, Caveat, IssuerConfig, OpLevel, attenuate,
    mint_with_secret, mint_with_secret_and_alg, verify, verify_with_min_mac_alg,
};
use ai_memory::identity::hash_alg::{HashAlgorithm, HashTagError};
use ai_memory::identity::keypair::{generate as generate_ed, save as save_ed};
use ai_memory::identity::mldsa87::{MlDsa87Keypair, save as save_mldsa87};
use ai_memory::identity::suite::{
    SUITE_TAG_ED25519_SHA256, SUITE_TAG_HYBRID_ED25519_MLDSA87_SHA384, SUITE_TAG_MLDSA87_SHA384,
    SuiteId,
};
use ai_memory::signed_events::{
    ReAnchorOutcome, SignedEvent, append_signed_event, chain_hash_tagged_with_alg,
    emit_reanchor_ceremony_for_suite, parse_chain_hash_tagged, payload_hash,
};
use ai_memory::subscriptions::{format_webhook_signature, verify_webhook_signature};
use ed25519_dalek::SigningKey;
use std::collections::BTreeMap;

#[test]
fn sqlite_reanchor_upgrades_ed25519_to_hybrid_to_mldsa87_and_blocks_downgrade() {
    let scratch = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".local-runs/sqlite-pqc-reanchor-10521");
    std::fs::create_dir_all(&scratch).expect("scratch");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o700));
    }
    let tmp = tempfile::Builder::new()
        .prefix("run-")
        .tempdir_in(&scratch)
        .expect("tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod");
    }

    let db_path = tmp.path().join("reanchor.db");
    let conn = ai_memory::db::open(&db_path).expect("open sqlite db");
    for i in 0..3 {
        let ev = SignedEvent {
            id: format!("ev-pqc-{i}"),
            agent_id: "ai:pqc-sqlite".to_string(),
            event_type: "memory.created".to_string(),
            payload_hash: payload_hash(format!("body-{i}").as_bytes()),
            signature: None,
            attest_level: "unsigned".to_string(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            ..SignedEvent::default()
        };
        append_signed_event(&conn, &ev).expect("append");
    }

    let ed_kp = generate_ed(WITNESS_KEY_LABEL).expect("gen ed");
    save_ed(&ed_kp, tmp.path()).expect("save ed");
    let dir_str = tmp.path().to_str().expect("utf8 path");
    let ed_pub_b64 = ed_kp.public_base64();

    // Requesting MlDsa87 without ML-DSA-87 custody MUST fail closed (KeyUnloadable,
    // zero silent fallback to Ed25519).
    {
        let _guard = common::MultiEnvVarGuard::apply(&[
            (WITNESS_KEY_DIR_ENV, Some(dir_str)),
            (WITNESS_PUBKEY_ENV, Some(ed_pub_b64.as_str())),
            (WITNESS_MLDSA87_PUBKEY_ENV, None),
        ]);
        let missing_pq = emit_reanchor_ceremony_for_suite(&conn, Some(SuiteId::MlDsa87))
            .expect("emit missing pq");
        assert!(
            matches!(missing_pq, ReAnchorOutcome::KeyUnloadable(_)),
            "expected KeyUnloadable when ML-DSA-87 custody absent, got {missing_pq:?}"
        );
    }

    // Enrol ML-DSA-87 witness custody.
    let pq_kp = MlDsa87Keypair::from_seed(WITNESS_KEY_LABEL, &[0xB1u8; 32]).expect("gen pq");
    save_mldsa87(&pq_kp, tmp.path()).expect("save pq");
    let pq_pub_b64 = pq_kp.public_base64();
    let _guard = common::MultiEnvVarGuard::apply(&[
        (WITNESS_KEY_DIR_ENV, Some(dir_str)),
        (WITNESS_PUBKEY_ENV, Some(ed_pub_b64.as_str())),
        (WITNESS_MLDSA87_PUBKEY_ENV, Some(pq_pub_b64.as_str())),
    ]);

    // Step 1: Ed25519 re-anchor.
    let cp_ed = match emit_reanchor_ceremony_for_suite(&conn, Some(SuiteId::Ed25519Sha256))
        .expect("ed reanchor")
    {
        ReAnchorOutcome::Anchored(cp) => *cp,
        other => panic!("expected Anchored(Ed25519), got {other:?}"),
    };
    let reloaded_ed = ai_memory::checkpoints::get(&conn, &cp_ed.id)
        .expect("get ed")
        .expect("row ed");
    assert_eq!(
        extract_reanchor_suite_id(&reloaded_ed),
        Some(SuiteId::Ed25519Sha256)
    );
    verify_reanchor_checkpoint_with_pqc(&reloaded_ed, &ed_kp.public, SuiteId::Ed25519Sha256, None)
        .expect("ed verifies");

    // Step 2: Upgrade to HybridEd25519MlDsa87 with zero history rewrite.
    let cp_hyb = match emit_reanchor_ceremony_for_suite(&conn, Some(SuiteId::HybridEd25519MlDsa87))
        .expect("hybrid reanchor")
    {
        ReAnchorOutcome::Anchored(cp) => *cp,
        other => panic!("expected Anchored(Hybrid), got {other:?}"),
    };
    let reloaded_hyb = ai_memory::checkpoints::get(&conn, &cp_hyb.id)
        .expect("get hyb")
        .expect("row hyb");
    let hyb_rec = verify_reanchor_checkpoint_with_pqc(
        &reloaded_hyb,
        &ed_kp.public,
        SuiteId::HybridEd25519MlDsa87,
        Some(pq_kp.public_bytes()),
    )
    .expect("hybrid verifies");
    assert_eq!(
        hyb_rec.new_suite_tag,
        SUITE_TAG_HYBRID_ED25519_MLDSA87_SHA384
    );

    // Step 3: Upgrade to pure CNSA 2.0 MlDsa87.
    let cp_pq = match emit_reanchor_ceremony_for_suite(&conn, Some(SuiteId::MlDsa87))
        .expect("mldsa87 reanchor")
    {
        ReAnchorOutcome::Anchored(cp) => *cp,
        other => panic!("expected Anchored(MlDsa87), got {other:?}"),
    };
    let reloaded_pq = ai_memory::checkpoints::get(&conn, &cp_pq.id)
        .expect("get pq")
        .expect("row pq");
    let pq_rec = verify_reanchor_checkpoint_with_pqc(
        &reloaded_pq,
        &ed_kp.public,
        SuiteId::MlDsa87,
        Some(pq_kp.public_bytes()),
    )
    .expect("mldsa87 verifies");
    assert_eq!(pq_rec.new_suite_tag, SUITE_TAG_MLDSA87_SHA384);
    assert_eq!(pq_rec.prior_head_sequence, 3);

    // Step 4: Anti-downgrade — both Ed25519 and Hybrid MUST fail closed after MlDsa87!
    let down_ed =
        emit_reanchor_ceremony_for_suite(&conn, Some(SuiteId::Ed25519Sha256)).expect("down ed");
    assert!(matches!(
        down_ed,
        ReAnchorOutcome::RefusedSuiteDowngrade {
            current: SUITE_TAG_MLDSA87_SHA384,
            requested: SUITE_TAG_ED25519_SHA256,
        }
    ));
    let down_hyb = emit_reanchor_ceremony_for_suite(&conn, Some(SuiteId::HybridEd25519MlDsa87))
        .expect("down hyb");
    assert!(matches!(
        down_hyb,
        ReAnchorOutcome::RefusedSuiteDowngrade {
            current: SUITE_TAG_MLDSA87_SHA384,
            requested: SUITE_TAG_HYBRID_ED25519_MLDSA87_SHA384,
        }
    ));
}

#[test]
fn algorithm_tagged_hash_versioning_audit_webhook_and_capability_macs() {
    // 1. Audit chain links: sha256:, sha384:, sha512:, plus untagged sha256 compat.
    let ev = SignedEvent {
        id: "ev-hash-1".to_string(),
        agent_id: "ai:cnsa".to_string(),
        event_type: "memory.created".to_string(),
        payload_hash: payload_hash(b"hello-cnsa2"),
        signature: None,
        attest_level: "unsigned".to_string(),
        timestamp: "2026-12-29T00:00:00Z".to_string(),
        sequence: 1,
        ..SignedEvent::default()
    };
    for alg in HashAlgorithm::ALL {
        let tagged = chain_hash_tagged_with_alg(&ev, alg, true);
        let (parsed_alg, digest) = parse_chain_hash_tagged(&tagged).expect("parse tagged");
        assert_eq!(parsed_alg, alg);
        assert_eq!(digest.len(), alg.digest_len());
    }

    // 2. Webhook HMAC-SHA384 / SHA512 + CNSA 2.0 downgrade refusal.
    let secret_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let body = "1735430400.{\"event\":\"memory_store\"}";
    let h256 = format_webhook_signature(HashAlgorithm::Sha256, secret_hex, body);
    let h384 = format_webhook_signature(HashAlgorithm::Sha384, secret_hex, body);
    let h512 = format_webhook_signature(HashAlgorithm::Sha512, secret_hex, body);
    assert_eq!(
        verify_webhook_signature(&h384, secret_hex, body, HashAlgorithm::Sha384),
        Ok(HashAlgorithm::Sha384)
    );
    assert_eq!(
        verify_webhook_signature(&h512, secret_hex, body, HashAlgorithm::Sha384),
        Ok(HashAlgorithm::Sha512)
    );
    assert_eq!(
        verify_webhook_signature(&h256, secret_hex, body, HashAlgorithm::Sha384),
        Err(HashTagError::DowngradeRefused {
            minimum: HashAlgorithm::Sha384,
            presented: HashAlgorithm::Sha256,
        })
    );

    // 3. Capability token HMAC-SHA384 & HMAC-SHA512 + attenuation + downgrade refusal.
    let issuer_sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let root_secret = b"cnsa-2-0-root-secret-32-bytes-ok";
    let mut issuers = BTreeMap::new();
    issuers.insert(
        "operator".to_string(),
        IssuerConfig {
            pubkey: issuer_sk.verifying_key(),
            root_secret: root_secret.to_vec(),
            max_op: OpLevel::Admin,
            namespace_prefix: Some("nss".to_string()),
        },
    );
    let cfg = CapabilityConfig {
        enabled: true,
        issuers,
    };
    let req = CapRequest {
        action: "Store".to_string(),
        namespace: "nss/team-a".to_string(),
        agent_id: "ai:agent-1".to_string(),
        now: 1_900_000_000,
    };

    let tok_384 = mint_with_secret_and_alg(
        &issuer_sk,
        root_secret,
        "operator",
        "root-384",
        vec![
            Caveat::NamespacePrefix("nss".to_string()),
            Caveat::ExpiresAt(1_900_003_600),
        ],
        HashAlgorithm::Sha384,
    )
    .expect("mint sha384 token");
    let att_384 = attenuate(&tok_384, Caveat::Agent("ai:agent-1".to_string())).expect("attenuate");
    let wire = att_384.to_wire().expect("to_wire");
    let parsed =
        ai_memory::governance::capability::CapabilityToken::from_wire(&wire).expect("from_wire");
    assert_eq!(parsed.mac_alg.as_deref(), Some("sha384"));
    verify_with_min_mac_alg(&parsed, &cfg, &req, HashAlgorithm::Sha384)
        .expect("sha384 token passes CNSA 2.0 floor");

    // Legacy untagged SHA-256 token still verifies at default floor, but is
    // REFUSED when CNSA 2.0 floor (Sha384) is enforced.
    let tok_legacy = mint_with_secret(
        &issuer_sk,
        root_secret,
        "operator",
        "root-256",
        vec![Caveat::ExpiresAt(1_900_003_600)],
    )
    .expect("mint legacy");
    verify(&tok_legacy, &cfg, &req).expect("legacy passes default floor");
    assert_eq!(
        verify_with_min_mac_alg(&tok_legacy, &cfg, &req, HashAlgorithm::Sha384),
        Err(CapReject::BadChain)
    );

    // Stripping mac_alg on a sha384 token invalidates root_sig (committed in RootBlock).
    let mut tampered = parsed;
    tampered.mac_alg = None;
    assert_eq!(verify(&tampered, &cfg, &req), Err(CapReject::BadRootSig));
}

#[test]
fn capabilities_v2_and_v3_advertise_crypto_posture() {
    let caps = FeatureTier::Keyword.config().capabilities();
    let posture = caps
        .crypto_posture
        .as_ref()
        .expect("v2 capabilities must include crypto_posture");
    assert!(posture.pqc_signatures_available);
    assert!(posture.federation_multi_sig_supported);
    assert_eq!(posture.cbom_format, "CycloneDX-1.6");
    assert!(
        posture
            .supported_signature_suites
            .contains(&"mldsa87".to_string())
    );
    assert!(
        posture
            .supported_hash_algorithms
            .contains(&"sha384".to_string())
    );
    assert!(
        posture
            .supported_hash_algorithms
            .contains(&"sha512".to_string())
    );
    assert!(posture.reanchor_backends.contains(&"sqlite".to_string()));

    let v3 = caps.to_v3(
        "summary".to_string(),
        "desc".to_string(),
        Vec::new(),
        None,
        None,
    );
    assert_eq!(v3.crypto_posture.as_ref(), Some(posture));
}
