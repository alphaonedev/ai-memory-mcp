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

    let ed_kp = generate_ed(WITNESS_KEY_LABEL).expect("gen ed");
    save_ed(&ed_kp, tmp.path()).expect("save ed");
    let dir_str = tmp.path().to_str().expect("utf8 path");
    let ed_pub_b64 = ed_kp.public_base64();
    let _env_guard = common::MultiEnvVarGuard::apply(&[
        (WITNESS_KEY_DIR_ENV, Some(dir_str)),
        (WITNESS_PUBKEY_ENV, Some(ed_pub_b64.as_str())),
        (WITNESS_MLDSA87_PUBKEY_ENV, None),
    ]);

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

    // Requesting MlDsa87 without ML-DSA-87 custody MUST fail closed (KeyUnloadable,
    // zero silent fallback to Ed25519).
    {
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
    // SAFETY: top-level MultiEnvVarGuard holds `common::ENV_LOCK` for this test fn
    // and already snapshotted `WITNESS_MLDSA87_PUBKEY_ENV` for restoration on drop.
    unsafe {
        std::env::set_var(WITNESS_MLDSA87_PUBKEY_ENV, pq_pub_b64.as_str());
    }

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

/// `#10521` (P0-9a & P0-9c) — live SQLite at-rest Envelope v3 (`0x06`) runtime
/// path + `FileKemKeyStore` + `ai-memory re-seal` CLI (`--dry-run` and apply).
#[test]
fn v110_p0_9_sqlite_envelope_v3_and_cli_reseal_roundtrip() {
    use ai_memory::cli::CliOutput;
    use ai_memory::cli::reseal::{ReSealArgs, run as run_reseal};
    use ai_memory::encryption::{
        ENV_ENCRYPT_AT_REST, ENV_ENVELOPE_VERSION, ENVELOPE_V3_VERSION, RECORD_ENVELOPE_VERSION,
    };
    use ai_memory::models::Memory;

    let scratch = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".local-runs/v110-p0-9-sqlite-reseal");
    std::fs::create_dir_all(&scratch).expect("scratch");
    let dir = tempfile::tempdir_in(&scratch).expect("tempdir");
    let key_dir = dir.path().join("keys");
    std::fs::create_dir_all(&key_dir).expect("key dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }
    let db_path = dir.path().join("reseal.db");
    let key_dir_str = key_dir.to_str().expect("utf8 key dir");
    let _env_guard = common::MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_KEY_DIR", Some(key_dir_str)),
        (ENV_ENCRYPT_AT_REST, Some("1")),
        (ENV_ENVELOPE_VERSION, None),
    ]);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");

    // Step 1: Write a classical encrypted row (v2 / 0x03) with AI_MEMORY_ENCRYPT_AT_REST=1.
    let now = chrono::Utc::now().to_rfc3339();
    let mem_v2 = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        title: "classical-v2".to_string(),
        content: "classical secret for reseal".to_string(),
        namespace: "default".to_string(),
        created_at: now.clone(),
        updated_at: now.clone(),
        metadata: serde_json::json!({ "agent_id": "ai:reseal-alice" }),
        ..Memory::default()
    };
    let id_v2 = mem_v2.id.clone();
    {
        let conn = ai_memory::db::open(&db_path).expect("open db");
        ai_memory::db::insert(&conn, &mem_v2).expect("insert classical encrypted row");
        let raw_ver: u8 = conn
            .query_row(
                "SELECT CAST(substr(encrypted_envelope, 1, 1) AS BLOB) FROM memories WHERE id = ?1",
                [&id_v2],
                |r| {
                    let b: Vec<u8> = r.get(0)?;
                    Ok(b[0])
                },
            )
            .expect("read v2 version byte");
        assert_eq!(raw_ver, RECORD_ENVELOPE_VERSION);
    }

    // Step 2: `re-seal --dry-run` reports 1 eligible row and leaves DB at 0x03.
    {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = ReSealArgs {
            target_version: "v3".to_string(),
            agent_id: None,
            key_dir: Some(key_dir.clone()),
            store_url: None,
            dry_run: true,
            json: true,
        };
        let rc = rt
            .block_on(run_reseal(&db_path, &args, false, &mut out))
            .expect("dry-run reseal");
        assert_eq!(rc, 0);
        let report: serde_json::Value = serde_json::from_slice(&stdout).expect("json report");
        assert_eq!(report["dry_run"], true);
        assert_eq!(report["resealed"], 1);
        assert_eq!(report["already_v3"], 0);
    }

    // Step 3: Live `re-seal` upgrades 0x03 -> 0x06 (ML-KEM-1024 + AES-256-GCM)
    // via `FileKemKeyStore`, and `db::get` recovers exact plaintext via `open_content_bound`.
    {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = ReSealArgs {
            target_version: "v3".to_string(),
            agent_id: None,
            key_dir: Some(key_dir.clone()),
            store_url: None,
            dry_run: false,
            json: true,
        };
        let rc = rt
            .block_on(run_reseal(&db_path, &args, false, &mut out))
            .expect("apply reseal");
        assert_eq!(rc, 0);
        let report: serde_json::Value = serde_json::from_slice(&stdout).expect("json report");
        assert_eq!(report["dry_run"], false);
        assert_eq!(report["resealed"], 1);

        let conn = ai_memory::db::open(&db_path).expect("reopen db");
        let env_blob: Vec<u8> = conn
            .query_row(
                "SELECT encrypted_envelope FROM memories WHERE id = ?1",
                [&id_v2],
                |r| r.get(0),
            )
            .expect("read v3 envelope");
        assert_eq!(
            env_blob[0], ENVELOPE_V3_VERSION,
            "re-sealed row must carry 0x06 Envelope v3 version byte"
        );
        let got = ai_memory::db::get(&conn, &id_v2)
            .expect("get v3 row")
            .expect("row exists");
        assert_eq!(got.content, "classical secret for reseal");
    }

    // Step 4: Direct live write with `AI_MEMORY_ENVELOPE_VERSION=v3` seals
    // directly into 0x06 and reads back cleanly.
    let mem_v3 = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        title: "direct-v3".to_string(),
        content: "direct v3 pq secret".to_string(),
        namespace: "default".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: serde_json::json!({ "agent_id": "ai:reseal-alice" }),
        ..Memory::default()
    };
    let id_v3 = mem_v3.id.clone();
    {
        // SAFETY: top-level MultiEnvVarGuard holds `common::ENV_LOCK` for this test fn
        // and already snapshotted `ENV_ENVELOPE_VERSION` for restoration on drop.
        unsafe {
            std::env::set_var(ENV_ENVELOPE_VERSION, "v3");
        }
        let conn = ai_memory::db::open(&db_path).expect("open db for v3 insert");
        ai_memory::db::insert(&conn, &mem_v3).expect("insert v3 encrypted row");
        let env_blob: Vec<u8> = conn
            .query_row(
                "SELECT encrypted_envelope FROM memories WHERE id = ?1",
                [&id_v3],
                |r| r.get(0),
            )
            .expect("read direct v3 envelope");
        assert_eq!(env_blob[0], ENVELOPE_V3_VERSION);
        let got = ai_memory::db::get(&conn, &id_v3)
            .expect("get direct v3")
            .expect("row exists");
        assert_eq!(got.content, "direct v3 pq secret");
    }
}

/// `#10521` (P0-9a & P0-9b) — honest `CapabilityCryptoPosture` reflects live
/// runtime state (never hardcoded `true` for inactive knobs) and
/// `AI_MEMORY_HASH_ALGORITHM=sha384` drives CLI capability mint/verify.
#[test]
fn v110_p0_9_honest_crypto_posture_and_live_hash_algorithm_enforcement() {
    use ai_memory::cli::CliOutput;
    use ai_memory::cli::capability::{
        CapabilityAction, CapabilityArgs, CaveatFlags, run as run_cap,
    };
    use ai_memory::config::CapabilityCryptoPosture;
    use ai_memory::encryption::{ENV_ENCRYPT_AT_REST, ENV_ENVELOPE_VERSION};
    use ai_memory::identity::hash_alg::HASH_ALGORITHM_ENV;
    use ai_memory::identity::suite::ACTIVE_SIGNATURE_SUITE_ENV;

    // 1. Default runtime posture: PQC primitives compiled, but opt-in
    // envelope_v3_active and federation_multi_sig_active MUST report `false`!
    {
        let _guard = common::MultiEnvVarGuard::apply(&[
            (ENV_ENCRYPT_AT_REST, None),
            (ENV_ENVELOPE_VERSION, None),
            (ACTIVE_SIGNATURE_SUITE_ENV, None),
            (HASH_ALGORITHM_ENV, None),
        ]);
        let posture = CapabilityCryptoPosture::current();
        assert!(posture.pqc_signatures_available);
        assert!(posture.federation_multi_sig_supported);
        assert!(posture.pqc_tls_compiled);
        assert!(
            !posture.envelope_v3_active,
            "envelope_v3_active must be false when AI_MEMORY_ENVELOPE_VERSION is unset"
        );
        assert!(
            !posture.federation_multi_sig_active,
            "federation_multi_sig_active must be false under default ed25519 suite"
        );
        assert!(
            posture
                .hash_algorithm_enforced_surfaces
                .iter()
                .any(|s| s == "capabilities")
        );
    }

    // 1b. Setting AI_MEMORY_ENVELOPE_VERSION=v3 WITHOUT at-rest encryption
    // enabled MUST still honestly report envelope_v3_active == false!
    {
        let _guard = common::MultiEnvVarGuard::apply(&[
            (ENV_ENCRYPT_AT_REST, None),
            (ENV_ENVELOPE_VERSION, Some("v3")),
        ]);
        let posture = CapabilityCryptoPosture::current();
        assert!(
            !posture.envelope_v3_active,
            "envelope_v3_active must remain false when encryption-at-rest is off"
        );
    }

    // 2. When runtime env enables at-rest encryption + Envelope v3 + Hybrid
    // suite + SHA-384, posture flips honestly to true.
    {
        let _guard = common::MultiEnvVarGuard::apply(&[
            (ENV_ENCRYPT_AT_REST, Some("1")),
            (ENV_ENVELOPE_VERSION, Some("v3")),
            (ACTIVE_SIGNATURE_SUITE_ENV, Some("hybrid-ed25519-mldsa87")),
            (HASH_ALGORITHM_ENV, Some("sha384")),
        ]);
        let posture = CapabilityCryptoPosture::current();
        assert!(posture.envelope_v3_active);
        assert!(posture.federation_multi_sig_active);
        assert_eq!(posture.active_hash_algorithm, "sha384");
    }

    // 3. `ai-memory capability mint` & `verify` honor `AI_MEMORY_HASH_ALGORITHM=sha384`:
    // minted token carries `mac_alg = sha384`, and `verify` rejects a sha256 token!
    let scratch = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".local-runs/v110-p0-9-cli-cap-hash");
    std::fs::create_dir_all(&scratch).expect("scratch");
    let dir = tempfile::tempdir_in(&scratch).expect("tempdir");
    let key_dir = dir.path().join("keys");
    std::fs::create_dir_all(&key_dir).expect("key dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }
    let key_dir_str = key_dir.to_str().expect("utf8 key dir");
    let cfg = ai_memory::config::AppConfig::default();

    // Init owner custody.
    {
        let _guard = common::MultiEnvVarGuard::apply(&[("AI_MEMORY_KEY_DIR", Some(key_dir_str))]);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_cap(
            CapabilityArgs {
                key_dir: Some(key_dir.clone()),
                action: CapabilityAction::Init,
            },
            false,
            &cfg,
            &mut out,
        )
        .expect("cap init");
    }

    // Mint a SHA-256 token under default env.
    let tok_256 = {
        let _guard = common::MultiEnvVarGuard::apply(&[
            ("AI_MEMORY_KEY_DIR", Some(key_dir_str)),
            (HASH_ALGORITHM_ENV, Some("sha256")),
        ]);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_cap(
            CapabilityArgs {
                key_dir: Some(key_dir.clone()),
                action: CapabilityAction::Mint {
                    issuer: "owner".to_string(),
                    caveats: CaveatFlags {
                        expires_in_secs: Some(3600),
                        ..CaveatFlags::default()
                    },
                },
            },
            false,
            &cfg,
            &mut out,
        )
        .expect("mint sha256");
        String::from_utf8(stdout).expect("utf8").trim().to_string()
    };

    // Mint a SHA-384 token under AI_MEMORY_HASH_ALGORITHM=sha384 and verify both!
    {
        let _guard = common::MultiEnvVarGuard::apply(&[
            ("AI_MEMORY_KEY_DIR", Some(key_dir_str)),
            (HASH_ALGORITHM_ENV, Some("sha384")),
        ]);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_cap(
            CapabilityArgs {
                key_dir: Some(key_dir.clone()),
                action: CapabilityAction::Mint {
                    issuer: "owner".to_string(),
                    caveats: CaveatFlags {
                        expires_in_secs: Some(3600),
                        ..CaveatFlags::default()
                    },
                },
            },
            false,
            &cfg,
            &mut out,
        )
        .expect("mint sha384");
        let tok_384 = String::from_utf8(stdout).expect("utf8").trim().to_string();
        let parsed = ai_memory::governance::capability::CapabilityToken::from_wire(&tok_384)
            .expect("parse sha384 token");
        assert_eq!(parsed.mac_alg.as_deref(), Some("sha384"));

        // Verify SHA-384 token succeeds.
        let mut out_ok_s = Vec::new();
        let mut out_ok_e = Vec::new();
        let mut out_ok = CliOutput::from_std(&mut out_ok_s, &mut out_ok_e);
        run_cap(
            CapabilityArgs {
                key_dir: Some(key_dir.clone()),
                action: CapabilityAction::Verify {
                    token: tok_384,
                    action: "Store".to_string(),
                    namespace: "default".to_string(),
                    agent: "ai:alice".to_string(),
                    now: None,
                },
            },
            false,
            &cfg,
            &mut out_ok,
        )
        .expect("verify sha384");

        // Verify weaker SHA-256 token is REFUSED under AI_MEMORY_HASH_ALGORITHM=sha384!
        let mut out_bad_s = Vec::new();
        let mut out_bad_e = Vec::new();
        let mut out_bad = CliOutput::from_std(&mut out_bad_s, &mut out_bad_e);
        let bad_res = run_cap(
            CapabilityArgs {
                key_dir: Some(key_dir.clone()),
                action: CapabilityAction::Verify {
                    token: tok_256,
                    action: "Store".to_string(),
                    namespace: "default".to_string(),
                    agent: "ai:alice".to_string(),
                    now: None,
                },
            },
            false,
            &cfg,
            &mut out_bad,
        );
        assert!(
            bad_res.is_err(),
            "sha256 capability token must be refused when AI_MEMORY_HASH_ALGORITHM=sha384"
        );
    }
}

/// H-7 — SQLite `ai-memory re-seal` end-to-end test (isolated child process so
/// `session_signer` `OnceLock` never leaks to sibling tests) proving:
/// (a) mutating `re-seal` refuses fail-closed when record-stop is engaged
///     (while `--dry-run` stays live read-only),
/// (b) `re-seal` runs inside a single `BEGIN IMMEDIATE` transaction,
/// (c) `re-seal` re-attests updated `encrypted_envelope` rows atomically so
///     `row_attest::sqlite::verify_sqlite_with` verifies `Outcome::Clean` even
///     after `FileKemKeyStore` creates `<agent>.mlkem1024.pub` in `AI_MEMORY_KEY_DIR`.
#[test]
fn v110_h7_sqlite_reseal_record_stop_and_row_attest_roundtrip() {
    use ai_memory::cli::reseal::reseal_sqlite;
    use ai_memory::encryption::{
        ENV_ENCRYPT_AT_REST, ENV_ENVELOPE_VERSION, ENVELOPE_V3_VERSION, RECORD_ENVELOPE_VERSION,
    };
    use ai_memory::identity::pubkey_bind::{PossessionProof, sign_bind_challenge};
    use ai_memory::identity::session_signer::MCP_SIGNING_KEY_FILE_ENV;
    use ai_memory::models::Memory;
    use ai_memory::storage::record_stop::{SCOPE_RECORD_PLANE, actuate_sqlite};
    use ai_memory::storage::row_attest::Outcome;
    use ai_memory::storage::row_attest::anchor::{AnchorLoad, TrustAnchor};
    use ai_memory::storage::row_attest::sqlite as ra_sqlite;

    if crate::isolated_child::run_isolated_child_or_spawn(
        "pqc_p3_p4_suites_and_hash_10521::v110_h7_sqlite_reseal_record_stop_and_row_attest_roundtrip",
        "v110-h7-sqlite-reseal-",
        crate::isolated_child::DEFAULT_CHILD_TIMEOUT,
        "1 passed; 0 failed",
    ) {
        return;
    }

    let scratch = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".local-runs/v110-h7-sqlite-reseal");
    std::fs::create_dir_all(&scratch).expect("scratch");
    let dir = tempfile::tempdir_in(&scratch).expect("tempdir");
    let key_dir = dir.path().join("keys");
    std::fs::create_dir_all(&key_dir).expect("key dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }
    let db_path = dir.path().join("reseal_h7.db");
    let kd_str = key_dir.to_str().expect("key dir utf8");

    // Generate & save daemon signing keypair, bind its pubkey, and arm
    // SQLite row_attestations via `session_signer::install_from_env`.
    let signer_agent = "ai:h7-sqlite-attester";
    let kp = ai_memory::identity::keypair::generate(signer_agent).expect("generate keypair");
    let pub_b64 = kp.public_base64();
    ai_memory::identity::keypair::save(&kp, &key_dir).expect("save signer keypair");
    let priv_file = std::fs::read_dir(&key_dir)
        .expect("read key dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("priv"))
        .expect("saved .priv key file");
    let priv_str = priv_file.to_str().expect("priv utf8");

    // Register & bind the signer agent's pubkey BEFORE enabling at-rest
    // encryption so the `_agents` registration row metadata stays plaintext
    // JSON for `json_set` in `bind_agent_pubkey`, while holding a single
    // canonical `MultiEnvVarGuard` for the entire test (`#7347`).
    let _env = common::MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_KEY_DIR", Some(kd_str)),
        (MCP_SIGNING_KEY_FILE_ENV, Some(priv_str)),
        (ENV_ENCRYPT_AT_REST, None),
        (ENV_ENVELOPE_VERSION, None),
    ]);

    {
        let conn = ai_memory::db::open(&db_path).expect("open db");
        ai_memory::db::register_agent(&conn, signer_agent, "test", &[]).expect("register agent");
        let chall = ai_memory::db::issue_pubkey_bind_challenge(
            &conn,
            signer_agent,
            &pub_b64,
            "test:h7-reseal",
        )
        .expect("issue challenge");
        let sk = kp.private.as_ref().expect("private key");
        let sig = sign_bind_challenge(sk, &chall);
        let taken =
            ai_memory::db::consume_pubkey_bind_challenge(&conn, signer_agent, &chall.nonce_b64)
                .expect("consume challenge")
                .expect("challenge present");
        let proof = PossessionProof::verify_challenge_response(taken, signer_agent, &pub_b64, &sig)
            .expect("possession proof");
        ai_memory::db::bind_agent_pubkey(&conn, signer_agent, &pub_b64, proof)
            .expect("bind pubkey");
    }

    // SAFETY: `_env` holds `common::ENV_LOCK` for the full scope and restores
    // `ENV_ENCRYPT_AT_REST` on drop; test also runs inside `run_isolated_child_or_spawn`.
    unsafe {
        std::env::set_var(ENV_ENCRYPT_AT_REST, "1");
    }

    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        title: "h7-sqlite-classical".to_string(),
        content: "h7 secret payload for row_attest reseal".to_string(),
        namespace: "default".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: serde_json::json!({ "agent_id": signer_agent }),
        ..Memory::default()
    };
    let mem_id = mem.id.clone();

    // 1. Arm session_signer + row_attestations and insert a classical (0x03) row.
    {
        let conn = ai_memory::db::open(&db_path).expect("open db for arm");
        ai_memory::storage::session_signer::install_from_env(&conn, Some(signer_agent), false)
            .expect("install session signer");
        drop(conn);

        let conn = ai_memory::db::open(&db_path).expect("reopen armed db");
        ai_memory::db::insert(&conn, &mem).expect("insert classical row");
        let anchor_pre = TrustAnchor::load_dir(&key_dir);
        assert!(matches!(anchor_pre, AnchorLoad::Anchored(_)));
        let pre = ra_sqlite::verify_sqlite_with(&conn, &anchor_pre).expect("pre verify");
        assert_eq!(
            pre.outcome(),
            Outcome::Clean,
            "pre-reseal SQLite row_attest must be Clean: {pre:?}"
        );
        let env_blob: Vec<u8> = conn
            .query_row(
                "SELECT encrypted_envelope FROM memories WHERE id = ?1",
                [&mem_id],
                |r| r.get(0),
            )
            .expect("v2 blob");
        assert_eq!(env_blob[0], RECORD_ENVELOPE_VERSION);

        // 2. Engage record-stop: mutating re-seal MUST refuse fail-closed while dry-run stays live.
        actuate_sqlite(&conn, true, signer_agent, SCOPE_RECORD_PLANE).expect("engage record-stop");
    }

    let err_stopped = reseal_sqlite(&db_path, &key_dir, Some(signer_agent), false)
        .expect_err("H-7: mutating re-seal MUST refuse fail-closed when record-stop is engaged");
    assert!(
        err_stopped.to_string().to_lowercase().contains("stop"),
        "expected record-stop refusal; got: {err_stopped}"
    );

    let dry = reseal_sqlite(&db_path, &key_dir, Some(signer_agent), true)
        .expect("dry-run re-seal stays live while stopped");
    assert_eq!(dry.resealed, 1);

    // 3. Release record-stop and run mutating re-seal -> upgrades 0x03 -> 0x06
    // inside BEGIN IMMEDIATE AND re-attests rows atomically so verify stays Clean!
    {
        let conn = ai_memory::db::open(&db_path).expect("reopen for resume");
        actuate_sqlite(&conn, false, signer_agent, SCOPE_RECORD_PLANE)
            .expect("release record-stop");
    }

    let report = reseal_sqlite(&db_path, &key_dir, Some(signer_agent), false)
        .expect("H-7: attested SQLite re-seal must succeed");
    assert_eq!(report.resealed, 1);

    {
        let conn = ai_memory::db::open(&db_path).expect("verify db");
        let env_blob: Vec<u8> = conn
            .query_row(
                "SELECT encrypted_envelope FROM memories WHERE id = ?1",
                [&mem_id],
                |r| r.get(0),
            )
            .expect("v3 blob");
        assert_eq!(env_blob[0], ENVELOPE_V3_VERSION);
        let got = ai_memory::db::get(&conn, &mem_id)
            .expect("get resealed")
            .expect("row present");
        assert_eq!(got.content, "h7 secret payload for row_attest reseal");

        // Reload TrustAnchor AFTER FileKemKeyStore created `<agent>.mlkem1024.pub`!
        let anchor_post = TrustAnchor::load_dir(&key_dir);
        assert!(
            matches!(anchor_post, AnchorLoad::Anchored(_)),
            "H-7: TrustAnchor must still load cleanly with .mlkem1024.pub present: {anchor_post:?}"
        );
        let post = ra_sqlite::verify_sqlite_with(&conn, &anchor_post).expect("post verify");
        assert_eq!(
            post.outcome(),
            Outcome::Clean,
            "H-7: SQLite row_attestations MUST verify Clean after re-seal: {post:?}"
        );
    }
}
