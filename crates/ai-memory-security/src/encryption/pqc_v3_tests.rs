// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10521` Phase 2 — Post-Quantum At-Rest Envelope v3 (`0x06`: ML-KEM-1024 +
//! HKDF-SHA-384 + AES-256-GCM), ML-KEM-1024 `0600` keypair persistence,
//! `KemKeyStore` trait boundary, and `reseal_v2_to_v3` migration tests.

#![cfg(test)]

use x25519_dalek::{PublicKey, StaticSecret};

use super::keystore::{FileKemKeyStore, KemKeyStore as _};
use super::*;

fn private_0700_tempdir() -> tempfile::TempDir {
    crate::identity::test_key_dir::private_tempdir()
}

#[test]
fn envelope_v3_round_trip_and_aad_tamper_rejection() {
    let kp = MlKemKeypair::generate("ai:pqc-agent").expect("generate mlkem1024");
    let other_kp = MlKemKeypair::generate("ai:other-agent").expect("generate other mlkem1024");
    let binding = EnvelopeV3Binding::new("ai:pqc-agent", "mem-001");

    for payload in [
        "",
        "short secret",
        "unicode: 日本語 🔐 Post-Quantum CNSA 2.0",
        &"A".repeat(128 * 1024),
    ] {
        let sealed = seal_content_v3(payload, &kp.public, binding).expect("seal v3");
        assert_eq!(sealed[0], ENVELOPE_V3_VERSION);
        assert_eq!(sealed[1], SUITE_MLKEM1024_HKDF_SHA384_AES256GCM);
        assert!(
            envelope_is_crypto_erasable(&sealed),
            "0x06 per-record DEK envelope must be crypto-erasable"
        );
        let opened = open_content_v3(&sealed, &kp.secret, binding).expect("open v3");
        assert_eq!(opened, payload);
    }

    let sealed = seal_content_v3("classified memory", &kp.public, binding).expect("seal");

    // Wrong agent_id AAD -> AuthenticationFailed.
    let err = open_content_v3(
        &sealed,
        &kp.secret,
        EnvelopeV3Binding::new("ai:wrong-agent", "mem-001"),
    )
    .expect_err("wrong agent_id AAD must fail closed");
    assert_eq!(
        envelope_v3_error(&err),
        Some(&EnvelopeV3Error::AuthenticationFailed)
    );

    // Wrong memory_id AAD -> AuthenticationFailed.
    let err = open_content_v3(
        &sealed,
        &kp.secret,
        EnvelopeV3Binding::new("ai:pqc-agent", "mem-002"),
    )
    .expect_err("wrong memory_id AAD must fail closed");
    assert_eq!(
        envelope_v3_error(&err),
        Some(&EnvelopeV3Error::AuthenticationFailed)
    );

    // Length-prefixed AAD prevents concatenation ambiguity ("ab"+"c" != "a"+"bc").
    let concat_sealed =
        seal_content_v3("boundary", &kp.public, EnvelopeV3Binding::new("ab", "c")).expect("seal");
    let err = open_content_v3(
        &concat_sealed,
        &kp.secret,
        EnvelopeV3Binding::new("a", "bc"),
    )
    .expect_err("AAD boundary shift must fail closed");
    assert_eq!(
        envelope_v3_error(&err),
        Some(&EnvelopeV3Error::AuthenticationFailed)
    );

    // Wrong ML-KEM-1024 secret key -> AuthenticationFailed.
    let err = open_content_v3(&sealed, &other_kp.secret, binding)
        .expect_err("wrong secret key must fail closed");
    assert_eq!(
        envelope_v3_error(&err),
        Some(&EnvelopeV3Error::AuthenticationFailed)
    );

    // Tampering any byte of KEM ciphertext, wrap_nonce, wrapped_dek, content_nonce, or ciphertext fails closed.
    let tamper_offsets = [
        4,                                                        // inside kem_ciphertext
        4 + MLKEM1024_CT_LEN,                                     // inside wrap_nonce
        4 + MLKEM1024_CT_LEN + V3_NONCE_LEN,                      // inside wrapped_dek
        4 + MLKEM1024_CT_LEN + V3_NONCE_LEN + V3_WRAPPED_DEK_LEN, // inside content_nonce
        sealed.len() - 1,                                         // inside ciphertext tag
    ];
    for offset in tamper_offsets {
        let mut tampered = sealed.clone();
        tampered[offset] ^= 0x01;
        let err =
            open_content_v3(&tampered, &kp.secret, binding).expect_err("bit flip must fail closed");
        assert_eq!(
            envelope_v3_error(&err),
            Some(&EnvelopeV3Error::AuthenticationFailed),
            "tampered offset {offset} must produce AuthenticationFailed"
        );
    }

    // Tampering suite_id -> UnsupportedSuite.
    let mut bad_suite = sealed.clone();
    bad_suite[1] = 0x99;
    let err = open_content_v3(&bad_suite, &kp.secret, binding)
        .expect_err("unknown suite_id must fail closed");
    assert_eq!(
        envelope_v3_error(&err),
        Some(&EnvelopeV3Error::UnsupportedSuite { suite_id: 0x99 })
    );

    // Truncated buffer -> Malformed.
    let err = EnvelopeV3::from_bytes(&sealed[..100]).expect_err("truncated must fail closed");
    assert!(matches!(
        envelope_v3_error(&err),
        Some(EnvelopeV3Error::Malformed(_))
    ));

    // Legacy v2 parser refuses v3 bytes, and v3 parser refuses v2 bytes (zero version confusion).
    assert!(Envelope::from_bytes(&sealed).is_err());
    let x_sk = StaticSecret::random_from_rng(rand_core::OsRng);
    let x_pk = PublicKey::from(&x_sk);
    let v2_bytes = encrypt("legacy", &x_pk).expect("v2 encrypt").to_bytes();
    assert!(EnvelopeV3::from_bytes(&v2_bytes).is_err());
}

#[test]
fn reseal_v2_and_0x03_to_v3_preserves_plaintext_and_rejects_bad_inputs() {
    let x_sk = StaticSecret::random_from_rng(rand_core::OsRng);
    let x_pk = PublicKey::from(&x_sk);
    let mlkem_kp = MlKemKeypair::generate("ai:migrate").expect("mlkem kp");
    let binding = EnvelopeV3Binding::new("ai:migrate", "mem-migrate-42");

    // 1. Legacy 0x02 envelope -> re-seal to 0x06.
    let plaintext_v2 = "legacy v2 memory content — preserve byte-for-byte";
    let v2_bytes = encrypt(plaintext_v2, &x_pk).expect("v2").to_bytes();
    assert_eq!(v2_bytes[0], ENVELOPE_VERSION);
    let v3_from_v2 =
        reseal_v2_to_v3(&v2_bytes, &x_sk, &mlkem_kp.public, binding).expect("reseal 0x02 -> 0x06");
    assert_eq!(v3_from_v2[0], ENVELOPE_V3_VERSION);
    assert_eq!(
        open_content_v3(&v3_from_v2, &mlkem_kp.secret, binding).expect("open resealed"),
        plaintext_v2
    );
    // AAD mismatch on resealed envelope fails closed.
    assert_eq!(
        envelope_v3_error(
            &open_content_v3(
                &v3_from_v2,
                &mlkem_kp.secret,
                EnvelopeV3Binding::new("ai:migrate", "mem-other"),
            )
            .expect_err("AAD mismatch")
        ),
        Some(&EnvelopeV3Error::AuthenticationFailed)
    );

    // 2. Classical per-record 0x03 envelope -> re-seal to 0x06.
    let plaintext_03 = "classical per-record 0x03 content — upgrade to ML-KEM-1024";
    let r03_bytes = seal_content_per_record(plaintext_03, &x_pk).expect("0x03");
    assert_eq!(r03_bytes[0], RECORD_ENVELOPE_VERSION);
    let v3_from_03 =
        reseal_v2_to_v3(&r03_bytes, &x_sk, &mlkem_kp.public, binding).expect("reseal 0x03 -> 0x06");
    assert_eq!(v3_from_03[0], ENVELOPE_V3_VERSION);
    assert_eq!(
        open_content_v3(&v3_from_03, &mlkem_kp.secret, binding).expect("open resealed 0x03"),
        plaintext_03
    );

    // 3. Refusals: crypto-erased 0x04, already-0x06, empty, and tampered v2.
    let err_erased = reseal_v2_to_v3(&crypto_erase_marker(), &x_sk, &mlkem_kp.public, binding)
        .expect_err("cannot reseal 0x04");
    assert!(
        err_erased.to_string().contains("crypto-erased"),
        "{err_erased}"
    );

    let err_already = reseal_v2_to_v3(&v3_from_v2, &x_sk, &mlkem_kp.public, binding)
        .expect_err("cannot reseal already-0x06");
    assert!(err_already.to_string().contains("already"), "{err_already}");

    assert!(reseal_v2_to_v3(&[], &x_sk, &mlkem_kp.public, binding).is_err());

    let mut bad_v2 = v2_bytes;
    let last = bad_v2.len() - 1;
    bad_v2[last] ^= 0xff;
    assert!(reseal_v2_to_v3(&bad_v2, &x_sk, &mlkem_kp.public, binding).is_err());
}

#[test]
fn mlkem_keypair_persists_0600_and_keystore_trait_round_trips() {
    let dir = private_0700_tempdir();
    let store = FileKemKeyStore::new(dir.path());
    let agent = "ai:pqc-persist";

    // Read-never-mints: absent key returns Ok(None).
    assert!(store.load_keypair(agent).expect("load absent").is_none());
    assert!(store.public_key(agent).expect("pub absent").is_none());

    // Mint + persist alongside X25519 keys without collision.
    let x_kp = get_or_create_keypair_in(agent, dir.path()).expect("x25519 kp");
    let m_kp = store.get_or_create_keypair(agent).expect("mlkem kp");
    let (pub_path, priv_path) = mlkem_key_paths(agent, dir.path());
    assert!(pub_path.is_file());
    assert!(priv_path.is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let priv_mode = std::fs::metadata(&priv_path).unwrap().permissions().mode() & 0o777;
        let pub_mode = std::fs::metadata(&pub_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(priv_mode, 0o600, "mlkem1024 private key must be mode 0600");
        assert_eq!(pub_mode, 0o644, "mlkem1024 public key must be mode 0644");
    }

    // Reload from disk and verify disk-backed reseal round-trip.
    let reloaded = store
        .load_keypair(agent)
        .expect("reload")
        .expect("present on disk");
    assert_eq!(reloaded.public.as_bytes(), m_kp.public.as_bytes());
    assert_eq!(reloaded.secret.as_bytes(), m_kp.secret.as_bytes());

    let v2 = encrypt("disk reseal test", &x_kp.public)
        .expect("v2")
        .to_bytes();
    let v3 =
        reseal_agent_envelope_to_v3_in(&v2, agent, "mem-disk-1", dir.path()).expect("disk reseal");
    let plain = open_content_v3_in(&v3, agent, "mem-disk-1", dir.path()).expect("open v3 from dir");
    assert_eq!(plain, "disk reseal test");

    // Lax permissions on `.mlkem1024.priv` MUST fail closed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&priv_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
        let err = store
            .load_keypair(agent)
            .expect_err("lax permissions must fail closed");
        assert!(err.to_string().contains("insecure mode"), "{err}");
        std::fs::set_permissions(&priv_path, std::fs::Permissions::from_mode(0o600))
            .expect("restore 0600");
    }
}

#[test]
fn envelope_v3_error_display_parse_and_edge_branches_cov() {
    // Exercise Display & downcast for every EnvelopeV3Error variant.
    let variants = [
        EnvelopeV3Error::BindingRequired,
        EnvelopeV3Error::UnsupportedSuite { suite_id: 0x77 },
        EnvelopeV3Error::Malformed("short".into()),
        EnvelopeV3Error::AuthenticationFailed,
    ];
    for v in &variants {
        assert!(!v.to_string().is_empty());
        let wrapped = anyhow::Error::new(v.clone());
        assert_eq!(envelope_v3_error(&wrapped), Some(v));
    }
    assert!(envelope_v3_error(&anyhow::anyhow!("plain")).is_none());

    // EnvelopeV3::from_bytes error arms.
    assert!(matches!(
        envelope_v3_error(&EnvelopeV3::from_bytes(&[0x06, 0x01]).unwrap_err()),
        Some(EnvelopeV3Error::Malformed(_))
    ));
    assert!(matches!(
        envelope_v3_error(&EnvelopeV3::from_bytes(&[0x02, 0x01, 0x06, 0x20]).unwrap_err()),
        Some(EnvelopeV3Error::Malformed(_))
    ));
    assert!(matches!(
        envelope_v3_error(&EnvelopeV3::from_bytes(&[0x06, 0x99, 0x06, 0x20]).unwrap_err()),
        Some(EnvelopeV3Error::UnsupportedSuite { suite_id: 0x99 })
    ));
    assert!(matches!(
        envelope_v3_error(&EnvelopeV3::from_bytes(&[0x06, 0x01, 0x00, 0x10]).unwrap_err()),
        Some(EnvelopeV3Error::Malformed(_))
    ));
    let mut trunc = vec![0x06, 0x01];
    trunc.extend_from_slice(&(MLKEM1024_CT_LEN as u16).to_be_bytes());
    trunc.extend_from_slice(&vec![0xaa; MLKEM1024_CT_LEN + 8]);
    assert!(matches!(
        envelope_v3_error(&EnvelopeV3::from_bytes(&trunc).unwrap_err()),
        Some(EnvelopeV3Error::Malformed(_))
    ));

    // Empty binding & unsupported suite on encrypt_v3 / decrypt_v3.
    let kp = MlKemKeypair::generate("ai:edge-v3").expect("gen");
    assert_eq!(
        envelope_v3_error(
            &encrypt_v3("x", &kp.public, EnvelopeV3Binding::new("", "m1")).unwrap_err()
        ),
        Some(&EnvelopeV3Error::BindingRequired)
    );
    assert_eq!(
        envelope_v3_error(
            &encrypt_v3("x", &kp.public, EnvelopeV3Binding::new("a1", "")).unwrap_err()
        ),
        Some(&EnvelopeV3Error::BindingRequired)
    );

    let env = encrypt_v3("hello v3", &kp.public, EnvelopeV3Binding::new("a1", "m1")).expect("enc");
    assert_eq!(
        envelope_v3_error(
            &decrypt_v3(&env, &kp.secret, EnvelopeV3Binding::new("", "m1")).unwrap_err()
        ),
        Some(&EnvelopeV3Error::BindingRequired)
    );
    let mut bad_suite = env.clone();
    bad_suite.suite_id = 0x55;
    assert_eq!(
        envelope_v3_error(
            &decrypt_v3(&bad_suite, &kp.secret, EnvelopeV3Binding::new("a1", "m1")).unwrap_err()
        ),
        Some(&EnvelopeV3Error::UnsupportedSuite { suite_id: 0x55 })
    );

    // Tamper each authenticated component -> AuthenticationFailed.
    let mut bad_wrap = env.clone();
    bad_wrap.wrapped_dek[0] ^= 0x01;
    assert_eq!(
        envelope_v3_error(
            &decrypt_v3(&bad_wrap, &kp.secret, EnvelopeV3Binding::new("a1", "m1")).unwrap_err()
        ),
        Some(&EnvelopeV3Error::AuthenticationFailed)
    );
    let mut bad_ct = env;
    bad_ct.ciphertext[0] ^= 0x01;
    assert_eq!(
        envelope_v3_error(
            &decrypt_v3(&bad_ct, &kp.secret, EnvelopeV3Binding::new("a1", "m1")).unwrap_err()
        ),
        Some(&EnvelopeV3Error::AuthenticationFailed)
    );

    // Reseal error branches + KeyAbsent on disk helpers + MlKemKeypair length checks.
    let x_sk = StaticSecret::random_from_rng(rand_core::OsRng);
    assert!(
        reseal_v2_to_v3(
            &[0x7f, 0x00],
            &x_sk,
            &kp.public,
            EnvelopeV3Binding::new("a1", "m1")
        )
        .unwrap_err()
        .to_string()
        .contains("unsupported envelope version")
    );
    assert!(
        reseal_v2_to_v3(
            &[RECORD_ENVELOPE_VERSION, 0x00],
            &x_sk,
            &kp.public,
            EnvelopeV3Binding::new("a1", "m1")
        )
        .unwrap_err()
        .to_string()
        .contains("too short")
    );
    assert!(
        reseal_v2_to_v3(
            &[RECORD_ENVELOPE_VERSION, 0x00, 0x10, 0x01, 0x02],
            &x_sk,
            &kp.public,
            EnvelopeV3Binding::new("a1", "m1")
        )
        .unwrap_err()
        .to_string()
        .contains("too short")
    );

    let empty_dir = private_0700_tempdir();
    let v3_wire =
        seal_content_v3("secret", &kp.public, EnvelopeV3Binding::new("a1", "m1")).expect("seal");
    assert!(
        key_absent(&open_content_v3_in(&v3_wire, "a1", "m1", empty_dir.path()).unwrap_err())
            .is_some()
    );
    assert!(
        key_absent(
            &reseal_agent_envelope_to_v3_in(&[0x02], "a1", "m1", empty_dir.path()).unwrap_err()
        )
        .is_some()
    );

    // ML-KEM-1024 byte-length validation, Debug formatting, and disk I/O error branches.
    assert!(MlKemPublicKey::from_bytes(&[1u8; 16]).is_err());
    assert!(MlKemSecretKey::from_bytes(&[1u8; 16]).is_err());
    assert!(kp.secret.decapsulate(&[1u8; 16]).is_err());
    assert!(format!("{:?}", kp.public).contains("MlKemPublicKey"));
    assert!(format!("{:?}", kp.secret).contains(crate::REDACTED_PLACEHOLDER));
    assert!(format!("{kp:?}").contains("MlKemKeypair"));
    assert!(get_or_create_mlkem_keypair_in("", empty_dir.path()).is_err());
    assert!(
        load_mlkem_keypair_in("nonexistent-agent", empty_dir.path())
            .expect("missing is none")
            .is_none()
    );
    let minted = get_or_create_mlkem_keypair_in("ai:kem-io", empty_dir.path()).expect("mint");
    let reloaded = get_or_create_mlkem_keypair_in("ai:kem-io", empty_dir.path()).expect("reload");
    assert_eq!(minted.public, reloaded.public);
    // Corrupt pub file -> load fails closed.
    let (pub_p, priv_p) = mlkem_key_paths("ai:kem-io", empty_dir.path());
    std::fs::write(&pub_p, b"short-pub").expect("corrupt pub");
    assert!(load_mlkem_keypair_in("ai:kem-io", empty_dir.path()).is_err());
    std::fs::write(&priv_p, b"short-priv").expect("corrupt priv");
    assert!(load_mlkem_keypair_in("ai:kem-io", empty_dir.path()).is_err());

    // ML-DSA-87 keypair + hybrid sign/verify + disk load/save error branches.
    use crate::identity::mldsa87::{
        MLDSA87_PUBLIC_KEY_LEN, MLDSA87_SEED_LEN, MlDsa87Keypair, agent_mldsa87_priv_path,
        agent_mldsa87_pub_path, combine_hybrid_public_key, decode_mldsa87_public_base64,
        hybrid_sign, hybrid_verify, load as mldsa_load, load_public as mldsa_load_public,
        mldsa87_key_material_present, save as mldsa_save, save_public_only as mldsa_save_pub,
        verify_mldsa87,
    };
    let dsa_dir = private_0700_tempdir();
    let dsa_kp = MlDsa87Keypair::generate("ai:dsa-cov").expect("gen mldsa87");
    assert!(dsa_kp.can_sign());
    assert_eq!(dsa_kp.public_bytes().len(), MLDSA87_PUBLIC_KEY_LEN);
    assert_eq!(
        decode_mldsa87_public_base64(&dsa_kp.public_base64()).expect("decode b64"),
        dsa_kp.public_bytes()
    );
    assert!(decode_mldsa87_public_base64("not-valid-b64!!!").is_err());
    assert!(decode_mldsa87_public_base64("YWJj").is_err());
    assert!(MlDsa87Keypair::from_public_bytes("a", &[1u8; 8]).is_err());
    let pub_only =
        MlDsa87Keypair::from_public_bytes("ai:dsa-pub", dsa_kp.public_bytes()).expect("pub only");
    assert!(!pub_only.can_sign());
    assert!(pub_only.sign(b"msg").is_err());
    let sig = dsa_kp.sign(b"hello-pqc").expect("sign");
    assert!(dsa_kp.verify(b"hello-pqc", &sig).is_ok());
    assert!(dsa_kp.verify(b"tampered", &sig).is_err());
    assert!(verify_mldsa87(&[1u8; 8], b"hello-pqc", &sig).is_err());
    assert!(verify_mldsa87(dsa_kp.public_bytes(), b"hello-pqc", &[1u8; 8]).is_err());
    // Seed determinism
    let seed: [u8; MLDSA87_SEED_LEN] = std::array::from_fn(|i| ((i * 7 + 3) & 0xff) as u8);
    let dsa_s1 = MlDsa87Keypair::from_seed("ai:s1", &seed).expect("seed1");
    let dsa_s2 = MlDsa87Keypair::from_seed("ai:s2", &seed).expect("seed2");
    assert_eq!(dsa_s1.public_bytes(), dsa_s2.public_bytes());
    // Hybrid sign/verify + error paths
    let ed_sk = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
    let combined_pk = combine_hybrid_public_key(&ed_sk.verifying_key(), dsa_kp.public_bytes());
    let hsig = hybrid_sign(&ed_sk, &dsa_kp, b"hybrid-msg").expect("hybrid sign");
    assert!(hybrid_verify(&combined_pk, b"hybrid-msg", &hsig).is_ok());
    assert!(hybrid_verify(&combined_pk, b"wrong-msg", &hsig).is_err());
    assert!(hybrid_verify(&[1u8; 16], b"hybrid-msg", &hsig).is_err());
    assert!(hybrid_verify(&combined_pk, b"hybrid-msg", &[1u8; 16]).is_err());
    let mut bad_hsig = hsig.clone();
    bad_hsig[0] ^= 0xff;
    assert!(hybrid_verify(&combined_pk, b"hybrid-msg", &bad_hsig).is_err());
    // Disk save/load/save_public_only
    assert!(!mldsa87_key_material_present("ai:dsa-cov", dsa_dir.path()));
    mldsa_save(&dsa_kp, dsa_dir.path()).expect("save mldsa87");
    assert!(mldsa87_key_material_present("ai:dsa-cov", dsa_dir.path()));
    assert!(agent_mldsa87_pub_path(dsa_dir.path(), "ai:dsa-cov").is_file());
    assert!(agent_mldsa87_priv_path(dsa_dir.path(), "ai:dsa-cov").is_file());
    let loaded_dsa = mldsa_load("ai:dsa-cov", dsa_dir.path()).expect("load mldsa87");
    assert_eq!(loaded_dsa.public_bytes(), dsa_kp.public_bytes());
    assert_eq!(
        mldsa_load_public("ai:dsa-cov", dsa_dir.path()).expect("load pub"),
        dsa_kp.public_bytes()
    );
    mldsa_save_pub("ai:dsa-pub-only", dsa_kp.public_bytes(), dsa_dir.path()).expect("save pub");
    let loaded_pub_only = mldsa_load("ai:dsa-pub-only", dsa_dir.path()).expect("load pub only");
    assert!(!loaded_pub_only.can_sign());
    assert!(mldsa_load("ai:missing-dsa", dsa_dir.path()).is_err());
    assert!(mldsa_load_public("ai:missing-dsa", dsa_dir.path()).is_err());
    assert!(mldsa_save(&pub_only, dsa_dir.path()).is_err());
    assert!(mldsa_save_pub("ai:bad-pub", &[1u8; 8], dsa_dir.path()).is_err());
}

#[test]
fn mlkem_keypair_cache_hits_selective_loads_and_invalidation() {
    let dir = private_0700_tempdir();
    let agent = "ai:cache-h6";
    let store = FileKemKeyStore::new(dir.path());
    let (pub_path, priv_path) = mlkem_key_paths(agent, dir.path());

    // Mint keypair on disk, then evict so we observe cold miss -> warm cache hit.
    let kp1 = store.get_or_create_keypair(agent).expect("mint kp1");
    evict_cached_mlkem_keypair(agent, dir.path());

    // 1. Encrypt-only path loads ONLY .pub (0 .priv disk reads), then hits cache.
    let priv_before = mlkem_keypair::MLKEM_PRIV_DISK_LOADS.with(std::cell::Cell::get);
    let pub_before = mlkem_keypair::MLKEM_PUB_DISK_LOADS.with(std::cell::Cell::get);
    let ct1 = seal_content_v3_with_store("payload-1", agent, "mem-1", &store).expect("seal 1");
    let pub_after_first = mlkem_keypair::MLKEM_PUB_DISK_LOADS.with(std::cell::Cell::get);
    let priv_after_seal = mlkem_keypair::MLKEM_PRIV_DISK_LOADS.with(std::cell::Cell::get);
    assert_eq!(
        pub_after_first,
        pub_before + 1,
        "cold seal must load .pub once"
    );
    assert_eq!(
        priv_after_seal, priv_before,
        "encrypt-only path must NOT read .priv bytes from disk"
    );

    // Second encrypt hits .pub cache (0 additional .pub or .priv disk reads).
    let ct2 = seal_content_v3_with_store("payload-2", agent, "mem-2", &store).expect("seal 2");
    assert_eq!(
        mlkem_keypair::MLKEM_PUB_DISK_LOADS.with(std::cell::Cell::get),
        pub_after_first,
        "warm seal must hit .pub cache"
    );
    assert_eq!(
        mlkem_keypair::MLKEM_PRIV_DISK_LOADS.with(std::cell::Cell::get),
        priv_before
    );

    // 2. Decrypt-only path loads ONLY .priv (0 .pub disk reads), then hits cache.
    evict_cached_mlkem_keypair(agent, dir.path());
    let pub_before_dec = mlkem_keypair::MLKEM_PUB_DISK_LOADS.with(std::cell::Cell::get);
    let priv_before_dec = mlkem_keypair::MLKEM_PRIV_DISK_LOADS.with(std::cell::Cell::get);
    assert_eq!(
        open_content_v3_in(&ct1, agent, "mem-1", dir.path()).expect("open 1"),
        "payload-1"
    );
    let priv_after_first_dec = mlkem_keypair::MLKEM_PRIV_DISK_LOADS.with(std::cell::Cell::get);
    assert_eq!(
        priv_after_first_dec,
        priv_before_dec + 1,
        "cold decrypt must load .priv once"
    );
    assert_eq!(
        mlkem_keypair::MLKEM_PUB_DISK_LOADS.with(std::cell::Cell::get),
        pub_before_dec,
        "decrypt-only path must NOT touch .pub"
    );
    // Warm decrypt hits .priv cache (0 additional disk reads).
    assert_eq!(
        open_content_v3_in(&ct2, agent, "mem-2", dir.path()).expect("open 2"),
        "payload-2"
    );
    assert_eq!(
        mlkem_keypair::MLKEM_PRIV_DISK_LOADS.with(std::cell::Cell::get),
        priv_after_first_dec,
        "warm decrypt must hit .priv cache"
    );

    // Even if .pub is deleted on disk, decrypt-only path still succeeds!
    std::fs::remove_file(&pub_path).expect("remove pub");
    assert_eq!(
        open_content_v3_in(&ct1, agent, "mem-1", dir.path()).expect("open without pub"),
        "payload-1"
    );

    // 3. Key rotation (atomic rename changes inode/mtime) invalidates cache immediately!
    let kp2 = MlKemKeypair::generate(agent).expect("generate rotated kp2");
    assert_ne!(kp1.public, kp2.public);
    let _ = crate::identity::keypair::write_with_mode_durable(
        &priv_path,
        kp2.secret.as_bytes(),
        0o600,
        "rotated priv",
    )
    .expect("write rotated priv");
    let _ = crate::identity::keypair::write_with_mode_durable(
        &pub_path,
        kp2.public.as_bytes(),
        0o644,
        "rotated pub",
    )
    .expect("write rotated pub");
    let loaded_after_rot = load_mlkem_keypair_in(agent, dir.path())
        .expect("load rotated")
        .expect("present");
    assert_eq!(
        loaded_after_rot.public, kp2.public,
        "inode/mtime change must invalidate cache and reload rotated keypair"
    );
    // Old ciphertext under kp1 now fails closed against rotated kp2.
    assert!(open_content_v3_in(&ct1, agent, "mem-1", dir.path()).is_err());
    let ct3 = seal_content_v3_with_store("payload-3", agent, "mem-3", &store).expect("seal 3");
    assert_eq!(
        open_content_v3_in(&ct3, agent, "mem-3", dir.path()).expect("open 3"),
        "payload-3"
    );

    // 4. Permission loosening (0o644 on .priv) invalidates cache & fails closed immediately.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&priv_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
        assert!(
            load_mlkem_secret_key_in(agent, dir.path()).is_err(),
            "lax 0644 mode must invalidate cache and fail closed"
        );
        assert!(
            load_mlkem_public_key_in(agent, dir.path()).is_err(),
            "lax 0644 mode on .priv must also fail closed on encrypt path"
        );
        std::fs::set_permissions(&priv_path, std::fs::Permissions::from_mode(0o600))
            .expect("restore 0600");
        assert!(load_mlkem_secret_key_in(agent, dir.path()).is_ok());
    }

    // 5. Deleting .priv invalidates cache and returns Ok(None) / KeyAbsent.
    std::fs::remove_file(&priv_path).expect("delete priv");
    assert!(
        load_mlkem_secret_key_in(agent, dir.path())
            .expect("absent priv")
            .is_none()
    );
    assert!(
        load_mlkem_public_key_in(agent, dir.path())
            .expect("absent priv invalidates pub")
            .is_none()
    );
    assert!(
        key_absent(&open_content_v3_in(&ct3, agent, "mem-3", dir.path()).unwrap_err()).is_some()
    );
}

#[test]
fn seal_preflight_bound_single_pass_v3_eliminates_double_load() {
    let dir = private_0700_tempdir();
    let agent = "ai:preflight-v3";

    // Empty content -> Disabled; empty agent_id -> fail-closed error.
    assert!(matches!(
        super::seal::seal_preflight_v3_in("", agent, dir.path()).expect("empty content"),
        SealPreflight::Disabled
    ));
    assert!(super::seal::seal_preflight_v3_in("hello-v3", "", dir.path()).is_err());

    // Cold agent -> WouldMint, then mint via FileKemKeyStore.
    let pre1 = super::seal::seal_preflight_v3_in("hello-v3", agent, dir.path()).expect("cold");
    assert!(pre1.would_mint());
    let store = FileKemKeyStore::new(dir.path());
    let sealed1 =
        seal_content_v3_with_store("hello-v3", agent, "mem-p1", &store).expect("seal cold");
    assert_eq!(sealed1[0], ENVELOPE_V3_VERSION);

    // Warm agent -> ReadyV3 with zero extra disk loads across preflight + seal.
    let priv_before = mlkem_keypair::MLKEM_PRIV_DISK_LOADS.with(std::cell::Cell::get);
    let pub_before = mlkem_keypair::MLKEM_PUB_DISK_LOADS.with(std::cell::Cell::get);
    let pre2 = super::seal::seal_preflight_v3_in("hello-v3-warm", agent, dir.path()).expect("warm");
    assert!(matches!(pre2, SealPreflight::ReadyV3(_)));
    // Empty memory_id fails closed even on ReadyV3.
    assert!(seal_content_with_preflight(pre2.clone(), "hello-v3-warm", agent, "").is_err());
    let (sealed2, placeholder2) =
        seal_content_with_preflight(pre2, "hello-v3-warm", agent, "mem-p2")
            .expect("seal warm")
            .expect("some");
    assert_eq!(placeholder2, "");
    assert_eq!(
        mlkem_keypair::MLKEM_PRIV_DISK_LOADS.with(std::cell::Cell::get),
        priv_before
    );
    assert_eq!(
        mlkem_keypair::MLKEM_PUB_DISK_LOADS.with(std::cell::Cell::get),
        pub_before
    );
    assert_eq!(
        open_content_v3_in(&sealed2, agent, "mem-p2", dir.path()).expect("open warm"),
        "hello-v3-warm"
    );
}
