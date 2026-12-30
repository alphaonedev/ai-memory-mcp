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
