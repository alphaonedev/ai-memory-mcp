// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `crate::encryption` extracted from `src/encryption/mod.rs`
//! so every module stays within the 1,000-LOC ceiling. The `#8316`/`#8950`,
//! env-helper (`#3523`), `#9730`, `#8278`, and `#8315` docs-census tests stay
//! anchored in `src/encryption/mod.rs`.

use super::*;
use crate::encryption::envelope::{derive_aead_key, envelope_aad};
use crate::encryption::keypair::keypair_cache;
use anyhow::anyhow;
use std::path::{Path, PathBuf};

/// Clear the process-wide keypair cache to model a daemon restart:
/// the in-memory cache is gone and only the on-disk keys remain.
pub(super) fn clear_keypair_cache() {
    keypair_cache().lock().expect("cache lock").clear();
}

#[test]
fn decrypt_survives_keypair_cache_clear_via_disk_persistence() {
    // #228 Part 1 — the per-agent X25519 keypair persists to disk, so
    // clearing the cache (a modeled restart) still decrypts rows
    // encrypted before the restart. Without persistence the cleared
    // cache would mint a fresh key and every prior ciphertext would be
    // permanently undecryptable.
    let dir = secure_tmp_key_dir();
    let agent = "persist-restart-agent";
    let kp1 = get_or_create_keypair_in(agent, dir.path()).expect("generate + persist");
    let env = encrypt("survives a restart", &kp1.public).expect("encrypt");

    clear_keypair_cache(); // modeled restart — cache gone

    let kp2 = get_or_create_keypair_in(agent, dir.path()).expect("load from disk");
    assert!(
        kp1.secret.to_bytes() == kp2.secret.to_bytes(),
        "#228: the keypair MUST round-trip from disk after a cache clear"
    );
    let recovered = decrypt(&env, &kp2.secret).expect("decrypt after restart");
    assert_eq!(recovered, "survives a restart");
}

#[cfg(unix)]
#[test]
fn keypair_disk_load_refuses_world_readable_private_key() {
    // #228 Part 1 — load-time mode-bit enforcement (Unix): a loosened
    // `.x25519.priv` is refused, not silently used (mirrors the
    // Ed25519 keystore's S4-LOW1 guard).
    use std::os::unix::fs::PermissionsExt;
    let dir = secure_tmp_key_dir();
    let agent = "lax-mode-agent";
    let _kp = get_or_create_keypair_in(agent, dir.path()).expect("persist");
    clear_keypair_cache();
    let priv_path = dir.path().join(format!("{agent}{X25519_PRIV_SUFFIX}"));
    std::fs::set_permissions(&priv_path, std::fs::Permissions::from_mode(0o644))
        .expect("loosen priv mode");
    let err = get_or_create_keypair_in(agent, dir.path())
        .expect_err("a world-readable .priv must be refused");
    assert!(
        format!("{err}").contains("insecure mode"),
        "unexpected error: {err}"
    );
}

#[test]
fn keypair_round_trip_returns_same_secret() {
    // Cache-hit path: second call returns the same secret material.
    let agent = "test-agent-roundtrip";
    let a = get_or_create_keypair(agent).expect("first generate");
    let b = get_or_create_keypair(agent).expect("second fetch");
    assert_eq!(a.public.as_bytes(), b.public.as_bytes());
    assert!(
        a.secret.to_bytes() == b.secret.to_bytes(),
        "the cached keypair keeps the same secret"
    );
}

#[test]
fn keypair_distinct_for_distinct_agents() {
    let a = get_or_create_keypair("agent-a").expect("a");
    let b = get_or_create_keypair("agent-b").expect("b");
    assert_ne!(a.public.as_bytes(), b.public.as_bytes());
}

#[test]
fn agent_encryption_key_fingerprint_absent_then_stable_after_create() {
    let agent = "fingerprint-3344-agent";
    let absent = agent_encryption_key_fingerprint(agent);
    assert!(
        absent.starts_with("absent:"),
        "missing key material fingerprints as absent, got {absent}"
    );
    let _kp = get_or_create_keypair(agent).expect("create");
    let present = agent_encryption_key_fingerprint(agent);
    assert_eq!(present.len(), 32, "sha256[..16] hex is 32 chars");
    assert!(!present.starts_with("absent:"));
    assert_eq!(
        present,
        agent_encryption_key_fingerprint(agent),
        "fingerprint is stable for the same key"
    );
}

#[test]
fn encrypt_decrypt_round_trip_recovers_plaintext() {
    let kp = get_or_create_keypair("roundtrip-agent").expect("keypair");
    let plaintext = "hello world — encryption substrate MVP";
    let env = encrypt(plaintext, &kp.public).expect("encrypt");
    let recovered = decrypt(&env, &kp.secret).expect("decrypt");
    assert_eq!(recovered, plaintext);
}

#[test]
fn envelope_wire_format_round_trips() {
    let kp = get_or_create_keypair("envelope-bytes").expect("kp");
    let env = encrypt("payload bytes", &kp.public).expect("encrypt");
    let bytes = env.to_bytes();
    let parsed = Envelope::from_bytes(&bytes).expect("parse");
    assert_eq!(env.ephemeral_pub, parsed.ephemeral_pub);
    assert_eq!(env.nonce, parsed.nonce);
    assert_eq!(env.ciphertext, parsed.ciphertext);
    // And the round-tripped envelope decrypts.
    let recovered = decrypt(&parsed, &kp.secret).expect("decrypt parsed");
    assert_eq!(recovered, "payload bytes");
}

#[test]
fn envelope_parse_rejects_short_buffer() {
    assert!(Envelope::from_bytes(&[]).is_err());
    assert!(Envelope::from_bytes(&[0x01; 10]).is_err());
}

#[test]
fn envelope_parse_rejects_unknown_version() {
    let mut bad = vec![0xFF];
    bad.extend_from_slice(&[0u8; PUBKEY_LEN + NONCE_LEN + TAG_LEN + 1]);
    assert!(Envelope::from_bytes(&bad).is_err());
}

#[test]
fn decrypt_with_wrong_secret_fails() {
    let kp_alice = get_or_create_keypair("alice-wrong-key").expect("alice");
    let kp_eve = get_or_create_keypair("eve-wrong-key").expect("eve");
    let env = encrypt("secret-for-alice", &kp_alice.public).expect("encrypt");
    // Eve cannot decrypt Alice's payload — AEAD authentication fails.
    assert!(decrypt(&env, &kp_eve.secret).is_err());
}

#[test]
fn decrypt_with_tampered_ciphertext_fails() {
    let kp = get_or_create_keypair("tamper-detect").expect("kp");
    let mut env = encrypt("dont change this", &kp.public).expect("encrypt");
    // Flip a bit in the ciphertext — AEAD authentication catches it.
    env.ciphertext[0] ^= 0x01;
    assert!(decrypt(&env, &kp.secret).is_err());
}

// --- v0.7.0 H3 — HKDF key derivation + AAD header binding ---

#[test]
fn hkdf_derived_key_is_deterministic_and_differs_from_raw_shared_secret() {
    // Same shared secret -> same derived key (decrypt must reproduce
    // the encrypt-side key), but the derived key must NOT equal the
    // raw X25519 output — proving HKDF actually conditions the secret
    // rather than passing it through.
    let alice = get_or_create_keypair("h3-hkdf-alice").expect("alice");
    let bob = get_or_create_keypair("h3-hkdf-bob").expect("bob");
    let shared_a = alice.secret.diffie_hellman(&bob.public);
    let shared_b = bob.secret.diffie_hellman(&alice.public);
    // ECDH symmetry precondition.
    assert!(
        shared_a.as_bytes() == shared_b.as_bytes(),
        "ECDH symmetry: both sides derive the same shared secret"
    );

    let key1 = derive_aead_key(&shared_a);
    let key2 = derive_aead_key(&shared_b);
    assert!(key1 == key2, "HKDF derivation must be deterministic");
    assert_eq!(key1.len(), AEAD_KEY_LEN);
    assert!(
        key1.as_slice() != shared_a.as_bytes(),
        "derived key must not be the raw shared secret (HKDF must transform it)"
    );
}

#[test]
fn envelope_aad_binds_version_and_ephemeral_pub() {
    let pubkey = [7u8; PUBKEY_LEN];
    let aad = envelope_aad(&pubkey);
    assert_eq!(aad.len(), 1 + PUBKEY_LEN);
    assert_eq!(aad[0], ENVELOPE_VERSION, "AAD[0] must pin the version");
    assert_eq!(&aad[1..], &pubkey, "AAD tail must be the ephemeral pubkey");
}

#[test]
fn decrypt_fails_when_ephemeral_pub_swapped() {
    // Swapping the envelope's ephemeral pubkey for another valid one
    // must fail: it both changes the ECDH shared secret AND breaks the
    // AAD binding. No silent plaintext recovery.
    let kp = get_or_create_keypair("h3-aad-swap").expect("kp");
    let mut env = encrypt("aad-bound payload", &kp.public).expect("encrypt");
    let other = get_or_create_keypair("h3-aad-swap-other").expect("other");
    env.ephemeral_pub = other.public.to_bytes();
    assert!(
        decrypt(&env, &kp.secret).is_err(),
        "a swapped ephemeral pubkey must fail AEAD authentication"
    );
}

#[test]
fn envelope_version_is_the_hkdf_aad_scheme() {
    // Pin the scheme marker so an accidental revert to the raw-DH MVP
    // (0x01) is caught: the on-the-wire version byte must be 0x02.
    let kp = get_or_create_keypair("h3-version-pin").expect("kp");
    let env = encrypt("scheme marker", &kp.public).expect("encrypt");
    assert_eq!(ENVELOPE_VERSION, 0x02);
    assert_eq!(env.to_bytes()[0], 0x02, "wire version byte must be 0x02");
}

#[test]
fn open_content_round_trips_via_process_test_key() {
    // #228 Commit B — open_content recovers the plaintext from an
    // envelope sealed to the agent's per-process test keypair.
    // open_content resolves the agent key through
    // `get_or_create_keypair`, which in cfg(test) reads the
    // process-wide ephemeral test key dir. To stay hermetic we:
    //   1. populate the cache for the agent (first call mints+caches),
    //   2. build the envelope with THAT keypair's public key,
    //   3. assert open_content(bytes, agent) recovers the plaintext.
    let agent = "open-content-roundtrip-agent";
    let kp = get_or_create_keypair(agent).expect("seed keypair");
    let plaintext = "round-trip via open_content — #228 Commit B";
    let env = encrypt(plaintext, &kp.public).expect("encrypt");
    let bytes = env.to_bytes();
    let recovered = open_content(&bytes, agent).expect("open_content");
    assert_eq!(recovered, plaintext);
}

// --- #1956 [R56] — per-record DEK envelope + crypto-erase ---

#[test]
fn per_record_envelope_round_trips_via_open_content() {
    // #1956 — a 0x03 per-record envelope decrypts back to the plaintext
    // via the agent master KEK (open_content dispatches on the version byte).
    let agent = "r56-per-record-roundtrip";
    let kp = get_or_create_keypair(agent).expect("keypair");
    let plaintext = "per-record DEK sealed content — #1956";
    let sealed = seal_content_per_record(plaintext, &kp.public).expect("seal");
    assert_eq!(
        sealed[0], RECORD_ENVELOPE_VERSION,
        "must be a 0x03 envelope"
    );
    assert!(envelope_is_crypto_erasable(&sealed));
    let recovered = open_content(&sealed, agent).expect("open");
    assert_eq!(recovered, plaintext);
}

#[test]
fn crypto_erase_makes_per_record_ciphertext_unrecoverable() {
    // #1956 CORE PROPERTY — destroying the wrapped DEK (rewriting the
    // envelope to the 0x04 marker) makes the prior ciphertext permanently
    // unrecoverable, even with the correct agent master KEK in hand.
    let agent = "r56-crypto-erase";
    let kp = get_or_create_keypair(agent).expect("keypair");
    let sealed = seal_content_per_record("secret to be shredded", &kp.public).expect("seal");
    // Pre-erase: readable.
    assert!(open_content(&sealed, agent).is_ok());
    // Erase: overwrite with the destroy marker.
    let erased = crypto_erase_marker();
    assert!(envelope_is_erased(&erased));
    assert!(!envelope_is_crypto_erasable(&erased));
    // Post-erase: fail-closed, unrecoverable — even the KEK holder cannot read it.
    let err = open_content(&erased, agent).expect_err("erased envelope must not open");
    assert!(
        format!("{err}").contains("crypto-erased"),
        "unexpected error: {err}"
    );
}

#[test]
fn legacy_v2_envelope_is_not_crypto_erasable_but_still_readable() {
    // #1956 HONEST-LIMIT — a legacy 0x02 per-agent envelope has NO
    // per-record key to destroy, so it is NOT crypto-erasable; it stays
    // readable (open_content routes it through the legacy path).
    let agent = "r56-legacy-v2";
    let kp = get_or_create_keypair(agent).expect("keypair");
    let legacy = encrypt("legacy per-agent sealed", &kp.public)
        .expect("encrypt")
        .to_bytes();
    assert_eq!(legacy[0], ENVELOPE_VERSION);
    assert!(
        !envelope_is_crypto_erasable(&legacy),
        "0x02 legacy rows are NOT per-record crypto-erasable"
    );
    let recovered = open_content(&legacy, agent).expect("legacy still opens");
    assert_eq!(recovered, "legacy per-agent sealed");
}

#[test]
fn crypto_erasable_predicate_rejects_empty_and_erased() {
    assert!(!envelope_is_crypto_erasable(&[]));
    assert!(!envelope_is_crypto_erasable(&crypto_erase_marker()));
    assert!(!envelope_is_erased(&[]));
}

// ----- #3718 — a read never mints ---------------------------------

pub(super) fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .expect("list")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// `load_keypair_in` is read-only: a missing key is `Ok(None)` and the
/// directory stays empty; the seal path mints once and the read-only
/// path then finds it.
#[test]
fn load_keypair_in_never_mints_3718() {
    let dir = secure_tmp_key_dir();
    let agent = format!("unit-3718-load-{}", uuid::Uuid::new_v4().simple());
    assert!(
        load_keypair_in(&agent, dir.path())
            .expect("read-only")
            .is_none()
    );
    assert!(
        names(dir.path()).is_empty(),
        "a read-only lookup wrote nothing"
    );
    let minted = get_or_create_keypair_in(&agent, dir.path()).expect("seal path mints once");
    assert_eq!(names(dir.path()).len(), 2, "pub + priv");
    let found = load_keypair_in(&agent, dir.path())
        .expect("read-only")
        .expect("now present");
    assert_eq!(found.public.as_bytes(), minted.public.as_bytes());
    // Evicting the cache sends the next lookup to disk — still no mint.
    evict_cached_keypair(&agent);
    std::fs::remove_file(dir.path().join(format!("{agent}{X25519_PRIV_SUFFIX}")))
        .expect("delete priv");
    assert!(
        load_keypair_in(&agent, dir.path())
            .expect("read-only")
            .is_none()
    );
    assert_eq!(
        names(dir.path()),
        vec![format!("{agent}{X25519_PUB_SUFFIX}")]
    );
}

/// `KeyAbsent` renders the class to a caller and the path only in the
/// operator line; `read_failure_detail` never says "decrypt failed" for
/// it.
#[test]
fn key_absent_renders_class_to_caller_and_path_to_operator_3718() {
    let absent = KeyAbsent {
        agent_id: "unit-3718-agent".to_string(),
        expected_path: PathBuf::from("/keys/unit-3718-agent.x25519.priv"),
    };
    let caller = absent.to_string();
    assert!(caller.contains(KeyAbsent::CLASS) && caller.contains("unit-3718-agent"));
    assert!(caller.contains(ISSUE_TAG));
    assert!(
        !caller.contains("/keys/"),
        "no path to the caller: {caller}"
    );
    let op = absent.operator_line();
    assert!(op.contains("/keys/unit-3718-agent.x25519.priv") && op.contains("NOTHING was minted"));
    let err = anyhow::Error::new(absent.clone());
    assert_eq!(key_absent(&err), Some(&absent));
    let detail = read_failure_detail(&err);
    assert!(detail.starts_with(KeyAbsent::CLASS) && !detail.contains("decrypt failed"));
    let aead = anyhow!("per-record content decrypt failed (authentication): aead::Error");
    assert!(read_failure_detail(&aead).starts_with("decrypt failed: "));
}

/// The `///` block directly above the first line of `text` that starts
/// with `anchor` (attribute lines skipped), joined with single spaces.
pub(super) fn doc_block_before(text: &str, anchor: &str) -> Option<String> {
    let lines: Vec<&str> = text.lines().collect();
    let at = lines
        .iter()
        .position(|line| line.trim_start().starts_with(anchor))?;
    let mut doc: Vec<&str> = Vec::new();
    for line in lines[..at].iter().rev() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("///") {
            doc.push(rest.trim());
        } else if !trimmed.starts_with("#[") {
            break;
        }
    }
    doc.reverse();
    (!doc.is_empty()).then(|| doc.join(" "))
}
