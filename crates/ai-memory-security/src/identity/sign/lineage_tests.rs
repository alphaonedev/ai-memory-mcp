// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! RFC 8949 key-order and lineage-succession signing unit tests.

use super::test_fixtures::*;
use super::*;
use crate::identity::keypair;
use ed25519_dalek::Verifier;

/// Byte offset of a text-string KEY's canonical CBOR encoding
/// (`0x60+len` head byte ∥ UTF-8 name) inside `bytes`. Matching the
/// length-prefixed head — not the bare name — means a key like `id`
/// cannot spuriously match the `_id` tail of a longer key or a value.
fn enc_key_pos(bytes: &[u8], name: &str) -> usize {
    assert!(name.len() < 24, "test keys must be short-form CBOR strings");
    let mut needle = Vec::with_capacity(name.len() + 1);
    needle.push(0x60 | (name.len() as u8));
    needle.extend_from_slice(name.as_bytes());
    bytes
        .windows(needle.len())
        .position(|w| w == needle.as_slice())
        .unwrap_or_else(|| panic!("key {name} not found in encoding"))
}

/// Assert every key appears exactly in the given RFC-8949 canonical
/// order (length-first, then bytewise over the encoded keys).
fn assert_canonical_order(bytes: &[u8], order: &[&str]) {
    let positions: Vec<usize> = order.iter().map(|k| enc_key_pos(bytes, k)).collect();
    assert!(
        positions.windows(2).all(|w| w[0] < w[1]),
        "keys must be in RFC-8949 canonical order {order:?}; got byte positions {positions:?}"
    );
}

/// #1917 — canonical_cbor_signal must emit keys in TRUE RFC 8949
/// §4.2.1 canonical order (length-first, then bytewise over the ENCODED
/// keys) via `canonical_cbor_map`, NOT the old `BTreeMap<&str>`
/// string-lexicographic order.
#[test]
fn canonical_cbor_signal_uses_rfc8949_key_order() {
    let body = [0x11u8; 32];
    let bytes = canonical_cbor_signal(&signal_fixture(&body)).expect("encode");
    // 11 entries (0xAB — 10 payload fields + the #3204 `_dst` tag), first
    // key the 2-char `id` (0x62 'i' 'd'); the 4-char tag key sorts second.
    assert_eq!(
        &bytes[0..4],
        &[0xAB, 0x62, b'i', b'd'],
        "canonical map must open with 11 entries and the shortest key `id`"
    );
    assert_canonical_order(
        &bytes,
        &[
            "id",
            "_dst",
            "subject",
            "to_agent",
            "namespace",
            "created_at",
            "from_agent",
            "body_sha256",
            "in_reply_to",
            "signal_type",
            "correlation_id",
        ],
    );
    // The length-inversion the old BTreeMap ordering got wrong:
    // lexicographic put `body_sha256` before `created_at` ('b' < 'c'),
    // but canonical orders the shorter `created_at` first.
    assert!(
        enc_key_pos(&bytes, "created_at") < enc_key_pos(&bytes, "body_sha256"),
        "shorter key `created_at` must precede longer `body_sha256`"
    );
}

/// #1917 — canonical_cbor_transition canonical key order.
#[test]
fn canonical_cbor_transition_uses_rfc8949_key_order() {
    let t = SignableTransition {
        action_id: "act-001",
        namespace: "team/alpha",
        from_state: "pending",
        to_state: "claimed",
        claimed_by: Some("ai:worker"),
        nonce: &[0xAB, 0xCD, 0xEF],
        created_at: 1_700_000_000,
    };
    let bytes = canonical_cbor_transition(&t).expect("encode");
    // 8 entries (0xA8): 7 payload fields + the #3616 `_dst` tag.
    assert_eq!(
        &bytes[0..3],
        &[0xA8, 0x64, b'_'],
        "canonical map must open with 8 entries and the shortest key `_dst`"
    );
    assert_canonical_order(
        &bytes,
        &[
            "_dst",
            "nonce",
            "to_state",
            "action_id",
            "namespace",
            "claimed_by",
            "created_at",
            "from_state",
        ],
    );
    // Length-inversion: lexicographic put `action_id` before `to_state`
    // ('a' < 't'); canonical orders the shorter `to_state` first.
    assert!(
        enc_key_pos(&bytes, "to_state") < enc_key_pos(&bytes, "action_id"),
        "shorter key `to_state` must precede longer `action_id`"
    );
}

/// #1917 — canonical_cbor_checkpoint_resolution canonical key order.
#[test]
fn canonical_cbor_checkpoint_resolution_uses_rfc8949_key_order() {
    let bytes = canonical_cbor_checkpoint_resolution(&resolution_fixture()).expect("encode");
    // 7 entries (0xA7 — 6 payload fields + the #3204 `_dst` tag), first
    // key the 4-char tag (0x64 '_' …), then the 5-char `state`.
    assert_eq!(
        &bytes[0..3],
        &[0xA7, 0x64, b'_'],
        "canonical map must open with 7 entries and the shortest key `_dst`"
    );
    assert_canonical_order(
        &bytes,
        &[
            "_dst",
            "state",
            "namespace",
            "resolution",
            "resolved_at",
            "resolved_by",
            "checkpoint_id",
        ],
    );
    // Length-inversion: lexicographic put `checkpoint_id` before `state`
    // ('c' < 's'); canonical orders the shorter `state` first.
    assert!(
        enc_key_pos(&bytes, "state") < enc_key_pos(&bytes, "checkpoint_id"),
        "shorter key `state` must precede longer `checkpoint_id`"
    );
}

/// #1917 + #10830 (`S3-P2-1`) — canonical_cbor_epoch canonical key order with `_dst` v2.
#[test]
fn canonical_cbor_epoch_uses_rfc8949_key_order() {
    let content = [0x22u8; 32];
    let bytes = canonical_cbor_epoch(&epoch_fixture(&content)).expect("encode");
    // 7 entries (0xA7), first key the 4-char `_dst` (0x64 '_' …).
    assert_eq!(
        &bytes[0..3],
        &[0xA7, 0x64, b'_'],
        "canonical map must open with 7 entries and the shortest key `_dst`"
    );
    assert_canonical_order(
        &bytes,
        &[
            "_dst",
            "epoch_seq",
            "created_at",
            "policy_seq",
            "content_sha256",
            "prior_epoch_id",
            "policy_digest_hex",
        ],
    );
    // Length-inversion: lexicographic put `content_sha256` before
    // `created_at` ('con' < 'cre'); canonical orders the shorter
    // `created_at` first.
    assert!(
        enc_key_pos(&bytes, "created_at") < enc_key_pos(&bytes, "content_sha256"),
        "shorter key `created_at` must precede longer `content_sha256`"
    );
}

/// #1917 — canonical_cbor_routine_freeze canonical key order.
#[test]
fn canonical_cbor_routine_freeze_uses_rfc8949_key_order() {
    let template = [0x33u8; 32];
    let parameters = [0x44u8; 32];
    let bytes = canonical_cbor_routine_freeze(&routine_freeze_fixture(&template, &parameters))
        .expect("encode");
    // 7 entries (0xA7): `_dst` sorts before the equal-length `name`.
    assert_eq!(
        &bytes[0..3],
        &[0xA7, 0x64, b'_'],
        "canonical map must open with 7 entries and the first key `_dst`"
    );
    assert_canonical_order(
        &bytes,
        &[
            "_dst",
            "name",
            "frozen_at",
            "namespace",
            "routine_id",
            "template_sha256",
            "parameters_sha256",
        ],
    );
    // Length-inversion: lexicographic put `frozen_at` before `name`
    // ('f' < 'n'); canonical orders the shorter `name` first.
    assert!(
        enc_key_pos(&bytes, "name") < enc_key_pos(&bytes, "frozen_at"),
        "shorter key `name` must precede longer `frozen_at`"
    );
}

/// #1917 — canonical_cbor_succession canonical key order.
#[test]
fn canonical_cbor_succession_uses_rfc8949_key_order() {
    let prev = [0x55u8; 32];
    let bytes = canonical_cbor_succession(&succession_fixture(&prev)).expect("encode");
    // 8 entries (0xA8), first key the 5-char `epoch` (0x65 'e' …).
    assert_eq!(
        &bytes[0..3],
        &[0xA8, 0x65, b'e'],
        "canonical map must open with 8 entries and the shortest key `epoch`"
    );
    assert_canonical_order(
        &bytes,
        &[
            "epoch",
            "reason",
            "agent_id",
            "not_before",
            "recovery_pubkey",
            "prev_record_hash",
            "successor_pubkey",
            "predecessor_pubkey",
        ],
    );
    // Length-inversion: lexicographic put `agent_id` before `reason`
    // ('a' < 'r'); canonical orders the shorter `reason` first.
    assert!(
        enc_key_pos(&bytes, "reason") < enc_key_pos(&bytes, "agent_id"),
        "shorter key `reason` must precede longer `agent_id`"
    );
}

fn succession_fixture<'a>(prev_hash: &'a [u8; 32]) -> SignableSuccession<'a> {
    SignableSuccession {
        agent_id: "ai:planner",
        epoch: 1,
        reason: "rotation",
        predecessor_pubkey: "predKeyB64",
        successor_pubkey: "succKeyB64",
        recovery_pubkey: Some("recKeyB64"),
        not_before: "2026-06-30T00:00:00+00:00",
        prev_record_hash: prev_hash,
        custody_class: crate::identity::lineage::CUSTODY_CLASS_SOFTWARE_FILE,
        suspected_compromise_from_seq: None,
        guardian_set_id: None,
        recovery_threshold: None,
    }
}

#[test]
fn canonical_cbor_succession_is_deterministic() {
    // Three distinct permutations of the SignableSuccession literal
    // must collapse to identical bytes (BTreeMap key-sort at encode
    // time) — the round-trip precondition for Ed25519 across hosts.
    let prev = body_hash_fixture(0x50);
    let agent_id = "ai:planner";
    let epoch = 3_u64;
    let reason = "rotation";
    let predecessor_pubkey = "pk-old";
    let successor_pubkey = "pk-new";
    let recovery_pubkey = Some("pk-rec");
    let not_before = "2026-06-30T00:00:00+00:00";
    let custody_class = crate::identity::lineage::CUSTODY_CLASS_SOFTWARE_FILE;
    let suspected_compromise_from_seq = None;

    let perm1 = SignableSuccession {
        agent_id,
        epoch,
        reason,
        predecessor_pubkey,
        successor_pubkey,
        recovery_pubkey,
        not_before,
        prev_record_hash: &prev,
        custody_class,
        suspected_compromise_from_seq,
        guardian_set_id: None,
        recovery_threshold: None,
    };
    let perm2 = SignableSuccession {
        prev_record_hash: &prev,
        not_before,
        recovery_pubkey,
        successor_pubkey,
        predecessor_pubkey,
        reason,
        epoch,
        agent_id,
        custody_class,
        suspected_compromise_from_seq,
        guardian_set_id: None,
        recovery_threshold: None,
    };
    let perm3 = SignableSuccession {
        reason,
        agent_id,
        successor_pubkey,
        epoch,
        not_before,
        predecessor_pubkey,
        prev_record_hash: &prev,
        recovery_pubkey,
        custody_class,
        suspected_compromise_from_seq,
        guardian_set_id: None,
        recovery_threshold: None,
    };

    let b1 = canonical_cbor_succession(&perm1).expect("encode perm1");
    let b2 = canonical_cbor_succession(&perm2).expect("encode perm2");
    let b3 = canonical_cbor_succession(&perm3).expect("encode perm3");
    assert_eq!(b1, b2);
    assert_eq!(b2, b3);
    assert_eq!(b1, canonical_cbor_succession(&perm1).expect("re-encode"));
}

#[test]
fn canonical_cbor_succession_differs_on_field_change() {
    let prev = body_hash_fixture(0x51);
    let base = succession_fixture(&prev);
    // Epoch is bound — a signature minted for epoch 1 cannot be
    // replayed as epoch 2 (anti-reorder).
    let altered_epoch = SignableSuccession {
        epoch: 2,
        ..base.clone()
    };
    let a = canonical_cbor_succession(&base).expect("encode base");
    let b = canonical_cbor_succession(&altered_epoch).expect("encode altered epoch");
    assert_ne!(a, b, "different epoch must produce different bytes");

    // The successor key is bound — the whole point of the record.
    let altered_succ = SignableSuccession {
        successor_pubkey: "pk-attacker",
        ..base.clone()
    };
    let c = canonical_cbor_succession(&altered_succ).expect("encode altered successor");
    assert_ne!(a, c, "different successor must produce different bytes");

    // The reason is bound — a rotation signature cannot be replayed
    // as a recovery record.
    let altered_reason = SignableSuccession {
        reason: "recovery",
        ..base.clone()
    };
    let d = canonical_cbor_succession(&altered_reason).expect("encode altered reason");
    assert_ne!(a, d, "different reason must produce different bytes");
}

#[test]
fn canonical_cbor_succession_additive_fields_are_backcompat_and_bound() {
    // v1.0.0 #1949 — the software-file default + no revocation is
    // OMITTED so legacy v76 bytes are byte-identical; a non-default
    // custody class OR a committed revocation sequence changes the
    // bytes (they are cryptographically bound inside the signature).
    let prev = body_hash_fixture(0x60);
    let base = succession_fixture(&prev); // software-file, no seq
    let base_bytes = canonical_cbor_succession(&base).expect("encode base");

    // Explicit software-file + None must equal the omitted default.
    let explicit_default = SignableSuccession {
        custody_class: crate::identity::lineage::CUSTODY_CLASS_SOFTWARE_FILE,
        suspected_compromise_from_seq: None,
        ..base.clone()
    };
    assert_eq!(
        base_bytes,
        canonical_cbor_succession(&explicit_default).expect("encode"),
        "software-file default must be omitted (legacy byte-compat)"
    );

    // A reserved custody class is committed → different bytes.
    let tpm = SignableSuccession {
        custody_class: crate::identity::lineage::CUSTODY_CLASS_TPM2,
        ..base.clone()
    };
    assert_ne!(
        base_bytes,
        canonical_cbor_succession(&tpm).expect("encode"),
        "a non-default custody class must be committed (bound)"
    );

    // A revocation sequence is committed → different bytes.
    let revoked = SignableSuccession {
        suspected_compromise_from_seq: Some(1),
        ..base.clone()
    };
    assert_ne!(
        base_bytes,
        canonical_cbor_succession(&revoked).expect("encode"),
        "a committed revocation sequence must change the bytes"
    );
}

#[test]
fn canonical_cbor_succession_handles_no_recovery_key() {
    let prev = body_hash_fixture(0x52);
    let s = SignableSuccession {
        recovery_pubkey: None,
        ..succession_fixture(&prev)
    };
    let bytes = canonical_cbor_succession(&s).expect("encode");
    assert!(!bytes.is_empty());
    assert_eq!(bytes, canonical_cbor_succession(&s).expect("re-encode"));
    // None vs Some must differ — the recovery commitment is signed.
    let with_rec = succession_fixture(&prev);
    assert_ne!(
        bytes,
        canonical_cbor_succession(&with_rec).expect("encode with recovery")
    );
}

#[test]
fn sign_succession_signs_domain_tagged_bytes() {
    // The signature must verify over LINEAGE_DOMAIN || canonical and
    // must NOT verify over the bare canonical bytes — the explicit
    // domain tag is the load-bearing cross-protocol separator.
    let kp = keypair::generate("ai:planner").expect("generate");
    let prev = body_hash_fixture(0x53);
    let s = succession_fixture(&prev);
    let sig_bytes = sign_succession(&kp, &s).expect("sign");
    assert_eq!(sig_bytes.len(), 64, "Ed25519 signatures are 64 bytes");

    let body = canonical_cbor_succession(&s).expect("encode");
    let tagged = lineage_signing_input(&body);
    assert!(tagged.starts_with(LINEAGE_DOMAIN));
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    kp.public.verify(&tagged, &sig).expect("verify tagged");
    assert!(
        kp.public.verify(&body, &sig).is_err(),
        "signature must NOT verify over the bare (untagged) canonical bytes"
    );
}

#[test]
fn sign_succession_refuses_public_only_keypair() {
    let kp = keypair::generate("ai:planner").unwrap();
    let pub_only = AgentKeypair {
        agent_id: "ai:planner".to_string(),
        public: kp.public,
        private: None,
    };
    let prev = body_hash_fixture(0x54);
    let err = sign_succession(&pub_only, &succession_fixture(&prev)).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("no private key"), "got: {msg}");
}

#[test]
fn sign_succession_does_not_verify_against_other_pub() {
    // Cross-key non-replayability — a succession signed by Alice's
    // key must not verify under Bob's (the forged-succession core).
    let alice = keypair::generate("alice").unwrap();
    let bob = keypair::generate("bob").unwrap();
    let prev = body_hash_fixture(0x55);
    let s = succession_fixture(&prev);
    let sig_bytes = sign_succession(&alice, &s).unwrap();
    let tagged = lineage_signing_input(&canonical_cbor_succession(&s).unwrap());
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    assert!(bob.public.verify(&tagged, &sig).is_err());
}

#[test]
fn lineage_domain_is_nul_terminated_and_versioned() {
    // Pins the CID_DOMAIN / CAUSE_PREIMAGE_DOMAIN convention: a
    // versioned, NUL-terminated prefix (an unterminated prefix would
    // be ambiguous against an agent_id sharing the leading bytes).
    assert_eq!(LINEAGE_DOMAIN.last(), Some(&0u8));
    assert!(
        std::str::from_utf8(&LINEAGE_DOMAIN[..LINEAGE_DOMAIN.len() - 1])
            .expect("prefix is ASCII")
            .contains("-v1"),
        "domain must carry an explicit version"
    );
}
