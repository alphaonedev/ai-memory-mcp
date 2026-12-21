// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::identity::cbor_array::SUITE_ED25519_SHA256;

fn new_suite_key() -> SigningKey {
    SigningKey::from_bytes(&[0x33; 32])
}

fn sample<'a>(head: &'a [u8], ts: &'a str, suite_tag: u64) -> SignableReAnchorV1<'a> {
    SignableReAnchorV1 {
        prior_chain_head_hash: head,
        prior_head_sequence: 4096,
        new_suite_tag: suite_tag,
        anchored_at: ts,
    }
}

#[test]
fn encodes_five_element_domain_tagged_array() {
    let head = [0xAB; 32];
    let enc =
        canonical_cbor_re_anchor_v1(&sample(&head, "2026-07-12T00:00:00Z", SUITE_ED25519_SHA256));
    // 5-element array header 0x85 (0x80 | 5).
    assert_eq!(enc[0], 0x85);
    // Element [0] is the 22-byte domain tag: inline-length text head 0x76.
    assert_eq!(enc[1], 0x76);
    assert_eq!(
        &enc[2..2 + RE_ANCHOR_V1_DOMAIN.len()],
        RE_ANCHOR_V1_DOMAIN.as_bytes()
    );
}

#[test]
fn is_deterministic() {
    let head = [0x01; 32];
    let a =
        canonical_cbor_re_anchor_v1(&sample(&head, "2026-07-12T00:00:00Z", SUITE_ED25519_SHA256));
    let b =
        canonical_cbor_re_anchor_v1(&sample(&head, "2026-07-12T00:00:00Z", SUITE_ED25519_SHA256));
    assert_eq!(
        a, b,
        "re-encode is byte-stable (Ed25519 + R24 precondition)"
    );
}

// -- round-trip: sign then verify -----------------------------------

#[test]
fn sign_then_verify_round_trips() {
    let key = new_suite_key();
    let head = [0xCD; 32];
    let r = sample(&head, "2026-07-12T00:00:00Z", SUITE_ED25519_SHA256);
    let sig = sign_re_anchor(&key, &r);
    verify_re_anchor(&key.verifying_key(), SuiteId::Ed25519Sha256, &r, &sig)
        .expect("clean countersignature verifies");
}

// -- forged reject --------------------------------------------------

#[test]
fn verify_rejects_wrong_key() {
    let key = new_suite_key();
    let attacker = SigningKey::from_bytes(&[0x99; 32]);
    let head = [0xCD; 32];
    let r = sample(&head, "2026-07-12T00:00:00Z", SUITE_ED25519_SHA256);
    // Countersigned by the attacker, verified under the real key → reject.
    let sig = sign_re_anchor(&attacker, &r);
    assert_eq!(
        verify_re_anchor(&key.verifying_key(), SuiteId::Ed25519Sha256, &r, &sig),
        Err(ReAnchorError::SignatureInvalid)
    );
}

#[test]
fn verify_rejects_mutated_field() {
    let key = new_suite_key();
    let head = [0xCD; 32];
    let r = sample(&head, "2026-07-12T00:00:00Z", SUITE_ED25519_SHA256);
    let sig = sign_re_anchor(&key, &r);
    // Same signature, a mutated prior_head_sequence → re-encoded bytes
    // differ → strict verify rejects.
    let mutated = SignableReAnchorV1 {
        prior_head_sequence: 4097,
        ..r
    };
    assert_eq!(
        verify_re_anchor(&key.verifying_key(), SuiteId::Ed25519Sha256, &mutated, &sig),
        Err(ReAnchorError::SignatureInvalid)
    );
}

#[test]
fn verify_rejects_malformed_signature() {
    let key = new_suite_key();
    let head = [0xCD; 32];
    let r = sample(&head, "2026-07-12T00:00:00Z", SUITE_ED25519_SHA256);
    assert_eq!(
        verify_re_anchor(&key.verifying_key(), SuiteId::Ed25519Sha256, &r, &[0u8; 10]),
        Err(ReAnchorError::MalformedSignature)
    );
}

// -- unknown-suite verify-refusal (fail-closed) ---------------------

#[test]
fn verify_fail_closes_on_unknown_suite_before_signature_check() {
    // A record committing an unknown suite tag (999) — even with a
    // perfectly valid countersignature over its own bytes — is REFUSED
    // at the suite cross-check, BEFORE any signature work. The enrolled
    // suite is the sole authority; an unrecognised wire tag is never
    // dispatched onto a guessed verify path (§2.4 anti-`alg`-confusion).
    let key = new_suite_key();
    let head = [0xCD; 32];
    let unknown_tag = 999u64;
    let r = sample(&head, "2026-07-12T00:00:00Z", unknown_tag);
    let sig = sign_re_anchor(&key, &r); // internally valid signature
    assert_eq!(
        verify_re_anchor(&key.verifying_key(), SuiteId::Ed25519Sha256, &r, &sig),
        Err(ReAnchorError::Suite(SuiteError::UnknownTag {
            tag: unknown_tag
        })),
        "unknown suite fail-closes at verify time regardless of a valid signature",
    );
}

// -- structural decode of an unknown suite --------------------------

#[test]
fn decode_succeeds_structurally_for_unknown_suite() {
    // A record minted under a not-yet-known PQ suite must still DECODE
    // (a future suite binds by tag alone). Decode retains the tag
    // verbatim; only VERIFY fail-closes on it.
    let head = [0x5A; 32];
    let unknown_tag = 0xDEAD_BEEFu64;
    let enc = canonical_cbor_re_anchor_v1(&sample(&head, "2099-01-01T00:00:00Z", unknown_tag));
    let decoded = decode_re_anchor_v1(&enc).expect("unknown-suite record decodes structurally");
    assert_eq!(decoded.new_suite_tag, unknown_tag);
    assert_eq!(decoded.prior_chain_head_hash, head.to_vec());
    assert_eq!(decoded.prior_head_sequence, 4096);
    assert_eq!(decoded.anchored_at, "2099-01-01T00:00:00Z");
}

#[test]
fn decode_round_trips_known_record() {
    let head = [0x77; 32];
    let r = sample(&head, "2026-07-12T00:00:00Z", SUITE_ED25519_SHA256);
    let enc = canonical_cbor_re_anchor_v1(&r);
    let decoded = decode_re_anchor_v1(&enc).expect("known record decodes");
    // Re-encoding the decoded record reproduces the exact bytes.
    assert_eq!(canonical_cbor_re_anchor_v1(&decoded.as_signable()), enc);
}

#[test]
fn decoded_unknown_suite_still_fail_closes_on_verify() {
    // End-to-end of the two properties together: decode structurally,
    // then verify — verify fail-closes on the unknown suite.
    let key = new_suite_key();
    let unknown_tag = 42u64;
    let head = [0x5A; 32];
    let r = sample(&head, "2099-01-01T00:00:00Z", unknown_tag);
    let enc = canonical_cbor_re_anchor_v1(&r);
    let sig = sign_re_anchor(&key, &r);
    let decoded = decode_re_anchor_v1(&enc).expect("decodes");
    assert_eq!(
        verify_re_anchor(
            &key.verifying_key(),
            SuiteId::Ed25519Sha256,
            &decoded.as_signable(),
            &sig,
        ),
        Err(ReAnchorError::Suite(SuiteError::UnknownTag {
            tag: unknown_tag
        })),
    );
}

#[test]
fn decode_rejects_wrong_domain_tag() {
    // Splice a different-but-well-formed 5-element array whose element
    // [0] is not the re-anchor domain → WrongDomainTag.
    let head = [0x01; 32];
    let write_v2_ish = CborItem::Array(vec![
        CborItem::Text("ai-memory/write/v2"),
        CborItem::Bytes(&head),
        CborItem::Uint(1),
        CborItem::Uint(0),
        CborItem::Text("2026-07-12T00:00:00Z"),
    ]);
    let enc = encode(&write_v2_ish);
    assert_eq!(
        decode_re_anchor_v1(&enc),
        Err(ReAnchorDecodeError::WrongDomainTag)
    );
}

#[test]
fn decode_rejects_trailing_bytes() {
    let head = [0x01; 32];
    let mut enc =
        canonical_cbor_re_anchor_v1(&sample(&head, "2026-07-12T00:00:00Z", SUITE_ED25519_SHA256));
    enc.push(0x00); // a trailing-garbage splice
    assert_eq!(
        decode_re_anchor_v1(&enc),
        Err(ReAnchorDecodeError::TrailingBytes)
    );
}

#[test]
fn decode_rejects_wrong_element_count() {
    // A 4-element array (missing anchored_at) → WrongElementCount.
    let head = [0x01; 32];
    let short = CborItem::Array(vec![
        CborItem::Text(RE_ANCHOR_V1_DOMAIN),
        CborItem::Bytes(&head),
        CborItem::Uint(1),
        CborItem::Uint(0),
    ]);
    let enc = encode(&short);
    assert_eq!(
        decode_re_anchor_v1(&enc),
        Err(ReAnchorDecodeError::WrongElementCount)
    );
}

#[test]
fn decode_rejects_truncated_input() {
    let head = [0x01; 32];
    let enc =
        canonical_cbor_re_anchor_v1(&sample(&head, "2026-07-12T00:00:00Z", SUITE_ED25519_SHA256));
    // Chop the last byte of the timestamp payload.
    assert_eq!(
        decode_re_anchor_v1(&enc[..enc.len() - 1]),
        Err(ReAnchorDecodeError::Truncated)
    );
}

#[test]
fn error_tags_are_stable() {
    assert_eq!(
        ReAnchorError::Suite(SuiteError::UnknownTag { tag: 9 }).tag(),
        "suite_unknown_tag"
    );
    assert_eq!(
        ReAnchorError::MalformedSignature.tag(),
        "re_anchor_malformed_signature"
    );
    assert_eq!(
        ReAnchorError::SignatureInvalid.tag(),
        "re_anchor_signature_invalid"
    );
    assert_eq!(
        ReAnchorDecodeError::WrongDomainTag.tag(),
        "re_anchor_decode_wrong_domain_tag"
    );
}
