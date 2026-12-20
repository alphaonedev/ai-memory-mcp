// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `identity::verify` extracted from `src/identity/verify.rs`.

use super::*;
use crate::identity::keypair as kp_mod;
use crate::identity::sign;

/// #3548 — the memory stamp set is EXACTLY the two identity variants
/// plus the two L4 capture values; a fifth writer must add itself here.
#[test]
fn attest_level_memory_stamp_set_is_exactly_four_3548() {
    assert_eq!(ATTEST_LEVEL_MEMORY_STAMP_VALUES.len(), 4);
    let set: std::collections::BTreeSet<&str> =
        ATTEST_LEVEL_MEMORY_STAMP_VALUES.iter().copied().collect();
    assert_eq!(set.len(), 4, "no duplicate spellings");
    for v in [AttestLevel::Claimed, AttestLevel::AgentAttested] {
        assert!(set.contains(v.as_str()), "{v:?} is an identity stamp");
        assert_eq!(memory_stamp_value(v.as_str()), Ok(v.as_str()));
    }
    for v in [
        crate::models::link::AttestLevel::SelfSigned,
        crate::models::link::AttestLevel::SignedByPeer,
    ] {
        assert!(set.contains(v.as_str()), "{v:?} is an L4 capture stamp");
        assert_eq!(memory_stamp_value(v.as_str()), Ok(v.as_str()));
    }
    // The rest of the LINK vocabulary is NOT a memory stamp.
    for v in [
        "unsigned",
        "peer_attested",
        "daemon_signed",
        "operator_signed",
        "loader_observed",
        "",
    ] {
        assert!(memory_stamp_value(v).is_err(), "{v:?} must be refused");
    }
}

fn link_fixture() -> SignableLink<'static> {
    SignableLink {
        src_id: "src-001",
        dst_id: "dst-002",
        relation: "related_to",
        observed_by: Some("alice"),
        created_at: Some("2026-05-04T12:00:00+00:00"),
        valid_from: Some("2026-05-05T00:00:00+00:00"),
        valid_until: None,
    }
}

#[test]
fn verify_accepts_valid_signature() {
    // Happy path: alice signs, verifier holds alice.pub → accept.
    let alice = kp_mod::generate("alice").unwrap();
    let link = link_fixture();
    let sig = sign::sign(&alice, &link).unwrap();
    verify(&alice.public, &link, &sig).expect("happy-path verify must succeed");
}

#[test]
fn verify_rejects_flipped_signature_byte() {
    // Single bit flip in the signature → Tampered. Ed25519 has no
    // malleability window — any altered byte invalidates.
    let alice = kp_mod::generate("alice").unwrap();
    let link = link_fixture();
    let mut sig = sign::sign(&alice, &link).unwrap();
    sig[0] ^= 0x01;
    let err = verify(&alice.public, &link, &sig).unwrap_err();
    assert_eq!(err, VerifyError::Tampered, "flipped sig byte must reject");
}

#[test]
fn verify_rejects_mutated_link_content() {
    // Re-sign with relation=related_to, but verifier sees relation=
    // supersedes (same other fields). CBOR re-encoding produces a
    // different byte stream → Ed25519 rejects.
    let alice = kp_mod::generate("alice").unwrap();
    let original = link_fixture();
    let sig = sign::sign(&alice, &original).unwrap();

    let mut tampered = original.clone();
    tampered.relation = "supersedes";
    let err = verify(&alice.public, &tampered, &sig).unwrap_err();
    assert_eq!(
        err,
        VerifyError::Tampered,
        "mutated link content must reject"
    );
}

#[test]
fn verify_rejects_wrong_pubkey() {
    // Signed by alice, attempted-verified with bob's pubkey →
    // Tampered. The variant deliberately doesn't distinguish "wrong
    // key" from "tampered content" so a misbehaving peer can't
    // probe which fields the verifier touched.
    let alice = kp_mod::generate("alice").unwrap();
    let bob = kp_mod::generate("bob").unwrap();
    let link = link_fixture();
    let sig = sign::sign(&alice, &link).unwrap();
    let err = verify(&bob.public, &link, &sig).unwrap_err();
    assert_eq!(err, VerifyError::Tampered);
}

#[test]
fn verify_rejects_short_signature() {
    let alice = kp_mod::generate("alice").unwrap();
    let link = link_fixture();
    // 32 bytes is wrong (Ed25519 wants 64).
    let short = vec![0u8; 32];
    let err = verify(&alice.public, &link, &short).unwrap_err();
    assert_eq!(err, VerifyError::MalformedSignature);
}

#[test]
fn verify_rejects_long_signature() {
    let alice = kp_mod::generate("alice").unwrap();
    let link = link_fixture();
    // 128 bytes is wrong (Ed25519 wants 64).
    let long = vec![0u8; 128];
    let err = verify(&alice.public, &link, &long).unwrap_err();
    assert_eq!(err, VerifyError::MalformedSignature);
}

#[test]
fn verify_rejects_empty_signature() {
    let alice = kp_mod::generate("alice").unwrap();
    let link = link_fixture();
    let err = verify(&alice.public, &link, &[]).unwrap_err();
    assert_eq!(err, VerifyError::MalformedSignature);
}

#[test]
fn verify_error_display_messages_are_distinct() {
    // Sanity: each variant has a non-empty, distinct human message.
    let m_t = format!("{}", VerifyError::Tampered);
    let m_n = format!("{}", VerifyError::NoPublicKey);
    let m_m = format!("{}", VerifyError::MalformedSignature);
    assert!(!m_t.is_empty());
    assert!(!m_n.is_empty());
    assert!(!m_m.is_empty());
    assert_ne!(m_t, m_n);
    assert_ne!(m_n, m_m);
    assert_ne!(m_t, m_m);
}

// -----------------------------------------------------------------
// #626 Layer-3 (Task 1.3 / C4) — verify_write + attest_write gate
// -----------------------------------------------------------------

fn body_hash(seed: u8) -> [u8; 32] {
    let mut h = [seed; 32];
    h[0] ^= 0x5A;
    h
}

fn write_fixture(body: &[u8; 32]) -> SignableWrite<'_> {
    SignableWrite {
        agent_id: "ai:curator",
        namespace: "team/alpha",
        title: "kubernetes deployment guide",
        kind: "fact",
        created_at: "2026-06-01T12:00:00+00:00",
        content_sha256: body,
    }
}

#[test]
fn verify_write_accepts_valid_signature() {
    let kp = kp_mod::generate("ai:curator").unwrap();
    let body = body_hash(0x11);
    let write = write_fixture(&body);
    let sig = sign::sign_write(&kp, &write).unwrap();
    verify_write(&kp.public, &write, &sig).expect("happy-path write verify must succeed");
}

#[test]
fn verify_write_rejects_flipped_signature_byte() {
    let kp = kp_mod::generate("ai:curator").unwrap();
    let body = body_hash(0x12);
    let write = write_fixture(&body);
    let mut sig = sign::sign_write(&kp, &write).unwrap();
    sig[0] ^= 0x01;
    assert_eq!(
        verify_write(&kp.public, &write, &sig).unwrap_err(),
        VerifyError::Tampered
    );
}

#[test]
fn verify_write_rejects_mutated_payload() {
    let kp = kp_mod::generate("ai:curator").unwrap();
    let body = body_hash(0x13);
    let original = write_fixture(&body);
    let sig = sign::sign_write(&kp, &original).unwrap();
    let mut tampered = original.clone();
    tampered.agent_id = "ai:impostor";
    assert_eq!(
        verify_write(&kp.public, &tampered, &sig).unwrap_err(),
        VerifyError::Tampered
    );
}

#[test]
fn verify_write_rejects_short_signature() {
    let kp = kp_mod::generate("ai:curator").unwrap();
    let body = body_hash(0x14);
    let write = write_fixture(&body);
    assert_eq!(
        verify_write(&kp.public, &write, &[0u8; 32]).unwrap_err(),
        VerifyError::MalformedSignature
    );
}

#[test]
fn attest_write_signed_with_bound_key_is_attested() {
    let kp = kp_mod::generate("ai:curator").unwrap();
    let body = body_hash(0x21);
    let write = write_fixture(&body);
    let sig = sign::sign_write(&kp, &write).unwrap();
    let pk_b64 = kp.public_base64();
    // Permissive and strict both attest a valid signature.
    assert_eq!(
        attest_write(&write, Some(&pk_b64), Some(&sig), false).unwrap(),
        AttestLevel::AgentAttested
    );
    assert_eq!(
        attest_write(&write, Some(&pk_b64), Some(&sig), true).unwrap(),
        AttestLevel::AgentAttested
    );
}

#[test]
fn attest_write_forged_signature_always_rejected() {
    let kp = kp_mod::generate("ai:curator").unwrap();
    let other = kp_mod::generate("ai:other").unwrap();
    let body = body_hash(0x22);
    let write = write_fixture(&body);
    // Sign with `other` but present `kp` as the bound key → forged.
    let sig = sign::sign_write(&other, &write).unwrap();
    let pk_b64 = kp.public_base64();
    // Forged rejects in BOTH postures — never downgraded to Claimed.
    assert_eq!(
        attest_write(&write, Some(&pk_b64), Some(&sig), false).unwrap_err(),
        AttestError::Forged
    );
    assert_eq!(
        attest_write(&write, Some(&pk_b64), Some(&sig), true).unwrap_err(),
        AttestError::Forged
    );
}

#[test]
fn attest_write_unsigned_is_claimed_when_permissive_rejected_when_required() {
    let body = body_hash(0x23);
    let write = write_fixture(&body);
    let kp = kp_mod::generate("ai:curator").unwrap();
    let pk_b64 = kp.public_base64();
    // No signature → permissive Claimed.
    assert_eq!(
        attest_write(&write, Some(&pk_b64), None, false).unwrap(),
        AttestLevel::Claimed
    );
    // No signature, attestation required → reject.
    assert_eq!(
        attest_write(&write, Some(&pk_b64), None, true).unwrap_err(),
        AttestError::AttestationRequired
    );
}

#[test]
fn attest_write_signature_without_bound_key_cannot_attest() {
    let kp = kp_mod::generate("ai:curator").unwrap();
    let body = body_hash(0x24);
    let write = write_fixture(&body);
    let sig = sign::sign_write(&kp, &write).unwrap();
    // Signature presented but agent has no bound key → cannot verify.
    // Permissive → Claimed; strict → reject.
    assert_eq!(
        attest_write(&write, None, Some(&sig), false).unwrap(),
        AttestLevel::Claimed
    );
    assert_eq!(
        attest_write(&write, None, Some(&sig), true).unwrap_err(),
        AttestError::AttestationRequired
    );
}

#[test]
fn attest_write_malformed_signature_is_reported() {
    let kp = kp_mod::generate("ai:curator").unwrap();
    let body = body_hash(0x25);
    let write = write_fixture(&body);
    let pk_b64 = kp.public_base64();
    assert_eq!(
        attest_write(&write, Some(&pk_b64), Some(&[0u8; 10]), false).unwrap_err(),
        AttestError::MalformedSignature
    );
}

#[test]
fn attest_write_bad_bound_key_fails_closed() {
    let kp = kp_mod::generate("ai:curator").unwrap();
    let body = body_hash(0x26);
    let write = write_fixture(&body);
    let sig = sign::sign_write(&kp, &write).unwrap();
    // Corrupt bound key (not decodable) → fail-closed.
    assert_eq!(
        attest_write(&write, Some("!!!not-base64!!!"), Some(&sig), false).unwrap_err(),
        AttestError::BadBoundKey
    );
}

#[test]
fn attest_level_as_str_is_stable() {
    assert_eq!(AttestLevel::Claimed.as_str(), "claimed");
    assert_eq!(AttestLevel::AgentAttested.as_str(), "agent_attested");
}

// -----------------------------------------------------------------
// v0.8.0 Pillar-1 (#1709) — verify_signal
// -----------------------------------------------------------------

fn signal_fixture(body: &[u8; 32]) -> SignableSignal<'_> {
    SignableSignal {
        id: "sig-001",
        namespace: "team/alpha",
        from_agent: "ai:curator",
        to_agent: Some("ai:planner"),
        subject: "deploy approval",
        body_sha256: body,
        signal_type: "request",
        in_reply_to: None,
        correlation_id: Some("corr-7"),
        created_at: 1_700_000_000,
    }
}

#[test]
fn verify_signal_accepts_valid_signature() {
    let kp = kp_mod::generate("ai:curator").unwrap();
    let body = body_hash(0x31);
    let signal = signal_fixture(&body);
    let sig = sign::sign_signal(&kp, &signal).unwrap();
    assert!(
        verify_signal(&signal, &sig, &kp.public.to_bytes()),
        "happy-path signal verify must succeed"
    );
}

#[test]
fn verify_signal_rejects_flipped_signature_byte() {
    let kp = kp_mod::generate("ai:curator").unwrap();
    let body = body_hash(0x32);
    let signal = signal_fixture(&body);
    let mut sig = sign::sign_signal(&kp, &signal).unwrap();
    sig[0] ^= 0x01;
    assert!(!verify_signal(&signal, &sig, &kp.public.to_bytes()));
}

#[test]
fn verify_signal_rejects_mutated_payload() {
    let kp = kp_mod::generate("ai:curator").unwrap();
    let body = body_hash(0x33);
    let original = signal_fixture(&body);
    let sig = sign::sign_signal(&kp, &original).unwrap();
    let mut tampered = original.clone();
    tampered.subject = "deploy rejection";
    assert!(!verify_signal(&tampered, &sig, &kp.public.to_bytes()));
}

#[test]
fn verify_signal_rejects_wrong_pubkey() {
    let alice = kp_mod::generate("alice").unwrap();
    let bob = kp_mod::generate("bob").unwrap();
    let body = body_hash(0x34);
    let signal = signal_fixture(&body);
    let sig = sign::sign_signal(&alice, &signal).unwrap();
    assert!(!verify_signal(&signal, &sig, &bob.public.to_bytes()));
}

#[test]
fn verify_signal_rejects_malformed_signature_length() {
    let kp = kp_mod::generate("ai:curator").unwrap();
    let body = body_hash(0x35);
    let signal = signal_fixture(&body);
    // 32 bytes is wrong (Ed25519 wants 64).
    assert!(!verify_signal(&signal, &[0u8; 32], &kp.public.to_bytes()));
    // empty signature.
    assert!(!verify_signal(&signal, &[], &kp.public.to_bytes()));
}

#[test]
fn verify_signal_rejects_malformed_pubkey_length() {
    let kp = kp_mod::generate("ai:curator").unwrap();
    let body = body_hash(0x36);
    let signal = signal_fixture(&body);
    let sig = sign::sign_signal(&kp, &signal).unwrap();
    // 16 bytes is wrong (Ed25519 pubkeys are 32 bytes).
    assert!(!verify_signal(&signal, &sig, &[0u8; 16]));
    // empty pubkey.
    assert!(!verify_signal(&signal, &sig, &[]));
}

// -----------------------------------------------------------------
// v0.8.0 Pillar-1 (#1718) — verify_transition (action-state edges)
// -----------------------------------------------------------------

fn transition_fixture() -> SignableTransition<'static> {
    SignableTransition {
        action_id: "act-001",
        namespace: "team/alpha",
        from_state: "pending",
        to_state: "claimed",
        claimed_by: Some("ai:worker"),
        nonce: b"nonce-abc",
        created_at: 1_700_000_000,
    }
}

#[test]
fn verify_transition_accepts_valid_signature() {
    let kp = kp_mod::generate("ai:worker").unwrap();
    let t = transition_fixture();
    let sig = sign::sign_transition(&kp, &t).unwrap();
    assert!(
        verify_transition(&t, &sig, &kp.public.to_bytes()),
        "happy-path transition verify must succeed"
    );
}

#[test]
fn verify_transition_rejects_flipped_signature_byte() {
    let kp = kp_mod::generate("ai:worker").unwrap();
    let t = transition_fixture();
    let mut sig = sign::sign_transition(&kp, &t).unwrap();
    sig[0] ^= 0x01;
    assert!(!verify_transition(&t, &sig, &kp.public.to_bytes()));
}

#[test]
fn verify_transition_rejects_mutated_edge() {
    // A signature minted for `pending -> claimed` must NOT verify for a
    // different target state (cross-edge replay guard, #1718 H1/H2).
    let kp = kp_mod::generate("ai:worker").unwrap();
    let original = transition_fixture();
    let sig = sign::sign_transition(&kp, &original).unwrap();
    let mut tampered = original.clone();
    tampered.to_state = "abandoned";
    assert!(!verify_transition(&tampered, &sig, &kp.public.to_bytes()));
}

#[test]
fn verify_transition_rejects_replay_under_fresh_nonce() {
    // The nonce binds the signature to a single delivery — a captured
    // (bytes, sig) pair must NOT replay under a different nonce.
    let kp = kp_mod::generate("ai:worker").unwrap();
    let original = transition_fixture();
    let sig = sign::sign_transition(&kp, &original).unwrap();
    let mut replayed = original.clone();
    replayed.nonce = b"different-nonce";
    assert!(!verify_transition(&replayed, &sig, &kp.public.to_bytes()));
}

#[test]
fn verify_transition_rejects_wrong_pubkey() {
    let alice = kp_mod::generate("alice").unwrap();
    let bob = kp_mod::generate("bob").unwrap();
    let t = transition_fixture();
    let sig = sign::sign_transition(&alice, &t).unwrap();
    assert!(!verify_transition(&t, &sig, &bob.public.to_bytes()));
}

#[test]
fn verify_transition_rejects_malformed_lengths() {
    let kp = kp_mod::generate("ai:worker").unwrap();
    let t = transition_fixture();
    let sig = sign::sign_transition(&kp, &t).unwrap();
    assert!(!verify_transition(&t, &[0u8; 32], &kp.public.to_bytes()));
    assert!(!verify_transition(&t, &[], &kp.public.to_bytes()));
    assert!(!verify_transition(&t, &sig, &[0u8; 16]));
    assert!(!verify_transition(&t, &sig, &[]));
}

// -----------------------------------------------------------------
// v0.8.0 Pillar-1 (#1709) — verify_checkpoint_resolution
// -----------------------------------------------------------------

fn resolution_fixture() -> SignableCheckpointResolution<'static> {
    SignableCheckpointResolution {
        checkpoint_id: "cp-001",
        namespace: "team/alpha",
        state: "resolved",
        resolved_by: "ai:approver",
        resolution: Some("approved"),
        resolved_at: 1_700_000_500,
    }
}

#[test]
fn verify_checkpoint_resolution_accepts_valid_signature() {
    let kp = kp_mod::generate("ai:approver").unwrap();
    let r = resolution_fixture();
    let sig = sign::sign_checkpoint_resolution(&kp, &r).unwrap();
    assert!(
        verify_checkpoint_resolution(&r, &sig, &kp.public.to_bytes()),
        "happy-path checkpoint-resolution verify must succeed"
    );
}

#[test]
fn verify_checkpoint_resolution_rejects_flipped_signature_byte() {
    let kp = kp_mod::generate("ai:approver").unwrap();
    let r = resolution_fixture();
    let mut sig = sign::sign_checkpoint_resolution(&kp, &r).unwrap();
    sig[0] ^= 0x01;
    assert!(!verify_checkpoint_resolution(
        &r,
        &sig,
        &kp.public.to_bytes()
    ));
}

#[test]
fn verify_checkpoint_resolution_rejects_mutated_payload() {
    let kp = kp_mod::generate("ai:approver").unwrap();
    let original = resolution_fixture();
    let sig = sign::sign_checkpoint_resolution(&kp, &original).unwrap();
    // Flip the verdict after signing — must not verify.
    let mut tampered = original.clone();
    tampered.state = "rejected";
    assert!(!verify_checkpoint_resolution(
        &tampered,
        &sig,
        &kp.public.to_bytes()
    ));
}

#[test]
fn verify_checkpoint_resolution_rejects_wrong_pubkey() {
    let alice = kp_mod::generate("alice").unwrap();
    let bob = kp_mod::generate("bob").unwrap();
    let r = resolution_fixture();
    let sig = sign::sign_checkpoint_resolution(&alice, &r).unwrap();
    assert!(!verify_checkpoint_resolution(
        &r,
        &sig,
        &bob.public.to_bytes()
    ));
}

#[test]
fn verify_checkpoint_resolution_rejects_malformed_lengths() {
    let kp = kp_mod::generate("ai:approver").unwrap();
    let r = resolution_fixture();
    let sig = sign::sign_checkpoint_resolution(&kp, &r).unwrap();
    // 32-byte signature is wrong (Ed25519 wants 64); empty too.
    assert!(!verify_checkpoint_resolution(
        &r,
        &[0u8; 32],
        &kp.public.to_bytes()
    ));
    assert!(!verify_checkpoint_resolution(
        &r,
        &[],
        &kp.public.to_bytes()
    ));
    // 16-byte pubkey is wrong (Ed25519 pubkeys are 32 bytes); empty too.
    assert!(!verify_checkpoint_resolution(&r, &sig, &[0u8; 16]));
    assert!(!verify_checkpoint_resolution(&r, &sig, &[]));
}

// -----------------------------------------------------------------
// v0.8.0 Pillar-1 (#1709) — verify_routine_freeze
// -----------------------------------------------------------------

fn routine_freeze_fixture<'a>(
    template: &'a [u8; 32],
    parameters: &'a [u8; 32],
) -> SignableRoutineFreeze<'a> {
    SignableRoutineFreeze {
        routine_id: "rt-001",
        namespace: "_rt",
        name: "deploy",
        template_sha256: template,
        parameters_sha256: parameters,
        frozen_at: 1_700_000_500,
    }
}

#[test]
fn verify_routine_freeze_accepts_valid_signature() {
    let kp = kp_mod::generate("agent-author").unwrap();
    let template = body_hash(0x40);
    let parameters = body_hash(0x41);
    let r = routine_freeze_fixture(&template, &parameters);
    let sig = sign::sign_routine_freeze(&kp, &r).unwrap();
    assert!(
        verify_routine_freeze(&r, &sig, &kp.public.to_bytes()),
        "happy-path routine-freeze verify must succeed"
    );
}

#[test]
fn verify_routine_freeze_rejects_flipped_signature_byte() {
    let kp = kp_mod::generate("agent-author").unwrap();
    let template = body_hash(0x42);
    let parameters = body_hash(0x43);
    let r = routine_freeze_fixture(&template, &parameters);
    let mut sig = sign::sign_routine_freeze(&kp, &r).unwrap();
    sig[0] ^= 0x01;
    assert!(!verify_routine_freeze(&r, &sig, &kp.public.to_bytes()));
}

#[test]
fn verify_routine_freeze_rejects_mutated_template() {
    let kp = kp_mod::generate("agent-author").unwrap();
    let template = body_hash(0x44);
    let parameters = body_hash(0x45);
    let original = routine_freeze_fixture(&template, &parameters);
    let sig = sign::sign_routine_freeze(&kp, &original).unwrap();
    // Swap the template hash after signing — must not verify.
    let other_template = body_hash(0x99);
    let tampered = SignableRoutineFreeze {
        template_sha256: &other_template,
        ..original.clone()
    };
    assert!(!verify_routine_freeze(
        &tampered,
        &sig,
        &kp.public.to_bytes()
    ));
}

#[test]
fn verify_routine_freeze_rejects_wrong_pubkey() {
    let alice = kp_mod::generate("alice").unwrap();
    let bob = kp_mod::generate("bob").unwrap();
    let template = body_hash(0x46);
    let parameters = body_hash(0x47);
    let r = routine_freeze_fixture(&template, &parameters);
    let sig = sign::sign_routine_freeze(&alice, &r).unwrap();
    assert!(!verify_routine_freeze(&r, &sig, &bob.public.to_bytes()));
}

#[test]
fn verify_routine_freeze_rejects_malformed_lengths() {
    let kp = kp_mod::generate("agent-author").unwrap();
    let template = body_hash(0x48);
    let parameters = body_hash(0x49);
    let r = routine_freeze_fixture(&template, &parameters);
    let sig = sign::sign_routine_freeze(&kp, &r).unwrap();
    // 32-byte signature is wrong (Ed25519 wants 64); empty too.
    assert!(!verify_routine_freeze(
        &r,
        &[0u8; 32],
        &kp.public.to_bytes()
    ));
    assert!(!verify_routine_freeze(&r, &[], &kp.public.to_bytes()));
    // 16-byte pubkey is wrong (Ed25519 pubkeys are 32 bytes); empty too.
    assert!(!verify_routine_freeze(&r, &sig, &[0u8; 16]));
    assert!(!verify_routine_freeze(&r, &sig, &[]));
}
