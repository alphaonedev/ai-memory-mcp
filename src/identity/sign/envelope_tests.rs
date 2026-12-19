// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for envelope signing (`persona`, `write`, `signal`,
//! `checkpoint_resolution`, `epoch`, `routine_freeze`).

use super::test_fixtures::*;
use super::*;
use crate::identity::keypair;
use ed25519_dalek::Verifier;

#[test]
fn canonical_cbor_persona_is_deterministic() {
    // Mirrors the link-side determinism test: three distinct
    // permutations of the SignablePersona literal must collapse
    // to identical bytes because the BTreeMap key-sort runs at
    // encode time. Catches a regression where a future refactor
    // swaps the BTreeMap for a HashMap or drops the explicit sort.
    let (body, sources) = persona_fixture();
    let persona_id = "persona-001";
    let entity_id = "alice";
    let namespace = "team/alpha";
    let version = 1_i32;
    let generated_at = "2026-05-16T12:00:00+00:00";

    let perm1 = SignablePersona {
        persona_id,
        entity_id,
        namespace,
        version,
        generated_at,
        sources: &sources,
        body_md_sha256: &body,
    };
    let perm2 = SignablePersona {
        body_md_sha256: &body,
        sources: &sources,
        generated_at,
        version,
        namespace,
        entity_id,
        persona_id,
    };
    let perm3 = SignablePersona {
        namespace,
        version,
        sources: &sources,
        entity_id,
        body_md_sha256: &body,
        generated_at,
        persona_id,
    };

    let b1 = canonical_cbor_persona(&perm1).expect("encode perm1");
    let b2 = canonical_cbor_persona(&perm2).expect("encode perm2");
    let b3 = canonical_cbor_persona(&perm3).expect("encode perm3");
    assert_eq!(b1, b2);
    assert_eq!(b2, b3);
    // Stable across repeated encodes of the same instance.
    assert_eq!(b1, canonical_cbor_persona(&perm1).expect("re-encode"));
}

#[test]
fn canonical_cbor_persona_differs_on_field_change() {
    let (body, sources) = persona_fixture();
    let base = SignablePersona {
        persona_id: "p",
        entity_id: "alice",
        namespace: "team/alpha",
        version: 1,
        generated_at: "2026-05-16T00:00:00+00:00",
        sources: &sources,
        body_md_sha256: &body,
    };
    // Flip the body hash — different bytes must result.
    let other_body = body_hash_fixture(0x99);
    let altered = SignablePersona {
        body_md_sha256: &other_body,
        ..base.clone()
    };
    let a = canonical_cbor_persona(&base).expect("encode base");
    let b = canonical_cbor_persona(&altered).expect("encode altered");
    assert_ne!(a, b, "different body hash must produce different bytes");
}

#[test]
fn canonical_cbor_persona_handles_empty_sources() {
    let body = body_hash_fixture(0x01);
    let sources: Vec<String> = Vec::new();
    let persona = SignablePersona {
        persona_id: "p",
        entity_id: "alice",
        namespace: "team/alpha",
        version: 1,
        generated_at: "2026-05-16T00:00:00+00:00",
        sources: &sources,
        body_md_sha256: &body,
    };
    // Encoding must not panic on an empty source list. Two
    // encodes still match (determinism over empty array).
    let bytes = canonical_cbor_persona(&persona).expect("encode empty-sources");
    assert!(!bytes.is_empty());
    assert_eq!(bytes, canonical_cbor_persona(&persona).expect("re-encode"));
}

#[test]
fn sign_persona_round_trip() {
    let kp = keypair::generate("ai:curator").expect("generate");
    let (body, sources) = persona_fixture();
    let persona = SignablePersona {
        persona_id: "persona-xyz",
        entity_id: "alice",
        namespace: "team/alpha",
        version: 1,
        generated_at: "2026-05-16T12:00:00+00:00",
        sources: &sources,
        body_md_sha256: &body,
    };
    let sig_bytes = sign_persona(&kp, &persona).expect("sign");
    assert_eq!(sig_bytes.len(), 64, "Ed25519 signatures are 64 bytes");

    let payload = canonical_cbor_persona(&persona).expect("encode");
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    kp.public.verify(&payload, &sig).expect("verify");
}

#[test]
fn sign_persona_refuses_public_only_keypair() {
    let kp = keypair::generate("ai:curator").unwrap();
    let pub_only = AgentKeypair {
        agent_id: "ai:curator".to_string(),
        public: kp.public,
        private: None,
    };
    let (body, sources) = persona_fixture();
    let persona = SignablePersona {
        persona_id: "p",
        entity_id: "alice",
        namespace: "team/alpha",
        version: 1,
        generated_at: "2026-05-16T00:00:00+00:00",
        sources: &sources,
        body_md_sha256: &body,
    };
    let err = sign_persona(&pub_only, &persona).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("no private key"), "got: {msg}");
}

#[test]
fn sign_persona_does_not_verify_against_other_pub() {
    // Cross-key non-replayability — Alice's signature must not
    // verify under Bob's public key.
    let alice = keypair::generate("alice").unwrap();
    let bob = keypair::generate("bob").unwrap();
    let (body, sources) = persona_fixture();
    let persona = SignablePersona {
        persona_id: "p",
        entity_id: "alice",
        namespace: "team/alpha",
        version: 1,
        generated_at: "2026-05-16T00:00:00+00:00",
        sources: &sources,
        body_md_sha256: &body,
    };
    let sig_bytes = sign_persona(&alice, &persona).unwrap();
    let payload = canonical_cbor_persona(&persona).unwrap();
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    assert!(bob.public.verify(&payload, &sig).is_err());
}

// -----------------------------------------------------------------
// v0.7.0 #626 Layer-3 (Task 1.3) — SignableWrite + sign_write
// -----------------------------------------------------------------

#[test]
fn canonical_cbor_write_is_deterministic() {
    // Three distinct permutations of the SignableWrite literal must
    // collapse to identical bytes because the BTreeMap key-sort runs
    // at encode time. Catches a regression where a future refactor
    // swaps the BTreeMap for a HashMap or drops the explicit sort.
    let body = body_hash_fixture(0x20);
    let agent_id = "ai:curator";
    let namespace = "team/alpha";
    let title = "kubernetes deployment guide";
    let kind = "fact";
    let created_at = "2026-06-01T12:00:00+00:00";

    let perm1 = SignableWrite {
        agent_id,
        namespace,
        title,
        kind,
        created_at,
        content_sha256: &body,
    };
    let perm2 = SignableWrite {
        content_sha256: &body,
        created_at,
        kind,
        title,
        namespace,
        agent_id,
    };
    let perm3 = SignableWrite {
        title,
        content_sha256: &body,
        agent_id,
        created_at,
        namespace,
        kind,
    };

    let b1 = canonical_cbor_write(&perm1).expect("encode perm1");
    let b2 = canonical_cbor_write(&perm2).expect("encode perm2");
    let b3 = canonical_cbor_write(&perm3).expect("encode perm3");
    assert_eq!(b1, b2);
    assert_eq!(b2, b3);
    assert_eq!(b1, canonical_cbor_write(&perm1).expect("re-encode"));
}

#[test]
fn canonical_cbor_write_differs_on_field_change() {
    let body = body_hash_fixture(0x21);
    let base = write_fixture(&body);
    // Flip the agent_id — the field the attestation gate binds. A
    // different claimer must produce different signed bytes.
    let altered = SignableWrite {
        agent_id: "ai:impostor",
        ..base.clone()
    };
    let a = canonical_cbor_write(&base).expect("encode base");
    let b = canonical_cbor_write(&altered).expect("encode altered");
    assert_ne!(a, b, "different agent_id must produce different bytes");
}

#[test]
fn canonical_cbor_write_differs_on_content_change() {
    let body = body_hash_fixture(0x22);
    let base = write_fixture(&body);
    let other = body_hash_fixture(0x77);
    let altered = SignableWrite {
        content_sha256: &other,
        ..base.clone()
    };
    let a = canonical_cbor_write(&base).expect("encode base");
    let b = canonical_cbor_write(&altered).expect("encode altered");
    assert_ne!(a, b, "different content hash must produce different bytes");
}

#[test]
fn sign_write_round_trip() {
    let kp = keypair::generate("ai:curator").expect("generate");
    let body = body_hash_fixture(0x23);
    let write = write_fixture(&body);
    let sig_bytes = sign_write(&kp, &write).expect("sign");
    assert_eq!(sig_bytes.len(), 64, "Ed25519 signatures are 64 bytes");

    let payload = canonical_cbor_write(&write).expect("encode");
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    kp.public.verify(&payload, &sig).expect("verify");
}

#[test]
fn sign_write_refuses_public_only_keypair() {
    let kp = keypair::generate("ai:curator").unwrap();
    let pub_only = AgentKeypair {
        agent_id: "ai:curator".to_string(),
        public: kp.public,
        private: None,
    };
    let body = body_hash_fixture(0x24);
    let write = write_fixture(&body);
    let err = sign_write(&pub_only, &write).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("no private key"), "got: {msg}");
}

#[test]
fn sign_write_does_not_verify_against_other_pub() {
    // Cross-key non-replayability — Alice's signature must not verify
    // under Bob's public key. This is the property the attestation
    // gate leans on: a write signed by a non-bound key is rejected.
    let alice = keypair::generate("alice").unwrap();
    let bob = keypair::generate("bob").unwrap();
    let body = body_hash_fixture(0x25);
    let write = write_fixture(&body);
    let sig_bytes = sign_write(&alice, &write).unwrap();
    let payload = canonical_cbor_write(&write).unwrap();
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    assert!(bob.public.verify(&payload, &sig).is_err());
}

#[test]
fn sign_write_differs_for_different_keys() {
    let alice = keypair::generate("alice").unwrap();
    let bob = keypair::generate("bob").unwrap();
    let body = body_hash_fixture(0x26);
    let write = write_fixture(&body);
    let sig_a = sign_write(&alice, &write).unwrap();
    let sig_b = sign_write(&bob, &write).unwrap();
    assert_ne!(sig_a, sig_b);
}

#[test]
fn canonical_cbor_write_kind_change_produces_different_bytes() {
    // Kind is inside the signed payload so a signature minted for a
    // "fact" write cannot be replayed onto a "plan" write.
    let body = body_hash_fixture(0x27);
    let as_fact = write_fixture(&body);
    let as_plan = SignableWrite {
        kind: "plan",
        ..as_fact.clone()
    };
    let a = canonical_cbor_write(&as_fact).expect("encode fact");
    let b = canonical_cbor_write(&as_plan).expect("encode plan");
    assert_ne!(a, b);
}

#[test]
fn canonical_cbor_persona_version_change_produces_different_bytes() {
    // Version is part of the signed payload so a v1 signature
    // cannot be replayed as a v2 signature — pin that.
    let (body, sources) = persona_fixture();
    let v1 = SignablePersona {
        persona_id: "p",
        entity_id: "alice",
        namespace: "team/alpha",
        version: 1,
        generated_at: "2026-05-16T00:00:00+00:00",
        sources: &sources,
        body_md_sha256: &body,
    };
    let v2 = SignablePersona {
        version: 2,
        ..v1.clone()
    };
    let a = canonical_cbor_persona(&v1).expect("encode v1");
    let b = canonical_cbor_persona(&v2).expect("encode v2");
    assert_ne!(a, b);
}

// -----------------------------------------------------------------
// v0.8.0 Pillar-1 (#1709) — SignableSignal + sign_signal
// -----------------------------------------------------------------

#[test]
fn canonical_cbor_signal_is_deterministic() {
    // Three distinct permutations of the SignableSignal literal must
    // collapse to identical bytes because the BTreeMap key-sort runs at
    // encode time. Catches a regression where a future refactor swaps the
    // BTreeMap for a HashMap or drops the explicit sort.
    let body = body_hash_fixture(0x30);
    let id = "sig-001";
    let namespace = "team/alpha";
    let from_agent = "ai:curator";
    let to_agent = Some("ai:planner");
    let subject = "deploy approval";
    let signal_type = "request";
    let in_reply_to: Option<&str> = None;
    let correlation_id = Some("corr-7");
    let created_at = 1_700_000_000_i64;

    let perm1 = SignableSignal {
        id,
        namespace,
        from_agent,
        to_agent,
        subject,
        body_sha256: &body,
        signal_type,
        in_reply_to,
        correlation_id,
        created_at,
    };
    let perm2 = SignableSignal {
        created_at,
        correlation_id,
        in_reply_to,
        signal_type,
        body_sha256: &body,
        subject,
        to_agent,
        from_agent,
        namespace,
        id,
    };
    let perm3 = SignableSignal {
        subject,
        id,
        created_at,
        namespace,
        body_sha256: &body,
        signal_type,
        from_agent,
        correlation_id,
        to_agent,
        in_reply_to,
    };

    let b1 = canonical_cbor_signal(&perm1).expect("encode perm1");
    let b2 = canonical_cbor_signal(&perm2).expect("encode perm2");
    let b3 = canonical_cbor_signal(&perm3).expect("encode perm3");
    assert_eq!(b1, b2);
    assert_eq!(b2, b3);
    assert_eq!(b1, canonical_cbor_signal(&perm1).expect("re-encode"));
}

#[test]
fn canonical_cbor_signal_differs_on_field_change() {
    let body = body_hash_fixture(0x31);
    let base = signal_fixture(&body);
    // Flip the subject — a different subject must produce different bytes.
    let altered = SignableSignal {
        subject: "deploy rejection",
        ..base.clone()
    };
    let a = canonical_cbor_signal(&base).expect("encode base");
    let b = canonical_cbor_signal(&altered).expect("encode altered");
    assert_ne!(a, b, "different subject must produce different bytes");
}

#[test]
fn canonical_cbor_signal_differs_on_body_hash_change() {
    let body = body_hash_fixture(0x32);
    let base = signal_fixture(&body);
    let other = body_hash_fixture(0x88);
    let altered = SignableSignal {
        body_sha256: &other,
        ..base.clone()
    };
    let a = canonical_cbor_signal(&base).expect("encode base");
    let b = canonical_cbor_signal(&altered).expect("encode altered");
    assert_ne!(a, b, "different body hash must produce different bytes");
}

#[test]
fn canonical_cbor_signal_handles_all_optionals_none() {
    let body = body_hash_fixture(0x33);
    let signal = SignableSignal {
        id: "s",
        namespace: "n",
        from_agent: "a",
        to_agent: None,
        subject: "subj",
        body_sha256: &body,
        signal_type: "broadcast",
        in_reply_to: None,
        correlation_id: None,
        created_at: 0,
    };
    let bytes = canonical_cbor_signal(&signal).expect("encode");
    assert!(!bytes.is_empty());
    assert_eq!(bytes, canonical_cbor_signal(&signal).expect("re-encode"));
}

#[test]
fn sign_signal_round_trip() {
    let kp = keypair::generate("ai:curator").expect("generate");
    let body = body_hash_fixture(0x34);
    let signal = signal_fixture(&body);
    let sig_bytes = sign_signal(&kp, &signal).expect("sign");
    assert_eq!(sig_bytes.len(), 64, "Ed25519 signatures are 64 bytes");

    let payload = canonical_cbor_signal(&signal).expect("encode");
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    kp.public.verify(&payload, &sig).expect("verify");
}

#[test]
fn sign_signal_refuses_public_only_keypair() {
    let kp = keypair::generate("ai:curator").unwrap();
    let pub_only = AgentKeypair {
        agent_id: "ai:curator".to_string(),
        public: kp.public,
        private: None,
    };
    let body = body_hash_fixture(0x35);
    let signal = signal_fixture(&body);
    let err = sign_signal(&pub_only, &signal).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("no private key"), "got: {msg}");
}

#[test]
fn sign_signal_does_not_verify_against_other_pub() {
    // Cross-key non-replayability — Alice's signature must not verify
    // under Bob's public key.
    let alice = keypair::generate("alice").unwrap();
    let bob = keypair::generate("bob").unwrap();
    let body = body_hash_fixture(0x36);
    let signal = signal_fixture(&body);
    let sig_bytes = sign_signal(&alice, &signal).unwrap();
    let payload = canonical_cbor_signal(&signal).unwrap();
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    assert!(bob.public.verify(&payload, &sig).is_err());
}

// -----------------------------------------------------------------
// v0.8.0 Pillar-1 (#1709) — SignableCheckpointResolution
// -----------------------------------------------------------------

#[test]
fn canonical_cbor_checkpoint_resolution_differs_on_field_change() {
    // Any change in the signed surface must change the byte output —
    // otherwise a resolution could be silently re-attributed or its
    // verdict flipped under a stale signature.
    let base = resolution_fixture();
    let mut altered = base.clone();
    altered.state = "rejected";
    let a = canonical_cbor_checkpoint_resolution(&base).expect("encode base");
    let b = canonical_cbor_checkpoint_resolution(&altered).expect("encode altered");
    assert_ne!(a, b, "different state must produce different bytes");

    // And the resolver field is bound too.
    let mut altered_by = base.clone();
    altered_by.resolved_by = "agent-impostor";
    let c = canonical_cbor_checkpoint_resolution(&altered_by).expect("encode altered_by");
    assert_ne!(a, c, "different resolved_by must produce different bytes");
}

#[test]
fn canonical_cbor_checkpoint_resolution_handles_none_resolution() {
    let r = SignableCheckpointResolution {
        checkpoint_id: "c",
        namespace: "n",
        state: "rejected",
        resolved_by: "a",
        resolution: None,
        resolved_at: 0,
    };
    let bytes = canonical_cbor_checkpoint_resolution(&r).expect("encode");
    assert!(!bytes.is_empty());
    // Two encodes still match (byte-stable).
    assert_eq!(
        bytes,
        canonical_cbor_checkpoint_resolution(&r).expect("re-encode")
    );
}

#[test]
fn sign_checkpoint_resolution_round_trip() {
    let kp = keypair::generate("agent-approver").expect("generate");
    let r = resolution_fixture();
    let sig_bytes = sign_checkpoint_resolution(&kp, &r).expect("sign");
    assert_eq!(sig_bytes.len(), 64, "Ed25519 signatures are 64 bytes");

    let payload = canonical_cbor_checkpoint_resolution(&r).expect("encode");
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    kp.public.verify(&payload, &sig).expect("verify");
}

#[test]
fn sign_checkpoint_resolution_refuses_public_only_keypair() {
    let kp = keypair::generate("agent-approver").unwrap();
    let pub_only = AgentKeypair {
        agent_id: "agent-approver".to_string(),
        public: kp.public,
        private: None,
    };
    let err = sign_checkpoint_resolution(&pub_only, &resolution_fixture()).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("no private key"), "got: {msg}");
}

#[test]
fn sign_checkpoint_resolution_does_not_verify_against_other_pub() {
    // Cross-key non-replayability — Alice's resolution signature must not
    // verify under Bob's public key.
    let alice = keypair::generate("alice").unwrap();
    let bob = keypair::generate("bob").unwrap();
    let r = resolution_fixture();
    let sig_bytes = sign_checkpoint_resolution(&alice, &r).unwrap();
    let payload = canonical_cbor_checkpoint_resolution(&r).unwrap();
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    assert!(bob.public.verify(&payload, &sig).is_err());
}

// -----------------------------------------------------------------
// v0.9.0 §25.3 S5 (RQ-10, #1853) — SignableEpochManifest
// -----------------------------------------------------------------

#[test]
fn epoch_sign_verify_round_trip() {
    let content = [9u8; 32];
    let kp = keypair::generate("operator").unwrap();
    let m = epoch_fixture(&content);
    let sig = sign_epoch(&kp, &m).expect("sign");
    assert_eq!(sig.len(), 64);
    verify_epoch(&kp.public, &m, &sig).expect("verify");
}

#[test]
fn epoch_canonical_cbor_is_deterministic() {
    let content = [1u8; 32];
    let m = epoch_fixture(&content);
    let a = canonical_cbor_epoch(&m).unwrap();
    let b = canonical_cbor_epoch(&m).unwrap();
    assert_eq!(a, b);
}

#[test]
fn epoch_tamper_breaks_verification() {
    let content = [2u8; 32];
    let kp = keypair::generate("operator").unwrap();
    let m = epoch_fixture(&content);
    let sig = sign_epoch(&kp, &m).unwrap();

    // Tamper the epoch sequence — signature must no longer verify.
    let mut tampered = epoch_fixture(&content);
    tampered.epoch_seq = 8;
    assert!(verify_epoch(&kp.public, &tampered, &sig).is_err());

    // Wrong operator key — must not verify.
    let other = keypair::generate("other").unwrap();
    assert!(verify_epoch(&other.public, &m, &sig).is_err());

    // Malformed signature length.
    assert!(verify_epoch(&kp.public, &m, &[0u8; 10]).is_err());
}

#[test]
fn epoch_public_only_keypair_cannot_sign() {
    let content = [3u8; 32];
    let kp = keypair::generate("operator").unwrap();
    let pub_only = AgentKeypair {
        agent_id: "operator".to_string(),
        public: kp.public,
        private: None,
    };
    let err = sign_epoch(&pub_only, &epoch_fixture(&content)).unwrap_err();
    assert!(format!("{err:#}").contains("no private key"));
}

// -----------------------------------------------------------------
// v0.8.0 Pillar-1 (#1709) — SignableRoutineFreeze
// -----------------------------------------------------------------

#[test]
fn canonical_cbor_routine_freeze_differs_on_field_change() {
    // Any change in the frozen surface must change the byte output —
    // otherwise a freeze could be silently re-attributed or its template
    // swapped under a stale signature.
    let template = body_hash_fixture(0x40);
    let parameters = body_hash_fixture(0x41);
    let base = routine_freeze_fixture(&template, &parameters);
    let altered = SignableRoutineFreeze {
        name: "rollback",
        ..base.clone()
    };
    let a = canonical_cbor_routine_freeze(&base).expect("encode base");
    let b = canonical_cbor_routine_freeze(&altered).expect("encode altered");
    assert_ne!(a, b, "different name must produce different bytes");

    // The template hash is bound too — a tampered template breaks the bytes.
    let other_template = body_hash_fixture(0x99);
    let altered_template = SignableRoutineFreeze {
        template_sha256: &other_template,
        ..base.clone()
    };
    let c = canonical_cbor_routine_freeze(&altered_template).expect("encode altered_template");
    assert_ne!(a, c, "different template hash must produce different bytes");

    // And the freeze timestamp is bound.
    let altered_at = SignableRoutineFreeze {
        frozen_at: 1_700_009_999,
        ..base.clone()
    };
    let d = canonical_cbor_routine_freeze(&altered_at).expect("encode altered_at");
    assert_ne!(a, d, "different frozen_at must produce different bytes");
}

#[test]
fn canonical_cbor_routine_freeze_is_byte_stable() {
    let template = body_hash_fixture(0x42);
    let parameters = body_hash_fixture(0x43);
    let r = routine_freeze_fixture(&template, &parameters);
    let bytes = canonical_cbor_routine_freeze(&r).expect("encode");
    assert!(!bytes.is_empty());
    assert_eq!(
        bytes,
        canonical_cbor_routine_freeze(&r).expect("re-encode"),
        "deterministic CBOR must be byte-stable"
    );
}

#[test]
fn sign_routine_freeze_round_trip() {
    let kp = keypair::generate("agent-author").expect("generate");
    let template = body_hash_fixture(0x44);
    let parameters = body_hash_fixture(0x45);
    let r = routine_freeze_fixture(&template, &parameters);
    let sig_bytes = sign_routine_freeze(&kp, &r).expect("sign");
    assert_eq!(sig_bytes.len(), 64, "Ed25519 signatures are 64 bytes");

    let payload = canonical_cbor_routine_freeze(&r).expect("encode");
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    kp.public.verify(&payload, &sig).expect("verify");
}

#[test]
fn sign_routine_freeze_refuses_public_only_keypair() {
    let kp = keypair::generate("agent-author").unwrap();
    let pub_only = AgentKeypair {
        agent_id: "agent-author".to_string(),
        public: kp.public,
        private: None,
    };
    let template = body_hash_fixture(0x46);
    let parameters = body_hash_fixture(0x47);
    let r = routine_freeze_fixture(&template, &parameters);
    let err = sign_routine_freeze(&pub_only, &r).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("no private key"), "got: {msg}");
}

#[test]
fn sign_routine_freeze_does_not_verify_against_other_pub() {
    // Cross-key non-replayability — Alice's freeze signature must not
    // verify under Bob's public key.
    let alice = keypair::generate("alice").unwrap();
    let bob = keypair::generate("bob").unwrap();
    let template = body_hash_fixture(0x48);
    let parameters = body_hash_fixture(0x49);
    let r = routine_freeze_fixture(&template, &parameters);
    let sig_bytes = sign_routine_freeze(&alice, &r).unwrap();
    let payload = canonical_cbor_routine_freeze(&r).unwrap();
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    assert!(bob.public.verify(&payload, &sig).is_err());
}
