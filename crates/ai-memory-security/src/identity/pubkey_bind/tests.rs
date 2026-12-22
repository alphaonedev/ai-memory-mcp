// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for agent public-key possession proofs, storage authorization,
//! refusal slugs, and flat-only backfill timestamp validation.

use super::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;

fn challenge_for(agent: &str, pubkey_b64: &str, expires_at: &str) -> BindChallenge {
    BindChallenge {
        nonce_b64: new_challenge_nonce(),
        agent_id: agent.to_string(),
        pubkey_b64: pubkey_b64.to_string(),
        expires_at: expires_at.to_string(),
    }
}

fn consumed(challenge: BindChallenge) -> ConsumedBindChallenge {
    ConsumedBindChallenge::from_storage(challenge)
}

fn future() -> String {
    (chrono::Utc::now() + chrono::Duration::seconds(BIND_CHALLENGE_TTL_SECS)).to_rfc3339()
}

#[test]
fn honest_holder_proves_possession() {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let pk = URL_SAFE_NO_PAD.encode(sk.verifying_key().to_bytes());
    let padded = base64::engine::general_purpose::STANDARD.encode(sk.verifying_key().to_bytes());
    let ch = challenge_for("ai:alice", &pk, &future());
    let proof = sign_bind_challenge(&sk, &ch);
    let nonce = ch.nonce_b64.clone();
    let witness =
        PossessionProof::verify_challenge_response(consumed(ch), "ai:alice", &padded, &proof)
            .expect("the key holder must be able to prove possession");
    assert_eq!(witness.authority(), BindAuthority::PossessionProof);
    assert_eq!(witness.nonce_b64(), Some(nonce.as_str()));
}

#[test]
fn a_key_you_do_not_hold_cannot_be_bound() {
    // The #3464 defect in miniature: the attacker holds `attacker_sk` and
    // wants `victim_pk` bound (or vice versa). Neither direction works.
    let victim = SigningKey::from_bytes(&[1u8; 32]);
    let attacker = SigningKey::from_bytes(&[2u8; 32]);
    let victim_pk = URL_SAFE_NO_PAD.encode(victim.verifying_key().to_bytes());
    let ch = challenge_for("ai:victim", &victim_pk, &future());
    let forged = sign_bind_challenge(&attacker, &ch);
    assert_eq!(
        PossessionProof::verify_challenge_response(consumed(ch), "ai:victim", &victim_pk, &forged,)
            .expect_err("a proof signed by the WRONG key must never be admitted"),
        BindProofError::ProofInvalid
    );
}

#[test]
fn closed_head_requires_guardian_recovery_authority() {
    let predecessor = SigningKey::from_bytes(&[10u8; 32]);
    let successor = SigningKey::from_bytes(&[11u8; 32]);
    let predecessor = URL_SAFE_NO_PAD.encode(predecessor.verifying_key().to_bytes());
    let successor = URL_SAFE_NO_PAD.encode(successor.verifying_key().to_bytes());
    let succession =
        PossessionProof::from_verified_lineage_succession("ai:alice", &predecessor, &successor)
            .expect("valid canonical lineage keys");
    assert_eq!(
        succession.authorize_storage_state(
            "ai:alice",
            &successor,
            None,
            Some((&predecessor, false)),
        ),
        Err(BindProofError::BindingNotAuthorized),
        "a stale predecessor signature must not reopen a revoked head"
    );

    let recovery =
        PossessionProof::from_verified_guardian_recovery("ai:alice", &predecessor, &successor)
            .expect("valid canonical recovery keys");
    let auth = recovery
        .authorize_storage_state("ai:alice", &successor, None, Some((&predecessor, false)))
        .expect("independently verified guardian recovery may advance the closed head");
    assert!(matches!(auth, BindAuthorization::WriteRequired(_)));
    assert_eq!(recovery.authority(), BindAuthority::GuardianRecovery);
}

#[test]
fn authorize_storage_state_distinguishes_already_bound_from_write_required_10109() {
    let sk = SigningKey::from_bytes(&[12u8; 32]);
    let pk = URL_SAFE_NO_PAD.encode(sk.verifying_key().to_bytes());
    let other_sk = SigningKey::from_bytes(&[13u8; 32]);
    let other_pk = URL_SAFE_NO_PAD.encode(other_sk.verifying_key().to_bytes());
    let ch = challenge_for("ai:alice", &pk, &future());
    let sig = sign_bind_challenge(&sk, &ch);
    let proof = PossessionProof::verify_challenge_response(consumed(ch), "ai:alice", &pk, &sig)
        .expect("valid proof");

    // First bind (no history, no flat key) -> WriteRequired.
    assert!(matches!(
        proof.authorize_storage_state("ai:alice", &pk, None, None),
        Ok(BindAuthorization::WriteRequired(_))
    ));
    // Legacy flat-only key with no history -> BackfillHistoryOnly (#10231:
    // backfill history 0 -> 1 without touching `_agents` or `write_signature`).
    assert!(matches!(
        proof.authorize_storage_state("ai:alice", &pk, Some(&pk), None),
        Ok(BindAuthorization::BackfillHistoryOnly(_))
    ));
    // Same still-open key in both history and flat projection -> AlreadyBound (zero writes).
    assert_eq!(
        proof.authorize_storage_state("ai:alice", &pk, Some(&pk), Some((&pk, true))),
        Ok(BindAuthorization::AlreadyBound)
    );
    // Different open key -> BindingNotAuthorized.
    assert_eq!(
        proof.authorize_storage_state("ai:alice", &pk, Some(&other_pk), Some((&other_pk, true))),
        Err(BindProofError::BindingNotAuthorized)
    );
    // Closed/revoked same key -> BindingNotAuthorized (cause: ClosedIdentityRequiresRecovery).
    assert_eq!(
        proof.authorize_storage_state("ai:alice", &pk, None, Some((&pk, false))),
        Err(BindProofError::BindingNotAuthorized)
    );
    assert_eq!(
        proof.authorize_storage_state_with_cause("ai:alice", &pk, None, Some((&pk, false))),
        Err((
            BindProofError::BindingNotAuthorized,
            StorageAuthRefusal::ClosedIdentityRequiresRecovery
        ))
    );
    assert_eq!(
        proof.authorize_storage_state_with_cause(
            "ai:alice",
            &pk,
            Some(&other_pk),
            Some((&other_pk, true))
        ),
        Err((
            BindProofError::BindingNotAuthorized,
            StorageAuthRefusal::ExistingIdentityRequiresLineage
        ))
    );
    // Same-key LineageSuccession on already-bound open agent -> AlreadyBound (#10196/#10197).
    let genesis = PossessionProof::from_verified_lineage_succession("ai:alice", &pk, &pk)
        .expect("lineage genesis");
    assert_eq!(
        genesis.authorize_storage_state("ai:alice", &pk, Some(&pk), Some((&pk, true))),
        Ok(BindAuthorization::AlreadyBound)
    );
    // Same-key LineageSuccession on flat-only legacy agent -> BackfillHistoryOnly (#10231).
    assert!(matches!(
        genesis.authorize_storage_state("ai:alice", &pk, Some(&pk), None),
        Ok(BindAuthorization::BackfillHistoryOnly(_))
    ));
    // Distinct-key LineageSuccession rotation -> WriteRequired (open history and flat-only).
    let rotate = PossessionProof::from_verified_lineage_succession("ai:alice", &pk, &other_pk)
        .expect("lineage rotate");
    assert!(matches!(
        rotate.authorize_storage_state("ai:alice", &other_pk, Some(&pk), Some((&pk, true))),
        Ok(BindAuthorization::WriteRequired(_))
    ));
    assert!(matches!(
        rotate.authorize_storage_state("ai:alice", &other_pk, Some(&pk), None),
        Ok(BindAuthorization::WriteRequired(_))
    ));
}

#[test]
fn guardian_recovery_same_key_flat_only_and_open_history_10368() {
    let sk = SigningKey::from_bytes(&[12u8; 32]);
    let pk = URL_SAFE_NO_PAD.encode(sk.verifying_key().to_bytes());
    let other_sk = SigningKey::from_bytes(&[13u8; 32]);
    let other_pk = URL_SAFE_NO_PAD.encode(other_sk.verifying_key().to_bytes());

    let same_recovery = PossessionProof::from_verified_guardian_recovery("ai:alice", &pk, &pk)
        .expect("same-key recovery proof");
    assert!(
        matches!(
            same_recovery.authorize_storage_state("ai:alice", &pk, Some(&pk), None),
            Ok(BindAuthorization::BackfillHistoryOnly(_))
        ),
        "#10368: same-key GuardianRecovery on flat-only agent must backfill history only"
    );
    assert_eq!(
        same_recovery.authorize_storage_state("ai:alice", &pk, Some(&pk), Some((&pk, true))),
        Ok(BindAuthorization::AlreadyBound),
        "#10368: same-key GuardianRecovery on open-history agent must be AlreadyBound"
    );
    // Closed/revoked head with same key must NOT be treated as AlreadyBound;
    // it routes to WriteRequired where history-reuse check refuses key reactivation.
    assert!(
        matches!(
            same_recovery.authorize_storage_state("ai:alice", &pk, None, Some((&pk, false))),
            Ok(BindAuthorization::WriteRequired(_))
        ),
        "#10368: closed-head same-key GuardianRecovery must remain gated by key-reuse check"
    );

    let rotate_recovery =
        PossessionProof::from_verified_guardian_recovery("ai:alice", &pk, &other_pk)
            .expect("rotate recovery proof");
    assert!(matches!(
        rotate_recovery.authorize_storage_state("ai:alice", &other_pk, Some(&pk), None),
        Ok(BindAuthorization::WriteRequired(_))
    ));
    assert!(matches!(
        rotate_recovery.authorize_storage_state(
            "ai:alice",
            &other_pk,
            Some(&pk),
            Some((&pk, false))
        ),
        Ok(BindAuthorization::WriteRequired(_))
    ));
}

#[test]
fn backfill_bound_at_resolve_validates_and_falls_back_to_created_at_10369_10370() {
    let now = "2026-11-28T16:00:00+00:00";
    let created = "2025-06-01T00:00:00+00:00";

    // Canonical UTC metadata preserved verbatim (both `Z` and `+00:00`).
    let z_meta = serde_json::json!("2026-01-15T12:30:45Z");
    assert_eq!(
        BackfillBoundAt::resolve(Some(&z_meta), Some(created), now)
            .expect("canonical Z")
            .as_str(),
        "2026-01-15T12:30:45Z"
    );
    let plus_meta = serde_json::json!("2026-01-15T12:30:45.123456+00:00");
    assert_eq!(
        BackfillBoundAt::resolve(Some(&plus_meta), Some(created), now)
            .expect("canonical +00:00")
            .as_str(),
        "2026-01-15T12:30:45.123456+00:00"
    );
    // Equal to `now` is admitted (boundary <= now).
    let eq_now = serde_json::json!(now);
    assert_eq!(
        BackfillBoundAt::resolve(Some(&eq_now), Some(created), now)
            .expect("equal to now")
            .as_str(),
        now
    );

    // Absent or JSON null falls back to `_agents.created_at` (never `now`).
    assert_eq!(
        BackfillBoundAt::resolve(None, Some(created), now)
            .expect("missing meta -> created_at")
            .as_str(),
        created
    );
    assert_eq!(
        BackfillBoundAt::resolve(Some(&serde_json::Value::Null), Some(created), now)
            .expect("null meta -> created_at")
            .as_str(),
        created
    );

    // Non-string JSON types fail closed identically.
    for bad in [
        serde_json::json!(12345),
        serde_json::json!(true),
        serde_json::json!([]),
        serde_json::json!({}),
    ] {
        assert_eq!(
            BackfillBoundAt::resolve(Some(&bad), Some(created), now),
            Err(BackfillBoundAtError::NonStringMetadata)
        );
    }

    // Empty or malformed metadata string fails closed.
    for bad in ["", "not-a-timestamp", "2026-13-45T00:00:00Z"] {
        let v = serde_json::json!(bad);
        assert_eq!(
            BackfillBoundAt::resolve(Some(&v), Some(created), now),
            Err(BackfillBoundAtError::MalformedMetadata)
        );
    }

    // Non-canonical timestamps fail closed.
    for bad in [
        " 2026-01-01T00:00:00Z",
        "2026-01-01T00:00:00Z ",
        "2026-01-01 00:00:00Z",
        "2026-01-01t00:00:00Z",
        "2026-01-01T00:00:00z",
        "2026-01-01T00:00:00-00:00",
        "2026-01-01T00:00:00+02:00",
        "2026-01-01T00:00:00-05:00",
    ] {
        let v = serde_json::json!(bad);
        assert_eq!(
            BackfillBoundAt::resolve(Some(&v), Some(created), now),
            Err(BackfillBoundAtError::NonCanonicalTimestamp),
            "must reject non-canonical timestamp {bad:?}"
        );
    }

    // Future timestamp fails closed.
    let future_v = serde_json::json!("2099-01-01T00:00:00Z");
    assert_eq!(
        BackfillBoundAt::resolve(Some(&future_v), Some(created), now),
        Err(BackfillBoundAtError::FutureTimestamp)
    );

    // Missing or malformed `_agents.created_at` when metadata absent fails closed.
    assert_eq!(
        BackfillBoundAt::resolve(None, None, now),
        Err(BackfillBoundAtError::MissingOrMalformedCreatedAt)
    );
    assert_eq!(
        BackfillBoundAt::resolve(None, Some(""), now),
        Err(BackfillBoundAtError::MissingOrMalformedCreatedAt)
    );
    assert_eq!(
        BackfillBoundAt::resolve(None, Some("garbage"), now),
        Err(BackfillBoundAtError::MissingOrMalformedCreatedAt)
    );
    assert_eq!(
        BackfillBoundAt::resolve(None, Some("2099-01-01T00:00:00Z"), now),
        Err(BackfillBoundAtError::FutureTimestamp)
    );

    // Malformed clock fails closed.
    assert_eq!(
        BackfillBoundAt::resolve(None, Some(created), "not-a-clock"),
        Err(BackfillBoundAtError::MalformedClock)
    );
}

#[test]
fn storage_auth_refusal_slugs_round_trip_and_reject_unknown_10227() {
    for variant in StorageAuthRefusal::ALL_REFUSALS {
        assert_eq!(
            StorageAuthRefusal::from_audit_reason(variant.audit_reason()),
            Some(variant)
        );
        assert_eq!(variant.to_string(), variant.audit_reason());
        assert!(!variant.log_message().is_empty());
    }
    assert_eq!(
        StorageAuthRefusal::from_audit_reason(StorageAuthRefusal::AUDIT_UNCLASSIFIED_REFUSAL),
        None
    );
    assert_eq!(
        StorageAuthRefusal::from_audit_reason(crate::errors::msg::BIND_PROOF_REFUSED),
        None
    );
    assert_eq!(StorageAuthRefusal::from_audit_reason("arbitrary"), None);
}

#[test]
fn a_proof_for_one_agent_does_not_bind_another() {
    let sk = SigningKey::from_bytes(&[3u8; 32]);
    let pk = URL_SAFE_NO_PAD.encode(sk.verifying_key().to_bytes());
    let ch = challenge_for("ai:alice", &pk, &future());
    let proof = sign_bind_challenge(&sk, &ch);
    // Same (valid) proof, aimed at a different agent id.
    assert_eq!(
        PossessionProof::verify_challenge_response(consumed(ch), "ai:bob", &pk, &proof)
            .expect_err("a challenge minted for one agent must not admit another"),
        BindProofError::ChallengeMismatch
    );
}

#[test]
fn a_far_future_expiry_is_refused() {
    // The offline lane lets the signer choose `expires_at`; an unbounded
    // one would be a permanent bind capability.
    let sk = SigningKey::from_bytes(&[6u8; 32]);
    let pk = URL_SAFE_NO_PAD.encode(sk.verifying_key().to_bytes());
    let far = (chrono::Utc::now() + chrono::Duration::days(3650)).to_rfc3339();
    let ch = challenge_for("ai:alice", &pk, &far);
    let proof = sign_bind_challenge(&sk, &ch);
    assert_eq!(
        PossessionProof::verify_challenge_response(consumed(ch), "ai:alice", &pk, &proof,)
            .expect_err("an unbounded expiry would be a permanent bind capability"),
        BindProofError::Expired
    );
}

#[test]
fn an_expired_challenge_is_refused() {
    let sk = SigningKey::from_bytes(&[4u8; 32]);
    let pk = URL_SAFE_NO_PAD.encode(sk.verifying_key().to_bytes());
    let past = (chrono::Utc::now() - chrono::Duration::seconds(1)).to_rfc3339();
    let ch = challenge_for("ai:alice", &pk, &past);
    let proof = sign_bind_challenge(&sk, &ch);
    assert_eq!(
        PossessionProof::verify_challenge_response(consumed(ch), "ai:alice", &pk, &proof,)
            .expect_err("an expired challenge must be refused"),
        BindProofError::Expired
    );
}

#[test]
fn exact_expiry_and_delayed_verification_are_refused() {
    let sk = SigningKey::from_bytes(&[8u8; 32]);
    let pk = URL_SAFE_NO_PAD.encode(sk.verifying_key().to_bytes());
    let expires =
        chrono::DateTime::parse_from_rfc3339("2026-09-04T10:00:00Z").expect("fixed expiry");

    for now in [expires, expires + chrono::Duration::seconds(300)] {
        let ch = challenge_for("ai:alice", &pk, "2026-09-04T10:00:00Z");
        let proof = sign_bind_challenge(&sk, &ch);
        assert_eq!(
            PossessionProof::verify_challenge_response_at(
                consumed(ch),
                "ai:alice",
                &pk,
                &proof,
                now,
            )
            .expect_err("a consumed receipt is dead at and after its expiry"),
            BindProofError::Expired
        );
    }
}

#[test]
fn challenge_max_ttl_uses_an_exact_duration() {
    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let pk = URL_SAFE_NO_PAD.encode(sk.verifying_key().to_bytes());
    let now = chrono::DateTime::parse_from_rfc3339("2026-09-04T10:00:00Z").expect("fixed now");
    for (delta, accepted) in [
        (chrono::Duration::seconds(BIND_CHALLENGE_TTL_SECS), true),
        (
            chrono::Duration::seconds(BIND_CHALLENGE_TTL_SECS) + chrono::Duration::microseconds(1),
            false,
        ),
    ] {
        let expires = now + delta;
        let ch = challenge_for("ai:alice", &pk, &expires.to_rfc3339());
        let proof = sign_bind_challenge(&sk, &ch);
        let result = PossessionProof::verify_challenge_response_at(
            consumed(ch),
            "ai:alice",
            &pk,
            &proof,
            now,
        );
        assert_eq!(result.is_ok(), accepted);
    }
}

#[test]
fn transcript_is_unambiguous_across_field_boundaries() {
    // Without length prefixes these two would encode identically.
    let a = bind_challenge_transcript("a", "bc", "n", "t");
    let b = bind_challenge_transcript("ab", "c", "n", "t");
    assert_ne!(a, b);
}

#[test]
fn transcript_is_domain_separated() {
    let t = bind_challenge_transcript("ai:alice", "pk", "n", "t");
    assert!(t.starts_with(BIND_CHALLENGE_V1_DOMAIN.as_bytes()));
}

#[test]
fn sdk_bind_vector_matches_rust_bytes_and_signature_3464() {
    let vector: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("AI_MEMORY_WORKSPACE_ROOT"),
        "/sdk/fixtures/bind_pubkey_possession_vector.json"
    )))
    .expect("parse fixed cross-language bind vector");
    let field = |name: &str| {
        vector[name]
            .as_str()
            .unwrap_or_else(|| panic!("vector field {name}"))
    };
    let seed: [u8; 32] = hex::decode(field("seed_hex"))
        .expect("seed hex")
        .try_into()
        .expect("32-byte seed");
    let signing_key = SigningKey::from_bytes(&seed);
    let pubkey_b64 = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes());
    assert_eq!(pubkey_b64, field("pubkey_b64"));
    let challenge = challenge_for(field("agent_id"), &pubkey_b64, field("expires_at"));
    let challenge = BindChallenge {
        nonce_b64: field("nonce").to_string(),
        ..challenge
    };
    let transcript = bind_challenge_transcript(
        &challenge.agent_id,
        &challenge.pubkey_b64,
        &challenge.nonce_b64,
        &challenge.expires_at,
    );
    assert_eq!(hex::encode(transcript), field("transcript_hex"));
    assert_eq!(
        sign_bind_challenge(&signing_key, &challenge),
        field("proof_b64url")
    );
}

#[test]
fn malformed_signature_is_refused_not_panicked() {
    let sk = SigningKey::from_bytes(&[5u8; 32]);
    let pk = URL_SAFE_NO_PAD.encode(sk.verifying_key().to_bytes());
    let ch = challenge_for("ai:alice", &pk, &future());
    assert_eq!(
        PossessionProof::verify_challenge_response(consumed(ch.clone()), "ai:alice", &pk, "!!!",)
            .expect_err("non-base64 must be refused, never panic"),
        BindProofError::MalformedSignature
    );
    assert_eq!(
        PossessionProof::verify_challenge_response(
            consumed(ch),
            "ai:alice",
            &pk,
            &URL_SAFE_NO_PAD.encode([0u8; 10]),
        )
        .expect_err("a wrong-length signature must be refused, never panic"),
        BindProofError::MalformedSignature
    );
}

#[test]
fn nonce_is_fresh_per_issue() {
    assert_ne!(new_challenge_nonce(), new_challenge_nonce());
}
