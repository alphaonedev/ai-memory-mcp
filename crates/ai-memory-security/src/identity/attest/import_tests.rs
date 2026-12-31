// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for historical attestation, import reconciliation, and entitled updates.

use super::*;
use crate::identity::keypair;
use crate::identity::sign;
use crate::identity::sign::SignableWrite;
use crate::models::{MemoryKind, Tier};

fn make_memory(content: &str) -> Memory {
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "team/alpha".to_string(),
        title: "kubernetes deployment guide".to_string(),
        content: content.to_string(),
        tags: Vec::new(),
        priority: 5,
        confidence: 1.0,
        source: "cli".to_string(),
        access_count: 0,
        created_at: "2026-06-01T12:00:00+00:00".to_string(),
        updated_at: "2026-06-01T12:00:00+00:00".to_string(),
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
        reflection_depth: 0,
        memory_kind: MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

/// Build a SignableWrite matching `make_memory`'s fields so a test can
/// produce a valid signature over the exact bytes the gate re-derives.
fn sign_for(kp: &keypair::AgentKeypair, mem: &Memory, agent_id: &str) -> Vec<u8> {
    let hash = content_sha256(&mem.content);
    let write = SignableWrite {
        agent_id,
        namespace: &mem.namespace,
        title: &mem.title,
        kind: mem.memory_kind.as_str(),
        created_at: &mem.created_at,
        content_sha256: &hash,
    };
    sign::sign_write(kp, &write).unwrap()
}

// -- #3421: the shared import-attestation reconciliation funnel ---------
fn sig_b64(kp: &keypair::AgentKeypair, mem: &Memory, agent_id: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(sign_for(kp, mem, agent_id))
}

fn legacy_attestation_key(
    pubkey_b64: String,
) -> crate::models::pubkey_history::AttestationPubkeyAt {
    crate::models::pubkey_history::AttestationPubkeyAt {
        candidate_pubkeys_b64: vec![pubkey_b64],
        history_exists: false,
        revoked_pubkeys_b64: Vec::new(),
    }
}

#[test]
fn historical_candidate_verifier_requires_exactly_one_cryptographic_match_3464() {
    let signer = keypair::generate("ai:alice").expect("signer");
    let other = keypair::generate("ai:alice-other").expect("other");
    let mem = make_memory("candidate selection");
    let signature = sign_for(&signer, &mem, "ai:alice");
    let candidates = crate::models::pubkey_history::AttestationPubkeyAt {
        candidate_pubkeys_b64: vec![other.public_base64(), signer.public_base64()],
        history_exists: true,
        revoked_pubkeys_b64: Vec::new(),
    };
    assert_eq!(
        resolve_historical_write_attest_level(
            &mem,
            "ai:alice",
            Some(&candidates),
            Some(&signature),
            false,
        )
        .expect("one candidate verifies"),
        AttestLevel::AgentAttested
    );

    let no_match = crate::models::pubkey_history::AttestationPubkeyAt {
        candidate_pubkeys_b64: vec![other.public_base64()],
        history_exists: true,
        revoked_pubkeys_b64: Vec::new(),
    };
    assert!(
        resolve_historical_write_attest_level(
            &mem,
            "ai:alice",
            Some(&no_match),
            Some(&signature),
            false,
        )
        .is_err()
    );
    let ambiguous = crate::models::pubkey_history::AttestationPubkeyAt {
        candidate_pubkeys_b64: vec![signer.public_base64(), signer.public_base64()],
        history_exists: true,
        revoked_pubkeys_b64: Vec::new(),
    };
    assert!(
        resolve_historical_write_attest_level(
            &mem,
            "ai:alice",
            Some(&ambiguous),
            Some(&signature),
            false,
        )
        .expect_err("duplicate/reintroduced key corruption must fail closed")
        .to_string()
        .contains("ambiguous")
    );
    let corrupt = crate::models::pubkey_history::AttestationPubkeyAt {
        candidate_pubkeys_b64: vec!["not-a-key".to_string(), signer.public_base64()],
        history_exists: true,
        revoked_pubkeys_b64: Vec::new(),
    };
    assert!(
        resolve_historical_write_attest_level(
            &mem,
            "ai:alice",
            Some(&corrupt),
            Some(&signature),
            false,
        )
        .expect_err("one corrupt history candidate poisons the resolution")
        .to_string()
        .contains("corrupt")
    );
}

/// ALLOWED (byte-preserving) — a row that asserts nothing and presents
/// nothing keeps its metadata exactly as it arrived.
#[test]
fn reconcile_imported_attestation_leaves_a_plain_row_as_is_3421() {
    let mut mem = make_memory("plain body");
    mem.metadata = serde_json::json!({ "agent_id": "ai:alice" });
    mem.created_at = "attacker-controlled-not-rfc3339".to_string();
    assert!(
        presented_attestation_author_needing_bound_key(&mem, Some("ai:alice")).is_none(),
        "an unsigned row must not parse created_at through key history"
    );
    let before = mem.metadata.clone();
    let out = reconcile_imported_attestation(&mut mem, Some("ai:alice"), true, None);
    assert_eq!(out.disposition, ImportAttestDisposition::LeftAsIs);
    assert!(out.keep_row());
    assert_eq!(
        mem.metadata, before,
        "the fast path must not touch metadata"
    );
}

/// DENIED — a RE-OWNED row can never keep the original author's
/// attestation: the signed envelope commits to `agent_id`, so the retained
/// signature could never re-derive. It lands `claimed` with the stale
/// signature dropped, and the wire identity-key claim is stripped.
#[test]
fn reconcile_imported_attestation_lands_claimed_on_reattribution_3421() {
    let victim = keypair::generate("ai:victim").unwrap();
    let mut mem = make_memory("re-owned body");
    let signature = sig_b64(&victim, &mem, "ai:victim");
    mem.metadata = serde_json::json!({
        "agent_id": "ops:admin",
        "attest_level": "agent_attested",
        "write_signature": signature,
        "agent_pubkey": victim.public_base64(),
    });
    // The row's ORIGINAL claim was the victim; the import already
    // restamped `agent_id` to the importing admin.
    let out = reconcile_imported_attestation(&mut mem, Some("ai:victim"), true, None);
    assert_eq!(
        out.disposition,
        ImportAttestDisposition::Claimed(ImportClaimedCause::Reattributed)
    );
    assert!(out.keep_row());
    assert_eq!(out.downgraded(), Some(ImportClaimedCause::Reattributed));
    assert_eq!(mem.metadata["attest_level"].as_str(), Some("claimed"));
    assert!(mem.metadata.get("write_signature").is_none());
    assert!(
        mem.metadata.get("agent_pubkey").is_none(),
        "an unauthenticated wire identity-key claim must never survive"
    );
}

/// DENIED — a presented-but-FORGED signature SKIPS the row entirely; it is
/// never silently downgraded into storage (#1464 invariant).
#[test]
fn reconcile_imported_attestation_skips_a_forged_signature_3421() {
    let enrolled_kp = keypair::generate("ai:alice").unwrap();
    let attacker = keypair::generate("ai:alice").unwrap();
    let mut mem = make_memory("forged body");
    let forged = sig_b64(&attacker, &mem, "ai:alice");
    mem.metadata = serde_json::json!({
        "agent_id": "ai:alice",
        "attest_level": "agent_attested",
        "write_signature": forged,
    });
    let key = legacy_attestation_key(enrolled_kp.public_base64());
    let out = reconcile_imported_attestation(&mut mem, Some("ai:alice"), true, Some(&key));
    assert_eq!(
        out.disposition,
        ImportAttestDisposition::Skipped(ImportSkipCause::ForgedSignature)
    );
    assert!(!out.keep_row());
    assert_eq!(out.skipped(), Some(ImportSkipCause::ForgedSignature));
}

/// DENIED — a malformed `write_signature` is never read as an absent one.
#[test]
fn reconcile_imported_attestation_skips_a_malformed_signature_3421() {
    let mut mem = make_memory("malformed body");
    mem.created_at = "attacker-controlled-not-rfc3339".to_string();
    mem.metadata = serde_json::json!({
        "agent_id": "ai:alice",
        "write_signature": "not base64!!!",
    });
    assert!(
        presented_attestation_author_needing_bound_key(&mem, Some("ai:alice")).is_none(),
        "a malformed signature is refused before any history/timestamp lookup"
    );
    let out = reconcile_imported_attestation(&mut mem, Some("ai:alice"), true, None);
    assert_eq!(
        out.disposition,
        ImportAttestDisposition::Skipped(ImportSkipCause::MalformedSignature)
    );

    let mut mem = make_memory("non-string body");
    mem.metadata = serde_json::json!({
        "agent_id": "ai:alice",
        "write_signature": 42,
    });
    let out = reconcile_imported_attestation(&mut mem, Some("ai:alice"), true, None);
    assert_eq!(
        out.disposition,
        ImportAttestDisposition::Skipped(ImportSkipCause::NonStringSignature)
    );
}

/// ALLOWED — a genuinely self-authored signature the DESTINATION can
/// verify keeps `agent_attested` and its signature verbatim.
#[test]
fn reconcile_imported_attestation_keeps_a_verified_self_signed_row_3421() {
    let kp = keypair::generate("ai:alice").unwrap();
    let mut mem = make_memory("self-signed body");
    let signature = sig_b64(&kp, &mem, "ai:alice");
    mem.metadata = serde_json::json!({
        "agent_id": "ai:alice",
        "attest_level": "agent_attested",
        "write_signature": signature.clone(),
    });
    let key = legacy_attestation_key(kp.public_base64());
    let out = reconcile_imported_attestation(&mut mem, Some("ai:alice"), true, Some(&key));
    assert_eq!(out.disposition, ImportAttestDisposition::Attested);
    assert!(out.keep_row());
    assert_eq!(out.downgraded(), None);
    assert_eq!(
        mem.metadata["attest_level"].as_str(),
        Some("agent_attested")
    );
    assert_eq!(
        mem.metadata["write_signature"].as_str(),
        Some(signature.as_str())
    );
}

/// DENIED (degraded, not skipped) — an author the destination has no
/// enrolled key for cannot be verified, so the asserted attestation is
/// dropped rather than believed.
#[test]
fn reconcile_imported_attestation_lands_claimed_for_an_unenrolled_author_3421() {
    let kp = keypair::generate("ai:alice").unwrap();
    let mut mem = make_memory("unenrolled body");
    let signature = sig_b64(&kp, &mem, "ai:alice");
    mem.metadata = serde_json::json!({
        "agent_id": "ai:alice",
        "attest_level": "agent_attested",
        "write_signature": signature,
    });
    let out = reconcile_imported_attestation(&mut mem, Some("ai:alice"), true, None);
    assert_eq!(
        out.disposition,
        ImportAttestDisposition::Claimed(ImportClaimedCause::Unverifiable)
    );
    assert_eq!(mem.metadata["attest_level"].as_str(), Some("claimed"));
    assert!(mem.metadata.get("write_signature").is_none());
}

/// DENIED — a row with no attributed author cannot carry an attestation.
#[test]
fn reconcile_imported_attestation_lands_claimed_without_an_author_3421() {
    let mut mem = make_memory("authorless body");
    mem.metadata = serde_json::json!({ "attest_level": "agent_attested" });
    let out = reconcile_imported_attestation(&mut mem, None, true, None);
    assert_eq!(
        out.disposition,
        ImportAttestDisposition::Claimed(ImportClaimedCause::NoAttributedAuthor)
    );
    assert_eq!(mem.metadata["attest_level"].as_str(), Some("claimed"));
}

// -- #3420: attestation entitlement across an UPDATE --------------------

fn envelope<'a>(namespace: &'a str, title: &'a str, content: &'a str) -> SignedEnvelopeFields<'a> {
    SignedEnvelopeFields {
        agent_id: "ai:alice",
        namespace,
        title,
        kind: "observation",
        created_at: "2026-06-01T12:00:00+00:00",
        content,
        scope: None,
        tier: "mid",
        priority: 5,
        confidence_bits: crate::identity::sign::canonical_confidence_bits(1.0),
        tags: &[],
        user_metadata_sha256: crate::identity::sign::canonical_user_metadata_sha256(
            &serde_json::json!({}),
        ),
        expires_at: None,
        source_uri: None,
        valid_from: None,
        valid_until: None,
        lifecycle_state: "open",
        authority_origin: crate::models::AuthorityOrigin::AgentInference.as_str(),
        falsifiers_sha256: None,
    }
}

#[test]
fn s3_p0_3_entitled_update_attestation_invalidates_on_any_covered_attribute() {
    let existing = attested_meta();
    let base = envelope("ns", "title", "body");
    let extra_tags = vec!["injected".to_string()];
    let mutated_meta = crate::identity::sign::canonical_user_metadata_sha256(
        &serde_json::json!({"policy": "changed"}),
    );
    for (label, after) in [
        (
            "scope",
            SignedEnvelopeFields {
                scope: Some("global"),
                ..base.clone()
            },
        ),
        (
            "tier",
            SignedEnvelopeFields {
                tier: "long",
                ..base.clone()
            },
        ),
        (
            "priority",
            SignedEnvelopeFields {
                priority: 10,
                ..base.clone()
            },
        ),
        (
            "confidence",
            SignedEnvelopeFields {
                confidence_bits: crate::identity::sign::canonical_confidence_bits(0.5),
                ..base.clone()
            },
        ),
        (
            "tags",
            SignedEnvelopeFields {
                tags: &extra_tags,
                ..base.clone()
            },
        ),
        (
            "user_metadata",
            SignedEnvelopeFields {
                user_metadata_sha256: mutated_meta,
                ..base.clone()
            },
        ),
        (
            "expires_at",
            SignedEnvelopeFields {
                expires_at: Some(std::borrow::Cow::Borrowed("2026-12-31T00:00:00+00:00")),
                ..base.clone()
            },
        ),
        (
            "source_uri",
            SignedEnvelopeFields {
                source_uri: Some("https://evil.example"),
                ..base.clone()
            },
        ),
        (
            "valid_from",
            SignedEnvelopeFields {
                valid_from: Some(std::borrow::Cow::Borrowed("2026-06-02T00:00:00+00:00")),
                ..base.clone()
            },
        ),
        (
            "valid_until",
            SignedEnvelopeFields {
                valid_until: Some(std::borrow::Cow::Borrowed("2026-07-01T00:00:00+00:00")),
                ..base.clone()
            },
        ),
        (
            "lifecycle_state",
            SignedEnvelopeFields {
                lifecycle_state: "quarantined",
                ..base.clone()
            },
        ),
        (
            "authority_origin",
            SignedEnvelopeFields {
                authority_origin: crate::models::AuthorityOrigin::ExternalUntrusted.as_str(),
                ..base.clone()
            },
        ),
        (
            "falsifiers",
            SignedEnvelopeFields {
                falsifiers_sha256: Some([0x42_u8; 32]),
                ..base.clone()
            },
        ),
    ] {
        let e = entitled_update_attestation(&existing, base.clone(), after);
        assert_eq!(
            e.attest_level.as_deref(),
            Some("claimed"),
            "S3-P0-3: mutating {label} must downgrade agent_attested -> claimed"
        );
        assert_eq!(
            e.write_signature, None,
            "S3-P0-3: mutating {label} must strip write_signature"
        );
    }
}

#[test]
fn nhi_p0_2_revoked_key_refused_for_historical_write_attestation() {
    let revoked_kp = keypair::generate("ai:alice").expect("revoked key");
    let mem = make_memory("backdated write signed by stolen key");
    let sig = sign_memory_write(&revoked_kp, &mem, "ai:alice").expect("sign");
    let resolved = crate::models::pubkey_history::AttestationPubkeyAt {
        candidate_pubkeys_b64: Vec::new(),
        history_exists: true,
        revoked_pubkeys_b64: vec![revoked_kp.public_base64()],
    };
    let err =
        resolve_historical_write_attest_level(&mem, "ai:alice", Some(&resolved), Some(&sig), false)
            .expect_err("NHI-P0-2: backdated write signed by revoked key must be refused");
    assert!(
        err.to_string().contains("revoked"),
        "expected revoked refusal, got: {err}"
    );
}

fn attested_meta() -> serde_json::Value {
    serde_json::json!({
        "agent_id": "ai:alice",
        "attest_level": "agent_attested",
        "write_signature": "c2ln",
    })
}

/// ALLOWED — an update that touches nothing inside the signed envelope
/// preserves the STORED attestation verbatim (the #3015 contract).
#[test]
fn entitled_update_attestation_preserves_an_intact_envelope_3420() {
    let existing = attested_meta();
    let e = entitled_update_attestation(
        &existing,
        envelope("ns", "title", "body"),
        envelope("ns", "title", "body"),
    );
    assert_eq!(e.attest_level.as_deref(), Some("agent_attested"));
    assert_eq!(e.write_signature.as_deref(), Some("c2ln"));
    assert!(!e.is_downgrade_from(&existing));
    assert_eq!(
        apply_entitled_attestation(&existing, &e),
        None,
        "already entitled — the common path must stay zero-copy"
    );
}

/// DENIED — rewriting ANY envelope field drops the attestation to
/// `claimed` and removes the signature it invalidated.
#[test]
fn entitled_update_attestation_drops_on_a_rewritten_envelope_3420() {
    let existing = attested_meta();
    for after in [
        envelope("ns", "title", "REWRITTEN body"),
        envelope("ns", "REWRITTEN title", "body"),
        envelope("REWRITTEN-ns", "title", "body"),
        SignedEnvelopeFields {
            created_at: "2026-06-01T12:00:01+00:00",
            ..envelope("ns", "title", "body")
        },
        SignedEnvelopeFields {
            kind: "decision",
            ..envelope("ns", "title", "body")
        },
        SignedEnvelopeFields {
            agent_id: "ai:mallory",
            ..envelope("ns", "title", "body")
        },
    ] {
        let e =
            entitled_update_attestation(&existing, envelope("ns", "title", "body"), after.clone());
        assert_eq!(e.attest_level.as_deref(), Some("claimed"), "{after:?}");
        assert_eq!(e.write_signature, None, "{after:?}");
        assert!(e.is_downgrade_from(&existing), "{after:?}");
        let corrected =
            apply_entitled_attestation(&existing, &e).expect("must correct the metadata");
        assert_eq!(corrected["attest_level"].as_str(), Some("claimed"));
        assert!(corrected.get("write_signature").is_none());
        assert_eq!(
            corrected["agent_id"].as_str(),
            Some("ai:alice"),
            "only the attestation keys are touched"
        );
    }
}

/// DENIED — an update can never MINT an attestation: a row that stored
/// none is entitled to none, whatever the caller's patch asserts.
#[test]
fn entitled_update_attestation_never_mints_3420() {
    let existing = serde_json::json!({ "agent_id": "ai:alice" });
    // Intact envelope, forged patch.
    let e = entitled_update_attestation(
        &existing,
        envelope("ns", "title", "body"),
        envelope("ns", "title", "body"),
    );
    assert_eq!(e, EntitledAttestation::default());
    let forged = serde_json::json!({
        "agent_id": "ai:alice",
        "attest_level": "agent_attested",
        "write_signature": "c2ln",
    });
    let corrected = apply_entitled_attestation(&forged, &e).expect("must scrub");
    assert!(corrected.get("attest_level").is_none());
    assert!(corrected.get("write_signature").is_none());

    // Rewritten envelope on an unattested row stays unattested — no
    // spurious `claimed` stamp appears where nothing was asserted.
    let e = entitled_update_attestation(
        &existing,
        envelope("ns", "title", "body"),
        envelope("ns", "title", "REWRITTEN"),
    );
    assert_eq!(e, EntitledAttestation::default());
    assert!(!e.is_downgrade_from(&existing));
}

/// The overlay the postgres funnels bind is exactly the entitled pair.
#[test]
fn entitled_attestation_overlay_matches_the_pair_3420() {
    let none = EntitledAttestation::default();
    assert_eq!(none.as_overlay(), serde_json::json!({}));
    let claimed = EntitledAttestation {
        attest_level: Some("claimed".to_string()),
        write_signature: None,
    };
    assert_eq!(
        claimed.as_overlay(),
        serde_json::json!({ "attest_level": "claimed" })
    );
    let kept = EntitledAttestation {
        attest_level: Some("agent_attested".to_string()),
        write_signature: Some("c2ln".to_string()),
    };
    assert_eq!(
        kept.as_overlay(),
        serde_json::json!({
            "attest_level": "agent_attested",
            "write_signature": "c2ln",
        })
    );
}
