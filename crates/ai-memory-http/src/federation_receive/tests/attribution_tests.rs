// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use axum::http::{HeaderMap, HeaderValue};

use super::super::attestation::*;
use super::super::auth_gates::*;
use super::super::pending_scope::*;
use super::helpers::legacy_attestation_resolution;
use super::helpers::{pk_b64, put_write_sig, wsig_mem};
use crate::federation::peer_attestation::PEER_ID_HEADER;
use crate::federation::peer_attestation::PeerAttestationConfig;
use crate::identity::{attest, keypair};
use crate::models::Memory;

/// Strict mode (`AI_MEMORY_FED_REQUIRE_WRITE_SIG`) refuses an unsigned
/// HONORED third-party relayed claim.
#[test]
fn write_attestation_strict_third_party_unsigned_rejected_1464() {
    let author = "ai:curator";
    let kp = keypair::generate(author).unwrap();
    let mut mem = wsig_mem(author);
    let err = apply_inbound_write_attestation(
        &mut mem,
        author,
        "ai:relay", // attribute(author) != sender → third-party
        Some(author),
        legacy_attestation_resolution(Some(&pk_b64(&kp))).as_ref(),
        true, // strict
    );
    assert!(err.is_err(), "strict third-party unsigned must be rejected");
}

/// Strict mode never bricks a SELF-authored relay (attribute == sender):
/// the requirement is third-party-only, so an unsigned self relay still
/// lands `claimed`.
#[test]
fn write_attestation_strict_self_authored_unsigned_passes_1464() {
    let mut mem = wsig_mem("ai:relay");
    apply_inbound_write_attestation(
        &mut mem,
        "ai:relay",
        "ai:relay", // attribute == sender → self-authored
        Some("ai:relay"),
        None,
        true, // strict, but does not apply to self
    )
    .expect("strict self-authored unsigned must still pass");
    assert_eq!(mem.metadata["attest_level"], "claimed");
}

/// A RE-ATTRIBUTED row (original third-party claim downgraded to the
/// sender by `resolve_inbound_attribution`) is skipped: a signature
/// minted by the original claimant must NOT be checked against the
/// re-attributed sender (it would spuriously read as forged). The row
/// keeps its already-stamped `claimed`.
#[test]
fn write_attestation_reattributed_row_skipped_1464() {
    // Post-attribution state: an unauthorized "bob" claim was rewritten
    // to sender "ai:relay" + stamped claimed.
    let mut mem = wsig_mem("bob");
    {
        let obj = mem.metadata.as_object_mut().unwrap();
        obj.insert("agent_id".to_string(), serde_json::json!("ai:relay"));
        obj.insert("attest_level".to_string(), serde_json::json!("claimed"));
    }
    // A signature bob minted (would be forged against ai:relay).
    let kp_bob = keypair::generate("bob").unwrap();
    let sig = attest::sign_memory_write(&kp_bob, &mem, "bob").unwrap();
    put_write_sig(&mut mem, &sig);
    // original_claim "bob" != attribute "ai:relay" → re-attributed → skip.
    apply_inbound_write_attestation(&mut mem, "ai:relay", "ai:relay", Some("bob"), None, true)
        .expect("re-attributed row must be skipped, not rejected");
    assert_eq!(mem.metadata["attest_level"], "claimed");
}

// ── #1801→#1954 sender-EMIT regression tests (item 8) ────────────────────

/// (a) The store-time EMIT helper [`attest::persist_write_signature`]
/// produces a `metadata.write_signature` that BYTE-ALIGNS with the
/// receiver: a honored third-party relayed write carrying the propagated
/// origin signature + an enrolled author key upgrades to `agent_attested`
/// under the strict flip (`require = true`).
#[test]
fn emit_signature_verifies_at_receiver_agent_attested_1801() {
    let author = "ai:curator";
    let kp = keypair::generate(author).unwrap();
    let mut mem = wsig_mem(author);
    // Author node: sign then EMIT (the real store-path helper, not the
    // test's put_write_sig) so this test pins the EMIT encoding itself.
    let sig = attest::sign_memory_write(&kp, &mem, author).unwrap();
    attest::persist_write_signature(&mut mem, &sig);
    // Relayed as a third-party (attribute author != sender relay), strict.
    apply_inbound_write_attestation(
        &mut mem,
        author,
        "ai:relay",
        Some(author),
        legacy_attestation_resolution(Some(&pk_b64(&kp))).as_ref(),
        true,
    )
    .expect("propagated origin signature must attest under the strict flip");
    assert_eq!(mem.metadata["attest_level"], "agent_attested");
}

/// (e, part 1) EMIT is NON-CLOBBERING: an intermediate relay MUST NOT
/// overwrite a propagated third-party origin signature with its own key
/// (item 3). A second `persist_write_signature` with different bytes is a
/// no-op while the field is present.
#[test]
fn emit_never_overwrites_propagated_origin_signature_1801() {
    let author = "ai:curator";
    let kp = keypair::generate(author).unwrap();
    let mut mem = wsig_mem(author);
    let origin_sig = attest::sign_memory_write(&kp, &mem, author).unwrap();
    attest::persist_write_signature(&mut mem, &origin_sig);
    let origin_b64 = mem.metadata[crate::models::field_names::WRITE_SIGNATURE]
        .as_str()
        .unwrap()
        .to_string();
    // A relay tries to (re)emit with a different signature — must be a no-op.
    let relay_kp = keypair::generate("ai:relay").unwrap();
    let relay_sig = attest::sign_memory_write(&relay_kp, &mem, "ai:relay").unwrap();
    attest::persist_write_signature(&mut mem, &relay_sig);
    assert_eq!(
        mem.metadata[crate::models::field_names::WRITE_SIGNATURE]
            .as_str()
            .unwrap(),
        origin_b64,
        "the propagated origin signature must be preserved verbatim"
    );
}

/// (e, part 2) Two-hop A→B→C: an origin-stamped signature survives the
/// intermediate relay B (verbatim metadata forwarding + non-clobber) and
/// verifies at hop-2 (C) against the origin author's enrolled key.
#[test]
fn two_hop_origin_signature_verifies_at_hop2_1801() {
    let author = "ai:alpha";
    let kp = keypair::generate(author).unwrap();
    // Hop A (author): store + EMIT.
    let mut mem = wsig_mem(author);
    let sig = attest::sign_memory_write(&kp, &mem, author).unwrap();
    attest::persist_write_signature(&mut mem, &sig);
    // Hop B (relay "ai:beta"): forwards verbatim. B is NOT the author, so
    // it never re-emits; even a stray emit is a non-clobbering no-op.
    attest::persist_write_signature(&mut mem, b"not-a-real-signature-bytes-ignored");
    // Hop C (final receiver): verify against the ORIGIN author's key.
    apply_inbound_write_attestation(
        &mut mem,
        author,
        "ai:beta",
        Some(author),
        legacy_attestation_resolution(Some(&pk_b64(&kp))).as_ref(),
        true,
    )
    .expect("origin signature must verify at hop-2 after relay through B");
    assert_eq!(mem.metadata["attest_level"], "agent_attested");
}

/// (d) Explicit opt-out: with the requirement resolved permissive
/// (`AI_MEMORY_FED_REQUIRE_WRITE_SIG=0` → `require = false`), a honored
/// third-party UNSIGNED relay is byte-identical to the pre-flip posture —
/// accepted and stamped `claimed`, never refused. (The env→bool resolution
/// itself is pinned in `receive_auth::tests`.)
#[test]
fn opt_out_permissive_third_party_unsigned_stays_claimed_1801() {
    let author = "ai:curator";
    let kp = keypair::generate(author).unwrap();
    let mut mem = wsig_mem(author);
    apply_inbound_write_attestation(
        &mut mem,
        author,
        "ai:relay", // third-party (attribute author != sender)
        Some(author),
        legacy_attestation_resolution(Some(&pk_b64(&kp))).as_ref(),
        false, // == AI_MEMORY_FED_REQUIRE_WRITE_SIG=0
    )
    .expect("permissive opt-out must accept an unsigned third-party relay");
    assert_eq!(mem.metadata["attest_level"], "claimed");
}

/// #1464 (v0.8.0, P0, security-high) — the per-memory authorship gate
/// `resolve_inbound_attribution` must close the forge hole: an enrolled
/// peer cannot have an unauthorized claimed `metadata.agent_id` trusted
/// for quota OR ownership. Pins all five arms.
#[test]
fn resolve_inbound_attribution_gates_per_memory_claims_1464() {
    use crate::federation::peer_attestation::PeerScope;
    use std::collections::HashMap;

    fn claiming(agent: &str) -> Memory {
        Memory {
            id: "m-1464".to_string(),
            metadata: serde_json::json!({ "agent_id": agent }),
            ..Memory::default()
        }
    }

    // Enrolled config: peer "ai:relay" is authorized to author as "bob".
    let mut peers = HashMap::new();
    peers.insert(
        "ai:relay".to_string(),
        PeerScope {
            allowed_sender_agent_ids: vec!["bob".to_string()],
            ..PeerScope::default()
        },
    );
    let cfg = PeerAttestationConfig::from_peers(peers);
    let zero = PeerAttestationConfig::default();

    // (1) Zero-config faith posture (no allowlist): the claim is trusted
    // verbatim and NOT rewritten (preserve #1056/#238 behaviour).
    let mut m = claiming("alice");
    assert_eq!(
        resolve_inbound_attribution(&mut m, "ai:relay", &zero, Some("ai:relay"), false),
        "alice"
    );
    assert_eq!(m.metadata["agent_id"], "alice");

    // (2) Enrolled, peer NOT authorized to author as "alice" → attribute
    // to the sender AND rewrite ownership; stamp the bare-claim level.
    let mut m2 = claiming("alice");
    assert_eq!(
        resolve_inbound_attribution(&mut m2, "ai:relay", &cfg, Some("ai:relay"), false),
        "ai:relay"
    );
    assert_eq!(
        m2.metadata["agent_id"], "ai:relay",
        "ownership re-attributed"
    );
    assert_eq!(m2.metadata["attest_level"], "claimed");

    // (3) Enrolled, peer authorized to author as "bob" → trusted, preserved.
    let mut m3 = claiming("bob");
    assert_eq!(
        resolve_inbound_attribution(&mut m3, "ai:relay", &cfg, Some("ai:relay"), false),
        "bob"
    );
    assert_eq!(m3.metadata["agent_id"], "bob");

    // (4) Self-authored (claim == sender, the #238-attested body author)
    // → trusted regardless of the allowlist.
    let mut m4 = claiming("ai:relay");
    assert_eq!(
        resolve_inbound_attribution(&mut m4, "ai:relay", &cfg, Some("ai:relay"), false),
        "ai:relay"
    );

    // (5) No claim at all → attribute to the sender.
    let mut m5 = Memory {
        id: "m-none".to_string(),
        metadata: serde_json::json!({}),
        ..Memory::default()
    };
    assert_eq!(
        resolve_inbound_attribution(&mut m5, "ai:relay", &cfg, Some("ai:relay"), false),
        "ai:relay"
    );
}

/// #2863 — fed-consolidate-source-attest-parity (fix #1: attribution).
/// Drives the receive loop's attribution + apply sequence for a re-broadcast
/// tombstoned SOURCE relayed under the daemon federation identity (sender !=
/// the source's author). A third-party claim carrying a write_signature that
/// VERIFIES against the CLAIMED author's ENROLLED key is HONORED (lands
/// `agent_attested`); an unsigned / forged / unenrolled-author claim still
/// re-attributes to the sender and lands `claimed`.
#[test]
fn rebroadcast_source_honors_crypto_attested_claim_2863() {
    use crate::federation::peer_attestation::PeerScope;
    use std::collections::HashMap;

    // Mirror of the receive-loop sequence (redact omitted — no secret in the
    // fixture): compute the crypto-attest signal, resolve attribution,
    // resolve the bound key exactly as the caller does, stamp.
    fn drive(
        mem: &mut Memory,
        sender: &str,
        cfg: &PeerAttestationConfig,
        peer: Option<&str>,
        claimed_key: Option<&str>,
        require: bool,
    ) -> String {
        let claimed_resolution = legacy_attestation_resolution(claimed_key);
        let original_claim = mem
            .metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        let claim_write_attested = original_claim
            .as_deref()
            .is_some_and(|c| inbound_claim_is_write_attested(mem, c, claimed_resolution.as_ref()));
        let attribute = resolve_inbound_attribution(mem, sender, cfg, peer, claim_write_attested);
        // Caller key-reuse: when the claim was honored (attribute == claim),
        // the bound key is the claimed author's; otherwise the re-attributed
        // sender's key (unenrolled in this fixture → None).
        let bound = if Some(attribute.as_str()) == original_claim.as_deref() {
            claimed_resolution.as_ref()
        } else {
            None
        };
        apply_inbound_write_attestation(
            mem,
            &attribute,
            sender,
            original_claim.as_deref(),
            bound,
            require,
        )
        .expect("apply must not reject (honored verifies; re-attributed skips)");
        attribute
    }

    let author = "ai:hive-author";
    let daemon = "ai:hive-memory-1"; // #2860 re-broadcast sender (fed identity)
    let kp = keypair::generate(author).unwrap();
    let author_pk = pk_b64(&kp);
    // Enrolled peer authorized ONLY as itself — hive-author is a third party.
    let mut peers = HashMap::new();
    peers.insert(daemon.to_string(), PeerScope::default());
    let cfg = PeerAttestationConfig::from_peers(peers);

    let signed = |author_id: &str| -> Memory {
        let mut m = wsig_mem(author_id);
        let sig = attest::sign_memory_write(&kp, &m, author_id).unwrap();
        put_write_sig(&mut m, &sig);
        m
    };

    // (a) Self-relay signed (sender == author) → agent_attested [control].
    let mut a = signed(author);
    assert_eq!(
        drive(&mut a, author, &cfg, Some(author), Some(&author_pk), true),
        author
    );
    assert_eq!(a.metadata["attest_level"], "agent_attested");

    // (b) THE FIX: third-party signed, enrolled peer NOT authorized as
    // hive-author, author key enrolled → HONORED → agent_attested. (Pre-fix
    // this re-attributed to `daemon` and landed `claimed`.)
    let mut b = signed(author);
    assert_eq!(
        drive(&mut b, daemon, &cfg, Some(daemon), Some(&author_pk), true),
        author,
        "#2863: a crypto-attested third-party claim must be honored, not re-attributed"
    );
    assert_eq!(b.metadata["attest_level"], "agent_attested");
    assert_eq!(
        b.metadata["agent_id"], author,
        "authorship preserved as the true author"
    );

    // (c) Third-party UNSIGNED → re-attributed → claimed.
    let mut c = wsig_mem(author);
    assert_eq!(
        drive(&mut c, daemon, &cfg, Some(daemon), Some(&author_pk), false),
        daemon
    );
    assert_eq!(c.metadata["attest_level"], "claimed");

    // (d) Third-party FORGED sig (present but invalid) → NOT honored (verify,
    // not presence) → re-attributed → claimed.
    let mut d = wsig_mem(author);
    let mut sig = attest::sign_memory_write(&kp, &d, author).unwrap();
    sig[0] ^= 0xFF;
    put_write_sig(&mut d, &sig);
    assert_eq!(
        drive(&mut d, daemon, &cfg, Some(daemon), Some(&author_pk), false),
        daemon
    );
    assert_eq!(d.metadata["attest_level"], "claimed");

    // (e) Third-party signed but author key NOT enrolled (bound_key=None) →
    // cannot verify → not honored → re-attributed → claimed (fail-closed).
    let mut e = signed(author);
    assert_eq!(
        drive(&mut e, daemon, &cfg, Some(daemon), None, false),
        daemon
    );
    assert_eq!(e.metadata["attest_level"], "claimed");
}

/// #1920 ADVERSARIAL — a hostile-but-enrolled peer must not be able to
/// inject a pending action attributed to an arbitrary `requested_by`
/// (the first half of the forge-governance-approval exploit: inject
/// pending P for `victim`, then approve it in the same request).
/// `pending_author_authorized` is the gate now protecting the
/// `pendings[]` upsert.
#[test]
fn pending_author_authorized_gates_forged_requester_1920() {
    use crate::federation::peer_attestation::PeerScope;
    use crate::models::PendingAction;
    use std::collections::HashMap;

    fn pending(requested_by: &str, payload_agent: Option<&str>) -> PendingAction {
        let payload = payload_agent.map_or_else(
            || serde_json::json!({}),
            |a| serde_json::json!({ "metadata": { "agent_id": a } }),
        );
        PendingAction {
            id: "P-1920".to_string(),
            action_type: "store".to_string(),
            memory_id: None,
            namespace: "secure/ops".to_string(),
            payload,
            requested_by: requested_by.to_string(),
            requested_at: "2026-07-01T00:00:00Z".to_string(),
            status: "pending".to_string(),
            decided_by: None,
            decided_at: None,
            approvals: vec![],
            decision_attestation: None,
        }
    }

    // Enrolled: peer "ai:relay" may author only as "bob".
    let mut peers = HashMap::new();
    peers.insert(
        "ai:relay".to_string(),
        PeerScope {
            allowed_sender_agent_ids: vec!["bob".to_string()],
            ..PeerScope::default()
        },
    );
    let cfg = PeerAttestationConfig::from_peers(peers);
    let zero = PeerAttestationConfig::default();

    // EXPLOIT (blocked): forge a pending requested_by="victim".
    let forged = pending("victim", Some("victim"));
    assert!(
        !pending_author_authorized(&forged, "ai:relay", &cfg, Some("ai:relay")),
        "#1920: enrolled peer must NOT inject a pending attributed to an unauthorized agent"
    );

    // Payload smuggling (blocked): requested_by ok but payload author forged.
    let smuggled = pending("bob", Some("victim"));
    assert!(
        !pending_author_authorized(&smuggled, "ai:relay", &cfg, Some("ai:relay")),
        "#1920: a forged payload metadata.agent_id must also be gated"
    );

    // Legit: authorized third-party author ("bob") → accepted.
    let ok = pending("bob", Some("bob"));
    assert!(pending_author_authorized(
        &ok,
        "ai:relay",
        &cfg,
        Some("ai:relay")
    ));

    // Legit: self-relay (requested_by == sender) → accepted.
    let selfrelay = pending("ai:relay", None);
    assert!(pending_author_authorized(
        &selfrelay,
        "ai:relay",
        &cfg,
        Some("ai:relay")
    ));

    // Zero-config (unenrolled mesh): faith-based — accepted (back-compat).
    assert!(pending_author_authorized(
        &forged,
        "ai:relay",
        &zero,
        Some("ai:relay")
    ));
}

/// #2720 F-12 (CWE-346) ADVERSARIAL — a federated pending REJECT must not
/// stamp the signed audit trail with an arbitrary wire-supplied decider.
/// [`resolve_inbound_decider`] binds the recorded actor to the attested peer
/// (mirroring `resolve_inbound_attribution`): an unauthorized third-party
/// claim is rebound to the sender, an authorized one is kept, self-relay is
/// kept, and zero-config stays faith-based.
#[test]
fn resolve_inbound_decider_rebinds_forged_decider_2720() {
    use crate::federation::peer_attestation::PeerScope;
    use std::collections::HashMap;

    // Enrolled: peer "ai:relay" may decide only as "bob".
    let mut peers = HashMap::new();
    peers.insert(
        "ai:relay".to_string(),
        PeerScope {
            allowed_sender_agent_ids: vec!["bob".to_string()],
            ..PeerScope::default()
        },
    );
    let cfg = PeerAttestationConfig::from_peers(peers);
    let zero = PeerAttestationConfig::default();

    // EXPLOIT (rebound): forge a reject decided_by a real operator id.
    assert_eq!(
        resolve_inbound_decider("ai:victim-operator", "ai:relay", &cfg, Some("ai:relay")),
        "ai:relay",
        "#2720 F-12: an unauthorized decider must be rebound to the attested sender"
    );

    // Legit: an authorized third-party decider ("bob") is preserved.
    assert_eq!(
        resolve_inbound_decider("bob", "ai:relay", &cfg, Some("ai:relay")),
        "bob",
        "#2720 F-12: an operator-authorized relayed decider is kept"
    );

    // Legit: self-relay (decider == sender) is preserved.
    assert_eq!(
        resolve_inbound_decider("ai:relay", "ai:relay", &cfg, Some("ai:relay")),
        "ai:relay",
        "#2720 F-12: the attested sender may decide as itself"
    );

    // Zero-config (unenrolled mesh): faith-based — the claim is kept.
    assert_eq!(
        resolve_inbound_decider("ai:victim-operator", "ai:relay", &zero, Some("ai:relay")),
        "ai:victim-operator",
        "#2720 F-12: zero-config preserves the faith-based (byte-identical) posture"
    );
}

/// v0.7.0 #1049 (Agent-5 #9) — `extract_peer_id` validates the
/// header value through `crate::validate::validate_agent_id`
/// before returning. The validator rejects whitespace, null
/// bytes, control characters (CR/LF), shell metacharacters,
/// and anything over 128 bytes. This unit suite pins both the
/// happy path (legitimate agent-id-shaped values pass) and
/// representative rejection arms.
fn build_headers(value: &str) -> Option<HeaderMap> {
    // HeaderMap rejects some invalid bytes at insertion time
    // (e.g. ASCII control chars). Use HeaderValue::from_bytes
    // and ignore failures so the test can probe the validator
    // path; if HeaderValue refuses the byte sequence too, the
    // header is unreachable from the wire so we skip that case.
    let hv = HeaderValue::from_bytes(value.as_bytes()).ok()?;
    let mut h = HeaderMap::new();
    h.insert(PEER_ID_HEADER, hv);
    Some(h)
}

#[test]
fn extract_peer_id_accepts_legitimate_agent_id_1049() {
    let h = build_headers("ai:peer-alpha").expect("legitimate value fits in HeaderValue");
    assert_eq!(extract_peer_id(&h), Some("ai:peer-alpha"));
}

#[test]
fn extract_peer_id_accepts_hostname_form_1049() {
    let h = build_headers("host:laptop.local:pid-42").expect("legitimate value fits");
    assert_eq!(extract_peer_id(&h), Some("host:laptop.local:pid-42"));
}

#[test]
fn extract_peer_id_rejects_value_with_whitespace_1049() {
    let h = build_headers("peer one").expect("space fits in HeaderValue");
    assert_eq!(
        extract_peer_id(&h),
        None,
        "#1049: whitespace in peer-id MUST be rejected by the validator"
    );
}

#[test]
fn extract_peer_id_rejects_value_with_shell_metacharacters_1049() {
    let h = build_headers("peer$attacker").expect("$ fits in HeaderValue");
    assert_eq!(
        extract_peer_id(&h),
        None,
        "#1049: shell metacharacters in peer-id MUST be rejected"
    );
}

#[test]
fn extract_peer_id_rejects_oversized_value_1049() {
    // 129-byte string exceeds the validator's 1..=128 length cap.
    let oversized = "a".repeat(129);
    let h = build_headers(&oversized).expect("129-byte ASCII fits in HeaderValue");
    assert_eq!(
        extract_peer_id(&h),
        None,
        "#1049: oversized peer-id (>128 bytes) MUST be rejected"
    );
}

#[test]
fn extract_peer_id_absent_returns_none() {
    let h = HeaderMap::new();
    assert_eq!(extract_peer_id(&h), None);
}

/// Boids item 3 R2.3 (#3266) — the PULL / catch-up lanes reach the
/// receive-gate normalisation through `sanitize_inbound_pull_memory` (the
/// one pre-apply step every pull funnel calls on both backends).
#[test]
fn pull_sanitize_normalises_a_wire_overlay_3266() {
    use crate::models::LifecycleState;
    for st in [LifecycleState::Contaminated, LifecycleState::Quarantined] {
        let mut m = wsig_mem("ai:curator");
        m.lifecycle_state = st;
        m.metadata.as_object_mut().unwrap().insert(
            crate::storage::CONTAMINATION_METADATA_KEY.to_string(),
            serde_json::json!({"prior_lifecycle_state": "done"}),
        );
        sanitize_inbound_pull_memory(&mut m).expect("clean row");
        assert_eq!(m.lifecycle_state, LifecycleState::Open, "{st:?}");
        assert!(
            m.metadata
                .get(crate::storage::CONTAMINATION_METADATA_KEY)
                .is_none()
        );
    }
    let mut t = wsig_mem("ai:curator");
    t.lifecycle_state = LifecycleState::Tombstoned;
    sanitize_inbound_pull_memory(&mut t).expect("clean tombstone");
    assert_eq!(t.lifecycle_state, LifecycleState::Tombstoned, "variant B");
}

// -- #1948 route-IN quarantine helper -------------------------------
